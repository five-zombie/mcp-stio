//! Secret service (T-0.6): master key di luar SQLite + AEAD XChaCha20-Poly1305.
//!
//! Urutan resolusi master key (docs/data-model.md, D15):
//!   1. env MCP_STUDIO_MASTER_KEY  (hex 64 = 32 byte; dibaca pemanggil dari
//!      environ map dan diteruskan sebagai parameter — modul ini tidak
//!      menyentuh proses env langsung agar mudah dites)
//!   2. file <data_dir>/master.key (hex 64; wajib mode 0600; dibuat bila belum ada)
//!   (OS keyring: backlog, ditambahkan tanpa mengubah API modul ini)
//!
//! Format blob terenkripsi: "v1" || nonce(24) || ciphertext||tag(16)
//! AAD: "owner_type:owner_id:name" — disusun pemanggil, bukan di sini.

const std = @import("std");
const iox = @import("iox.zig");

pub const Aead = std.crypto.aead.chacha_poly.XChaCha20Poly1305;
pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = Aead.nonce_length; // 24
pub const TAG_LEN: usize = Aead.tag_length; // 16
pub const BLOB_HEADER: []const u8 = "v1";

pub const KeySource = enum {
    env,
    file,
    created,

    pub fn label(self: KeySource) []const u8 {
        return switch (self) {
            .env => "env",
            .file => "file",
            .created => "file(created)",
        };
    }
};

pub const MasterKey = struct {
    key: [KEY_LEN]u8,
    source: KeySource,
    /// Versi format enkripsi; naik saat rotasi format/kunci (docs: key_version).
    version: u32 = 1,
    path: []const u8 = "",
};

pub const ResolveError = error{
    KeyMissing,
    KeyFileInvalid,
    KeyFileMode,
} || std.mem.Allocator.Error || std.Io.File.OpenError || std.Io.File.StatError || std.Io.File.ReadStreamingError || std.Io.Writer.Error || std.Io.Dir.WriteFileError || std.Io.UnexpectedError;

/// Resolusi master key; membuat file 0600 bila belum ada.
pub fn resolveMasterKey(
    ctx: iox.Ctx,
    alloc: std.mem.Allocator,
    data_dir: []const u8,
    env_master_key: ?[]const u8,
) ResolveError!MasterKey {
    // 1. env
    if (env_master_key) |hex| {
        if (hex.len == 0) {
            // env diset tapi kosong → lanjut ke file seperti tidak ada.
        } else {
            const key = parseHexKey(hex) catch return error.KeyFileInvalid;
            return .{ .key = key, .source = .env };
        }
    }

    // 2. file
    const path = try std.fmt.allocPrint(alloc, "{s}/master.key", .{data_dir});
    if (ctx.fileMode(path) catch null) |mode| {
        if (mode != 0o600) return error.KeyFileMode;
        const raw = try ctx.readFileAlloc(alloc, path, 4096);
        const trimmed = std.mem.trim(u8, raw, " \t\r\n");
        const key = parseHexKey(trimmed) catch return error.KeyFileInvalid;
        return .{ .key = key, .source = .file, .path = path };
    }

    // 3. buat baru
    var key: [KEY_LEN]u8 = undefined;
    ctx.randomBytes(&key);
    const hex = std.fmt.bytesToHex(key, .lower);

    var content_buf: [KEY_LEN * 2 + 1]u8 = undefined;
    const content = std.fmt.bufPrint(&content_buf, "{s}\n", .{hex}) catch unreachable;
    try ctx.writeFile(path, content, .fromMode(0o600), true);
    return .{ .key = key, .source = .created, .path = path };
}

fn parseHexKey(hex: []const u8) !([KEY_LEN]u8) {
    if (hex.len != KEY_LEN * 2) return error.KeyFileInvalid;
    var key: [KEY_LEN]u8 = undefined;
    _ = std.fmt.hexToBytes(&key, hex) catch return error.KeyFileInvalid;
    return key;
}

/// Enkripsi: keluaran = "v1" || nonce || ct||tag. AAD mengikat blob ke owner.
pub fn encrypt(
    ctx: iox.Ctx,
    key: *const [KEY_LEN]u8,
    aad: []const u8,
    plaintext: []const u8,
    alloc: std.mem.Allocator,
) ![]u8 {
    var nonce: [NONCE_LEN]u8 = undefined;
    ctx.randomBytes(&nonce);

    const out_len = BLOB_HEADER.len + NONCE_LEN + plaintext.len + TAG_LEN;
    const out = try alloc.alloc(u8, out_len);
    errdefer alloc.free(out);

    @memcpy(out[0..BLOB_HEADER.len], BLOB_HEADER);
    const nonce_off = BLOB_HEADER.len;
    @memcpy(out[nonce_off..][0..NONCE_LEN], &nonce);
    const ct_off = nonce_off + NONCE_LEN;

    Aead.encrypt(
        out[ct_off..][0..plaintext.len],
        out[ct_off + plaintext.len ..][0..TAG_LEN],
        plaintext,
        aad,
        nonce,
        key.*,
    );
    return out;
}

/// Dekripsi balik; error bila header/nonce/tag/AAD tidak cocok.
pub fn decrypt(
    key: *const [KEY_LEN]u8,
    aad: []const u8,
    blob: []const u8,
    alloc: std.mem.Allocator,
) ![]u8 {
    if (blob.len < BLOB_HEADER.len + NONCE_LEN + TAG_LEN) return error.SecretCryptoFailed;
    if (!std.mem.eql(u8, blob[0..BLOB_HEADER.len], BLOB_HEADER)) return error.SecretCryptoFailed;

    const nonce: [NONCE_LEN]u8 = blob[BLOB_HEADER.len..][0..NONCE_LEN].*;
    const ct_off = BLOB_HEADER.len + NONCE_LEN;
    const ct_len = blob.len - ct_off - TAG_LEN;

    const pt = try alloc.alloc(u8, ct_len);
    errdefer alloc.free(pt);

    Aead.decrypt(
        pt,
        blob[ct_off..][0..ct_len],
        blob[ct_off + ct_len ..][0..TAG_LEN].*,
        aad,
        nonce,
        key.*,
    ) catch return error.SecretCryptoFailed;
    return pt;
}

/// Susun AAD standar: "owner_type:owner_id:name".
pub fn buildAad(buf: []u8, owner_type: []const u8, owner_id: []const u8, name: []const u8) ![]const u8 {
    return std.fmt.bufPrint(buf, "{s}:{s}:{s}", .{ owner_type, owner_id, name });
}

// ---------------------------------------------------------------- tests

fn testCtx() iox.Ctx {
    return iox.Ctx.init(std.testing.io);
}

test "resolve: env hex valid dipakai" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const mk = try resolveMasterKey(
        testCtx(),
        arena.allocator(),
        "/tmp/opencode/nonexistent-dir-test",
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    );
    try std.testing.expectEqual(KeySource.env, mk.source);
    try std.testing.expectEqual(@as(u8, 0x00), mk.key[0]);
    try std.testing.expectEqual(@as(u8, 0x1f), mk.key[31]);
}

test "resolve: file dibuat 0600 lalu dipakai ulang" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const ctx = testCtx();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const data_dir = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const first = try resolveMasterKey(ctx, alloc, data_dir, null);
    try std.testing.expectEqual(KeySource.created, first.source);

    const mode = (try ctx.fileMode(first.path)).?;
    try std.testing.expectEqual(@as(u32, 0o600), mode);

    // resolusi kedua memakai file yang sama → key identik
    const second = try resolveMasterKey(ctx, alloc, data_dir, null);
    try std.testing.expectEqual(KeySource.file, second.source);
    try std.testing.expectEqualSlices(u8, &first.key, &second.key);
}

test "resolve: file mode longgar ditolak" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const ctx = testCtx();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const data_dir = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    const key_path = try std.fmt.allocPrint(alloc, "{s}/master.key", .{data_dir});
    try ctx.writeFile(key_path, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\n", .fromMode(0o644), false);

    try std.testing.expectError(error.KeyFileMode, resolveMasterKey(ctx, alloc, data_dir, null));
}

test "resolve: hex tidak valid ditolak" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectError(error.KeyFileInvalid, resolveMasterKey(
        testCtx(),
        arena.allocator(),
        "/tmp/opencode/x",
        "bukan-hex",
    ));
}

test "resolve: env kosong jatuh ke file" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const ctx = testCtx();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const data_dir = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}", .{tmp.sub_path});

    const mk = try resolveMasterKey(ctx, alloc, data_dir, "");
    try std.testing.expectEqual(KeySource.created, mk.source);
}

test "encrypt/decrypt roundtrip + AAD + tamper" {
    const ctx = testCtx();
    const key: [KEY_LEN]u8 = comptime blk: {
        var k: [KEY_LEN]u8 = undefined;
        for (0..KEY_LEN) |i| k[i] = @intCast(i);
        break :blk k;
    };
    const alloc = std.testing.allocator;

    var aad_buf: [128]u8 = undefined;
    const aad = try buildAad(&aad_buf, "upstream", "ws-1", "authorization");

    const blob = try encrypt(ctx, &key, aad, "Bearer rahasia", alloc);
    defer alloc.free(blob);

    // header + nonce + tag: panjang minimal tepat
    try std.testing.expect(blob.len == BLOB_HEADER.len + NONCE_LEN + "Bearer rahasia".len + TAG_LEN);

    const pt = try decrypt(&key, aad, blob, alloc);
    defer alloc.free(pt);
    try std.testing.expectEqualStrings("Bearer rahasia", pt);

    // AAD salah → gagal
    const wrong_aad = try buildAad(&aad_buf, "upstream", "ws-2", "authorization");
    try std.testing.expectError(error.SecretCryptoFailed, decrypt(&key, wrong_aad, blob, alloc));

    // tamper 1 byte ciphertext → gagal
    var tampered = try alloc.dupe(u8, blob);
    defer alloc.free(tampered);
    tampered[BLOB_HEADER.len + NONCE_LEN] ^= 1;
    try std.testing.expectError(error.SecretCryptoFailed, decrypt(&key, aad, tampered, alloc));
}
