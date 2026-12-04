//! Config loader (T-0.2), mengikuti .knowledges/docs/agent-interface-config.md:
//!
//!   Instance config : default → file → env → CLI
//!   Workspace config: default → file → DB (ditambahkan di Fase 3)
//!
//! Semua string dialokasi di arena milik pemanggil; Config tidak punya
//! ownership sendiri. Layer env hanya memengaruhi instance config —
//! env/CLI tidak pernah menimpa config workspace (keputusan D2).

const std = @import("std");
const logmod = @import("log.zig");
const errors = @import("errors.zig");
const iox = @import("iox.zig");

pub const Config = struct {
    control_plane_host: []const u8 = "127.0.0.1",
    control_plane_port: u16 = 8787,
    mcp_host: []const u8 = "127.0.0.1",
    mcp_port: u16 = 9845, // dev listener Fase 0; port per workspace mulai F3/F7
    data_dir: []const u8 = "", // kosong → defaultDataDir()
    log_level: logmod.Level = .info,
    mcp_timeout_ms: u32 = 60_000,
    max_body_bytes: usize = 1_048_576, // 1 MiB, sesuai batas mcp-protocol.md

    pub fn resolveDataDir(self: *const Config, alloc: std.mem.Allocator, env: iox.EnvLookup) ![]const u8 {
        if (self.data_dir.len > 0) return self.data_dir;
        return defaultDataDir(alloc, env);
    }
};

pub const Diag = struct {
    buf: [512]u8 = undefined,
    len: usize = 0,

    pub fn set(self: *Diag, comptime fmt: []const u8, args: anytype) void {
        const out = std.fmt.bufPrint(&self.buf, fmt, args) catch {
            self.len = self.buf.len;
            return;
        };
        self.len = out.len;
    }

    pub fn msg(self: *const Diag) []const u8 {
        return self.buf[0..self.len];
    }
};

pub const LoadError = error{
    ConfigInvalid,
    ConfigFileRead,
    ConfigFileParse,
    HelpRequested,
} || std.mem.Allocator.Error || std.Io.File.OpenError || std.Io.File.StatError || std.Io.File.ReadStreamingError || std.Io.Writer.Error || std.Io.UnexpectedError;

/// Load lengkap: default → file → env → CLI → validasi.
pub fn load(
    ctx: iox.Ctx,
    alloc: std.mem.Allocator,
    args: []const []const u8,
    env: iox.EnvLookup,
    diag: *Diag,
) LoadError!Config {
    var cfg = Config{};

    // 1. default (struct init) — data_dir default diisi saat resolve bila kosong.

    // 2. file konfigurasi (--config)
    var config_path: ?[]const u8 = null;
    for (args, 0..) |a, i| {
        if (std.mem.eql(u8, a, "--config") and i + 1 < args.len) {
            config_path = args[i + 1];
        }
    }
    if (config_path) |p| {
        applyFile(ctx, &cfg, alloc, p, diag) catch |e| switch (e) {
            error.ConfigInvalid, error.ConfigFileRead, error.ConfigFileParse => return error.ConfigInvalid,
        };
        if (diag.len != 0) return LoadError.ConfigInvalid;
    }

    // 3. env
    try applyEnv(&cfg, alloc, env, diag);
    if (diag.len != 0) return LoadError.ConfigInvalid;

    // 4. CLI (menang)
    try applyCli(&cfg, args, diag);
    if (diag.len != 0) return LoadError.ConfigInvalid;

    // 5. validasi
    try validate(&cfg, diag);
    if (diag.len != 0) return LoadError.ConfigInvalid;

    return cfg;
}

fn applyFile(ctx: iox.Ctx, cfg: *Config, alloc: std.mem.Allocator, path: []const u8, diag: *Diag) !void {
    const text = ctx.readFileAlloc(alloc, path, 1 << 20) catch |e| {
        diag.set("config: gagal membaca {s}: {s}", .{ path, errors.code(e) });
        return error.ConfigFileRead;
    };

    // Leaky parse: string JSON dialokasi di arena pemanggil (hidup selama proses).
    const root = std.json.parseFromSliceLeaky(std.json.Value, alloc, text, .{}) catch {
        diag.set("config: {s} bukan JSON valid", .{path});
        return error.ConfigFileParse;
    };
    const obj_root = switch (root) {
        .object => |o| o,
        else => {
            diag.set("config: root {s} harus object", .{path});
            return error.ConfigFileParse;
        },
    };

    if (obj_root.get("control_plane")) |cp| {
        const obj = asObject(cp) orelse {
            diag.set("config: control_plane harus object", .{});
            return error.ConfigInvalid;
        };
        if (obj.get("host")) |v| {
            cfg.control_plane_host = asString(v) orelse {
                diag.set("config: control_plane.host harus string", .{});
                return error.ConfigInvalid;
            };
        }
        if (obj.get("port")) |v| {
            cfg.control_plane_port = asPort(v) orelse {
                diag.set("config: control_plane.port harus 1..65535", .{});
                return error.ConfigInvalid;
            };
        }
    }
    if (obj_root.get("mcp")) |m| {
        const obj = asObject(m) orelse {
            diag.set("config: mcp harus object", .{});
            return error.ConfigInvalid;
        };
        if (obj.get("host")) |v| {
            cfg.mcp_host = asString(v) orelse {
                diag.set("config: mcp.host harus string", .{});
                return error.ConfigInvalid;
            };
        }
        if (obj.get("port")) |v| {
            cfg.mcp_port = asPort(v) orelse {
                diag.set("config: mcp.port harus 1..65535", .{});
                return error.ConfigInvalid;
            };
        }
    }
    if (obj_root.get("data_dir")) |v| {
        cfg.data_dir = asString(v) orelse {
            diag.set("config: data_dir harus string", .{});
            return error.ConfigInvalid;
        };
    }
    if (obj_root.get("log_level")) |v| {
        const sval = asString(v) orelse {
            diag.set("config: log_level harus string", .{});
            return error.ConfigInvalid;
        };
        cfg.log_level = logmod.Level.parse(sval) orelse {
            diag.set("config: log_level tidak dikenal '{s}'", .{sval});
            return error.ConfigInvalid;
        };
    }
    if (obj_root.get("mcp_timeout_ms")) |v| {
        cfg.mcp_timeout_ms = asTimeoutMs(v) orelse {
            diag.set("config: mcp_timeout_ms harus durasi (60s / 500ms / angka ms)", .{});
            return error.ConfigInvalid;
        };
    }
    if (obj_root.get("max_body_bytes")) |v| {
        cfg.max_body_bytes = asUsize(v) orelse {
            diag.set("config: max_body_bytes harus angka", .{});
            return error.ConfigInvalid;
        };
    }
}

fn applyEnv(cfg: *Config, alloc: std.mem.Allocator, env: iox.EnvLookup, diag: *Diag) !void {
    const Kind = enum { host_cp, port_cp, host_mcp, port_mcp, data_dir, log_level, timeout, body_max };
    const Pair = struct { env: []const u8, kind: Kind };

    const pairs = [_]Pair{
        .{ .env = "MCP_STUDIO_CONTROL_PLANE_HOST", .kind = .host_cp },
        .{ .env = "MCP_STUDIO_CONTROL_PLANE_PORT", .kind = .port_cp },
        .{ .env = "MCP_STUDIO_MCP_HOST", .kind = .host_mcp },
        .{ .env = "MCP_STUDIO_MCP_PORT", .kind = .port_mcp },
        .{ .env = "MCP_STUDIO_DATA_DIR", .kind = .data_dir },
        .{ .env = "MCP_STUDIO_LOG_LEVEL", .kind = .log_level },
        .{ .env = "MCP_STUDIO_MCP_TIMEOUT_MS", .kind = .timeout },
        .{ .env = "MCP_STUDIO_MAX_BODY_BYTES", .kind = .body_max },
    };

    for (pairs) |p| {
        const raw = env.get(p.env) orelse continue;
        // Nilai env diborrow dari environ map (proses-lifetime) atau arena
        // test — dup ke arena pemanggil agar konsisten.
        const owned = try alloc.dupe(u8, raw);
        switch (p.kind) {
            .host_cp => cfg.control_plane_host = owned,
            .host_mcp => cfg.mcp_host = owned,
            .data_dir => cfg.data_dir = owned,
            .port_cp => {
                cfg.control_plane_port = std.fmt.parseInt(u16, owned, 10) catch {
                    diag.set("env {s}: bukan port '{s}'", .{ p.env, owned });
                    return error.ConfigInvalid;
                };
            },
            .port_mcp => {
                cfg.mcp_port = std.fmt.parseInt(u16, owned, 10) catch {
                    diag.set("env {s}: bukan port '{s}'", .{ p.env, owned });
                    return error.ConfigInvalid;
                };
            },
            .log_level => {
                cfg.log_level = logmod.Level.parse(owned) orelse {
                    diag.set("env {s}: level tidak dikenal '{s}'", .{ p.env, owned });
                    return error.ConfigInvalid;
                };
            },
            .timeout => {
                cfg.mcp_timeout_ms = parseDurationMs(owned) orelse {
                    diag.set("env {s}: bukan durasi '{s}'", .{ p.env, owned });
                    return error.ConfigInvalid;
                };
            },
            .body_max => {
                cfg.max_body_bytes = std.fmt.parseInt(usize, owned, 10) catch {
                    diag.set("env {s}: bukan angka '{s}'", .{ p.env, owned });
                    return error.ConfigInvalid;
                };
            },
        }
    }
}

fn applyCli(cfg: *Config, args: []const []const u8, diag: *Diag) !void {
    var i: usize = 0;
    while (i < args.len) : (i += 1) {
        const a = args[i];
        if (std.mem.eql(u8, a, "--config")) {
            i += 1; // sudah diproses di layer file
        } else if (std.mem.eql(u8, a, "--host")) {
            cfg.control_plane_host = try cliValue(args, &i, "--host", diag);
        } else if (std.mem.eql(u8, a, "--port")) {
            cfg.control_plane_port = try cliPort(args, &i, "--port", diag);
        } else if (std.mem.eql(u8, a, "--mcp-host")) {
            cfg.mcp_host = try cliValue(args, &i, "--mcp-host", diag);
        } else if (std.mem.eql(u8, a, "--mcp-port")) {
            cfg.mcp_port = try cliPort(args, &i, "--mcp-port", diag);
        } else if (std.mem.eql(u8, a, "--data-dir")) {
            cfg.data_dir = try cliValue(args, &i, "--data-dir", diag);
        } else if (std.mem.eql(u8, a, "--log-level")) {
            const v = try cliValue(args, &i, "--log-level", diag);
            cfg.log_level = logmod.Level.parse(v) orelse {
                diag.set("CLI --log-level: level tidak dikenal '{s}'", .{v});
                return error.ConfigInvalid;
            };
        } else {
            diag.set("CLI: opsi tidak dikenal '{s}'", .{a});
            return error.ConfigInvalid;
        }
    }
}

fn cliValue(args: []const []const u8, i: *usize, flag: []const u8, diag: *Diag) ![]const u8 {
    if (i.* + 1 >= args.len) {
        diag.set("CLI {s}: butuh nilai", .{flag});
        return error.ConfigInvalid;
    }
    i.* += 1;
    return args[i.*];
}

fn cliPort(args: []const []const u8, i: *usize, flag: []const u8, diag: *Diag) !u16 {
    const v = try cliValue(args, i, flag, diag);
    return std.fmt.parseInt(u16, v, 10) catch {
        diag.set("CLI {s}: bukan port '{s}'", .{ flag, v });
        return error.ConfigInvalid;
    };
}

fn validate(cfg: *const Config, diag: *Diag) !void {
    if (!iox.validHost(cfg.control_plane_host)) {
        diag.set("config: control_plane.host '{s}' bukan IP/localhost", .{cfg.control_plane_host});
        return error.ConfigInvalid;
    }
    if (!iox.validHost(cfg.mcp_host)) {
        diag.set("config: mcp.host '{s}' bukan IP/localhost", .{cfg.mcp_host});
        return error.ConfigInvalid;
    }
    if (cfg.control_plane_port == cfg.mcp_port and cfg.control_plane_port != 0) {
        // Data plane dan control plane tidak boleh menyatu (keputusan terkunci).
        diag.set("config: port control plane ({d}) tidak boleh sama dengan port MCP ({d})", .{ cfg.control_plane_port, cfg.mcp_port });
        return error.ConfigInvalid;
    }
    if (cfg.mcp_timeout_ms == 0) {
        diag.set("config: mcp_timeout_ms harus > 0", .{});
        return error.ConfigInvalid;
    }
    if (cfg.max_body_bytes < 1024) {
        diag.set("config: max_body_bytes minimal 1024", .{});
        return error.ConfigInvalid;
    }
    if (cfg.max_body_bytes > 64 * 1024 * 1024) {
        diag.set("config: max_body_bytes maksimal 64 MiB", .{});
        return error.ConfigInvalid;
    }
}

fn parseDurationMs(text: []const u8) ?u32 {
    if (text.len == 0) return null;
    if (std.fmt.parseInt(u32, text, 10)) |ms| {
        return ms;
    } else |_| {}
    if (std.mem.endsWith(u8, text, "ms")) {
        return std.fmt.parseInt(u32, text[0 .. text.len - 2], 10) catch null;
    }
    if (std.mem.endsWith(u8, text, "s")) {
        const secs = std.fmt.parseInt(u32, text[0 .. text.len - 1], 10) catch return null;
        return std.math.mul(u32, secs, 1000) catch null;
    }
    return null;
}

pub fn defaultDataDir(alloc: std.mem.Allocator, env: iox.EnvLookup) ![]const u8 {
    if (env.get("XDG_DATA_HOME")) |x| {
        if (x.len > 0) return std.fmt.allocPrint(alloc, "{s}/mcp-studio", .{x});
    }
    const home = env.get("HOME") orelse return error.KeyMissing;
    return std.fmt.allocPrint(alloc, "{s}/.local/share/mcp-studio", .{home});
}

fn asObject(v: std.json.Value) ?std.json.ObjectMap {
    return switch (v) {
        .object => |o| o,
        else => null,
    };
}

fn asString(v: std.json.Value) ?[]const u8 {
    return switch (v) {
        .string => |s| s,
        else => null,
    };
}

fn asPort(v: std.json.Value) ?u16 {
    return switch (v) {
        .integer => |i| if (i >= 0 and i <= 65535) @intCast(i) else null,
        else => null,
    };
}

fn asUsize(v: std.json.Value) ?usize {
    return switch (v) {
        .integer => |i| if (i >= 0) @intCast(i) else null,
        else => null,
    };
}

fn asTimeoutMs(v: std.json.Value) ?u32 {
    return switch (v) {
        .integer => |i| if (i > 0 and i <= std.math.maxInt(u32)) @intCast(i) else null,
        .string => |s| parseDurationMs(s),
        else => null,
    };
}

pub fn usage(writer_buf: []u8) []const u8 {
    return std.fmt.bufPrint(writer_buf,
        \\mcp-studio — MCP server native Zig (control plane + MCP listener)
        \\
        \\Pemakaian: mcp-studio [opsi]
        \\
        \\Opsi:
        \\  --config <path>      file konfigurasi JSON (layer antara default dan env)
        \\  --host <ip>          host control plane   (default 127.0.0.1)
        \\  --port <n>           port control plane   (default 8787)
        \\  --mcp-host <ip>      host MCP listener    (default 127.0.0.1)
        \\  --mcp-port <n>       port MCP listener    (default 9845)
        \\  --data-dir <path>    direktori data (default ~/.local/share/mcp-studio)
        \\  --log-level <level>  debug|info|warn|err  (default info)
        \\  -h, --help           tampilkan bantuan
        \\
        \\Env: MCP_STUDIO_CONTROL_PLANE_HOST/PORT, MCP_STUDIO_MCP_HOST/PORT,
        \\     MCP_STUDIO_DATA_DIR, MCP_STUDIO_LOG_LEVEL, MCP_STUDIO_MCP_TIMEOUT_MS,
        \\     MCP_STUDIO_MAX_BODY_BYTES, MCP_STUDIO_MASTER_KEY
        \\
    , .{}) catch "mcp-studio";
}

// ---------------------------------------------------------------- tests

fn testCtx() iox.Ctx {
    return iox.Ctx.init(std.testing.io);
}

test "default precedence: hanya default" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diag{};
    const cfg = try load(testCtx(), arena.allocator(), &.{}, .{}, &diag);
    try std.testing.expectEqual(@as(u16, 8787), cfg.control_plane_port);
    try std.testing.expectEqual(@as(u16, 9845), cfg.mcp_port);
    try std.testing.expectEqual(logmod.Level.info, cfg.log_level);
}

test "cli menimpa default" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diag{};
    const cfg = try load(testCtx(), arena.allocator(), &.{ "--port", "9999", "--mcp-port", "7777", "--log-level", "debug" }, .{}, &diag);
    try std.testing.expectEqual(@as(u16, 9999), cfg.control_plane_port);
    try std.testing.expectEqual(@as(u16, 7777), cfg.mcp_port);
    try std.testing.expectEqual(logmod.Level.debug, cfg.log_level);
}

test "env menimpa default, CLI menimpa env" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const pairs = [_][2][]const u8{
        .{ "MCP_STUDIO_CONTROL_PLANE_PORT", "9300" },
        .{ "MCP_STUDIO_LOG_LEVEL", "warn" },
        .{ "MCP_STUDIO_MCP_TIMEOUT_MS", "45s" },
    };
    var diag = Diag{};
    const cfg = try load(testCtx(), arena.allocator(), &.{}, .{ .pairs = &pairs }, &diag);
    try std.testing.expectEqual(@as(u16, 9300), cfg.control_plane_port);
    try std.testing.expectEqual(logmod.Level.warn, cfg.log_level);
    try std.testing.expectEqual(@as(u32, 45_000), cfg.mcp_timeout_ms);

    const cfg2 = try load(testCtx(), arena.allocator(), &.{ "--port", "9400" }, .{ .pairs = &pairs }, &diag);
    try std.testing.expectEqual(@as(u16, 9400), cfg2.control_plane_port);
    try std.testing.expectEqual(logmod.Level.warn, cfg2.log_level); // env tetap berlaku
}

test "opsi CLI tidak dikenal ditolak dengan pesan" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diag{};
    const result = load(testCtx(), arena.allocator(), &.{"--tidak-ada"}, .{}, &diag);
    try std.testing.expectError(error.ConfigInvalid, result);
    try std.testing.expect(std.mem.indexOf(u8, diag.msg(), "--tidak-ada") != null);
}

test "port ganda ditolak" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diag{};
    const result = load(testCtx(), arena.allocator(), &.{ "--port", "9000", "--mcp-port", "9000" }, .{}, &diag);
    try std.testing.expectError(error.ConfigInvalid, result);
    try std.testing.expect(std.mem.indexOf(u8, diag.msg(), "tidak boleh sama") != null);
}

test "host tidak valid ditolak" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var diag = Diag{};
    const result = load(testCtx(), arena.allocator(), &.{ "--host", "bukan-ip!" }, .{}, &diag);
    try std.testing.expectError(error.ConfigInvalid, result);
}

test "file config JSON diterapkan lalu CLI menimpa" {
    const ctx = testCtx();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const json_text =
        \\{
        \\  "control_plane": { "host": "127.0.0.1", "port": 8100 },
        \\  "mcp": { "port": 8200 },
        \\  "log_level": "warn",
        \\  "mcp_timeout_ms": "90s",
        \\  "max_body_bytes": 2097152
        \\}
    ;
    const rel_path = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}/studio.json", .{tmp.sub_path});
    try ctx.writeFile(rel_path, json_text, .fromMode(0o600), false);

    var diag = Diag{};
    var cfg = try load(ctx, alloc, &.{ "--config", rel_path }, .{}, &diag);
    try std.testing.expectEqual(@as(u16, 8100), cfg.control_plane_port);
    try std.testing.expectEqual(@as(u16, 8200), cfg.mcp_port);
    try std.testing.expectEqual(logmod.Level.warn, cfg.log_level);
    try std.testing.expectEqual(@as(u32, 90_000), cfg.mcp_timeout_ms);
    try std.testing.expectEqual(@as(usize, 2097152), cfg.max_body_bytes);

    // CLI menang di atas file.
    cfg = try load(ctx, alloc, &.{ "--config", rel_path, "--port", "8111" }, .{}, &diag);
    try std.testing.expectEqual(@as(u16, 8111), cfg.control_plane_port);
}

test "file config rusak ditolak dengan pesan" {
    const ctx = testCtx();
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const rel_path = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}/bad.json", .{tmp.sub_path});
    try ctx.writeFile(rel_path, "{ bukan json", .fromMode(0o600), false);

    var diag = Diag{};
    const result = load(ctx, alloc, &.{ "--config", rel_path }, .{}, &diag);
    try std.testing.expectError(error.ConfigInvalid, result);
    try std.testing.expect(std.mem.indexOf(u8, diag.msg(), "JSON") != null);
}

test "parseDurationMs" {
    try std.testing.expectEqual(@as(?u32, 90_000), parseDurationMs("90s"));
    try std.testing.expectEqual(@as(?u32, 500), parseDurationMs("500ms"));
    try std.testing.expectEqual(@as(?u32, 1234), parseDurationMs("1234"));
    try std.testing.expectEqual(@as(?u32, null), parseDurationMs("abc"));
}

test "usage masuk buffer" {
    var buf: [1024]u8 = undefined;
    const u = usage(&buf);
    try std.testing.expect(std.mem.indexOf(u8, u, "--config") != null);
}
