//! SQLite foundation (T-0.6): WAL, schema_migrations, migration runner dengan
//! backup pra-migrasi, dan helper query minimal.
//!
//! FK aktif default (SQLITE_DEFAULT_FOREIGN_KEYS=1), extension loading
//! dimatikan (SQLITE_OMIT_LOAD_EXTENSION). Interop via deklarasi extern
//! langsung (tanpa @cImport yang dihapus di Zig 0.17).
//!
//! Semua akses DB lewat mutex; satu handle dibagi thread worker.

const std = @import("std");
const errors = @import("errors.zig");

const sqlite3 = opaque {};
const sqlite3_stmt = opaque {};
const sqlite3_backup = opaque {};

const SQLITE_OK: c_int = 0;
const SQLITE_BUSY: c_int = 5;
const SQLITE_LOCKED: c_int = 6;
const SQLITE_CONSTRAINT: c_int = 19;
const SQLITE_ROW: c_int = 100;
const SQLITE_DONE: c_int = 101;

const OPEN_READWRITE: c_int = 0x0002;
const OPEN_CREATE: c_int = 0x0004;
const OPEN_FULLMUTEX: c_int = 0x00010000;

extern fn sqlite3_open_v2(path: [*:0]const u8, db: *?*sqlite3, flags: c_int, vfs: ?[*:0]const u8) c_int;
extern fn sqlite3_close_v2(db: ?*sqlite3) c_int;
extern fn sqlite3_free(ptr: ?*anyopaque) void;
extern fn sqlite3_prepare_v2(db: *sqlite3, sql: [*:0]const u8, nbyte: c_int, stmt: *?*sqlite3_stmt, tail: ?*[*c]const u8) c_int;
extern fn sqlite3_step(stmt: *sqlite3_stmt) c_int;
extern fn sqlite3_finalize(stmt: ?*sqlite3_stmt) c_int;
extern fn sqlite3_column_int64(stmt: *sqlite3_stmt, col: c_int) i64;
extern fn sqlite3_backup_init(dest: *sqlite3, dest_name: [*:0]const u8, src: *sqlite3, src_name: [*:0]const u8) ?*sqlite3_backup;
extern fn sqlite3_backup_step(bk: *sqlite3_backup, pages: c_int) c_int;
extern fn sqlite3_backup_finish(bk: *sqlite3_backup) c_int;

const SqliteExecCb = *const fn (?*anyopaque, c_int, [*c][*c]const u8, [*c]const [*c]const u8) callconv(.c) c_int;
extern fn sqlite3_exec(db: *sqlite3, sql: [*:0]const u8, callback: ?SqliteExecCb, arg: ?*anyopaque, errmsg: ?*[*c]u8) c_int;

pub const DbError = error{
    DbOpenFailed,
    DbSqlFailed,
    DbConstraint,
    DbBusy,
    MigrationFailed,
    BackupFailed,
};

pub const Db = struct {
    handle: *sqlite3,
    mutex: std.Io.Mutex = std.Io.Mutex.init,

    pub fn open(io: std.Io, path: []const u8) DbError!Db {
        var path_buf: [std.fs.max_path_bytes]u8 = undefined;
        const printed = std.fmt.bufPrint(&path_buf, "{s}", .{path}) catch return error.DbOpenFailed;
        if (printed.len + 1 > path_buf.len) return error.DbOpenFailed;
        printed.ptr[printed.len] = 0; // sentinel
        const path_z: [*:0]const u8 = @ptrCast(printed.ptr);

        var handle: ?*sqlite3 = null;
        const flags = OPEN_READWRITE | OPEN_CREATE | OPEN_FULLMUTEX;
        const rc = sqlite3_open_v2(path_z, &handle, flags, null);
        if (rc != SQLITE_OK) {
            if (handle) |h| _ = sqlite3_close_v2(h);
            return error.DbOpenFailed;
        }

        var db = Db{ .handle = handle.? };
        db.exec(io, "PRAGMA journal_mode=WAL;") catch {
            db.close();
            return error.DbSqlFailed;
        };
        db.exec(io, "PRAGMA foreign_keys=ON;") catch {
            db.close();
            return error.DbSqlFailed;
        };
        db.exec(io, "PRAGMA busy_timeout=5000;") catch {
            db.close();
            return error.DbSqlFailed;
        };
        db.exec(io, "PRAGMA synchronous=NORMAL;") catch {
            db.close();
            return error.DbSqlFailed;
        };
        return db;
    }

    pub fn close(self: *Db) void {
        _ = sqlite3_close_v2(self.handle);
        self.handle = undefined;
    }

    /// Jalankan SQL multi-statement; error dipetakan ke DbError.
    pub fn exec(self: *Db, io: std.Io, sql: []const u8) DbError!void {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        return execLocked(self, io, sql);
    }

    fn execLocked(self: *Db, io: std.Io, sql: []const u8) DbError!void {
        _ = io;
        var sql_buf: [64 * 1024]u8 = undefined;
        const printed = std.fmt.bufPrint(&sql_buf, "{s}", .{sql}) catch return error.DbSqlFailed;
        if (printed.len + 1 > sql_buf.len) return error.DbSqlFailed;
        printed.ptr[printed.len] = 0; // sentinel
        const sql_z: [*:0]const u8 = @ptrCast(printed.ptr);

        var errmsg: [*c]u8 = null;
        const rc = sqlite3_exec(self.handle, sql_z, null, null, &errmsg);
        if (errmsg != null) sqlite3_free(errmsg);
        if (rc != SQLITE_OK) {
            return switch (rc) {
                SQLITE_BUSY, SQLITE_LOCKED => error.DbBusy,
                SQLITE_CONSTRAINT => error.DbConstraint,
                else => error.DbSqlFailed,
            };
        }
    }

    /// Query satu nilai integer (baris pertama kolom 0); null bila tidak ada baris.
    pub fn queryInt(self: *Db, io: std.Io, sql: []const u8) DbError!?i64 {
        self.mutex.lockUncancelable(io);
        defer self.mutex.unlock(io);
        return queryIntLocked(self, io, sql);
    }

    fn queryIntLocked(self: *Db, io: std.Io, sql: []const u8) DbError!?i64 {
        _ = io;
        var sql_buf: [4096]u8 = undefined;
        const printed = std.fmt.bufPrint(&sql_buf, "{s}", .{sql}) catch return error.DbSqlFailed;
        if (printed.len + 1 > sql_buf.len) return error.DbSqlFailed;
        printed.ptr[printed.len] = 0; // sentinel
        const sql_z: [*:0]const u8 = @ptrCast(printed.ptr);

        var stmt: ?*sqlite3_stmt = null;
        if (sqlite3_prepare_v2(self.handle, sql_z, @intCast(sql.len + 1), &stmt, null) != SQLITE_OK) {
            return error.DbSqlFailed;
        }
        defer _ = sqlite3_finalize(stmt);

        const step_rc = sqlite3_step(stmt.?);
        if (step_rc == SQLITE_DONE) return null;
        if (step_rc != SQLITE_ROW) return error.DbSqlFailed;
        return sqlite3_column_int64(stmt.?, 0);
    }
};

pub const Migration = struct {
    version: u32,
    name: []const u8,
    sql: []const u8,
};

/// Migrasi forward-only; tabel baru per fase sesuai docs/data-model.md.
pub const migrations = [_]Migration{
    .{
        .version = 1,
        .name = "baseline",
        .sql = @embedFile("migrations/0001_baseline.sql"),
    },
};

pub const MigrationReport = struct {
    applied: u32 = 0,
    from_version: u32 = 0,
    to_version: u32 = 0,
    backup_path: []const u8 = "",
};

/// Migration runner: idempoten, backup pra-migrasi bila DB sudah berisi data.
pub fn migrate(
    io: std.Io,
    db: *Db,
    db_path: []const u8,
    backup_dir: []const u8,
    alloc: std.mem.Allocator,
    now_ms: i64,
) !MigrationReport {
    var report = MigrationReport{};

    try db.exec(io,
        \\CREATE TABLE IF NOT EXISTS schema_migrations (
        \\  version     INTEGER PRIMARY KEY,
        \\  name        TEXT NOT NULL,
        \\  applied_at  INTEGER NOT NULL
        \\);
    );

    report.from_version = @intCast((try db.queryInt(io, "SELECT COALESCE(MAX(version), 0) FROM schema_migrations;") orelse 0));

    if (countPending(&report) == 0) {
        report.to_version = report.from_version;
        return report;
    }

    // Backup hanya bila DB sudah pernah dipakai (ada migrasi sebelumnya).
    if (report.from_version > 0 and db_path.len > 0 and backup_dir.len > 0) {
        const path = try backupDatabase(io, db, backup_dir, now_ms, alloc);
        report.backup_path = path;
    }

    for (migrations) |m| {
        if (m.version <= report.from_version) continue;
        // m.name adalah konstanta internal (identifier [-a-z0-9]) — aman untuk SQL literal.

        db.mutex.lockUncancelable(io);
        db.execLocked(io, "BEGIN IMMEDIATE;") catch |e| {
            db.mutex.unlock(io);
            return e;
        };
        db.execLocked(io, m.sql) catch {
            db.execLocked(io, "ROLLBACK;") catch {};
            db.mutex.unlock(io);
            return error.MigrationFailed;
        };
        var ins_buf: [256]u8 = undefined;
        const ins = std.fmt.bufPrint(&ins_buf, "INSERT INTO schema_migrations (version, name, applied_at) VALUES ({d}, '{s}', {d});", .{ m.version, m.name, now_ms }) catch unreachable;
        db.execLocked(io, ins) catch {
            db.execLocked(io, "ROLLBACK;") catch {};
            db.mutex.unlock(io);
            return error.MigrationFailed;
        };
        db.execLocked(io, "COMMIT;") catch |e| {
            db.mutex.unlock(io);
            return e;
        };
        db.mutex.unlock(io);

        report.applied += 1;
        report.to_version = m.version;
    }

    return report;
}

fn countPending(report: *const MigrationReport) u32 {
    var n: u32 = 0;
    for (migrations) |m| {
        if (m.version > report.from_version) n += 1;
    }
    return n;
}

/// Backup pakai SQLite backup API (bukan copy file — WAL aktif).
/// Path keluaran dialokasi di `alloc` (arena main).
fn backupDatabase(
    io: std.Io,
    db: *Db,
    backup_dir: []const u8,
    now_ms: i64,
    alloc: std.mem.Allocator,
) ![]const u8 {
    var backup_d = std.Io.Dir.cwd().createDirPathOpen(io, backup_dir, .{}) catch return error.BackupFailed;
    backup_d.close(io);

    var name_buf: [64]u8 = undefined;
    const name = std.fmt.bufPrint(&name_buf, "pre-migrate-{d}.db", .{now_ms}) catch return error.BackupFailed;
    const out_path = try std.fmt.allocPrint(alloc, "{s}/{s}", .{ backup_dir, name });

    var out_buf: [std.fs.max_path_bytes]u8 = undefined;
    const printed = std.fmt.bufPrint(&out_buf, "{s}", .{out_path}) catch return error.BackupFailed;
    if (printed.len + 1 > out_buf.len) return error.BackupFailed;
    printed.ptr[printed.len] = 0; // sentinel
    const out_z: [*:0]const u8 = @ptrCast(printed.ptr);

    var dest: ?*sqlite3 = null;
    const open_rc = sqlite3_open_v2(out_z, &dest, OPEN_READWRITE | OPEN_CREATE, null);
    if (open_rc != SQLITE_OK) {
        if (dest) |d| _ = sqlite3_close_v2(d);
        return error.BackupFailed;
    }
    defer _ = sqlite3_close_v2(dest);

    db.mutex.lockUncancelable(io);
    const bk = sqlite3_backup_init(dest.?, "main", db.handle, "main");
    if (bk == null) {
        db.mutex.unlock(io);
        return error.BackupFailed;
    }
    const step_rc = sqlite3_backup_step(bk.?, -1);
    const finish_rc = sqlite3_backup_finish(bk.?);
    db.mutex.unlock(io);

    if (step_rc != SQLITE_DONE or finish_rc != SQLITE_OK) {
        return error.BackupFailed;
    }
    return out_path;
}

// ---------------------------------------------------------------- tests

test "open + migrate idempoten + meta" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    // Tidak ada realpath di std.Io 0.17 — pakai path relatif terhadap cwd test.
    const dir_path = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    const db_path = try std.fmt.allocPrint(alloc, "{s}/test.db", .{dir_path});
    const backup_dir = try std.fmt.allocPrint(alloc, "{s}/backups", .{dir_path});

    var db = try Db.open(io, db_path);
    defer db.close();

    // migrasi pertama: applied 1, tanpa backup (DB baru)
    const r1 = try migrate(io, &db, db_path, backup_dir, alloc, 1796371200000);
    try std.testing.expectEqual(@as(u32, 1), r1.applied);
    try std.testing.expectEqual(@as(u32, 0), r1.from_version);
    try std.testing.expectEqual(@as(u32, 1), r1.to_version);
    try std.testing.expectEqual(@as(usize, 0), r1.backup_path.len);

    // idempoten: kedua kali tidak melakukan apa-apa
    const r2 = try migrate(io, &db, db_path, backup_dir, alloc, 1796371200001);
    try std.testing.expectEqual(@as(u32, 0), r2.applied);
    try std.testing.expectEqual(@as(u32, 1), r2.from_version);

    // app_meta terisi oleh baseline migration
    const v = try db.queryInt(io, "SELECT COUNT(*) FROM app_meta;");
    try std.testing.expectEqual(@as(i64, 2), v.?);

    // foreign_keys memang aktif
    const fk = try db.queryInt(io, "PRAGMA foreign_keys;");
    try std.testing.expectEqual(@as(i64, 1), fk.?);

    // WAL aktif
    const jm = try db.queryInt(io, "PRAGMA journal_mode;");
    try std.testing.expect(jm != null);
}

test "backup database menghasilkan file non-kosong" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    const db_path = try std.fmt.allocPrint(alloc, "{s}/test3.db", .{dir_path});
    const backup_dir = try std.fmt.allocPrint(alloc, "{s}/backups", .{dir_path});

    var db = try Db.open(io, db_path);
    defer db.close();
    _ = try migrate(io, &db, db_path, backup_dir, alloc, 1796371200000);
    try db.exec(io, "INSERT INTO app_meta (key, value) VALUES ('x', 'y');");

    const backup_path = try backupDatabase(io, &db, backup_dir, 1796371200002, alloc);

    // Buka backup dan cek isi tersalin.
    var bdb = try Db.open(io, backup_path);
    defer bdb.close();
    const n = try bdb.queryInt(io, "SELECT COUNT(*) FROM app_meta;");
    try std.testing.expectEqual(@as(i64, 3), n.?);
}

test "exec constraint error dipetakan" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();
    const io = std.testing.io;

    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    const dir_path = try std.fmt.allocPrint(alloc, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    const db_path = try std.fmt.allocPrint(alloc, "{s}/test2.db", .{dir_path});

    var db = try Db.open(io, db_path);
    defer db.close();
    try db.exec(io, "CREATE TABLE t (a TEXT PRIMARY KEY);");
    try db.exec(io, "INSERT INTO t VALUES ('x');");
    try std.testing.expectError(error.DbConstraint, db.exec(io, "INSERT INTO t VALUES ('x');"));
}
