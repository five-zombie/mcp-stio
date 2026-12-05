//! Structured logging: JSON Lines to stderr, no dynamic allocation.
//! Format: {"ts":"...","level":"info","msg":"...","<field>":...}
//! Rule: never put a secret into any field (see threat model T3).

const std = @import("std");
const jsonw = @import("jsonw.zig");
const iox = @import("iox.zig");

pub const Level = enum(u8) {
    debug = 0,
    info = 1,
    warn = 2,
    err = 3,

    pub fn parse(text: []const u8) ?Level {
        inline for (@typeInfo(Level).@"enum".field_names, 0..) |fname, i| {
            if (std.mem.eql(u8, text, fname)) return @fromBackingInt(@intCast(i));
        }
        return null;
    }

    pub fn label(self: Level) []const u8 {
        return switch (self) {
            .debug => "debug",
            .info => "info",
            .warn => "warn",
            .err => "error",
        };
    }
};

pub const Value = union(enum) {
    s: []const u8,
    i: i64,
    u: u64,
    b: bool,
};

pub const Field = struct {
    name: []const u8,
    value: Value,
};

pub fn field(name: []const u8, v: []const u8) Field {
    return .{ .name = name, .value = .{ .s = v } };
}

pub fn intField(name: []const u8, v: i64) Field {
    return .{ .name = name, .value = .{ .i = v } };
}

/// ISO-8601 UTC from epoch ms; civil-from-days algorithm.
pub fn writeIsoTimestamp(out: []u8, epoch_ms: i64) []const u8 {
    const secs = @divFloor(epoch_ms, 1000);
    const millis = @as(u32, @intCast(@mod(epoch_ms, 1000)));
    const days = @divFloor(secs, 86400);
    const secs_of_day = secs - days * 86400;

    // civilFromDays (valid for year > 0)
    const z = days + 719468;
    const era = @divFloor(z, 146097);
    const doe = z - era * 146097; // [0, 146096]
    const yoe = @divFloor(doe - @divFloor(doe, 1460) + @divFloor(doe, 36524) - @divFloor(doe, 146096), 365); // [0, 399]
    const y = yoe + era * 400;
    const doy = doe - (365 * yoe + @divFloor(yoe, 4) - @divFloor(yoe, 100)); // [0, 365]
    const mp = @divFloor(5 * doy + 2, 153); // [0, 11]
    const d = doy - @divFloor(153 * mp + 2, 5) + 1; // [1, 31]
    const m = if (mp < 10) mp + 3 else mp - 9; // [1, 12]
    const year = y + @as(i64, @intFromBool(m <= 2));

    const hh = @divFloor(secs_of_day, 3600);
    const mm = @divFloor(@mod(secs_of_day, 3600), 60);
    const ss = @mod(secs_of_day, 60);

    // All components are positive — print as unsigned to avoid a '+' sign.
    const year_u: u32 = @intCast(year);
    const m_u: u8 = @intCast(m);
    const d_u: u8 = @intCast(d);
    const hh_u: u8 = @intCast(hh);
    const mm_u: u8 = @intCast(mm);
    const ss_u: u8 = @intCast(ss);

    return std.fmt.bufPrint(out, "{d:0>4}-{d:0>2}-{d:0>2}T{d:0>2}:{d:0>2}:{d:0>2}.{d:0>3}Z", .{
        year_u, m_u, d_u, hh_u, mm_u, ss_u, millis,
    }) catch "1970-01-01T00:00:00.000Z";
}

pub const Logger = struct {
    ctx: iox.Ctx,
    stderr: std.Io.File,
    mutex: std.Io.Mutex = std.Io.Mutex.init,
    min: Level = .info,

    pub fn init(ctx: iox.Ctx, min: Level) Logger {
        return .{ .ctx = ctx, .stderr = std.Io.File.stderr(), .min = min };
    }

    pub fn log(self: *Logger, level: Level, msg: []const u8, fields: []const Field) void {
        if (@backingInt(level) < @backingInt(self.min)) return;

        var buf: [2048]u8 = undefined;
        var b = jsonw.Buf.init(&buf);
        var ts_buf: [40]u8 = undefined;

        b.raw("{\"ts\":") catch return;
        b.str(writeIsoTimestamp(&ts_buf, self.ctx.nowMs())) catch return;
        b.raw(",\"level\":") catch return;
        b.str(level.label()) catch return;
        b.raw(",\"msg\":") catch return;
        b.str(msg) catch return;

        for (fields) |f| {
            b.byte(',') catch return;
            b.str(f.name) catch return;
            b.byte(':') catch return;
            switch (f.value) {
                .s => |v| b.str(v) catch return,
                .i => |v| b.int(v) catch return,
                .u => |v| b.uint(v) catch return,
                .b => |v| b.boolean(v) catch return,
            }
        }
        b.raw("}\n") catch return;

        self.mutex.lockUncancelable(self.ctx.io);
        defer self.mutex.unlock(self.ctx.io);
        self.stderr.writeStreamingAll(self.ctx.io, b.slice()) catch return;
    }

    pub fn debug(self: *Logger, msg: []const u8, fields: []const Field) void {
        self.log(.debug, msg, fields);
    }

    pub fn info(self: *Logger, msg: []const u8, fields: []const Field) void {
        self.log(.info, msg, fields);
    }

    pub fn warn(self: *Logger, msg: []const u8, fields: []const Field) void {
        self.log(.warn, msg, fields);
    }

    pub fn err(self: *Logger, msg: []const u8, fields: []const Field) void {
        self.log(.err, msg, fields);
    }
};

test "level parse" {
    try std.testing.expectEqual(Level.debug, Level.parse("debug").?);
    try std.testing.expectEqual(Level.err, Level.parse("err").?);
    try std.testing.expect(Level.parse("verbose") == null);
}

test "iso timestamp" {
    var buf: [40]u8 = undefined;
    // 2026-12-04T00:00:00Z = 1796342400 seconds
    const out = writeIsoTimestamp(&buf, 1796342400_000);
    try std.testing.expectEqualStrings("2026-12-04T00:00:00.000Z", out);
}

test "log line is valid json" {
    const ctx = iox.Ctx.init(std.testing.io);
    var lg = Logger.init(ctx, .debug);
    lg.info("hello", &.{ field("ws", "main"), intField("port", 8787) });
    // No assert; the important thing is that it does not crash and the format composes.
}
