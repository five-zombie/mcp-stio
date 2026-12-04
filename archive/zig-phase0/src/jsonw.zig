//! JSON writer kecil tanpa alokasi: semua respons/log dibangun ke buffer
//! fixed-size. Kecil dan eksplisit lebih baik daripada dependensi std yang
//! berubah antar versi.

const std = @import("std");

pub const Error = error{BufTooSmall};

pub const Buf = struct {
    data: []u8,
    len: usize = 0,

    pub fn init(data: []u8) Buf {
        return .{ .data = data, .len = 0 };
    }

    pub fn slice(self: *const Buf) []const u8 {
        return self.data[0..self.len];
    }

    pub fn raw(self: *Buf, s: []const u8) Error!void {
        if (self.len + s.len > self.data.len) return Error.BufTooSmall;
        @memcpy(self.data[self.len..][0..s.len], s);
        self.len += s.len;
    }

    pub fn byte(self: *Buf, b: u8) Error!void {
        if (self.len + 1 > self.data.len) return Error.BufTooSmall;
        self.data[self.len] = b;
        self.len += 1;
    }

    /// Tulis string dengan kutip + escape JSON.
    pub fn str(self: *Buf, s: []const u8) Error!void {
        try self.byte('"');
        for (s) |ch| {
            switch (ch) {
                '"' => try self.raw("\\\""),
                '\\' => try self.raw("\\\\"),
                '\n' => try self.raw("\\n"),
                '\r' => try self.raw("\\r"),
                '\t' => try self.raw("\\t"),
                0x08 => try self.raw("\\b"),
                0x0c => try self.raw("\\f"),
                else => {
                    if (ch < 0x20) {
                        var hex_buf: [6]u8 = undefined;
                        const hex = std.fmt.bufPrint(&hex_buf, "\\u{x:0>4}", .{ch}) catch unreachable;
                        try self.raw(hex);
                    } else {
                        try self.byte(ch);
                    }
                },
            }
        }
        try self.byte('"');
    }

    pub fn int(self: *Buf, v: i64) Error!void {
        var tmp: [24]u8 = undefined;
        const s = std.fmt.bufPrint(&tmp, "{d}", .{v}) catch unreachable;
        try self.raw(s);
    }

    pub fn uint(self: *Buf, v: u64) Error!void {
        var tmp: [24]u8 = undefined;
        const s = std.fmt.bufPrint(&tmp, "{d}", .{v}) catch unreachable;
        try self.raw(s);
    }

    pub fn boolean(self: *Buf, v: bool) Error!void {
        try self.raw(if (v) "true" else "false");
    }

    pub fn kv(self: *Buf, key: []const u8, value: []const u8) Error!void {
        try self.str(key);
        try self.byte(':');
        try self.str(value);
    }

    pub fn kvInt(self: *Buf, key: []const u8, value: i64) Error!void {
        try self.str(key);
        try self.byte(':');
        try self.int(value);
    }

    /// Tulis fragmen JSON mentah (mis. echo `id` yang bisa string/angka/null).
    pub fn fragment(self: *Buf, v: std.json.Value) Error!void {
        switch (v) {
            .null => try self.raw("null"),
            .bool => |b| try self.boolean(b),
            .integer => |i| try self.int(i),
            .float => |f| {
                var tmp: [48]u8 = undefined;
                const s = std.fmt.bufPrint(&tmp, "{d}", .{f}) catch unreachable;
                try self.raw(s);
            },
            .number_string => |s| try self.raw(s),
            .string => |s| try self.str(s),
            else => try self.raw("null"),
        }
    }
};

test "jsonw escape dasar" {
    var storage: [128]u8 = undefined;
    var b = Buf.init(&storage);
    try b.str("a\"b\\c\nd\x01");
    try std.testing.expectEqualStrings("\"a\\\"b\\\\c\\nd\\u0001\"", b.slice());
}

test "jsonw kv dan fragment" {
    var storage: [128]u8 = undefined;
    var b = Buf.init(&storage);
    try b.raw("{\"id\":");
    try b.fragment(.{ .string = "abc" });
    try b.byte('}');
    try std.testing.expectEqualStrings("{\"id\":\"abc\"}", b.slice());
}

test "jsonw buffer kecil menghasilkan error" {
    var storage: [4]u8 = undefined;
    var b = Buf.init(&storage);
    try std.testing.expectError(Error.BufTooSmall, b.str("terlalu panjang"));
}
