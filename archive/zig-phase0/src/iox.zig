//! IO abstraction layer for Zig 0.17 std.Io (T-0.1).
//!
//! All file/socket/clock/random access goes through here so the rest of the modules
//! do not touch std APIs that change quickly between versions. Threaded Io comes
//! from `std.process.Init.io` (runtime) or `std.testing.io` (tests).

const std = @import("std");

pub const Ctx = struct {
    io: std.Io,

    pub fn init(io: std.Io) Ctx {
        return .{ .io = io };
    }

    /// Wall-clock epoch ms (real clock, UTC).
    pub fn nowMs(self: Ctx) i64 {
        const ts = std.Io.Timestamp.now(self.io, .real);
        return @intCast(@divFloor(ts.nanoseconds, std.time.ns_per_ms));
    }

    pub fn sleepMs(self: Ctx, ms: u64) void {
        self.io.sleep(.fromMilliseconds(@intCast(ms)), .monotonic) catch {};
    }

    pub fn randomBytes(self: Ctx, buf: []u8) void {
        self.io.random(buf);
    }

    pub fn readFileAlloc(self: Ctx, alloc: std.mem.Allocator, path: []const u8, max: usize) ![]u8 {
        var f = try std.Io.Dir.cwd().openFile(self.io, path, .{});
        defer f.close(self.io);
        const st = try f.stat(self.io);
        if (st.kind == .directory) return error.IsDir;
        if (st.size > max) return error.FileTooBig;
        const buf = try alloc.alloc(u8, @intCast(st.size));
        var total: usize = 0;
        while (total < buf.len) {
            var vecs = [_][]u8{buf[total..]};
            const n = try f.readStreaming(self.io, &vecs);
            if (n == 0) break;
            total += n;
        }
        return buf[0..total];
    }

    pub fn writeFile(self: Ctx, path: []const u8, data: []const u8, perms: std.Io.File.Permissions, exclusive: bool) !void {
        var f = try std.Io.Dir.cwd().createFile(self.io, path, .{
            .truncate = true,
            .exclusive = exclusive,
            .permissions = perms,
        });
        defer f.close(self.io);
        try f.writeStreamingAll(self.io, data);
    }

    pub fn makePath(self: Ctx, path: []const u8) !void {
        var d = try std.Io.Dir.cwd().createDirPathOpen(self.io, path, .{});
        d.close(self.io);
    }

    /// File mode (lower 9 bits) if present; null if not present.
    pub fn fileMode(self: Ctx, path: []const u8) !?u32 {
        var f = try std.Io.Dir.cwd().openFile(self.io, path, .{});
        defer f.close(self.io);
        const st = try f.stat(self.io);
        if (st.kind == .directory) return null;
        return @intCast(st.permissions.toMode() & 0o777);
    }
};

/// "localhost" maps to 127.0.0.1 (loopback); everything else must be a literal IP
/// that has already passed `validHost`. DNS is not used (SSRF/rebinding denial).
pub fn ipAddress(host: []const u8, port: u16) !std.Io.net.IpAddress {
    const ip = if (std.mem.eql(u8, host, "localhost")) "127.0.0.1" else host;
    return std.Io.net.IpAddress.parse(ip, port) catch error.ListenFailed;
}

pub fn validHost(host: []const u8) bool {
    if (std.mem.eql(u8, host, "localhost")) return true;
    _ = std.Io.net.IpAddress.parse(host, 0) catch return false;
    return true;
}

pub const TcpServer = struct {
    inner: std.Io.net.Server,
    ctx: Ctx,

    pub fn bind(ctx: Ctx, host: []const u8, port_num: u16) !TcpServer {
        const addr = try ipAddress(host, port_num);
        const inner = try std.Io.net.IpAddress.listen(&addr, ctx.io, .{ .reuse_address = true });
        return .{ .inner = inner, .ctx = ctx };
    }

    /// Actual port (important for port 0 = ephemeral in tests).
    /// getsockname libc; std 0.17 does not yet expose listener address introspection.
    pub fn port(self: *const TcpServer) u16 {
        var sockaddr: [16]u8 = @splat(0);
        var len: c_uint = sockaddr.len;
        const rc = getsockname(@intCast(self.inner.socket.handle), &sockaddr, &len);
        if (rc != 0) return 0;
        const family = std.mem.readInt(u16, sockaddr[0..2], .little);
        if (family != 2) return 0; // AF_INET only (our bind is always an IPv4/IPv6 literal)
        return std.mem.readInt(u16, sockaddr[2..4], .big);
    }

    pub fn accept(self: *TcpServer) !Conn {
        const stream = try self.inner.accept(self.ctx.io);
        return .{ .stream = stream, .io = self.ctx.io };
    }

    pub fn close(self: *TcpServer) void {
        self.inner.deinit(self.ctx.io);
    }
};

pub const Conn = struct {
    stream: std.Io.net.Stream,
    io: std.Io,

    /// Read once; 0 means the connection is closed.
    pub fn read(self: *const Conn, buf: []u8) !usize {
        var vecs = [_][]u8{buf};
        return self.stream.read(self.io, &vecs);
    }

    pub fn writeAll(self: *const Conn, bytes: []const u8) !void {
        var buf: [4096]u8 = undefined;
        var w = self.stream.writer(self.io, &buf);
        try w.interface.writeAll(bytes);
        try w.interface.flush();
    }

    pub fn close(self: *const Conn) void {
        self.stream.close(self.io);
    }
};

/// Environ lookup: runtime from `std.process.Init.environ_map`,
/// tests from static pairs. Borrow-only, no allocation.
pub const EnvLookup = struct {
    map: ?*std.process.Environ.Map = null,
    pairs: ?[]const [2][]const u8 = null,

    pub fn get(self: EnvLookup, key: []const u8) ?[]const u8 {
        if (self.map) |m| return m.get(key);
        if (self.pairs) |ps| {
            for (ps) |p| {
                if (std.mem.eql(u8, p[0], key)) return p[1];
            }
        }
        return null;
    }
};

// getsockname libc (socket fd introspection; std 0.17 does not have this API yet).
extern "c" fn getsockname(fd: c_int, addr: [*]u8, len: *c_uint) c_int;

// ---------------------------------------------------------------- tests

test "validHost" {
    try std.testing.expect(validHost("127.0.0.1"));
    try std.testing.expect(validHost("localhost"));
    try std.testing.expect(validHost("::1"));
    try std.testing.expect(!validHost("example.com"));
    try std.testing.expect(!validHost(""));
}

test "EnvLookup pairs" {
    const pairs = [_][2][]const u8{
        .{ "A", "1" },
        .{ "B", "2" },
    };
    const env = EnvLookup{ .pairs = &pairs };
    try std.testing.expectEqualStrings("1", env.get("A").?);
    try std.testing.expectEqualStrings("2", env.get("B").?);
    try std.testing.expect(env.get("C") == null);
}

test "ctx nowMs + random" {
    const ctx = Ctx.init(std.testing.io);
    const t1 = ctx.nowMs();
    try std.testing.expect(t1 > 1_700_000_000_000); // after 2023
    var buf: [8]u8 = undefined;
    ctx.randomBytes(&buf);
}

test "file write/read/mode" {
    const ctx = Ctx.init(std.testing.io);
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();

    const path = try std.fmt.allocPrint(std.testing.allocator, ".zig-cache/tmp/{s}/f.txt", .{tmp.sub_path});
    defer std.testing.allocator.free(path);

    try ctx.writeFile(path, "hello", .fromMode(0o600), false);
    const data = try ctx.readFileAlloc(std.testing.allocator, path, 1024);
    defer std.testing.allocator.free(data);
    try std.testing.expectEqualStrings("hello", data);

    const mode = (try ctx.fileMode(path)).?;
    try std.testing.expectEqual(@as(u32, 0o600), mode);

    // exclusive create rejects a file that already exists
    try std.testing.expectError(error.PathAlreadyExists, ctx.writeFile(path, "x", .fromMode(0o600), true));
}

test "tcp bind port 0 → actual port is readable" {
    const ctx = Ctx.init(std.testing.io);
    var srv = try TcpServer.bind(ctx, "127.0.0.1", 0);
    defer srv.close();
    try std.testing.expect(srv.port() > 0);
}
