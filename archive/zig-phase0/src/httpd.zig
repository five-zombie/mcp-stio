//! Minimal HTTP/1.1 server (T-0.4/T-0.5) on top of std.Io (Zig 0.17).
//!
//! Intentionally does not use std.http: Phase 0 needs are small (request line +
//! headers + bounded body) and full control matters more. Rules from
//! mcp-protocol.md: body limit, headers validated, errors always explicit.

const std = @import("std");
const logmod = @import("log.zig");
const errors = @import("errors.zig");
const iox = @import("iox.zig");

pub const MAX_HEADERS: usize = 64;
pub const MAX_HEADER_BYTES: usize = 32 * 1024;
const RECV_TIMEOUT_SECS: i64 = 30;

pub const Header = struct {
    name: []const u8,
    value: []const u8,
};

pub const Request = struct {
    method: []const u8,
    target: []const u8,
    path: []const u8, // target without query string
    headers: []const Header,
    body: []const u8,

    pub fn header(self: *const Request, name: []const u8) ?[]const u8 {
        for (self.headers) |h| {
            if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
        }
        return null;
    }
};

pub const ExtraHeader = struct {
    name: []const u8,
    value: []const u8,
};

pub const Response = struct {
    status: u16 = 200,
    content_type: []const u8 = "application/json",
    body: []const u8 = "",
    extra_headers: []const ExtraHeader = &.{},
};

pub const Handler = *const fn (ctx: *anyopaque, arena: std.mem.Allocator, req: *const Request) anyerror!Response;

pub const Server = struct {
    tcp: iox.TcpServer,
    handler: Handler,
    ctx: *anyopaque,
    max_body: usize,
    logger: *logmod.Logger,

    /// Bind; port 0 = ephemeral (used by tests).
    pub fn bind(
        ctx: iox.Ctx,
        host: []const u8,
        port: u16,
        handler: Handler,
        handler_ctx: *anyopaque,
        max_body: usize,
        logger: *logmod.Logger,
    ) !Server {
        const tcp = try iox.TcpServer.bind(ctx, host, port);
        return .{
            .tcp = tcp,
            .handler = handler,
            .ctx = handler_ctx,
            .max_body = max_body,
            .logger = logger,
        };
    }

    pub fn actualPort(self: *const Server) u16 {
        return self.tcp.port();
    }

    pub fn io(self: *const Server) std.Io {
        return self.tcp.ctx.io;
    }

    /// Accept loop; one thread per connection. Never returns.
    pub fn serve(self: *Server) noreturn {
        while (true) {
            const conn = self.tcp.accept() catch |e| {
                self.logger.err("accept failed", &.{logmod.field("error", @errorName(e))});
                self.tcp.ctx.sleepMs(50);
                continue;
            };
            const t = std.Thread.spawn(.{}, connWorker, .{ self, conn }) catch {
                conn.close();
                continue;
            };
            t.detach();
        }
    }

    fn connWorker(self: *Server, conn: iox.Conn) void {
        defer conn.close();

        // Recv timeout so the thread does not hang forever (posix still around).
        const tv = std.posix.timeval{ .sec = RECV_TIMEOUT_SECS, .usec = 0 };
        std.posix.setsockopt(conn.stream.socket.handle, std.posix.SOL.SOCKET, std.posix.SO.RCVTIMEO, std.mem.asBytes(&tv)) catch {};

        self.handleConn(conn) catch |e| {
            switch (e) {
                error.HttpPayloadTooLarge => self.respondSimple(conn, 413, "payload too large"),
                error.HttpBadRequest => self.respondSimple(conn, 400, "bad request"),
                error.ConnectionResetByPeer, error.ConnectionTimedOut => {},
                else => self.logger.err("conn failed", &.{logmod.field("error", @errorName(e))}),
            }
        };
    }

    fn handleConn(self: *Server, conn: iox.Conn) !void {
        var request_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer request_arena.deinit();

        var parsed = try readRequest(conn.io, conn.stream, request_arena.allocator(), self.max_body);
        defer parsed.arena.deinit();

        var response_arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
        defer response_arena.deinit();

        const res = self.handler(self.ctx, response_arena.allocator(), &parsed.req) catch |e| {
            self.logger.err("handler failed", &.{
                logmod.field("error", @errorName(e)),
                logmod.field("code", errors.code(e)),
                logmod.field("path", parsed.req.path),
            });
            const res500 = Response{
                .status = 500,
                .body = "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"internal error\"}}",
            };
            writeResponse(conn.io, conn.stream, &res500);
            return;
        };
        writeResponse(conn.io, conn.stream, &res);
    }

    fn respondSimple(self: *Server, conn: iox.Conn, status: u16, detail: []const u8) void {
        _ = self;
        var body_buf: [128]u8 = undefined;
        const body = std.fmt.bufPrint(&body_buf, "{{\"error\":\"{s}\"}}", .{detail}) catch "{\"error\":\"x\"}";
        const res = Response{ .status = status, .body = body };
        writeResponse(conn.io, conn.stream, &res);
    }
};

pub const ParsedRequest = struct {
    req: Request,
    arena: std.heap.ArenaAllocator,
};

/// Read + parse one HTTP request. All request bytes are owned by the arena.
pub fn readRequest(io: std.Io, stream: std.Io.net.Stream, parent: std.mem.Allocator, max_body: usize) !ParsedRequest {
    var arena_state = std.heap.ArenaAllocator.init(parent);
    errdefer arena_state.deinit();
    const arena = arena_state.allocator();

    var head_buf: [MAX_HEADER_BYTES]u8 = undefined;
    var head_len: usize = 0;
    var tail_start: usize = 0;
    var terminator: ?usize = null;

    var chunk: [4096]u8 = undefined;
    while (terminator == null) {
        if (head_len >= head_buf.len) return error.HttpBadRequest;
        var vecs = [_][]u8{chunk[0..]};
        const n = stream.read(io, &vecs) catch return error.HttpBadRequest;
        if (n == 0) return error.HttpBadRequest;

        if (head_len + n > head_buf.len) return error.HttpBadRequest;
        @memcpy(head_buf[head_len..][0..n], chunk[0..n]);
        const prev = head_len;
        head_len += n;

        // find \r\n\r\n (start 3 bytes before the new area so it is not missed)
        const search_start = if (prev >= 3) prev - 3 else 0;
        if (std.mem.indexOf(u8, head_buf[search_start..head_len], "\r\n\r\n")) |idx| {
            terminator = search_start + idx;
        }
    }

    const t = terminator.?;
    tail_start = t + 4;

    const head = head_buf[0..t];
    var lines = std.mem.splitSequence(u8, head, "\r\n");
    const request_line = lines.next() orelse return error.HttpBadRequest;

    var line_parts = std.mem.splitScalar(u8, request_line, ' ');
    const method = line_parts.next() orelse return error.HttpBadRequest;
    const target = line_parts.next() orelse return error.HttpBadRequest;
    const version = line_parts.next() orelse return error.HttpBadRequest;
    if (!std.mem.startsWith(u8, version, "HTTP/1.")) return error.HttpBadRequest;

    var headers_buf: [MAX_HEADERS]Header = undefined;
    var header_count: usize = 0;
    while (lines.next()) |line| {
        if (line.len == 0) continue;
        if (header_count >= MAX_HEADERS) return error.HttpBadRequest;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.HttpBadRequest;
        const name = std.mem.trim(u8, line[0..colon], " \t");
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        headers_buf[header_count] = .{ .name = name, .value = value };
        header_count += 1;
    }

    // Re-slice headers into an arena copy (head_buf is this function's stack buffer).
    const head_copy = try arena.dupe(u8, head);
    const req_headers = try arena.alloc(Header, header_count);
    for (headers_buf[0..header_count], 0..) |h, i| {
        const name_off = @intFromPtr(h.name.ptr) - @intFromPtr(head.ptr);
        const val_off = @intFromPtr(h.value.ptr) - @intFromPtr(head.ptr);
        req_headers[i] = .{
            .name = head_copy[name_off..][0..h.name.len],
            .value = head_copy[val_off..][0..h.value.len],
        };
    }

    // content-length
    var body = try arena.alloc(u8, 0);
    for (req_headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "content-length")) {
            const content_len = std.fmt.parseInt(usize, h.value, 10) catch return error.HttpBadRequest;
            if (content_len > max_body) return error.HttpPayloadTooLarge;
            body = try arena.alloc(u8, content_len);
            const from_tail = @min(content_len, head_len - tail_start);
            @memcpy(body[0..from_tail], head_buf[tail_start..][0..from_tail]);
            var off = from_tail;
            while (off < content_len) {
                var vecs = [_][]u8{body[off..]};
                const n = stream.read(io, &vecs) catch return error.HttpBadRequest;
                if (n == 0) return error.HttpBadRequest;
                off += n;
            }
            break;
        }
    }

    const path = if (std.mem.indexOfScalar(u8, target, '?')) |q| target[0..q] else target;

    const req = Request{
        .method = try arena.dupe(u8, method),
        .target = try arena.dupe(u8, target),
        .path = try arena.dupe(u8, path),
        .headers = req_headers,
        .body = body,
    };
    return .{ .req = req, .arena = arena_state };
}

pub fn statusText(status: u16) []const u8 {
    return switch (status) {
        200 => "OK",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        else => "OK",
    };
}

pub fn writeResponse(io: std.Io, stream: std.Io.net.Stream, res: *const Response) void {
    var head_buf: [1024]u8 = undefined;
    var b: usize = 0;

    const head = std.fmt.bufPrint(&head_buf, "HTTP/1.1 {d} {s}\r\nContent-Type: {s}\r\nContent-Length: {d}\r\nConnection: close\r\n", .{
        res.status, statusText(res.status), res.content_type, res.body.len,
    }) catch return;
    b = head.len;

    for (res.extra_headers) |h| {
        const line = std.fmt.bufPrint(head_buf[b..], "{s}: {s}\r\n", .{ h.name, h.value }) catch return;
        b += line.len;
    }
    const sep = std.fmt.bufPrint(head_buf[b..], "\r\n", .{}) catch return;
    b += sep.len;

    writeStream(io, stream, head_buf[0..b]) catch return;
    if (res.body.len > 0) writeStream(io, stream, res.body) catch return;
}

fn writeStream(io: std.Io, stream: std.Io.net.Stream, bytes: []const u8) !void {
    var buf: [4096]u8 = undefined;
    var w = stream.writer(io, &buf);
    try w.interface.writeAll(bytes);
    try w.interface.flush();
}

// ---------------------------------------------------------------- tests

extern "c" fn socketpair(domain: c_int, tp: c_int, protocol: c_int, fds: *[2]c_int) c_int;
const AF_UNIX: c_int = 1;
const SOCK_STREAM_C: c_int = 1;

const TestPair = struct {
    a_fd: c_int,
    b_fd: c_int,

    fn make() !TestPair {
        var fds: [2]c_int = undefined;
        if (socketpair(AF_UNIX, SOCK_STREAM_C, 0, &fds) != 0) return error.SocketPairFailed;
        return .{ .a_fd = fds[0], .b_fd = fds[1] };
    }

    /// Stream for fd; address unused (never read in this path).
    fn streamOf(fd: c_int) std.Io.net.Stream {
        return .{ .socket = .{ .handle = fd, .address = undefined } };
    }
};

test "parse simple request with body" {
    const io = std.testing.io;
    const pair = try TestPair.make();
    defer {
        _ = socketpair_close(pair.a_fd);
        _ = socketpair_close(pair.b_fd);
    }

    var conn = iox.Conn{ .stream = TestPair.streamOf(pair.a_fd), .io = io };
    try conn.writeAll("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nMcp-Session-Id: abc123\r\nContent-Length: 7\r\n\r\n{\"x\":1}");
    socketpair_shutdown_write(pair.a_fd);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();

    var parsed = try readRequest(io, TestPair.streamOf(pair.b_fd), arena.allocator(), 1024 * 1024);
    defer parsed.arena.deinit();
    const req = &parsed.req;

    try std.testing.expectEqualStrings("POST", req.method);
    try std.testing.expectEqualStrings("/mcp", req.path);
    try std.testing.expectEqualStrings("{\"x\":1}", req.body);
    try std.testing.expectEqualStrings("abc123", req.header("Mcp-Session-Id").?);
    try std.testing.expectEqualStrings("application/json", req.header("content-TYPE").?); // case-insensitive
    try std.testing.expect(req.header("Missing") == null);
}

test "parse request without body and path without query" {
    const io = std.testing.io;
    const pair = try TestPair.make();
    defer {
        _ = socketpair_close(pair.a_fd);
        _ = socketpair_close(pair.b_fd);
    }

    var conn = iox.Conn{ .stream = TestPair.streamOf(pair.a_fd), .io = io };
    try conn.writeAll("GET /healthz?probe=1 HTTP/1.1\r\nHost: x\r\n\r\n");
    socketpair_shutdown_write(pair.a_fd);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var parsed = try readRequest(io, TestPair.streamOf(pair.b_fd), arena.allocator(), 1024 * 1024);
    defer parsed.arena.deinit();

    try std.testing.expectEqualStrings("GET", parsed.req.method);
    try std.testing.expectEqualStrings("/healthz", parsed.req.path);
    try std.testing.expectEqual(@as(usize, 0), parsed.req.body.len);
}

test "content-length over limit is rejected" {
    const io = std.testing.io;
    const pair = try TestPair.make();
    defer {
        _ = socketpair_close(pair.a_fd);
        _ = socketpair_close(pair.b_fd);
    }

    var conn = iox.Conn{ .stream = TestPair.streamOf(pair.a_fd), .io = io };
    try conn.writeAll("POST /mcp HTTP/1.1\r\nContent-Length: 999999\r\n\r\n");
    socketpair_shutdown_write(pair.a_fd);

    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    try std.testing.expectError(error.HttpPayloadTooLarge, readRequest(io, TestPair.streamOf(pair.b_fd), arena.allocator(), 1024));
}

test "writeResponse format" {
    const io = std.testing.io;
    const pair = try TestPair.make();
    defer {
        _ = socketpair_close(pair.a_fd);
        _ = socketpair_close(pair.b_fd);
    }

    const res = Response{
        .status = 202,
        .body = "{}",
        .extra_headers = &.{.{ .name = "Mcp-Session-Id", .value = "sess-1" }},
    };
    writeResponse(io, TestPair.streamOf(pair.a_fd), &res);
    socketpair_shutdown_write(pair.a_fd);

    var conn = iox.Conn{ .stream = TestPair.streamOf(pair.b_fd), .io = io };
    var buf: [256]u8 = undefined;
    var off: usize = 0;
    while (off < buf.len) {
        const n = try conn.read(buf[off..]);
        if (n == 0) break;
        off += n;
        if (std.mem.indexOf(u8, buf[0..off], "{}") != null) break;
    }
    const text = buf[0..off];
    try std.testing.expect(std.mem.startsWith(u8, text, "HTTP/1.1 202 Accepted\r\n"));
    try std.testing.expect(std.mem.indexOf(u8, text, "Mcp-Session-Id: sess-1\r\n") != null);
    try std.testing.expect(std.mem.indexOf(u8, text, "Content-Length: 2\r\n") != null);
    try std.testing.expect(std.mem.endsWith(u8, text, "\r\n\r\n{}"));
}

extern "c" fn close(fd: c_int) c_int;
extern "c" fn shutdown(fd: c_int, how: c_int) c_int;

fn socketpair_close(fd: c_int) c_int {
    return close(fd);
}

fn socketpair_shutdown_write(fd: c_int) void {
    _ = shutdown(fd, 1); // SHUT_WR
}
