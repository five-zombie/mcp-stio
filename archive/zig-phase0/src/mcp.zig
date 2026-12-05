//! MCP handshake + session lifecycle (T-0.4) per docs/mcp-protocol.md:
//! - HTTP streamable JSON; `initialize` creates a session, `Mcp-Session-Id` header.
//! - Target protocol version: 2025-06-18.
//! - Requests without a valid session are rejected (404); other methods not yet present → -32601.
//! - All failures return a JSON-RPC error, never silently.

const std = @import("std");
const jsonw = @import("jsonw.zig");
const httpd = @import("httpd.zig");
const errors = @import("errors.zig");
const iox = @import("iox.zig");

pub const PROTOCOL_VERSION: []const u8 = "2025-06-18";
pub const SERVER_NAME: []const u8 = "mcp-studio";

/// In-memory session (queue/session is in-memory state); lost on restart —
/// MCP sessions are reconciled when the client reconnects (F1+).
pub const Sessions = struct {
    const Map = std.StringHashMapUnmanaged(i64); // id (owned) → last_seen_ms

    ctx: iox.Ctx,
    mutex: std.Io.Mutex = std.Io.Mutex.init,
    map: Map = .empty,
    alloc: std.mem.Allocator,
    ttl_ms: i64 = 1000 * 60 * 30,

    pub fn init(alloc: std.mem.Allocator, ctx: iox.Ctx) Sessions {
        return .{ .alloc = alloc, .ctx = ctx };
    }

    pub fn create(self: *Sessions, now_ms: i64) ![]u8 {
        var bytes: [16]u8 = undefined;
        self.ctx.randomBytes(&bytes);
        var hex: [32]u8 = undefined;
        const h = std.fmt.bytesToHex(bytes, .lower);
        @memcpy(&hex, &h);

        self.mutex.lockUncancelable(self.ctx.io);
        defer self.mutex.unlock(self.ctx.io);
        const owned = try self.alloc.dupe(u8, &hex);
        try self.map.put(self.alloc, owned, now_ms);
        return owned;
    }

    pub fn touch(self: *Sessions, id: []const u8, now_ms: i64) bool {
        self.mutex.lockUncancelable(self.ctx.io);
        defer self.mutex.unlock(self.ctx.io);
        if (self.map.get(id)) |seen| {
            if (now_ms - seen > self.ttl_ms) {
                _ = self.map.remove(id);
                return false;
            }
            self.map.put(self.alloc, id, now_ms) catch {};
            return true;
        }
        return false;
    }

    pub fn count(self: *Sessions) usize {
        self.mutex.lockUncancelable(self.ctx.io);
        defer self.mutex.unlock(self.ctx.io);
        return self.map.count();
    }
};

pub const HandleResult = struct {
    status: u16,
    body: []const u8 = "",
    session_id: ?[]const u8 = null,
    content_type: []const u8 = "application/json",
};

pub const ServerCtx = struct {
    ctx: iox.Ctx,
    sessions: *Sessions,
    server_version: []const u8,
    now_ms: i64,
};

/// Entry point handler for httpd; routes POST /mcp.
pub fn route(ctx: *anyopaque, arena: std.mem.Allocator, req: *const httpd.Request) anyerror!httpd.Response {
    const self: *ServerCtx = @ptrCast(@alignCast(ctx));

    var hr: HandleResult = undefined;
    if (!std.mem.eql(u8, req.path, "/mcp")) {
        hr = try jsonError(arena, 404, null, -32601, "not found", "");
    } else if (!std.mem.eql(u8, req.method, "POST")) {
        hr = try jsonError(arena, 405, null, -32600, "method must be POST (streamable HTTP)", "");
    } else {
        hr = try handle(self, arena, req);
    }
    return toResponse(hr, arena);
}

/// Convert HandleResult → httpd.Response, inserting the session header if present.
pub fn toResponse(hr: HandleResult, arena: std.mem.Allocator) !httpd.Response {
    var res = httpd.Response{
        .status = hr.status,
        .body = hr.body,
        .content_type = hr.content_type,
    };
    if (hr.session_id) |sid| {
        const extras = try arena.alloc(httpd.ExtraHeader, 1);
        extras[0] = .{ .name = "Mcp-Session-Id", .value = sid };
        res.extra_headers = extras;
    }
    return res;
}

/// Handle one JSON-RPC request; never errors — all failures become status+body.
pub fn handle(self: *ServerCtx, arena: std.mem.Allocator, req: *const httpd.Request) anyerror!HandleResult {
    // Content-Type must be JSON for requests with a body.
    if (req.header("content-type")) |ct| {
        if (!std.mem.startsWith(u8, ct, "application/json")) {
            return jsonError(arena, 415, null, -32600, "content-type must be application/json", "");
        }
    }

    const parsed = std.json.parseFromSlice(std.json.Value, arena, req.body, .{}) catch {
        return jsonError(arena, 400, null, -32700, "parse error", "");
    };
    const root = parsed.value;
    if (root != .object) {
        return jsonError(arena, 400, null, -32600, "invalid request: not an object", "");
    }
    const obj = root.object;

    const method = if (obj.get("method")) |v| switch (v) {
        .string => |s| s,
        else => return jsonError(arena, 400, null, -32600, "invalid request: method is not a string", ""),
    } else {
        return jsonError(arena, 400, null, -32600, "invalid request: method field missing", "");
    };

    const is_notification = obj.get("id") == null;
    const req_id: ?std.json.Value = obj.get("id");

    // initialize: creates a session; no session header required.
    if (std.mem.eql(u8, method, "initialize")) {
        if (is_notification) {
            return jsonError(arena, 400, null, -32600, "initialize must have an id", "");
        }
        // params.protocolVersion is noted (simple negotiation: reply with the server version).
        const session = self.sessions.create(self.now_ms) catch {
            return jsonError(arena, 500, req_id, -32603, "internal error", "");
        };
        return .{
            .status = 200,
            .body = try initializeResult(arena, self.server_version, req_id.?),
            .session_id = session,
        };
    }

    // notification without a session (e.g. notifications/initialized) → 202 empty.
    if (is_notification) {
        if (std.mem.eql(u8, method, "notifications/initialized")) {
            return .{ .status = 202 };
        }
        return .{ .status = 202 };
    }

    // Non-initialize requests must carry a valid session.
    const session_header = req.header("Mcp-Session-Id") orelse {
        return jsonError(arena, 404, req_id, -32001, "session not found: send initialize first", "");
    };
    if (!self.sessions.touch(session_header, self.now_ms)) {
        return jsonError(arena, 404, req_id, -32001, "session invalid or expired", "");
    }

    // Phase 0: only ping is answered; other methods are method-not-found (tools start in F1).
    if (std.mem.eql(u8, method, "ping")) {
        var buf: [256]u8 = undefined;
        var b = jsonw.Buf.init(&buf);
        b.raw("{\"jsonrpc\":\"2.0\",\"id\":") catch return jsonBufTooSmall(arena, req_id);
        b.fragment(req_id.?) catch return jsonBufTooSmall(arena, req_id);
        b.raw(",\"result\":{}}") catch return jsonBufTooSmall(arena, req_id);
        return .{ .status = 200, .body = try arena.dupe(u8, b.slice()) };
    }

    return jsonError(arena, 200, req_id, -32601, "method not found (tool registry starts in Phase 1)", "");
}

fn initializeResult(arena: std.mem.Allocator, server_version: []const u8, req_id: std.json.Value) ![]const u8 {
    var buf: [1024]u8 = undefined;
    var b = jsonw.Buf.init(&buf);
    b.raw("{\"jsonrpc\":\"2.0\",\"id\":") catch return error.JsonBufTooSmall;
    b.fragment(req_id) catch return error.JsonBufTooSmall;
    b.raw(",\"result\":{\"protocolVersion\":") catch return error.JsonBufTooSmall;
    b.str(PROTOCOL_VERSION) catch return error.JsonBufTooSmall;
    b.raw(",\"capabilities\":{}}") catch return error.JsonBufTooSmall;
    b.raw(",\"serverInfo\":{\"name\":") catch return error.JsonBufTooSmall;
    b.str(SERVER_NAME) catch return error.JsonBufTooSmall;
    b.raw(",\"version\":") catch return error.JsonBufTooSmall;
    b.str(server_version) catch return error.JsonBufTooSmall;
    b.raw("}}}") catch return error.JsonBufTooSmall;
    return arena.dupe(u8, b.slice());
}

fn jsonError(arena: std.mem.Allocator, status: u16, req_id: ?std.json.Value, code: i32, message: []const u8, data_json: []const u8) !HandleResult {
    var buf: [1024]u8 = undefined;
    var b = jsonw.Buf.init(&buf);
    b.raw("{\"jsonrpc\":\"2.0\",\"id\":") catch return error.JsonBufTooSmall;
    if (req_id) |id| {
        b.fragment(id) catch return error.JsonBufTooSmall;
    } else {
        b.raw("null") catch return error.JsonBufTooSmall;
    }
    b.raw(",\"error\":{\"code\":") catch return error.JsonBufTooSmall;
    b.int(code) catch return error.JsonBufTooSmall;
    b.raw(",\"message\":") catch return error.JsonBufTooSmall;
    b.str(message) catch return error.JsonBufTooSmall;
    if (data_json.len > 0) {
        b.raw(",\"data\":") catch return error.JsonBufTooSmall;
        b.raw(data_json) catch return error.JsonBufTooSmall;
    }
    b.raw("}}") catch return error.JsonBufTooSmall;
    return .{ .status = status, .body = try arena.dupe(u8, b.slice()) };
}

fn jsonBufTooSmall(arena: std.mem.Allocator, req_id: ?std.json.Value) !HandleResult {
    return jsonError(arena, 500, req_id, -32603, "internal error", "");
}

// ---------------------------------------------------------------- tests

fn testCtx() iox.Ctx {
    return iox.Ctx.init(std.testing.io);
}

test "initialize creates session + header" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    var sessions = Sessions.init(alloc, iox.Ctx.init(std.testing.io));
    var ctx = ServerCtx{ .ctx = testCtx(), .sessions = &sessions, .server_version = "0.1.0", .now_ms = 1796371200000 };

    const req = httpd.Request{
        .method = "POST",
        .target = "/mcp",
        .path = "/mcp",
        .headers = &.{.{ .name = "Content-Type", .value = "application/json" }},
        .body = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":\"2025-06-18\"}}",
    };
    const res = try handle(&ctx, alloc, &req);

    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expect(res.session_id != null);
    try std.testing.expectEqual(@as(usize, 32), res.session_id.?.len);
    try std.testing.expect(std.mem.indexOf(u8, res.body, "\"protocolVersion\":\"2025-06-18\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, res.body, "\"id\":1") != null);
    try std.testing.expect(std.mem.indexOf(u8, res.body, "\"name\":\"mcp-studio\"") != null);
    try std.testing.expectEqual(@as(usize, 1), sessions.count());
}

test "request without session is rejected 404" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    var sessions = Sessions.init(alloc, iox.Ctx.init(std.testing.io));
    var ctx = ServerCtx{ .ctx = testCtx(), .sessions = &sessions, .server_version = "0.1.0", .now_ms = 0 };

    const req = httpd.Request{
        .method = "POST",
        .target = "/mcp",
        .path = "/mcp",
        .headers = &.{},
        .body = "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}",
    };
    const res = try handle(&ctx, alloc, &req);
    try std.testing.expectEqual(@as(u16, 404), res.status);
    try std.testing.expect(std.mem.indexOf(u8, res.body, "-32001") != null);
}

test "ping with valid session is answered" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    var sessions = Sessions.init(alloc, iox.Ctx.init(std.testing.io));
    const sid = try sessions.create(1000);
    var ctx = ServerCtx{ .ctx = testCtx(), .sessions = &sessions, .server_version = "0.1.0", .now_ms = 2000 };

    const req = httpd.Request{
        .method = "POST",
        .target = "/mcp",
        .path = "/mcp",
        .headers = &.{.{ .name = "Mcp-Session-Id", .value = sid }},
        .body = "{\"jsonrpc\":\"2.0\",\"id\":\"abc\",\"method\":\"ping\"}",
    };
    const res = try handle(&ctx, alloc, &req);
    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expectEqualStrings("{\"jsonrpc\":\"2.0\",\"id\":\"abc\",\"result\":{}}", res.body);
}

test "expired session is rejected" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    var sessions = Sessions.init(alloc, iox.Ctx.init(std.testing.io));
    sessions.ttl_ms = 100;
    const sid = try sessions.create(1000);
    var ctx = ServerCtx{ .ctx = testCtx(), .sessions = &sessions, .server_version = "0.1.0", .now_ms = 2000 };

    const req = httpd.Request{
        .method = "POST",
        .target = "/mcp",
        .path = "/mcp",
        .headers = &.{.{ .name = "Mcp-Session-Id", .value = sid }},
        .body = "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"ping\"}",
    };
    const res = try handle(&ctx, alloc, &req);
    try std.testing.expectEqual(@as(u16, 404), res.status);
}

test "notification initialized → 202 with no body" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    var sessions = Sessions.init(alloc, iox.Ctx.init(std.testing.io));
    var ctx = ServerCtx{ .ctx = testCtx(), .sessions = &sessions, .server_version = "0.1.0", .now_ms = 0 };

    const req = httpd.Request{
        .method = "POST",
        .target = "/mcp",
        .path = "/mcp",
        .headers = &.{},
        .body = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}",
    };
    const res = try handle(&ctx, alloc, &req);
    try std.testing.expectEqual(@as(u16, 202), res.status);
}

test "unknown method → -32601 with status 200" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    var sessions = Sessions.init(alloc, iox.Ctx.init(std.testing.io));
    const sid = try sessions.create(0);
    var ctx = ServerCtx{ .ctx = testCtx(), .sessions = &sessions, .server_version = "0.1.0", .now_ms = 1 };

    const req = httpd.Request{
        .method = "POST",
        .target = "/mcp",
        .path = "/mcp",
        .headers = &.{.{ .name = "Mcp-Session-Id", .value = sid }},
        .body = "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/list\"}",
    };
    const res = try handle(&ctx, alloc, &req);
    try std.testing.expectEqual(@as(u16, 200), res.status);
    try std.testing.expect(std.mem.indexOf(u8, res.body, "-32601") != null);
}

test "broken JSON → -32700" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    var sessions = Sessions.init(alloc, iox.Ctx.init(std.testing.io));
    var ctx = ServerCtx{ .ctx = testCtx(), .sessions = &sessions, .server_version = "0.1.0", .now_ms = 0 };

    const req = httpd.Request{
        .method = "POST",
        .target = "/mcp",
        .path = "/mcp",
        .headers = &.{},
        .body = "{not-json",
    };
    const res = try handle(&ctx, alloc, &req);
    try std.testing.expectEqual(@as(u16, 400), res.status);
    try std.testing.expect(std.mem.indexOf(u8, res.body, "-32700") != null);
}

test "wrong content-type → 415" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    var sessions = Sessions.init(alloc, iox.Ctx.init(std.testing.io));
    var ctx = ServerCtx{ .ctx = testCtx(), .sessions = &sessions, .server_version = "0.1.0", .now_ms = 0 };

    const req = httpd.Request{
        .method = "POST",
        .target = "/mcp",
        .path = "/mcp",
        .headers = &.{.{ .name = "Content-Type", .value = "text/plain" }},
        .body = "{}",
    };
    const res = try handle(&ctx, alloc, &req);
    try std.testing.expectEqual(@as(u16, 415), res.status);
}

test "route GET /mcp → 405, other path → 404" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    var sessions = Sessions.init(alloc, iox.Ctx.init(std.testing.io));
    var ctx = ServerCtx{ .ctx = testCtx(), .sessions = &sessions, .server_version = "0.1.0", .now_ms = 0 };

    const get_req = httpd.Request{ .method = "GET", .target = "/mcp", .path = "/mcp", .headers = &.{}, .body = "" };
    const r1 = try route(&ctx, alloc, &get_req);
    try std.testing.expectEqual(@as(u16, 405), r1.status);

    const other = httpd.Request{ .method = "POST", .target = "/healthz", .path = "/healthz", .headers = &.{}, .body = "" };
    const r2 = try route(&ctx, alloc, &other);
    try std.testing.expectEqual(@as(u16, 404), r2.status);
}
