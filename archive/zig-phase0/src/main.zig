//! Phase 0 entry point (T-0.1..T-0.6):
//!   1. load config (default → file → env → CLI) + validation
//!   2. structured logging
//!   3. SQLite: open WAL + migration runner + pre-migration backup
//!   4. secret service: master key (env → file 0600 → create)
//!   5. control plane :8787 with GET /healthz (no auth)
//!   6. MCP listener :9845 with POST /mcp initialize (JSON-RPC 2.0)
//!
//! Phase 0 DoD: binary starts, answers initialize, rejects invalid config,
//! migration runs with backup.

const std = @import("std");
const config = @import("config.zig");
const errors = @import("errors.zig");
const jsonw = @import("jsonw.zig");
const logmod = @import("log.zig");
const httpd = @import("httpd.zig");
const mcp = @import("mcp.zig");
const dbmod = @import("db.zig");
const secrets = @import("secrets.zig");
const iox = @import("iox.zig");

pub const VERSION: []const u8 = "0.1.0";

const ControlCtx = struct {
    logger: *logmod.Logger,
    started_at_ms: i64,
};

fn controlRoute(ctx: *anyopaque, arena: std.mem.Allocator, req: *const httpd.Request) anyerror!httpd.Response {
    const self: *ControlCtx = @ptrCast(@alignCast(ctx));

    if (std.mem.eql(u8, req.method, "GET") and std.mem.eql(u8, req.path, "/healthz")) {
        var buf: [256]u8 = undefined;
        var b = jsonw.Buf.init(&buf);
        b.raw("{\"status\":\"ok\",\"version\":") catch return error.JsonBufTooSmall;
        b.str(VERSION) catch return error.JsonBufTooSmall;
        b.raw(",\"uptime_ms\":") catch return error.JsonBufTooSmall;
        b.int(self.logger.ctx.nowMs() - self.started_at_ms) catch return error.JsonBufTooSmall;
        b.raw("}") catch return error.JsonBufTooSmall;
        return .{ .status = 200, .body = try arena.dupe(u8, b.slice()) };
    }

    var buf: [128]u8 = undefined;
    var b = jsonw.Buf.init(&buf);
    b.raw("{\"error\":{\"code\":\"not_found\",\"message\":\"endpoint not available in Phase 0\"}}") catch return error.JsonBufTooSmall;
    return .{ .status = 404, .body = try arena.dupe(u8, b.slice()) };
}

const McpCtx = struct {
    inner: mcp.ServerCtx,
};

fn mcpRoute(ctx: *anyopaque, arena: std.mem.Allocator, req: *const httpd.Request) anyerror!httpd.Response {
    const self: *McpCtx = @ptrCast(@alignCast(ctx));
    // now_ms is refreshed per request so the session TTL advances.
    self.inner.now_ms = self.inner.ctx.nowMs();
    return mcp.route(ctx, arena, req);
}

pub fn main(init: std.process.Init) !void {
    const alloc = init.arena.allocator();
    const ctx = iox.Ctx.init(init.io);
    const env = iox.EnvLookup{ .map = init.environ_map };

    // argv (bounded; small CLI)
    var args_buf: [64][]const u8 = undefined;
    var args_len: usize = 0;
    {
        var it = std.process.Args.Iterator.init(init.minimal.args);
        while (it.next()) |a| {
            if (args_len == args_buf.len) break;
            args_buf[args_len] = a;
            args_len += 1;
        }
    }
    const args = args_buf[0..args_len];

    // --help
    for (args) |a| {
        if (std.mem.eql(u8, a, "-h") or std.mem.eql(u8, a, "--help")) {
            var buf: [1024]u8 = undefined;
            std.Io.File.stdout().writeStreamingAll(ctx.io, config.usage(&buf)) catch {};
            return;
        }
    }

    var diag = config.Diag{};
    const cfg = config.load(ctx, alloc, args, env, &diag) catch |e| {
        var err_buf: [256]u8 = undefined;
        const msg = std.fmt.bufPrint(&err_buf, "mcp-studio: {s}: {s}\n", .{ errors.describe(e), diag.msg() }) catch "mcp-studio: invalid config\n";
        std.Io.File.stderr().writeStreamingAll(ctx.io, msg) catch {};
        std.process.exit(2);
    };

    var logger = logmod.Logger.init(ctx, cfg.log_level);
    const started_at = ctx.nowMs();

    // data dirs
    const data_dir = cfg.resolveDataDir(alloc, env) catch |e| {
        logger.err("could not resolve data_dir", &.{logmod.field("error", @errorName(e))});
        std.process.exit(2);
    };
    const backups_dir = std.fmt.allocPrint(alloc, "{s}/backups", .{data_dir}) catch unreachable;
    ctx.makePath(data_dir) catch |e| {
        logger.err("failed to create data_dir", &.{ logmod.field("path", data_dir), logmod.field("error", @errorName(e)) });
        std.process.exit(2);
    };
    ctx.makePath(backups_dir) catch |e| {
        logger.err("failed to create backups dir", &.{logmod.field("error", @errorName(e))});
        std.process.exit(2);
    };

    // sqlite + migrations
    const db_path = std.fmt.allocPrint(alloc, "{s}/mcp-studio.db", .{data_dir}) catch unreachable;
    var db = dbmod.Db.open(ctx.io, db_path) catch |e| {
        logger.err("failed to open SQLite", &.{ logmod.field("code", errors.code(e)), logmod.field("path", db_path) });
        std.process.exit(2);
    };
    defer db.close();

    const report = dbmod.migrate(ctx.io, &db, db_path, backups_dir, alloc, started_at) catch |e| {
        logger.err("migration failed", &.{logmod.field("code", errors.code(e))});
        std.process.exit(2);
    };
    logger.info("schema ready", &.{
        logmod.intField("from_version", @intCast(report.from_version)),
        logmod.intField("to_version", @intCast(report.to_version)),
        logmod.intField("applied", @intCast(report.applied)),
        logmod.field("backup", report.backup_path),
    });

    // master key (value is NEVER logged)
    const master_key = secrets.resolveMasterKey(
        ctx,
        alloc,
        data_dir,
        env.get("MCP_STUDIO_MASTER_KEY"),
    ) catch |e| {
        logger.err("master key failed", &.{logmod.field("code", errors.code(e))});
        std.process.exit(2);
    };
    logger.info("master key ready", &.{
        logmod.field("source", master_key.source.label()),
        logmod.intField("version", @intCast(master_key.version)),
    });
    // Phase 0: AEAD is ready to use; the secrets table arrives with the F3 migration.

    // control plane
    var control_ctx = ControlCtx{ .logger = &logger, .started_at_ms = started_at };
    var control_server = httpd.Server.bind(
        ctx,
        cfg.control_plane_host,
        cfg.control_plane_port,
        controlRoute,
        @ptrCast(&control_ctx),
        cfg.max_body_bytes,
        &logger,
    ) catch |e| {
        logger.err("control plane bind failed", &.{
            logmod.field("code", errors.code(e)),
            logmod.field("host", cfg.control_plane_host),
            logmod.intField("port", cfg.control_plane_port),
        });
        std.process.exit(2);
    };

    // mcp listener
    var sessions = mcp.Sessions.init(alloc, ctx);
    var mcp_ctx = McpCtx{ .inner = .{
        .sessions = &sessions,
        .server_version = VERSION,
        .now_ms = started_at,
        .ctx = ctx,
    } };
    var mcp_server = httpd.Server.bind(
        ctx,
        cfg.mcp_host,
        cfg.mcp_port,
        mcpRoute,
        @ptrCast(&mcp_ctx),
        cfg.max_body_bytes,
        &logger,
    ) catch |e| {
        logger.err("mcp listener bind failed", &.{
            logmod.field("code", errors.code(e)),
            logmod.field("host", cfg.mcp_host),
            logmod.intField("port", cfg.mcp_port),
        });
        std.process.exit(2);
    };

    var mcp_thread = std.Thread.spawn(.{}, httpd.Server.serve, .{&mcp_server}) catch |e| {
        logger.err("failed to spawn MCP thread", &.{logmod.field("error", @errorName(e))});
        std.process.exit(2);
    };
    mcp_thread.detach();

    logger.info("mcp-studio running", &.{
        logmod.field("version", VERSION),
        logmod.field("control_plane", cfg.control_plane_host),
        logmod.intField("control_plane_port", control_server.actualPort()),
        logmod.field("mcp_host", cfg.mcp_host),
        logmod.intField("mcp_port", mcp_server.actualPort()),
        logmod.field("data_dir", data_dir),
    });

    // Main thread serves the control plane until the process is stopped.
    control_server.serve();
}
