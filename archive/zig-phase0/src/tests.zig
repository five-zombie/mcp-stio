//! Agregator test: mengimpor semua modul agar test block ikut dijalankan.

test {
    _ = @import("iox.zig");
    _ = @import("jsonw.zig");
    _ = @import("errors.zig");
    _ = @import("log.zig");
    _ = @import("config.zig");
    _ = @import("secrets.zig");
    _ = @import("db.zig");
    _ = @import("httpd.zig");
    _ = @import("mcp.zig");
}
