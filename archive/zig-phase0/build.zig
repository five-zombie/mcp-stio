const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const sqlite_flags = [_][]const u8{
        "-std=c99",
        "-DSQLITE_OMIT_LOAD_EXTENSION", // deny by default (threat model T2/T7)
        "-DSQLITE_DEFAULT_FOREIGN_KEYS=1", // FK aktif default (data-model invariant)
        "-DSQLITE_THREADSAFE=1",
        "-DSQLITE_DQS=0", // tanpa double-quoted string literal SQL
        "-DNDEBUG=1",
    };

    const mod = b.createModule(.{
        .root_source_file = b.path("src/main.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    mod.addCSourceFile(.{
        .file = b.path("third_party/sqlite/sqlite3.c"),
        .flags = &sqlite_flags,
    });
    mod.addIncludePath(b.path("third_party/sqlite"));

    const exe = b.addExecutable(.{
        .name = "mcp-studio",
        .root_module = mod,
    });
    b.installArtifact(exe);

    // Test root: src/tests.zig mengimpor semua modul agar test block terkumpul.
    const test_mod = b.createModule(.{
        .root_source_file = b.path("src/tests.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    test_mod.addCSourceFile(.{
        .file = b.path("third_party/sqlite/sqlite3.c"),
        .flags = &sqlite_flags,
    });
    test_mod.addIncludePath(b.path("third_party/sqlite"));

    const tests = b.addTest(.{ .root_module = test_mod });
    const run_tests = b.addRunArtifact(tests);
    const test_step = b.step("test", "Jalankan unit & integration test");
    test_step.dependOn(&run_tests.step);
}
