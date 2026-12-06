const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const lib_dir = b.option(
        []const u8,
        "wsp-lib-dir",
        "Directory containing native wsp library (wsp.dll.lib / libwsp.so / libwsp.dylib)",
    ) orelse "../../target/release";

    const wsp_mod = b.addModule("wsp", .{
        .root_source_file = b.path("src/wsp.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    wsp_mod.addIncludePath(b.path("../c"));
    wsp_mod.addLibraryPath(b.path(lib_dir));
    wsp_mod.linkSystemLibrary("wsp", .{});

    const unit_tests = b.addTest(.{
        .root_source_file = b.path("src/wsp.zig"),
        .target = target,
        .optimize = optimize,
        .link_libc = true,
    });
    unit_tests.addIncludePath(b.path("../c"));
    unit_tests.addLibraryPath(b.path(lib_dir));
    unit_tests.linkSystemLibrary("wsp", .{});

    const run_unit_tests = b.addRunArtifact(unit_tests);
    const test_step = b.step("test", "Run WSP Zig SDK unit tests against native libwsp");
    test_step.dependOn(&run_unit_tests.step);
}
