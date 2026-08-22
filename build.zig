const std = @import("std");
const Build = std.Build;
const Target = std.Target;
const builtin = @import("builtin");
const panic = std.debug.panic;

const bench_mod = @import("src/build/bench.zig");
const examples_mod = @import("src/build/examples.zig");
const tests = @import("src/build/tests.zig");

/// libcrypto-family backend kind. Field names are the wire strings used on the
/// CLI and in metadata, so @tagName round-trips to -Dcrypto-backend=... values.
/// `openssl-fips` and `aws-lc-fips` are compile-time FIPS capability identities:
/// they link the same libcrypto as their non-FIPS counterparts and narrow
/// the advertised capability table at compile time. The build option declares FIPS
/// intent; the caller/linker is responsible for ensuring the linked libcrypto is
/// actually in FIPS mode (e.g. loading the OpenSSL FIPS provider or linking
/// AWS-LC FIPS). No runtime provider probing is performed by ztls.
pub const Backend = enum {
    openssl,
    @"aws-lc",
    boringssl,
    @"openssl-fips",
    @"aws-lc-fips",
};

fn nativeTarget() Target.Query {
    var query: Target.Query = .{ .cpu_model = .native };
    // Zig's native CPU detection reports generic under some Apple-Silicon Linux
    // VMs despite /proc/cpuinfo exposing aes/pmull. For performance work that
    // silently selects std.crypto's soft AES path, which is not a useful target.
    if (builtin.cpu.arch == .aarch64 and builtin.os.tag == .linux) {
        query.cpu_model = .{ .explicit = &Target.aarch64.cpu.apple_m1 };
    }
    return query;
}

pub fn build(b: *Build) void {
    const target = b.standardTargetOptions(.{
        .default_target = nativeTarget(),
    });
    const optimize = b.standardOptimizeOption(.{});
    const env_map = if (@hasField(@TypeOf(b.graph.*), "environ_map"))
        b.graph.environ_map
    else
        b.graph.env_map;
    const env_crypto_backend = env_map.get("ZTLS_CRYPTO_BACKEND") orelse "";
    const crypto_backend_str = b.option(
        []const u8,
        "crypto-backend",
        "libcrypto-family backend to compile: openssl, aws-lc, boringssl, " ++
            "openssl-fips, aws-lc-fips",
    ) orelse if (env_crypto_backend.len > 0) env_crypto_backend else "openssl";
    const crypto_backend: Backend = std.meta.stringToEnum(Backend, crypto_backend_str) orelse
        panic(
            "unsupported -Dcrypto-backend={s}; supported: openssl, aws-lc, boringssl, " ++
                "openssl-fips, aws-lc-fips",
            .{crypto_backend_str},
        );
    // Fuzz mode uses the default test runner, which speaks the server protocol
    // that `zig build test --fuzz` needs. ztest's `.mode = .simple` bypasses
    // that protocol, so it is only used for normal (non-fuzz) test runs.
    const fuzz_mode =
        b.option(bool, "fuzz", "Enable fuzzing (uses the default test runner)") orelse false;

    // Whether to ask pkg-config where libcrypto is.
    //
    // On by default, which is right when libcrypto comes from the system: that
    // is how zoxy selects a static, target-ABI OpenSSL, and pkg-config hands
    // back the library, its search path and its include path together.
    //
    // A consumer that *supplies* libcrypto itself has the opposite problem.
    // zoxy-io/zrk builds BoringSSL with Zig and links it as an artifact, to
    // keep cross-compiling from one runner — and pkg-config then injects the
    // system OpenSSL's headers ahead of the ones the consumer added, so
    // `openssl/base.h` resolves to BoringSSL while its neighbours resolve to
    // OpenSSL and the translation dies on typedef collisions. It fails only on
    // machines where pkg-config knows about OpenSSL, which is most developer
    // laptops and few CI images — the worst distribution of failures to debug.
    //
    // `false` passes `-lcrypto` and nothing else, leaving the consumer's own
    // library and include paths to resolve it.
    const crypto_pkg_config = b.option(
        bool,
        "crypto-pkg-config",
        "ask pkg-config for libcrypto (default true; false when the consumer supplies it)",
    ) orelse true;
    const crypto_link: std.Build.Module.LinkSystemLibraryOptions = .{
        .use_pkg_config = if (crypto_pkg_config) .yes else .no,
    };

    const build_options = b.addOptions();
    build_options.addOption(Backend, "crypto_backend", crypto_backend);

    const mod = b.addModule("ztls", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });
    mod.addOptions("build_options", build_options);
    mod.link_libc = true;
    mod.linkSystemLibrary("crypto", crypto_link);

    // The `std.Io` integration, exposed from here so it can be consumed at all.
    //
    // `integrations/ztls-std` has its own `build.zig`, but a `build.zig.zon`
    // dependency resolves to a repository's *root*, so no `zig fetch` can reach
    // a subdirectory — and its in-tree `.path = "../.."` dep on the core makes
    // it unbuildable standalone anyway. Its README tracks that under #79.
    //
    // Exposing it is six lines because the adapter imports exactly two things,
    // `std` and `ztls`: it needs the core's module and nothing else, not the
    // build options, not libc, not libcrypto, all of which reach it through
    // `ztls`. A consumer asks for `dep.module("ztls_std")` beside
    // `dep.module("ztls")`.
    //
    // This does not change what `integrations/ztls-std/build.zig` does; that
    // one still builds the tests, the examples and the smoke binary against the
    // same source. Two build files, one source of truth.
    const std_mod = b.addModule("ztls_std", .{
        .root_source_file = b.path("integrations/ztls-std/src/root.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{.{ .name = "ztls", .module = mod }},
    });
    // Compiled here rather than only in the integration's own build, so that
    // exposing it cannot silently stop working: a consumer's first sign would
    // otherwise be a compile error inside a dependency.
    //
    // Note what this does *not* cover. Zig analyses function bodies lazily, so
    // compiling a library module type-checks its declarations and little else:
    // a core signature change that breaks a call inside `connect` passes this
    // step and surfaces only when a consumer references it. That has happened.
    // `just integrations-ci` builds the tests and examples, which do reference
    // it, and remains the real gate. This one answers a narrower question: does
    // the module the root build exposes still exist and still parse.
    const std_mod_check = b.addLibrary(.{ .name = "ztls-std-check", .root_module = std_mod });
    b.step("check-ztls-std", "Compile the std.Io integration as consumers get it")
        .dependOn(&std_mod_check.step);

    const test_mod = b.createModule(.{
        .root_source_file = b.path("src/test.zig"),
        .target = target,
        .optimize = optimize,
    });
    test_mod.addOptions("build_options", build_options);
    test_mod.link_libc = true;
    test_mod.linkSystemLibrary("crypto", crypto_link);
    const txtar_mod = if (b.lazyDependency("txtar", .{
        .target = target,
        .optimize = optimize,
    })) |dep| dep.module("txtar") else null;
    if (txtar_mod) |tm| test_mod.addImport("txtar", tm);

    // ztest: plain-text test runner. Lazy — only fetched when the test step
    // is actually built, not when consumers use ztls as a library dependency.
    const ztest_dep = b.lazyDependency("ztest", .{});

    // Test fixtures module — replaces the old test_fixtures symlinks.
    const fixtures_mod = b.createModule(.{
        .root_source_file = b.path("tests/fixtures/fixtures.zig"),
        .target = target,
        .optimize = optimize,
    });
    test_mod.addImport("fixtures", fixtures_mod);

    const c_mod = b.createModule(.{
        .root_source_file = b.path("bench/c.zig"),
        .target = target,
        .optimize = optimize,
    });
    c_mod.link_libc = true;
    c_mod.linkSystemLibrary("crypto", crypto_link);

    const c_ssl_mod = b.createModule(.{
        .root_source_file = b.path("bench/c_ssl.zig"),
        .target = target,
        .optimize = optimize,
    });
    c_ssl_mod.link_libc = true;
    c_ssl_mod.linkSystemLibrary("ssl", .{});
    c_ssl_mod.linkSystemLibrary("crypto", crypto_link);

    const benchmark_dep = b.dependency("benchmark", .{
        .target = target,
        .optimize = .ReleaseFast,
    });

    tests.addSteps(b, .{
        .test_mod = test_mod,
        .fuzz = fuzz_mode,
        .ztest = ztest_dep,
    });

    bench_mod.addSteps(b, .{
        .target = target,
        .ztls_mod = mod,
        .c_mod = c_mod,
        .c_ssl_mod = c_ssl_mod,
        .build_options = build_options,
        .benchmark_dep = benchmark_dep,
        .txtar_mod = txtar_mod,
        .fixtures_mod = fixtures_mod,
    });

    examples_mod.addSteps(b, .{
        .target = target,
        .optimize = optimize,
        .ztls_mod = mod,
        .txtar_mod = txtar_mod,
        .fixtures_mod = fixtures_mod,
    });

    // Zig autodoc for the public API. `zig build docs -p docs/site` installs the
    // generated HTML into the mdBook source tree at docs/site/zig-docs, where
    // `mdbook build` sweeps it into the published site at /zig-docs/.
    const docs_obj = b.addObject(.{
        .name = "ztls-docs",
        .root_module = mod,
    });
    const docs_install = b.addInstallDirectory(.{
        .source_dir = docs_obj.getEmittedDocs(),
        .install_dir = .prefix,
        .install_subdir = "zig-docs",
    });
    const docs_step = b.step("docs", "Generate Zig API docs");
    docs_step.dependOn(&docs_install.step);

    // C ABI library (-Dcapi)
    // Produces libztls.a (static) from src/capi.zig. Consumers link a compatible
    // libcrypto-family library. Installs include/ztls.h alongside. Behind the
    // option so default builds are unaffected. #30.
    const capi = b.option(bool, "capi", "Build the C ABI library (libztls.a)") orelse false;
    if (capi) {
        const capi_mod = b.createModule(.{
            .root_source_file = b.path("src/capi.zig"),
            .target = target,
            .optimize = optimize,
        });
        capi_mod.addOptions("build_options", build_options);
        capi_mod.link_libc = true;

        const crypto_cflags = b.run(&.{ "pkg-config", "--cflags-only-I", "libcrypto" });
        var include_flags = std.mem.tokenizeAny(u8, crypto_cflags, " \t\r\n");
        var include_count: usize = 0;
        while (include_flags.next()) |flag| {
            const include_dir: []const u8 = if (std.mem.eql(u8, flag, "-I"))
                include_flags.next() orelse panic("pkg-config returned -I without a path", .{})
            else if (std.mem.startsWith(u8, flag, "-I"))
                flag[2..]
            else
                panic("unexpected pkg-config --cflags-only-I output: {s}", .{flag});
            if (include_dir.len == 0) panic("pkg-config returned an empty include path", .{});
            capi_mod.addSystemIncludePath(.{ .cwd_relative = include_dir });
            include_count += 1;
        }
        if (include_count == 0) {
            const includedir_output = b.run(&.{
                "pkg-config", "--variable=includedir", "libcrypto",
            });
            const include_dir = std.mem.trim(u8, includedir_output, " \t\r\n");
            if (include_dir.len == 0) panic("libcrypto pkg-config includedir is empty", .{});
            capi_mod.addSystemIncludePath(.{ .cwd_relative = include_dir });
        }

        const libztls = b.addLibrary(.{
            .name = "ztls",
            .root_module = capi_mod,
            .linkage = .static,
        });
        // Zig 0.15's self-hosted ELF archiver (the default for Debug) can emit
        // truncated/malformed archives in some CI environments even for a
        // clean single-object .a (ziglang/zig#25129). Using the LLVM toolchain
        // routes archiving through llvm-ar, which produces a well-formed
        // archive. Local builds never reproduced the bug; this guards CI.
        libztls.use_llvm = true;
        const install_lib = b.addInstallArtifact(libztls, .{});
        const install_header = b.addInstallFile(b.path("include/ztls.h"), "include/ztls.h");

        const capi_step = b.step("capi", "Build the C ABI library (libztls.a)");
        capi_step.dependOn(&install_lib.step);
        capi_step.dependOn(&install_header.step);

        // Also wire into the default install step so `zig build -Dcapi` alone
        // produces the artifacts without needing a named step.
        b.getInstallStep().dependOn(&install_lib.step);
        b.getInstallStep().dependOn(&install_header.step);
    }
}
