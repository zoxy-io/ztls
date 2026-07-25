//! Caller-provided libcrypto allocation hooks.
//!
//! An embedder that promises "zero allocation after startup" needs
//! libcrypto's internal malloc/realloc/free routed into memory it owns
//! (a fixed arena reserved at startup) instead of the libc heap. The
//! OpenSSL family exposes exactly that as `CRYPTO_set_mem_functions`;
//! this module wraps it so the embedder never declares a C symbol.
//!
//! Constraints inherited from libcrypto:
//! - The swap must happen before *any* libcrypto allocation, i.e. first
//!   thing at process startup. OpenSSL refuses a live swap: once an
//!   allocation has occurred, `CRYPTO_set_mem_functions` returns 0 and
//!   the hooks stay unset. `setMemFunctions` surfaces that as `false`.
//! - The hooks are process-global and permanent for the process
//!   lifetime; there is no unset.
//! - BoringSSL-family libcryptos have no equivalent hook; there
//!   `supported` is false and `setMemFunctions` must not be referenced.

const c = @import("c_openssl.zig").openssl;
const is_boringssl_family = @import("c_openssl.zig").is_boringssl_family;

/// Whether the active backend supports allocation hooks at all.
pub const supported = !is_boringssl_family;

/// `CRYPTO_malloc_fn`: `num` bytes, plus the caller's file/line (unused
/// by most hooks). Must return memory aligned for any C object
/// (16 bytes on the supported targets) or null on exhaustion.
pub const MallocFn = *const fn (
    num: usize,
    file: ?[*:0]const u8,
    line: c_int,
) callconv(.c) ?*anyopaque;

/// `CRYPTO_realloc_fn`: `addr` may be null (degenerates to malloc).
pub const ReallocFn = *const fn (
    addr: ?*anyopaque,
    num: usize,
    file: ?[*:0]const u8,
    line: c_int,
) callconv(.c) ?*anyopaque;

/// `CRYPTO_free_fn`: `addr` may be null (a no-op, like libc free).
pub const FreeFn = *const fn (
    addr: ?*anyopaque,
    file: ?[*:0]const u8,
    line: c_int,
) callconv(.c) void;

/// Install the process-global libcrypto allocation hooks. Returns false
/// when the hooks could not be installed — either the backend has no
/// such API (BoringSSL family, `supported` is false) or libcrypto
/// refused because something already allocated (the swap came too late).
/// Both mean the embedder's zero-allocation promise is not backed and
/// startup should fail loudly; `false` is the one signal for "not
/// installed, do not proceed as if it were."
pub fn setMemFunctions(malloc_fn: MallocFn, realloc_fn: ReallocFn, free_fn: FreeFn) bool {
    if (comptime supported) {
        return c.CRYPTO_set_mem_functions(malloc_fn, realloc_fn, free_fn) == 1;
    } else {
        return false;
    }
}

const testing = @import("std").testing;

fn stubMalloc(num: usize, file: ?[*:0]const u8, line: c_int) callconv(.c) ?*anyopaque {
    _ = num;
    _ = file;
    _ = line;
    return null;
}

fn stubRealloc(
    addr: ?*anyopaque,
    num: usize,
    file: ?[*:0]const u8,
    line: c_int,
) callconv(.c) ?*anyopaque {
    _ = addr;
    _ = num;
    _ = file;
    _ = line;
    return null;
}

fn stubFree(addr: ?*anyopaque, file: ?[*:0]const u8, line: c_int) callconv(.c) void {
    _ = addr;
    _ = file;
    _ = line;
}

// The half of the contract a shared test binary can prove: the swap is
// refused once anything has allocated, so a too-late installation fails
// loudly instead of silently splitting the heap between two allocators.
// (The successful-swap half needs a fresh process that installs hooks
// first; the embedder's own suite covers it.)
test "setMemFunctions after any libcrypto allocation is refused" {
    if (comptime !supported) return error.SkipZigTest else {
        // Force an allocation so the refusal is deterministic regardless
        // of test order.
        const ctx = c.EVP_MD_CTX_new() orelse return error.OutOfMemory;
        c.EVP_MD_CTX_free(ctx);
        try testing.expect(!setMemFunctions(stubMalloc, stubRealloc, stubFree));
    }
}
