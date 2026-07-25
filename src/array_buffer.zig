//! Fixed-capacity buffer backed by an array.
//!
//! Useful for building messages or accumulating bytes without heap allocation.
const std = @import("std");
const assert = std.debug.assert;
const mem = std.mem;
const testing = std.testing;
const Alignment = mem.Alignment;

/// A bounded append-only view over storage the caller owns.
///
/// Deliberately has no `secureZero`: the bytes belong to the caller, so
/// clearing them is the caller's call, not something an engine does to memory
/// it was lent. This matches `RecordBuffer`, which holds decrypted application
/// plaintext over caller storage and likewise never zeroes it. Use `clear` to
/// reset the view; zero the backing storage where it is declared. See #81.
pub fn SliceBuffer(comptime T: type) type {
    return struct {
        const Self = @This();

        buffer: []T,
        len: usize,

        pub const empty: Self = .{ .buffer = &.{}, .len = 0 };

        pub fn init(buffer: []T) Self {
            return .{ .buffer = buffer, .len = 0 };
        }

        pub fn constSlice(self: *const Self) []const T {
            return self.buffer[0..self.len];
        }

        pub fn slice(self: *Self) []T {
            return self.buffer[0..self.len];
        }

        pub fn unusedCapacitySlice(self: *Self) []T {
            return self.buffer[self.len..];
        }

        pub fn remainingCapacity(self: *const Self) usize {
            return self.buffer.len - self.len;
        }

        pub fn appendSlice(self: *Self, items: []const T) error{NoSpaceLeft}!void {
            if (items.len > self.remainingCapacity()) return error.NoSpaceLeft;
            self.appendSliceAssumeCapacity(items);
        }

        pub fn appendSliceAssumeCapacity(self: *Self, items: []const T) void {
            assert(items.len <= self.remainingCapacity());
            @memcpy(self.unusedCapacitySlice()[0..items.len], items);
            self.len += items.len;
        }

        pub fn retainFrom(self: *Self, items: []const T) error{NoSpaceLeft}!void {
            if (items.len > self.buffer.len) return error.NoSpaceLeft;
            @memmove(self.buffer[0..items.len], items);
            self.len = items.len;
        }

        pub fn clear(self: *Self) void {
            self.len = 0;
        }
    };
}

pub fn ArrayBuffer(comptime T: type, comptime buffer_capacity: comptime_int) type {
    return ArrayBufferAligned(T, .of(T), buffer_capacity);
}

fn ArrayBufferAligned(
    comptime T: type,
    comptime alignment: Alignment,
    comptime buffer_capacity: comptime_int,
) type {
    return struct {
        const Self = @This();

        pub const Index = std.math.IntFittingRange(0, buffer_capacity);
        pub const capacity: Index = @intCast(buffer_capacity);

        buffer: [capacity]T align(alignment.toByteUnits()),
        len: Index,
        /// The highest `len` this buffer has ever held, so `secureZero`
        /// wipes what was written rather than the whole capacity.
        ///
        /// `len` alone would be wrong: `clear` abandons bytes without
        /// erasing them, so a short message following a longer one
        /// leaves the longer one's tail live past `len`. The capacity is
        /// merely wasteful — but on the handshake path, expensively so: a
        /// `FinishedFragmentBuffer` reserves a full 16 KiB for the rare
        /// fragmented Finished, and wiping all of it on every teardown
        /// measured ~8% of handshake CPU (zoxy §9 profile).
        ///
        /// Every write goes through `append*`, which grows `len`, so
        /// tracking growth here covers all of them.
        dirty: Index,

        pub const empty: Self = .{ .buffer = undefined, .len = 0, .dirty = 0 };

        pub fn constSlice(self: *const Self) []align(alignment.toByteUnits()) const T {
            return self.buffer[0..self.len];
        }

        pub fn slice(self: *Self) switch (@TypeOf(&self.buffer)) {
            *align(alignment.toByteUnits()) [capacity]T => []align(alignment.toByteUnits()) T,
            // ziglint-ignore: Z024
            *align(alignment.toByteUnits()) const [capacity]T => []align(alignment.toByteUnits()) const T,
            else => unreachable,
        } {
            return self.buffer[0..self.len];
        }

        pub fn unusedCapacitySlice(self: *Self) []align(alignment.toByteUnits()) T {
            return self.buffer[self.len..];
        }

        pub fn remainingCapacity(self: *const Self) Index {
            return capacity - self.len;
        }

        pub fn append(self: *Self, item: T) error{NoSpaceLeft}!void {
            if (self.remainingCapacity() == 0) return error.NoSpaceLeft;
            self.appendAssumeCapacity(item);
        }

        pub fn appendAssumeCapacity(self: *Self, item: T) void {
            self.buffer[self.len] = item;
            self.len += 1;
            self.markDirty();
        }

        pub fn appendSlice(self: *Self, items: []const T) error{NoSpaceLeft}!void {
            if (items.len > self.remainingCapacity()) return error.NoSpaceLeft;
            self.appendSliceAssumeCapacity(items);
        }

        pub fn appendSliceAssumeCapacity(self: *Self, items: []const T) void {
            assert(items.len <= self.remainingCapacity());
            @memcpy(self.unusedCapacitySlice()[0..items.len], items);
            self.len += @intCast(items.len);
            self.markDirty();
        }

        /// Widen the wipe range to cover the bytes just written.
        fn markDirty(self: *Self) void {
            if (self.len > self.dirty) self.dirty = self.len;
        }

        /// Return the element at index `i` of the slice.
        pub fn get(self: *const Self, i: usize) T {
            return self.constSlice()[i];
        }

        /// Set the value of the element at index `i` of the slice.
        pub fn set(self: *Self, i: usize, item: T) void {
            self.slice()[i] = item;
        }

        pub fn resize(self: *Self, len: Index) void {
            assert(len <= self.buffer.len);
            self.len = len;
            // Growing by resize exposes bytes a caller may write through
            // `slice()`, so they join the wipe range too.
            self.markDirty();
        }

        pub fn clear(self: *Self) void {
            self.len = 0;
        }

        pub fn secureZero(self: *Self) void {
            // Only the bytes this buffer has ever held (see `dirty`) —
            // the untouched tail of a large fixed capacity never held a
            // secret, so wiping it buys nothing and costs real time.
            assert(self.dirty <= capacity);
            assert(self.len <= self.dirty);
            const written = self.buffer[0..self.dirty];
            // `std.crypto.secureZero`'s volatile store is only meaningful for
            // scalar element types, and Zig 0.15 cannot `@memset` a non-scalar
            // element type at all. For a buffer of slices (a certificate chain
            // of borrowed DER) the secret lives in the pointed-to storage, not
            // in the headers this buffer owns, so a plain clear is correct.
            if (@typeInfo(T) == .int) {
                std.crypto.secureZero(T, written);
            } else {
                @memset(written, mem.zeroes(T));
            }
            self.len = 0;
            self.dirty = 0;
        }
    };
}

test "SliceBuffer: append and retain" {
    var storage: [8]u8 = undefined;
    var buf: SliceBuffer(u8) = .init(&storage);

    try buf.appendSlice("hello");
    try testing.expectEqualStrings("hello", buf.constSlice());
    try buf.retainFrom(buf.constSlice()[2..]);
    try testing.expectEqualStrings("llo", buf.constSlice());
}

test "append and slice" {
    var buf: ArrayBuffer(u8, 32) = .empty;

    try buf.appendSlice("hello");
    try testing.expectEqualStrings("hello", buf.constSlice());

    try buf.appendSlice(" world");
    try testing.expectEqualStrings("hello world", buf.constSlice());
}

test "appendAssumeCapacity" {
    var buf: ArrayBuffer(u8, 16) = .empty;

    buf.appendSliceAssumeCapacity("test");
    try testing.expectEqualStrings("test", buf.constSlice());
    try testing.expectEqual(12, buf.remainingCapacity());
}

test "secureZero clears everything written, and the length" {
    var buf: ArrayBuffer(u8, 8) = .empty;
    try buf.appendSlice("secret");
    buf.secureZero();

    try testing.expectEqual(@as(usize, 0), buf.len);
    try testing.expectEqual(@as(usize, 0), buf.dirty);
    // The written prefix is gone. The tail past it is deliberately not
    // wiped — it never held anything, and on a 16 KiB fragment buffer
    // wiping it anyway is what cost ~8% of handshake CPU.
    try testing.expectEqualSlices(u8, &.{ 0, 0, 0, 0, 0, 0 }, buf.buffer[0..6]);
}

test "secureZero clears a tail abandoned by clear, not just the live length" {
    // The property that makes bounding the wipe safe: `clear` leaves the
    // old bytes in place, so a short message following a long one must
    // not leave the long one's tail recoverable.
    var buf: ArrayBuffer(u8, 32) = .empty;
    try buf.appendSlice("a-long-standing-secret-value");
    buf.clear();
    try buf.appendSlice("short");
    buf.secureZero();

    try testing.expectEqual(@as(usize, 0), buf.len);
    for (buf.buffer[0..28]) |byte| {
        try testing.expectEqual(@as(u8, 0), byte);
    }
}

test "secureZero covers bytes exposed by resize" {
    var buf: ArrayBuffer(u8, 16) = .empty;
    buf.resize(12);
    @memset(buf.slice(), 0x5a);
    buf.clear();
    buf.secureZero();

    for (buf.buffer[0..12]) |byte| {
        try testing.expectEqual(@as(u8, 0), byte);
    }
}

test "append returns error on overflow" {
    var buf: ArrayBuffer(u8, 4) = .empty;

    try buf.appendSlice("hi");
    try testing.expectError(error.NoSpaceLeft, buf.appendSlice("hello"));
    try testing.expectEqualStrings("hi", buf.constSlice());
}

test "clear resets length" {
    var buf: ArrayBuffer(u8, 16) = .empty;

    try buf.appendSlice("data");
    try testing.expectEqual(4, buf.len);

    buf.clear();
    try testing.expectEqual(0, buf.len);
    try testing.expectEqualStrings("", buf.constSlice());
}
