//! TLS 1.3 NewSessionTicket, both directions.
//!
//! A client parses these to learn the tickets it may later present; the
//! parser exists to reject malformed ones rather than accept arbitrary
//! bytes. A server encodes them to hand out resumption identities that
//! `ServerHandshake.Config.psk_lookup` will be asked about on the way
//! back in. RFC 8446 §4.6.1.
const std = @import("std");
const testing = std.testing;
const fuzz_compat = @import("fuzz_compat.zig");

const extension_type = @import("extension_type.zig");
const ExtensionType = extension_type.ExtensionType;
const handshake = @import("handshake.zig");
const wire = @import("wire.zig");

const NewSessionTicket = @This();

ticket_lifetime: u32,
ticket_age_add: u32,
ticket_nonce: []const u8,
ticket: []const u8,
max_early_data_size: ?u32 = null,

pub const ParseError = error{
    UnexpectedEof,
    InvalidHandshakeType,
    InvalidHandshakeLength,
    EmptyTicket,
    InvalidExtensionLength,
    DuplicateExtension,
};

pub const EncodeError = error{
    BufferTooShort,
    EmptyTicket,
    TicketNonceTooLong,
};

/// Wire size of the message `encode` would write, header included.
pub fn encodedLen(nonce_len: usize, ticket_len: usize) usize {
    // header + lifetime + age_add + nonce length byte + nonce + ticket
    // length u16 + ticket + an empty extensions vector.
    return 4 + 4 + 4 + 1 + nonce_len + 2 + ticket_len + 2;
}

/// Encode a complete NewSessionTicket, header included.
///
/// No extensions are written. `early_data` is the only one defined for
/// this message, and offering it advertises 0-RTT — a separate decision
/// from resumption, with its own replay analysis (RFC 8446 §8). A server
/// that wants resumption without 0-RTT wants exactly this message.
pub fn encode(
    out: []u8,
    ticket_lifetime: u32,
    ticket_age_add: u32,
    ticket_nonce: []const u8,
    ticket: []const u8,
) EncodeError![]const u8 {
    // Both bounds are the wire format's own: the nonce is
    // `opaque<0..255>` and the ticket `opaque<1..2^16-1>`, so an empty
    // ticket has no representation and a caller passing one has a bug.
    if (ticket.len == 0) return error.EmptyTicket;
    if (ticket_nonce.len > 255) return error.TicketNonceTooLong;
    const len = encodedLen(ticket_nonce.len, ticket.len);
    if (out.len < len) return error.BufferTooShort;

    var w: wire.Writer = .init(out);
    w.append(handshake.Type, .new_session_ticket);
    w.append(u24, @intCast(len - 4));
    w.append(u32, ticket_lifetime);
    w.append(u32, ticket_age_add);
    w.append(u8, @intCast(ticket_nonce.len));
    w.appendSlice(ticket_nonce);
    w.append(u16, @intCast(ticket.len));
    w.appendSlice(ticket);
    w.append(u16, 0);
    return w.written();
}

/// Parse a complete NewSessionTicket handshake message including its 4-byte
/// Handshake header. Returned slices borrow `msg` and are for inspection only;
/// current client state machine ignores the result.
pub fn parse(msg: []const u8) ParseError!NewSessionTicket {
    if (msg.len < 4) return error.UnexpectedEof;

    var r: wire.Reader = .init(msg);
    const handshake_type = r.assumeRead(handshake.Type);
    if (handshake_type != .new_session_ticket) return error.InvalidHandshakeType;
    const body_len = r.assumeRead(u24);
    if (body_len != msg.len - 4) return error.InvalidHandshakeLength;
    if (body_len < 4 + 4 + 1 + 2 + 2) return error.UnexpectedEof;

    const ticket_lifetime = r.assumeRead(u32);
    const ticket_age_add = r.assumeRead(u32);
    const nonce_len = r.assumeRead(u8);
    if (r.remaining().len < @as(usize, nonce_len) + 2) return error.UnexpectedEof;
    const nonce = r.assumeReadSlice(nonce_len);
    const ticket_len = r.assumeRead(u16);
    if (ticket_len == 0) return error.EmptyTicket;
    if (r.remaining().len < @as(usize, ticket_len) + 2) return error.UnexpectedEof;
    const ticket = r.assumeReadSlice(ticket_len);
    const extensions_len = r.assumeRead(u16);
    if (extensions_len != r.remaining().len) return error.InvalidExtensionLength;
    const extensions_raw = r.assumeReadSlice(extensions_len);
    try extension_type.rejectDuplicateExtensions(extensions_raw);
    var extensions: wire.Reader = .init(extensions_raw);
    var max_early_data_size: ?u32 = null;
    while (extensions.remaining().len != 0) {
        if (extensions.remaining().len < 4) return error.InvalidExtensionLength;
        const ext_type = extensions.assumeRead(ExtensionType);
        const extension_len = extensions.assumeRead(u16);
        if (extension_len > extensions.remaining().len) return error.InvalidExtensionLength;
        const extension = extensions.assumeReadSlice(extension_len);
        switch (ext_type) {
            .early_data => {
                if (max_early_data_size != null) return error.DuplicateExtension;
                if (extension.len != 4) return error.InvalidExtensionLength;
                var er: wire.Reader = .init(extension);
                max_early_data_size = er.assumeRead(u32);
            },
            else => {},
        }
    }

    return .{
        .ticket_lifetime = ticket_lifetime,
        .ticket_age_add = ticket_age_add,
        .ticket_nonce = nonce,
        .ticket = ticket,
        .max_early_data_size = max_early_data_size,
    };
}

// RFC 8446 §4.6.1 — NewSessionTicket carries lifetime, age_add, nonce, ticket, and extensions.
test "parse: valid NewSessionTicket" {
    const msg = [_]u8{
        0x04, 0x00, 0x00, 0x11,
        0x00, 0x00, 0x0e, 0x10,
        0x12, 0x34, 0x56, 0x78,
        0x02, 0xaa, 0xbb, 0x00,
        0x02, 0xcc, 0xdd, 0x00,
        0x00,
    };
    const ticket = try parse(&msg);
    try testing.expectEqual(@as(u32, 3600), ticket.ticket_lifetime);
    try testing.expectEqual(@as(u32, 0x12345678), ticket.ticket_age_add);
    try testing.expectEqualSlices(u8, &.{ 0xaa, 0xbb }, ticket.ticket_nonce);
    try testing.expectEqualSlices(u8, &.{ 0xcc, 0xdd }, ticket.ticket);
    try testing.expectEqual(@as(?u32, null), ticket.max_early_data_size);
}

// RFC 8446 §4.6.1 — early_data in NewSessionTicket is a uint32 max_early_data_size.
test "parse: captures early_data max_early_data_size" {
    const msg = [_]u8{
        0x04, 0x00, 0x00, 0x19,
        0x00, 0x00, 0x0e, 0x10,
        0x12, 0x34, 0x56, 0x78,
        0x02, 0xaa, 0xbb, 0x00,
        0x02, 0xcc, 0xdd, 0x00,
        0x08, 0x00, 0x2a, 0x00,
        0x04, 0x00, 0x00, 0x40,
        0x00,
    };
    const ticket = try parse(&msg);
    try testing.expectEqual(@as(?u32, 0x4000), ticket.max_early_data_size);
}

// RFC 8446 §4.2 — extensions must be well-formed vectors; unknown extensions are ignored.
test "parse: skips unknown ticket extension" {
    const msg = [_]u8{
        0x04, 0x00, 0x00, 0x17,
        0x00, 0x00, 0x0e, 0x10,
        0x12, 0x34, 0x56, 0x78,
        0x02, 0xaa, 0xbb, 0x00,
        0x02, 0xcc, 0xdd, 0x00,
        0x06, 0xbe, 0xef, 0x00,
        0x02, 0x01, 0x02,
    };
    const ticket = try parse(&msg);
    try testing.expectEqual(@as(?u32, null), ticket.max_early_data_size);
}

// RFC 8701 §4 — GREASE server-initiated NewSessionTicket extensions are ignored
// like any other unknown extension.
test "parse: skips GREASE ticket extension" {
    const msg = [_]u8{
        0x04, 0x00, 0x00, 0x17,
        0x00, 0x00, 0x0e, 0x10,
        0x12, 0x34, 0x56, 0x78,
        0x02, 0xaa, 0xbb, 0x00,
        0x02, 0xcc, 0xdd, 0x00,
        0x06, 0x0a, 0x0a, 0x00,
        0x02, 0x01, 0x02,
    };
    const ticket = try parse(&msg);
    try testing.expectEqual(@as(?u32, null), ticket.max_early_data_size);
}

// RFC 8446 §4.2 — endpoints MUST NOT send more than one extension of the same type.
test "parse: rejects duplicate early_data extension" {
    const msg = [_]u8{
        0x04, 0x00, 0x00, 0x21,
        0x00, 0x00, 0x0e, 0x10,
        0x12, 0x34, 0x56, 0x78,
        0x02, 0xaa, 0xbb, 0x00,
        0x02, 0xcc, 0xdd, 0x00,
        0x10, 0x00, 0x2a, 0x00,
        0x04, 0x00, 0x00, 0x40,
        0x00, 0x00, 0x2a, 0x00,
        0x04, 0x00, 0x00, 0x20,
        0x00,
    };
    try testing.expectError(error.DuplicateExtension, parse(&msg));
}

// RFC 8446 §4.6.1 — early_data has exactly four bytes of extension_data.
test "parse: rejects malformed early_data length" {
    const msg = [_]u8{
        0x04, 0x00, 0x00, 0x18,
        0x00, 0x00, 0x0e, 0x10,
        0x12, 0x34, 0x56, 0x78,
        0x02, 0xaa, 0xbb, 0x00,
        0x02, 0xcc, 0xdd, 0x00,
        0x07, 0x00, 0x2a, 0x00,
        0x03, 0x00, 0x40, 0x00,
    };
    try testing.expectError(error.InvalidExtensionLength, parse(&msg));
}

test "parse: wrong handshake type" {
    const msg = [_]u8{ 0x08, 0x00, 0x00, 0x00 };
    try testing.expectError(error.InvalidHandshakeType, parse(&msg));
}

test "parse: rejects length mismatch" {
    const msg = [_]u8{ 0x04, 0x00, 0x00, 0x01, 0x00 };
    try testing.expectError(error.UnexpectedEof, parse(&msg));
}

test "parse: rejects empty ticket" {
    const msg = [_]u8{
        0x04, 0x00, 0x00, 0x0d,
        0x00, 0x00, 0x0e, 0x10,
        0x12, 0x34, 0x56, 0x78,
        0x00, 0x00, 0x00, 0x00,
        0x00,
    };
    try testing.expectError(error.EmptyTicket, parse(&msg));
}

test "parse: rejects malformed extensions length" {
    const msg = [_]u8{
        0x04, 0x00, 0x00, 0x0f,
        0x00, 0x00, 0x0e, 0x10,
        0x12, 0x34, 0x56, 0x78,
        0x00, 0x00, 0x02, 0xcc,
        0xdd, 0x00, 0x01,
    };
    try testing.expectError(error.InvalidExtensionLength, parse(&msg));
}

fn fuzzParse(_: void, input: []const u8) anyerror!void {
    _ = parse(input) catch return;
}

test "fuzz: parse handles arbitrary input" {
    try fuzz_compat.fuzzBytes(fuzzParse, {}, .{});
}

// RFC 8446 §4.6.1 — what `encode` writes, `parse` must read back.
test "encode: round-trips through parse" {
    var buf: [128]u8 = undefined;
    const msg = try encode(&buf, 3600, 0x12345678, &.{ 0xaa, 0xbb }, &.{ 0xcc, 0xdd, 0xee });

    const parsed = try parse(msg);
    try testing.expectEqual(@as(u32, 3600), parsed.ticket_lifetime);
    try testing.expectEqual(@as(u32, 0x12345678), parsed.ticket_age_add);
    try testing.expectEqualSlices(u8, &.{ 0xaa, 0xbb }, parsed.ticket_nonce);
    try testing.expectEqualSlices(u8, &.{ 0xcc, 0xdd, 0xee }, parsed.ticket);
    // No extensions written, so no 0-RTT is advertised.
    try testing.expectEqual(@as(?u32, null), parsed.max_early_data_size);
}

test "encode: an empty ticket has no wire representation" {
    var buf: [64]u8 = undefined;
    try testing.expectError(error.EmptyTicket, encode(&buf, 60, 0, &.{}, &.{}));
}

test "encode: reports a short buffer rather than truncating" {
    var buf: [8]u8 = undefined;
    try testing.expectError(error.BufferTooShort, encode(&buf, 60, 0, &.{}, &.{0x01}));
}

test "encodedLen: matches what encode writes" {
    var buf: [128]u8 = undefined;
    const msg = try encode(&buf, 60, 0, &.{ 1, 2, 3 }, &.{ 4, 5, 6, 7 });
    try testing.expectEqual(encodedLen(3, 4), msg.len);
}
