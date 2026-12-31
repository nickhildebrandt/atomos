// SPDX-License-Identifier: MIT OR Apache-2.0

//! The kernel's rule for a card's name, written from its interface
//! (netdevice(7), `dev_valid_name` in `net/core/dev.c`): `tests/kernel.rs`
//! holds it to the kernel itself, and the property tests and the fuzz
//! target `read_interface_name` hold the reader to it.

/// Whether the kernel names a card `bytes` as they are: one to fifteen
/// bytes; no NUL, which ends the kernel's field; no `/` or `:`; no white
/// space as the kernel's `isspace` reads it -- tab, line feed, vertical
/// tab, form feed, carriage return, space, and Latin-1's no-break space,
/// 0xa0 --; no `%`, which the kernel reads as the start of a number it
/// chooses (`%d`) and refuses otherwise; and none of the words `.`, `..`,
/// `all` and `default`.
pub(crate) fn takes(bytes: &[u8]) -> bool {
    (1..=15).contains(&bytes.len())
        && !bytes
            .iter()
            .any(|byte| matches!(byte, 0 | b'\t'..=b'\r' | b' ' | 0xa0 | b'/' | b':' | b'%'))
        && ![&b"."[..], b"..", b"all", b"default"].contains(&bytes)
}
