// SPDX-License-Identifier: Apache-2.0

//! An entry in journald's native protocol (systemd's
//! `JOURNAL_NATIVE_PROTOCOL`): the datagram a program sends to
//! [`SOCKET`], a field after another -- `NAME=value` and a line end, or,
//! for a value with a line end in it, the name, a line end, the value's
//! length as 64 bits little-endian, the value and a line end. The one
//! writer of the protocol: the hardware harness's records and every
//! mediator's access record are entries of it.

/// Where journald reads its native protocol.
pub const SOCKET: &str = "/run/systemd/journal/socket";

/// `name` and `value` appended to `entry` as the native protocol writes a
/// field: plain where the value has no line end, by its length where it
/// has.
pub fn field(entry: &mut Vec<u8>, name: &str, value: &[u8]) {
    entry.extend_from_slice(name.as_bytes());
    if value.contains(&b'\n') {
        entry.push(b'\n');
        entry.extend_from_slice(&(value.len() as u64).to_le_bytes());
    } else {
        entry.push(b'=');
    }
    entry.extend_from_slice(value);
    entry.push(b'\n');
}

#[cfg(test)]
mod tests {
    use super::field;

    // Requirement: an entry journald reads as its fields. Technique: a value
    // without and with a line end. Oracle: systemd's JOURNAL_NATIVE_PROTOCOL.
    #[test]
    fn a_field_is_written_plain_or_by_its_length_where_it_holds_a_line_end() {
        let mut entry = Vec::new();
        field(&mut entry, "MESSAGE", b"one line");
        field(&mut entry, "ATOMOS_X", b"two\nlines");
        let mut expected = b"MESSAGE=one line\nATOMOS_X\n".to_vec();
        expected.extend_from_slice(&9u64.to_le_bytes());
        expected.extend_from_slice(b"two\nlines\n");
        assert_eq!(entry, expected);
    }
}
