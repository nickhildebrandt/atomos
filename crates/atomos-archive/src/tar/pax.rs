// SPDX-License-Identifier: Apache-2.0

//! A pax extended header's records written (POSIX.1-2001, `pax`'s "pax
//! Extended Header"): each `<length> <keyword>=<value>\n`, its length
//! counting the whole record, its own digits included.

/// One record written: its length counts itself.
pub(crate) fn record(keyword: &str, value: &[u8]) -> Vec<u8> {
    let body = keyword.len() + value.len() + 3;
    let mut length = body + 1;
    while length.to_string().len() + body != length {
        length += 1;
    }
    let mut out = format!("{length} {keyword}=").into_bytes();
    out.extend_from_slice(value);
    out.push(b'\n');
    out
}

#[cfg(test)]
mod tests {
    use super::record;

    /// A record's length is its own byte count, its digits included, at
    /// every width where a digit more changes it: POSIX.1-2001's pax
    /// Extended Header, whose length field is "the decimal length of the
    /// extended header record in octets, including the trailing newline".
    #[test]
    fn a_record_s_length_counts_its_own_digits_at_every_width() {
        for width in [0, 1, 5, 6, 7, 95, 96, 97, 994, 995, 996] {
            let value = "v".repeat(width);
            let written = record("k", value.as_bytes());
            let space = written
                .iter()
                .position(|byte| *byte == b' ')
                .expect("a length, then a space");
            let length: usize = std::str::from_utf8(&written[..space])
                .expect("digits")
                .parse()
                .expect("a decimal length");
            assert_eq!(length, written.len(), "{width}");
            assert_eq!(
                &written[space..],
                format!(" k={value}\n").as_bytes(),
                "{width}"
            );
        }
    }
}
