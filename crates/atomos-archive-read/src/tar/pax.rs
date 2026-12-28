// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A pax extended header's records read (POSIX.1-2001, `pax`'s "pax
//! Extended Header"): each `<length> <keyword>=<value>\n`, its length
//! counting the whole record, its own digits included.

use super::Error;

/// A record: its keyword, and its value as bytes -- a name in a pax header
/// is UTF-8 unless `hdrcharset` says it is not, and a value of an extended
/// attribute is whatever the file held.
pub type Record = (String, Vec<u8>);

/// The records of a pax header's contents.
pub(crate) fn read(mut contents: &[u8]) -> Result<Vec<Record>, Error> {
    let mut out = Vec::new();
    while !contents.is_empty() {
        let space = contents
            .iter()
            .position(|byte| *byte == b' ')
            .ok_or(Error::Record)?;
        let length: usize = std::str::from_utf8(&contents[..space])
            .ok()
            .filter(|digits| !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|digits| digits.parse().ok())
            .ok_or(Error::Record)?;
        let record = contents.get(space + 1..length).ok_or(Error::Record)?;
        let record = record.strip_suffix(b"\n").ok_or(Error::Record)?;
        let equals = record
            .iter()
            .position(|byte| *byte == b'=')
            .ok_or(Error::Record)?;
        let keyword = std::str::from_utf8(&record[..equals]).map_err(|_| Error::Record)?;
        out.push((keyword.to_owned(), record[equals + 1..].to_vec()));
        contents = &contents[length..];
    }
    Ok(out)
}

/// The value of the last record of `keyword`: a later record says the
/// same thing again, and is the one that counts. An empty value is none:
/// pax's way of saying the header's own field stands.
pub(crate) fn last<'a>(records: &'a [Record], keyword: &str) -> Option<&'a [u8]> {
    records
        .iter()
        .rev()
        .find(|(name, _)| name == keyword)
        .map(|(_, value)| value.as_slice())
        .filter(|value| !value.is_empty())
}

/// The decimal number a record of `keyword` holds, where there is one.
pub(crate) fn decimal(records: &[Record], keyword: &str) -> Result<Option<u64>, Error> {
    last(records, keyword)
        .map(|value| unsigned(value).ok_or_else(|| Error::RecordNumber(keyword.to_owned())))
        .transpose()
}

/// `value` as a decimal number without a sign.
pub(crate) fn unsigned(value: &[u8]) -> Option<u64> {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(value).ok()?.parse().ok()
}

/// A time a record holds: seconds since the epoch, with a sign and a
/// fraction where it has them, taken to the second at or before it.
pub(crate) fn seconds(records: &[Record], keyword: &str) -> Result<Option<i64>, Error> {
    let Some(value) = last(records, keyword) else {
        return Ok(None);
    };
    let refused = || Error::RecordNumber(keyword.to_owned());
    let (negative, digits) = match value.strip_prefix(b"-") {
        Some(rest) => (true, rest),
        None => (false, value),
    };
    let (whole, fraction) = match digits.iter().position(|byte| *byte == b'.') {
        Some(dot) => (&digits[..dot], &digits[dot + 1..]),
        None => (digits, &b""[..]),
    };
    let whole = i64::try_from(unsigned(whole).ok_or_else(refused)?).map_err(|_| refused())?;
    if !fraction.iter().all(u8::is_ascii_digit) {
        return Err(refused());
    }
    let parted = fraction.iter().any(|digit| *digit != b'0');
    Ok(Some(match (negative, parted) {
        (false, _) => whole,
        (true, false) => -whole,
        (true, true) => -whole - 1,
    }))
}

#[cfg(test)]
mod tests {
    use super::{Error, decimal, last, read, seconds};

    /// One record as the format defines it: its length the one number that
    /// counts the whole record, its own digits included.
    fn record(keyword: &str, value: &[u8]) -> Vec<u8> {
        let mut body = format!(" {keyword}=").into_bytes();
        body.extend_from_slice(value);
        body.push(b'\n');
        // Its digits are at most twenty, a usize's.
        let length = (body.len()..=body.len() + 20)
            .find(|length| length.to_string().len() + body.len() == *length)
            .expect("a length counts itself");
        let mut out = length.to_string().into_bytes();
        out.extend(body);
        out
    }

    /// The records of `pairs`, each with its length in front.
    fn records(pairs: &[(&str, &str)]) -> Vec<u8> {
        pairs
            .iter()
            .flat_map(|(keyword, value)| record(keyword, value.as_bytes()))
            .collect()
    }

    #[test]
    fn a_pax_header_is_records_each_as_long_as_it_says() {
        assert_eq!(
            read(&records(&[("path", "a/b"), ("SCHILY.xattr.user.x", "1=2")])).ok(),
            Some(vec![
                ("path".to_owned(), b"a/b".to_vec()),
                ("SCHILY.xattr.user.x".to_owned(), b"1=2".to_vec()),
            ])
        );
        assert!(
            read(b"12 path=a/b\n").is_ok(),
            "twelve bytes, its own two counted"
        );
        for bad in [
            &b"13 path=a/b\n"[..],
            b"11 path=a/b\n",
            b"12 path=a/bc",
            b"10 pathab\n",
            b"x path=a\n",
            b" path=a\n",
            b"0 \n",
            b"9999 path=a\n",
            b"nospace",
            b"9 \xff=abc\n",
            b"99999999999999999999999 a=b\n",
        ] {
            assert!(
                matches!(read(bad), Err(Error::Record)),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    #[test]
    fn a_record_reads_at_every_width_of_its_length() {
        for width in [0, 1, 5, 6, 7, 95, 96, 97, 994, 995, 996] {
            let value = "v".repeat(width);
            let written = record("k", value.as_bytes());
            assert_eq!(
                read(&written).ok(),
                Some(vec![("k".to_owned(), value.into_bytes())]),
                "{width}"
            );
        }
    }

    #[test]
    fn the_last_record_counts_and_an_empty_one_is_none() {
        let read = read(&records(&[("uid", "1"), ("uid", "2"), ("gid", "")])).expect("records");
        assert_eq!(last(&read, "uid"), Some(&b"2"[..]));
        assert_eq!(last(&read, "gid"), None);
        assert_eq!(decimal(&read, "uid").ok(), Some(Some(2)));
        assert_eq!(decimal(&read, "size").ok(), Some(None));
        let bad = super::read(&records(&[("uid", "root"), ("size", "+5")])).expect("records");
        assert!(
            matches!(decimal(&bad, "uid"), Err(Error::RecordNumber(keyword)) if keyword == "uid")
        );
        assert!(decimal(&bad, "size").is_err());
    }

    #[test]
    fn a_time_is_taken_to_the_second_at_or_before_it() {
        for (value, second) in [
            ("1700000000", 1_700_000_000),
            ("1700000000.75", 1_700_000_000),
            ("-1.5", -2),
            ("-1.000", -1),
            ("-7", -7),
            ("0.", 0),
        ] {
            let read = read(&records(&[("mtime", value)])).expect("records");
            assert_eq!(seconds(&read, "mtime").ok(), Some(Some(second)), "{value}");
        }
        assert_eq!(seconds(&[], "mtime").ok(), Some(None));
        for value in ["", "-", "1.2x", "x", "--1", "99999999999999999999"] {
            let read = vec![("mtime".to_owned(), value.as_bytes().to_vec())];
            let answer = seconds(&read, "mtime");
            if value.is_empty() {
                assert_eq!(answer.ok(), Some(None));
            } else {
                assert!(answer.is_err(), "{value}");
            }
        }
    }
}
