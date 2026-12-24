// SPDX-License-Identifier: Apache-2.0
//
// From rar-reader 0.1.0 by Josh Lambert, under the 2-clause BSD licence
// (its notice is in this crate's ATTRIBUTION.md). Adopted and changed for
// atomos as decision 0339 records.

//! The names of a set's volumes, from its first's.

/// The file name of the volume of `index` -- 0 for the first -- of the set
/// whose first volume's file name is `first`, by either of RAR's two
/// schemes:
///
/// - `name.part1.rar`, `name.part2.rar`, and on, the digits as many as the
///   first's (`part01`, `part001`), RAR 3's scheme and later ones';
/// - `name.rar`, `name.r00`, `name.r01` to `name.r99`, then `name.s00`, and
///   on to `name.z99`, the scheme before it.
///
/// A self-extracting first volume, `name.exe` or `name.part1.exe`, goes on
/// with `.rar` names; the case of the first's extension is kept. It answers
/// none where the numbering runs out. A file name alone, never a path: the
/// caller opens it beside the first, where it opens files.
#[must_use]
pub fn volume_name(first: &[u8], index: u32) -> Option<Vec<u8>> {
    if index == 0 {
        return Some(first.to_vec());
    }
    let (stem, extension) = match first.iter().rposition(|&byte| byte == b'.') {
        Some(dot) => (&first[..dot], &first[dot + 1..]),
        None => (first, &b""[..]),
    };
    let upper = extension.first().is_some_and(u8::is_ascii_uppercase);
    let mut name = Vec::with_capacity(first.len() + 4);
    if let Some((base, marker, digits)) = part_number(stem) {
        let number = digits
            .iter()
            .try_fold(0u64, |number, digit| {
                number.checked_mul(10)?.checked_add(u64::from(digit - b'0'))
            })?
            .checked_add(u64::from(index))?;
        name.extend_from_slice(base);
        name.extend_from_slice(marker);
        name.extend_from_slice(format!("{number:0width$}", width = digits.len()).as_bytes());
        name.extend_from_slice(if upper { b".RAR" } else { b".rar" });
    } else {
        let letter = b'r'.checked_add(u8::try_from((index - 1) / 100).ok()?)?;
        if letter > b'z' {
            return None;
        }
        name.extend_from_slice(stem);
        name.push(b'.');
        name.push(if upper {
            letter.to_ascii_uppercase()
        } else {
            letter
        });
        name.extend_from_slice(format!("{:02}", (index - 1) % 100).as_bytes());
    }
    Some(name)
}

/// `name.part12` split into `name`, `.part` as it is written, and `12`.
fn part_number(stem: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let dot = stem.iter().rposition(|&byte| byte == b'.')?;
    let tail = &stem[dot + 1..];
    let (word, digits) = tail.split_at_checked(4)?;
    if !word.eq_ignore_ascii_case(b"part")
        || digits.is_empty()
        || !digits.iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    Some((&stem[..dot], &stem[dot..dot + 5], digits))
}

#[cfg(test)]
mod tests {
    use super::volume_name;

    /// The name of volume `index` after `first`, as text.
    fn named(first: &str, index: u32) -> Option<String> {
        volume_name(first.as_bytes(), index).map(|name| String::from_utf8_lossy(&name).into_owned())
    }

    #[test]
    fn the_part_scheme_counts_on_in_the_first_s_width_and_case() {
        assert_eq!(named("x.part1.rar", 0).as_deref(), Some("x.part1.rar"));
        assert_eq!(named("x.part1.rar", 1).as_deref(), Some("x.part2.rar"));
        assert_eq!(named("x.part9.rar", 1).as_deref(), Some("x.part10.rar"));
        assert_eq!(named("x.part01.rar", 9).as_deref(), Some("x.part10.rar"));
        assert_eq!(
            named("x.part0001.rar", 3).as_deref(),
            Some("x.part0004.rar")
        );
        assert_eq!(named("X.PART1.RAR", 1).as_deref(), Some("X.PART2.RAR"));
        assert_eq!(named("x.part1.exe", 1).as_deref(), Some("x.part2.rar"));
        assert_eq!(
            named("my.mod.part3.rar", 2).as_deref(),
            Some("my.mod.part5.rar")
        );
    }

    #[test]
    fn the_older_scheme_runs_from_r00_to_z99_and_no_further() {
        assert_eq!(named("x.rar", 1).as_deref(), Some("x.r00"));
        assert_eq!(named("x.rar", 100).as_deref(), Some("x.r99"));
        assert_eq!(named("x.rar", 101).as_deref(), Some("x.s00"));
        assert_eq!(named("X.RAR", 2).as_deref(), Some("X.R01"));
        assert_eq!(named("x.exe", 1).as_deref(), Some("x.r00"));
        assert_eq!(named("x", 1).as_deref(), Some("x.r00"));
        assert_eq!(named("x.partly.rar", 1).as_deref(), Some("x.partly.r00"));
        assert_eq!(named("x.part.rar", 1).as_deref(), Some("x.part.r00"));
        assert_eq!(named("x.rar", 900).as_deref(), Some("x.z99"));
        assert_eq!(named("x.rar", 901), None);
        assert_eq!(named("x.rar", u32::MAX), None);
    }

    #[test]
    fn a_number_past_what_counts_ends_the_numbering() {
        assert_eq!(named("x.part99999999999999999999.rar", 1), None);
        assert_eq!(named("x.part18446744073709551615.rar", 1), None);
    }
}
