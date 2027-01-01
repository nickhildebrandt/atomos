// SPDX-License-Identifier: Apache-2.0

//! The file NVD writes beside each feed, `<feed>.meta`: lines of
//! `key:value` saying when the feed last changed, how large it is unpacked,
//! and its SHA-256 unpacked -- what a feed fetched is held to. The
//! `.meta` of NVD's feed of recent changes says when NVD last published at
//! all ([`crate::feeds::Dating::NewestPublication`]).

use std::time::SystemTime;

/// What a feed's `.meta` file says of it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    /// When the feed last changed, as NVD's `lastModifiedDate` says it, in
    /// NVD's zone: `2026-12-10T03:04:12-05:00`.
    pub modified: SystemTime,
    /// How large the feed is, unpacked.
    pub size: u64,
    /// Its SHA-256, unpacked, in lowercase hexadecimal.
    pub sha256: String,
}

atomos_error::error! {
    /// Why a `.meta` file does not read.
    #[error("NVD's .meta file does not say {0}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unsaid(pub &'static str);
}

/// What the `.meta` file `input` says: lines of `key:value`.
///
/// # Errors
///
/// [`Unsaid`], for a file that does not say the feed's modification, size
/// or SHA-256 -- or says one in a form it is not: a modification RFC 3339
/// does not read among them.
pub fn read(input: &str) -> Result<Meta, Unsaid> {
    let field = |name: &'static str| {
        input
            .lines()
            .find_map(|line| line.trim().strip_prefix(name)?.strip_prefix(':'))
            .map(str::trim)
            .filter(|value| !value.is_empty())
            .ok_or(Unsaid(name))
    };
    let sha256 = field("sha256")?.to_ascii_lowercase();
    if sha256.len() != 64 || !sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(Unsaid("sha256"));
    }
    Ok(Meta {
        modified: crate::feeds::instant(field("lastModifiedDate")?)
            .ok_or(Unsaid("lastModifiedDate"))?,
        size: field("size")?.parse().map_err(|_| Unsaid("size"))?,
        sha256,
    })
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, UNIX_EPOCH};

    use proptest::prelude::{any, proptest};

    use super::{Unsaid, read};

    #[test]
    fn a_meta_file_says_the_size_and_digest_of_its_feed_unpacked() {
        let said = read(
            "lastModifiedDate:2026-12-10T03:04:12-05:00\r\nsize:294863771\r\nzipSize:25226514\r\n\
             gzSize:25226378\r\nsha256:8CEED23274C2C1AB207B6CFFCF13A71C2105D9331E8FF25C053BDBF85238224E\r\n",
        )
        .expect("a meta file");
        // 08:04:12 in UTC.
        assert_eq!(
            said.modified,
            UNIX_EPOCH + Duration::from_secs(1_796_889_852)
        );
        assert_eq!(said.size, 294_863_771);
        assert_eq!(
            said.sha256,
            "8ceed23274c2c1ab207b6cffcf13a71c2105d9331e8ff25c053bdbf85238224e"
        );
        let whole =
            "lastModifiedDate:2026-12-10T03:04:12Z\nsize:1\nsha256:".to_owned() + &"a".repeat(64);
        assert!(read(&whole).is_ok());
        for (broken, unsaid) in [
            (
                "size:1\nsha256:".to_owned() + &"a".repeat(64),
                "lastModifiedDate",
            ),
            (
                "lastModifiedDate:x\nsize:1\nsha256:".to_owned() + &"a".repeat(64),
                "lastModifiedDate",
            ),
            (
                "lastModifiedDate:2026-12-10T03:04:12Z\nsize:many\nsha256:".to_owned()
                    + &"a".repeat(64),
                "size",
            ),
            (
                "lastModifiedDate:x\nsize:1\nsha256:".to_owned() + &"g".repeat(64),
                "sha256",
            ),
            (
                "lastModifiedDate:x\nsize:1\nsha256:abc".to_owned(),
                "sha256",
            ),
            ("lastModifiedDate:x\nsize:1\nsha256:".to_owned(), "sha256"),
        ] {
            assert_eq!(read(&broken), Err(Unsaid(unsaid)), "{broken}");
        }
        assert_eq!(
            Unsaid("size").to_string(),
            "NVD's .meta file does not say size"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_text_is_read_or_refused_and_never_panics(text in any::<String>()) {
            let _ = read(&text);
        }
    }
}
