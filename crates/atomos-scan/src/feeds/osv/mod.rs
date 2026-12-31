// SPDX-License-Identifier: Apache-2.0

//! OSV's feed: an ecosystem's records, as OSV publishes them in one ZIP
//! archive, `all.zip`, a JSON file each -- every record read by OSV's one
//! reader ([`atomos_security_documents::osv`], decision 0281) -- read by
//! atomos's own reader of archives (decision 0135) within [`bounds`]: no
//! record larger than [`LARGEST`], no more than [`ALL`] together, no
//! central directory larger than [`DIRECTORY`]. The archive of an
//! ecosystem is read for one ecosystem's records, as a record names it -- a
//! Debian release, `crates.io`, `Go` -- by [`archive`].

use atomos_archive_read::limits::Limits;

/// The most an entry of OSV's archive may inflate to: the most OSV's
/// reader reads of a record.
pub const LARGEST: u64 = atomos_security_documents::osv::BYTES;

/// The most every entry of OSV's archive may inflate to, all of them
/// together: Debian's eighty-two thousand records, every release's, are
/// 321 megabytes (measurement 0135).
pub const ALL: u64 = 2 << 30;

/// The largest central directory of OSV's archive read: Debian's, every
/// release's, is under six megabytes (measurement 0135).
pub const DIRECTORY: u64 = 256 << 20;

/// The bounds OSV's archive of an ecosystem is read within: [`LARGEST`],
/// [`ALL`] and [`DIRECTORY`], and the reader's own for the rest.
#[must_use]
pub fn bounds() -> Limits {
    Limits {
        entry_bytes: LARGEST,
        expanded_bytes: ALL,
        metadata_bytes: DIRECTORY,
        ..Limits::default()
    }
}

pub mod archive;

#[cfg(test)]
mod tests {
    use std::io::{Cursor, Read as _};

    use atomos_archive::zip::{Header, Writer};
    use atomos_archive_read::zip::{self, Archive, Error};

    use super::{ALL, DIRECTORY, LARGEST, bounds};

    /// An archive of `records`, each a name and its contents, deflated by
    /// atomos's own writer.
    fn archive(records: &[(&str, &[u8])]) -> Vec<u8> {
        let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
        for (name, contents) in records {
            let size = u64::try_from(contents.len()).expect("small");
            writer
                .put(&Header::file(name), &mut &contents[..], size)
                .expect("written");
        }
        writer.finish().expect("finished").into_inner()
    }

    /// The archive `bytes` hold, read within OSV's bounds.
    fn bounded(bytes: &[u8]) -> Result<Archive, Error> {
        zip::read(&mut Cursor::new(bytes), &bounds())
    }

    /// Where the central directory of the archive `bytes`, which has no
    /// comment, starts.
    fn directory(bytes: &[u8]) -> usize {
        let end = bytes.len() - 22;
        let at = u32::from_le_bytes(bytes[end + 16..end + 20].try_into().expect("four"));
        usize::try_from(at).expect("small")
    }

    #[test]
    fn a_record_that_says_it_is_larger_than_a_record_is_refused() {
        let mut bytes = archive(&[("CVE-2024-6387.json", b"{}")]);
        assert!(bounded(&bytes).is_ok());
        // The directory's record says the file inflates to past LARGEST.
        let at = directory(&bytes) + 24;
        let past = u32::try_from(LARGEST + 1).expect("small");
        bytes[at..at + 4].copy_from_slice(&past.to_le_bytes());
        let refused = bounded(&bytes);
        assert!(
            matches!(&refused, Err(Error::Large { limit, .. }) if *limit == LARGEST),
            "{refused:?}"
        );
    }

    #[test]
    fn a_directory_larger_than_any_osv_writes_is_refused() {
        let mut bytes = archive(&[("CVE-2024-6387.json", b"{}")]);
        let end = bytes.len() - 22;
        let past = u32::try_from(DIRECTORY + 1).expect("small");
        bytes[end + 12..end + 16].copy_from_slice(&past.to_le_bytes());
        let refused = bounded(&bytes);
        assert!(
            matches!(&refused, Err(Error::Metadata { limit }) if *limit == DIRECTORY),
            "{refused:?}"
        );
    }

    #[test]
    fn records_that_inflate_to_more_than_an_archive_s_worth_together_are_refused() {
        // One record as large as a record may be, deflated once.
        let mut one = Writer::new(Cursor::new(Vec::new())).expect("a writer");
        one.put(
            &Header::file("0.json"),
            &mut std::io::repeat(0).take(LARGEST),
            LARGEST,
        )
        .expect("written");
        let mut one = one.finish().expect("finished");
        let largest = zip::read(&mut one, &bounds()).expect("an archive").entries;
        // Its bytes copied: as many as make ALL are read, one more is not.
        for (count, refused) in [(ALL / LARGEST, false), (ALL / LARGEST + 1, true)] {
            let mut many = Writer::new(Cursor::new(Vec::new())).expect("a writer");
            for at in 0..count {
                many.copy(&mut one, &largest[0].stored(), &format!("{at}.json"))
                    .expect("copied");
            }
            let bytes = many.finish().expect("finished").into_inner();
            let read = bounded(&bytes);
            if refused {
                assert!(
                    matches!(&read, Err(Error::Expanded { limit }) if *limit == ALL),
                    "{read:?}"
                );
            } else {
                assert_eq!(read.expect("an archive").entries.len() as u64, count);
            }
        }
    }
}
