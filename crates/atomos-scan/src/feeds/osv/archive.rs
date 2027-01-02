// SPDX-License-Identifier: Apache-2.0

//! OSV's archive of an ecosystem's records, read for one ecosystem as OSV
//! names it in a record: a Debian release (`Debian:13`), `crates.io` or
//! `Go`.
//!
//! OSV publishes every record of an ecosystem in one archive under the
//! ecosystem's name. Debian's, `Debian/all.zip`, holds every Debian
//! release's records, eighty thousand of them, and no longer is there one of
//! a release alone: the archive of `Debian:13` stopped on 2024-10-04 and was
//! still served two years later, unchanged (measurement 0135). A record
//! names the ecosystem it is about in each package it affects (`Debian:13`),
//! one record often naming several -- Debian's releases, each with its own
//! versions; Python's registry beside `crates.io` -- so a record is taken
//! for the ecosystem's packages alone, another ecosystem's never read as
//! this one's ([`osv::Affected`]).
//!
//! The archive is read where it is kept, an entry at a time, every entry a
//! record, and kept of it is only what a scan matches: the records that
//! affect a package of the ecosystem named among those wanted. And how
//! current the archive is for that ecosystem: the newest `modified` of all
//! of the ecosystem's records, wanted or not -- OSV rewrites Debian's every
//! few hours, so an archive whose newest is days old is frozen at its
//! source, however recently it was fetched. Every record of the ecosystem
//! says when it last changed, as the schema requires, or the archive does
//! not read for that ecosystem -- a record of another is judged by that
//! ecosystem's scan, and one OSV writes oddly for Debian 10 leaves a scan of
//! trixie as it was; a record that says a moment past this machine's clock
//! by more than clocks disagree dates nothing ([`crate::feeds::credible`]),
//! so that one record of a clock gone wrong neither makes a frozen archive
//! look current nor leaves a current one undated. Every entry is still an
//! OSV record, or the archive is none: which ecosystem an entry is of, only
//! the record says.

use std::collections::BTreeSet;
use std::io::{Read, Seek};
use std::time::SystemTime;

use atomos_archive_read::limits::Budget;
use atomos_archive_read::zip;
use atomos_security_documents::osv::{self, Record};

/// What a scan takes of an archive for one ecosystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ecosystem {
    /// Every record that affects a package of the ecosystem named among
    /// those wanted, in the archive's order.
    pub records: Vec<Record>,
    /// The newest credible `modified` of any record of the ecosystem, wanted
    /// or not: the moment the archive is current to for it. None where it
    /// holds no record of the ecosystem, or none credible.
    pub newest: Option<SystemTime>,
}

/// Why an archive does not read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It is no archive this reader reads, or an entry of it does not
    /// inflate.
    #[error("OSV's archive does not read")]
    Archive(#[from] zip::Error),
    /// An entry that is no OSV record.
    #[error("OSV's archive's entry {name} is no record")]
    Record {
        /// The entry.
        name: String,
        /// Its reader's error.
        #[source]
        error: osv::Error,
    },
    /// A record of the ecosystem whose `modified` is none, or no RFC 3339
    /// moment.
    #[error(
        "OSV's archive's entry {name}, a record of the ecosystem, says no moment it was \
         modified: {}",
        .modified.as_deref().unwrap_or("none")
    )]
    Modified {
        /// The entry.
        name: String,
        /// What it says, where it says anything.
        modified: Option<String>,
    },
}

/// What `input`, OSV's archive of an ecosystem, holds for `ecosystem` --
/// `Debian:13`, `crates.io`, `Go` -- of the packages `wanted`, read at
/// `now` by this machine's clock.
///
/// # Errors
///
/// [`Error`], for an archive that does not read, or an entry that is no
/// record or says no moment it was modified.
pub fn read(
    input: &mut (impl Read + Seek),
    ecosystem: &str,
    wanted: &BTreeSet<String>,
    now: SystemTime,
) -> Result<Ecosystem, Error> {
    let archive = zip::read(input, &super::bounds())?;
    let mut taken = Ecosystem {
        records: Vec::new(),
        newest: None,
    };
    for entry in &archive.entries {
        // Each record is held alone, dropped before the next is read: a
        // budget of its own, the most OSV's reader reads of one.
        let contents = entry.contents(input, &mut Budget::new(super::LARGEST))?;
        let record = osv::read(&contents).map_err(|error| Error::Record {
            name: entry.name.clone(),
            error,
        })?;
        let of_ecosystem = || {
            record
                .affected
                .iter()
                .filter(|affected| affected.package.ecosystem == ecosystem)
        };
        if of_ecosystem().next().is_none() {
            continue;
        }
        let modified = record
            .modified
            .as_deref()
            .and_then(crate::feeds::instant)
            .ok_or_else(|| Error::Modified {
                name: entry.name.clone(),
                modified: record.modified.clone(),
            })?;
        taken.newest = taken
            .newest
            .max(crate::feeds::credible(Some(modified), now));
        if of_ecosystem().any(|affected| wanted.contains(&affected.package.name)) {
            taken.records.push(record);
        }
    }
    Ok(taken)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::io::Cursor;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use atomos_archive::zip::{Header, Writer};
    use atomos_archive_read::zip;
    use atomos_json::{Value, json};
    use proptest::prelude::{any, proptest};

    use super::{Error, read};

    /// A ZIP archive of `records`, each a file named for its identifier, as
    /// OSV writes one: by atomos's own writer.
    fn archive(records: &[Value]) -> Vec<u8> {
        let mut writer = Writer::new(Cursor::new(Vec::new())).expect("a writer");
        for record in records {
            let name = format!("{}.json", record["id"].as_str().unwrap_or("broken"));
            let contents = record.to_string().into_bytes();
            let size = u64::try_from(contents.len()).expect("small");
            writer
                .put(&Header::file(&name), &mut &contents[..], size)
                .expect("written");
        }
        writer.finish().expect("finished").into_inner()
    }

    /// `record`, its `modified` the one given, or none.
    fn dated(mut record: Value, modified: Option<&str>) -> Value {
        match modified {
            Some(modified) => record["modified"] = modified.into(),
            None => {
                record
                    .as_object_mut()
                    .expect("an object")
                    .remove("modified");
            }
        }
        record
    }

    fn wanted(names: &[&str]) -> BTreeSet<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// A record of `id`, modified at `modified`, affecting `name` of
    /// `ecosystem`.
    fn record(id: &str, modified: &str, (ecosystem, name): (&str, &str)) -> Value {
        json!({
            "id": id,
            "modified": modified,
            "affected": [{"package": {"ecosystem": ecosystem, "name": name}}]
        })
    }

    /// OSV's record of the tracker's issue, as `Debian/all.zip` holds one:
    /// each release it names with its own fix.
    fn releases() -> Value {
        let fixed = |ecosystem: &str, version: &str| {
            json!({
                "package": {"ecosystem": ecosystem, "name": "openssh"},
                "ranges": [{"type": "ECOSYSTEM",
                            "events": [{"introduced": "0"}, {"fixed": version}]}]
            })
        };
        json!({
            "id": "DEBIAN-CVE-2026-1",
            "modified": "2026-12-20T15:00:06.906921739Z",
            "affected": [
                fixed("Debian:12", "1:9.2p1-2+deb12u8"),
                fixed("Debian:13", "1:10.0p1-7"),
                fixed("Debian:14", "1:10.2p1-1")
            ]
        })
    }

    /// 2026-12-20T18:30:07Z: when the archives here are read.
    fn received() -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(1_797_791_407)
    }

    #[test]
    fn the_releases_records_of_the_packages_wanted_are_kept_and_its_newest_moment_said() {
        let input = archive(&[
            releases(),
            // Of the release, but of a package not wanted: kept out, and yet
            // the newest of the release's.
            record(
                "DEBIAN-CVE-2026-2",
                "2026-12-20T18:00:07.062642614Z",
                ("Debian:13", "nginx"),
            ),
            // Newer still, but of another release alone: neither kept nor
            // counted.
            record(
                "DEBIAN-CVE-2026-3",
                "2026-12-20T18:20:00Z",
                ("Debian:14", "openssh"),
            ),
            // Of the release, but past the receipt by more than clocks
            // disagree: kept, and dating nothing.
            record(
                "DEBIAN-CVE-2026-4",
                "2026-12-20T19:30:08Z",
                ("Debian:13", "zlib"),
            ),
            record("DSA-1", "2024-07-01T13:00:00Z", ("Debian:13", "openssh")),
        ]);
        let release = read(
            &mut Cursor::new(input),
            "Debian:13",
            &wanted(&["openssh", "zlib"]),
            received(),
        )
        .expect("the archive");
        let kept: Vec<&str> = release
            .records
            .iter()
            .map(|record| record.id.as_str())
            .collect();
        assert_eq!(kept, ["DEBIAN-CVE-2026-1", "DEBIAN-CVE-2026-4", "DSA-1"]);
        // 2026-12-20T18:00:07.062642614Z, to the nanosecond.
        assert_eq!(
            release.newest,
            Some(UNIX_EPOCH + Duration::new(1_797_789_607, 62_642_614))
        );
        // Kept whole, every release's fix as the record holds it: matching
        // holds the release's alone ([`crate::matching`]).
        let ecosystems: Vec<&str> = release.records[0]
            .affected
            .iter()
            .map(|affected| affected.package.ecosystem.as_str())
            .collect();
        assert_eq!(ecosystems, ["Debian:12", "Debian:13", "Debian:14"]);
        // At the edge of the skew, a moment is credible still.
        let edge = read(
            &mut Cursor::new(archive(&[record(
                "DEBIAN-CVE-2026-4",
                "2026-12-20T19:30:07Z",
                ("Debian:13", "zlib"),
            )])),
            "Debian:13",
            &wanted(&[]),
            received(),
        )
        .expect("the archive");
        assert_eq!(edge.newest, Some(received() + crate::feeds::SKEW));
    }

    #[test]
    fn an_archive_of_no_credible_record_of_the_release_dates_nothing() {
        for records in [
            vec![record(
                "DEBIAN-CVE-2026-3",
                "2026-12-20T18:20:00Z",
                ("Debian:14", "openssh"),
            )],
            vec![record(
                "DEBIAN-CVE-2026-4",
                "2099-01-01T00:00:00Z",
                ("Debian:13", "openssh"),
            )],
            Vec::new(),
        ] {
            let release = read(
                &mut Cursor::new(archive(&records)),
                "Debian:13",
                &wanted(&[]),
                received(),
            )
            .expect("the archive");
            assert_eq!((release.records.len(), release.newest), (0, None));
        }
    }

    #[test]
    fn an_archive_that_does_not_read_or_holds_no_dated_record_is_refused_by_its_entry() {
        let refused = read(
            &mut Cursor::new(b"no archive".to_vec()),
            "Debian:13",
            &wanted(&[]),
            received(),
        )
        .expect_err("no archive");
        assert!(
            matches!(refused, Error::Archive(zip::Error::End)),
            "{refused:?}"
        );
        assert_eq!(
            atomos_error::said(&refused),
            "OSV's archive does not read: the ZIP archive has no end of central directory"
        );
        // No identifier: no record, whichever release it would be of.
        let refused = read(
            &mut Cursor::new(archive(&[json!({"modified": "2026-12-20T18:00:07Z",
                                              "affected": []})])),
            "Debian:13",
            &wanted(&[]),
            received(),
        )
        .expect_err("no record");
        assert!(
            matches!(&refused, Error::Record { name, .. } if name == "broken.json"),
            "{refused:?}"
        );
        assert!(
            atomos_error::said(&refused).starts_with(
                "OSV's archive's entry broken.json is no record: the OSV record does not read: "
            ),
            "{}",
            atomos_error::said(&refused)
        );
        // A record of the release that says no moment, or one that is none:
        // refused.
        for (modified, said) in [(None, "none"), (Some("yesterday"), "yesterday")] {
            let undated = dated(record("DSA-2", "", ("Debian:13", "zlib")), modified);
            let refused = read(
                &mut Cursor::new(archive(&[undated])),
                "Debian:13",
                &wanted(&[]),
                received(),
            )
            .expect_err("no moment");
            assert!(
                matches!(&refused, Error::Modified { name, modified: what }
                         if name == "DSA-2.json" && what.as_deref() == modified),
                "{refused:?}"
            );
            assert_eq!(
                refused.to_string(),
                format!(
                    "OSV's archive's entry DSA-2.json, a record of the ecosystem, says no moment \
                     it was modified: {said}"
                )
            );
        }
        // The same of another release alone: that release's scan judges it,
        // this one reads on.
        for modified in [None, Some("yesterday")] {
            let other = dated(record("DLA-2", "", ("Debian:10", "zlib")), modified);
            let release = read(
                &mut Cursor::new(archive(&[other, releases()])),
                "Debian:13",
                &wanted(&["openssh"]),
                received(),
            )
            .expect("the archive, read on");
            assert_eq!(release.records.len(), 1, "{modified:?}");
            assert!(release.newest.is_some());
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_bytes_end_in_a_release_or_its_error(bytes in any::<Vec<u8>>()) {
            let _ = read(&mut Cursor::new(bytes), "Debian:13", &wanted(&["openssh"]), received());
        }
    }
}
