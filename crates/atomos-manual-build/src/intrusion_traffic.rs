// SPDX-License-Identifier: Apache-2.0

//! The corpus of atomos's own traffic generator for the pinned ET Open set
//! (roadmap M5.255): `cargo xtask intrusion-rules traffic --into <dir>`
//! reads every enabled rule of the vendored archive against Suricata 8's
//! variables and ET's classes, has `atomos-traffic-synthesis` make each
//! rule's flows and the evasions, and writes each capture, the manifest
//! (`manifest.tsv`), the rules not satisfied (`unsatisfied.tsv`) and the
//! evasions' probe rules (`probes.rules`) into the directory -- the corpus
//! the own engine and Suricata are compared on. Nothing is fetched: the
//! set is the pinned one. Each capture is written as it is made, and the
//! directory must hold nothing before: no capture of an earlier corpus is
//! left among the new one's, and none of anything else is taken away.

use std::io::{Cursor, Write as _};
use std::path::{Path, PathBuf};

use atomos_archive_decoder::{Bounds, PRESET_MEMORY, decode};
use atomos_archive_methods::Gzip;
use atomos_intrusion_rules::{Classifications, Context, Rule, Variables, rules};
use atomos_syscall_process::replacement::{self, Attributes, Existing};
use atomos_traffic_synthesis::corpus::{Corpus, Unmade, corpus};
use atomos_traffic_synthesis::evasion;

use crate::intrusion_rules::FIXTURES;

/// The most bytes the pinned archive unpacks to: five times the 53 MB of
/// version 11363, as its refresh bounds it.
const MOST_UNPACKED: u64 = 256 << 20;

atomos_error::error! {
    /// Why the corpus was not written.
    #[derive(Debug)]
    pub(crate) enum Error {
        /// The pinned archive was not read.
        #[error("the pinned ET Open archive {path}: {why}", path = path.display())]
        Unread {
            /// The archive.
            path: PathBuf,
            /// Why.
            why: String,
        },
        /// A flow of the corpus was not made.
        #[error("the corpus was not made")]
        Unmade(#[source] evasion::Unwritten),
        /// The seed given is no whole number a seed can be.
        #[error("--seed {given}: a seed is a whole number from 0 to 18446744073709551615")]
        Seed {
            /// The seed, as it was given.
            given: String,
        },
        /// The directory holds something already.
        #[error(
            "{path} is not empty: the corpus is written into an empty directory only, so that no \
             capture of an earlier one is left among its own", path = path.display()
        )]
        Occupied {
            /// The directory.
            path: PathBuf,
        },
        /// A row of the manifest or of the list was not written.
        #[error("a row of the corpus's lists")]
        Row(#[from] atomos_tsv::Unwritable),
        /// A file of the corpus was not written.
        #[error("writing {path}", path = path.display())]
        File {
            /// The file.
            path: PathBuf,
            /// Why it failed.
            #[source]
            source: std::io::Error,
        },
    }
}

/// The pinned set's enabled rules, in the archive's order of its files,
/// read against Suricata 8's variables and ET's own classes; the rules the
/// reader refuses are left out, as the census counts them.
pub(crate) fn pinned_rules(workspace: &Path) -> Result<Vec<Rule>, Error> {
    let path = workspace.join(FIXTURES).join("emerging.rules.tar.gz");
    let unread = |why: String| Error::Unread {
        path: path.clone(),
        why,
    };
    let archive = std::fs::read(&path).map_err(|error| unread(atomos_error::said(&error)))?;
    let unpacked = decode(
        Gzip::default(),
        &archive,
        Bounds {
            expanded_bytes: MOST_UNPACKED,
            memory_bytes: PRESET_MEMORY,
        },
    )
    .map_err(|error| unread(atomos_error::said(&error)))?;
    let mut reader = atomos_archive_read::tar::Reader::new(Cursor::new(unpacked));
    let mut files = Vec::new();
    let mut classes = String::new();
    while let Some(member) = reader
        .next_member()
        .map_err(|error| unread(atomos_error::said(&error)))?
    {
        let bytes = reader
            .contents(member.size)
            .map_err(|error| unread(atomos_error::said(&error)))?;
        let text = String::from_utf8_lossy(&bytes).into_owned();
        if member.name == b"rules/classification.config" {
            classes = text;
        } else if member.name.ends_with(b".rules") {
            files.push(text);
        }
    }
    let context = Context {
        variables: Variables::suricata(),
        classifications: Classifications::read(&classes)
            .map_err(|error| unread(atomos_error::said(&error)))?,
    };
    Ok(files
        .iter()
        .flat_map(|text| rules(text, &context).rules)
        .map(|carried| carried.rule)
        .collect())
}

/// The seed `given` (`--seed`), read as a number; 1 where none is given,
/// the seed the pinned set's census was drawn from.
///
/// # Errors
///
/// [`Error::Seed`]: `given` is no whole number from 0 to `u64::MAX`.
pub(crate) fn seed(given: Option<&str>) -> Result<u64, Error> {
    given.map_or(Ok(1), |given| {
        given.parse().map_err(|_| Error::Seed {
            given: given.to_owned(),
        })
    })
}

/// The corpus of the pinned set drawn from `seed`, written into `into`,
/// made where it is not there and refused where it holds anything: each
/// capture as it is made, then `manifest.tsv`, `unsatisfied.tsv` and
/// `probes.rules`. What was written.
pub(crate) fn write(workspace: &Path, into: &Path, seed: u64) -> Result<Corpus, Error> {
    let set = pinned_rules(workspace)?;
    let file = |source| Error::File {
        path: into.to_owned(),
        source,
    };
    std::fs::create_dir_all(into).map_err(file)?;
    // Whether the listing holds any entry: its order decides nothing
    // (CONTRIBUTING.md §5d rule 41).
    if std::fs::read_dir(into).map_err(file)?.next().is_some() {
        return Err(Error::Occupied {
            path: into.to_owned(),
        });
    }
    let made = corpus(&set, seed, |entry, capture| {
        let path = into.join(&entry.file);
        let bytes = capture.written().map_err(|error| Error::File {
            path: path.clone(),
            source: std::io::Error::other(atomos_error::said(&error)),
        })?;
        written(&path, &bytes)
    })
    .map_err(|unmade| match unmade {
        Unmade::Evasions(error) => Error::Unmade(error),
        Unmade::Kept(error) => error,
    })?;
    written(&into.join("manifest.tsv"), made.manifest()?.as_bytes())?;
    written(
        &into.join("unsatisfied.tsv"),
        made.unsatisfied()?.as_bytes(),
    )?;
    written(&into.join("probes.rules"), evasion::PROBES.as_bytes())?;
    Ok(made)
}

/// What `corpus`, written into `into`, holds: its captures, the rules they
/// raise or not, the evasions, the rules not satisfied and the five words
/// most of them are refused by.
pub(crate) fn summary(corpus: &Corpus, into: &Path) -> String {
    let evasions = corpus
        .entries
        .iter()
        .filter(|entry| entry.file.starts_with("evasion-"))
        .count();
    let rules = corpus
        .entries
        .iter()
        .filter(|entry| !entry.file.starts_with("evasion-"))
        .map(|entry| (entry.gid, entry.sid))
        .collect::<std::collections::BTreeSet<_>>()
        .len();
    let most = corpus
        .counts()
        .iter()
        .take(5)
        .map(|(word, count)| format!("{word} ({count})"))
        .collect::<Vec<_>>()
        .join(", ");
    let total = corpus.entries.len();
    format!(
        "{total} captures written into {}: {} cases of {rules} rules and {evasions} evasions; {} \
         rules not satisfied, the most for: {most}",
        into.display(),
        total - evasions,
        corpus.refused.len(),
    )
}

/// `bytes` written to `path`, replacing it.
fn written(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    replacement::replace(
        path,
        Attributes::mode(0o644),
        Existing::Replaced,
        |mut file| file.write_all(bytes),
    )
    .map_err(|source| Error::File {
        path: path.to_owned(),
        source,
    })
}

#[cfg(test)]
mod tests {
    //! The corpus written for a workspace of a small pinned set; the
    //! pinned set's own is counted by `atomos-traffic-synthesis`'s census.

    use std::convert::Infallible;

    use atomos_traffic_synthesis::corpus::corpus;

    use super::{Error, pinned_rules, summary, write};
    use crate::intrusion_rules::FIXTURES;
    use crate::intrusion_rules::tests::{gzipped, tar};

    /// A workspace whose pinned archive holds `rules` alone.
    fn workspace_of(rules: &str) -> tempfile::TempDir {
        let workspace = tempfile::tempdir().expect("a workspace");
        let fixtures = workspace.path().join(FIXTURES);
        std::fs::create_dir_all(&fixtures).expect("made");
        std::fs::write(
            fixtures.join("emerging.rules.tar.gz"),
            gzipped(&tar(&[
                (
                    "rules/classification.config",
                    b"config classification: trojan-activity,A Network Trojan was detected,1\n",
                ),
                ("rules/emerging-test.rules", rules.as_bytes()),
                ("rules/LICENSE", b"BSD"),
            ])),
        )
        .expect("written");
        workspace
    }

    /// Verifies: REQ-IDS-38. Technique: example. Oracle: specification
    /// (the corpus's directory: a capture for each row of the manifest,
    /// the rules not satisfied listed, the probes beside them).
    #[test]
    fn the_corpus_of_the_pinned_set_is_written_into_its_directory() {
        let workspace = workspace_of("\
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:\"one\"; flow:established,to_server; http.uri; content:\"/gate\"; classtype:trojan-activity; sid:2000001; rev:1;)
# alert tcp any any -> any any (msg:\"off\"; content:\"x\"; sid:2000002; rev:1;)
alert tcp any any -> any any (msg:\"two\"; content:\"x\"; pcre:\"/x/\"; sid:2000003; rev:1;)
");
        let set = pinned_rules(workspace.path()).expect("read");
        assert_eq!(set.len(), 2);
        let into = workspace.path().join("corpus");
        let made = write(workspace.path(), &into, 3).expect("written");
        assert_eq!(made.refused.len(), 1);
        let mut captures = Vec::new();
        corpus(&set, 3, |entry, capture| {
            captures.push((entry.clone(), capture.written().expect("written")));
            Ok::<(), Infallible>(())
        })
        .expect("made again");
        assert_eq!(captures.len(), made.entries.len());
        for (entry, bytes) in &captures {
            let read = std::fs::read(into.join(&entry.file)).expect("a capture");
            assert_eq!(&read, bytes, "{}", entry.file);
        }
        let manifest = std::fs::read_to_string(into.join("manifest.tsv")).expect("the manifest");
        assert_eq!(manifest, made.manifest().expect("written"));
        assert!(manifest.contains("1-2000001-positive.pcap"));
        let unsatisfied = std::fs::read_to_string(into.join("unsatisfied.tsv")).expect("the list");
        assert!(unsatisfied.contains("2000003\tkeyword pcre"));
        let probes = std::fs::read_to_string(into.join("probes.rules")).expect("the probes");
        assert_eq!(probes, atomos_traffic_synthesis::evasion::PROBES);
        let said = summary(&made, &into);
        assert!(
            said.contains(" of 1 rules and ") && said.ends_with("the most for: keyword pcre (1)"),
            "{said}"
        );
        // A workspace without the pinned archive is said by its path.
        let empty = tempfile::tempdir().expect("a workspace");
        let refused = pinned_rules(empty.path()).expect_err("no archive");
        assert!(refused.to_string().contains("emerging.rules.tar.gz"));
    }

    /// Verifies: REQ-IDS-38. Technique: partition. Oracle: specification
    /// (an earlier corpus's captures are not left among a new one's): a
    /// directory that holds anything, a capture of an earlier corpus or a
    /// file of another, is refused and left as it was; an empty one is
    /// written.
    #[test]
    fn a_directory_that_holds_anything_is_refused() {
        let workspace = workspace_of(
            "alert tcp any any -> any any (msg:\"one\"; content:\"x\"; sid:2000004; rev:1;)\n",
        );
        let into = workspace.path().join("corpus");
        for left in ["1-2000009-positive.pcap", "notes.txt"] {
            std::fs::create_dir_all(&into).expect("made");
            std::fs::write(into.join(left), b"kept").expect("written");
            let refused = write(workspace.path(), &into, 1).expect_err("not empty");
            assert!(matches!(&refused, Error::Occupied { path } if *path == into));
            let held: Vec<_> = std::fs::read_dir(&into)
                .expect("listed")
                .map(|entry| entry.expect("an entry").file_name())
                .collect();
            assert_eq!(held, [left]);
            assert_eq!(std::fs::read(into.join(left)).expect("kept"), b"kept");
            std::fs::remove_file(into.join(left)).expect("removed");
        }
        write(workspace.path(), &into, 1).expect("written into the empty directory");
        assert!(into.join("manifest.tsv").exists());
    }
}
