// SPDX-License-Identifier: Apache-2.0

//! What a machine says of its version to an administrator who asks
//! (decision 0098): the report `atomos publish` reads before it pushes
//! anything, and again after each hop until the version it pushed runs,
//! proven and marked good.
//!
//! Text, a line each, in this order and nothing else:
//!
//! ```text
//! atomos-report
//! project office
//! machine gw
//! version 20261213T1200Z
//! proven yes
//! root-hash 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08
//! boot good
//! minimum 2026-12-13
//! ```
//!
//! The project and the machine the image was built for, which the
//! administrator's command holds to the machine it means before a byte is
//! pushed -- the first of the two checks of the right machine, the
//! machine's own refusal of a manifest for another being the second; the
//! version systemd-boot started, and whether the manifest beside its UKI
//! proves it (decision 0078) -- `proven no`, where it does not, and the
//! version is a name nothing signs; the root hash the system was verified
//! against, as the kernel shows the verified root's identifier; whether
//! that version is on trial -- its UKI's name on the ESP still counting its
//! boots, while no update is written -- or good; and the day of the minimum
//! version the TPM holds, `unread` where the floor's unit left none.
//!
//! What vouches for it is the connection it is read over: mutual TLS with
//! the machine's receiver, whose key the administrator's command pins
//! (decision 0098). A quote of the TPM over
//! it, which would vouch for the running system itself, needs the machine's
//! attestation key enrolled (roadmap M18.9), and is not made yet.

use std::fmt::Write as _;

use atomos_vault::administrator::Day;

/// The report's first line: what it is, by its name alone -- no number of
/// a form, as none is written before 1.0 (Q-535).
pub const FIRST_LINE: &str = "atomos-report";

/// The longest report a reader takes: a few hundred bytes are one.
pub const LARGEST: u64 = 4096;

/// Where the version that runs is in its life.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Boot {
    /// On trial: its UKI still counts its boots, and nothing is written
    /// into the free slot until a boot of it completes.
    OnTrial,
    /// Marked good, or never on trial: the next version may be written.
    Good,
}

impl Boot {
    /// Its word in the report.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::OnTrial => "on-trial",
            Self::Good => "good",
        }
    }
}

/// What a report says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Report {
    /// The project the image was built for.
    pub project: String,
    /// The machine, as the project names it.
    pub machine: String,
    /// The version systemd-boot started.
    pub version: String,
    /// Whether the manifest beside its UKI proves it.
    pub proven: bool,
    /// The root hash the running system was verified against.
    pub root_hash: [u8; 32],
    /// Where the version is in its life.
    pub boot: Boot,
    /// The day of the minimum version the TPM holds: none where the floor's
    /// unit left none to read.
    pub minimum: Option<Day>,
}

impl Report {
    /// Its lines, in their one way of being written.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = format!(
            "{FIRST_LINE}\nproject {}\nmachine {}\nversion {}\nproven {}\nroot-hash {}\nboot {}\n",
            self.project,
            self.machine,
            self.version,
            if self.proven { "yes" } else { "no" },
            hex::encode(self.root_hash),
            self.boot.word(),
        );
        let _ = writeln!(
            text,
            "minimum {}",
            self.minimum
                .map_or_else(|| "unread".to_owned(), |day| day.to_string())
        );
        text
    }

    /// Whether it shows `version` running, proven, and marked good: the
    /// moment the next hop of a chain may be pushed.
    #[must_use]
    pub fn settled_on(&self, version: &str) -> bool {
        self.version == version && self.proven && self.boot == Boot::Good
    }
}

/// Why a report does not read.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// Not text.
    #[error("the machine's report is not text")]
    Text,
    /// A first line that is not the format's name.
    #[error("line 1 of the machine's report is not {FIRST_LINE:?}")]
    Name,
    /// A line that is not the one expected there.
    #[error("line {line} of the machine's report is not {expected}")]
    Line {
        /// Its number, from one.
        line: usize,
        /// What was expected there.
        expected: &'static str,
    },
    /// More than its lines.
    #[error("the machine's report goes on after its last line")]
    Longer,
}

/// The report `bytes` hold.
///
/// # Errors
///
/// [`Error`] for anything that is not every line in its one way of being
/// written, in order, and nothing after them.
pub fn read(bytes: &[u8]) -> Result<Report, Error> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Text)?;
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    // Line `number`, from one, whole and beginning with `key` and a space:
    // what follows, and the refusal of it as not `expected`.
    let line = |number: usize, key: &str, expected: &'static str| {
        let refused = || Error::Line {
            line: number,
            expected,
        };
        lines
            .get(number - 1)
            .and_then(|line| line.strip_suffix('\n'))
            .and_then(|whole| whole.strip_prefix(key))
            .and_then(|rest| rest.strip_prefix(' '))
            .map(|value| (value, refused()))
            .ok_or_else(refused)
    };
    if lines.first() != Some(&format!("{FIRST_LINE}\n").as_str()) {
        return Err(Error::Name);
    }
    let (project, refused) = line(2, "project", "the project's name, `project <name>`")?;
    let project = crate::manifest::well_named(project).ok_or(refused)?;
    let (machine, refused) = line(3, "machine", "the machine's name, `machine <name>`")?;
    let machine = crate::manifest::well_named(machine).ok_or(refused)?;
    let (version, refused) = line(4, "version", "the version that runs, `version <moment>`")?;
    if !crate::manifest::is_version(version) {
        return Err(refused);
    }
    let (proven, refused) = line(
        5,
        "proven",
        "whether it is proven, `proven yes` or `proven no`",
    )?;
    let proven = match proven {
        "yes" => true,
        "no" => false,
        _ => return Err(refused),
    };
    let (root_hash, refused) = line(
        6,
        "root-hash",
        "the root hash, `root-hash <64 hexadecimal digits>`",
    )?;
    let root_hash = crate::manifest::sha256(root_hash).ok_or(refused)?;
    let (boot, refused) = line(
        7,
        "boot",
        "where the version is, `boot on-trial` or `boot good`",
    )?;
    let boot = match boot {
        "on-trial" => Boot::OnTrial,
        "good" => Boot::Good,
        _ => return Err(refused),
    };
    let (minimum, refused) = line(
        8,
        "minimum",
        "the minimum version's day, `minimum <yyyy-mm-dd>` or `minimum unread`",
    )?;
    let minimum = match minimum {
        "unread" => None,
        day => Some(
            day.parse::<Day>()
                .ok()
                .filter(|parsed| parsed.to_string() == day)
                .ok_or(refused)?,
        ),
    };
    if lines.len() > 8 {
        return Err(Error::Longer);
    }
    Ok(Report {
        project,
        machine,
        version: version.to_owned(),
        proven,
        root_hash,
        boot,
        minimum,
    })
}

#[cfg(test)]
mod tests {
    use super::{Boot, Error, FIRST_LINE, Report, read};

    fn report() -> Report {
        Report {
            project: "office".to_owned(),
            machine: "gw".to_owned(),
            version: "20261213T1200Z".to_owned(),
            proven: true,
            root_hash: [0xab; 32],
            boot: Boot::Good,
            minimum: Some("2026-12-13".parse().expect("a day")),
        }
    }

    #[test]
    fn a_report_reads_back_as_it_was_written() {
        let written = report().text();
        assert_eq!(
            written,
            format!(
                "atomos-report\nproject office\nmachine gw\nversion 20261213T1200Z\n\
                 proven yes\nroot-hash {}\nboot good\nminimum 2026-12-13\n",
                "ab".repeat(32)
            )
        );
        assert_eq!(read(written.as_bytes()), Ok(report()));
        let unsettled = Report {
            proven: false,
            boot: Boot::OnTrial,
            minimum: None,
            ..report()
        };
        let text = unsettled.text();
        assert!(text.contains("proven no\n"), "{text}");
        assert!(text.ends_with("boot on-trial\nminimum unread\n"), "{text}");
        assert_eq!(read(text.as_bytes()), Ok(unsettled));
    }

    #[test]
    fn the_next_hop_waits_for_its_version_proven_and_marked_good() {
        assert!(report().settled_on("20261213T1200Z"));
        assert!(!report().settled_on("20261214T1200Z"));
        let on_trial = Report {
            boot: Boot::OnTrial,
            ..report()
        };
        assert!(!on_trial.settled_on("20261213T1200Z"));
        let unproven = Report {
            proven: false,
            ..report()
        };
        assert!(!unproven.settled_on("20261213T1200Z"));
    }

    #[test]
    fn every_line_is_read_only_in_its_one_way_of_being_written() {
        let written = report().text();
        let refused = |from: &str, to: &str| {
            let changed = written.replacen(from, to, 1);
            assert_ne!(changed, written, "{from:?} is in the report");
            match read(changed.as_bytes()) {
                Err(Error::Line { line, .. }) => line,
                Err(Error::Name) => 1,
                other => panic!("{from:?} to {to:?}: {other:?}"),
            }
        };
        assert_eq!(refused("atomos-report\n", "atomos-reports\n"), 1);
        assert_eq!(refused("project office", "project Office"), 2);
        assert_eq!(refused("machine gw", "machine g w"), 3);
        assert_eq!(refused("machine gw", "machines gw"), 3);
        assert_eq!(refused("version 20261213T1200Z", "version yesterday"), 4);
        assert_eq!(refused("proven yes", "proven maybe"), 5);
        assert_eq!(refused("root-hash abab", "root-hash ABAB"), 6);
        assert_eq!(refused("boot good", "boot fine"), 7);
        assert_eq!(refused("minimum 2026-12-13", "minimum 2026-12-32"), 8);
        assert_eq!(refused("minimum 2026-12-13", "minimum 2026-12-3"), 8);
        assert_eq!(refused("2026-12-13\n", "2026-12-13"), 8);
        let said = read(format!("{written}more\n").as_bytes()).expect_err("longer");
        assert_eq!(said, Error::Longer);
        assert_eq!(
            said.to_string(),
            "the machine's report goes on after its last line"
        );
        assert_eq!(read(&[0xff]), Err(Error::Text));
        assert_eq!(
            read(b"").expect_err("empty").to_string(),
            "line 1 of the machine's report is not \"atomos-report\""
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_bytes_read_as_a_report_or_are_refused(bytes: Vec<u8>) {
            // §7: a reader of what the network hands it panics on nothing.
            let _ = read(&bytes);
        }

        #[test]
        fn what_reads_is_what_was_written(
            machine in "[a-z][a-z0-9-]{0,20}[a-z0-9]",
            version in "[0-9]{8}T[0-9]{4}Z",
            proven: bool,
            on_trial: bool,
        ) {
            let report = Report {
                machine,
                version,
                proven,
                boot: if on_trial { Boot::OnTrial } else { Boot::Good },
                ..report()
            };
            proptest::prop_assert_eq!(read(report.text().as_bytes()), Ok(report));
        }

        #[test]
        fn a_report_begins_with_its_name_alone_and_no_other_first_line_reads(
            first in proptest::prop_oneof![proptest::strategy::Just("atomos-report".to_owned()), "[ -~]{0,20}"],
        ) {
            // Q-535: the report's first line names it, with no number of a
            // form, and the reader takes that line alone.
            let text = report().text();
            let (head, rest) = text.split_once('\n').expect("a first line");
            proptest::prop_assert_eq!(head, "atomos-report");
            let read = read(format!("{first}\n{rest}").as_bytes());
            if first == FIRST_LINE {
                proptest::prop_assert_eq!(read, Ok(report()));
            } else {
                proptest::prop_assert_eq!(
                    read,
                    Err(Error::Name)
                );
            }
        }
    }
}
