// SPDX-License-Identifier: Apache-2.0

//! The state of the boot that runs as a version on trial (decision 0067):
//! the one type and the one reader every party acts on -- PID 1, which
//! starts the machine again a minute after a failed start; the trial's
//! generator, which lays the drop-ins that make a unit that would stop the
//! machine start it again; and `atomos-update`, whose `trial` starts it
//! again where the boot did not complete and whose `marked-good` is the
//! condition the minimum is raised on (decision 0078).
//!
//! The reader is pure: it takes the entry systemd-boot counted this boot's
//! try in (`LoaderBootCountPath`, [`crate::slot::counted_file`]) and the
//! names in [`super::ENTRIES`], however each party lists them -- PID 1
//! by atomos's own FAT reader before the ESP is mounted, the generator and
//! the updater through the mount -- so that one listing gives one answer
//! everywhere.
//!
//! The Boot Loader Interface leaves the assessment in the file's name, and
//! `systemd-bless-boot status` reads it by looking for the file under three
//! names in turn. [`Trial::of`] looks in the same order, and splits the
//! first state by what starting the machine again would start:
//!
//! | The file | `systemd-bless-boot status` | [`Trial`] |
//! | --- | --- | --- |
//! | no `LoaderBootCountPath` | `clean` | [`Trial::Uncounted`] |
//! | under the name it was counted in, a version's system entry with a try left | `indeterminate` | [`Trial::Restarted`] |
//! | under the name it was counted in, no version's system entry with a try left | `indeterminate` | [`Trial::Exhausted`] |
//! | under that name without its count | `good` | [`Trial::Good`] |
//! | under that name with no try left, its starts kept | `bad` | [`Trial::Bad`] |
//! | under none of the three | refused ("Couldn't determine boot state") | [`Trial::Renamed`] |
//!
//! FAT finds a name in any case, and so does the reader; the order the
//! names are listed in changes nothing.

use std::path::Path;

use atomos_uefi_identifiers::Variable;
use atomos_uefi_variables::Variables;

use super::boot_count::{self, Count};
use super::{ENTRIES, a_try_left};
use crate::slot::CountedFile;

/// The state of the boot that runs as a version on trial: what the Boot
/// Loader Interface's assessment says of it, and, while it is on trial,
/// what starting the machine again would start ([`Trial::of`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trial {
    /// systemd-boot counts no try of this start: a version marked good
    /// before it started, or never on trial (`clean`).
    Uncounted,
    /// On trial (`indeterminate`), and a version's system entry keeps a
    /// try: a start again starts this version's next try, or the version
    /// before.
    Restarted,
    /// On trial (`indeterminate`), and no version's system entry keeps a
    /// try: a start again starts no version with a try -- this one, or one
    /// no better, never atomos Setup, as the ESP's `default` names system
    /// entries alone (`atomos_image::entries::DEFAULT`) -- so the machine
    /// stays where it is and a person decides.
    Exhausted,
    /// Counted, and `systemd-bless-boot good` has marked it since: the file
    /// renamed to its name without a count (`good`).
    Good,
    /// Counted, and the file renamed since to its name with no try left,
    /// its starts kept (`bad`), as `systemd-bless-boot bad` names it --
    /// which atomos never runs.
    Bad,
    /// Counted, and the file under none of the three names since: renamed
    /// or taken away otherwise -- by a hand, as no update renames a counted
    /// entry -- which
    /// `systemd-bless-boot status` refuses to name.
    Renamed,
}

atomos_error::error! {
    /// Why a boot's state is not known: the file systemd-boot counts the try in
    /// is no version's entry under a count.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The file lies outside [`ENTRIES`], where the versions' entries are:
        /// an entry of no version atomos wrote.
        #[error(
            "the boot loader counts this boot's try in {file}, which is not in /{ENTRIES} where the \
             versions' entries are: the boot's state as a version on trial is not known"
        )]
        Elsewhere {
            /// The file, as `LoaderBootCountPath` names it.
            file: String,
        },
        /// The file's name carries no count systemd-boot reads, which
        /// `systemd-bless-boot` refuses too.
        #[error(
            "the boot loader counts this boot's try in {file}, whose name carries no count \
             systemd-boot reads: the boot's state as a version on trial is not known"
        )]
        Countless {
            /// The file, as `LoaderBootCountPath` names it.
            file: String,
        },
    }
}

impl Trial {
    /// The state of the boot systemd-boot counted in the file `counted` --
    /// none where it counts nothing -- on the ESP whose [`ENTRIES`] hold
    /// `entries`: [`Trial::Uncounted`] with no file; the file under the name
    /// it was counted in, on trial -- [`Trial::Restarted`] where a version's
    /// system entry keeps a try ([`a_try_left`]), [`Trial::Exhausted`] where none
    /// does; under its name without a count, [`Trial::Good`]; under its name
    /// with no try left, [`Trial::Bad`]; under none of them,
    /// [`Trial::Renamed`]. The one reader of the state every party acts on
    /// (the module's table). The file is looked for under the very name the
    /// boot loader gave, as `systemd-bless-boot` looks for it.
    ///
    /// # Errors
    ///
    /// [`Error::Elsewhere`] for a file outside [`ENTRIES`], and
    /// [`Error::Countless`] for one whose name carries no count: a state
    /// PID 1 and the trial's generator take as [`Self::counted`], and
    /// `atomos-update` refuses to decide by.
    pub fn of(counted: Option<&CountedFile>, entries: &[String]) -> Result<Self, Error> {
        let Some(counted) = counted else {
            return Ok(Self::Uncounted);
        };
        if !counted.is_an_entry() {
            return Err(Error::Elsewhere {
                file: counted.to_string(),
            });
        }
        let countless = || Error::Countless {
            file: counted.to_string(),
        };
        let named = boot_count::read(&counted.name).map_err(|_| countless())?;
        let count: Count = named.count().ok_or_else(countless)?;
        let there = |name: &str| entries.iter().any(|entry| entry.eq_ignore_ascii_case(name));
        Ok(if there(&counted.name) {
            Self::counted(entries)
        } else if there(&named.with(None).to_string()) {
            Self::Good
        } else if there(&named.with(Some(count.failed())).to_string()) {
            Self::Bad
        } else {
            Self::Renamed
        })
    }

    /// The state of a boot that is counted and not marked, on the ESP whose
    /// [`ENTRIES`] hold `entries`: [`Trial::Restarted`] where a version's
    /// system entry keeps a try ([`a_try_left`]), [`Trial::Exhausted`] where none
    /// does, so that a start again never starts what has no try left for
    /// ever. Also what PID 1 and the trial's generator take a counted boot
    /// for whose file [`Self::of`] refuses: counted all the same, as
    /// systemd-boot counts it.
    #[must_use]
    pub fn counted(entries: &[String]) -> Self {
        if a_try_left(entries) {
            Self::Restarted
        } else {
            Self::Exhausted
        }
    }
}

/// What the running machine's boot is, read through its mounts -- the
/// boot loader's variables in efivarfs, the kernel's command line, the
/// ESP mounted where the machine mounts it -- by the trial's generator and
/// by what may change what the machine is ([`Running::settled`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Running {
    /// Counted, and the kernel's line atomos Setup's: a start a person
    /// chose, no try of the version, as `atomos-init` holds it.
    Setup,
    /// Its state, read by the one reader PID 1 and `atomos-update` ask too
    /// ([`Trial::of`]).
    Read(Trial),
    /// Its state not known, said -- `why` -- and taken to be on trial
    /// where `try_left`: the boot loader's variable, the kernel's command
    /// line of a counted boot or the ESP that does not read, as having a
    /// try left; a file counted in that the reader refuses, as
    /// [`Trial::counted`] says of the ESP's names.
    Unknown {
        /// Why the state is not known.
        why: String,
        /// Whether a start again starts a version with a try left.
        try_left: bool,
    },
}

impl Running {
    /// The boot of the machine whose root is `root` -- `/` on a machine.
    #[must_use]
    pub fn of(root: &Path) -> Self {
        let at = |path: &str| root.join(path.trim_start_matches('/'));
        // What does not read is no state: taken to have a try left, as
        // nothing then may change what the machine is.
        let unread = |path: &Path, error: &dyn std::error::Error, what: &str| Self::Unknown {
            why: format!(
                "{} does not read ({}), so {what} is not known",
                path.display(),
                atomos_error::said(error)
            ),
            try_left: true,
        };
        let variables = Variables::at(at(atomos_uefi_variables::EFIVARS));
        let counted = match variables.read(&Variable::LOADER_BOOT_COUNT_PATH) {
            // The boot loader counts no boot it sets no variable for.
            Ok(read) => read.as_ref().and_then(crate::slot::counted_file),
            Err(error) => return unread(error.path(), &error, "whether the boot is counted"),
        };
        let Some(counted) = counted else {
            return Self::Read(Trial::Uncounted);
        };
        let line = at("/proc/cmdline");
        let cmdline = match std::fs::read(&line) {
            Ok(cmdline) => cmdline,
            Err(error) => return unread(&line, &error, "whether the start is atomos Setup's"),
        };
        if crate::boot::asks_for_setup(&crate::boot::text(&cmdline)) {
            return Self::Setup;
        }
        let entries = at(super::RUNNING_AT).join(ENTRIES);
        let names = match names(&entries) {
            Ok(names) => names,
            Err(error) => {
                return Self::Unknown {
                    why: format!(
                        "{} does not read ({}), and is taken to have a version with a try left",
                        entries.display(),
                        atomos_error::said(&error)
                    ),
                    try_left: true,
                };
            }
        };
        match Trial::of(Some(&counted), &names) {
            Ok(state) => Self::Read(state),
            Err(error) => Self::Unknown {
                why: format!(
                    "{}, and it is counted all the same",
                    atomos_error::said(&error)
                ),
                try_left: Trial::counted(&names) == Trial::Restarted,
            },
        }
    }

    /// Whether the version is on trial: a start again starts a version with
    /// a try left.
    #[must_use]
    pub fn on_trial(&self) -> bool {
        matches!(
            self,
            Self::Read(Trial::Restarted) | Self::Unknown { try_left: true, .. }
        )
    }

    /// Whether this boot may change what the machine is -- its identity
    /// above all: a boot systemd-boot counts no try of, or one marked good
    /// since. Never a version on trial, whose try may be rolled back, nor
    /// one whose state is not known, nor a counted start of atomos Setup's
    /// (decision 0067). Setup's start is told only among counted ones, by
    /// the command line read where the boot is counted: an uncounted start
    /// of Setup's reads as [`Trial::Uncounted`], settled -- a unit that
    /// must not act in Setup holds itself out of it by its own condition
    /// (`ConditionKernelCommandLine=`), as the sealing of the SSH host key
    /// does.
    #[must_use]
    pub fn settled(&self) -> bool {
        matches!(self, Self::Read(Trial::Uncounted | Trial::Good))
    }
}

impl std::fmt::Display for Running {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Setup => out.write_str("the start is atomos Setup's"),
            Self::Read(Trial::Uncounted) => out.write_str("the boot is not counted"),
            Self::Read(Trial::Restarted) => out.write_str("the version is on trial"),
            Self::Read(Trial::Exhausted) => {
                out.write_str("the version is on trial with no try left")
            }
            Self::Read(Trial::Good) => out.write_str("the version has been marked good"),
            Self::Read(Trial::Bad) => out.write_str("the version has been marked bad"),
            Self::Read(Trial::Renamed) => out.write_str("the version's file has been renamed"),
            Self::Unknown { why, .. } => write!(out, "the boot's state is not known: {why}"),
        }
    }
}

/// The names in the directory `at`.
fn names(at: &Path) -> Result<Vec<String>, std::io::Error> {
    std::fs::read_dir(at)?
        .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
        .collect()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Error, Trial};
    use crate::slot::CountedFile;

    /// The file systemd-boot counts the try in, `name` in `loader/entries`
    /// as its variable names it.
    fn counted(name: &str) -> CountedFile {
        CountedFile {
            directory: "/loader/entries".to_owned(),
            name: name.to_owned(),
        }
    }

    /// `names` as the directory lists them.
    fn listed(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    /// One row of the trial's decision table: the step of the trial, the
    /// file the boot that reads it was counted in, the names
    /// `loader/entries` holds then, and the state.
    struct Row {
        step: &'static str,
        counted: Option<&'static str>,
        entries: &'static [&'static str],
        state: Trial,
    }

    /// The trial of a new version, `2`, over the version that ran, `1`,
    /// step by step as the update, systemd-boot and `systemd-bless-boot`
    /// rename the system entries (`boot_count`'s table); and the boot after
    /// a power cut at each rename. A rename on FAT writes the new name's
    /// directory entries before it deletes the old ones, so a cut leaves
    /// both names, or -- the long name's pieces lost -- the new one's alias,
    /// which systemd-boot lists as no entry; a cut ends the boot, so only
    /// the next one, counted as systemd-boot then starts it, reads what the
    /// cut left. The version before counts no boots throughout: an update
    /// never renames it. atomos Setup's entries, beside every version's,
    /// count nothing.
    const TABLE: &[Row] = &[
        Row {
            step: "before the update: the version that runs, marked good long ago",
            counted: None,
            entries: &["atomos_1.conf"],
            state: Trial::Uncounted,
        },
        Row {
            step: "the update put the new version in place beside the one that runs",
            counted: None,
            entries: &["atomos_2+3-0.conf", "atomos_1.conf"],
            state: Trial::Uncounted,
        },
        Row {
            step: "new: its first try",
            counted: Some("atomos_2+2-1.conf"),
            entries: &["atomos_2+2-1.conf", "atomos_1.conf"],
            state: Trial::Restarted,
        },
        Row {
            step: "restarted: its second try",
            counted: Some("atomos_2+1-2.conf"),
            entries: &["atomos_2+1-2.conf", "atomos_1.conf"],
            state: Trial::Restarted,
        },
        Row {
            step: "restarted: its last try, the version before counting none",
            counted: Some("atomos_2+0-3.conf"),
            entries: &["atomos_2+0-3.conf", "atomos_1.conf"],
            state: Trial::Restarted,
        },
        Row {
            step: "exhausted: its last try, the version before's entry kept only as its alias, \
                   which systemd-boot lists as no entry",
            counted: Some("atomos_2+0-3.conf"),
            entries: &["atomos_2+0-3.conf", "ATOMOS~1.CON"],
            state: Trial::Exhausted,
        },
        Row {
            step: "exhausted: Setup's entries beside, which count no try",
            counted: Some("atomos_2+0-3.conf"),
            entries: &[
                "atomos_2+0-3.conf",
                "atomos_2-setup.conf",
                "atomos_1-setup.conf",
            ],
            state: Trial::Exhausted,
        },
        Row {
            step: "atomos Setup started on a version on trial: counted nowhere",
            counted: None,
            entries: &[
                "atomos_2+2-1.conf",
                "atomos_2-setup.conf",
                "atomos_1.conf",
                "atomos_1-setup.conf",
            ],
            state: Trial::Uncounted,
        },
        Row {
            step: "restarted: a count written with a nought before it, found under its very name",
            counted: Some("atomos_2+02-1.conf"),
            entries: &["atomos_2+02-1.conf", "atomos_1.conf"],
            state: Trial::Restarted,
        },
        Row {
            step: "out of tries: the version before started, counting none",
            counted: None,
            entries: &["atomos_2+0-3.conf", "atomos_1.conf"],
            state: Trial::Uncounted,
        },
        Row {
            step: "exhausted: its last try, and no version beside it",
            counted: Some("atomos_2+0-3.conf"),
            entries: &["atomos_2+0-3.conf"],
            state: Trial::Exhausted,
        },
        Row {
            step: "exhausted: an install's staged entry, a staged and a doubled UKI beside keep no try",
            counted: Some("atomos_2+0-4.conf"),
            entries: &["atomos_2+0-4.conf", "SYSTEM.NEW", "2.new", "1.doubled"],
            state: Trial::Exhausted,
        },
        Row {
            step: "blessed on its first try",
            counted: Some("atomos_2+2-1.conf"),
            entries: &["atomos_2.conf", "atomos_1.conf"],
            state: Trial::Good,
        },
        Row {
            step: "marked bad, as systemd-bless-boot may and atomos never does",
            counted: Some("atomos_2+1-2.conf"),
            entries: &["atomos_2+0-2.conf", "atomos_1.conf"],
            state: Trial::Bad,
        },
        Row {
            step: "marked bad before a start was counted, its count written without one",
            counted: Some("atomos_2+3.conf"),
            entries: &["atomos_2+0.conf", "atomos_1.conf"],
            state: Trial::Bad,
        },
        Row {
            step: "counted, and its entry renamed or taken away otherwise since",
            counted: Some("atomos_2+2-1.conf"),
            entries: &["atomos_3+3-0.conf", "atomos_1.conf"],
            state: Trial::Renamed,
        },
        Row {
            step: "cut in the update's putting in place before the system's entry: the next boot the version before's",
            counted: None,
            entries: &["atomos_2-setup.conf", "atomos_1.conf"],
            state: Trial::Uncounted,
        },
        Row {
            step: "cut in the update's putting in place after the system's entry: the next boot the new one's",
            counted: Some("atomos_2+2-1.conf"),
            entries: &["atomos_2-setup.conf", "atomos_2+2-1.conf", "atomos_1.conf"],
            state: Trial::Restarted,
        },
        Row {
            step: "cut in the update's writing of the system's entry, its alias left: the next boot the version before's",
            counted: None,
            entries: &["ATOMOS~1.CON", "atomos_1.conf"],
            state: Trial::Uncounted,
        },
        Row {
            step: "both names a cut in systemd-boot's count left, the boot counted in the later",
            counted: Some("atomos_2+1-2.conf"),
            entries: &["atomos_2+3-0.conf", "atomos_2+1-2.conf", "atomos_1.conf"],
            state: Trial::Restarted,
        },
        Row {
            step: "cut in systemd-boot's count of the first try, the alias left",
            counted: None,
            entries: &["ATOMOS~1.CON", "atomos_1.conf"],
            state: Trial::Uncounted,
        },
        Row {
            step: "cut in the blessing, both names left: the next boot the blessed name's",
            counted: None,
            entries: &["atomos_2+2-1.conf", "atomos_2.conf", "atomos_1.conf"],
            state: Trial::Uncounted,
        },
        Row {
            step: "cut in the blessing, both names left: were the counted one started, on trial",
            counted: Some("atomos_2+1-2.conf"),
            entries: &["atomos_2+1-2.conf", "atomos_2.conf", "atomos_1.conf"],
            state: Trial::Restarted,
        },
        Row {
            step: "cut in the blessing, the alias left, which systemd-boot lists as no entry: the next boot the version before's",
            counted: None,
            entries: &["ATOMOS~1.CON", "atomos_1.conf"],
            state: Trial::Uncounted,
        },
    ];

    #[test]
    fn every_step_of_a_trial_and_every_cut_between_them_has_its_one_state() {
        // Requirement: decision 0067 -- one state of the trial for PID 1,
        // the trial's generator and the updater's `trial` and
        // `marked-good`, at every step and after a power cut at each.
        // Technique: decision table over the one reader, a row per step
        // and per name a cut can leave. Oracle: the Boot Loader Interface's
        // assessment as `systemd-bless-boot status` reads it, split by
        // `a_try_left`, and systemd-boot's renames (`boot_count`).
        for row in TABLE {
            let counted = row.counted.map(counted);
            assert_eq!(
                Trial::of(counted.as_ref(), &listed(row.entries)),
                Ok(row.state),
                "{}",
                row.step
            );
        }
    }

    #[test]
    fn a_file_counted_outside_the_versions_directory_or_without_a_count_is_refused() {
        let elsewhere = CountedFile {
            directory: "/EFI/Linux".to_owned(),
            name: "atomos_2+2-1.efi".to_owned(),
        };
        let error = Trial::of(Some(&elsewhere), &[]).expect_err("refused");
        assert_eq!(
            error,
            Error::Elsewhere {
                file: "/EFI/Linux/atomos_2+2-1.efi".to_owned()
            }
        );
        assert_eq!(
            error.to_string(),
            "the boot loader counts this boot's try in /EFI/Linux/atomos_2+2-1.efi, which is not \
             in /loader/entries where the versions' entries are: the boot's state as a version \
             on trial is not known"
        );
        let above = CountedFile {
            directory: "/loader/entries/..".to_owned(),
            name: "atomos_2+2-1.conf".to_owned(),
        };
        assert!(matches!(
            Trial::of(Some(&above), &listed(&["atomos_2+2-1.conf"])),
            Err(Error::Elsewhere { .. })
        ));
        for name in ["atomos_2.conf", "atomos_2+x.conf", "atomos_2+2-1.efi"] {
            let error = Trial::of(Some(&counted(name)), &listed(&[name])).expect_err(name);
            assert_eq!(
                error,
                Error::Countless {
                    file: format!("/loader/entries/{name}")
                }
            );
            assert_eq!(
                error.to_string(),
                format!(
                    "the boot loader counts this boot's try in /loader/entries/{name}, whose name \
                     carries no count systemd-boot reads: the boot's state as a version on trial \
                     is not known"
                )
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_state_is_the_same_in_any_case_and_any_order_the_names_are_listed_in(
            row in 0..TABLE.len(),
            upper in proptest::collection::vec(any::<bool>(), 8),
            turned in 0usize..8,
            counted_upper in any::<bool>(),
        ) {
            // Requirement: decision 0067 -- one answer for every listing:
            // PID 1's FAT reader, and the kernel's driver through the
            // mount, give names in their own case and order. Technique:
            // metamorphic property over the decision table's rows. Oracle:
            // the row's own state, the counted file's name in either case
            // too.
            let row = &TABLE[row];
            let mut entries: Vec<String> = row
                .entries
                .iter()
                .zip(upper.iter().cycle())
                .map(|(name, upper)| {
                    if *upper { name.to_ascii_uppercase() } else { (*name).to_owned() }
                })
                .collect();
            let length = entries.len();
            entries.rotate_left(turned % length.max(1));
            entries.reverse();
            let counted = row.counted.map(counted).map(|file| {
                if counted_upper {
                    CountedFile {
                        directory: file.directory.to_ascii_uppercase(),
                        name: file.name.to_ascii_uppercase(),
                    }
                } else {
                    file
                }
            });
            prop_assert_eq!(Trial::of(counted.as_ref(), &entries), Ok(row.state), "{}", row.step);
        }
    }

    /// The running machine's boot, read through its mounts under a root of
    /// the test's own.
    mod running {
        use std::path::Path;

        use atomos_uefi_identifiers::Variable;
        use atomos_uefi_variables::{Attributes, Value};

        use super::super::{Running, Trial};

        /// `contents` written at `path` under `root`, its directory made.
        fn put(root: &Path, path: &str, contents: &[u8]) {
            let path = root.join(path.trim_start_matches('/'));
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(path, contents).expect("written");
        }

        /// A root whose boot loader counted the start in `counted` -- none
        /// where it counts nothing -- whose ESP holds the system entries `ukis`, and
        /// whose kernel line is `cmdline`.
        fn root(counted: Option<&str>, ukis: &[&str], cmdline: &str) -> tempfile::TempDir {
            let directory = tempfile::Builder::new()
                .prefix("atomos-init-running-")
                .tempdir()
                .expect("a directory of the test's own");
            let root = directory.path();
            for uki in ukis {
                put(root, &format!("/efi/loader/entries/{uki}"), b"");
            }
            put(root, "/proc/cmdline", cmdline.as_bytes());
            if let Some(counted) = counted {
                let variable = Value::text_of(
                    Attributes::BOOTSERVICE_ACCESS | Attributes::RUNTIME_ACCESS,
                    &format!("\\loader\\entries\\{counted}"),
                );
                put(
                    root,
                    &format!(
                        "{}/{}",
                        atomos_uefi_variables::EFIVARS,
                        Variable::LOADER_BOOT_COUNT_PATH
                    ),
                    &variable.bytes(),
                );
            }
            directory
        }

        #[test]
        fn a_boot_is_read_through_the_mounts_and_only_an_uncounted_or_good_one_is_settled() {
            // Technique: decision table over the boot loader's states, as
            // the module's table says them. Oracle: the Boot Loader
            // Interface's assessment (`systemd-bless-boot status`).
            let uki = "atomos_20261229t0800z";
            let on_trial = format!("{uki}+2-1.conf");
            let setup = format!(
                "quiet {}={}\n",
                crate::boot::SETUP_PARAMETER.0,
                crate::boot::SETUP_PARAMETER.1
            );
            for (counted, ukis, cmdline, running, on, settled, said) in [
                (
                    None,
                    vec![on_trial.clone()],
                    "quiet\n".to_owned(),
                    Running::Read(Trial::Uncounted),
                    false,
                    true,
                    "the boot is not counted",
                ),
                (
                    Some(on_trial.clone()),
                    vec![on_trial.clone()],
                    "quiet\n".to_owned(),
                    Running::Read(Trial::Restarted),
                    true,
                    false,
                    "the version is on trial",
                ),
                (
                    Some(format!("{uki}+0-3.conf")),
                    vec![format!("{uki}+0-3.conf")],
                    "quiet\n".to_owned(),
                    Running::Read(Trial::Exhausted),
                    false,
                    false,
                    "the version is on trial with no try left",
                ),
                (
                    Some(on_trial.clone()),
                    vec![format!("{uki}.conf")],
                    "quiet\n".to_owned(),
                    Running::Read(Trial::Good),
                    false,
                    true,
                    "the version has been marked good",
                ),
                (
                    Some(on_trial.clone()),
                    vec![format!("{uki}+0-1.conf")],
                    "quiet\n".to_owned(),
                    Running::Read(Trial::Bad),
                    false,
                    false,
                    "the version has been marked bad",
                ),
                (
                    Some(on_trial.clone()),
                    vec![format!("{uki}+1-2.conf")],
                    "quiet\n".to_owned(),
                    Running::Read(Trial::Renamed),
                    false,
                    false,
                    "the version's file has been renamed",
                ),
                (
                    Some(on_trial.clone()),
                    vec![on_trial.clone()],
                    setup,
                    Running::Setup,
                    false,
                    false,
                    "the start is atomos Setup's",
                ),
            ] {
                let directory = root(
                    counted.as_deref(),
                    &ukis.iter().map(String::as_str).collect::<Vec<_>>(),
                    &cmdline,
                );
                let read = Running::of(directory.path());
                assert_eq!(read, running, "{said}");
                assert_eq!((read.on_trial(), read.settled()), (on, settled), "{said}");
                assert_eq!(read.to_string(), said);
            }
        }

        #[test]
        fn a_counted_boot_whose_state_is_not_known_is_never_settled() {
            // An ESP whose entries do not read -- no directory of them at all:
            // taken to have a try left, on trial. A file counted in that
            // names no count: counted all the same, by what the ESP's names
            // say.
            let unread = root(Some("atomos_1+2-1.conf"), &[], "quiet\n");
            let read = Running::of(unread.path());
            assert!(
                matches!(&read, Running::Unknown { try_left: true, why } if why.contains("does not read")),
                "{read:?}"
            );
            assert!(read.on_trial() && !read.settled());
            assert!(
                read.to_string()
                    .starts_with("the boot's state is not known: ")
            );
            let countless = root(Some("atomos_1.conf"), &["atomos_1.conf"], "quiet\n");
            let read = Running::of(countless.path());
            assert!(
                matches!(&read, Running::Unknown { try_left: true, why } if why.ends_with("and it is counted all the same")),
                "{read:?}"
            );
            // An entry without a count -- a version marked good -- is one a
            // start again starts: a try left.
            assert!(read.on_trial() && !read.settled());
        }

        #[test]
        fn a_boot_whose_variable_or_command_line_does_not_read_is_never_settled() {
            // Technique: error guessing -- what a sandbox hides. Oracle: the
            // brief's "a trial start never changes identity", which a
            // boot not known to be settled may be. A variable that does not
            // read is no boot without one; a counted boot's command line
            // that does not read is no start known not to be Setup's.
            let variable = root(None, &[], "quiet\n");
            std::fs::create_dir_all(
                variable
                    .path()
                    .join(atomos_uefi_variables::EFIVARS.trim_start_matches('/'))
                    .join(Variable::LOADER_BOOT_COUNT_PATH.file_name()),
            )
            .expect("a directory where the variable is");
            let line = root(Some("atomos_1+2-1.conf"), &["atomos_1+2-1.conf"], "quiet\n");
            std::fs::remove_file(line.path().join("proc/cmdline")).expect("removed");
            for (directory, what) in [
                (&variable, "whether the boot is counted is not known"),
                (&line, "whether the start is atomos Setup's is not known"),
            ] {
                let read = Running::of(directory.path());
                assert!(
                    matches!(&read, Running::Unknown { try_left: true, why } if why.contains("does not read") && why.ends_with(what)),
                    "{read:?}"
                );
                assert!(read.on_trial() && !read.settled(), "{read:?}");
            }
        }
    }
}
