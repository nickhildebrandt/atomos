// SPDX-License-Identifier: Apache-2.0

//! atomos Setup's start, its boot-counting try given back (roadmap M8.32,
//! storage design §9.2).
//!
//! Setup is the second profile of the version's one UKI (decision 0260),
//! so systemd-boot counts a start of it as a try of the version, renaming
//! the file as it does for any start of a counted entry. Setup never
//! reaches `boot-complete.target`, and so is never marked good: a version
//! on trial started as Setup would spend its tries and fall back with no
//! boot of its own failed. Here, as Setup's start is told by the kernel's
//! line (`boot::Options::setup`), the file systemd-boot counted the try in
//! -- its `LoaderBootCountPath` -- is renamed back to the count before the
//! start ([`atomos_init::esp::boot_count`]), on the ESP the machine started
//! from, mounted at `/efi`: before systemd, so nothing of Setup sees the
//! version counted.
//!
//! The ESP the machine started from is the only one the start counted on:
//! systemd-boot renames the file it started, and the copies on other boot
//! disks follow the count only as the running system mirrors it before
//! `boot-complete.target`, which Setup never reaches (storage design §3.3,
//! item 5) -- so the next mirroring carries the count given back.
//!
//! The rename is the kernel's FAT driver's, as `systemd-bless-boot` and an
//! update rename the same file, and the directory is synced after it. A
//! power cut between the two writes of the rename leaves both names on one
//! chain, which `atomos-init` makes one at the next start, keeping the name
//! with fewer tries ([`atomos_init::esp::forgotten`]): a give-back cut short
//! is one not made, never a try more than the version had. That next start
//! itself counts nothing: systemd-boot starts the name with more tries and
//! cannot rename it to the other, which is there, so it sets no
//! `LoaderBootCountPath` -- the boot is not on trial, and a hang of it waits
//! for a person rather than start the machine again. A rename of
//! `systemd-bless-boot`'s, or of systemd-boot's own, cut short leaves the
//! same.
//!
//! **Never a reason to stop**: a try not given back is said, and Setup
//! runs; the version has one try fewer, as it would have without this. So
//! is a start of Setup's that stops before the ESP is mounted -- the root
//! or its overlay refused ([`kept`]): the try stays counted, and the
//! machine stops for the person who chose Setup, saying so.

use std::path::Path;

use atomos_init::esp::{self, boot_count};
use atomos_init::slot::{self, CountedFile};
use atomos_journal::Priority;
use atomos_syscall_process::replacement::{Existing, Name, moved_durably};

use crate::machine_id::{self, Modules};

/// Why the try was not given back.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    /// The firmware's variable could not be read: whether the start was
    /// counted is not known.
    #[error("systemd-boot's LoaderBootCountPath could not be read")]
    Unread(#[source] machine_id::Error),
    /// The variable names a file that is no UKI's.
    #[error(transparent)]
    NoUki(#[from] boot_count::Error),
    /// A count no start of systemd-boot's leaves: none done.
    #[error("{name} counts no start, so there is no try to give back")]
    NoStart {
        /// The file's name.
        name: String,
    },
    /// A file of the name given back is on the ESP already: renaming over
    /// it would take it away.
    #[error("{back} is on the ESP beside {name} already, so neither is renamed")]
    Taken {
        /// The name the try is counted in.
        name: String,
        /// The name it would be given back under.
        back: String,
    },
    /// The variable names a file outside the directory of the versions'
    /// UKIs, which no file atomos counts is in.
    #[error("{file} is not in /{}, where the versions' UKIs are", esp::BOOT_IMAGES)]
    Elsewhere {
        /// The file the variable names.
        file: CountedFile,
    },
    /// The rename, or the sync after it, refused.
    #[error("{what} {path} failed: {why}")]
    Renamed {
        /// What was done.
        what: &'static str,
        /// To what.
        path: String,
        /// What the kernel said.
        why: std::io::Error,
    },
}

/// What came of giving the try back.
#[derive(Debug)]
enum Given {
    /// The start counted no try: the version was not on trial.
    Uncounted,
    /// The file renamed from `from` back to `to`.
    Back { from: String, to: String },
}

/// Where the kernel's line is atomos Setup's -- `setup`, its
/// `boot::Options::setup` -- the try systemd-boot counted for Setup's start
/// given back, on the ESP mounted under `root` at [`esp::RUNNING_AT`], and
/// said; nothing at any other start, which is the version's own try.
pub(crate) fn give_back(root: &Path, setup: bool) {
    if !setup {
        return;
    }
    let (priority, said) =
        said(&counted().and_then(|variable| given_back(root, variable.as_deref())));
    crate::say(priority, &said);
}

/// Where atomos Setup's start -- `setup`, as the failure path reads the
/// kernel's line -- stopped before [`give_back`], the root or its overlay
/// refused: the try systemd-boot counted for it kept, and said, for the
/// person who chose Setup and sees why it stopped -- the version on trial
/// has one try fewer when the system starts next. Nothing at any other
/// start, nor at one systemd-boot counted no try for. The count is read by
/// `counted` ([`counted`] on a machine), at Setup's start alone, and the
/// line given to `say` -- on a machine [`crate::last_words`], on the
/// console at once, before the sentence that follows it, as a line of the
/// kernel's log comes there in its own time.
pub(crate) fn kept(
    setup: bool,
    counted: impl FnOnce() -> Result<Option<Vec<u8>>, Error>,
    say: impl FnOnce(&str),
) {
    if !setup {
        return;
    }
    if let Some((_, said)) = kept_said(&counted()) {
        say(&said);
    }
}

/// systemd-boot's `LoaderBootCountPath`, as efivarfs gives it, read with
/// the disks' drivers: nothing where the start counted no try.
pub(crate) fn counted() -> Result<Option<Vec<u8>>, Error> {
    Modules::of(Path::new(atomos_init::boot::MODULE_DIRECTORY))
        .and_then(|modules| machine_id::variable(&modules, slot::LOADER_BOOT_COUNT_PATH))
        .map_err(Error::Unread)
}

/// What [`kept`] says of `variable`, [`counted`]'s, and how loud: nothing
/// for a start that counted no try.
fn kept_said(variable: &Result<Option<Vec<u8>>, Error>) -> Option<(Priority, String)> {
    let said = match variable {
        Ok(variable) => format!(
            "atomos-init: atomos Setup stopped before it gave back the try systemd-boot counted \
             for its start, so the try stays counted: {} has one fewer than before Setup \
             started\n",
            variable.as_deref().and_then(slot::counted_file)?
        ),
        Err(error) => format!(
            "atomos-init: atomos Setup stopped before it could tell whether systemd-boot counted \
             its start as a try, so a try counted stays counted: {}\n",
            atomos_error::said(error)
        ),
    };
    Some((Priority::Warning, said))
}

/// What [`give_back`] says of `given`, and how loud: of a refusal, whether
/// a try was counted -- one is kept only where the file was renamed by
/// systemd-boot's start and is not renamed back.
fn said(given: &Result<Given, Error>) -> (Priority, String) {
    match given {
        Ok(Given::Uncounted) => (
            Priority::Info,
            "atomos-init: atomos Setup started from a UKI that counts no tries, so it gives none \
             back\n"
                .to_owned(),
        ),
        Ok(Given::Back { from, to }) => (
            Priority::Info,
            format!(
                "atomos-init: atomos Setup gave back the try systemd-boot counted for its start: \
                 {}/{from} is {to} again, the count it had before\n",
                esp::BOOT_IMAGES
            ),
        ),
        Err(error @ (Error::Taken { .. } | Error::Renamed { .. })) => (
            Priority::Warning,
            format!(
                "atomos-init: atomos Setup could not give back the try systemd-boot counted for \
                 its start, so the version on trial has one fewer: {}\n",
                atomos_error::said(error)
            ),
        ),
        Err(error @ Error::Unread(_)) => (
            Priority::Warning,
            format!(
                "atomos-init: atomos Setup could not tell whether systemd-boot counted its start \
                 as a try, so none is given back, and a try counted stays counted: {}\n",
                atomos_error::said(error)
            ),
        ),
        Err(error @ (Error::NoUki(_) | Error::NoStart { .. } | Error::Elsewhere { .. })) => (
            Priority::Warning,
            format!(
                "atomos-init: atomos Setup's start counted no try of a version, so none is given \
                 back: {}\n",
                atomos_error::said(error)
            ),
        ),
    }
}

/// [`give_back`]'s doing, `variable` systemd-boot's `LoaderBootCountPath`
/// as efivarfs gives it, where it is set: the name before the start worked
/// out, and the file renamed to it.
fn given_back(root: &Path, variable: Option<&[u8]>) -> Result<Given, Error> {
    let Some(file) = variable.and_then(slot::counted_file) else {
        return Ok(Given::Uncounted);
    };
    if !file.is_a_boot_image() {
        return Err(Error::Elsewhere { file });
    }
    let name = file.name;
    let back = boot_count::read(&name)?
        .given_back()
        .ok_or_else(|| Error::NoStart { name: name.clone() })?
        .to_string();
    let directory = root
        .join(esp::RUNNING_AT.trim_start_matches('/'))
        .join(esp::BOOT_IMAGES);
    renamed(&directory, &name, &back)?;
    Ok(Given::Back {
        from: name,
        to: back,
    })
}

/// The file `name` in `directory` renamed to `back`, and the directory
/// synced; nothing renamed where `back` is there already.
fn renamed(directory: &Path, name: &str, back: &str) -> Result<(), Error> {
    let (from, to) = (directory.join(name), directory.join(back));
    let failed = |what, path: &Path| {
        let path = path.display().to_string();
        move |why| Error::Renamed { what, path, why }
    };
    // Never over a file there: the kernel refuses the name taken, in the
    // same step as the rename.
    match moved_durably(Name::path(&from), Name::path(&to), Existing::Refused) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(Error::Taken {
                name: name.to_owned(),
                back: back.to_owned(),
            });
        }
        Err(error) => return Err(failed("renaming", &from)(error)),
    }
    std::fs::File::open(directory)
        .and_then(|opened| opened.sync_all())
        .map_err(failed("syncing", directory))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_journal::Priority;

    use super::{Error, Given, given_back, kept, kept_said, renamed, said};

    /// `path` as efivarfs gives `LoaderBootCountPath` holding it: four
    /// bytes of attributes, then UTF-16 ended by a nought.
    fn variable(path: &str) -> Vec<u8> {
        let mut out = vec![6, 0, 0, 0];
        for unit in path.encode_utf16().chain([0]) {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }

    /// A root whose ESP at `/efi` holds the UKI `name`.
    fn root_holding(name: &str) -> tempfile::TempDir {
        let root = tempfile::Builder::new()
            .prefix("atomos-init-setup-try-")
            .tempdir()
            .expect("a directory of the test's own");
        let images = root.path().join("efi/EFI/Linux");
        std::fs::create_dir_all(&images).expect("made");
        std::fs::write(images.join(name), b"uki").expect("written");
        root
    }

    /// The names under the ESP's `EFI/Linux` in `root`.
    fn names(root: &Path) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(root.join("efi/EFI/Linux"))
            .expect("listed")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .into_string()
                    .expect("a name")
            })
            .collect();
        names.sort();
        names
    }

    /// Verifies: REQ-BOOT-104, REQ-BOOT-106. Technique: partition. Oracle: specification.
    #[test]
    fn setup_s_try_is_given_back_under_the_name_before_systemd_boot_s_start() {
        let root = root_holding("atomos_20261213t0000z+1-2.efi");
        let given = given_back(
            root.path(),
            Some(&variable("\\EFI\\Linux\\atomos_20261213t0000z+1-2.efi")),
        )
        .expect("given back");
        assert_eq!(names(root.path()), ["atomos_20261213t0000z+2-1.efi"]);
        assert_eq!(
            said(&Ok(given)),
            (
                Priority::Info,
                "atomos-init: atomos Setup gave back the try systemd-boot counted for its start: \
                 EFI/Linux/atomos_20261213t0000z+1-2.efi is atomos_20261213t0000z+2-1.efi again, \
                 the count it had before\n"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-BOOT-104. Technique: partition. Oracle: specification.
    #[test]
    fn a_start_that_counted_no_try_gives_none_back() {
        let root = root_holding("atomos_1.efi");
        let given = given_back(root.path(), None).expect("nothing to give");
        assert!(matches!(given, Given::Uncounted), "{given:?}");
        assert_eq!(names(root.path()), ["atomos_1.efi"]);
        assert_eq!(
            said(&Ok(given)),
            (
                Priority::Info,
                "atomos-init: atomos Setup started from a UKI that counts no tries, so it gives \
                 none back\n"
                    .to_owned()
            )
        );
        // A variable that names no file counts nothing either.
        assert!(matches!(
            given_back(root.path(), Some(&variable("\\"))),
            Ok(Given::Uncounted)
        ));
    }

    /// Verifies: REQ-BOOT-106, REQ-BOOT-107. Technique: partition. Oracle: specification.
    #[test]
    fn a_count_no_start_leaves_or_a_file_that_is_no_uki_is_left_and_said() {
        // None of these counted a try of a version: said without one
        // taken.
        let counted_none = |reason: &str| {
            (
                Priority::Warning,
                format!(
                    "atomos-init: atomos Setup's start counted no try of a version, so none is \
                     given back: {reason}\n"
                ),
            )
        };
        let root = root_holding("atomos_1+3-0.efi");
        let refused = given_back(
            root.path(),
            Some(&variable("\\EFI\\Linux\\atomos_1+3-0.efi")),
        );
        assert!(matches!(refused, Err(Error::NoStart { .. })), "{refused:?}");
        assert_eq!(names(root.path()), ["atomos_1+3-0.efi"]);
        assert_eq!(
            said(&refused),
            counted_none("atomos_1+3-0.efi counts no start, so there is no try to give back")
        );
        let refused = given_back(root.path(), Some(&variable("\\EFI\\Linux\\a+1-2.conf")));
        assert!(matches!(refused, Err(Error::NoUki(_))), "{refused:?}");
        assert_eq!(
            said(&refused),
            counted_none("\"a+1-2.conf\" does not end in .efi, as a UKI's name does")
        );
        // A file elsewhere than the versions' UKIs -- a Type #1 entry's, or
        // a name with no directory -- is no count atomos gives back.
        for (path, file) in [
            (
                "\\loader\\entries\\a+1-2.conf",
                "/loader/entries/a+1-2.conf",
            ),
            ("atomos_1+1-2.efi", "atomos_1+1-2.efi"),
        ] {
            let refused = given_back(root.path(), Some(&variable(path)));
            let reason = format!("{file} is not in /EFI/Linux, where the versions' UKIs are");
            assert_eq!(said(&refused), counted_none(&reason));
            assert_eq!(
                refused.map(|_| ()).map_err(|error| error.to_string()),
                Err(reason)
            );
        }
        assert_eq!(names(root.path()), ["atomos_1+3-0.efi"]);
        // In whatever case the firmware writes the directory.
        let root = root_holding("atomos_1+1-2.efi");
        given_back(
            root.path(),
            Some(&variable("\\efi\\LINUX\\atomos_1+1-2.efi")),
        )
        .expect("given back");
        assert_eq!(names(root.path()), ["atomos_1+2-1.efi"]);
    }

    /// Verifies: REQ-BOOT-104, REQ-BOOT-107. Technique: partition. Oracle: specification.
    #[test]
    fn a_name_with_a_slash_is_a_file_in_a_directory_below_and_is_left() {
        // `/` parts the path as `\` does, for the repair of the ESP as for
        // the give-back (`slot::counted_file`): the file is `b+1-2.efi` in
        // `EFI/Linux/a`, outside the versions' UKIs, and nothing is
        // renamed -- not `a/b+1-2.efi` below `EFI/Linux`.
        let root = root_holding("atomos_1+1-2.efi");
        let below = root.path().join("efi/EFI/Linux/a");
        std::fs::create_dir(&below).expect("made");
        std::fs::write(below.join("b+1-2.efi"), b"uki").expect("written");
        let refused = given_back(root.path(), Some(&variable("\\EFI\\Linux\\a/b+1-2.efi")));
        assert_eq!(
            refused.map(|_| ()).map_err(|error| error.to_string()),
            Err(
                "/EFI/Linux/a/b+1-2.efi is not in /EFI/Linux, where the versions' UKIs are"
                    .to_owned()
            )
        );
        assert!(below.join("b+1-2.efi").exists());
        assert!(!below.join("b+2-1.efi").exists());
        assert_eq!(names(root.path()), ["a", "atomos_1+1-2.efi"]);
    }

    /// Verifies: REQ-BOOT-107. Technique: partition. Oracle: specification.
    #[test]
    fn a_variable_that_does_not_read_is_said_as_not_known_and_by_its_name() {
        let unread = Error::Unread(crate::machine_id::Error::VariableUnread {
            name: atomos_init::slot::LOADER_BOOT_COUNT_PATH.to_owned(),
            why: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        });
        assert_eq!(
            said(&Err(unread)),
            (
                Priority::Warning,
                "atomos-init: atomos Setup could not tell whether systemd-boot counted its start \
                 as a try, so none is given back, and a try counted stays counted: systemd-boot's \
                 LoaderBootCountPath could not be read: reading \
                 LoaderBootCountPath-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f: permission denied\n"
                    .to_owned()
            )
        );
        let unread = Error::Unread(crate::machine_id::Error::VariablesUnmounted {
            why: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        });
        assert!(said(&Err(unread)).1.ends_with(
            "stays counted: systemd-boot's LoaderBootCountPath could not be read: mounting the \
             EFI variables: permission denied\n"
        ));
    }

    /// Verifies: REQ-BOOT-108. Technique: partition. Oracle: specification.
    #[test]
    fn setup_stopped_before_its_give_back_says_the_try_stays_counted() {
        assert_eq!(
            kept_said(&Ok(Some(variable(
                "\\EFI\\Linux\\atomos_20261213t0000z+2-1.efi"
            )))),
            Some((
                Priority::Warning,
                "atomos-init: atomos Setup stopped before it gave back the try systemd-boot \
                 counted for its start, so the try stays counted: \
                 /EFI/Linux/atomos_20261213t0000z+2-1.efi has one fewer than before Setup \
                 started\n"
                    .to_owned()
            ))
        );
        // A start that counted no try keeps none, and says nothing.
        assert_eq!(kept_said(&Ok(None)), None);
        assert_eq!(kept_said(&Ok(Some(variable("\\")))), None);
        let unread = Error::Unread(crate::machine_id::Error::VariablesUnmounted {
            why: std::io::Error::from(std::io::ErrorKind::PermissionDenied),
        });
        assert_eq!(
            kept_said(&Err(unread)),
            Some((
                Priority::Warning,
                "atomos-init: atomos Setup stopped before it could tell whether systemd-boot \
                 counted its start as a try, so a try counted stays counted: systemd-boot's \
                 LoaderBootCountPath could not be read: mounting the EFI variables: permission \
                 denied\n"
                    .to_owned()
            ))
        );
    }

    /// Setup's start that stops says its try stays counted, before the one
    /// sentence (decision 0283). Technique: decision table
    /// over Setup's start or another and a try counted or none. Oracle: the
    /// line [`kept_said`] makes, given to the console as it is.
    #[test]
    fn setup_s_stop_says_its_kept_try_and_no_other_start_reads_the_count() {
        let mut said = Vec::new();
        kept(
            true,
            || {
                Ok(Some(variable(
                    "\\EFI\\Linux\\atomos_20261213T0000Z+2-1.efi",
                )))
            },
            |line| said.push(line.to_owned()),
        );
        assert_eq!(
            said,
            [kept_said(&Ok(Some(variable(
                "\\EFI\\Linux\\atomos_20261213T0000Z+2-1.efi"
            ))))
            .map(|(_, line)| line)
            .expect("a line")]
        );
        // A start that counted no try says nothing.
        kept(true, || Ok(None), |line| said.push(line.to_owned()));
        assert_eq!(said.len(), 1);
        // The system's start, not Setup's: its own try, the count not even
        // read.
        kept(
            false,
            || unreachable!("the count is read at Setup's start alone"),
            |line| said.push(line.to_owned()),
        );
        assert_eq!(said.len(), 1);
    }

    /// Verifies: REQ-BOOT-104, REQ-BOOT-106, REQ-BOOT-107. Technique: partition.
    /// Oracle: specification.
    #[test]
    fn a_file_is_renamed_back_and_a_name_already_there_is_left_alone() {
        let directory = tempfile::Builder::new()
            .prefix("atomos-init-setup-try-")
            .tempdir()
            .expect("a directory of the test's own");
        let at = directory.path();
        std::fs::write(at.join("atomos_1+1-2.efi"), b"uki").expect("written");
        renamed(at, "atomos_1+1-2.efi", "atomos_1+2-1.efi").expect("renamed");
        assert_eq!(
            std::fs::read(at.join("atomos_1+2-1.efi")).expect("read"),
            b"uki"
        );
        assert!(!at.join("atomos_1+1-2.efi").exists());

        std::fs::write(at.join("atomos_1+1-2.efi"), b"doubled").expect("written");
        let refused = renamed(at, "atomos_1+1-2.efi", "atomos_1+2-1.efi");
        assert!(matches!(refused, Err(Error::Taken { .. })), "{refused:?}");
        assert_eq!(
            std::fs::read(at.join("atomos_1+1-2.efi")).expect("read"),
            b"doubled"
        );
        assert_eq!(
            said(&refused.map(|()| Given::Uncounted)),
            (
                Priority::Warning,
                "atomos-init: atomos Setup could not give back the try systemd-boot counted for \
                 its start, so the version on trial has one fewer: atomos_1+2-1.efi is on the \
                 ESP beside atomos_1+1-2.efi already, so neither is renamed\n"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-BOOT-107. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_file_that_is_not_there_is_said_with_the_kernel_s_words() {
        let directory = tempfile::Builder::new()
            .prefix("atomos-init-setup-try-")
            .tempdir()
            .expect("a directory of the test's own");
        let refused = renamed(directory.path(), "atomos_1+1-2.efi", "atomos_1+2-1.efi");
        let Err(Error::Renamed { what, path, why }) = refused else {
            panic!("{refused:?}");
        };
        assert_eq!(what, "renaming");
        assert!(path.ends_with("atomos_1+1-2.efi"), "{path}");
        assert_eq!(why.kind(), std::io::ErrorKind::NotFound);
        // An ESP whose file is gone -- not mounted at `/efi`, or renamed
        // since -- keeps the try the start counted, and says so.
        let root = root_holding("atomos_1.efi");
        let refused = given_back(
            root.path(),
            Some(&variable("\\EFI\\Linux\\atomos_1+1-2.efi")),
        );
        let (priority, said) = said(&refused);
        assert_eq!(priority, Priority::Warning);
        assert!(
            said.starts_with(
                "atomos-init: atomos Setup could not give back the try systemd-boot counted for \
                 its start, so the version on trial has one fewer: renaming "
            ),
            "{said}"
        );
        assert!(
            said.ends_with("atomos_1+1-2.efi failed: No such file or directory (os error 2)\n"),
            "{said}"
        );
        assert_eq!(names(root.path()), ["atomos_1.efi"]);
    }
}
