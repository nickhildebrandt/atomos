// SPDX-License-Identifier: Apache-2.0

//! What the running machine is told of the slot it booted from ([decision
//! 0061]): each a pure function, so that what PID 1 writes is tested without
//! a machine.
//!
//! - **The version** is the image's own, in `/usr/lib/os-release` and the
//!   UKI's signed `.osrel`, written by the build (Q-325 and decision 0078,
//!   amended 2026-12-23): PID 1 says it ([`imaged`]) and writes nothing of
//!   it. The name of the entry systemd-boot started ([`version`]) is read
//!   only to find the UKI's file on the ESP ([`crate::esp`]), never as the
//!   version the machine runs.
//! - **The device the root came from**: the root is an overlay over the
//!   system read through dm-verity, which no program can trace to a disk.
//!   `/run/systemd/volatile-root` names the slot's partition by its numbers,
//!   as `systemd-volatile-root` writes it for a root it lays over, and every
//!   program of systemd's that asks for the root's disk reads it -- an
//!   update's `Path=auto` among them.
//!
//! [decision 0061]: ../../../docs/decisions/0061-the-system-on-partitions-of-its-own.md

use std::path::PathBuf;

/// Why the running machine could not be told of its slot: never a reason to
/// stop the boot, and said as a warning.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// A file of the kernel's or of the image's that could not be read.
    #[error("{path} could not be read: {why}")]
    Unread {
        /// The file.
        path: PathBuf,
        /// What the kernel said.
        why: std::io::Error,
    },
    /// A file or a link in the new root that could not be made.
    #[error("{path} could not be written: {why}")]
    Unwritten {
        /// The file or the link.
        path: PathBuf,
        /// What the kernel said.
        why: std::io::Error,
    },
    /// Numbers of a device that are none.
    #[error("the kernel gives the partition's numbers as {numbers:?}")]
    Unnumbered {
        /// What it gives.
        numbers: String,
    },
    /// `/run` in the new root, not mounted.
    #[error("/run could not be mounted in the new root: {why}")]
    Unmounted {
        /// What the kernel said.
        why: std::io::Error,
    },
}

/// Where systemd looks for the device the root was laid over.
pub const VOLATILE_ROOT: &str = "run/systemd/volatile-root";

/// What every name of a version's UKI begins with, as the build writes it
/// (`atomos_image::disk::version_name`).
const NAMED: &str = "atomos_";

/// The variable systemd-boot sets, as efivarfs names it: the entry it
/// started, a UKI's by its file name.
pub const LOADER_ENTRY_SELECTED: &str = "LoaderEntrySelected-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";

/// The variable systemd-boot sets where the entry it started counts its
/// tries -- one an update wrote, on trial until a boot of it completes --
/// as efivarfs names it: the entry's path on the ESP.
pub const LOADER_BOOT_COUNT_PATH: &str = "LoaderBootCountPath-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";

/// The variable that names the entry systemd-boot starts where nothing is
/// chosen at its menu -- set there with `d`, or by `bootctl set-default` --
/// as efivarfs names it.
pub const LOADER_ENTRY_DEFAULT: &str = "LoaderEntryDefault-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";

/// The variable that names the entry systemd-boot starts the next time
/// alone -- `bootctl set-oneshot`, `systemctl reboot --boot-loader-entry`
/// -- as efivarfs names it.
pub const LOADER_ENTRY_ONE_SHOT: &str = "LoaderEntryOneShot-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";

/// Where the image carries what a unit that stops the machine when it fails
/// is given on a boot that is counted (decision 0067), under the root: the
/// build's (`atomos_config::schema::update::ON_TRIAL`), which
/// `atomos-trial-generator` lays over each such unit.
pub const ON_TRIAL: &str = "usr/lib/atomos/on-trial.conf";

/// Where the units atomos writes are, under the root.
pub const UNITS: &str = "etc/systemd/system";

/// What the image carries to be laid over each of [`RESCUE_UNITS`] where
/// the boot is counted, beside [`ON_TRIAL`], under the root -- the build's
/// (`atomos_config::schema::update::RESCUED_ON_TRIAL`): a version on trial
/// in emergency or rescue mode starts the machine again rather than wait
/// for a person (decision 0067).
pub const RESCUED_ON_TRIAL: &str = "usr/lib/atomos/rescued-on-trial.conf";

/// The units systemd's emergency and rescue modes run in: what every image
/// runs there is `atomos-init`'s message ([`crate::emergency`]).
pub const RESCUE_UNITS: [&str; 2] = ["emergency.service", "rescue.service"];

/// The name [`ON_TRIAL`] is laid over a unit under, in the generator's
/// directory: after every drop-in atomos writes, so that what it says
/// holds -- systemd reads a unit's drop-ins of every directory in the order
/// of their names.
pub const ON_TRIAL_NAMED: &str = "99-atomos-on-trial.conf";

/// Whether the unit file `text` stops the machine when the unit fails --
/// its `FailureAction=` the last it says, a halt or a power-off of any
/// force -- so that on a boot that is counted it is given [`ON_TRIAL`],
/// and starts the machine again instead.
#[must_use]
pub fn stops_the_machine(text: &str) -> bool {
    text.lines()
        .rev()
        .find_map(|line| line.trim().strip_prefix("FailureAction="))
        .is_some_and(|action| {
            let action = action.trim();
            ["halt", "poweroff"].iter().any(|stops| {
                action
                    .strip_prefix(stops)
                    .is_some_and(|force| ["", "-force", "-immediate"].contains(&force))
            })
        })
}

/// The text an EFI variable of systemd-boot's holds, `variable` as
/// efivarfs gives it: four bytes of attributes, then UTF-16, ended by a
/// nought. Nothing for one that holds no text.
#[must_use]
pub fn text(variable: &[u8]) -> Option<String> {
    let units: Vec<u16> = variable
        .get(4..)?
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|unit| *unit != 0)
        .collect();
    String::from_utf16(&units).ok()
}

/// The version of the entry systemd-boot says it started, `variable` as
/// efivarfs gives [`LOADER_ENTRY_SELECTED`] ([`text`]), as a version is
/// written ([`crate::esp::is_version`]): the entry's name is exactly a
/// version's UKI's -- `atomos_<version>.efi`, or
/// with the boots systemd-boot counts, `atomos_<version>+<left>.efi` or
/// `atomos_<version>+<left>-<done>.efi`, the counts decimal, as the Boot
/// Loader Specification writes them and systemd-boot strips them, and
/// either followed by `@<profile>` where systemd-boot started a profile of
/// the UKI other than the first -- the profile's `ID=`, letters, digits,
/// `.`, `_` and `-`, or its number where it has none: atomos Setup's
/// `@setup` -- in whichever case it gives it, FAT's names being the same in
/// any.
///
/// # Errors
///
/// [`Entry::Unnamed`] for a variable that holds no text, or an entry that
/// does not begin as a version's UKI does; [`Entry::Irregular`] for one
/// that does and is not exactly one's name -- `atomos_<version>+x.efi`, or
/// a `.conf` entry, which systemd-boot starts as an entry of its own,
/// whatever file it names: the name of a version it does not prove it is,
/// so a version it is not taken from.
pub fn version(variable: &[u8]) -> Result<String, Entry> {
    let entry = text(variable).ok_or(Entry::Unnamed)?;
    let lower = entry.to_ascii_lowercase();
    if !lower.starts_with(NAMED) {
        return Err(Entry::Unnamed);
    }
    let irregular = || Entry::Irregular {
        entry: entry.clone(),
    };
    // A profile of the UKI other than the first, as systemd-boot 257 names
    // its entry: by the profile's `ID=`, or its number where it has none --
    // atomos Setup's `@setup` (roadmap M8.24, measured on OVMF).
    let identifier = |profile: &str| {
        !profile.is_empty()
            && profile
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
    };
    let file = match lower.rsplit_once('@') {
        Some((file, profile)) if identifier(profile) => file,
        Some(_) => return Err(irregular()),
        None => lower.as_str(),
    };
    // The count read as systemd-boot reads it: one it would not read is
    // part of the stem, which is then no version's.
    let named = crate::esp::boot_count::read(file).map_err(|_| irregular())?;
    let version = named.stem().strip_prefix(NAMED).ok_or_else(irregular)?;
    if !crate::esp::is_version(version) {
        return Err(irregular());
    }
    Ok(version.to_owned())
}

/// Why the entry systemd-boot says it started names no version.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Entry {
    /// No entry, or one of no version's: another system's, or one of
    /// systemd-boot's own.
    #[error(
        "systemd-boot names no entry it started as a version's UKI, which a version is known by"
    )]
    Unnamed,
    /// An entry that begins as a version's UKI's name and is not one's.
    #[error(
        "systemd-boot started the entry {entry:?}, which begins as a version's UKI's name and \
         is not one -- atomos_<version>.efi, its boots counted as +<left> or +<left>-<done> -- \
         so no version is taken from it: a UKI put on the ESP under a name a newer version's \
         check would read past, or an entry of its own that starts any file (decision 0078)"
    )]
    Irregular {
        /// The entry, as systemd-boot gave it.
        entry: String,
    },
}

/// The file systemd-boot counts this boot's try in, as
/// [`counted_file`] reads its path on the ESP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CountedFile {
    /// The directory, its names parted by `/` as systemd's own programs
    /// read the path (`efi_get_variable_path`): `/EFI/Linux` for a
    /// version's UKI; empty for a path of a name alone.
    pub directory: String,
    /// The file's name: never empty, and never holding `\` or `/`.
    pub name: String,
}

impl CountedFile {
    /// Whether the file is in [`crate::esp::BOOT_IMAGES`], where the
    /// versions' UKIs are, in whatever case the firmware wrote the
    /// directory -- FAT's names are the same in any.
    #[must_use]
    pub fn is_a_boot_image(&self) -> bool {
        self.directory
            .strip_prefix('/')
            .is_some_and(|directory| directory.eq_ignore_ascii_case(crate::esp::BOOT_IMAGES))
    }
}

impl std::fmt::Display for CountedFile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.directory.is_empty() {
            formatter.write_str(&self.name)
        } else {
            write!(formatter, "{}/{}", self.directory, self.name)
        }
    }
}

/// The file systemd-boot counts this boot's try in, `variable` as efivarfs
/// gives [`LOADER_BOOT_COUNT_PATH`] ([`text`]), the file's path on the ESP,
/// read as systemd's own programs read it: each `\` a `/`, the name what
/// follows the last, the directory what goes before it. The one reader of
/// the variable, so that whoever renames the file and whoever repairs the
/// ESP take the same file from it. Nothing for a variable that holds no
/// path, or a path that ends in no name.
#[must_use]
pub fn counted_file(variable: &[u8]) -> Option<CountedFile> {
    let path = text(variable)?.replace('\\', "/");
    let (directory, name) = path.rsplit_once('/').unwrap_or(("", &path));
    (!name.is_empty()).then(|| CountedFile {
        directory: directory.to_owned(),
        name: name.to_owned(),
    })
}

/// What `/run/systemd/volatile-root` points at for the partition whose
/// numbers the kernel shows as `numbers` (`8:3`): its node by them, as
/// systemd reads it back. Nothing for numbers that are none.
#[must_use]
pub fn volatile_root(numbers: &str) -> Option<String> {
    let (major, minor) = numbers.trim().split_once(':')?;
    let number = |text: &str| text.parse::<u32>().ok();
    Some(format!("/dev/block/{}:{}", number(major)?, number(minor)?))
}

/// The field of an image's `os-release` that names its version.
pub const VERSION: &str = "IMAGE_VERSION";

/// The version the image says it is, [`VERSION`] in its `os-release`,
/// `text` ([`field`]). Said at every start, for the console and the journal
/// to name the version that runs; nothing decides by it -- the updater
/// reads the version itself (decision 0078, amended 2026-12-23).
#[must_use]
pub fn imaged(text: &str) -> Option<&str> {
    field(text, VERSION)
}

/// What `atomos-init` says of the version that runs, in its one form --
/// at a start, and in emergency and rescue mode ([`crate::emergency`]): a
/// line, ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VersionSaid {
    /// The line that names the version.
    Named(String),
    /// The warning that the version is not known, and why.
    NotKnown(String),
}

impl VersionSaid {
    /// The line, either.
    #[must_use]
    pub fn line(&self) -> &str {
        match self {
            Self::Named(line) | Self::NotKnown(line) => line,
        }
    }
}

/// What is said of the version that runs, the image's `os-release` at
/// `shown` as it was `read`.
#[must_use]
pub fn version_said(shown: &str, read: Result<&str, &std::io::Error>) -> VersionSaid {
    match read {
        Ok(text) => match imaged(text) {
            Some(version) => VersionSaid::Named(format!(
                "atomos-init: the version is {version}, as its image says\n"
            )),
            None => VersionSaid::NotKnown(format!(
                "atomos-init: {shown} names no {VERSION}: the version that runs is not known, and \
                 an update cannot protect it\n"
            )),
        },
        Err(why) => VersionSaid::NotKnown(format!(
            "atomos-init: {shown} could not be read, and the version that runs is not known: \
             {}\n",
            atomos_error::said(why)
        )),
    }
}

/// The value `text`, an `os-release`, gives `key`, its quotes taken off:
/// the last line that assigns it, after `os-release(5)` -- `KEY=value`
/// lines, a value in double or single quotes or none, comments and blank
/// lines passed over, the last assignment the one that holds, as systemd's
/// own reader takes it. None where no line assigns it, or the value is
/// empty. The one reader of an `os-release` in atomos: PID 1 says the
/// version by it ([`imaged`]), and `atomos-update` reads what an image says
/// of itself by it (`atomos_update::release`).
#[must_use]
pub fn field<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    text.lines()
        .filter_map(|line| {
            let (named, value) = line.trim().split_once('=')?;
            (named == key).then(|| unquoted(value))
        })
        .next_back()
        .filter(|value| !value.is_empty())
}

/// `value` without one pair of the quotes around it, double or single.
fn unquoted(value: &str) -> &str {
    ['"', '\'']
        .into_iter()
        .find_map(|quote| value.strip_prefix(quote)?.strip_suffix(quote))
        .unwrap_or(value)
}

#[cfg(test)]
mod tests {
    use super::{Entry, counted_file, field, imaged, stops_the_machine, version, volatile_root};

    #[test]
    fn the_version_an_image_says_is_its_os_release_s_last_assignment() {
        assert_eq!(
            imaged("ID=debian\nIMAGE_ID=gw\nIMAGE_VERSION=20261223t0641z\n"),
            Some("20261223t0641z")
        );
        for quoted in ["\"20261223t0641z\"", "'20261223t0641z'"] {
            assert_eq!(
                imaged(&format!("IMAGE_VERSION={quoted}\n")),
                Some("20261223t0641z")
            );
        }
        // The last one said holds, as every reader of os-release takes it.
        assert_eq!(
            imaged("IMAGE_VERSION=20261201t0000z\nIMAGE_VERSION=20261223t0641z\n"),
            Some("20261223t0641z")
        );
        for none in [
            "",
            "ID=debian\n",
            "IMAGE_VERSION=\n",
            "IMAGE_VERSION=\"\"\n",
            "XIMAGE_VERSION=1\n",
        ] {
            assert_eq!(imaged(none), None, "{none:?}");
        }
    }

    #[test]
    fn the_version_is_said_in_one_form_and_where_it_is_not_known_why() {
        use super::{VersionSaid, version_said};
        let shown = "/mnt/merged/usr/lib/os-release";
        let named = version_said(shown, Ok("IMAGE_VERSION=20261223T0641Z\n"));
        assert_eq!(
            named,
            VersionSaid::Named(
                "atomos-init: the version is 20261223T0641Z, as its image says\n".to_owned()
            )
        );
        assert_eq!(
            named.line(),
            "atomos-init: the version is 20261223T0641Z, as its image says\n"
        );
        assert_eq!(
            version_said(shown, Ok("ID=debian\n")),
            VersionSaid::NotKnown(
                "atomos-init: /mnt/merged/usr/lib/os-release names no IMAGE_VERSION: the \
                 version that runs is not known, and an update cannot protect it\n"
                    .to_owned()
            )
        );
        let unread = std::io::Error::from(std::io::ErrorKind::NotFound);
        assert_eq!(
            version_said(shown, Err(&unread)),
            VersionSaid::NotKnown(format!(
                "atomos-init: /mnt/merged/usr/lib/os-release could not be read, and the version \
                 that runs is not known: {unread}\n"
            ))
        );
    }

    #[test]
    fn a_field_is_its_own_key_s_last_assignment_and_no_other_s() {
        let text =
            "# PRETTY_NAME=commented\nPRETTY_NAME=\"atomos\"\n\n  ID=atomos  \nID_LIKE=debian\n";
        assert_eq!(field(text, "PRETTY_NAME"), Some("atomos"));
        assert_eq!(field(text, "ID"), Some("atomos"));
        assert_eq!(field(text, "ID_LIKE"), Some("debian"));
        // A key only a prefix of another's, or a line with no assignment,
        // names nothing; one pair of quotes alone is taken off.
        assert_eq!(field("IDX=1\nID\n", "ID"), None);
        assert_eq!(field("ID=\"'atomos'\"\n", "ID"), Some("'atomos'"));
        assert_eq!(field("ID=\"atomos\n", "ID"), Some("\"atomos"));
    }

    /// Verifies: REQ-BOOT-66. Technique: partition. Oracle: specification.
    #[test]
    fn a_unit_that_halts_or_powers_off_when_it_fails_stops_the_machine_and_no_other() {
        for action in [
            "halt",
            "halt-force",
            "halt-immediate",
            "poweroff",
            "poweroff-force",
            "poweroff-immediate",
        ] {
            assert!(
                stops_the_machine(&format!("Description=x\n  FailureAction={action} \n")),
                "{action}"
            );
        }
        for text in [
            "Description=x\n",
            "FailureAction=reboot\n",
            "FailureAction=none\n",
            "FailureAction=halted\n",
            "SuccessAction=halt\n",
            // The last one said holds.
            "FailureAction=halt\nFailureAction=reboot\n",
        ] {
            assert!(!stops_the_machine(text), "{text}");
        }
    }

    /// `entry` as efivarfs gives a variable holding it.
    fn variable(entry: &str) -> Vec<u8> {
        let mut out = vec![6, 0, 0, 0];
        for unit in entry.encode_utf16().chain([0]) {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }

    /// Verifies: REQ-BOOT-67. Technique: syntax, partition. Oracle: specification.
    #[test]
    fn the_version_is_read_from_the_entry_systemd_boot_started() {
        for entry in [
            "atomos_20261209t0130z.efi",
            "atomos_20261209t0130z+2-1.efi",
            "atomos_20261209t0130z+3.efi",
            "atomos_20261209t0130z+0-3.efi",
            "atomos_20261209t0130z+12-0.efi",
            // A counted file renamed in capitals, which FAT holds as the
            // same file: systemd-boot gives its entry in its name's case.
            "ATOMOS_20261209T0130Z+2-1.EFI",
            "ATOMOS_20261209T0130Z+3.EFI@setup",
            // atomos Setup's profile of the version's UKI (roadmap M8.24).
            "atomos_20261209t0130z.efi@setup",
            "atomos_20261209t0130z+2-1.efi@setup",
            "atomos_20261209t0130z.efi@1",
            "atomos_20261209t0130z.efi@a.b_c-12",
        ] {
            assert_eq!(
                version(&variable(entry)).as_deref(),
                Ok("20261209t0130z"),
                "{entry}"
            );
        }
        for none in ["auto-reboot-to-firmware-setup", "debian.conf", "atomos"] {
            assert_eq!(version(&variable(none)), Err(Entry::Unnamed), "{none}");
        }
        assert_eq!(version(&[6, 0, 0]), Err(Entry::Unnamed), "no name at all");
        assert_eq!(
            version(&[6, 0, 0, 0, 0x00, 0xd8, 0, 0]),
            Err(Entry::Unnamed),
            "no text"
        );
    }

    /// Verifies: REQ-BOOT-67. Technique: syntax. Oracle: specification.
    #[test]
    fn an_entry_named_as_a_version_s_uki_and_not_exactly_one_s_names_no_version() {
        // Each refusal: what systemd-boot does not strip as counted boots, a
        // `.conf` entry or none of `.efi`, and a version that is no moment.
        for entry in [
            // The breaker of review 3: an older UKI under a newer version's
            // name with a suffix systemd-boot does not count.
            "atomos_20261209t0130z+x.efi",
            "atomos_20261209t0130z+.efi",
            "atomos_20261209t0130z+3-.efi",
            "atomos_20261209t0130z+-1.efi",
            "atomos_20261209t0130z+3-1-2.efi",
            "atomos_20261209t0130z+3x.efi",
            "atomos_20261209t0130z+3-1x.efi",
            "atomos_20261209t0130z++3.efi",
            // A profile named by no identifier, none, two, or one after a
            // `.conf`.
            "atomos_20261209t0130z.efi@",
            "atomos_20261209t0130z.efi@set up",
            "atomos_20261209t0130z.efi@set/up",
            "atomos_20261209t0130z.efi@setup@1",
            "atomos_20261209t0130z.conf@setup",
            // A Type #1 entry, which starts whatever file it names.
            "atomos_20261209t0130z.conf",
            "atomos_20261209t0130z+3.conf",
            // No suffix at all.
            "atomos_20261209t0130z",
            "atomos_.efi",
            "atomos_+3.efi",
            "atomos_2026_12.efi",
            "atomos_2026.12.efi",
        ] {
            let refused = version(&variable(entry)).expect_err(entry);
            assert_eq!(
                refused,
                Entry::Irregular {
                    entry: entry.to_owned()
                },
                "{entry}"
            );
            let said = refused.to_string();
            assert!(
                said.starts_with(&format!("systemd-boot started the entry {entry:?}"))
                    && said.contains("no version is taken from it"),
                "{said}"
            );
        }
        // Said as systemd-boot gave it, whatever its case.
        assert_eq!(
            version(&variable("ATOMOS_20261209t0130z+X.EFI")),
            Err(Entry::Irregular {
                entry: "ATOMOS_20261209t0130z+X.EFI".to_owned()
            })
        );
        assert!(
            Entry::Unnamed.to_string().contains("names no entry"),
            "{}",
            Entry::Unnamed
        );
    }

    /// Verifies: REQ-BOOT-104. Technique: partition, syntax. Oracle: specification.
    #[test]
    fn the_counted_file_is_the_last_name_of_the_path_systemd_boot_gives() {
        let counted = |path: &str| {
            counted_file(&variable(path)).map(|file| {
                let image = file.is_a_boot_image();
                (file.directory, file.name, image)
            })
        };
        let file = |directory: &str, name: &str, image| {
            Some((directory.to_owned(), name.to_owned(), image))
        };
        assert_eq!(
            counted("\\EFI\\Linux\\atomos_20261209t0130z+2-1.efi"),
            file("/EFI/Linux", "atomos_20261209t0130z+2-1.efi", true)
        );
        assert_eq!(
            counted("/EFI/Linux/a.efi"),
            file("/EFI/Linux", "a.efi", true)
        );
        assert_eq!(
            counted("\\efi\\LINUX\\a.efi"),
            file("/efi/LINUX", "a.efi", true)
        );
        assert_eq!(counted("a.efi"), file("", "a.efi", false));
        assert_eq!(
            counted("\\loader\\entries\\a+1-2.conf"),
            file("/loader/entries", "a+1-2.conf", false)
        );
        // Both separators part the path, as systemd's own programs read
        // it: a `/` in what systemd-boot wrote is a directory more, never
        // part of the name -- the file a rename takes is the one a repair
        // of the ESP takes.
        assert_eq!(
            counted("\\EFI\\Linux\\a/b+1-2.efi"),
            file("/EFI/Linux/a", "b+1-2.efi", false)
        );
        assert_eq!(
            counted_file(&variable("\\EFI\\Linux\\a.efi"))
                .expect("a file")
                .to_string(),
            "/EFI/Linux/a.efi"
        );
        assert_eq!(
            counted_file(&variable("a.efi"))
                .expect("a file")
                .to_string(),
            "a.efi"
        );
        assert_eq!(counted("\\EFI\\Linux\\"), None, "no name");
        assert_eq!(counted_file(&[6, 0, 0]), None, "no path at all");
        assert_eq!(
            counted_file(&[6, 0, 0, 0, 0x00, 0xd8, 0, 0]),
            None,
            "no text"
        );
    }

    /// Verifies: REQ-BOOT-69. Technique: partition. Oracle: specification.
    #[test]
    fn the_volatile_root_names_the_partition_by_its_numbers() {
        assert_eq!(volatile_root("8:3\n").as_deref(), Some("/dev/block/8:3"));
        for none in ["", "8", "8:", "a:3", "8:3:1"] {
            assert_eq!(volatile_root(none), None, "{none}");
        }
    }
}
