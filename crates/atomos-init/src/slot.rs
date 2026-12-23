// SPDX-License-Identifier: Apache-2.0

//! What the running machine is told of the slot it booted from ([decision
//! 0061]): each a pure function, so that what PID 1 writes is tested without
//! a machine.
//!
//! - **The version** (Q-325): the name of the UKI systemd-boot started,
//!   `atomos_20261209T0130Z.efi`, which it says in its EFI variable
//!   `LoaderEntrySelected`, is the version the machine runs -- never in the
//!   image's bytes, which stay the same for the same inputs, and never in
//!   the slot's partition, which keeps its name whatever it holds. It goes
//!   into `/etc/os-release` as `IMAGE_VERSION=`, beside the image's own
//!   `IMAGE_ID`, where `os-release(5)` says it and an update
//!   compares a newer version with it (decision 0067). Taken only from an
//!   entry named exactly as a version's UKI is ([`version`]). A name nothing
//!   signs: what holds a version to the TPM's minimum, raises it or takes
//!   an update believes it only where the manifest an administrator signed
//!   for that version, beside the UKI on the ESP, names the root hash the
//!   system was verified against (`atomos_update::proof`, decision 0078).
//! - **The root hash the system was verified against**: the one dm-verity
//!   was given from the UKI's signed command line, written to [`ROOT_HASH`]
//!   ([`root_hash`]) -- what booted, which no file on the ESP stands in for.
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
    /// No entry systemd-boot says it started of a version's name.
    #[error(transparent)]
    Entry(#[from] Entry),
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

/// Where the root hash the system was verified against is written, under
/// the new root: on `/run`, which only root writes, in a directory of its
/// own that the updater's writer is shown read-only (decision 0078).
pub const ROOT_HASH: &str = "run/atomos-init/root-hash";

/// What [`ROOT_HASH`] holds for the root hash `root_hash`, hexadecimal as
/// the command line names it: the digits in small letters and a line's
/// end -- the one way `atomos-update` reads it.
#[must_use]
pub fn root_hash(root_hash: &str) -> String {
    format!("{}\n", root_hash.to_ascii_lowercase())
}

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
/// is given on a boot that is counted (decision 0067), under the new root:
/// the build's (`atomos_config::schema::update::ON_TRIAL`).
pub const ON_TRIAL: &str = "usr/lib/atomos/on-trial.conf";

/// Where the units atomos writes are, under the new root.
pub const UNITS: &str = "etc/systemd/system";

/// Where a unit's drop-ins for this boot alone are, under the new root:
/// `/run`, which systemd keeps as `atomos-init` mounted it.
pub const RUNTIME_UNITS: &str = "run/systemd/system";

/// What the image carries to be laid over each of [`RESCUE_UNITS`] where
/// the boot is counted, beside [`ON_TRIAL`], under the root -- the build's
/// (`atomos_config::schema::update::RESCUED_ON_TRIAL`): a version on trial
/// in emergency or rescue mode starts the machine again rather than wait
/// for a person (decision 0067).
pub const RESCUED_ON_TRIAL: &str = "usr/lib/atomos/rescued-on-trial.conf";

/// The units systemd's emergency and rescue modes run their shell in.
pub const RESCUE_UNITS: [&str; 2] = ["emergency.service", "rescue.service"];

/// The name [`ON_TRIAL`] is laid over a unit under: after every drop-in
/// atomos writes, so that what it says holds.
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
/// efivarfs gives [`LOADER_ENTRY_SELECTED`] ([`text`]), in capitals: the
/// entry's name is exactly a version's UKI's -- `atomos_<version>.efi`, or
/// with the boots systemd-boot counts, `atomos_<version>+<left>.efi` or
/// `atomos_<version>+<left>-<done>.efi`, the counts decimal, as the Boot
/// Loader Specification writes them and systemd-boot strips them, and
/// either followed by `@<profile>` where systemd-boot started a profile of
/// the UKI other than the first -- the profile's `ID=`, letters, digits,
/// `.`, `_` and `-`, or its number where it has none: atomos Setup's
/// `@setup` -- in
/// whichever case it gives it, the version letters and digits as a moment
/// is written.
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
    let moment = !version.is_empty() && version.bytes().all(|byte| byte.is_ascii_alphanumeric());
    if !moment {
        return Err(irregular());
    }
    // A moment, written in capitals, whatever case systemd-boot gives the
    // entry's name in.
    Ok(version.to_ascii_uppercase())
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

/// The `os-release` of the running machine: the image's own, `image` --
/// atomos, the release of it and the image's name, as the identity module
/// wrote it (M24.56) -- with the slot's `version` as `IMAGE_VERSION`, in
/// place of any the image said.
#[must_use]
pub fn os_release(image: &str, version: &str) -> String {
    let kept: String = image
        .lines()
        .filter(|line| !line.starts_with("IMAGE_VERSION="))
        .flat_map(|line| [line, "\n"])
        .collect();
    format!("{kept}IMAGE_VERSION={version}\n")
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

#[cfg(test)]
mod tests {
    use super::{
        Entry, counted_file, os_release, root_hash, stops_the_machine, version, volatile_root,
    };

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

    #[test]
    fn the_version_is_read_from_the_entry_systemd_boot_started() {
        for entry in [
            "atomos_20261209T0130Z.efi",
            "atomos_20261209T0130Z+2-1.efi",
            "atomos_20261209T0130Z+3.efi",
            "atomos_20261209T0130Z+0-3.efi",
            "atomos_20261209T0130Z+12-0.efi",
            // As systemd-boot may give it, in small letters.
            "atomos_20261209t0130z+2-1.efi",
            "ATOMOS_20261209T0130Z.EFI",
            // atomos Setup's profile of the version's UKI (roadmap M8.24).
            "atomos_20261209T0130Z.efi@setup",
            "atomos_20261209t0130z+2-1.efi@setup",
            "atomos_20261209T0130Z.efi@1",
            "atomos_20261209T0130Z.efi@a.b_c-12",
        ] {
            assert_eq!(
                version(&variable(entry)).as_deref(),
                Ok("20261209T0130Z"),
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

    #[test]
    fn an_entry_named_as_a_version_s_uki_and_not_exactly_one_s_names_no_version() {
        // Each refusal: what systemd-boot does not strip as counted boots, a
        // `.conf` entry or none of `.efi`, and a version that is no moment.
        for entry in [
            // The breaker of review 3: an older UKI under a newer version's
            // name with a suffix systemd-boot does not count.
            "atomos_20261209T0130Z+x.efi",
            "atomos_20261209T0130Z+.efi",
            "atomos_20261209T0130Z+3-.efi",
            "atomos_20261209T0130Z+-1.efi",
            "atomos_20261209T0130Z+3-1-2.efi",
            "atomos_20261209T0130Z+3x.efi",
            "atomos_20261209T0130Z+3-1x.efi",
            "atomos_20261209T0130Z++3.efi",
            // A profile named by no identifier, none, two, or one after a
            // `.conf`.
            "atomos_20261209T0130Z.efi@",
            "atomos_20261209T0130Z.efi@set up",
            "atomos_20261209T0130Z.efi@set/up",
            "atomos_20261209T0130Z.efi@setup@1",
            "atomos_20261209T0130Z.conf@setup",
            // A Type #1 entry, which starts whatever file it names.
            "atomos_20261209T0130Z.conf",
            "atomos_20261209T0130Z+3.conf",
            // No suffix at all.
            "atomos_20261209T0130Z",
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
            version(&variable("ATOMOS_20261209T0130Z+X.EFI")),
            Err(Entry::Irregular {
                entry: "ATOMOS_20261209T0130Z+X.EFI".to_owned()
            })
        );
        assert!(
            Entry::Unnamed.to_string().contains("names no entry"),
            "{}",
            Entry::Unnamed
        );
    }

    #[test]
    fn the_root_hash_is_written_in_small_letters_on_a_line() {
        assert_eq!(root_hash("AB01"), "ab01\n");
        assert_eq!(super::ROOT_HASH, "run/atomos-init/root-hash");
    }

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
            counted("\\EFI\\Linux\\atomos_20261209T0130Z+2-1.efi"),
            file("/EFI/Linux", "atomos_20261209T0130Z+2-1.efi", true)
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

    /// Requirement: decision 0061 and Q-325 (the version the slot's name),
    /// M24.56 (the system's statement the image's). Technique: example of
    /// the identity module's file with a stale version. Oracle:
    /// os-release(5), one `IMAGE_VERSION`.
    #[test]
    fn the_running_os_release_says_the_image_and_its_version_once() {
        let image = "NAME=\"atomos\"\nID=atomos\nVERSION_ID=0.1.0\n\
                     PRETTY_NAME=\"atomos 0.1.0\"\nIMAGE_VERSION=stale\nIMAGE_ID=gw01\n";
        assert_eq!(
            os_release(image, "20261209T0130Z"),
            "NAME=\"atomos\"\nID=atomos\nVERSION_ID=0.1.0\nPRETTY_NAME=\"atomos 0.1.0\"\n\
             IMAGE_ID=gw01\nIMAGE_VERSION=20261209T0130Z\n"
        );
    }

    #[test]
    fn the_volatile_root_names_the_partition_by_its_numbers() {
        assert_eq!(volatile_root("8:3\n").as_deref(), Some("/dev/block/8:3"));
        for none in ["", "8", "8:", "a:3", "8:3:1"] {
            assert_eq!(volatile_root(none), None, "{none}");
        }
    }
}
