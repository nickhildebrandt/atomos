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
//!   into
//!   `/etc/os-release` as `IMAGE_VERSION=`, beside `IMAGE_ID=atomos`, where
//!   `os-release(5)` says it, `hostnamectl` shows it, and an update compares
//!   a newer version with it (decision 0067).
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
    /// No entry systemd-boot says it started, or one of no version's name.
    #[error(
        "systemd-boot names no entry it started as a version's UKI, which a version is known by"
    )]
    Unnamed,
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

/// What the image is, beside its version, in its `os-release`.
const IMAGE_ID: &str = "atomos";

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
/// efivarfs gives [`LOADER_ENTRY_SELECTED`] ([`text`]): what follows
/// `atomos_` in the UKI's name, before the boots it counts (`+2-1`) and
/// `.efi`, letters and digits as a moment is written. Nothing for an entry
/// of no version's.
#[must_use]
pub fn version(variable: &[u8]) -> Option<String> {
    let entry = text(variable)?.to_ascii_lowercase();
    let named = entry.strip_suffix(".efi").unwrap_or(&entry);
    let uncounted = named.split_once('+').map_or(named, |(before, _)| before);
    uncounted
        .strip_prefix(NAMED)
        .filter(|version| {
            !version.is_empty() && version.bytes().all(|byte| byte.is_ascii_alphanumeric())
        })
        // A moment, written in capitals, whatever case systemd-boot gives
        // the entry's name in.
        .map(str::to_ascii_uppercase)
}

/// The name of the file systemd-boot counts this boot's try in, `variable`
/// as efivarfs gives [`LOADER_BOOT_COUNT_PATH`] ([`text`]), the file's path
/// on the ESP: what follows its last `\`. Nothing for a variable that
/// holds no path.
#[must_use]
pub fn counted_file(variable: &[u8]) -> Option<String> {
    let path = text(variable)?;
    let name = path.rsplit(['\\', '/']).next()?;
    (!name.is_empty()).then(|| name.to_owned())
}

/// The `os-release` of the running machine: the image's own, `image`, with
/// what it said of an image's identity and version replaced by the slot's
/// `version`.
#[must_use]
pub fn os_release(image: &str, version: &str) -> String {
    let kept: String = image
        .lines()
        .filter(|line| !line.starts_with("IMAGE_ID=") && !line.starts_with("IMAGE_VERSION="))
        .flat_map(|line| [line, "\n"])
        .collect();
    format!("{kept}IMAGE_ID={IMAGE_ID}\nIMAGE_VERSION={version}\n")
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
    use super::{counted_file, os_release, stops_the_machine, version, volatile_root};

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
            "atomos_20261209T0130Z",
            // As systemd-boot may give it, in small letters.
            "atomos_20261209t0130z+2-1.efi",
            "ATOMOS_20261209T0130Z.EFI",
        ] {
            assert_eq!(
                version(&variable(entry)).as_deref(),
                Some("20261209T0130Z"),
                "{entry}"
            );
        }
        for none in [
            "atomos_.efi",
            "atomos_2026_12.efi",
            "auto-reboot-to-firmware-setup",
            "debian.conf",
        ] {
            assert_eq!(version(&variable(none)), None, "{none}");
        }
        assert_eq!(version(&[6, 0, 0]), None, "no name at all");
        assert_eq!(version(&[6, 0, 0, 0, 0x00, 0xd8, 0, 0]), None, "no text");
    }

    #[test]
    fn the_counted_file_is_the_last_name_of_the_path_systemd_boot_gives() {
        assert_eq!(
            counted_file(&variable("\\EFI\\Linux\\atomos_20261209T0130Z+2-1.efi")).as_deref(),
            Some("atomos_20261209T0130Z+2-1.efi")
        );
        assert_eq!(
            counted_file(&variable("/EFI/Linux/a.efi")).as_deref(),
            Some("a.efi")
        );
        assert_eq!(counted_file(&variable("a.efi")).as_deref(), Some("a.efi"));
        assert_eq!(counted_file(&variable("\\EFI\\Linux\\")), None, "no name");
        assert_eq!(counted_file(&[6, 0, 0]), None, "no path at all");
        assert_eq!(
            counted_file(&[6, 0, 0, 0, 0x00, 0xd8, 0, 0]),
            None,
            "no text"
        );
    }

    #[test]
    fn the_running_os_release_says_the_image_and_its_version_once() {
        let image = "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\n\
                     IMAGE_VERSION=stale\nIMAGE_ID=other\n";
        assert_eq!(
            os_release(image, "20261209T0130Z"),
            "PRETTY_NAME=\"Debian GNU/Linux 13 (trixie)\"\nID=debian\nIMAGE_ID=atomos\n\
             IMAGE_VERSION=20261209T0130Z\n"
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
