// SPDX-License-Identifier: Apache-2.0

//! `capture <topic>`: what the machine's hardware is, recorded into an
//! archive for fixtures, replays and fuzz seeds once the machine is gone
//! -- one more claim kind of decision 0263 (its capture of 2026-12-22,
//! roadmap M22.186), never a second tool.
//!
//! A capture gathers the machine's identifiers first
//! ([`identifiers::gathered`]), then what its topic reads into an
//! [`archive::Archive`], then holds the archive's every byte -- and the
//! record that will say it -- to the privacy check ([`privacy::Check`]):
//! where any identifier of the machine occurs in it, in any form, the
//! archive is refused and nothing is written. Only an archive the check
//! passed is written, to [`DIRECTORY`]`/capture-<topic>.tar`, mode 0600,
//! for `cargo xtask hardware capture` to pull into the developer's private
//! archive and take away. A source of an identifier that is there and
//! cannot be read makes the capture `invalid`: the check would not know
//! what to look for.
//!
//! The topics, each a module: [`firmware`], [`display`], [`frames`],
//! [`input`] and [`power`] (tier 1), [`kms`] and [`suspend`] (tier 2), and
//! [`gestures`] (tier 3, a person at the machine); [`tpm`], [`variables`],
//! [`sound`], [`camera`], [`wifi`], [`bluetooth`] and [`devices`] (tier 2's
//! #13 to #19, 2026-12-23); [`kdf`], M19.28's key derivation timed.

pub mod archive;
pub mod bluetooth;
pub mod camera;
pub mod devices;
pub mod display;
pub mod firmware;
pub mod frames;
pub mod gestures;
pub mod identifiers;
pub mod input;
pub mod kdf;
pub mod kms;
pub mod power;
pub mod privacy;
pub mod recording;
pub mod sound;
pub mod suspend;
pub mod timeline;
pub mod tpm;
pub mod variables;
pub mod wifi;

use std::io::Write as _;
use std::str::FromStr;

use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use atomos_test_record::{Conclusion, Measure, Unit, Verdict};

use self::archive::Archive;
use self::privacy::{Check, Finding, Kind};
use crate::command::Settings;
use crate::machine::Machine;

/// Where the archive is written: the harness's own directory, a memory
/// file system the next boot empties.
pub const DIRECTORY: &str = "/run/atomos-hardware-harness";

/// What a capture traces to.
pub const REQUIREMENTS: [&str; 3] = ["M22.186", "M22.33", "0263"];

/// The most findings a refused archive's record says.
pub const MOST_FINDINGS: usize = 16;

/// What a capture records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Topic {
    /// The firmware's versions.
    Firmware,
    /// The panel and its connectors.
    Display,
    /// The frame traces of the latency and animation claims.
    Frames,
    /// The input devices' descriptions.
    Input,
    /// The power and thermal files.
    Power,
    /// The DRM devices' planes, properties and formats.
    Kms,
    /// The sleeps' timeline.
    Suspend,
    /// The touchpad's and the keyboard's reports of a script's gestures.
    Gestures,
    /// The TPM's measurements: its event logs, PCRs and fixed properties.
    Tpm,
    /// The firmware's Secure Boot and boot variables.
    Variables,
    /// The sound cards, their codecs and their use cases.
    Sound,
    /// The cameras' descriptors and formats.
    Camera,
    /// The Wi-Fi radios' capabilities.
    Wifi,
    /// The Bluetooth adapters.
    Bluetooth,
    /// The PCI and USB trees.
    Devices,
    /// Argon2id's time.
    Kdf,
}

impl Topic {
    /// Every topic, in the order `list` says them.
    pub const ALL: [Self; 16] = [
        Self::Firmware,
        Self::Display,
        Self::Frames,
        Self::Input,
        Self::Power,
        Self::Kms,
        Self::Suspend,
        Self::Gestures,
        Self::Tpm,
        Self::Variables,
        Self::Sound,
        Self::Camera,
        Self::Wifi,
        Self::Bluetooth,
        Self::Devices,
        Self::Kdf,
    ];

    /// The word the topic is asked by.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Firmware => "firmware",
            Self::Display => "display",
            Self::Frames => "frames",
            Self::Input => "input",
            Self::Power => "power",
            Self::Kms => "kms",
            Self::Suspend => "suspend",
            Self::Gestures => "gestures",
            Self::Tpm => "tpm",
            Self::Variables => "variables",
            Self::Sound => "sound",
            Self::Camera => "camera",
            Self::Wifi => "wifi",
            Self::Bluetooth => "bluetooth",
            Self::Devices => "devices",
            Self::Kdf => "kdf",
        }
    }

    /// Every topic's word, the last after an "or": what a command line
    /// that names none, or another, is told it may name.
    #[must_use]
    pub fn listed() -> String {
        let [rest @ .., last] = Self::ALL;
        let rest: Vec<&str> = rest.iter().map(|topic| topic.word()).collect();
        format!("{} or {}", rest.join(", "), last.word())
    }

    /// The claim's word in its record: `capture-<topic>`.
    #[must_use]
    pub fn claim(self) -> String {
        format!("capture-{}", self.word())
    }

    /// Where its archive is written, as the machine names it.
    #[must_use]
    pub fn archive(self) -> String {
        format!("{DIRECTORY}/capture-{}.tar", self.word())
    }
}

/// A word that names no topic.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("no capture is called {0:?} ({listed})", listed = Topic::listed())]
pub struct Unknown(String);

impl FromStr for Topic {
    type Err = Unknown;

    fn from_str(word: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|topic| topic.word() == word)
            .ok_or_else(|| Unknown(word.to_owned()))
    }
}

/// What a topic read of the machine.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Captured {
    /// The archive's members.
    pub archive: Archive,
    /// What it says of what it read, a sentence each.
    pub evidence: Vec<String>,
    /// Why there was nothing to capture, where there was not.
    pub unmet: Option<String>,
}

/// `topic` captured on `machine` with `settings`: its record, its archive
/// written where the privacy check passed it.
///
/// The record is said too, to the journal and to the developer, whatever
/// its verdict: a refusal names a member, an unread source its path, and
/// either can hold an identifier (a Bluetooth mouse's battery is named for
/// its address, a userdb record for its person). So every record is held
/// to the check of every identifier that can be searched for, and one that
/// would say an identifier says only that it was withheld.
#[must_use]
pub fn run(topic: Topic, machine: &Machine, settings: &Settings) -> Conclusion {
    let path = machine.path(&topic.archive());
    let gathered = identifiers::gathered(machine);
    let record = recorded(topic, machine, settings, &gathered);
    let holding = Check::searchable(&gathered.identifiers);
    let Some(finding) = holding.found(record.line().as_bytes()) else {
        return record;
    };
    let _ = std::fs::remove_file(&path);
    Conclusion {
        verdict: if record.verdict == Verdict::Recorded {
            Verdict::Failed
        } else {
            record.verdict
        },
        measures: Vec::new(),
        evidence: vec![format!(
            "the capture's own record held a {} of the machine, as {}: its evidence is withheld, and no archive is left",
            finding.kind.word(),
            finding.form.word()
        )],
        ..record
    }
}

/// `topic` captured on `machine` with `settings` and what was `gathered`
/// of it: its record before it is held to the check.
fn recorded(
    topic: Topic,
    machine: &Machine,
    settings: &Settings,
    gathered: &identifiers::Gathered,
) -> Conclusion {
    let mut record = Conclusion {
        claim: topic.claim(),
        requirements: REQUIREMENTS.map(str::to_owned).to_vec(),
        verdict: Verdict::Invalid,
        measures: Vec::new(),
        evidence: Vec::new(),
    };
    // An archive left by an earlier run is never taken for this one's.
    let path = machine.path(&topic.archive());
    let _ = std::fs::remove_file(&path);
    let check = match checked(gathered) {
        Ok(check) => check,
        Err((verdict, evidence)) => {
            record.verdict = verdict;
            record.evidence = evidence;
            return record;
        }
    };
    record.evidence.push(gathered_said(&gathered.identifiers));
    let captured = match topic {
        Topic::Firmware => firmware::captured(machine),
        Topic::Display => display::captured(machine),
        Topic::Frames => frames::captured(machine, settings),
        Topic::Input => input::captured(machine),
        Topic::Power => power::captured(machine),
        Topic::Kms => kms::captured(machine),
        Topic::Suspend => suspend::captured(machine, settings),
        Topic::Gestures => gestures::captured(machine, settings),
        Topic::Tpm => tpm::captured(machine, &check),
        Topic::Variables => variables::captured(machine, &check),
        Topic::Sound => sound::captured(machine),
        Topic::Camera => camera::captured(machine),
        Topic::Wifi => wifi::captured(machine, &check),
        Topic::Bluetooth => bluetooth::captured(machine),
        Topic::Devices => devices::captured(machine),
        Topic::Kdf => kdf::captured(machine),
    };
    record.evidence.extend(captured.evidence.iter().cloned());
    if let Some(unmet) = captured.unmet {
        record.verdict = Verdict::Unmet;
        record.evidence.push(unmet);
        return record;
    }
    let bytes = match passed(&check, &captured.archive) {
        Ok(bytes) => bytes,
        Err(evidence) => {
            record.verdict = Verdict::Failed;
            record.evidence.extend(evidence);
            return record;
        }
    };
    record.measures = [
        ("archive-bytes", bytes.len(), Unit::Bytes),
        ("members", captured.archive.len(), Unit::Count),
        ("identifiers", gathered.identifiers.len(), Unit::Count),
        ("patterns", check.patterns(), Unit::Count),
    ]
    .into_iter()
    .map(|(name, value, unit)| Measure::new(name, i64::try_from(value).unwrap_or(i64::MAX), unit))
    .collect();
    match written(&path, &bytes) {
        Ok(()) => {
            record.verdict = Verdict::Recorded;
            record.evidence.push(format!(
                "{} members, no identifier of the machine in any of them, written to {}",
                captured.archive.len(),
                topic.archive()
            ));
        }
        Err(error) => {
            record.verdict = Verdict::Failed;
            record.evidence.push(format!(
                "the archive was not written to {}: {}",
                topic.archive(),
                atomos_error::said(&error)
            ));
        }
    }
    record
}

/// The check of what was `gathered`; where it cannot be made, the verdict
/// and why: `invalid` where a source was there and not read, `failed`
/// where an identifier cannot be told apart from other bytes.
fn checked(gathered: &identifiers::Gathered) -> Result<Check, (Verdict, Vec<String>)> {
    if !gathered.unread.is_empty() {
        return Err((
            Verdict::Invalid,
            gathered
                .unread
                .iter()
                .map(|unread| {
                    format!(
                        "not every {} of the machine was gathered: {} is there and was not read ({}), so the archive could not be checked and nothing was written",
                        unread.kind.word(),
                        unread.source,
                        unread.why
                    )
                })
                .collect(),
        ));
    }
    Check::of(&gathered.identifiers).map_err(|unsearchable| {
        (
            Verdict::Failed,
            vec![format!(
                "{}: nothing was written",
                atomos_error::said(&unsearchable)
            )],
        )
    })
}

/// `archive` written and held to `check`, each member and then its every
/// byte: the archive's bytes where no identifier occurs in them, else why
/// it is refused.
fn passed(check: &Check, archive: &Archive) -> Result<Vec<u8>, Vec<String>> {
    let bytes = archive.written().map_err(|error| {
        vec![format!(
            "the archive was not written: {}",
            atomos_error::said(&error)
        )]
    })?;
    let findings = found(check, archive);
    if !findings.is_empty() {
        return Err(findings
            .iter()
            .take(MOST_FINDINGS)
            .map(|(member, finding)| refused(Some(member), finding))
            .collect());
    }
    match check.found(&bytes) {
        Some(finding) => Err(vec![refused(None, &finding)]),
        None => Ok(bytes),
    }
}

/// Each member of `archive` held to `check`: the members an identifier
/// occurs in, by name or by data, and where.
#[must_use]
pub fn found(check: &Check, archive: &Archive) -> Vec<(String, Finding)> {
    archive
        .members()
        .filter_map(|(name, bytes)| {
            check
                .found(name.as_bytes())
                .or_else(|| check.found(bytes))
                .map(|finding| (name.to_owned(), finding))
        })
        .collect()
}

/// The sentence that says where `finding` is: in `member`, or in the
/// archive's own bytes.
fn refused(member: Option<&str>, finding: &Finding) -> String {
    let place = member.map_or_else(
        || "the archive".to_owned(),
        |member| format!("member {member}"),
    );
    format!(
        "a {} of the machine occurs in {place} at byte {}, as {}: the archive is refused and nothing was written",
        finding.kind.word(),
        finding.offset,
        finding.form.word()
    )
}

/// The sentence that says what was gathered: how many identifiers of each
/// kind, never one of them.
fn gathered_said(identifiers: &[privacy::Identifier]) -> String {
    let counted: Vec<String> = Kind::ALL
        .iter()
        .filter_map(|kind| {
            let count = identifiers
                .iter()
                .filter(|identifier| identifier.kind() == *kind)
                .count();
            (count > 0).then(|| format!("{count} {}", kind.word()))
        })
        .collect();
    format!(
        "{} identifiers of the machine gathered and searched for: {}",
        identifiers.len(),
        if counted.is_empty() {
            "none".to_owned()
        } else {
            counted.join(", ")
        }
    )
}

/// `bytes` written to `path`, mode 0600, whole before it has its name:
/// its content replaced the one way
/// ([`atomos_syscall_process::replacement::replace`]).
fn written(path: &std::path::Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    replace(
        path,
        Attributes::mode(0o600),
        Existing::Replaced,
        |mut file| file.write_all(bytes),
    )
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt as _;

    use atomos_syscall_process::replacement::STAGING_PREFIX;
    use atomos_test_record::{Unit, Verdict};

    use super::archive::Archive;
    use super::privacy::{Check, Kind};
    use super::{DIRECTORY, Topic, found, identifiers, run, tpm};
    use crate::command::Settings;
    use crate::machine::Machine;

    /// A machine under `directory` with `files` laid out, and the
    /// harness's directory to write into.
    fn laid_out(directory: &std::path::Path, files: &[(&str, &[u8])]) -> Machine {
        let machine = Machine::under(directory);
        std::fs::create_dir_all(machine.path(DIRECTORY)).expect("laid out");
        for (path, bytes) in files {
            let at = machine.path(path);
            std::fs::create_dir_all(at.parent().expect("a parent")).expect("laid out");
            std::fs::write(at, bytes).expect("written");
        }
        machine
    }

    /// The breaker of a kind: a machine that holds an identifier of `kind`
    /// in `files`, and an archive with `planted` -- the identifier as a
    /// program writes it -- among other bytes in one member: the check
    /// gathered on the machine refuses the archive, naming `kind`.
    fn refused(files: &[(&str, &[u8])], planted: &[u8], kind: Kind) {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), files);
        let gathered = identifiers::gathered(&machine);
        assert_eq!(gathered.unread, Vec::new());
        let check = Check::of(&gathered.identifiers).expect("searchable");
        let mut archive = Archive::default();
        archive.put("sys/innocent", b"nothing of the machine".to_vec());
        assert_eq!(found(&check, &archive), Vec::new());
        let mut bytes = b"before ".to_vec();
        bytes.extend_from_slice(planted);
        bytes.extend_from_slice(b" after");
        archive.put("sys/planted", bytes);
        let findings = found(&check, &archive);
        assert_eq!(findings.len(), 1, "{findings:?}");
        assert_eq!(findings[0].0, "sys/planted");
        assert_eq!(findings[0].1.kind, kind, "{findings:?}");
        assert!(
            (7..7 + planted.len()).contains(&findings[0].1.offset),
            "{findings:?}"
        );
    }

    /// `text` in UTF-16LE.
    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    #[test]
    fn a_dmi_serial_refuses_the_archive() {
        refused(
            &[("/sys/class/dmi/id/product_serial", b"5CD3401ABC\n")],
            b"5cd3401abc",
            Kind::DmiSerial,
        );
    }

    #[test]
    fn the_product_uuid_refuses_the_archive_in_smbios_s_byte_order() {
        refused(
            &[(
                "/sys/class/dmi/id/product_uuid",
                b"4c4c4544-0042-3510-8052-b4c04f564d32\n",
            )],
            &[
                0x44, 0x45, 0x4c, 0x4c, 0x42, 0x00, 0x10, 0x35, 0x80, 0x52, 0xb4, 0xc0, 0x4f, 0x56,
                0x4d, 0x32,
            ],
            Kind::ProductUuid,
        );
    }

    #[test]
    fn a_mac_refuses_the_archive_as_the_ipv6_address_made_of_it() {
        refused(
            &[("/sys/class/net/wlp0s20f3/address", b"3c:52:82:0a:bc:de\n")],
            b"fe80::3e52:82ff:fe0a:bcde",
            Kind::Mac,
        );
    }

    #[test]
    fn a_disk_serial_refuses_the_archive_in_utf_16le() {
        refused(
            &[("/sys/class/nvme/nvme1/serial", b"S6XXNE0T123456      \n")],
            &wide("S6XXNE0T123456"),
            Kind::DiskSerial,
        );
    }

    #[test]
    fn a_world_wide_name_refuses_the_archive() {
        refused(
            &[("/run/udev/data/b259:0", b"E:ID_WWN=eui.0025385b71b01234\n")],
            b"0025385B71B01234",
            Kind::Wwn,
        );
    }

    #[test]
    fn a_world_wide_name_written_in_digits_alone_refuses_the_archive_as_its_bytes() {
        // Hexadecimal that happens to hold no letter: its bytes, not the
        // decimal number its digits would also read as.
        refused(
            &[(
                "/sys/class/block/sda/device/wwid",
                b"naa.5000039781234567\n",
            )],
            &[0x50, 0x00, 0x03, 0x97, 0x81, 0x23, 0x45, 0x67],
            Kind::Wwn,
        );
    }

    #[test]
    fn a_partition_table_id_in_digits_alone_refuses_the_archive_as_written() {
        // An MBR's disk signature whose decimal reading, 123456, would be
        // too small a number to search for.
        refused(
            &[("/run/udev/data/b8:0", b"E:ID_PART_TABLE_UUID=00123456\n")],
            b"PTUUID=00123456",
            Kind::PartitionUuid,
        );
    }

    #[test]
    fn a_partition_uuid_of_windows_disk_refuses_the_archive_as_gpt_stores_it() {
        refused(
            &[(
                "/run/udev/data/b259:3",
                b"E:ID_PART_ENTRY_UUID=a1b2c3d4-e5f6-4789-8abc-def012345678\nE:ID_PART_ENTRY_NAME=Basic data partition\n",
            )],
            &[
                0xd4, 0xc3, 0xb2, 0xa1, 0xf6, 0xe5, 0x89, 0x47, 0x8a, 0xbc, 0xde, 0xf0, 0x12, 0x34,
                0x56, 0x78,
            ],
            Kind::PartitionUuid,
        );
    }

    #[test]
    fn a_file_system_uuid_refuses_the_archive_as_fat_stores_it() {
        refused(
            &[("/dev/disk/by-uuid/7A3F-12CD", b"")],
            &[0xcd, 0x12, 0x3f, 0x7a],
            Kind::FilesystemUuid,
        );
    }

    #[test]
    fn the_machine_id_refuses_the_archive_written_as_a_uuid() {
        refused(
            &[("/etc/machine-id", b"0123456789abcdef0123456789abcdef\n")],
            b"01234567-89AB-CDEF-0123-456789ABCDEF",
            Kind::MachineId,
        );
    }

    #[test]
    fn the_boot_id_refuses_the_archive() {
        refused(
            &[(
                "/proc/sys/kernel/random/boot_id",
                b"11111111-2222-4333-8444-555555555555\n",
            )],
            b"_BOOT_ID=11111111222243338444555555555555",
            Kind::BootId,
        );
    }

    #[test]
    fn the_tpm_s_key_refuses_the_archive_by_any_piece_of_it() {
        let mut public = tpm::command::Template::Rsa.public();
        let length = public.len();
        for (index, byte) in public[length - 256..].iter_mut().enumerate() {
            *byte = u8::try_from(index)
                .expect("a byte")
                .wrapping_mul(7)
                .wrapping_add(3);
        }
        let mut sized = u16::try_from(public.len())
            .expect("small")
            .to_be_bytes()
            .to_vec();
        sized.extend(&public);
        // A piece from the middle of the modulus, as a certificate holds it.
        let piece = public[length - 200..length - 150].to_vec();
        refused(
            &[(tpm::command::STORAGE_ROOT_KEY, &sized)],
            &piece,
            Kind::EndorsementKey,
        );
    }

    #[test]
    fn the_host_name_refuses_the_archive_in_any_case() {
        refused(
            &[("/proc/sys/kernel/hostname", b"elitebook-7\n")],
            b"ELITEBOOK-7",
            Kind::HostName,
        );
    }

    #[test]
    fn a_person_s_name_refuses_the_archive() {
        refused(
            &[(
                "/etc/passwd",
                b"grace:x:1000:1000:Grace Hopper,,,:/home/grace:/bin/sh\n",
            )],
            b"Hopper",
            Kind::UserName,
        );
    }

    #[test]
    fn a_battery_s_serial_refuses_the_archive() {
        refused(
            &[(
                "/sys/class/power_supply/BAT0/serial_number",
                b"41167 2023/05/04\n",
            )],
            b"41167 2023/05/04",
            Kind::BatterySerial,
        );
    }

    #[test]
    fn a_usb_device_s_serial_refuses_the_archive() {
        refused(
            &[("/sys/bus/usb/devices/2-1/serial", b"0401a5b2c3d4e5f6a7b8\n")],
            b"0401A5B2C3D4E5F6A7B8",
            Kind::UsbSerial,
        );
    }

    #[test]
    fn a_display_s_serial_refuses_the_archive_as_its_edid_stores_it() {
        let mut edid = vec![0_u8; 128];
        edid[..8].copy_from_slice(&[0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00]);
        edid[12..16].copy_from_slice(&0x1234_5678_u32.to_le_bytes());
        // Its checksum, without which it is no EDID.
        let total = edid[..127]
            .iter()
            .fold(0_u8, |total, &byte| total.wrapping_add(byte));
        edid[127] = 0_u8.wrapping_sub(total);
        refused(
            &[("/sys/class/drm/card1-eDP-1/edid", &edid)],
            &[0x78, 0x56, 0x34, 0x12],
            Kind::DisplaySerial,
        );
    }

    #[test]
    fn an_input_device_s_id_refuses_the_archive() {
        refused(
            &[("/sys/class/input/input3/uniq", b"a1:b2:c3:d4:e5:f6\n")],
            b"A1B2C3D4E5F6",
            Kind::InputUniq,
        );
    }

    #[test]
    fn a_global_address_s_household_prefix_refuses_the_archive() {
        refused(
            &[(
                "/proc/net/if_inet6",
                b"2a028070a28e4f001c2d3e4f50617283 02 40 00 00 wlp0s20f3\n",
            )],
            b"2a02:8070:a28e:4f00::53",
            Kind::GlobalAddress,
        );
    }

    #[test]
    fn a_topic_s_words_and_places_are_its_own() {
        let words: Vec<&str> = Topic::ALL.iter().map(|topic| topic.word()).collect();
        assert_eq!(
            words,
            [
                "firmware",
                "display",
                "frames",
                "input",
                "power",
                "kms",
                "suspend",
                "gestures",
                "tpm",
                "variables",
                "sound",
                "camera",
                "wifi",
                "bluetooth",
                "devices",
                "kdf"
            ]
        );
        for topic in Topic::ALL {
            assert_eq!(topic.word().parse::<Topic>(), Ok(topic));
        }
        assert_eq!(Topic::Power.claim(), "capture-power");
        assert_eq!(
            Topic::Power.archive(),
            "/run/atomos-hardware-harness/capture-power.tar"
        );
        assert_eq!(
            "weather".parse::<Topic>().map_err(|error| error.to_string()),
            Err(
                "no capture is called \"weather\" (firmware, display, frames, input, power, kms, suspend, gestures, tpm, variables, sound, camera, wifi, bluetooth, devices or kdf)"
                    .to_owned()
            )
        );
    }

    #[test]
    fn a_capture_that_holds_nothing_of_the_machine_is_written_for_its_owner_alone() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[
                ("/proc/sys/kernel/hostname", b"elitebook-7\n"),
                ("/sys/class/thermal/thermal_zone0/type", b"x86_pkg_temp\n"),
            ],
        );
        let record = run(Topic::Power, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        assert_eq!(record.claim, "capture-power");
        assert_eq!(record.requirements, ["M22.186", "M22.33", "0263"]);
        let path = machine.path(&Topic::Power.archive());
        let written = std::fs::read(&path).expect("the archive");
        assert_eq!(
            std::fs::metadata(&path)
                .expect("there")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        // Replaced the one way: no staged file left beside it.
        let parent = path.parent().expect("its directory");
        for entry in std::fs::read_dir(parent).expect("its directory read") {
            let name = entry.expect("an entry").file_name();
            assert!(
                !name.to_string_lossy().starts_with(STAGING_PREFIX),
                "{name:?} left in {}",
                parent.display()
            );
        }
        let measures: Vec<(&str, i64, Unit)> = record
            .measures
            .iter()
            .map(|measure| (measure.name.as_str(), measure.value, measure.unit))
            .collect();
        assert_eq!(
            measures[..3],
            [
                (
                    "archive-bytes",
                    i64::try_from(written.len()).expect("small"),
                    Unit::Bytes
                ),
                ("members", 1, Unit::Count),
                ("identifiers", 1, Unit::Count),
            ]
        );
        assert_eq!(
            record.evidence,
            [
                "1 identifiers of the machine gathered and searched for: 1 host name",
                "0 power supplies, 1 thermal zones, 0 power zones, 0 backlights",
                "1 members, no identifier of the machine in any of them, written to /run/atomos-hardware-harness/capture-power.tar",
            ]
        );
    }

    #[test]
    fn a_capture_that_holds_an_identifier_is_refused_and_leaves_no_archive() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[
                ("/sys/class/dmi/id/product_serial", b"5CD3401ABC\n"),
                // A vendor that put the serial into the version, too.
                ("/sys/class/dmi/id/product_version", b"SN 5CD3401ABC\n"),
                (
                    "/run/atomos-hardware-harness/capture-firmware.tar",
                    b"an earlier run's",
                ),
            ],
        );
        let record = run(Topic::Firmware, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(record.measures, Vec::new());
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some(
                "a DMI serial of the machine occurs in member sys/class/dmi/id/product_version at byte 3, as text: the archive is refused and nothing was written"
            )
        );
        assert!(!machine.path(&Topic::Firmware.archive()).exists());
        assert!(!record.line().to_ascii_lowercase().contains("5cd3401abc"));
    }

    #[test]
    fn a_source_that_is_there_and_unread_makes_the_capture_invalid() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), &[("/etc/machine-id/inner", b"")]);
        let record = run(Topic::Power, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(record.evidence.len(), 1);
        assert!(
            record.evidence[0].starts_with(
                "not every machine id of the machine was gathered: /etc/machine-id is there and was not read ("
            ),
            "{record:?}"
        );
        assert!(!machine.path(&Topic::Power.archive()).exists());
    }

    #[test]
    fn an_identifier_too_short_to_search_for_fails_the_capture() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), &[("/etc/hostname", b"pc\n")]);
        let record = run(Topic::Power, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Failed);
        assert_eq!(
            record.evidence,
            [
                "a host name of the machine is written in fewer than 4 bytes, too few to be told apart from any other bytes: nothing was written"
            ]
        );
    }

    #[test]
    fn a_topic_with_nothing_to_capture_is_unmet_and_the_frames_of_a_machine_without_a_display_too()
    {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), &[]);
        let record = run(Topic::Display, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("the machine has no display connector")
        );
        let record = run(Topic::Input, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet);
        let record = run(Topic::Frames, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("no claim recorded a trace")
        );
        let record = run(Topic::Kms, &machine, &Settings::default());
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("the machine has no DRM card")
        );
        let record = run(Topic::Gestures, &machine, &Settings::default());
        assert_eq!(
            record.evidence.last().map(String::as_str),
            Some("no touchpad's events could be recorded on the machine")
        );
        // A machine that offers no sleep: the suspend claim is unmet, and
        // so is its capture, by the claim's own sentence.
        let record = run(Topic::Suspend, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
        assert!(
            record
                .evidence
                .last()
                .is_some_and(|said| said.starts_with("/sys/power/mem_sleep could not be read")),
            "{record:?}"
        );
    }

    #[test]
    fn the_kdf_topic_derives_for_real_and_says_a_machine_without_a_supply() {
        // Argon2id derived for real, 31 times a cost: some ten seconds.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), &[]);
        let record = run(Topic::Kdf, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        assert_eq!(record.claim, "capture-kdf");
        assert!(
            record
                .evidence
                .iter()
                .any(|said| said == "no mains supply said"),
            "{record:?}"
        );
        assert!(
            record
                .evidence
                .iter()
                .any(|said| said.starts_with("Argon2id at m=64 MiB, t=3, p=4, 30 times")),
            "{record:?}"
        );
    }

    #[test]
    fn each_topic_of_tier_two_runs_on_a_machine_and_says_what_it_lacks() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(directory.path(), &[]);
        for (topic, lacked) in [
            (Topic::Tpm, "the machine has no TPM"),
            (
                Topic::Variables,
                "the machine has no EFI variables (/sys/firmware/efi/efivars is not there)",
            ),
            (Topic::Sound, "the machine has no sound card"),
            (Topic::Camera, "the machine has no V4L2 node"),
            (Topic::Wifi, "the machine has no Wi-Fi radio"),
            (Topic::Bluetooth, "the machine has no Bluetooth adapter"),
        ] {
            let record = run(topic, &machine, &Settings::default());
            assert_eq!(record.verdict, Verdict::Unmet, "{record:?}");
            assert_eq!(
                record.evidence.last().map(String::as_str),
                Some(lacked),
                "{record:?}"
            );
        }
        // The trees are there on every machine, if empty: recorded.
        let record = run(Topic::Devices, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Recorded, "{record:?}");
        assert_eq!(record.claim, "capture-devices");
    }

    #[test]
    fn an_archive_that_cannot_be_written_fails_the_capture() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let record = run(Topic::Power, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Failed);
        assert!(
            record.evidence.last().is_some_and(|said| said.starts_with(
                "the archive was not written to /run/atomos-hardware-harness/capture-power.tar: "
            )),
            "{record:?}"
        );
    }

    #[test]
    fn a_record_that_would_say_an_identifier_takes_its_archive_away() {
        // A host named as a word the display's record says, and that no
        // file of the capture holds.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[
                ("/proc/sys/kernel/hostname", b"connectors\n"),
                ("/sys/class/drm/card0-Virtual-1/status", b"connected\n"),
            ],
        );
        let record = run(Topic::Display, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(
            record.evidence,
            [
                "the capture's own record held a host name of the machine, as text: its evidence is withheld, and no archive is left"
            ]
        );
        assert_eq!(record.measures, Vec::new());
        assert!(!machine.path(&Topic::Display.archive()).exists());
    }

    #[test]
    fn a_refusal_that_would_name_an_identifier_is_withheld() {
        // A Bluetooth mouse's battery is named for its address: the member
        // that holds it is refused, and its name is not said.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[
                ("/sys/class/input/input9/uniq", b"e4:17:d8:01:02:03\n"),
                (
                    "/sys/class/power_supply/hid-e4:17:d8:01:02:03-battery/uevent",
                    b"POWER_SUPPLY_CAPACITY=80\n",
                ),
            ],
        );
        let record = run(Topic::Power, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Failed, "{record:?}");
        assert_eq!(
            record.evidence,
            [
                "the capture's own record held a unique id of an input device of the machine, as hexadecimal apart by colons: its evidence is withheld, and no archive is left"
            ]
        );
        assert!(!record.line().contains("e4:17:d8"));
    }

    #[test]
    fn an_unread_source_whose_path_names_a_person_is_withheld() {
        // A userdb record is named for its person; one that cannot be read
        // makes the capture invalid, and its path is not said.
        let directory = tempfile::tempdir().expect("a directory");
        let machine = laid_out(
            directory.path(),
            &[
                (
                    "/etc/passwd",
                    b"grace:x:1000:1000:Grace Hopper:/home/grace:/bin/sh\n",
                ),
                ("/etc/userdb/grace.user/inner", b""),
            ],
        );
        let record = run(Topic::Power, &machine, &Settings::default());
        assert_eq!(record.verdict, Verdict::Invalid, "{record:?}");
        assert_eq!(record.evidence.len(), 1, "{record:?}");
        assert!(
            record.evidence[0].starts_with("the capture's own record held a user name"),
            "{record:?}"
        );
    }

    #[test]
    fn an_archive_the_writer_refuses_fails_the_capture() {
        let mut archive = Archive::default();
        archive.put("bad\0name", Vec::new());
        let check = Check::of(&[]).expect("searchable");
        let refused = super::passed(&check, &archive).expect_err("refused");
        assert_eq!(refused.len(), 1);
        assert!(
            refused[0].starts_with("the archive was not written: "),
            "{refused:?}"
        );
        // What straddles two members is found in the archive's own bytes.
        let said = super::refused(
            None,
            &super::privacy::Finding {
                kind: Kind::Ssid,
                form: super::privacy::Form::Text,
                offset: 9,
            },
        );
        assert_eq!(
            said,
            "a Wi-Fi network name of the machine occurs in the archive at byte 9, as text: the archive is refused and nothing was written"
        );
        // A display's serial stored big-endian, its last byte the last of a
        // member and its noughts the tar's padding after it: in no member,
        // and in the archive.
        let serial = super::privacy::Identifier::new(
            Kind::DisplaySerial,
            super::privacy::Value::Number(0x0100_0000),
        )
        .expect("an identifier");
        let check = Check::of(&[serial]).expect("searchable");
        let mut archive = Archive::default();
        archive.put("edid", b"x\x01".to_vec());
        assert_eq!(found(&check, &archive), Vec::new());
        let refused = super::passed(&check, &archive).expect_err("refused");
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(
            refused[0]
                .starts_with("a display serial of the machine occurs in the archive at byte "),
            "{refused:?}"
        );
    }
}
