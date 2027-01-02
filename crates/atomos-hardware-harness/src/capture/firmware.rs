// SPDX-License-Identifier: Apache-2.0

//! `capture firmware`: every firmware the machine runs, by its version --
//! the decemberplan's #1, for M17.3's inventory, M9.9's canary keys (the
//! ESRT's GUIDs) and Q-594's tracking.
//!
//! - the firmware's DMI strings, its serials never ([`DMI`]);
//! - the processor's microcode and the first processor's `cpuinfo`;
//! - the Management Engine's versions (`/sys/class/mei`);
//! - the EFI System Resource Table, an entry a component the firmware can
//!   update (`/sys/firmware/efi/esrt`);
//! - each disk's model and firmware revision, from sysfs alone;
//! - the kernel log's lines about firmware, and every firmware file they
//!   name -- the graphics' `GuC`, `HuC` and DMC, SOF and its topology,
//!   iwlwifi, Bluetooth -- by its name, size and SHA-256 (OpenSSL's,
//!   `atomos_cryptography::digest`): its bytes are never captured.

use std::io::Read as _;

use atomos_syscall::fs::{Mode, OFlags};

use super::Captured;
use super::archive::Archive;
use crate::machine::Machine;

/// The firmware's DMI strings: what names the firmware, the machine and
/// its board, and never a serial or an asset tag (the privacy check's
/// `DMI serial`).
pub const DMI: [&str; 17] = [
    "bios_vendor",
    "bios_version",
    "bios_date",
    "bios_release",
    "ec_firmware_release",
    "sys_vendor",
    "product_name",
    "product_version",
    "product_family",
    "product_sku",
    "board_vendor",
    "board_name",
    "board_version",
    "chassis_vendor",
    "chassis_type",
    "chassis_version",
    "modalias",
];

/// The kernel's log.
pub const KERNEL_LOG: &str = "/dev/kmsg";

/// Where the kernel looks for a firmware file, in its order
/// (`fw_path`), the kernel's release put in for `{release}`.
pub const FIRMWARE_PATHS: [&str; 4] = [
    "/lib/firmware/updates/{release}",
    "/lib/firmware/updates",
    "/lib/firmware/{release}",
    "/lib/firmware",
];

/// The endings a firmware file is stored with besides none:
/// `CONFIG_FW_LOADER_COMPRESS`'s.
pub const COMPRESSED: [&str; 3] = ["", ".zst", ".xz"];

/// Words a log line about firmware has, small letters.
pub const FIRMWARE_WORDS: [&str; 5] = ["firmware", "microcode", "ucode", "topology", "fw version"];

/// The firmware captured.
#[must_use]
pub fn captured(machine: &Machine) -> Captured {
    let mut archive = Archive::default();
    let mut evidence = Vec::new();
    let dmi = archive.copied_all(machine, "/sys/class/dmi/id", &DMI);
    evidence.push(format!("{dmi} of the firmware's {} DMI strings", DMI.len()));
    archive.copied(machine, "/sys/devices/system/cpu/cpu0/microcode/version");
    if let Ok(cpuinfo) = machine.text("/proc/cpuinfo") {
        let first = cpuinfo.split("\n\n").next().unwrap_or_default();
        archive.put(
            "capture/firmware/cpuinfo-0",
            format!("{first}\n").into_bytes(),
        );
    }
    for engine in machine.names("/sys/class/mei") {
        archive.copied_all(
            machine,
            &format!("/sys/class/mei/{engine}"),
            &["fw_ver", "fw_status", "hbm_ver", "kind", "dev_state"],
        );
    }
    let entries = machine.names("/sys/firmware/efi/esrt/entries");
    for entry in &entries {
        archive.copied_all(
            machine,
            &format!("/sys/firmware/efi/esrt/entries/{entry}"),
            &[
                "fw_class",
                "fw_type",
                "fw_version",
                "lowest_supported_fw_version",
                "capsule_flags",
                "last_attempt_status",
                "last_attempt_version",
            ],
        );
    }
    evidence.push(format!(
        "{} entries of the EFI System Resource Table",
        entries.len()
    ));
    for controller in machine.names("/sys/class/nvme") {
        archive.copied_all(
            machine,
            &format!("/sys/class/nvme/{controller}"),
            &["model", "firmware_rev"],
        );
    }
    for device in machine.names("/sys/class/block") {
        archive.copied_all(
            machine,
            &format!("/sys/class/block/{device}/device"),
            &["vendor", "model", "rev"],
        );
    }
    match kernel_log(machine) {
        Ok(log) => {
            let lines = firmware_lines(&log);
            let release = machine
                .text("/proc/sys/kernel/osrelease")
                .unwrap_or_default();
            let mut loaded = String::new();
            let names = named_files(&lines);
            for name in &names {
                loaded.push_str(&file_line(machine, release.trim(), name));
            }
            evidence.push(format!(
                "{} lines of the kernel's log speak of firmware, naming {} files",
                lines.len(),
                names.len()
            ));
            archive.put("capture/firmware/kernel-log", lines.join("\n").into_bytes());
            archive.put("capture/firmware/loaded.tsv", loaded.into_bytes());
        }
        Err(error) => evidence.push(format!(
            "the kernel's log was not read: {}",
            atomos_error::said(&error)
        )),
    }
    Captured {
        archive,
        evidence,
        unmet: None,
    }
}

/// The kernel's log, each record's text a line: `/dev/kmsg` read without
/// waiting to its end, its records' headers and the lines that continue
/// them (` KEY=value`) taken off.
///
/// # Errors
///
/// Where the log cannot be opened or read.
pub fn kernel_log(machine: &Machine) -> Result<String, std::io::Error> {
    Ok(records(&kernel_records(machine)?))
}

/// The kernel's log from its start, its records as it writes them --
/// each its header, `;` and its text, the lines that continue it after --:
/// `/dev/kmsg` read without waiting to its end.
///
/// # Errors
///
/// Where it cannot be opened or read.
pub fn kernel_records(machine: &Machine) -> Result<String, std::io::Error> {
    let path = machine.path(KERNEL_LOG);
    let descriptor =
        atomos_syscall::fs::open(&path, OFlags::RDONLY | OFlags::NONBLOCK, Mode::empty())?;
    let mut log = std::fs::File::from(descriptor);
    let mut bytes = Vec::new();
    let mut record = vec![0_u8; 8_192];
    while let Some(length) = step(log.read(&mut record))? {
        bytes.extend_from_slice(&record[..length]);
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// What one read of `/dev/kmsg` that returned `read` leaves to do: the
/// bytes it read, more to come; none where the log is read to its end --
/// nothing more to read, or nothing waiting (`EAGAIN`) -- and none read
/// where a record was overwritten before it was read (`EPIPE`): the next
/// one is.
///
/// # Errors
///
/// What else the read failed with.
pub(super) fn step(read: Result<usize, std::io::Error>) -> Result<Option<usize>, std::io::Error> {
    match read {
        Ok(0) => Ok(None),
        Ok(length) => Ok(Some(length)),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => Ok(None),
        Err(error)
            if error.raw_os_error() == Some(atomos_syscall_process::Errno::PIPE.raw_os_error()) =>
        {
            Ok(Some(0))
        }
        Err(error) => Err(error),
    }
}

/// The text of each record of `/dev/kmsg`'s `bytes`, a line each.
#[must_use]
pub fn records(log: &str) -> String {
    log.lines()
        .filter(|line| !line.starts_with(' '))
        .map(|line| line.split_once(';').map_or(line, |(_, text)| text))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The lines of `log` that speak of firmware.
#[must_use]
pub fn firmware_lines(log: &str) -> Vec<&str> {
    log.lines()
        .filter(|line| {
            let small = line.to_ascii_lowercase();
            FIRMWARE_WORDS.iter().any(|word| small.contains(word))
        })
        .collect()
}

/// The firmware files `lines` name, each once, in their order: each word
/// with a slash or a firmware's ending, its quotes, brackets and
/// punctuation taken off.
#[must_use]
pub fn named_files(lines: &[&str]) -> Vec<String> {
    const ENDINGS: [&str; 9] = [
        ".bin", ".ucode", ".sfi", ".ri", ".tplg", ".pnvm", ".ddc", ".fw", ".sbin",
    ];
    let mut names: Vec<String> = Vec::new();
    for word in lines.iter().flat_map(|line| line.split_whitespace()) {
        let word = word.trim_matches(|character: char| {
            matches!(
                character,
                '"' | '\'' | '(' | ')' | '[' | ']' | ',' | ':' | ';'
            )
        });
        let word = word.strip_suffix('.').unwrap_or(word);
        if ENDINGS.iter().any(|ending| word.ends_with(ending))
            && !word.contains("..")
            && !word.starts_with('/')
            && !names.iter().any(|known| known == word)
        {
            names.push(word.to_owned());
        }
    }
    names
}

/// The prefix of the files `iwlwifi` loads, which its log leaves out of the
/// name it says it loaded (`so-a0-gf-a0-89.ucode` is
/// `iwlwifi-so-a0-gf-a0-89.ucode`).
pub const IWLWIFI: &str = "iwlwifi-";

/// The line of `loaded.tsv` for the firmware file `name`: its name, where
/// the kernel finds it under the release `release` -- as named, or with
/// [`IWLWIFI`] before it --, its size and its SHA-256 in hexadecimal; `-`
/// for each where it is not found or not read.
fn file_line(machine: &Machine, release: &str, name: &str) -> String {
    for directory in FIRMWARE_PATHS {
        let directory = directory.replace("{release}", release);
        for (prefix, ending) in ["", IWLWIFI]
            .into_iter()
            .flat_map(|prefix| COMPRESSED.map(|ending| (prefix, ending)))
        {
            let path = format!("{directory}/{prefix}{name}{ending}");
            let Ok(bytes) = std::fs::read(machine.path(&path)) else {
                continue;
            };
            let digest = atomos_hexadecimal::encode(atomos_cryptography::digest::content(&bytes));
            return format!("{name}\t{path}\t{}\t{digest}\n", bytes.len());
        }
    }
    format!("{name}\t-\t-\t-\n")
}

#[cfg(test)]
mod tests {
    use super::{captured, firmware_lines, named_files, records};
    use crate::machine::Machine;

    const LOG: &str = "\
6,512,1810000,-;i915 0000:00:02.0: [drm] Finished loading DMC firmware i915/adlp_dmc.bin (v2.20)
 SUBSYSTEM=pci
 DEVICE=+pci:0000:00:02.0
6,513,1820000,-;i915 0000:00:02.0: [drm] GT0: GuC firmware i915/adlp_guc_70.bin version 70.36.0
6,514,1830000,-;iwlwifi 0000:00:14.3: loaded firmware version 89.202a2f7b.0 ma-b0-gf-a0-89.ucode op_mode iwlmvm
6,515,1840000,-;iwlwifi 0000:00:14.3: base HW address: 3c:52:82:0a:bc:de
6,516,1850000,-;sof-audio-pci-intel-tgl 0000:00:1f.3: Topology file: intel/sof-ace-tplg/sof-hda-generic-2ch.tplg
6,517,1860000,-;Bluetooth: hci0: Found device firmware: 'intel/ibt-0040-0041.sfi'
";

    #[test]
    fn each_read_of_the_kernel_s_log_reads_on_to_its_end_past_an_overwritten_record() {
        use std::io::{Error, ErrorKind};

        use atomos_syscall_process::Errno;
        assert_eq!(super::step(Ok(0)).ok(), Some(None));
        assert_eq!(super::step(Ok(80)).ok(), Some(Some(80)));
        assert_eq!(
            super::step(Err(Error::from(ErrorKind::WouldBlock))).ok(),
            Some(None)
        );
        assert_eq!(
            super::step(Err(Error::from_raw_os_error(Errno::PIPE.raw_os_error()))).ok(),
            Some(Some(0))
        );
        let failed = super::step(Err(Error::from_raw_os_error(Errno::IO.raw_os_error())));
        assert_eq!(
            failed.err().and_then(|error| error.raw_os_error()),
            Some(Errno::IO.raw_os_error())
        );
    }

    #[test]
    fn the_log_s_records_are_their_texts_and_only_the_lines_of_firmware_are_kept() {
        let text = records(LOG);
        assert!(
            text.starts_with("i915 0000:00:02.0: [drm] Finished loading DMC"),
            "{text}"
        );
        assert!(!text.contains("SUBSYSTEM"), "{text}");
        let lines = firmware_lines(&text);
        assert_eq!(lines.len(), 5, "{lines:?}");
        assert!(!lines.iter().any(|line| line.contains("HW address")));
        assert_eq!(
            named_files(&lines),
            [
                "i915/adlp_dmc.bin",
                "i915/adlp_guc_70.bin",
                "ma-b0-gf-a0-89.ucode",
                "intel/sof-ace-tplg/sof-hda-generic-2ch.tplg",
                "intel/ibt-0040-0041.sfi",
            ]
        );
        assert_eq!(
            named_files(&["load ../escape.bin and /abs.bin twice.bin twice.bin."]),
            ["twice.bin"]
        );
    }

    #[test]
    fn a_machine_s_firmware_is_captured_by_name_version_and_digest_never_by_its_bytes() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        for path in [
            "/sys/class/dmi/id",
            "/sys/firmware/efi/esrt/entries/entry0",
            "/sys/class/mei/mei0",
            "/sys/class/nvme/nvme0",
            "/sys/class/block/sda/device",
            "/sys/devices/system/cpu/cpu0/microcode",
            "/proc/sys/kernel",
            "/dev",
            "/lib/firmware/i915",
            "/lib/firmware/updates/6.12.57+deb13-amd64/intel",
        ] {
            std::fs::create_dir_all(machine.path(path)).expect("laid out");
        }
        for (path, text) in [
            ("/sys/class/dmi/id/bios_version", "V82 Ver. 01.04.00\n"),
            ("/sys/class/dmi/id/product_serial", "5CD3401ABC\n"),
            (
                "/sys/firmware/efi/esrt/entries/entry0/fw_version",
                "17040896\n",
            ),
            ("/sys/class/mei/mei0/fw_ver", "0:18.1.18.2155\n"),
            ("/sys/class/nvme/nvme0/firmware_rev", "4B2QJXD7\n"),
            ("/sys/class/nvme/nvme0/serial", "S6XXNE0T123456\n"),
            ("/sys/class/block/sda/device/model", "Extreme SSD\n"),
            ("/sys/devices/system/cpu/cpu0/microcode/version", "0x4122\n"),
            (
                "/proc/cpuinfo",
                "processor\t: 0\nmicrocode\t: 0x4122\n\nprocessor\t: 1\n",
            ),
            ("/proc/sys/kernel/osrelease", "6.12.57+deb13-amd64\n"),
            ("/dev/kmsg", LOG),
            ("/lib/firmware/i915/adlp_dmc.bin.zst", "abc"),
            ("/lib/firmware/iwlwifi-ma-b0-gf-a0-89.ucode.xz", "abc"),
            (
                "/lib/firmware/updates/6.12.57+deb13-amd64/intel/ibt-0040-0041.sfi",
                "",
            ),
        ] {
            machine.write(path, text).expect("written");
        }
        let captured = captured(&machine);
        assert_eq!(captured.unmet, None);
        let members: Vec<(&str, String)> = captured
            .archive
            .members()
            .map(|(name, bytes)| (name, String::from_utf8_lossy(bytes).into_owned()))
            .collect();
        let named = |wanted: &str| {
            members
                .iter()
                .find(|(name, _)| *name == wanted)
                .map(|(_, text)| text.clone())
        };
        assert_eq!(
            named("sys/class/dmi/id/bios_version").as_deref(),
            Some("V82 Ver. 01.04.00\n")
        );
        assert_eq!(named("sys/class/dmi/id/product_serial"), None);
        assert_eq!(named("sys/class/nvme/nvme0/serial"), None);
        assert_eq!(
            named("sys/class/nvme/nvme0/firmware_rev").as_deref(),
            Some("4B2QJXD7\n")
        );
        assert_eq!(
            named("capture/firmware/cpuinfo-0").as_deref(),
            Some("processor\t: 0\nmicrocode\t: 0x4122\n")
        );
        assert!(named("sys/firmware/efi/esrt/entries/entry0/fw_version").is_some());
        assert!(named("sys/class/mei/mei0/fw_ver").is_some());
        assert!(named("sys/class/block/sda/device/model").is_some());
        assert!(named("sys/devices/system/cpu/cpu0/microcode/version").is_some());
        let loaded = named("capture/firmware/loaded.tsv").expect("the loaded files");
        assert_eq!(
            loaded.lines().collect::<Vec<_>>(),
            [
                "i915/adlp_dmc.bin\t/lib/firmware/i915/adlp_dmc.bin.zst\t3\tba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                "i915/adlp_guc_70.bin\t-\t-\t-",
                "ma-b0-gf-a0-89.ucode\t/lib/firmware/iwlwifi-ma-b0-gf-a0-89.ucode.xz\t3\tba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                "intel/sof-ace-tplg/sof-hda-generic-2ch.tplg\t-\t-\t-",
                "intel/ibt-0040-0041.sfi\t/lib/firmware/updates/6.12.57+deb13-amd64/intel/ibt-0040-0041.sfi\t0\te3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ]
        );
        assert!(!members.iter().any(|(_, text)| text.contains("HW address")));
        assert_eq!(
            captured.evidence,
            [
                "1 of the firmware's 17 DMI strings",
                "1 entries of the EFI System Resource Table",
                "5 lines of the kernel's log speak of firmware, naming 5 files",
            ]
        );
    }

    #[test]
    fn a_kernel_log_that_cannot_be_read_is_said() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = Machine::under(directory.path());
        let captured = captured(&machine);
        assert!(
            captured
                .evidence
                .last()
                .is_some_and(|said| said.starts_with("the kernel's log was not read: ")),
            "{:?}",
            captured.evidence
        );
    }
}
