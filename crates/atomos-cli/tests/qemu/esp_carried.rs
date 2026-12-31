// SPDX-License-Identifier: Apache-2.0

//! A machine started from a USB disk, as the test laptop is, with a disk at
//! another port whose one partition carries the GUID of the machine's ESP
//! -- the GUID is no secret -- and a FAT holding a machine ID of its own
//! (attack-r42-1; decision 0067, amended 2026-12-31): `/efi` is the
//! machine's own ESP, the machine runs with its own ID, offers SSH, and
//! every claim it makes holds -- the claim of its ID judged by the disk it
//! started from, naming the other carrier (REQ-BOOT-268, REQ-BOOT-269).
//! Once on `NVMe`, which the kernel lists before the machine's `sda` and
//! shows long before a USB disk, and once as attack-r42's stick, on the
//! USB port after the machine's disk.

use std::path::Path;

use atomos_qemu::machine::{self, Bus};
use atomos_testkit::qemu::{
    self, Machine, Machines, asked, booted_from, card, described, workspace,
};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::booted::{every_claim_it_makes_about_itself, it_handed_over, reported};
use crate::acceptance::building::{build_from, enrolled_firmware, its_raw_disk, started_from};
use crate::acceptance::kept::with_ssh_forwarded;
use crate::acceptance::login::{BOUNDED_CONFIGURATION, logged_in_as};
use crate::acceptance::vm::{changed_in_its_project, root_logs_in};

/// The memory the machine is given at each of its starts.
const MEMORY: std::num::NonZeroU64 = machine::mebibytes(1024);

/// The ID the other carrier's FAT holds.
const FORGED_ID: &str = "a42a42a42a42a42a42a42a42a42a42a4";

/// The type GUID of an ESP, as a table stores it.
const ESP_TYPE: [u8; 16] = [
    0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
];

/// What root is asked once it is in: the device at `/efi`, the ID the
/// machine runs with and the one on its ESP, and what atomos-init said of
/// another carrier.
const ASKED_OF_ROOT: &str = "findmnt -n -o SOURCE /efi; cat /etc/machine-id; \
                     cat /efi/EFI/ATOMOS/MACHINE.ID; \
                     journalctl -b -o cat -t atomos-init --no-pager | grep -c 'on another disk' \
                     || true";

/// The stored GUID of the ESP on the disk `image`: its table's entry of
/// the ESP's type.
fn esp_guid(image: &Path) -> [u8; 16] {
    use std::os::unix::fs::FileExt as _;
    let file = std::fs::File::open(image).expect("the machine's disk");
    let mut header = [0u8; 512];
    file.read_exact_at(&mut header, 512).expect("the header");
    assert_eq!(&header[..8], b"EFI PART", "a GPT");
    let word = |at: usize| u64::from_le_bytes(header[at..at + 8].try_into().expect("8"));
    let half = |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().expect("4"));
    let (lba, count, size) = (word(72), half(80), half(84));
    let mut entries = vec![0u8; usize::try_from(count * size).expect("small")];
    file.read_exact_at(&mut entries, lba * 512)
        .expect("the entries");
    let entry = entries
        .chunks(usize::try_from(size).expect("small"))
        .find(|entry| entry[..16] == ESP_TYPE)
        .expect("an ESP on the machine's disk");
    entry[16..32].try_into().expect("16")
}

/// A disk at `path` whose one partition carries `guid`, holding a FAT of
/// the ESP's format with [`FORGED_ID`] where a machine keeps its ID.
fn a_carrier(path: &Path, guid: [u8; 16]) {
    use std::os::unix::fs::FileExt as _;
    const FIRST: u64 = 2048;
    // FAT32 asks 65,525 clusters at the least: of half a kibibyte here,
    // as small a carrier as FAT32 makes beside the machine record's two
    // rooms of 4 MiB the ESP's format keeps, compared whole before and
    // after.
    const SECTORS: u64 = 90_112;
    const DISK: u64 = FIRST + SECTORS + 2048;
    let file = std::fs::File::create(path).expect("the carrier's file");
    file.set_len(DISK * 512).expect("sized");
    let table = atomos_boot_disk::gpt::write(&atomos_boot_disk::gpt::Table {
        guid: atomos_boot_disk::gpt::Guid::from_bytes([0x42; 16]),
        sector: atomos_boot_disk::sector::Size::Bytes512,
        sectors: DISK,
        partitions: vec![atomos_boot_disk::gpt::Partition {
            kind: atomos_boot_disk::gpt::Kind::EfiSystem,
            guid: atomos_boot_disk::gpt::Guid::stored(guid),
            first: FIRST,
            sectors: SECTORS,
            name: "ESP".to_owned(),
        }],
    })
    .expect("a table");
    file.write_all_at(&table.front, 0).expect("written");
    file.write_all_at(&table.back, (DISK - 33) * 512)
        .expect("written");
    let id = format!("{FORGED_ID}\n");
    let volume = atomos_fat::write::write(
        &[atomos_fat::write::File {
            path: atomos_boot_disk::esp::ID_FILE,
            contents: id.as_bytes(),
        }],
        atomos_fat::write::Layout {
            hidden: u32::try_from(FIRST).expect("few"),
            sectors: u32::try_from(SECTORS).expect("few"),
            sector: atomos_fat::boot::Sector::Bytes512,
        },
        &atomos_fat::write::Format {
            cluster: Some(512),
            ..atomos_fat::write::Format::ESP
        },
    )
    .expect("a volume");
    for piece in &volume.pieces {
        file.write_all_at(&piece.bytes, FIRST * 512 + piece.at)
            .expect("written");
    }
}

/// The machine built in `at` started from its disk on USB with `beside`
/// after it: once every claim it makes held and root logs in, what root is
/// asked ([`ASKED_OF_ROOT`]), each line; and the daemon's answer of the claim of
/// its ID. Then powered off.
fn started_beside(at: &Path, beside: &machine::Disk) -> (Vec<String>, String) {
    let (mut machine, port) = with_ssh_forwarded(|network| {
        Machine::start(
            &enrolled_firmware(&at.join("keys"), at),
            at,
            &machine::Machine {
                memory: MEMORY,
                disks: vec![
                    machine::Disk {
                        bus: Bus::Usb,
                        boot_order: Some(0),
                        ..booted_from(&started_from(at))
                    },
                    beside.clone(),
                ],
                cards: vec![card("52:54:00:00:04:02", Some(0x10), network)],
                ports: vec![asked(at)],
                ..described(at)
            },
        )
    });
    // The claim's own verdict first, whatever the claims before it take:
    // on a machine that runs with another disk's ESP, those of SSH wait out
    // their own patience before it is asked.
    let said = machine
        .until(&[" boot:machine_id_kept ["], Timeout::Scenario.duration())
        .plain();
    it_handed_over(&said);
    let kept = reported(&said)
        .into_iter()
        .find(|line| line.contains("TESTD ok boot:machine_id_kept "))
        .unwrap_or_else(|| panic!("the claim of the machine's ID did not hold:\n{said}"))
        .to_owned();
    let said = machine
        .until(&["TESTD summary"], Timeout::Boot.duration())
        .plain();
    every_claim_it_makes_about_itself(&said, &[], 20);
    // SSH offered: the host key PID 1 handed on is the machine's own ESP's.
    let key = at.join("keys/ssh-root");
    root_logs_in(&machine, port, &key);
    let (asked, answer) = logged_in_as("root", port, &key, ASKED_OF_ROOT);
    assert!(asked, "root could not be asked: {answer}");
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
    (
        answer.lines().map(|line| line.trim().to_owned()).collect(),
        kept,
    )
}

/// Verifies: REQ-BOOT-268, REQ-BOOT-269. Technique: scenario, attack-r42's
/// phase E and its deterministic twin on `NVMe`. Oracle: decision 0067 as
/// amended 2026-12-31: the ESP is the one on the disk of the verified slot,
/// the other carrier never mounted, read or written; and the claim of the
/// ID judged by that disk.
#[test]
fn a_machine_started_from_usb_beside_a_disk_carrying_its_esp_s_guid_runs_as_itself() {
    // One machine at a time: each start powered off and gone before the
    // next.
    let _machines = qemu::declared(Machines::of(1, MEMORY, machine::Display::OF_A_MACHINE));
    let at = workspace();
    let project = at.join("project");
    let machine = changed_in_its_project(&project, BOUNDED_CONFIGURATION, |fixture| fixture);
    build_from(&project, &machine.display().to_string());
    let guid = esp_guid(&its_raw_disk(&project));
    let carrier = at.join("carrier.img");
    a_carrier(&carrier, guid);
    let before = std::fs::read(&carrier).expect("the carrier");

    let mut ids = Vec::new();
    for beside in [
        qemu::beside(&carrier, Bus::Nvme, 0),
        qemu::beside(&carrier, Bus::Usb, 1),
    ] {
        let (answer, kept) = started_beside(&project, &beside);
        let [efi, running, on_the_esp, named] = answer.as_slice() else {
            panic!("root's answer is not four lines: {answer:?}");
        };
        // The machine's disk is the first USB disk the kernel counted, sda
        // or -- a stick counted first -- sdb; its ESP its first partition.
        let disk = efi
            .strip_prefix("/dev/")
            .and_then(|partition| partition.strip_suffix('1'))
            .filter(|disk| ["sda", "sdb"].contains(disk))
            .unwrap_or_else(|| panic!("/efi is not a USB disk's ESP: {answer:?}"));
        let other = match beside.bus {
            Bus::Nvme => "nvme0n1p1",
            _ if disk == "sda" => "sdb1",
            _ => "sda1",
        };
        assert_eq!(running, on_the_esp, "{answer:?}");
        assert_ne!(running, FORGED_ID, "{answer:?}");
        assert!(
            kept.contains(&format!(
                "the ESP of {disk}, the disk the running root is read from; {other} on another \
                 disk carries its GUID too, and is not mounted"
            )),
            "{kept}"
        );
        // PID 1 names the other carrier where it was there when it looked:
        // NVMe always, a stick on the next port where the kernel had
        // counted it.
        if beside.bus == Bus::Nvme {
            assert_eq!(named, "1", "{answer:?}");
        }
        ids.push(running.clone());
    }
    assert_eq!(
        ids[0], ids[1],
        "the machine's ID changed between its starts"
    );
    assert!(
        std::fs::read(&carrier).expect("the carrier") == before,
        "the other carrier was written"
    );
}
