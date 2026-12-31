// SPDX-License-Identifier: Apache-2.0

//! A described machine's devices and QEMU's word for them: the disks, cards
//! and files a machine of the slot property is given, where each of its
//! devices is to be found on the first bus, and the instruction sets its
//! processor is to have.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use atomos_hardware::level::Level;
use atomos_qemu::machine::{self, Bus};

/// The disks of `kinds` in `at`, each file made: each its kind -- a
/// qcow2 on virtio, a directory, a raw file on SATA, on `NVMe`, on USB or
/// on virtio -- whether what the machine writes is thrown away (a raw file
/// on virtio or USB that keeps it is recorded), whether it is
/// first in the firmware's order, and whether it is bound to a slot of its
/// own, from 0x18 up, where its bus has slots; every other one of virtio
/// and `NVMe` of 4096-byte sectors.
pub(super) fn disks_in(at: &Path, kinds: &[(u8, bool, bool, bool)]) -> Vec<machine::Disk> {
    use machine::{Disk, Format, Written};
    // A file of each disk's own: QEMU locks an image against a second
    // writer, as it does a second machine's.
    let raw = |index: usize| {
        let path = at.join(format!("{index}.raw"));
        std::fs::File::create(&path)
            .and_then(|file| file.set_len(64 << 20))
            .expect("a file of the test's own");
        path
    };
    let qcow2 = |index: usize| {
        let path = at.join(format!("{index}.qcow2"));
        let created = atomos_testkit::run::command("qemu-img")
            .args(["create", "-q", "-f", "qcow2"])
            .arg(&path)
            .arg("64M")
            .status()
            .expect("qemu-img runs; the effect stage checks that it is installed");
        assert!(created.success(), "qemu-img created no disk: {created}");
        path
    };
    let directory = |index: usize| {
        let path = at.join(format!("esp{index}"));
        std::fs::create_dir_all(&path).expect("a directory");
        path
    };
    kinds
        .iter()
        .enumerate()
        .map(|(index, (kind, discarded, first, bound))| {
            let (file, format, bus) = match kind % 6 {
                0 => (qcow2(index), Format::Qcow2, Bus::Virtio),
                1 => (directory(index), Format::Directory, Bus::Sata),
                2 => (raw(index), Format::Raw, Bus::Sata),
                3 => (raw(index), Format::Raw, Bus::Nvme),
                4 if index < machine::USB_PORTS => (raw(index), Format::Raw, Bus::Usb),
                _ => (raw(index), Format::Raw, Bus::Virtio),
            };
            Disk {
                file,
                format,
                bus,
                slot: (*bound && !matches!(bus, Bus::Sata | Bus::Usb))
                    .then(|| 0x18 + u8::try_from(index).expect("few")),
                serial: (bus == Bus::Nvme || index % 2 == 0).then(|| {
                    atomos_testkit_machines::qemu::serial_number(&format!("ATOMOS-{index}"))
                }),
                // A raw disk kept on a bus whose device hands the block
                // layer its FUA writes and flushes, recorded beneath it
                // (`blklogwrites`, roadmap M0.136): its log made by the
                // start, its path one QEMU must read whole.
                written: match (*discarded, format, bus) {
                    (true, _, _) => Written::Discarded,
                    (false, Format::Raw, Bus::Virtio | Bus::Usb) => Written::Recorded {
                        log: at.join(format!("{index}.log")),
                    },
                    (false, _, _) => Written::Kept,
                },
                // QEMU takes a boot index once.
                boot_order: (*first && index == 0).then_some(0),
                block: if bus != Bus::Sata && index % 2 == 1 {
                    4096
                } else {
                    machine::BLOCK
                },
                physical: machine::BLOCK,
            }
        })
        .collect()
}

/// Cards bound to the slots `bound` and on networks of `unbound`'s kinds
/// in `at`: QEMU's own, a wire it listens on, a switch's port -- each other
/// one's frames kept.
pub(super) fn cards_in(at: &Path, bound: &BTreeSet<u8>, unbound: &[u8]) -> Vec<machine::Card> {
    use machine::{Capture, Card, Network};
    bound
        .iter()
        .map(|slot| (0, Some(*slot)))
        .chain(unbound.iter().map(|kind| (*kind, None)))
        .enumerate()
        .map(|(index, (kind, slot))| Card {
            address: machine::HardwareAddress([
                0x52,
                0x54,
                0,
                0,
                0,
                u8::try_from(index).expect("few"),
            ]),
            slot,
            network: match kind % 3 {
                0 => Network::User {
                    forwards: Vec::new(),
                    address: None,
                },
                1 => Network::Stream {
                    socket: at.join(format!("wire{index}.sock")),
                    listens: true,
                },
                _ => Network::Datagram {
                    local: at.join(format!("card{index}.sock")),
                    remote: at.join(format!("switch{index}.sock")),
                },
            },
            capture: (index % 2 == 1).then(|| Capture {
                file: at.join(format!("card{index}.pcap")),
                length: 128,
            }),
        })
        .collect()
}

/// What a machine's firmware hands it in `at`: a file, and a credential
/// from a file and one by its value, with a comma.
pub(super) fn handed_in(at: &Path) -> (Vec<machine::Handed>, Vec<machine::Credential>) {
    let claims = at.join("claims");
    std::fs::write(&claims, "claims").expect("a file");
    let credential = at.join("credential");
    std::fs::write(&credential, "io.systemd.credential:atomos.test=1").expect("a credential");
    (
        vec![machine::Handed {
            name: "claims".to_owned(),
            file: claims,
        }],
        vec![
            machine::Credential::File(credential),
            atomos_testkit_machines::qemu::credential("atomos.failing", "a:b, c:d"),
        ],
    )
}

/// What QEMU says is in each slot of the first bus, by `query-pci`'s
/// `answer`: the vendor and the device of each device's first function.
pub(super) fn in_slots(answer: &str) -> BTreeMap<u8, (u16, u16)> {
    let answer: atomos_json::Value = atomos_json::from_str(answer).expect("QMP answers JSON");
    answer["return"][0]["devices"]
        .as_array()
        .expect("the first bus's devices")
        .iter()
        .filter(|device| device["function"] == 0)
        .map(|device| {
            let number = |value: &atomos_json::Value| value.as_u64().expect("a number");
            (
                u8::try_from(number(&device["slot"])).expect("a slot"),
                (
                    u16::try_from(number(&device["id"]["vendor"])).expect("a vendor"),
                    u16::try_from(number(&device["id"]["device"])).expect("a device"),
                ),
            )
        })
        .collect()
}

/// What each slot holds as [`machine::Machine::slots`] places `described`'s
/// devices, by vendor and device -- the board's own beside them: the host
/// bridge, and the chipset's LPC bridge in its last. Two devices in one
/// slot are a failure here, not the later one's alone.
pub(super) fn placed(described: &machine::Machine) -> BTreeMap<u8, (u16, u16)> {
    const VIRTIO: u16 = 0x1af4;
    let slots = described.slots().expect("placed");
    let mut placed = BTreeMap::from([(0x00, (0x8086, 0x29c0)), (0x1f, (0x8086, 0x2918))]);
    let mut put = |slot: u8, device: (u16, u16)| {
        if let Some(there) = placed.insert(slot, device) {
            panic!("slot {slot:#04x} given {device:04x?} and {there:04x?}");
        }
    };
    for place in &slots.disks {
        match place {
            machine::Place::Virtio(slot) => put(*slot, (VIRTIO, 0x1001)),
            machine::Place::Nvme(slot) => put(*slot, (0x1b36, 0x0010)),
            // virtio-scsi, transitional.
            machine::Place::Scsi(slot) => put(*slot, (VIRTIO, 0x1004)),
            // QEMU's `pcie-root-port`, the disk on the bus behind it.
            machine::Place::Bridged(slot) => put(*slot, (0x1b36, 0x000c)),
            machine::Place::Sata(_) | machine::Place::Usb(_) => {}
        }
    }
    // QEMU's xHCI controller, `qemu-xhci`.
    if let Some(slot) = slots.usb {
        put(slot, (0x1b36, 0x000d));
    }
    for slot in &slots.cards {
        put(*slot, (VIRTIO, 0x1000));
    }
    // The controller of its virtio-serial ports, a console by its ID.
    if let Some(slot) = slots.ports {
        put(slot, (VIRTIO, 0x1003));
    }
    if let Some(slot) = slots.watchdog {
        put(slot, (0x8086, 0x25ab));
    }
    // The display the description names: QEMU's standard VGA by QEMU's
    // vendor ID and the Bochs display interface's device ID, the pair
    // `bochs-drm` binds; a virtio GPU as a modern virtio device, 0x1040 plus
    // its Virtio Device ID, 16 (VIRTIO 1.4, sections 4.1.2.1 and 5): the GPU
    // has no transitional device ID, so QEMU offers it as virtio 1 alone,
    // unlike the disks, cards and ports above, whose transitional IDs QEMU
    // keeps on this bus.
    let display = match described.display {
        machine::Display::None => None,
        machine::Display::Vga => Some((0x1234, 0x1111)),
        machine::Display::VirtioVga => Some((VIRTIO, 0x1050)),
    };
    if let (Some(slot), Some(display)) = (slots.display, display) {
        put(slot, display);
    }
    // The sound card: ICH9's HD Audio controller, its codec on its own bus.
    if let Some(slot) = slots.sound {
        put(slot, (0x8086, 0x293e));
    }
    placed
}

/// The instruction sets of `level` and of the levels below it, as QEMU
/// names a processor's properties.
pub(super) fn in_qemu_s_words(level: Level) -> &'static [&'static str] {
    match level {
        Level::V3 => &[
            "cx16", "lahf-lm", "popcnt", "pni", "ssse3", "sse4.1", "sse4.2", "avx", "avx2", "bmi1",
            "bmi2", "f16c", "fma", "abm", "movbe", "xsave",
        ],
    }
}
