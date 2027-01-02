// SPDX-License-Identifier: Apache-2.0

//! The tests of a machine's description and its command line ([`super`]).

#![cfg(test)]

use std::net::Ipv4Addr;
use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};

use proptest::prelude::*;

use super::arguments::quoted;
use super::{
    Accelerator, BLOCK, Bus, Capture, Card, Credential, DISPLAY_SLOT, Device, Disk, Display, End,
    Error, Event, Extension, FIRST_SLOT, Format, Forward, Handed, HardwareAddress, Identity, Iommu,
    JOURNAL_PORT, LAST_SLOT, Machine, Moment, Network, Place, Port, Processor, Reboot, SATA_PORTS,
    SERIAL_NUMBER_LENGTH, Serial, SerialNumber, Sound, Start, StaticAddress, TESTD_PORT, Traced,
    USB_PORTS, Written, bench_table,
};
use crate::tpm::Tpm;

#[test]
fn a_secret_is_kept_in_a_file_of_this_user_s_alone_and_only_its_path_handed() {
    use std::os::unix::fs::PermissionsExt as _;
    let directory = tempfile::tempdir().expect("a directory");
    let file = directory.path().join("setup.credential");
    let kept = Credential::kept(&file, "atomos.test.setup", "a secret").expect("kept");
    assert_eq!(kept, Credential::File(file.clone()));
    assert_eq!(
        std::fs::read_to_string(&file).expect("read"),
        "io.systemd.credential:atomos.test.setup=a secret"
    );
    assert_eq!(
        std::fs::metadata(&file)
            .expect("its mode")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    // Made new: one there already is no file it writes over.
    assert!(Credential::kept(&file, "atomos.test.setup", "another").is_err());
    assert!(Credential::kept_binary(&file, "atomos.test.setup", "AAEC").is_err());
    assert_eq!(
        std::fs::read_to_string(&file).expect("read"),
        "io.systemd.credential:atomos.test.setup=a secret"
    );
    // Bytes, already in base64, as systemd reads them.
    let binary = directory.path().join("binary.credential");
    assert_eq!(
        Credential::kept_binary(&binary, "atomos.test.setup", "AAEC").expect("kept"),
        Credential::File(binary.clone())
    );
    assert_eq!(
        std::fs::read_to_string(&binary).expect("read"),
        "io.systemd.credential.binary:atomos.test.setup=AAEC"
    );
}

/// A machine with nothing but what every machine has, its files in
/// `/run/m`.
pub(super) fn bare() -> Machine {
    Machine {
        accelerator: Accelerator::Kvm,
        processor: Processor::Newest,
        withheld: Vec::new(),
        processors: NonZeroU32::MIN,
        memory: NonZeroU64::new(1024).expect("not zero"),
        identity: Identity::Virtual,
        reboot: Reboot::Restarts,
        start: Start::Running,
        clock: None,
        directory: PathBuf::from("/run/m"),
        variables: PathBuf::from("/run/m/vars.fd"),
        tpm: Some(Tpm::named(Path::new("/run/m"), "tpm").expect("a name")),
        serial: Serial::Logged {
            log: PathBuf::from("/run/m/serial.log"),
        },
        harness_line: None,
        monitor: PathBuf::from("/run/m/qmp.sock"),
        disks: Vec::new(),
        cards: Vec::new(),
        handed: Vec::new(),
        credentials: Vec::new(),
        ports: Vec::new(),
        display: Display::None,
        monitors: None,
        serial_loop: None,
        traced: None,
        iommu: Iommu::None,
        sound: Sound::None,
        measurement: None,
    }
}

fn disk(file: &str, bus: Bus) -> Disk {
    Disk {
        file: PathBuf::from(file),
        format: Format::Raw,
        bus,
        slot: None,
        serial: None,
        written: Written::Kept,
        boot_order: None,
        block: BLOCK,
        physical: BLOCK,
    }
}

fn serial(number: &str) -> SerialNumber {
    number.parse().expect("a serial number")
}

fn moment(written: &str) -> Moment {
    written.parse().expect("a moment")
}

fn address(written: &str) -> HardwareAddress {
    written.parse().expect("a hardware address")
}

fn card(written: &str, slot: Option<u8>) -> Card {
    Card {
        address: address(written),
        slot,
        network: Network::User {
            forwards: Vec::new(),
            address: None,
        },
        capture: None,
    }
}

/// What `arguments` says, one string.
pub(super) fn told(machine: &Machine) -> String {
    machine.arguments().expect("told").join(" ")
}

#[test]
fn a_bare_machine_is_a_secure_boot_pc_with_its_tpm_and_nothing_of_qemu_s_own() {
    let machine = bare();
    let told = told(&machine);
    assert_eq!(
        told,
        "-accel kvm -cpu host -smp 1 -m 1024 -machine q35,smm=on -global \
         driver=cfi.pflash01,property=secure,value=on -global ICH9-LPC.disable_s3=0 -drive \
         if=pflash,format=raw,unit=0,readonly=on,file.driver=file,\
         file.filename=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd -drive \
         if=pflash,format=raw,unit=1,file.driver=file,file.filename=/run/m/vars.fd \
         -sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny \
         -nodefaults -no-user-config -display none -chardev \
         file,id=serial,path=/run/m/serial.log -serial chardev:serial -chardev \
         socket,id=monitor,path=qmp.sock,server=on,wait=off -mon \
         chardev=monitor,mode=control -chardev socket,id=tpm,path=tpm.sock -tpmdev \
         emulator,id=tpm0,chardev=tpm -device tpm-crb,tpmdev=tpm0"
    );
    // The firmware built for Secure Boot, and no other (decision 0063).
    assert!(crate::SECURE_FIRMWARE.ends_with(".secboot.fd"));
    // A reboot starts it again, as a PC's does; its processors run.
    assert!(
        !told.contains("-no-reboot") && !told.contains(" -S "),
        "{told}"
    );
    assert_eq!(
        machine.slots().expect("placed"),
        super::Slots {
            disks: Vec::new(),
            cards: Vec::new(),
            ports: None,
            watchdog: None,
            display: None,
            sound: None,
            measurement: None,
            usb: None,
        }
    );
}

/// Verifies: STD-SEC-46. The one QEMU atomos starts outside this
/// description (ci/qemu-command-lines.tsv) is told the same filter,
/// word for word. Oracle: the script's own line.
#[test]
fn the_cloud_rehearsal_s_qemu_is_under_the_same_system_call_filter() {
    let script = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ci/cloud-machine.sh"),
    )
    .expect("the cloud machine's script");
    assert!(
        script.contains(&format!(
            "qemu-system-x86_64 \\\n            -sandbox {} \\\n",
            super::SANDBOX
        )),
        "{script}"
    );
}

#[test]
fn a_measured_machine_is_given_its_share_as_persistent_memory_where_no_device_moves() {
    let measured = |machine: Machine| Machine {
        measurement: Some(super::Measurement {
            file: PathBuf::from("/run/m,1/measurement.ext4"),
            size: NonZeroU64::new(128).expect("not zero"),
        }),
        ..machine
    };
    // The memory the machine is given, and room beyond it for the share
    // alone; the share mapped from the file shared, in the highest slot
    // free.
    let told = told(&measured(bare()));
    assert!(
        told.contains(" -m size=1024M,slots=1,maxmem=1152M "),
        "{told}"
    );
    assert!(
        told.ends_with(&format!(
            "-object memory-backend-file,id=measurement,share=on,\
             mem-path=/run/m,,1/measurement.ext4,size=128M -device \
             virtio-pmem-pci,memdev=measurement,id=measurement,addr={LAST_SLOT:#04x}"
        )),
        "{told}"
    );
    // Below the ports' controller, a bench's watchdog and a sound card,
    // which keep their slots, as the disks and the cards keep theirs.
    let bench = Machine {
        identity: Identity::Bench {
            table: PathBuf::from("/run/m/bios.smbios"),
        },
        ports: vec![Port {
            name: TESTD_PORT.to_owned(),
            end: End::Socket(PathBuf::from("/run/m/testd.sock")),
        }],
        disks: vec![disk("/run/m/disk.raw", Bus::Virtio)],
        cards: vec![card("52:54:00:00:00:01", None)],
        sound: Sound::Hda,
        ..bare()
    };
    let unmeasured = bench.slots().expect("placed");
    let placed = measured(bench).slots().expect("placed");
    assert_eq!(placed.sound, Some(LAST_SLOT - 2));
    assert_eq!(placed.measurement, Some(LAST_SLOT - 3));
    assert_eq!(
        super::Slots {
            measurement: None,
            ..placed
        },
        unmeasured
    );
    // And with no slot left, said by its name.
    let full = measured(Machine {
        cards: (0..=LAST_SLOT - FIRST_SLOT)
            .map(|index| card(&format!("52:54:00:00:00:{index:02x}"), None))
            .collect(),
        ..bare()
    });
    assert_eq!(
        full.arguments(),
        Err(Error::Full {
            device: Device::Measurement
        })
    );
    assert_eq!(Device::Measurement.to_string(), "its measurement's share");
}

#[test]
fn a_machine_without_a_tpm_is_told_of_none() {
    // What a machine does where its TPM is gone: QEMU is told of no
    // emulator and no TPM device, and of everything else as it was.
    let with = told(&bare());
    let without = told(&Machine {
        tpm: None,
        ..bare()
    });
    assert_eq!(
        format!(
            "{without} -chardev socket,id=tpm,path=tpm.sock -tpmdev \
             emulator,id=tpm0,chardev=tpm -device tpm-crb,tpmdev=tpm0"
        ),
        with
    );
    assert!(!without.contains("tpm"), "{without}");
}

#[test]
fn an_emulated_bench_held_and_ending_at_its_reboot_says_each_once() {
    let machine = Machine {
        accelerator: Accelerator::Emulated,
        processors: NonZeroU32::new(4).expect("not zero"),
        identity: Identity::Bench {
            table: PathBuf::from("/run/m,1/bios.smbios"),
        },
        reboot: Reboot::Ends,
        start: Start::Held,
        clock: Some(moment("2026-12-18T09:00:00")),
        ..bare()
    };
    let emulated = told(&machine);
    assert!(
        emulated.starts_with(
            "-accel tcg,thread=single -icount shift=auto,sleep=off -cpu max,hypervisor=off \
             -smp 4 "
        ),
        "{emulated}"
    );
    // One processor said, never a second that overrides the first.
    assert_eq!(emulated.matches("-cpu ").count(), 1, "{emulated}");
    assert!(
        emulated.contains(
            "-display none -S -no-reboot -rtc base=2026-12-18T09:00:00 -smbios \
             file=/run/m,,1/bios.smbios -smbios \
             type=1,manufacturer=atomos,product=bench,version=1 "
        ),
        "{emulated}"
    );
    // Its watchdog where no disk or card goes.
    assert!(
        emulated.ends_with(&format!("-device i6300esb,addr={LAST_SLOT:#04x}")),
        "{emulated}"
    );
    let kvm = Machine {
        accelerator: Accelerator::Kvm,
        ..machine.clone()
    };
    assert!(told(&kvm).starts_with("-accel kvm -cpu host,hypervisor=off "));
    // A named model, as the oldest processor atomos supports is made,
    // emulated and under KVM: the model, the one processor said.
    for (accelerator, told_as) in [
        (
            Accelerator::Emulated,
            "-accel tcg,thread=single -icount shift=auto,sleep=off -cpu Haswell-v2,hypervisor=off ",
        ),
        (
            Accelerator::Kvm,
            "-accel kvm -cpu Haswell-v2,hypervisor=off ",
        ),
    ] {
        let oldest = told(&Machine {
            accelerator,
            processor: Processor::Model("Haswell-v2"),
            ..machine.clone()
        });
        assert!(oldest.starts_with(told_as), "{oldest}");
        assert_eq!(oldest.matches("-cpu ").count(), 1, "{oldest}");
    }
}

#[test]
fn a_processor_given_without_its_sha_extensions_is_told_so_after_its_model() {
    // QEMU's own name for the feature: a model given with it off is
    // the processor without SHA-NI, whatever the host has.
    let without = Machine {
        withheld: vec![Extension::Sha],
        ..bare()
    };
    assert!(
        told(&without).starts_with("-accel kvm -cpu host,sha-ni=off -smp 1 "),
        "{}",
        told(&without)
    );
    let emulated_bench = Machine {
        accelerator: Accelerator::Emulated,
        identity: Identity::Bench {
            table: PathBuf::from("/run/m/bios.smbios"),
        },
        ..without
    };
    assert!(
        told(&emulated_bench).contains(" -cpu max,hypervisor=off,sha-ni=off -smp 1 "),
        "{}",
        told(&emulated_bench)
    );
}

#[test]
fn a_serial_line_on_a_socket_is_listened_on_or_connected_to_again_with_its_log() {
    let line = |listens| Machine {
        serial: Serial::Socket {
            socket: PathBuf::from("/run/m/m,1/serial.sock"),
            log: PathBuf::from("/run/m,1/serial.log"),
            listens,
        },
        ..bare()
    };
    // The socket by its name in the machine's directory, the log by its
    // path.
    assert!(told(&line(true)).contains(
        "-chardev socket,id=serial,path=m,,1/serial.sock,server=on,wait=off,\
         logfile=/run/m,,1/serial.log -serial chardev:serial"
    ));
    assert!(told(&line(false)).contains(
        "-chardev socket,id=serial,path=m,,1/serial.sock,server=off,\
         reconnect-ms=1000,logfile=/run/m,,1/serial.log -serial chardev:serial"
    ));
}

/// Verifies: REQ-TESTIMAGE-14. Technique: partition. Oracle: QEMU's
/// `-serial` (qemu(1): each one the next serial port, the first `COM1`,
/// Linux's `ttyS0`) -- a machine read on a harness's line has it second,
/// after its own, a socket or a file as its own may be; one read on its
/// own line alone has one.
#[test]
fn a_harness_s_line_is_the_second_serial_line_after_the_machine_s_own() {
    let harnessed = |harness| Machine {
        harness_line: Some(harness),
        ..bare()
    };
    assert!(
        told(&harnessed(Serial::Logged {
            log: PathBuf::from("/run/m/harness.log"),
        }))
        .contains(
            " -chardev file,id=serial,path=/run/m/serial.log -serial chardev:serial \
             -chardev file,id=harness,path=/run/m/harness.log -serial chardev:harness \
             -chardev socket,id=monitor,"
        )
    );
    assert!(
        told(&harnessed(Serial::Socket {
            socket: PathBuf::from("/run/m/harness.sock"),
            log: PathBuf::from("/run/m/harness.log"),
            listens: true,
        }))
        .contains(
            " -serial chardev:serial -chardev socket,id=harness,path=harness.sock,\
             server=on,wait=off,logfile=/run/m/harness.log -serial chardev:harness "
        )
    );
    assert_eq!(told(&bare()).matches("-serial ").count(), 1);
}

#[test]
fn two_serial_lines_more_are_joined_by_one_socket_its_listening_end_told_first() {
    let looped = Machine {
        serial_loop: Some(PathBuf::from("/run/m/m,1/loop.sock")),
        ..bare()
    };
    // After the first line, before QMP: the second line's end listens, the
    // third's connects to it.
    assert!(
        told(&looped).contains(
            "-serial chardev:serial -chardev \
             socket,id=loop-listening,path=m,,1/loop.sock,server=on,wait=off -serial \
             chardev:loop-listening -chardev \
             socket,id=loop-connecting,path=m,,1/loop.sock,server=off -serial \
             chardev:loop-connecting -chardev socket,id=monitor,"
        ),
        "{}",
        told(&looped)
    );
    assert!(!told(&bare()).contains("loop"));
    // Its socket below the directory, as every socket of the machine's.
    let elsewhere = Machine {
        serial_loop: Some(PathBuf::from("/elsewhere/loop.sock")),
        ..bare()
    };
    assert!(matches!(
        elsewhere.arguments(),
        Err(Error::Socket(crate::directory::Unaddressed::Outside { .. }))
    ));
}

#[test]
fn every_kind_of_disk_is_told_on_its_bus_in_its_place_by_structured_options() {
    let machine = Machine {
        disks: vec![
            Disk {
                format: Format::Qcow2,
                written: Written::Discarded,
                boot_order: Some(0),
                ..disk("/run/m,1/disk.qcow2", Bus::Virtio)
            },
            Disk {
                format: Format::Directory,
                ..disk("/run/m:2/esp", Bus::Sata)
            },
            Disk {
                serial: Some(serial("ATOMOS-SATA-2")),
                ..disk("/run/m/sata.raw", Bus::Sata)
            },
            Disk {
                serial: Some(serial("ATOMOS,NVME")),
                block: 4096,
                ..disk("/run/m/nvme.raw", Bus::Nvme)
            },
            Disk {
                block: 4096,
                ..disk("/run/m/member.raw", Bus::Virtio)
            },
        ],
        ..bare()
    };
    let discarded = Machine {
        disks: vec![Disk {
            format: Format::Directory,
            written: Written::Discarded,
            ..disk("/run/m/esp", Bus::Sata)
        }],
        ..bare()
    };
    // Read-only beneath what QEMU throws away, which refuses `rw`.
    assert!(told(&discarded).contains(
        "-drive if=none,id=disk0,format=raw,snapshot=on,file.driver=vvfat,\
         file.dir=/run/m/esp -device ide-hd,drive=disk0,bus=ide.0"
    ));
    assert_eq!(
        machine.slots().expect("placed").disks,
        [
            Place::Virtio(FIRST_SLOT),
            Place::Sata(0),
            Place::Sata(1),
            Place::Nvme(FIRST_SLOT + 1),
            Place::Virtio(FIRST_SLOT + 2),
        ]
    );
    let told = told(&machine);
    for expected in [
        // Never written: what the machine writes QEMU throws away. And
        // first in the firmware's order of what to start from.
        "-drive if=none,id=disk0,format=qcow2,snapshot=on,file.driver=file,\
         file.filename=/run/m,,1/disk.qcow2 -device \
         virtio-blk-pci,drive=disk0,addr=0x02,bootindex=0",
        // The directory whole, a `:` in it and all: no `fat:` parsed.
        "-drive if=none,id=disk1,format=raw,node-name=disk1-format,file.node-name=disk1-file,\
         file.driver=vvfat,file.dir=/run/m:2/esp,\
         file.rw=on -device ide-hd,drive=disk1,bus=ide.0",
        "-drive if=none,id=disk2,format=raw,node-name=disk2-format,file.node-name=disk2-file,\
         file.driver=file,file.filename=/run/m/sata.raw \
         -device ide-hd,drive=disk2,bus=ide.1,serial=ATOMOS-SATA-2",
        // Of 4096-byte sectors, physical and logical: a 4Kn disk.
        "-drive if=none,id=disk3,format=raw,node-name=disk3-format,file.node-name=disk3-file,\
         file.driver=file,file.filename=/run/m/nvme.raw \
         -device nvme,drive=disk3,addr=0x03,serial=ATOMOS,,NVME,logical_block_size=4096,\
         physical_block_size=4096 ",
        "-drive if=none,id=disk4,format=raw,node-name=disk4-format,file.node-name=disk4-file,\
         file.driver=file,\
         file.filename=/run/m/member.raw -device virtio-blk-pci,drive=disk4,addr=0x04,\
         logical_block_size=4096,physical_block_size=4096",
    ] {
        assert!(told.contains(expected), "{expected}\nin {told}");
    }
    assert_eq!(
        machine
            .slots()
            .expect("placed")
            .disks
            .into_iter()
            .map(Place::slot)
            .collect::<Vec<_>>(),
        [Some(0x02), None, None, Some(0x03), Some(0x04)]
    );
}

/// Verifies: REQ-TEST-90. Technique: partition (each format beneath the
/// recorder, each bus that records faithfully, a 4Kn disk). Oracle:
/// QEMU's `BlockdevOptionsBlklogwrites` (its QMP reference, QEMU 10.0.13):
/// `file` the recorded node, `log` the log's, `log-sector-size` the
/// granularity of offsets and sizes, `log-super-update-interval` the
/// writes after which the superblock is written -- and the block layer's
/// `discard`, which drops a discard above a node not opened `unmap`; and
/// a virtio device's `request-merging`, off beneath the recorder, whose
/// entry would carry a merged request past the host's most I/O vectors.
#[test]
fn a_recorded_disk_is_written_through_blklogwrites_its_log_in_its_own_sectors() {
    let recorded = |file: &str, bus: Bus, log: &str| Disk {
        written: Written::Recorded {
            log: PathBuf::from(log),
        },
        ..disk(file, bus)
    };
    let machine = Machine {
        disks: vec![
            Disk {
                format: Format::Qcow2,
                ..recorded("/run/m/file.qcow2", Bus::Virtio, "/run/m/disk,0.log")
            },
            Disk {
                serial: Some(serial("ATOMOS-USB-1")),
                ..recorded("/run/m/stick.raw", Bus::Usb, "/run/m/stick.log")
            },
            Disk {
                block: 4096,
                physical: 4096,
                ..recorded(
                    "/run/m/member.raw",
                    Bus::Scsi { wwn: None },
                    "/run/m/member.log",
                )
            },
            Disk {
                format: Format::Directory,
                ..recorded("/run/m/esp", Bus::Virtio, "/run/m/esp.log")
            },
        ],
        ..bare()
    };
    let told = told(&machine);
    for expected in [
        // The format's node beneath the recorder, its file beneath that:
        // a path's own `file.` and comma left as they are.
        "-drive if=none,id=disk0,driver=blklogwrites,discard=unmap,file.driver=qcow2,\
         file.file.driver=file,file.file.filename=/run/m/file.qcow2,log.driver=file,\
         log.filename=/run/m/disk,,0.log,log-sector-size=512,log-super-update-interval=1 \
         -device virtio-blk-pci,drive=disk0,addr=0x02,request-merging=off",
        "-drive if=none,id=disk1,driver=blklogwrites,discard=unmap,file.driver=raw,\
         file.file.driver=file,file.file.filename=/run/m/stick.raw,log.driver=file,\
         log.filename=/run/m/stick.log,log-sector-size=512,log-super-update-interval=1 \
         -device usb-storage,drive=disk1,bus=usb.0,port=1,serial=ATOMOS-USB-1",
        // Logged in the sectors the disk answers in.
        "-drive if=none,id=disk2,driver=blklogwrites,discard=unmap,file.driver=raw,\
         file.file.driver=file,file.file.filename=/run/m/member.raw,log.driver=file,\
         log.filename=/run/m/member.log,log-sector-size=4096,log-super-update-interval=1 \
         -device virtio-scsi-pci,id=scsi2,addr=0x03 -device scsi-hd,drive=disk2,\
         bus=scsi2.0,logical_block_size=4096,physical_block_size=4096",
        // A directory written back beneath it, as a kept one is.
        "-drive if=none,id=disk3,driver=blklogwrites,discard=unmap,file.driver=raw,\
         file.file.driver=vvfat,file.file.dir=/run/m/esp,file.file.rw=on,log.driver=file,\
         log.filename=/run/m/esp.log,log-sector-size=512,log-super-update-interval=1 \
         -device virtio-blk-pci,drive=disk3,addr=0x04,request-merging=off",
    ] {
        assert!(told.contains(expected), "{expected}\nin {told}");
    }
}

/// Verifies: REQ-TEST-90. Technique: partition (every bus). Oracle: the
/// measurement of roadmap M0.136 on QEMU 10.0.13 (a guest's write with
/// Force Unit Access reached the block layer from SATA and `NVMe` as a
/// plain write with no flush after it, from SCSI as a write and a flush,
/// and virtio and USB offered the guest none).
#[test]
fn a_disk_is_recorded_on_virtio_usb_and_scsi_and_refused_on_sata_and_nvme() {
    for bus in [Bus::Virtio, Bus::Usb, Bus::Scsi { wwn: None }] {
        let machine = Machine {
            disks: vec![Disk {
                written: Written::Recorded {
                    log: PathBuf::from("/run/m/disk.log"),
                },
                serial: Some(serial("ATOMOS-1")),
                ..disk("/run/m/disk", bus)
            }],
            ..bare()
        };
        assert!(machine.arguments().is_ok(), "{bus:?}");
    }
    for bus in [Bus::Sata, Bus::Nvme] {
        let machine = Machine {
            disks: vec![
                disk("/run/m/kept", Bus::Virtio),
                Disk {
                    written: Written::Recorded {
                        log: PathBuf::from("/run/m/disk.log"),
                    },
                    serial: Some(serial("ATOMOS-1")),
                    ..disk("/run/m/disk", bus)
                },
            ],
            ..bare()
        };
        let refused = machine.arguments().expect_err("its FUA dropped");
        assert_eq!(refused, Error::RecordedUnfaithfully { disk: 1, bus });
        assert_eq!(
            refused.to_string(),
            format!(
                "disk 1 is recorded on {bus:?}, whose device in QEMU drops a write's Force Unit \
                 Access before its record: record it on virtio, USB or SCSI"
            )
        );
    }
}

#[test]
fn the_disks_go_first_in_their_order_and_the_cards_after_them() {
    let machine = Machine {
        disks: vec![
            disk("/run/m/disk", Bus::Virtio),
            disk("/run/m/member", Bus::Virtio),
        ],
        cards: vec![
            card("52:54:00:00:00:01", None),
            card("52:54:00:00:00:02", Some(FIRST_SLOT)),
            card("52:54:00:00:00:03", None),
        ],
        ..bare()
    };
    let slots = machine.slots().expect("placed");
    // The bound card keeps its slot; the disks take the first free, the
    // other cards the next.
    assert_eq!(slots.disks, [Place::Virtio(0x03), Place::Virtio(0x04)]);
    assert_eq!(slots.cards, [0x05, FIRST_SLOT, 0x06]);
    // A card more moves no disk.
    let mut more = machine.clone();
    more.cards.push(card("52:54:00:00:00:04", None));
    assert_eq!(more.slots().expect("placed").disks, slots.disks);
    // A machine started from a SATA disk puts its cards first.
    let sata = Machine {
        disks: vec![disk("/run/m/esp", Bus::Sata)],
        cards: vec![card("52:54:00:00:00:01", None)],
        ..bare()
    };
    let slots = sata.slots().expect("placed");
    assert_eq!(
        (slots.disks, slots.cards),
        (vec![Place::Sata(0)], vec![FIRST_SLOT])
    );
}

#[test]
fn a_disk_bound_to_a_slot_is_in_it_and_a_sata_disk_bound_to_one_is_refused() {
    let machine = Machine {
        disks: vec![
            disk("/run/m/disk", Bus::Virtio),
            Disk {
                slot: Some(0x08),
                serial: Some(serial("ATOMOS-NVME-1")),
                ..disk("/run/m/nvme", Bus::Nvme)
            },
            Disk {
                slot: Some(FIRST_SLOT),
                ..disk("/run/m/member", Bus::Virtio)
            },
        ],
        cards: vec![card("52:54:00:00:00:01", None)],
        ..bare()
    };
    let slots = machine.slots().expect("placed");
    assert_eq!(
        slots.disks,
        [
            Place::Virtio(0x03),
            Place::Nvme(0x08),
            Place::Virtio(FIRST_SLOT)
        ]
    );
    assert_eq!(slots.cards, [0x04]);
    let sata = Machine {
        disks: vec![Disk {
            slot: Some(0x08),
            ..disk("/run/m/sata", Bus::Sata)
        }],
        ..bare()
    };
    let refused = sata.slots().expect_err("a port, not a slot");
    assert_eq!(
        refused,
        Error::Unslotted {
            disk: 0,
            slot: 0x08
        }
    );
    assert_eq!(
        refused.to_string(),
        "disk 0 is bound to slot 0x08, and a SATA disk or a USB stick is on a port of its \
         controller, in no slot"
    );
    let stick = Machine {
        disks: vec![Disk {
            slot: Some(0x09),
            ..disk("/run/m/stick", Bus::Usb)
        }],
        ..bare()
    };
    assert_eq!(
        stick.slots(),
        Err(Error::Unslotted {
            disk: 0,
            slot: 0x09
        })
    );
    // A disk and a card bound to one slot: the one bound first named
    // first, disks before cards.
    let shared = Machine {
        cards: vec![card("52:54:00:00:00:01", Some(0x08))],
        ..machine
    };
    assert_eq!(
        shared.slots(),
        Err(Error::Shared {
            first: Device::Disk(1),
            second: Device::Card(0),
            slot: 0x08
        })
    );
}

#[test]
fn every_network_a_card_is_plugged_into_is_told_with_its_paths_quoted() {
    let network = |network: Network| network.told(Path::new("/run/m")).expect("told");
    assert_eq!(
        network(Network::Stream {
            socket: PathBuf::from("/run/m/m,1/wire0.sock"),
            listens: true,
        }),
        "stream,server=on,addr.type=unix,addr.path=m,,1/wire0.sock"
    );
    assert_eq!(
        network(Network::Stream {
            socket: PathBuf::from("/run/m/wire0.sock"),
            listens: false,
        }),
        "stream,server=off,addr.type=unix,addr.path=wire0.sock"
    );
    assert_eq!(
        network(Network::Datagram {
            local: PathBuf::from("/run/m/m,1/lan-0.card.sock"),
            remote: PathBuf::from("/run/m/m,1/lan-0.switch.sock"),
        }),
        "dgram,local.type=unix,local.path=m,,1/lan-0.card.sock,remote.type=unix,\
         remote.path=m,,1/lan-0.switch.sock"
    );
    assert_eq!(
        network(Network::User {
            forwards: Vec::new(),
            address: None,
        }),
        "user,ipv6=off"
    );
    let forwards = vec![
        Forward {
            host: 40022,
            guest: 22,
        },
        Forward {
            host: 40443,
            guest: 7443,
        },
    ];
    assert_eq!(
        network(Network::User {
            forwards: forwards.clone(),
            address: None,
        }),
        "user,ipv6=off,hostfwd=tcp:127.0.0.1:40022-:22,hostfwd=tcp:127.0.0.1:40443-:7443"
    );
    // A machine of an address of its own: QEMU stands for its network,
    // and forwards to it.
    assert_eq!(
        network(Network::User {
            forwards,
            address: StaticAddress::new(Ipv4Addr::new(192, 168, 10, 1), 24),
        }),
        "user,ipv6=off,net=192.168.10.0/24,\
         hostfwd=tcp:127.0.0.1:40022-192.168.10.1:22,\
         hostfwd=tcp:127.0.0.1:40443-192.168.10.1:7443"
    );
}

/// Verifies: REQ-TEST-1. Technique: boundary. Oracle: reference.
///
/// QEMU's own addresses in a network it is told, as `net/slirp.c`
/// computes them: its gateway at the host part 0.0.2.2, its resolver at
/// 0.0.2.3, each masked to the network's host bits; the prefixes at
/// either end of what it can stand for, and the host parts at either
/// end of a network.
#[test]
fn a_static_address_is_one_qemu_can_stand_for_its_network_beside() {
    let at = |address: [u8; 4], prefix: u8| StaticAddress::new(address.into(), prefix);
    for prefix in [8, 24, 27] {
        assert_eq!(
            at([10, 1, 2, 1], prefix).map(StaticAddress::address),
            Some(Ipv4Addr::new(10, 1, 2, 1)),
            "/{prefix}"
        );
    }
    assert_eq!(
        at([10, 1, 2, 1], 8).map(StaticAddress::network).as_deref(),
        Some("10.0.0.0/8")
    );
    assert_eq!(
        at([10, 1, 2, 1], 24).map(StaticAddress::network).as_deref(),
        Some("10.1.2.0/24")
    );
    assert_eq!(
        at([10, 1, 2, 33], 27)
            .map(StaticAddress::network)
            .as_deref(),
        Some("10.1.2.32/27")
    );
    // A prefix QEMU's network cannot have beside its DHCP.
    for prefix in [0, 7, 28, 32] {
        assert_eq!(at([10, 1, 2, 1], prefix), None, "/{prefix}");
    }
    // The network's own, QEMU's gateway and resolver, and the last.
    for last in [0, 2, 3, 255] {
        assert_eq!(at([10, 1, 2, last], 24), None, ".{last}");
    }
    assert_eq!(at([10, 1, 2, 63], 27), None, "the last of 10.1.2.32/27");
    assert_eq!(
        at([10, 1, 2, 34], 27),
        None,
        "QEMU's gateway in 10.1.2.32/27"
    );
    assert_eq!(
        at([10, 1, 2, 35], 27),
        None,
        "QEMU's resolver in 10.1.2.32/27"
    );
    // Below 23 bits QEMU is not at the network's second address: in
    // 10.0.0.0/8 it is 10.0.2.2, and 10.0.0.2 is the machine's to take.
    assert_eq!(at([10, 0, 2, 2], 8), None);
    assert_eq!(at([10, 0, 2, 3], 8), None);
    assert!(at([10, 0, 0, 2], 8).is_some());
    assert!(at([10, 1, 2, 4], 24).is_some() && at([10, 1, 2, 254], 24).is_some());
}

#[test]
fn a_card_is_told_by_its_place_with_its_speed_its_slot_and_its_capture() {
    let machine = Machine {
        cards: vec![
            card("52:54:00:00:00:01", Some(0x10)),
            Card {
                capture: Some(Capture {
                    file: PathBuf::from("/run/m,1/card1.pcap"),
                    length: 128,
                }),
                ..card("52:54:00:00:00:02", None)
            },
        ],
        ..bare()
    };
    let told = told(&machine);
    assert!(
        told.contains(
            "-netdev user,ipv6=off,id=card0 -device virtio-net-pci,netdev=card0,romfile=,\
             mac=52:54:00:00:00:01,speed=1000,duplex=full,addr=0x10 -netdev \
             user,ipv6=off,id=card1 -device virtio-net-pci,netdev=card1,romfile=,\
             mac=52:54:00:00:00:02,speed=1000,duplex=full,addr=0x02 -object \
             filter-dump,id=capture1,netdev=card1,maxlen=128,file=/run/m,,1/card1.pcap"
        ),
        "{told}"
    );
    assert!(!told.contains("capture0"), "{told}");
}

#[test]
fn a_hardware_address_is_six_lowercase_pairs_and_said_as_it_was_written() {
    let written = "52:54:00:0a:ff:01";
    let parsed = address(written);
    assert_eq!(parsed, HardwareAddress([0x52, 0x54, 0, 0x0a, 0xff, 0x01]));
    assert_eq!(parsed.to_string(), written);
    for refused in [
        "",
        "52:54:00:0a:ff",
        "52:54:00:0a:ff:01:02",
        "52:54:00:0A:ff:01",
        "52:54:00:0a:ff:1",
        "52:54:00:0a:ff:001",
        "52-54-00-0a-ff-01",
        "52:54:00:0a:ff:0g",
        "52:54:00:0a:ff:+1",
        "52:54:00:0a:ff:01,id=x",
    ] {
        let why = refused
            .parse::<HardwareAddress>()
            .expect_err("no hardware address");
        assert_eq!(
            why,
            Error::HardwareAddress {
                address: refused.to_owned()
            }
        );
    }
    assert_eq!(
        Error::HardwareAddress {
            address: "x".to_owned()
        }
        .to_string(),
        "\"x\" is no hardware address: six pairs of lowercase hexadecimal digits, separated \
         by colons"
    );
}

/// Verifies: M19.67. Technique: boundary, partition. Oracle: specification.
#[test]
fn a_serial_number_is_one_a_disk_answers_with_whole_or_refused() {
    // Partition over what a disk may answer -- white space, a comma QEMU's
    // options escape, a character beyond ASCII -- and the boundaries of its
    // length in bytes, and a NUL, which ends a string in C.
    let longest = "A".repeat(SERIAL_NUMBER_LENGTH);
    for number in [
        "1",
        "ATOMOS-SATA-2",
        "a,b=c:d",
        "SP V1",
        " SP\tV3 ",
        "SP\u{dc}5",
        longest.as_str(),
    ] {
        assert_eq!(
            number.parse::<SerialNumber>().expect("a number").as_str(),
            number
        );
    }
    let longer = "A".repeat(SERIAL_NUMBER_LENGTH + 1);
    let wider = "\u{dc}".repeat(SERIAL_NUMBER_LENGTH / 2 + 1);
    for refused in ["", "A\0B", longer.as_str(), wider.as_str()] {
        assert_eq!(
            refused.parse::<SerialNumber>(),
            Err(Error::SerialNumber {
                serial: refused.to_owned()
            })
        );
    }
    assert_eq!(
        Error::SerialNumber {
            serial: String::new()
        }
        .to_string(),
        "\"\" is no disk's serial number: 1 to 20 bytes, none of them a NUL"
    );
}

#[test]
fn a_moment_is_a_day_its_month_has_and_a_time_its_day_has_or_refused() {
    for written in [
        "1970-01-01T00:00:00",
        "2026-12-18T09:00:00",
        "2024-02-29T23:59:59",
        "2000-02-29T12:30:45",
    ] {
        assert_eq!(moment(written).as_str(), written);
        assert_eq!(moment(written).to_string(), written);
    }
    for refused in [
        "",
        "2026-12-18",
        "2026-12-18 09:00:00",
        "2026-12-18T09:00:00Z",
        "2026/12/18T09:00:00",
        "2026-12-18T09-00:00",
        "2026-12-18T09:00-00",
        "2026-1a-18T09:00:00",
        "+026-12-18T09:00:00",
        "1969-12-31T23:59:59",
        "2026-00-18T09:00:00",
        "2026-13-18T09:00:00",
        "2026-12-00T09:00:00",
        "2026-12-32T09:00:00",
        "2026-04-31T09:00:00",
        "2026-02-29T09:00:00",
        "1900-02-29T09:00:00",
        "2026-12-18T24:00:00",
        "2026-12-18T09:60:00",
        "2026-12-18T09:00:60",
        "2026-12-18T09:00:0\u{e9}",
    ] {
        assert_eq!(
            refused.parse::<Moment>(),
            Err(Error::Moment {
                moment: refused.to_owned()
            }),
            "{refused:?}"
        );
    }
    assert_eq!(
        Error::Moment {
            moment: "x".to_owned()
        }
        .to_string(),
        "\"x\" is no moment a machine's clock starts at: a date from 1970 on and a time of it \
         in UTC, to the second, as `2026-12-18T09:00:00`"
    );
}

#[test]
fn what_its_firmware_hands_it_is_told_quoted_and_a_secret_only_by_its_file() {
    let machine = Machine {
        handed: vec![Handed {
            name: "claims".to_owned(),
            file: PathBuf::from("/run/m,1/claims"),
        }],
        credentials: vec![
            Credential::File(PathBuf::from("/run/m,1/vault.credential")),
            Credential::Value {
                name: "atomos.failing".to_owned(),
                value: "dns:validates, networks:aggregated/".to_owned(),
            },
        ],
        ..bare()
    };
    assert!(told(&machine).ends_with(
        "-fw_cfg name=opt/de.ts13.atomos/claims,file=/run/m,,1/claims -smbios \
         type=11,path=/run/m,,1/vault.credential -smbios \
         type=11,value=io.systemd.credential:atomos.failing=dns:validates,, \
         networks:aggregated/"
    ));
}

/// Requirement: decision 0337 -- a test hands a machine systemd's
/// credentials by each road a hypervisor has. Technique: example.
/// Oracle: the arguments QEMU is told, the firmware configuration's
/// name systemd reads (`import-creds.c`) and its value with each comma
/// written twice.
#[test]
fn a_credential_handed_through_the_firmware_configuration_is_told_under_systemd_s_name() {
    let machine = Machine {
        credentials: vec![Credential::Configured {
            name: "sysusers.extra".to_owned(),
            value: "u mark - \"a, mark\" /\n".to_owned(),
        }],
        ..bare()
    };
    assert!(told(&machine).contains(
        "-fw_cfg name=opt/io.systemd.credentials/sysusers.extra,string=u mark - \"a,, \
         mark\" /\n"
    ));
}

/// Requirement: QEMU takes a firmware configuration's name of 55 bytes
/// at most, so a longer one is refused before it starts. Technique:
/// boundary values -- the longest name, one byte more, none, and one
/// with a `/`. Oracle: the error, and its words.
#[test]
fn a_credential_under_a_name_the_firmware_configuration_cannot_keep_is_refused() {
    let configured = |name: &str| Machine {
        credentials: vec![Credential::Configured {
            name: name.to_owned(),
            value: "v".to_owned(),
        }],
        ..bare()
    };
    // 27 bytes of `opt/io.systemd.credentials/`, and 28 of the name: 55.
    let longest = "n".repeat(28);
    assert!(
        told(&configured(&longest))
            .contains(&format!("name=opt/io.systemd.credentials/{longest},"))
    );
    for name in ["", "a/b", &"n".repeat(29)] {
        assert_eq!(
            configured(name).arguments(),
            Err(Error::CredentialName {
                name: name.to_owned()
            })
        );
    }
    assert_eq!(
        Error::CredentialName {
            name: "a/b".to_owned()
        }
        .to_string(),
        "\"a/b\" is no name a credential is handed through the firmware configuration \
         under: 1 to 28 bytes, no `/`"
    );
}

#[test]
fn a_file_handed_under_a_name_the_firmware_cannot_keep_is_refused() {
    let handed = |name: &str| Machine {
        handed: vec![Handed {
            name: name.to_owned(),
            file: PathBuf::from("/run/m/file"),
        }],
        ..bare()
    };
    // 19 bytes of `opt/de.ts13.atomos/`, and 36 of the name: 55.
    let longest = "n".repeat(36);
    assert!(told(&handed(&longest)).contains(&format!("name=opt/de.ts13.atomos/{longest},")));
    for name in ["", "a/b", &"n".repeat(37)] {
        assert_eq!(
            handed(name).arguments(),
            Err(Error::HandedName {
                name: name.to_owned()
            })
        );
    }
    assert_eq!(
        Error::HandedName {
            name: "a/b".to_owned()
        }
        .to_string(),
        "\"a/b\" is no name a file is handed to the firmware under: 1 to 36 bytes, no `/`"
    );
}

#[test]
fn its_ports_are_on_one_controller_in_the_last_slot_and_its_screen_in_the_first() {
    let machine = Machine {
        ports: vec![
            Port {
                name: TESTD_PORT.to_owned(),
                end: End::Socket(PathBuf::from("/run/m/m,1/asked.sock")),
            },
            Port {
                name: "de.ts13.atomos.other".to_owned(),
                end: End::Socket(PathBuf::from("/run/m/other.sock")),
            },
            // A line out of it alone, into a file of its directory's
            // that every start adds to.
            Port {
                name: JOURNAL_PORT.to_owned(),
                end: End::File(PathBuf::from("/run/m/m,1/journal.export")),
            },
        ],
        identity: Identity::Bench {
            table: PathBuf::from("/run/m/bios.smbios"),
        },
        display: Display::Vga,
        ..bare()
    };
    let slots = machine.slots().expect("placed");
    assert_eq!(
        (slots.ports, slots.watchdog, slots.display),
        (Some(LAST_SLOT), Some(LAST_SLOT - 1), Some(DISPLAY_SLOT))
    );
    assert!(told(&machine).ends_with(
        "-device virtio-serial-pci,addr=0x1e -chardev \
         socket,id=port0,path=m,,1/asked.sock,server=on,wait=off -device \
         virtserialport,chardev=port0,name=de.ts13.atomos.testd -chardev \
         socket,id=port1,path=other.sock,server=on,wait=off -device \
         virtserialport,chardev=port1,name=de.ts13.atomos.other -chardev \
         file,id=port2,path=/run/m/m,,1/journal.export,append=on -device \
         virtserialport,chardev=port2,name=de.ts13.atomos.journal -device i6300esb,addr=0x1d \
         -device VGA,addr=0x01"
    ));
    // A virtio GPU in the same slot, by its own device.
    let virtio = Machine {
        display: Display::VirtioVga,
        ..machine.clone()
    };
    assert_eq!(virtio.slots().expect("placed").display, Some(DISPLAY_SLOT));
    assert!(told(&virtio).ends_with("-device virtio-vga,addr=0x01"));
    assert!(told(&virtio).contains(" -display none "));
    // A port found by its name, and none by another.
    assert_eq!(
        machine
            .port(TESTD_PORT)
            .and_then(Port::socket)
            .map(Path::to_path_buf),
        Some(PathBuf::from("/run/m/m,1/asked.sock"))
    );
    assert_eq!(machine.port("de.ts13.atomos.none"), None);
    // The journal's port is a file's, and no socket's.
    assert_eq!(
        machine
            .port(JOURNAL_PORT)
            .map(|port| (port.socket(), &port.end)),
        Some((None, &End::File(PathBuf::from("/run/m/m,1/journal.export"))))
    );
}

/// Technique: equivalence classes -- a trace asked for, none. Oracle:
/// QEMU 10.0's `-trace` and `-D` as its manual names them: the event of
/// a VBE register's write, into the file, each line stamped; nothing of
/// it where none was asked for.
#[test]
fn the_writes_to_its_card_s_vbe_registers_are_traced_into_their_file_where_asked() {
    let machine = Machine {
        display: Display::Vga,
        ..bare()
    };
    assert!(!told(&machine).contains("-trace"));
    let traced = Machine {
        traced: Some(Traced {
            events: vec![Event::VbeWrite],
            file: PathBuf::from("/run/m/vbe, writes.log"),
        }),
        ..machine
    };
    assert!(told(&traced).ends_with(
        "-device VGA,addr=0x01 -trace vga_vbe_write -D /run/m/vbe, writes.log -msg \
         timestamp=on"
    ));
}

#[test]
fn a_sound_card_goes_below_the_ports_and_the_watchdog_and_plays_into_nothing_of_the_host_s() {
    let bench = Machine {
        ports: vec![Port {
            name: TESTD_PORT.to_owned(),
            end: End::Socket(PathBuf::from("/run/m/asked.sock")),
        }],
        identity: Identity::Bench {
            table: PathBuf::from("/run/m/bios.smbios"),
        },
        sound: Sound::Hda,
        ..bare()
    };
    let slots = bench.slots().expect("placed");
    assert_eq!(
        (slots.ports, slots.watchdog, slots.sound),
        (Some(LAST_SLOT), Some(LAST_SLOT - 1), Some(LAST_SLOT - 2))
    );
    assert!(
        told(&bench).ends_with(
            "-device i6300esb,addr=0x1d -audiodev none,id=sound -device \
             ich9-intel-hda,addr=0x1c -device hda-duplex,audiodev=sound"
        ),
        "{}",
        told(&bench)
    );
    // Alone, it takes the last slot; without one, nothing of sound is
    // said.
    let alone = Machine {
        sound: Sound::Hda,
        ..bare()
    };
    assert_eq!(alone.slots().expect("placed").sound, Some(LAST_SLOT));
    assert!(!told(&bare()).contains("audiodev"), "{}", told(&bare()));
}

#[test]
fn a_device_bound_outside_the_first_bus_s_slots_or_to_another_s_is_refused() {
    for slot in [0x00, DISPLAY_SLOT, 0x1f, 0xff] {
        let machine = Machine {
            cards: vec![card("52:54:00:00:00:01", Some(slot))],
            ..bare()
        };
        assert_eq!(
            machine.slots(),
            Err(Error::Outside {
                device: Device::Card(0),
                slot
            })
        );
        let machine = Machine {
            disks: vec![Disk {
                slot: Some(slot),
                ..disk("/run/m/disk", Bus::Virtio)
            }],
            ..bare()
        };
        assert_eq!(
            machine.slots(),
            Err(Error::Outside {
                device: Device::Disk(0),
                slot
            })
        );
    }
    let machine = Machine {
        cards: vec![
            card("52:54:00:00:00:01", Some(0x10)),
            card("52:54:00:00:00:02", None),
            card("52:54:00:00:00:03", Some(0x10)),
        ],
        ..bare()
    };
    let refused = machine.arguments().expect_err("one slot, two cards");
    assert_eq!(
        refused,
        Error::Shared {
            first: Device::Card(0),
            second: Device::Card(2),
            slot: 0x10
        }
    );
    assert_eq!(
        refused.to_string(),
        "card 0 and card 2 are both bound to slot 0x10"
    );
    assert_eq!(
        Error::Outside {
            device: Device::Card(1),
            slot: 0x1f
        }
        .to_string(),
        "card 1 is bound to slot 0x1f, and a device can be bound to slots 0x02 to 0x1e of \
         the first bus"
    );
}

#[test]
fn a_device_with_no_slot_left_is_refused_naming_it() {
    let every = usize::from(LAST_SLOT - FIRST_SLOT + 1);
    let cards = |count: usize| -> Vec<Card> {
        (0..count)
            .map(|index| card(&format!("52:54:00:00:00:{index:02x}"), None))
            .collect()
    };
    let full = |machine: Machine, device: Device| {
        assert_eq!(machine.slots(), Err(Error::Full { device }));
    };
    full(
        Machine {
            cards: cards(every + 1),
            ..bare()
        },
        Device::Card(every),
    );
    full(
        Machine {
            cards: cards(every),
            disks: vec![disk("/run/m/disk", Bus::Virtio)],
            ..bare()
        },
        Device::Card(every - 1),
    );
    full(
        Machine {
            disks: (0..=every)
                .map(|_| Disk {
                    serial: Some(serial("ATOMOS-1")),
                    ..disk("/run/m/other", Bus::Nvme)
                })
                .collect(),
            ..bare()
        },
        Device::Disk(every),
    );
    full(
        Machine {
            cards: cards(every),
            ports: vec![Port {
                name: TESTD_PORT.to_owned(),
                end: End::Socket(PathBuf::from("/run/m/asked.sock")),
            }],
            ..bare()
        },
        Device::Ports,
    );
    full(
        Machine {
            cards: cards(every),
            identity: Identity::Bench {
                table: PathBuf::from("/run/m/bios.smbios"),
            },
            ..bare()
        },
        Device::Watchdog,
    );
    full(
        Machine {
            cards: cards(every),
            sound: Sound::Hda,
            ..bare()
        },
        Device::Sound,
    );
    for (device, said) in [
        (Device::Disk(1), "disk 1"),
        (Device::Card(2), "card 2"),
        (Device::Ports, "the controller of its ports"),
        (Device::Sound, "its sound card"),
        (Device::Watchdog, "its watchdog"),
    ] {
        assert_eq!(
            Error::Full { device }.to_string(),
            format!("every slot of the first bus is taken, and {said} needs one")
        );
    }
}

/// A stick that says it is removable (the mediamounts review, finding 6)
/// is QEMU's `usb-storage` told `removable=on`, on the next port of the
/// same controller as a fixed one, which is told nothing of it; the two
/// count together against the controller's ports.
#[test]
fn a_removable_usb_stick_is_told_removable_on_the_same_ports() {
    let machine = Machine {
        disks: vec![
            disk("/run/m/fixed.raw", Bus::Usb),
            disk("/run/m/stick.raw", Bus::UsbRemovable),
        ],
        ..bare()
    };
    let slots = machine.slots().expect("placed");
    assert_eq!(slots.disks, [Place::Usb(1), Place::Usb(2)]);
    let told = told(&machine);
    // Each stick's device, as QEMU is told it: the words up to the next
    // space.
    let device = |drive: &str| -> String {
        let start = format!("-device usb-storage,drive={drive},");
        told.split(" -device ")
            .map(|part| format!("-device {part}"))
            .find(|part| part.starts_with(&start))
            .and_then(|part| part.split(' ').nth(1).map(str::to_owned))
            .unwrap_or_else(|| panic!("{drive} untold: {told}"))
    };
    let fixed = device("disk0");
    assert!(fixed.contains(",port=1"), "{fixed}");
    assert!(!fixed.contains("removable"), "{fixed}");
    let stick = device("disk1");
    assert!(stick.contains(",port=2"), "{stick}");
    assert!(
        stick.ends_with(",removable=on") || stick.contains(",removable=on,"),
        "{stick}"
    );
    let full = Machine {
        disks: (0..=USB_PORTS)
            .map(|n| {
                disk(
                    "/run/m/stick",
                    if n % 2 == 0 {
                        Bus::Usb
                    } else {
                        Bus::UsbRemovable
                    },
                )
            })
            .collect(),
        ..bare()
    };
    assert!(
        matches!(full.slots(), Err(Error::UsbPorts { .. })),
        "more sticks than ports"
    );
}

#[test]
fn a_usb_stick_is_on_a_port_of_the_xhci_controller_told_before_it_in_the_last_slot_free() {
    let machine = Machine {
        disks: vec![
            Disk {
                boot_order: Some(0),
                serial: Some(serial("ATOMOS-USB-1")),
                ..disk("/run/m/stick.qcow2", Bus::Usb)
            },
            disk("/run/m/disk.raw", Bus::Virtio),
            disk("/run/m/second", Bus::Usb),
        ],
        ports: vec![Port {
            name: TESTD_PORT.to_owned(),
            end: End::Socket(PathBuf::from("/run/m/port.sock")),
        }],
        ..bare()
    };
    let slots = machine.slots().expect("placed");
    assert_eq!(
        slots.disks,
        [Place::Usb(1), Place::Virtio(FIRST_SLOT), Place::Usb(2)]
    );
    // After the ports' controller, which keeps the slot it had.
    assert_eq!(
        (slots.ports, slots.usb),
        (Some(LAST_SLOT), Some(LAST_SLOT - 1))
    );
    assert_eq!(Place::Usb(1).slot(), None);
    let told = told(&machine);
    let controller = told.find("-device qemu-xhci,id=usb,addr=0x1d ");
    let first = told.find(
        "-drive if=none,id=disk0,format=raw,node-name=disk0-format,file.node-name=disk0-file,\
         file.driver=file,\
         file.filename=/run/m/stick.qcow2 -device usb-storage,drive=disk0,bus=usb.0,\
         port=1,serial=ATOMOS-USB-1,bootindex=0 ",
    );
    // Both told, the controller first: `None` is less than any place.
    assert!(
        controller.is_some() && controller < first,
        "a stick before its controller, or either untold: {told}"
    );
    assert!(
        told.contains("-device usb-storage,drive=disk2,bus=usb.0,port=2 "),
        "{told}"
    );
    assert_eq!(
        Machine {
            disks: (0..=USB_PORTS)
                .map(|_| disk("/run/m/stick", Bus::Usb))
                .collect(),
            ..bare()
        }
        .slots(),
        Err(Error::UsbPorts { disks: 5 })
    );
    assert_eq!(
        Error::UsbPorts { disks: 5 }.to_string(),
        "the machine has 5 USB sticks, and its xHCI controller has 4 ports"
    );
    assert_eq!(Device::Usb.to_string(), "its USB controller");
}

#[test]
fn more_sata_disks_than_ports_an_nvme_disk_without_a_serial_and_large_sata_sectors_are_refused() {
    let machine = Machine {
        disks: (0..=SATA_PORTS)
            .map(|_| disk("/run/m/sata", Bus::Sata))
            .collect(),
        ..bare()
    };
    let refused = machine.arguments().expect_err("seven disks, six ports");
    assert_eq!(refused, Error::Ports { disks: 7 });
    assert_eq!(
        refused.to_string(),
        "the machine has 7 SATA disks, and its chipset has 6 ports"
    );
    let machine = Machine {
        disks: vec![disk("/run/m/nvme", Bus::Nvme)],
        ..bare()
    };
    let refused = machine.arguments().expect_err("no serial");
    assert_eq!(refused, Error::Unnumbered { disk: 0 });
    assert_eq!(
        refused.to_string(),
        "disk 0 is an NVMe disk without a serial, and every NVMe disk has one"
    );
    let machine = Machine {
        disks: vec![
            disk("/run/m/sata", Bus::Sata),
            Disk {
                block: 4096,
                ..disk("/run/m/sata", Bus::Sata)
            },
        ],
        ..bare()
    };
    let refused = machine.arguments().expect_err("IDE answers in 512");
    assert_eq!(
        refused,
        Error::LargeSectors {
            disk: 1,
            block: 4096
        }
    );
    let directory = Machine {
        disks: vec![Disk {
            format: Format::Directory,
            block: 4096,
            ..disk("/run/m/esp", Bus::Virtio)
        }],
        ..bare()
    };
    let served = directory.arguments().expect_err("vvfat's FAT is of 512");
    assert_eq!(
        served,
        Error::DirectorySectors {
            disk: 0,
            block: 4096
        }
    );
    assert_eq!(
        served.to_string(),
        "disk 0 is a directory of 4096-byte sectors, and QEMU serves a directory as a FAT of \
         512-byte sectors"
    );
    assert_eq!(
        refused.to_string(),
        "disk 1 is a SATA disk of 4096-byte sectors, and QEMU's SATA disks answer in 512: put \
         it on virtio or NVMe"
    );
    // A block QEMU takes for no disk: told nothing, rather than a machine
    // QEMU refuses to start or one answering in what nobody asked for.
    for block in [0, 1000, 256, 64 << 10] {
        let odd = Machine {
            disks: vec![Disk {
                block,
                ..disk("/run/m/odd.raw", Bus::Virtio)
            }],
            ..bare()
        };
        let refused = odd.arguments().expect_err("no block QEMU takes");
        assert_eq!(refused, Error::Block { disk: 0, block });
        assert_eq!(
            refused.to_string(),
            format!(
                "disk 0 answers in blocks of {block} bytes, and QEMU takes a power of two \
                 from 512 to 32768"
            )
        );
    }
    // Every block it takes is told as it is: 32 KiB the largest.
    let largest = Machine {
        disks: vec![Disk {
            block: 32 << 10,
            ..disk("/run/m/large.raw", Bus::Virtio)
        }],
        ..bare()
    };
    assert!(
        largest
            .arguments()
            .expect("taken")
            .join(" ")
            .contains("logical_block_size=32768,physical_block_size=32768")
    );
}

#[test]
fn a_physical_block_above_the_logical_is_told_and_one_qemu_takes_for_no_disk_refused() {
    // A physical block larger than the logical one, as a disk of
    // 512-byte sectors and 8 KiB pages says it; one not larger is the
    // logical block; one QEMU takes for no disk refused.
    let paged = Machine {
        disks: vec![Disk {
            physical: 8 << 10,
            ..disk("/run/m/paged.raw", Bus::Virtio)
        }],
        ..bare()
    };
    assert!(
        paged
            .arguments()
            .expect("taken")
            .join(" ")
            .contains(",logical_block_size=512,physical_block_size=8192")
    );
    let below = Machine {
        disks: vec![Disk {
            block: 4096,
            ..disk("/run/m/below.raw", Bus::Virtio)
        }],
        ..bare()
    };
    assert!(
        below
            .arguments()
            .expect("taken")
            .join(" ")
            .contains(",logical_block_size=4096,physical_block_size=4096")
    );
    for physical in [3000, 64 << 10] {
        let odd = Machine {
            disks: vec![Disk {
                physical,
                ..disk("/run/m/odd.raw", Bus::Virtio)
            }],
            ..bare()
        };
        let refused = odd.arguments().expect_err("no physical block QEMU takes");
        assert_eq!(refused, Error::Physical { disk: 0, physical });
        assert_eq!(
            refused.to_string(),
            format!(
                "disk 0 says it writes blocks of {physical} bytes whole, and QEMU takes a \
                 power of two to 32768"
            )
        );
    }
}

/// A machine of each kind of path, `odd` that path.
fn with_the_path(odd: &Path) -> Vec<Machine> {
    let odd = odd.to_owned();
    vec![
        Machine {
            variables: odd.clone(),
            ..bare()
        },
        Machine {
            monitor: odd.clone(),
            ..bare()
        },
        Machine {
            tpm: Some(Tpm::named(&odd, "tpm").expect("a name")),
            ..bare()
        },
        Machine {
            identity: Identity::Bench { table: odd.clone() },
            ..bare()
        },
        Machine {
            serial: Serial::Logged { log: odd.clone() },
            ..bare()
        },
        Machine {
            harness_line: Some(Serial::Logged { log: odd.clone() }),
            ..bare()
        },
        Machine {
            serial: Serial::Socket {
                socket: odd.clone(),
                log: PathBuf::from("/run/m/serial.log"),
                listens: true,
            },
            ..bare()
        },
        Machine {
            serial: Serial::Socket {
                socket: PathBuf::from("/run/m/serial.sock"),
                log: odd.clone(),
                listens: true,
            },
            ..bare()
        },
        Machine {
            disks: vec![
                disk("/run/m/disk", Bus::Virtio),
                Disk {
                    file: odd.clone(),
                    ..disk("", Bus::Virtio)
                },
            ],
            ..bare()
        },
        Machine {
            disks: vec![Disk {
                file: odd.clone(),
                format: Format::Directory,
                ..disk("", Bus::Sata)
            }],
            ..bare()
        },
    ]
}

/// A machine with a device of each kind of path, `odd` that path.
fn with_a_device_on_the_path(odd: &Path) -> Vec<Machine> {
    let odd = odd.to_owned();
    vec![
        Machine {
            cards: vec![Card {
                network: Network::Stream {
                    socket: odd.clone(),
                    listens: true,
                },
                ..card("52:54:00:00:00:01", None)
            }],
            ..bare()
        },
        Machine {
            cards: vec![Card {
                network: Network::Datagram {
                    local: odd.clone(),
                    remote: PathBuf::from("/run/m/switch.sock"),
                },
                ..card("52:54:00:00:00:01", None)
            }],
            ..bare()
        },
        Machine {
            cards: vec![Card {
                network: Network::Datagram {
                    local: PathBuf::from("/run/m/card.sock"),
                    remote: odd.clone(),
                },
                ..card("52:54:00:00:00:01", None)
            }],
            ..bare()
        },
        Machine {
            cards: vec![Card {
                capture: Some(Capture {
                    file: odd.clone(),
                    length: 128,
                }),
                ..card("52:54:00:00:00:01", None)
            }],
            ..bare()
        },
        Machine {
            handed: vec![Handed {
                name: "claims".to_owned(),
                file: odd.clone(),
            }],
            ..bare()
        },
        Machine {
            credentials: vec![Credential::File(odd.clone())],
            ..bare()
        },
        Machine {
            ports: vec![Port {
                name: TESTD_PORT.to_owned(),
                end: End::Socket(odd.clone()),
            }],
            ..bare()
        },
        Machine {
            ports: vec![Port {
                name: JOURNAL_PORT.to_owned(),
                end: End::File(odd.clone()),
            }],
            ..bare()
        },
        Machine {
            traced: Some(Traced {
                events: vec![Event::VbeWrite],
                file: odd.clone(),
            }),
            ..bare()
        },
    ]
}

#[test]
fn a_path_that_is_no_utf_8_is_refused_wherever_it_is() {
    use std::os::unix::ffi::OsStrExt as _;
    let odd = PathBuf::from(std::ffi::OsStr::from_bytes(b"/run/m/\xff"));
    let refused = Error::NotUnicode { path: odd.clone() };
    let mut machines = with_the_path(&odd);
    machines.extend(with_a_device_on_the_path(&odd));
    // The path refused, or the TPM's socket in it.
    for machine in machines {
        assert!(
            matches!(
                machine.arguments(),
                Err(Error::NotUnicode { ref path }) if path.starts_with(&odd)
            ),
            "{machine:?}"
        );
    }
    assert_eq!(
        refused.to_string(),
        "/run/m/\u{fffd} is no UTF-8, and QEMU is told every path as text: a path told with \
         its bytes replaced would be another"
    );
}

#[test]
fn a_socket_outside_its_machine_s_directory_or_named_too_long_is_refused_wherever_it_is() {
    use crate::directory::Unaddressed;
    // Every socket a machine has, outside its directory, `/run/m`: the
    // serial line's, QMP's, the TPM's, a stream's and a datagram's two
    // ends, a port's.
    let elsewhere = PathBuf::from("/run/other/s.sock");
    let on = |network: Network| Machine {
        cards: vec![Card {
            network,
            ..card("52:54:00:00:00:01", None)
        }],
        ..bare()
    };
    let machines = [
        Machine {
            serial: Serial::Socket {
                socket: elsewhere.clone(),
                log: PathBuf::from("/run/m/serial.log"),
                listens: true,
            },
            ..bare()
        },
        Machine {
            monitor: elsewhere.clone(),
            ..bare()
        },
        on(Network::Stream {
            socket: elsewhere.clone(),
            listens: false,
        }),
        on(Network::Datagram {
            local: elsewhere.clone(),
            remote: PathBuf::from("/run/m/switch.sock"),
        }),
        on(Network::Datagram {
            local: PathBuf::from("/run/m/card.sock"),
            remote: elsewhere.clone(),
        }),
        Machine {
            ports: vec![Port {
                name: TESTD_PORT.to_owned(),
                end: End::Socket(elsewhere.clone()),
            }],
            ..bare()
        },
    ];
    let outside = |socket: PathBuf| {
        Err(Error::Socket(Unaddressed::Outside {
            socket,
            directory: PathBuf::from("/run/m"),
        }))
    };
    for machine in &machines {
        assert_eq!(
            machine.arguments(),
            outside(elsewhere.clone()),
            "{machine:?}"
        );
    }
    let tpm_elsewhere = Machine {
        tpm: Some(Tpm::named(Path::new("/run/other"), "tpm").expect("a name")),
        ..bare()
    };
    assert_eq!(
        tpm_elsewhere.arguments(),
        outside(PathBuf::from("/run/other/tpm.sock"))
    );
    // A name longer than an address holds, below the directory.
    let long = PathBuf::from("/run/m").join("n".repeat(108));
    let refused = Machine {
        monitor: long.clone(),
        ..bare()
    }
    .arguments()
    .expect_err("too long a name");
    assert_eq!(
        refused,
        Error::Socket(Unaddressed::Long {
            socket: long,
            address: PathBuf::from("n".repeat(108)),
            length: 108,
        })
    );
    assert!(
        refused
            .to_string()
            .ends_with("108 bytes, and a socket's address holds 107"),
        "{}",
        atomos_error::said(&refused)
    );
    // Every other path where it lies: no socket.
    let anywhere = Machine {
        variables: PathBuf::from("/elsewhere/vars.fd"),
        serial: Serial::Logged {
            log: PathBuf::from("/elsewhere/serial.log"),
        },
        ..bare()
    };
    assert!(anywhere.arguments().is_ok());
}

#[test]
fn memory_is_counted_in_mebibytes() {
    assert_eq!(super::mebibytes(2048).get(), 2048);
}

#[test]
#[should_panic(expected = "a machine has memory")]
fn a_machine_of_no_memory_is_none_at_all() {
    let _ = super::mebibytes(0);
}

#[test]
fn a_bench_s_bios_table_says_atomos_and_not_virtual_machine() {
    let table = bench_table();
    // Its header: type 0, as long as 2.4's, handle 0.
    assert_eq!(&table[..4], [0, 0x18, 0, 0]);
    assert_eq!(table.len(), 0x18 + 25);
    // The second extension byte: UEFI's bit alone, not bit 4, "virtual
    // machine".
    assert_eq!(table[0x13], 0x08);
    assert!(table.ends_with(b"atomos\x00bench\x0001/01/2026\x00\x00"));
}

#[test]
fn a_path_has_each_comma_written_twice() {
    assert_eq!(
        quoted(Path::new("/run/a,b,,c")).expect("UTF-8"),
        "/run/a,,b,,,,c"
    );
    assert_eq!(
        quoted(Path::new("/run/plain")).expect("UTF-8"),
        "/run/plain"
    );
}

/// An option's value as QEMU reads it: split at each comma not written
/// twice, each part with its doubled commas made one, and each part a
/// key and a value at its first `=` -- or, the first part of an option
/// with no `=` in it, the value of the key the option implies (its
/// type, its driver), and any later part with none a flag.
fn read(value: &str) -> Vec<(Option<String>, String)> {
    let mut parts = vec![String::new()];
    let mut characters = value.chars().peekable();
    while let Some(character) = characters.next() {
        if character == ',' {
            if characters.next_if_eq(&',').is_some() {
                parts.last_mut().expect("one").push(',');
            } else {
                parts.push(String::new());
            }
        } else {
            parts.last_mut().expect("one").push(character);
        }
    }
    parts
        .into_iter()
        .map(|part| match part.split_once('=') {
            Some((key, value)) => (Some(key.to_owned()), value.to_owned()),
            None => (None, part),
        })
        .collect()
}

/// A machine of every kind of device, as `choices` picks.
fn chosen(
    directory: &str,
    (bound, unbound): (Vec<u8>, usize),
    buses: &[u8],
    (ports, bench, screen): (usize, bool, bool),
) -> Machine {
    let at = PathBuf::from(directory);
    // The sockets of the machine's own in a directory below its own,
    // whose name QEMU reads as a path would be read.
    let named = at.join("by,name =:");
    let mut cards: Vec<Card> = bound
        .iter()
        .map(|slot| Card {
            network: Network::Datagram {
                local: named.join("card.sock"),
                remote: named.join("switch.sock"),
            },
            capture: Some(Capture {
                file: at.join("card.pcap"),
                length: 128,
            }),
            ..card("52:54:00:00:00:01", Some(*slot))
        })
        .collect();
    cards.extend((0..unbound).map(|_| Card {
        network: Network::Stream {
            socket: named.join("wire.sock"),
            listens: false,
        },
        ..card("52:54:00:00:00:02", None)
    }));
    Machine {
        directory: at.clone(),
        identity: if bench {
            Identity::Bench {
                table: at.join("bios.smbios"),
            }
        } else {
            Identity::Virtual
        },
        variables: at.join("vars.fd"),
        tpm: Some(Tpm::named(&at, "tpm").expect("a name")),
        serial: Serial::Socket {
            socket: named.join("serial.sock"),
            log: at.join("serial.log"),
            listens: bench,
        },
        monitor: named.join("qmp.sock"),
        disks: buses
            .iter()
            .map(|bus| Disk {
                file: at.join("disk"),
                format: if bus % 4 == 3 {
                    Format::Directory
                } else {
                    Format::Raw
                },
                serial: Some(serial("ATOMOS-1")),
                ..disk(
                    "",
                    match bus % 5 {
                        0 => Bus::Virtio,
                        1 => Bus::Sata,
                        2 => Bus::Usb,
                        3 => Bus::Nvme,
                        _ => Bus::Bridged,
                    },
                )
            })
            .collect(),
        cards,
        handed: vec![Handed {
            name: "claims".to_owned(),
            file: at.join("claims"),
        }],
        credentials: vec![Credential::File(at.join("credential"))],
        ports: (0..ports)
            .map(|_| Port {
                name: TESTD_PORT.to_owned(),
                end: End::Socket(named.join("port.sock")),
            })
            .collect(),
        display: if screen {
            Display::OF_A_MACHINE
        } else {
            Display::None
        },
        ..bare()
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn slots_never_collide_and_a_bound_device_is_never_displaced(
        bound in proptest::collection::btree_set(FIRST_SLOT..=LAST_SLOT, 0..8),
        unbound in 0_usize..24,
        buses in proptest::collection::vec(any::<u8>(), 0..8),
        extras in (0_usize..3, any::<bool>(), any::<bool>()),
    ) {
        let bound: Vec<u8> = bound.into_iter().collect();
        let machine = chosen("/run/m", (bound.clone(), unbound), &buses, extras);
        let Ok(slots) = machine.slots() else {
            // Refused only where the devices outnumber the slots, or the
            // SATA disks or USB sticks their ports.
            let on = |bus| machine.disks.iter().filter(|disk| disk.bus == bus).count();
            let (sata, usb) = (on(Bus::Sata), on(Bus::Usb));
            let devices = machine.cards.len()
                + machine.disks.len() - sata - usb
                + usize::from(usb > 0)
                + usize::from(!machine.ports.is_empty())
                + usize::from(matches!(machine.identity, Identity::Bench { .. }));
            prop_assert!(
                sata > SATA_PORTS
                    || usb > USB_PORTS
                    || devices > usize::from(LAST_SLOT - FIRST_SLOT + 1),
                "{devices} devices, {sata} SATA disks, {usb} USB sticks"
            );
            return Ok(());
        };
        let mut used: Vec<u8> = slots.cards.clone();
        used.extend(slots.disks.iter().filter_map(|place| place.slot()));
        used.extend(slots.ports);
        used.extend(slots.watchdog);
        used.extend(slots.usb);
        for slot in &used {
            prop_assert!((FIRST_SLOT..=LAST_SLOT).contains(slot), "{slot:#04x}");
        }
        let count = used.len();
        used.sort_unstable();
        used.dedup();
        prop_assert_eq!(used.len(), count, "a slot used twice");
        for (index, slot) in bound.iter().enumerate() {
            prop_assert_eq!(slots.cards[index], *slot);
        }
        // Each disk on the device of its bus.
        for (disk, place) in machine.disks.iter().zip(&slots.disks) {
            prop_assert!(matches!(
                (disk.bus, place),
                (Bus::Virtio, Place::Virtio(_)) | (Bus::Nvme, Place::Nvme(_))
                    | (Bus::Sata, Place::Sata(_)) | (Bus::Usb, Place::Usb(_))
                    | (Bus::Bridged, Place::Bridged(_))
            ));
        }
        let sticks: Vec<u8> = slots.disks.iter().filter_map(|place| match place {
            Place::Usb(port) => Some(*port),
            Place::Virtio(_) | Place::Nvme(_) | Place::Sata(_) | Place::Scsi(_) | Place::Bridged(_) => None,
        }).collect();
        let counted: Vec<u8> = (1..).take(sticks.len()).collect();
        prop_assert_eq!(&sticks, &counted);
        prop_assert_eq!(slots.usb.is_some(), !sticks.is_empty());
        let mut ports: Vec<u8> = slots.disks.iter().filter_map(|place| match place {
            Place::Sata(port) => Some(*port),
            Place::Virtio(_) | Place::Nvme(_) | Place::Usb(_) | Place::Scsi(_) | Place::Bridged(_) => None,
        }).collect();
        let sata = ports.len();
        ports.dedup();
        prop_assert_eq!(ports.len(), sata, "a port used twice");
        prop_assert!(ports.iter().all(|port| usize::from(*port) < SATA_PORTS));
        prop_assert_eq!(slots.display.is_some(), machine.display != Display::None);
        // A card more moves no disk, and a disk bound where it was put
        // stays there with every other device: the hardware a machine
        // keeps is placed again as it was.
        let mut more = machine.clone();
        more.cards.push(card("52:54:00:00:00:03", None));
        if let Ok(again) = more.slots() {
            prop_assert_eq!(&again.disks, &slots.disks);
        }
        let mut kept = machine.clone();
        for (disk, place) in kept.disks.iter_mut().zip(&slots.disks) {
            disk.slot = place.slot();
        }
        for (card, slot) in kept.cards.iter_mut().zip(&slots.cards) {
            card.slot = Some(*slot);
        }
        prop_assert_eq!(kept.slots(), Ok(slots));
    }

    #[test]
    fn every_path_is_the_whole_value_of_a_key_of_its_own(
        directory in "/[a-z,]{1,12}(/[a-z ,=:]{1,8}){0,2}",
        buses in proptest::collection::vec(any::<u8>(), 1..4),
        extras in (0_usize..2, any::<bool>(), any::<bool>()),
    ) {
        let machine = chosen(&directory, (vec![0x10], 1), &buses, extras);
        let told = machine.arguments().expect("told");
        // Every option's parts, as QEMU reads them.
        let parts: Vec<(Option<String>, String)> =
            told.iter().flat_map(|argument| read(argument)).collect();
        let directory = Path::new(&directory);
        let name = |socket: &Path| {
            crate::directory::name_in(directory, socket)
                .expect("below the directory")
                .to_owned()
        };
        for path in [
            machine.variables.clone(),
            name(&machine.monitor),
            name(&machine.tpm.as_ref().expect("a TPM").socket()),
            machine.disks[0].file.clone(),
            machine.handed[0].file.clone(),
        ] {
            let path = path.display().to_string();
            prop_assert!(
                parts.iter().any(|(key, value)| key.is_some() && *value == path),
                "{} is no value of a key of its own in {:?}",
                path,
                told
            );
        }
        // Every part of an option is a key and its value, but for its
        // first, which may be its type: never a part a comma of a path
        // made, nor a key an `=` of one did, nor a path where a key or a
        // type is read.
        for argument in told.iter().filter(|argument| argument.contains('/')) {
            for (position, (key, value)) in read(argument).iter().enumerate() {
                match key {
                    Some(key) => prop_assert!(
                        !key.contains(['/', ' ', ':']),
                        "{} is no key QEMU knows, in {}", key, argument
                    ),
                    None => prop_assert!(
                        position == 0 && !value.contains('/'),
                        "{} is no key's, in {}", value, argument
                    ),
                }
            }
        }
    }
}

/// Verifies: M19.67. Technique: example. Oracle: specification.
#[test]
fn a_scsi_disk_is_qemu_s_scsi_hd_on_a_virtio_scsi_controller_of_its_own() {
    // A SCSI disk with its world-wide name and serial, and one with
    // neither: each `scsi-hd` on its own controller in a slot, its
    // world-wide name page 0x83's NAA designator (QEMU's `wwn`). Oracle:
    // QEMU's documented `scsi-hd` and `virtio-scsi-pci` properties.
    let machine = Machine {
        disks: vec![
            Disk {
                serial: Some(serial("SP-S1")),
                ..disk(
                    "/run/m/scsi.raw",
                    Bus::Scsi {
                        wwn: Some(0x5000_c500_15ea_71ac),
                    },
                )
            },
            disk("/run/m/plain.raw", Bus::Scsi { wwn: None }),
        ],
        ..bare()
    };
    assert_eq!(
        machine.slots().expect("placed").disks,
        [Place::Scsi(FIRST_SLOT), Place::Scsi(FIRST_SLOT + 1)]
    );
    let told = told(&machine);
    for expected in [
        format!(
            "-drive if=none,id=disk0,format=raw,node-name=disk0-format,file.node-name=disk0-file,\
             file.driver=file,file.filename=/run/m/scsi.raw \
             -device virtio-scsi-pci,id=scsi0,addr={FIRST_SLOT:#04x} -device \
             scsi-hd,drive=disk0,bus=scsi0.0,wwn=0x5000c50015ea71ac,serial=SP-S1"
        ),
        format!(
            "-drive if=none,id=disk1,format=raw,node-name=disk1-format,file.node-name=disk1-file,\
             file.driver=file,file.filename=/run/m/plain.raw \
             -device virtio-scsi-pci,id=scsi1,addr={:#04x} -device \
             scsi-hd,drive=disk1,bus=scsi1.0",
            FIRST_SLOT + 1
        ),
    ] {
        assert!(told.contains(&expected), "{expected}\n{told}");
    }
    assert_eq!(Place::Scsi(FIRST_SLOT).slot(), Some(FIRST_SLOT));
}

#[test]
fn a_bridged_disk_is_virtio_behind_a_root_port_of_its_own_in_its_slot() {
    // Oracle: QEMU 10.0's `pcie-root-port` (its `chassis`, its `addr`) and
    // a device on its bus by the port's `id`, as its PCI Express guide
    // writes them.
    let machine = Machine {
        disks: vec![
            disk("/run/m/started.raw", Bus::Bridged),
            Disk {
                slot: Some(0x10),
                ..disk("/run/m/beside.raw", Bus::Bridged)
            },
        ],
        ..bare()
    };
    assert_eq!(
        machine.slots().expect("placed").disks,
        [Place::Bridged(FIRST_SLOT), Place::Bridged(0x10)]
    );
    assert_eq!(Place::Bridged(0x10).slot(), Some(0x10));
    let told = told(&machine);
    for expected in [
        format!(
            "-drive if=none,id=disk0,format=raw,node-name=disk0-format,file.node-name=disk0-file,\
             file.driver=file,file.filename=/run/m/started.raw \
             -device pcie-root-port,id=port0,chassis={FIRST_SLOT},addr={FIRST_SLOT:#04x} -device \
             virtio-blk-pci,drive=disk0,bus=port0"
        ),
        "-drive if=none,id=disk1,format=raw,node-name=disk1-format,file.node-name=disk1-file,\
         file.driver=file,file.filename=/run/m/beside.raw \
         -device pcie-root-port,id=port1,chassis=16,addr=0x10 -device \
         virtio-blk-pci,drive=disk1,bus=port1"
            .to_owned(),
    ] {
        assert!(told.contains(&expected), "{told}");
    }
}

#[test]
fn an_intel_iommu_comes_before_every_pci_device_with_its_interrupts_remapped() {
    // Oracle: QEMU 10.0's `intel-iommu` and its `intremap`, which under
    // KVM takes `kernel-irqchip=split` (its VT-d documentation); made
    // before the devices, which QEMU gives their address space as it makes
    // them. None where a machine has none.
    let without = Machine {
        disks: vec![disk("/run/m/started.raw", Bus::Bridged)],
        ..bare()
    };
    let plain = told(&without);
    assert!(plain.contains("-machine q35,smm=on -global"), "{plain}");
    assert!(!plain.contains("iommu"), "{plain}");
    let with = Machine {
        iommu: Iommu::Intel,
        ..without
    };
    let told = told(&with);
    assert!(
        told.contains("-machine q35,smm=on,kernel-irqchip=split -global"),
        "{told}"
    );
    let iommu = told
        .find("-device intel-iommu,intremap=on")
        .expect("an IOMMU");
    let first = told.find("-device pcie-root-port").expect("a port");
    assert!(iommu < first, "{told}");
    assert!(told.find("-sandbox").expect("a sandbox") < iommu, "{told}");
}

#[test]
fn every_event_asked_for_is_traced_into_one_file() {
    // Oracle: QEMU 10.0's `-trace` once an event, and one `-D` for its
    // messages, as its manual names them.
    let machine = Machine {
        traced: Some(Traced {
            events: vec![Event::ConfigWrite, Event::VbeWrite],
            file: PathBuf::from("/run/m/events.log"),
        }),
        ..bare()
    };
    assert!(told(&machine).ends_with(
        "-trace pci_cfg_write -trace vga_vbe_write -D /run/m/events.log -msg timestamp=on"
    ));
}
