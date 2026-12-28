// SPDX-License-Identifier: Apache-2.0

//! A machine of a run described as QEMU is told it: the one description
//! ([`atomos_qemu::machine::Machine`]) [`super::qemu`] starts each machine
//! by -- its disks in its firmware's order, its cards, its serial line and
//! its daemon's and clock's ports, its credentials and what a reboot does.
//! Nothing here starts a program: what QEMU is told is
//! [`atomos_qemu::machine`]'s to say, and starting it [`super::qemu`]'s.

use std::path::Path;

use atomos_qemu::machine::{
    self, BLOCK, Bus, CLOCK_PORT, Credential, Disk, Format, Handed, Identity, Port, Processor,
    Reboot, Serial, Sound, Start, TESTD_PORT, Written,
};
use atomos_qemu::tpm::Tpm;

use super::qemu::{Machine, Opened};

/// The serial number of the `NVMe` disk a machine's floor asks for
/// ([`Beside::nvme`]), which QEMU needs of every `NVMe` disk: a name of
/// the test's own, which no machine's settings name a disk of its own by,
/// and each machine is given one such disk at most.
const NVME_SERIAL: &str = "atomos-test-nvme";

impl Machine<'_> {
    /// What it is, started in `directory`, its files in `at`, on the
    /// `variables` and the `tpm` it was readied with: started from its one
    /// disk, never written, first in its firmware's order, the disks the
    /// test stands in for its mounts after it, and the `NVMe` disk its floor
    /// asks for after them; its cards; a reboot it asks
    /// for ending QEMU (a disturbance starts it again in place); its serial
    /// line a socket as well where its passphrase is typed at it.
    pub(super) fn described(
        &self,
        directory: &Path,
        at: &Path,
        variables: &Path,
        tpm: &Tpm,
    ) -> machine::Machine {
        let file = |kind: &str| at.join(format!("{}.{kind}", self.name));
        let log = file("serial.log");
        let mut credentials: Vec<Credential> = Vec::new();
        if let Some(Opened::Credential(file) | Opened::Staged(file)) = self.vault {
            credentials.push(Credential::File(file.to_owned()));
        }
        credentials.extend(self.credentials.iter().cloned().map(Credential::File));
        let disk = |file: &Path, format, written, boot_order| Disk {
            file: file.to_owned(),
            format,
            bus: Bus::Virtio,
            slot: None,
            serial: None,
            written,
            boot_order,
            block: BLOCK,
        };
        let mut disks = vec![Disk {
            block: self.sector.block(),
            ..disk(self.disk, Format::Qcow2, Written::Discarded, Some(0))
        }];
        disks.extend(
            self.beside
                .stood_in
                .iter()
                .map(|stood_in| disk(stood_in, Format::Raw, Written::Kept, None)),
        );
        disks.extend(self.beside.nvme.iter().map(|nvme| Disk {
            bus: Bus::Nvme,
            // The one number it is ever given, which reads as one: without
            // it, [`machine::Machine::slots`] refuses the machine, naming
            // the disk, so no machine starts without it.
            serial: NVME_SERIAL.parse().ok(),
            ..disk(nvme, Format::Raw, Written::Kept, None)
        }));
        machine::Machine {
            accelerator: self.clock.accelerator(),
            processor: Processor::Newest,
            withheld: Vec::new(),
            processors: self.processors,
            memory: self.memory,
            identity: Identity::Virtual,
            // Until the start after the stand-in for atomos Setup's, where
            // the test stands in for it: then as every other machine's.
            reboot: if matches!(self.vault, Some(Opened::Staged(_))) {
                Reboot::Restarts
            } else {
                Reboot::Ends
            },
            start: Start::Running,
            clock: None,
            directory: directory.to_owned(),
            variables: variables.to_owned(),
            tpm: Some(tpm.clone()),
            serial: match self.vault {
                Some(Opened::Typed(_)) => Serial::Socket {
                    socket: file("serial.sock"),
                    log,
                    listens: true,
                },
                Some(Opened::Credential(_) | Opened::Staged(_)) | None => Serial::Logged { log },
            },
            // Its hypervisor, which a disturbance asks (Q-187): its cables,
            // its reset button, what a reboot does.
            monitor: self.monitor_in(at),
            disks,
            cards: self.cards.clone(),
            handed: self
                .handed
                .iter()
                .map(|(name, file)| Handed {
                    name: (*name).to_owned(),
                    file: file.clone(),
                })
                .collect(),
            credentials,
            ports: [
                (self.lines.asked, TESTD_PORT, "asked.sock"),
                (self.lines.timekeeping.is_some(), CLOCK_PORT, "clock.sock"),
            ]
            .into_iter()
            .filter(|(wanted, _, _)| *wanted)
            .map(|(_, name, socket)| Port {
                name: name.to_owned(),
                socket: file(socket),
            })
            .collect(),
            display: self.display,
            // Its GPU's one monitor as QEMU makes it up: a configuration
            // says nothing of a monitor's size.
            monitors: None,
            vbe_writes: None,
            measurement: None,
            sound: Sound::None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU32;
    use std::path::{Path, PathBuf};

    use atomos_qemu::machine::{
        Accelerator, BLOCK, Bus, Capture, Disk, Display, Format, Handed, Identity, Place, Port,
        Processor, Reboot, Serial, Sound, Start, Written, mebibytes,
    };
    use atomos_qemu::tpm::Tpm;

    use super::super::qemu::tests::{FIRMWARE, card, gateway};
    use super::super::qemu::{Beside, Lines, Machine};

    #[test]
    fn a_machine_is_described_with_the_display_it_is_given() {
        // Technique: equivalence partitioning. Oracle: the harness's
        // machine, whose VGA card sits in its display's slot (atomos-qemu).
        let tpm = Tpm::named(Path::new("/run"), "gw.tpm").expect("a name");
        for display in [Display::None, Display::Vga] {
            let machine = Machine {
                display,
                ..gateway(&FIRMWARE)
            };
            let described = machine.described(
                Path::new("/run"),
                Path::new("/run"),
                Path::new("/run/gw.vars.fd"),
                &tpm,
            );
            assert_eq!(described.display, display);
            assert_eq!(
                described.slots().expect("placed").display.is_some(),
                display == Display::Vga
            );
        }
    }

    /// Verifies: REQ-PLANE-20. Technique: partition. Oracle: specification.
    #[test]
    fn the_nvme_disk_a_floor_asks_for_is_numbered_and_after_every_other_disk_and_bound_card() {
        // Q-513: the Management Plane's machine boots with an NVMe disk of
        // its own, which QEMU gives none without a serial; in the first slot
        // free after the other disks, so that neither they nor a card bound
        // to a slot moves -- here the one after the stand-in's.
        let machine = Machine {
            cards: vec![
                card("52:54:00:00:30:01", None, "/run/wire0.sock"),
                card("52:54:00:a0:00:00", Some(0x04), "/run/wire1.sock"),
            ],
            beside: Beside {
                stood_in: vec![PathBuf::from("/run/standin0.raw")],
                nvme: Some(PathBuf::from("/run/gw.nvme.raw")),
            },
            ..gateway(&FIRMWARE)
        };
        let tpm = Tpm::named(Path::new("/run"), "gw.tpm").expect("a name");
        let described = machine.described(
            Path::new("/run"),
            Path::new("/run"),
            Path::new("/run/gw.vars.fd"),
            &tpm,
        );
        assert_eq!(
            described.disks.last(),
            Some(&Disk {
                file: PathBuf::from("/run/gw.nvme.raw"),
                format: Format::Raw,
                bus: Bus::Nvme,
                slot: None,
                serial: Some(super::NVME_SERIAL.parse().expect("a serial number")),
                written: Written::Kept,
                boot_order: None,
                block: BLOCK,
            })
        );
        let slots = described.slots().expect("placed");
        assert_eq!(
            slots.disks,
            [Place::Virtio(0x02), Place::Virtio(0x03), Place::Nvme(0x05)]
        );
        assert_eq!(slots.cards, [0x06, 0x04]);
        let told = described.arguments().expect("told").join(" ");
        assert!(
            told.contains("nvme,drive=disk2,addr=0x05,serial=atomos-test-nvme"),
            "{told}"
        );
        // Without a floor's disk, nothing but the machine's own.
        let plain = gateway(&FIRMWARE).described(
            Path::new("/run"),
            Path::new("/run"),
            Path::new("/run/gw.vars.fd"),
            &tpm,
        );
        assert!(plain.disks.iter().all(|disk| disk.bus == Bus::Virtio));
    }

    #[test]
    fn a_disk_laid_out_in_4096_byte_sectors_is_presented_in_them_and_a_stand_in_in_512() {
        // Decision 0133: the firmware finds the table where the disk's own
        // sectors put it; a disk stood in for a mount is QEMU's usual.
        let machine = Machine {
            sector: atomos_image::sector::Size::Bytes4096,
            beside: Beside {
                stood_in: vec![PathBuf::from("/run/standin0.raw")],
                nvme: None,
            },
            ..gateway(&FIRMWARE)
        };
        let tpm = Tpm::named(Path::new("/run"), "gw.tpm").expect("a name");
        let described = machine.described(
            Path::new("/run"),
            Path::new("/run"),
            Path::new("/run/gw.vars.fd"),
            &tpm,
        );
        let blocks: Vec<u32> = described.disks.iter().map(|disk| disk.block).collect();
        assert_eq!(blocks, [4096, BLOCK]);
    }

    #[test]
    fn a_machine_starts_from_its_one_disk_never_written_and_ends_at_its_reboot() {
        let mut capturing = card("52:54:00:00:30:01", None, "/run/wire0.sock");
        capturing.capture = Some(Capture {
            file: PathBuf::from("/run/card0.pcap"),
            length: atomos_config::expectations::traffic::KEPT,
        });
        let machine = Machine {
            cards: vec![
                capturing,
                card("52:54:00:a0:00:00", Some(0x10), "/run/wire1.sock"),
            ],
            handed: vec![("claims", PathBuf::from("/run/claims"))],
            beside: Beside {
                stood_in: vec![PathBuf::from("/run/standin0.raw")],
                nvme: None,
            },
            lines: Lines {
                asked: true,
                timekeeping: None,
            },
            ..gateway(&FIRMWARE)
        };
        let tpm = Tpm::named(Path::new("/run"), "gw.tpm").expect("a name");
        let described = machine.described(
            Path::new("/run"),
            Path::new("/run"),
            Path::new("/run/gw.vars.fd"),
            &tpm,
        );
        assert_eq!(
            described,
            atomos_qemu::machine::Machine {
                accelerator: Accelerator::Kvm,
                // The newest processor KVM gives, the host's.
                processor: Processor::Newest,
                withheld: Vec::new(),
                processors: NonZeroU32::MIN,
                memory: mebibytes(1536),
                identity: Identity::Virtual,
                // A disturbance asks for a reboot in place where it wants one.
                reboot: Reboot::Ends,
                start: Start::Running,
                // Its clock the host's, in UTC: `atomos test` sets none.
                clock: None,
                // Started in the run's directory, which its sockets are
                // named in.
                directory: PathBuf::from("/run"),
                variables: PathBuf::from("/run/gw.vars.fd"),
                // With its TPM (decision 0063), as the harness's.
                tpm: Some(tpm),
                serial: Serial::Logged {
                    log: PathBuf::from("/run/gw.serial.log")
                },
                monitor: PathBuf::from("/run/gw.qmp.sock"),
                disks: vec![
                    // Its one disk, never written, and first in the
                    // firmware's order: no disk stood in for a mount is
                    // tried before it.
                    Disk {
                        file: PathBuf::from("/run/gw,1.disk.qcow2"),
                        format: Format::Qcow2,
                        bus: Bus::Virtio,
                        slot: None,
                        serial: None,
                        written: Written::Discarded,
                        boot_order: Some(0),
                        block: BLOCK,
                    },
                    // The disk standing for a file system it mounts by its
                    // label, written.
                    Disk {
                        file: PathBuf::from("/run/standin0.raw"),
                        format: Format::Raw,
                        bus: Bus::Virtio,
                        slot: None,
                        serial: None,
                        written: Written::Kept,
                        boot_order: None,
                        block: BLOCK,
                    },
                ],
                cards: machine.cards.clone(),
                handed: vec![Handed {
                    name: "claims".to_owned(),
                    file: PathBuf::from("/run/claims")
                }],
                credentials: Vec::new(),
                // A line to its daemon.
                ports: vec![Port {
                    name: "de.ts13.atomos.testd".to_owned(),
                    socket: PathBuf::from("/run/gw.asked.sock")
                }],
                display: Display::None,
                monitors: None,
                vbe_writes: None,
                measurement: None,
                sound: Sound::None,
            }
        );
        // Its disk in the first slot, the stand-in after it, the bound card
        // in its slot, the other card after the disks, and the line where no
        // disk or card goes.
        let slots = described.slots().expect("placed");
        assert_eq!(slots.disks, [Place::Virtio(0x02), Place::Virtio(0x03)]);
        assert_eq!(slots.cards, [0x04, 0x10]);
        assert_eq!(slots.ports, Some(0x1e));
        // Every frame of the card the run looks through kept, a datagram of
        // 576 bytes whole behind Ethernet's header and a VLAN's tag (RFC
        // 2131's least a DHCP client takes, every option of it).
        assert_eq!(
            described.cards[0].capture,
            Some(Capture {
                file: PathBuf::from("/run/card0.pcap"),
                length: 594
            })
        );
    }
}
