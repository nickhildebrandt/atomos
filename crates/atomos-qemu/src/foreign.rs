// SPDX-License-Identifier: Apache-2.0

//! A foreign host: a machine of another system's own, started from a
//! vendor's cloud image -- the one kind of machine atomos starts that is
//! not an atomos machine, named so ([decision 0063], as amended
//! 2026-12-26). The CI's rehearsals start one to do on it what a person
//! does on a computer of their own -- the README's way to atomos, a gate
//! host's slots, a release installed as its `INSTALL.txt` says -- and
//! described here, it is started as every machine is: by
//! [`crate::launch::launch`] alone, told to QEMU by
//! [`Machine::arguments`] alone, under QEMU's own system call filter
//! ([`crate::machine::SANDBOX`]).
//!
//! ## What tells it from an atomos machine
//!
//! Every field of [`Machine`] is the one PC's but two, each for the same
//! reason -- the system it runs is the vendor's, signed by no key of a
//! project's and keeping no secret of atomos's:
//!
//! - **Its firmware's store enrols nothing.** The firmware is the one every
//!   machine starts in, [`crate::SECURE_FIRMWARE`] on Q35 with its system
//!   management mode -- [`Machine::arguments`] still names no other -- and
//!   its variables are Debian's store as shipped, [`crate::VARIABLES`],
//!   which holds no platform key: the firmware is in its setup mode and
//!   checks no signature, as a PC is whose owner never enrolled keys. The
//!   side that asks for the machine copies that store to
//!   [`Machine::variables`], as it writes every machine's.
//! - **It has no TPM.** Nothing it runs seals a secret to one.
//!
//! The rest is what a cloud image needs: the vendor's image beneath an
//! overlay of the machine's own, which takes every write and leaves the
//! image as it was pinned ([`Host::disk`]); the seed cloud-init sets the
//! machine up from, on a second disk whose writes are thrown away
//! ([`Host::seed`]); QEMU's user network, a way out through this host's
//! sockets for what the machine fetches, with one port of this host's
//! loopback forwarded to its SSH ([`Host::ssh`]); and a reboot that starts
//! it again, as a PC does: the firmware resets the machine once on its
//! first start where the memory it was given is larger than its store
//! remembers (a machine of 32 GiB on an empty store, 2026-12-26), which a
//! QEMU that ended there would take for the machine's end.
//!
//! [decision 0063]: ../../../docs/decisions/0063-one-machine-type.md

use std::num::{NonZeroU32, NonZeroU64};
use std::path::PathBuf;

use crate::machine::{
    Accelerator, BLOCK, Bus, Card, Disk, Display, Format, Forward, HardwareAddress, Identity,
    Machine, Network, Processor, Reboot, Serial, Sound, Start, Written,
};

/// The port of the machine its SSH server listens on.
pub const SSH: u16 = 22;

/// The hardware address of its one card: QEMU's own first, a locally
/// administered address no card of a vendor's has.
pub const ADDRESS: HardwareAddress = HardwareAddress([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);

/// The file of its directory its serial line is kept in.
pub const SERIAL: &str = "serial.log";

/// A foreign host, as the side that starts it lays it out: its files in
/// [`Host::directory`], which QEMU is started in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Host {
    /// The directory QEMU is started in, which holds its variables, its
    /// serial line's log and its monitor's socket.
    pub directory: PathBuf,
    /// The disk it starts from: a qcow2 overlay over the vendor's image,
    /// which QEMU reads as its backing file, opened read-only.
    pub disk: PathBuf,
    /// The seed cloud-init reads: a volume of raw bytes it finds by its
    /// label (the `NoCloud` data source's `CIDATA`), never written to.
    pub seed: PathBuf,
    /// Its logical processors.
    pub processors: NonZeroU32,
    /// Its memory, in mebibytes.
    pub memory: NonZeroU64,
    /// The port of this host's loopback, `127.0.0.1`, forwarded to its SSH
    /// server.
    pub ssh: u16,
}

impl Host {
    /// The machine it is: the one PC, its firmware's store Debian's that
    /// enrols nothing and no TPM (the module says why), the vendor's image
    /// beneath its overlay first in the firmware's order, its seed beside
    /// it, its one card on QEMU's user network with its SSH forwarded, its
    /// serial line kept in [`SERIAL`] and QMP spoken on `qmp.sock` in its
    /// directory.
    #[must_use]
    pub fn machine(&self) -> Machine {
        let disk = |file: &PathBuf, written, boot_order| Disk {
            file: file.clone(),
            format: Format::Raw,
            bus: Bus::Virtio,
            slot: None,
            serial: None,
            written,
            boot_order,
            block: BLOCK,
        };
        Machine {
            accelerator: Accelerator::Kvm,
            processor: Processor::Newest,
            withheld: Vec::new(),
            processors: self.processors,
            memory: self.memory,
            identity: Identity::Virtual,
            reboot: Reboot::Restarts,
            start: Start::Running,
            clock: None,
            directory: self.directory.clone(),
            variables: self.directory.join("vars.fd"),
            tpm: None,
            serial: Serial::Logged {
                log: self.directory.join(SERIAL),
            },
            monitor: self.directory.join("qmp.sock"),
            disks: vec![
                Disk {
                    format: Format::Qcow2,
                    ..disk(&self.disk, Written::Kept, Some(0))
                },
                disk(&self.seed, Written::Discarded, None),
            ],
            cards: vec![Card {
                address: ADDRESS,
                slot: None,
                network: Network::User {
                    forwards: vec![Forward {
                        host: self.ssh,
                        guest: SSH,
                    }],
                },
                capture: None,
            }],
            handed: Vec::new(),
            credentials: Vec::new(),
            ports: Vec::new(),
            display: Display::None,
            sound: Sound::None,
            measurement: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::num::{NonZeroU32, NonZeroU64};
    use std::path::PathBuf;

    use super::Host;

    fn host() -> Host {
        Host {
            directory: PathBuf::from("/run/h"),
            disk: PathBuf::from("/run/h/disk.qcow2"),
            seed: PathBuf::from("/run/h/seed.raw"),
            processors: NonZeroU32::new(4).expect("not zero"),
            memory: NonZeroU64::new(8192).expect("not zero"),
            ssh: 40022,
        }
    }

    /// Verifies: STD-SEC-46 (the hypervisor's half) for the one machine
    /// atomos starts that is not its own: told the same filter, word for
    /// word, by the same function.
    #[test]
    fn a_foreign_host_is_the_one_pc_on_a_store_that_enrols_nothing_and_without_a_tpm() {
        let machine = host().machine();
        assert_eq!(
            machine.arguments().expect("told").join(" "),
            "-accel kvm -cpu host -smp 4 -m 8192 -machine q35,smm=on -global \
             driver=cfi.pflash01,property=secure,value=on -global ICH9-LPC.disable_s3=0 -drive \
             if=pflash,format=raw,unit=0,readonly=on,file.driver=file,\
             file.filename=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd -drive \
             if=pflash,format=raw,unit=1,file.driver=file,file.filename=/run/h/vars.fd \
             -sandbox on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny \
             -nodefaults -no-user-config -display none -chardev \
             file,id=serial,path=/run/h/serial.log,append=on -serial chardev:serial -chardev \
             socket,id=monitor,fd=3,server=on,wait=off -mon chardev=monitor,mode=control \
             -drive if=none,id=disk0,format=qcow2,file.driver=file,\
             file.filename=/run/h/disk.qcow2 -device \
             virtio-blk-pci,drive=disk0,addr=0x02,bootindex=0 -drive \
             if=none,id=disk1,format=raw,snapshot=on,file.driver=file,\
             file.filename=/run/h/seed.raw -device virtio-blk-pci,drive=disk1,addr=0x03 -netdev \
             user,ipv6=off,hostfwd=tcp:127.0.0.1:40022-:22,id=card0 -device \
             virtio-net-pci,netdev=card0,romfile=,mac=52:54:00:12:34:56,speed=1000,\
             duplex=full,addr=0x04"
        );
        assert_eq!(machine.tpm, None, "no TPM");
        assert_eq!(machine.variables, PathBuf::from("/run/h/vars.fd"));
        // Only QMP is served: QEMU binds the forwarded port itself, which
        // the side that starts it proves QEMU's own.
        assert_eq!(
            machine
                .served()
                .expect("told")
                .iter()
                .map(|served| served.socket.clone())
                .collect::<Vec<_>>(),
            [PathBuf::from("/run/h/qmp.sock")]
        );
    }
}
