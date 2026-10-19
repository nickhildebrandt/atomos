// SPDX-License-Identifier: Apache-2.0

//! The two machines of `atomos test`, started under QEMU: the ninth granted
//! exception (§15), and the one file it covers.
//!
//! QEMU and its firmware are programs and files on the machine that runs the
//! command, which nothing else in a build may start or read; a test of a
//! machine is a machine started, and there is no other way to start one. Both
//! are Debian's, at the paths Debian puts them -- no lookup along `PATH` --
//! and the command says which is missing, and whether KVM is, before it
//! builds anything.
//!
//! Nothing the image is given is written back to it: its disk is attached
//! with `snapshot=on`, so what the machine writes goes to a file QEMU throws
//! away. A wire is a Unix socket in the run's own directory, which only this
//! user can open: the prober's end listens, the image's connects.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail};

/// QEMU, where Debian's `qemu-system-x86` installs it.
const QEMU: &str = "/usr/bin/qemu-system-x86_64";

/// The firmware, read-only, and its variables, which a machine writes and so
/// gets a copy of: Debian's `ovmf`.
const FIRMWARE: &str = "/usr/share/OVMF/OVMF_CODE_4M.fd";
const VARIABLES: &str = "/usr/share/OVMF/OVMF_VARS_4M.fd";

/// Where KVM is.
const KVM: &str = "/dev/kvm";

/// How every machine is started: with KVM and the processor of the machine
/// running it, because everything atomos compiles assumes x86-64-v3, which
/// QEMU's default processor does not have; on QEMU's PC, whose first bus the
/// image's bindings name slots of; with nothing QEMU would add by itself and
/// no configuration of the host's own.
const MACHINE: [&str; 10] = [
    "-enable-kvm",
    "-cpu",
    "host",
    "-machine",
    "pc",
    "-display",
    "none",
    "-nodefaults",
    "-no-user-config",
    "-no-reboot",
];

/// What is missing for a machine to be started here, in one sentence each;
/// nothing when everything is there.
pub(crate) fn missing() -> Vec<String> {
    let mut missing = Vec::new();
    if !Path::new(QEMU).is_file() {
        missing.push(format!(
            "{QEMU} is not there: Debian's qemu-system-x86 installs it"
        ));
    }
    for firmware in [FIRMWARE, VARIABLES] {
        if !Path::new(firmware).is_file() {
            missing.push(format!(
                "{firmware} is not there: Debian's ovmf installs it"
            ));
        }
    }
    if let Err(error) = File::options().read(true).write(true).open(KVM) {
        missing.push(format!(
            "{KVM} cannot be opened ({error}): KVM is needed, and a user is given it by being \
             in the group kvm"
        ));
    }
    missing
}

/// A card of a machine, on a wire.
#[derive(Debug, Clone)]
pub(crate) struct Card {
    /// Its hardware address.
    pub(crate) address: String,
    /// The slot of the first bus it goes in, or wherever QEMU puts it.
    pub(crate) slot: Option<u8>,
    /// The wire's socket.
    pub(crate) wire: PathBuf,
    /// Whether this end listens on it, rather than connecting.
    pub(crate) listens: bool,
}

/// A machine to start.
#[derive(Debug)]
pub(crate) struct Machine<'a> {
    /// What it is called in what this command says, and in its files.
    pub(crate) name: &'a str,
    /// Its disk, and QEMU's name for the disk's format.
    pub(crate) disk: &'a Path,
    pub(crate) format: &'static str,
    /// The slot its disk goes in.
    pub(crate) disk_slot: u8,
    /// How much memory it gets, in mebibytes.
    pub(crate) memory: u64,
    pub(crate) cards: Vec<Card>,
    /// Files handed to it through QEMU's firmware configuration device, by
    /// the name it finds each under `opt/org.atomos/`.
    pub(crate) handed: Vec<(&'static str, PathBuf)>,
    /// A disk it starts from instead of its own, which stays beside it in its
    /// slot: a test image's, wrapped around the UKI made from the one the
    /// disk ships with, so that the pools on the disk are where the image
    /// expects them (Q-184).
    pub(crate) started_from: Option<Start<'a>>,
}

/// The disk a machine starts from, and the slot it goes in.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Start<'a> {
    pub(crate) disk: &'a Path,
    pub(crate) slot: u8,
}

/// A machine running, and stopped when this is dropped: a machine left
/// running holds its memory until somebody notices.
#[derive(Debug)]
pub(crate) struct Running {
    name: String,
    guest: Child,
    serial: PathBuf,
    errors: PathBuf,
}

impl Machine<'_> {
    /// Start it, with its files in `at`.
    ///
    /// # Errors
    ///
    /// The firmware's variables could not be copied, or QEMU not started.
    pub(crate) fn start(&self, at: &Path) -> Result<Running> {
        let variables = at.join(format!("{}.vars.fd", self.name));
        std::fs::copy(VARIABLES, &variables)
            .with_context(|| format!("copying the firmware's variables to {}", at.display()))?;
        let serial = at.join(format!("{}.serial.log", self.name));
        let errors = at.join(format!("{}.qemu.log", self.name));
        let said =
            File::create(&errors).with_context(|| format!("creating {}", errors.display()))?;
        let guest = Command::new(QEMU)
            .args(MACHINE)
            .args(self.arguments(&variables, &serial))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(said)
            .spawn()
            .with_context(|| format!("starting {QEMU} for {}", self.name))?;
        Ok(Running {
            name: self.name.to_owned(),
            guest,
            serial,
            errors,
        })
    }

    /// Everything QEMU is told beyond [`MACHINE`].
    fn arguments(&self, variables: &Path, serial: &Path) -> Vec<String> {
        let mut arguments = vec![
            "-m".to_owned(),
            self.memory.to_string(),
            "-drive".to_owned(),
            format!("if=pflash,format=raw,unit=0,readonly=on,file={FIRMWARE}"),
            "-drive".to_owned(),
            format!("if=pflash,format=raw,unit=1,file={}", quoted(variables)),
            "-chardev".to_owned(),
            format!("file,id=serial,path={}", quoted(serial)),
            "-serial".to_owned(),
            "chardev:serial".to_owned(),
            "-drive".to_owned(),
            format!(
                "if=none,id=disk,format={},snapshot=on,file={}",
                self.format,
                quoted(self.disk)
            ),
            "-device".to_owned(),
            format!("virtio-blk-pci,drive=disk,addr={:#04x}", self.disk_slot),
        ];
        // First in the firmware's order of what to start from, whatever its
        // slot.
        if let Some(start) = self.started_from {
            arguments.extend([
                "-drive".to_owned(),
                format!(
                    "if=none,id=start,format=qcow2,snapshot=on,file={}",
                    quoted(start.disk)
                ),
                "-device".to_owned(),
                format!(
                    "virtio-blk-pci,drive=start,bootindex=0,addr={:#04x}",
                    start.slot
                ),
            ]);
        }
        // The cards bound to a slot first: QEMU puts a card without one in the
        // first slot free when it reaches it, which must not be one a later
        // card is bound to.
        let mut cards: Vec<(usize, &Card)> = self.cards.iter().enumerate().collect();
        cards.sort_by_key(|(_, card)| card.slot.is_none());
        for (index, card) in cards {
            arguments.extend([
                "-netdev".to_owned(),
                format!(
                    "stream,id=card{index},server={},addr.type=unix,addr.path={}",
                    if card.listens { "on" } else { "off" },
                    quoted(&card.wire)
                ),
                "-device".to_owned(),
                // With a speed and a duplex, as a real card has: a bond in
                // LACP aggregates no link that cannot say either.
                format!(
                    "virtio-net-pci,netdev=card{index},romfile=,mac={},speed=1000,duplex=full{}",
                    card.address,
                    card.slot
                        .map(|slot| format!(",addr={slot:#04x}"))
                        .unwrap_or_default()
                ),
            ]);
        }
        for (name, file) in &self.handed {
            arguments.extend([
                "-fw_cfg".to_owned(),
                format!("name=opt/org.atomos/{name},file={}", quoted(file)),
            ]);
        }
        arguments
    }
}

impl Running {
    /// Everything it has said on its serial line so far.
    pub(crate) fn said(&self) -> String {
        String::from_utf8_lossy(&std::fs::read(&self.serial).unwrap_or_default()).into_owned()
    }

    /// Wait until `enough` is true of what it said, and answer what it said.
    ///
    /// # Errors
    ///
    /// It stopped, or `patience` ran out first: what it said last, and what
    /// QEMU said when it stopped.
    pub(crate) fn until(
        &mut self,
        waiting_for: &str,
        patience: Duration,
        mut enough: impl FnMut(&str) -> bool,
    ) -> Result<String> {
        let deadline = Instant::now() + patience;
        loop {
            let said = self.said();
            if enough(&said) {
                return Ok(said);
            }
            if let Ok(Some(status)) = self.guest.try_wait() {
                let qemu = std::fs::read_to_string(&self.errors).unwrap_or_default();
                bail!(
                    "{} stopped ({status}) before {waiting_for}{}{}\nall it said is in {}",
                    self.name,
                    said_last(&qemu, "QEMU said"),
                    said_last(&said, "it said last"),
                    self.serial.display()
                );
            }
            if Instant::now() > deadline {
                bail!(
                    "{} did not get as far as {waiting_for} in {}{}\nall it said is in {}",
                    self.name,
                    atomos_output::duration(patience),
                    said_last(&said, "it said last"),
                    self.serial.display()
                );
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.guest.kill();
        let _ = self.guest.wait();
    }
}

/// A path as QEMU takes it in an option: a comma in it written twice, since
/// one ends the option.
fn quoted(path: &Path) -> String {
    path.display().to_string().replace(',', ",,")
}

/// The last lines of something said, under a label, for an error; nothing if
/// nothing was said.
fn said_last(said: &str, label: &str) -> String {
    let lines: Vec<&str> = said
        .lines()
        .filter(|line| !line.trim().is_empty())
        .collect();
    if lines.is_empty() {
        return String::new();
    }
    format!(
        "\n{label}:\n  {}",
        lines[lines.len().saturating_sub(15)..].join("\n  ")
    )
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use super::{Card, Machine, Start, said_last};

    #[test]
    fn a_machine_s_disk_is_never_written_and_its_bound_cards_go_in_first() {
        let machine = Machine {
            name: "gw",
            disk: Path::new("/images/gw,1.qcow2"),
            format: "qcow2",
            disk_slot: 0x02,
            memory: 1536,
            cards: vec![
                Card {
                    address: "52:54:00:00:30:01".to_owned(),
                    slot: None,
                    wire: PathBuf::from("/run/wire0.sock"),
                    listens: false,
                },
                Card {
                    address: "52:54:00:a0:00:00".to_owned(),
                    slot: Some(0x10),
                    wire: PathBuf::from("/run/wire1.sock"),
                    listens: false,
                },
            ],
            handed: vec![("claims", PathBuf::from("/run/claims"))],
            started_from: Some(Start {
                disk: Path::new("/run/test.qcow2"),
                slot: 0x1f,
            }),
        };
        let arguments = machine
            .arguments(
                Path::new("/run/gw.vars.fd"),
                Path::new("/run/gw.serial.log"),
            )
            .join(" ");
        assert!(
            arguments.contains("if=none,id=disk,format=qcow2,snapshot=on,file=/images/gw,,1.qcow2"),
            "{arguments}"
        );
        assert!(arguments.contains("virtio-blk-pci,drive=disk,addr=0x02 "));
        // Started from the test image's disk, its own beside it and never
        // written either.
        assert!(
            arguments.contains("if=none,id=start,format=qcow2,snapshot=on,file=/run/test.qcow2"),
            "{arguments}"
        );
        assert!(arguments.contains("virtio-blk-pci,drive=start,bootindex=0,addr=0x1f"));
        let bound = arguments
            .find("mac=52:54:00:a0:00:00,speed=1000,duplex=full,addr=0x10")
            .expect("the bound card");
        let anywhere = arguments
            .find("mac=52:54:00:00:30:01,speed=1000,duplex=full ")
            .or_else(|| arguments.find("mac=52:54:00:00:30:01,speed=1000,duplex=full"))
            .expect("the other");
        assert!(bound < anywhere, "the card bound to a slot is put in first");
        assert!(
            arguments
                .contains("stream,id=card1,server=off,addr.type=unix,addr.path=/run/wire1.sock")
        );
        assert!(arguments.contains("-fw_cfg name=opt/org.atomos/claims,file=/run/claims"));
        assert!(arguments.contains("-m 1536"));
    }

    #[test]
    fn what_was_said_last_is_its_last_lines_and_nothing_when_nothing_was() {
        assert_eq!(said_last("", "it said last"), "");
        assert_eq!(said_last("\n \n", "it said last"), "");
        let many = (0..30)
            .map(|line| format!("line {line}"))
            .collect::<Vec<_>>()
            .join("\n");
        let last = said_last(&many, "it said last");
        assert!(last.starts_with("\nit said last:\n  line 15\n"), "{last}");
        assert!(last.ends_with("line 29"));
    }
}
