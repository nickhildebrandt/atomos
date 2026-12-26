// SPDX-License-Identifier: Apache-2.0

//! The tests of a machine under QEMU as `atomos test` starts it: how it is
//! described and started, how its console and its daemon's own line are
//! read and waited on, and how it is asked and stopped.

#![cfg(test)]

use std::num::NonZeroU32;
use std::os::fd::AsFd as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use atomos_qemu::directory::Directory;
use atomos_qemu::machine::{
    Accelerator, BLOCK, Bus, Capture, Card, Credential, Disk, Display, End, Format, Handed,
    Identity, Network, Place, Port, Processor, Reboot, Serial, Sound, Start, Written, mebibytes,
};
use atomos_qemu::tpm::Tpm;
use atomos_qemu::verdict::Verdict;
use atomos_secret::SecretBox;
use atomos_testkit::timeout::Timeout;

use super::super::daemon_line::Line;
use super::super::daemon_line::tests::{connected_to, records, say, unconnected, written};
use super::super::lending::{DaemonLine, Taken};
use super::{
    ASKED, Asked, By, Emulator, Heard, Lines, Machine, Opened, READ_AFTER, Running, Typing,
    Watched, said_last,
};

/// A process to stand for a machine's TPM, its state named in `at`.
fn stand_in_tpm(at: &Path) -> Emulator {
    Emulator {
        process: atomos_testkit::run::command("sleep")
            .arg("60")
            .spawn()
            .expect("sleep runs"),
        tpm: atomos_qemu::tpm::Tpm::named(at, "gw.tpm").expect("a name"),
    }
}

/// The longest name a machine of a project's has: a label's 63 bytes.
fn longest_name() -> String {
    "m".repeat(63)
}

/// A run's directory under a cache that lies deep, made, with the
/// directory of the project's other machines below it: its path alone
/// longer than a socket's address holds.
fn deep_run(temporary: &tempfile::TempDir) -> PathBuf {
    let run = atomos_testkit::qemu::deeper_than_an_address(temporary.path())
        .join("atomos/test/4194304/broken");
    std::fs::create_dir_all(run.join("beside")).expect("made");
    run
}

/// A process to stand for QEMU, held as QEMU is.
pub(in crate::testing) fn stand_in_qemu() -> atomos_qemu::machine::Hypervisor {
    atomos_qemu::machine::Hypervisor::adopted(
        atomos_testkit::run::command("sleep")
            .arg("60")
            .spawn()
            .expect("sleep runs"),
    )
    .expect("held by its pidfd")
}

/// The serial line's log at `serial`, followed as QEMU's is: made where
/// nothing said anything yet.
fn followed(serial: &Path) -> atomos_qemu::serial::Log {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(serial)
        .expect("the log");
    atomos_qemu::serial::Log::followed(serial).expect("followed")
}

/// `said` appended to the log at `serial`, as QEMU appends what the
/// machine says.
fn appended(serial: &Path, said: &str) {
    use std::io::Write as _;
    std::fs::OpenOptions::new()
        .append(true)
        .open(serial)
        .and_then(|mut log| log.write_all(said.as_bytes()))
        .expect("said");
}

/// A machine running in `at`, saying what it says to `serial`: a
/// process stands for QEMU, another for its TPM.
fn running_on_a_stand_in(at: &Path, serial: &Path) -> Running {
    Running {
        name: "gw".to_owned(),
        directory: Directory::open(at).expect("the run's directory"),
        guest: stand_in_qemu(),
        tpm: stand_in_tpm(at),
        serial: followed(serial),
        errors: at.join("qemu.log"),
        qmp: at.join("qmp.sock"),
        typing: None,
        daemon: None,
        clock: super::Clock::Real,
        sealing: false,
        ordered: std::cell::RefCell::new(Vec::new()),
        secure_boot: (Verdict::Enabled, at.join("gw.vars.fd")),
    }
}

/// A machine running in `at` whose daemon answers each line said to it on
/// its line with the line `answers` makes of it, said back as the daemon
/// says it, into its line's log. The daemon's thread gives back every line
/// it heard once the machine is gone -- the test said at least one line to
/// it, or the thread waits on its line still.
fn answering_on_a_stand_in(
    at: &Path,
    mut answers: impl FnMut(&str) -> String + Send + 'static,
) -> (Running, std::thread::JoinHandle<Vec<String>>) {
    use std::io::BufRead as _;
    let socket = at.join("gw.asked.sock");
    let log = at.join("testd.log");
    let serial = at.join("serial.log");
    std::fs::write(&serial, BOOTED).expect("written");
    let directory = Directory::open(at).expect("the run's directory");
    let address = directory.address(&socket).expect("an address");
    let listener = std::os::unix::net::UnixListener::bind(&address).expect("the line");
    let asking = std::os::unix::net::UnixStream::connect(&address).expect("connected");
    let daemon = {
        let log = log.clone();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("connected");
            let mut heard = Vec::new();
            for line in std::io::BufReader::new(stream).lines() {
                let line = line.expect("a line");
                say(&log, &[&answers(&line)]);
                heard.push(line);
            }
            heard
        })
    };
    let mut running = running_on_a_stand_in(at, &serial);
    let daemon_s = taken_up(&running, connected_to(socket, log, asking));
    running.daemon = Some(daemon_s);
    (running, daemon)
}

/// [`running_on_a_stand_in`], its daemon saying what it says in
/// `testd.log` beside `serial`.
pub(in crate::testing) fn heard_on_a_stand_in(at: &Path, serial: &Path) -> Running {
    let mut running = running_on_a_stand_in(at, serial);
    running.daemon = Some(taken_up(&running, unconnected(at.join("testd.log"))));
    running
}

/// `line`, taken up by `running` as its start takes it up: beside its
/// console and its QEMU.
fn taken_up(running: &Running, line: Line) -> Arc<DaemonLine> {
    let daemon = Arc::new(DaemonLine::default());
    daemon.taken_up(
        Taken::new(
            (&running.name, running.clock),
            line,
            (running.serial.path(), &running.errors),
            running.guest.as_fd(),
        )
        .expect("held"),
    );
    daemon
}

#[test]
fn a_run_keeps_real_time_unless_told_virtual_time_and_nothing_else() {
    use super::Clock;
    assert_eq!(Clock::named(None), Ok(Clock::Real));
    assert_eq!(Clock::named(Some("real")), Ok(Clock::Real));
    assert_eq!(Clock::named(Some("virtual")), Ok(Clock::Virtual));
    let why = Clock::named(Some("fast")).expect_err("no such clock");
    assert!(why.contains("\"fast\""), "{why}");
    assert_eq!(Clock::Real.accelerator(), Accelerator::Kvm);
    assert_eq!(Clock::Virtual.accelerator(), Accelerator::Emulated);
    // Waited for as its accelerator is.
    assert_eq!(Clock::Virtual.slower(), Accelerator::Emulated.slower());
}

/// A boot as a test image's serial line begins it: the kernel's banner,
/// its verdict of Secure Boot -- what every boot is held to say
/// ([`super::Running::said`]) -- and a line of its own.
pub(in crate::testing) const BOOTED: &str =
    "[ 0.0] Linux version 6.12.0\n[ 0.0] Secure boot enabled\n[ 1.0] booted\n";

/// The firmware the tests' machines start in.
static FIRMWARE: super::Firmware = super::Firmware::enforcing_unread(Vec::new());

/// A card on the wire `socket`, bound to `slot` where it is.
fn card(address: &str, slot: Option<u8>, socket: &str) -> Card {
    Card {
        address: address.parse().expect("a hardware address"),
        slot,
        network: Network::Stream {
            socket: PathBuf::from(socket),
            listens: false,
        },
        capture: None,
    }
}

/// A machine called `gw` with nothing but its disk, in 1.5 GiB.
pub(in crate::testing) fn gateway(firmware: &super::Firmware) -> Machine<'_> {
    Machine {
        name: "gw",
        disk: Path::new("/run/gw,1.disk.qcow2"),
        sector: atomos_image::sector::Size::Bytes512,
        memory: mebibytes(1536),
        processors: NonZeroU32::MIN,
        clock: super::Clock::Real,
        firmware,
        cards: Vec::new(),
        handed: Vec::new(),
        vault: None,
        credentials: Vec::new(),
        lines: Lines::default(),
        beside: super::Beside::default(),
        display: Display::None,
    }
}

#[test]
fn the_port_a_machine_hands_its_journal_out_on_is_the_one_its_image_writes_on() {
    // Oracle: the device the test's layer writes the journal on, which
    // udev names for the port by its name (docs/boot/testd.md, "Its
    // journal, as it is written").
    assert_eq!(
        atomos_test_image::layer::JOURNAL_DEVICE,
        format!("/dev/virtio-ports/{}", atomos_qemu::machine::JOURNAL_PORT)
    );
}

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
        beside: super::Beside {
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
            physical: BLOCK,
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
        beside: super::Beside {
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
        beside: super::Beside {
            stood_in: vec![PathBuf::from("/run/standin0.raw")],
            nvme: None,
        },
        lines: Lines {
            asked: Some(Arc::default()),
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
                    physical: BLOCK,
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
                    physical: BLOCK,
                },
            ],
            cards: machine.cards.clone(),
            handed: vec![Handed {
                name: "claims".to_owned(),
                file: PathBuf::from("/run/claims")
            }],
            credentials: Vec::new(),
            // A line to its daemon, and its journal beside its console.
            ports: vec![
                Port {
                    name: "de.ts13.atomos.testd".to_owned(),
                    end: End::Socket(PathBuf::from("/run/gw.asked.sock")),
                    log: Some(PathBuf::from("/run/gw.testd.log")),
                },
                Port {
                    name: "de.ts13.atomos.journal".to_owned(),
                    end: End::File(PathBuf::from("/run/gw.journal.export")),
                    log: None,
                }
            ],
            display: Display::None,
            monitors: None,
            vbe_writes: None,
            measurement: None,
            sound: Sound::None,
        }
    );
    placed_and_captured(&described);
}

/// The gateway `described` of the test before: its disk in the first
/// slot, the stand-in after it, the bound card in its slot, the other
/// card after the disks, and the line where no disk or card goes; and
/// every frame of the card the run looks through kept, a datagram of
/// 576 bytes whole behind Ethernet's header and a VLAN's tag (RFC 2131's
/// least a DHCP client takes, every option of it).
fn placed_and_captured(described: &atomos_qemu::machine::Machine) {
    let slots = described.slots().expect("placed");
    assert_eq!(slots.disks, [Place::Virtio(0x02), Place::Virtio(0x03)]);
    assert_eq!(slots.cards, [0x04, 0x10]);
    assert_eq!(slots.ports, Some(0x1e));
    assert_eq!(
        described.cards[0].capture,
        Some(Capture {
            file: PathBuf::from("/run/card0.pcap"),
            length: 594
        })
    );
}

/// A machine running in `at` as [`running_on_a_stand_in`] has it, its
/// hypervisor's socket outside the directory it was started in: one
/// whose hypervisor is never asked.
pub(in crate::testing) fn unaskable(at: &Path) -> Running {
    let mut running = running_on_a_stand_in(at, &at.join("serial.log"));
    running.qmp = PathBuf::from("/elsewhere/qmp.sock");
    running
}

#[test]
fn a_firmware_whose_variables_are_no_store_is_refused_for_what_its_kernel_would_say() {
    // Boundary: bytes that are no OVMF variable store say nothing of
    // Secure Boot, and no machine is started on them. Oracle: the
    // store's reader's refusal, named.
    let refused = super::Firmware::of(b"the store".to_vec())
        .expect_err("no store")
        .to_string();
    assert!(
        refused.starts_with("the firmware's variables: not an OVMF variable store"),
        "{refused}"
    );
}

#[test]
fn a_machine_whose_kernel_found_secure_boot_otherwise_than_its_store_is_refused_at_once() {
    // Requirement: every machine `atomos test` starts runs under Secure
    // Boot (decision 0063), held on every boot by what its kernel says
    // it found, not by which firmware a source names (roadmap M20.5).
    // Technique: a breaker -- a store that enforces it, a kernel that
    // found it off -- and its metamorphic pair, the same boot on a
    // store switched off (decision 0102). Oracle: the kernel's own
    // verdict against the store's.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let serial = at.join("serial.log");
    std::fs::write(&serial, "[    0.000000] Secure boot disabled\n").expect("what it said");
    say(
        &at.join("testd.log"),
        &["TESTD summary 1 answered, 0 failed"],
    );
    let mut running = heard_on_a_stand_in(at, &serial);
    let refused = running
        .until("its summary", Timeout::Answer.duration(), |said| {
            said.contains("TESTD summary")
        })
        .expect_err("refused, though what it waited for was said");
    let refused = atomos_error::said(refused.as_ref());
    assert!(
        refused.starts_with("gw: the machine's kernel said"),
        "{refused}"
    );
    assert!(refused.contains("(decision 0063)"), "{refused}");
    running.secure_boot.0 = Verdict::Disabled;
    assert!(
        running
            .until("its summary", Timeout::Answer.duration(), |said| {
                said.contains("TESTD summary")
            })
            .is_ok()
    );
    drop(running);
}

#[test]
fn a_machine_whose_boot_went_on_without_its_kernel_s_verdict_is_refused_at_every_reading() {
    // Requirement: every boot of every machine `atomos test` starts
    // says it runs under Secure Boot, positively (decision 0063, roadmap
    // M20.5). Technique: the breaker -- a boot that went as far as its
    // daemon's answers with no verdict said, as a kernel told to be
    // quiet leaves it -- read by each reader, `said` and `until`.
    // Oracle: the refusal, naming what the boot went as far as.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let serial = at.join("serial.log");
    std::fs::write(
        &serial,
        "BdsDxe: starting Boot0001\nTESTD summary 1 answered, 0 failed\n",
    )
    .expect("what it said");
    let mut running = running_on_a_stand_in(at, &serial);
    let said = atomos_error::said(running.said().expect_err("unsaid").as_ref());
    assert!(
        said.starts_with(
            "gw: the machine went as far as \"TESTD summary 1 answered, 0 failed\" without its \
             kernel saying what it found of Secure Boot"
        ),
        "{said}"
    );
    let waited = running
        .until("its summary", Timeout::Answer.duration(), |said| {
            said.contains("TESTD summary")
        })
        .expect_err("refused, though what it waited for was said");
    assert_eq!(atomos_error::said(waited.as_ref()), said);
    // Said first, the same boot is read.
    std::fs::write(
        &serial,
        format!("{BOOTED}TESTD summary 1 answered, 0 failed\n"),
    )
    .expect("what it said");
    assert!(running.said().is_ok());
    drop(running);
}

#[test]
fn a_hypervisor_whose_socket_has_no_address_is_not_asked_saying_whose() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    // Its QMP socket outside the directory it was started in.
    let mut running = unaskable(at);
    for refused in [
        running.cable(0, false),
        running.reset(),
        running.paused(true),
        running.reboots_in_place(true),
    ] {
        let said = atomos_error::said(refused.expect_err("no address").as_ref());
        assert!(said.starts_with("gw's hypervisor: "), "{said}");
        assert!(said.contains("/elsewhere/qmp.sock is not in"), "{said}");
    }
    drop(running);
}

#[test]
fn a_hypervisor_that_does_not_answer_is_said_by_its_socket_s_own_path() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let run = deep_run(&temporary);
    let mut running = running_on_a_stand_in(&run, &run.join("serial.log"));
    running.qmp = run.join(format!("{}.qmp.sock", longest_name()));
    // A QMP that hangs up on whoever connects.
    let listener = std::os::unix::net::UnixListener::bind(
        running.directory.address(&running.qmp).expect("an address"),
    )
    .expect("bound");
    let hanging_up = std::thread::spawn(move || drop(listener.accept()));
    let said = atomos_error::said(running.reset().expect_err("hung up on").as_ref());
    assert!(
        said.starts_with(&format!(
            "gw's hypervisor at {}: QMP",
            running.qmp.display()
        )),
        "{said}"
    );
    assert!(!said.contains("/proc/self/fd"), "{said}");
    hanging_up.join().expect("hung up");
    drop(running);
}

#[test]
fn a_reboot_ends_it_again_once_the_start_after_the_stand_in_for_setup_is_under_way() {
    use std::io::{BufRead as _, BufReader, Write as _};

    use atomos_test_image::fitting::SETUP_INSTALLED;

    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let run = deep_run(&temporary);
    let serial = run.join("serial.log");
    // Its first start, the seal made: nothing asked of its hypervisor yet.
    std::fs::write(
        &serial,
        format!("{BOOTED}atomos-init: the machine ID is 0123\n{SETUP_INSTALLED}\n"),
    )
    .expect("written");
    let mut running = heard_on_a_stand_in(&run, &serial);
    running.sealing = true;
    running.qmp = run.join("gw.qmp.sock");
    let said = running
        .until_heard(
            Heard::Console,
            "its line",
            Timeout::Answer.duration(),
            |said| said.contains(SETUP_INSTALLED),
        )
        .expect("said");
    assert!(said.contains(SETUP_INSTALLED));
    assert!(running.sealing, "still to start again");
    // The start after it: told over QMP that a reboot ends it again, once.
    let listener = std::os::unix::net::UnixListener::bind(
        running.directory.address(&running.qmp).expect("an address"),
    )
    .expect("bound");
    let qemu = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("connected");
        let mut writer = stream.try_clone().expect("cloned");
        let mut reader = BufReader::new(stream);
        writer
            .write_all(b"{\"QMP\": {\"version\": {}}}\n")
            .expect("greeted");
        let mut heard = Vec::new();
        for _ in 0..2 {
            let mut line = String::new();
            reader.read_line(&mut line).expect("heard");
            heard.push(line.trim().to_owned());
            writer.write_all(b"{\"return\": {}}\n").expect("answered");
        }
        heard
    });
    appended(
        &serial,
        &format!("BdsDxe: loading\n{BOOTED}atomos-init: the machine ID is 0123\n"),
    );
    say(&run.join("testd.log"), &["TESTD summary"]);
    // Waited for as a machine beside the image is, by its console, with
    // one that the test stands in for nothing for, which is not waited
    // for -- and a machine with no line to its daemon, as most beside
    // it are, is waited for as well.
    let other = tempfile::tempdir().expect("a directory of the test's own");
    let unsealing = running_on_a_stand_in(other.path(), &other.path().join("serial.log"));
    let mut both =
        super::past_their_sealing_starts(vec![running, unsealing]).expect("started again");
    drop(both.pop());
    let mut running = both.pop().expect("the sealing one");
    assert!(!running.sealing, "ended by a reboot again");
    assert_eq!(
        qemu.join().expect("asked")[1],
        r#"{"execute":"set-action","arguments":{"reboot":"shutdown"}}"#
    );
    // Asked once: nothing listens any more, and nothing is asked.
    running
        .until("its summary", Timeout::Answer.duration(), |said| {
            said.contains("TESTD summary")
        })
        .expect("said");
    drop(running);
}

/// Verifies: REQ-TEST-3. Technique: fault-injection. Oracle: specification (a run's directory that does not open).
/// A machine started in a run's directory that is not there is not
/// started: the directory named, and why.
#[test]
fn a_machine_whose_run_s_directory_does_not_open_is_not_started() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let firmware = super::Firmware::enforcing_unread(b"the store".to_vec());
    let gone = temporary.path().join("gone");
    let refused = gateway(&firmware)
        .start(&gone, temporary.path())
        .expect_err("no directory");
    assert!(
        atomos_error::said(refused.as_ref()).starts_with(&format!("opening {}: ", gone.display())),
        "{}",
        atomos_error::said(refused.as_ref())
    );
}

#[test]
fn a_machine_whose_slots_clash_is_not_started() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let firmware = super::Firmware::enforcing_unread(b"the store".to_vec());
    let machine = Machine {
        cards: vec![
            card("52:54:00:00:30:01", Some(0x10), "/run/wire0.sock"),
            card("52:54:00:00:30:02", Some(0x10), "/run/wire1.sock"),
        ],
        ..gateway(&firmware)
    };
    let refused = machine
        .start(temporary.path(), temporary.path())
        .expect_err("two cards in one slot")
        .to_string();
    assert_eq!(refused, "gw: card 0 and card 1 are both bound to slot 0x10");
}

#[test]
fn a_vault_s_passphrase_is_a_credential_from_a_file_or_typed_at_its_console() {
    // Opened `by` what the test gives, the stand-in for atomos Setup
    // handed its credential from a file as well.
    fn opened(by: By<'_>) -> Opened<'_> {
        Opened {
            installed: Path::new("/run/setup.credential"),
            by,
        }
    }
    let tpm = Tpm::named(Path::new("/run"), "gw.tpm").expect("a name");
    let described = |vault, credentials: Vec<PathBuf>| {
        Machine {
            vault: Some(vault),
            credentials,
            ..gateway(&FIRMWARE)
        }
        .described(
            Path::new("/run"),
            Path::new("/run"),
            Path::new("/run/gw.vars.fd"),
            &tpm,
        )
    };
    // The passphrase in a file only this user reads, never on the
    // command line every user of the machine can -- and a credential of
    // the run's own beside it, the claims left out (Q-187), from a file
    // as well.
    let credited = described(
        opened(By::Credential(Path::new("/run/vault.credential"))),
        vec![PathBuf::from("/run/left-out.credential")],
    );
    assert_eq!(
        credited.credentials,
        [
            Credential::File(PathBuf::from("/run/setup.credential")),
            Credential::File(PathBuf::from("/run/vault.credential")),
            Credential::File(PathBuf::from("/run/left-out.credential"))
        ]
    );
    assert_eq!(
        credited.serial,
        Serial::Logged {
            log: PathBuf::from("/run/gw.serial.log")
        }
    );
    let line = SecretBox::new(Box::from("the run's passphrase"));
    let typed = described(opened(By::Typed(&line)), Vec::new());
    assert_eq!(
        typed.serial,
        Serial::Socket {
            socket: PathBuf::from("/run/gw.serial.sock"),
            log: PathBuf::from("/run/gw.serial.log"),
            listens: true,
        }
    );
    assert_eq!(
        typed.credentials,
        [Credential::File(PathBuf::from("/run/setup.credential"))]
    );
    let told = typed.arguments().expect("told").join(" ");
    assert!(!told.contains("the run's passphrase"), "{told}");
    // A reboot it asks for ends it -- but the one the stand-in for atomos
    // Setup ends the first start with where the TPM opens its vault
    // (decision 0258), which starts it again in place; where a
    // passphrase opens it, the start goes on (D-20261224-0120).
    let sealed = described(opened(By::Tpm), Vec::new());
    assert_eq!(sealed.reboot, Reboot::Restarts);
    for machine in [&credited, &typed] {
        assert_eq!(machine.reboot, Reboot::Ends);
    }
    let opened_at_none = Machine {
        vault: None,
        ..gateway(&FIRMWARE)
    }
    .described(
        Path::new("/run"),
        Path::new("/run"),
        Path::new("/run/gw.vars.fd"),
        &tpm,
    );
    assert_eq!(opened_at_none.reboot, Reboot::Ends);
    // Typed where its console is a socket, and nowhere else.
    let socket = || Some(PathBuf::from("/run/gw.serial.sock"));
    let typing = super::Typing::at(Some(opened(By::Typed(&line))), socket()).expect("typed");
    assert_eq!(
        (typing.socket.as_path(), typing.answered, typing.asked),
        (Path::new("/run/gw.serial.sock"), 0, None)
    );
    assert_eq!(typing.line.expose_secret(), "the run's passphrase");
    assert!(super::Typing::at(Some(opened(By::Typed(&line))), None).is_none());
    let file = Path::new("/run/vault.credential");
    for vault in [
        Some(opened(By::Tpm)),
        Some(opened(By::Credential(file))),
        None,
    ] {
        assert!(super::Typing::at(vault, socket()).is_none(), "{vault:?}");
    }
    assert_eq!(
        sealed.credentials,
        [Credential::File(PathBuf::from("/run/setup.credential"))]
    );
    assert_eq!(
        sealed.serial,
        Serial::Logged {
            log: PathBuf::from("/run/gw.serial.log")
        }
    );
}

#[test]
fn the_start_after_the_stand_in_for_setup_is_told_by_atomos_init_speaking_after_its_line() {
    use atomos_test_image::fitting::SETUP_INSTALLED;

    use super::started_again_after_sealing;

    let first = "atomos-init: the machine ID is 0123\n[  OK  ] Started units\n";
    assert!(!started_again_after_sealing(first));
    let sealed = format!("{first}{SETUP_INSTALLED}\n[  OK  ] Reached target reboot.target\n");
    assert!(!started_again_after_sealing(&sealed));
    assert!(started_again_after_sealing(&format!(
        "{sealed}BdsDxe: loading Boot0001\natomos-init: the machine ID is 0123\n"
    )));
    assert!(!started_again_after_sealing(
        "atomos-init: the machine ID is 0123\n"
    ));
}

#[test]
fn the_passphrase_is_typed_once_for_each_time_it_is_asked_a_second_after() {
    use std::io::Read as _;
    let temporary = tempfile::Builder::new()
        .prefix("atomos-typing-")
        .tempdir()
        .expect("a directory of the test's own");
    // Under a deep cache, its line the longest a machine beside the
    // image has: reached through the run's directory's descriptor, as
    // QEMU, started there, binds it by its name.
    let run = deep_run(&temporary);
    let at = run.as_path();
    let socket = at.join(format!("beside/{}.serial.sock", longest_name()));
    let directory = Directory::open(at).expect("the run's directory");
    let listener =
        std::os::unix::net::UnixListener::bind(directory.address(&socket).expect("an address"))
            .expect("the serial line");
    let mut running = Running {
        name: "gw".to_owned(),
        directory,
        // A process to stand for QEMU, stopped when the machine is.
        guest: stand_in_qemu(),
        tpm: stand_in_tpm(at),
        serial: followed(&at.join("serial.log")),
        errors: at.join("qemu.log"),
        qmp: at.join("qmp.sock"),
        typing: Some(Typing {
            socket,
            stream: None,
            line: SecretBox::new(Box::from("abc123")),
            answered: 0,
            asked: None,
        }),
        daemon: None,
        clock: super::Clock::Real,
        sealing: false,
        ordered: std::cell::RefCell::new(Vec::new()),
        secure_boot: (Verdict::Enabled, at.join("gw.vars.fd")),
    };
    let once = format!("booting\n{ASKED}\n");
    // What is typed is told no one.
    let told = format!("{running:?}");
    assert!(
        told.contains("Typing") && !told.contains("abc123"),
        "{told}"
    );
    let answer = |running: &mut Running, said: &str| {
        let Running {
            typing, directory, ..
        } = running;
        typing
            .as_mut()
            .expect("a passphrase to type")
            .answer(directory, said)
    };
    answer(&mut running, &once).expect("nothing typed yet");
    let due = running
        .typing
        .as_ref()
        .and_then(Typing::due)
        .expect("a question waiting");
    let asked = running
        .typing
        .as_ref()
        .and_then(|typing| typing.asked)
        .expect("a question waiting");
    assert_eq!(due, asked + READ_AFTER, "typed a second after it was asked");
    asked_a_while_ago(&mut running);
    answer(&mut running, &once).expect("typed");
    answer(&mut running, &once).expect("not again");
    assert_eq!(running.typing.as_ref().and_then(Typing::due), None);
    let twice = format!("{once}that passphrase does not open the vault\n{ASKED}\n");
    answer(&mut running, &twice).expect("nothing typed yet");
    asked_a_while_ago(&mut running);
    answer(&mut running, &twice).expect("typed again");
    let (mut line, _) = listener.accept().expect("connected");
    // As much as was typed: the line stays open, as QEMU's does, while
    // the machine runs.
    let mut typed = [0u8; 14];
    line.read_exact(&mut typed).expect("what was typed");
    drop(running);
    drop(line);
    assert_eq!(&typed, b"abc123\rabc123\r");
}

/// Verifies: STD-SEC-38 (a VM test with any refusal of `AppArmor`
/// fails). Technique: partition -- an image that makes the claim and
/// was refused something late, one that does not make it, a run that
/// left it out by its own list, and a round that did not answer it.
/// Oracle: testd's own line protocol (docs/boot/testd.md, "Asked on its
/// line"): asked once more at the end, its answer is the run's last
/// line for the claim, which is the claim's answer.
#[test]
fn the_end_of_a_run_asks_the_image_once_more_what_apparmor_refused() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-denied-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    // The daemon, asked on its line: a refusal since the first answer.
    let (mut running, heard) = answering_on_a_stand_in(at, |_| {
        "TESTD failed hardening:apparmor/nothing_denied [hardening:-]\t\
         AppArmor refused, in this boot:"
            .to_owned()
    });
    say(
        &at.join("testd.log"),
        &["TESTD ok hardening:apparmor/nothing_denied [hardening:-]"],
    );
    let claims = "hardening:apparmor/nothing_denied\tthree\thardening:-\n";
    let carried = super::super::tests::wired("", claims, Vec::new());
    let kept = "";
    let told = super::super::booting::refusals(&mut running, (&carried, kept))
        .expect("answered at the end");
    assert!(
        told.starts_with("TESTD failed hardening:apparmor/nothing_denied ") && told.ends_with('\n'),
        "{told}"
    );
    // An image that makes no such claim is not asked it, nor one the run
    // left it out of by its own list (Q-187).
    let unmade = super::super::tests::wired("", "", Vec::new());
    assert_eq!(
        super::super::booting::refusals(&mut running, (&unmade, kept)).expect("not asked"),
        ""
    );
    let left = "system:hostname/live\nhardening:apparmor/nothing_denied\n";
    assert_eq!(
        super::super::booting::refusals(&mut running, (&carried, left)).expect("not asked"),
        ""
    );
    drop(running);
    assert_eq!(
        heard.join().expect("the daemon"),
        ["ask hardening:apparmor/nothing_denied"]
    );
    // An image that makes it, in a run that did not leave it out, whose
    // round did not answer it: a red of its own, never silence.
    let unanswered = at.join("unanswered.log");
    std::fs::write(
        &unanswered,
        "[    0.000000] Secure boot enabled\nTESTD ok system:hostname/live [hostname:4]\n",
    )
    .expect("its round");
    let mut silent = running_on_a_stand_in(at, &unanswered);
    let why =
        super::super::booting::refusals(&mut silent, (&carried, kept)).expect_err("unanswered");
    assert!(
        atomos_error::said(why.as_ref()).contains(
            "the image makes the claim and the run did not leave it out, yet its round did \
             not answer it"
        ),
        "{why:#}"
    );
}

#[test]
fn a_watch_ends_when_what_it_said_is_enough_or_its_patience_is_over_and_a_halt_ends_it() {
    // Partition of how a watch ends: what it said enough, the patience
    // over first, and a halted machine. Oracle: `until`'s contract --
    // everything it said either way, which ended it told apart, and a
    // halt an error at once, never a patience waited out.
    // Its kernel's Secure Boot verdict first, as every boot says it.
    const SAID: &str = "[    0.000000] Secure boot enabled\nbooting\n";
    let temporary = tempfile::Builder::new()
        .prefix("atomos-watched-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    let serial = at.join("serial.log");
    std::fs::write(&serial, SAID).expect("written");
    say(&at.join("testd.log"), &["TESTD ok a:one [a:1]"]);
    let mut running = heard_on_a_stand_in(at, &serial);
    assert_eq!(
        running
            .watched(
                Heard::Daemon,
                "its answer",
                Timeout::Answer.duration(),
                &[],
                |said| said.contains("TESTD ok a:one")
            )
            .expect("watched"),
        Watched::Enough("TESTD ok a:one [a:1]\n".to_owned())
    );
    assert_eq!(
        running
            .watched(
                Heard::Daemon,
                "a summary",
                std::time::Duration::ZERO,
                &[],
                |said| said.contains("summary")
            )
            .expect("watched"),
        Watched::Waited("TESTD ok a:one [a:1]\n".to_owned())
    );
    // As a hub's line: what its daemon said, however the watch ended.
    assert_eq!(
        running
            .watch("anything", std::time::Duration::ZERO, &[], &mut |_| true)
            .expect("watched"),
        "TESTD ok a:one [a:1]\n"
    );
    assert_eq!(
        running
            .watch("a summary", std::time::Duration::ZERO, &[], &mut |_| false)
            .expect("watched"),
        "TESTD ok a:one [a:1]\n"
    );
    appended(&serial, "[    8.7] reboot: System halted\n");
    let halted = running
        .watch("an answer", Timeout::Boot.duration(), &[], &mut |_| false)
        .expect_err("a halted machine says nothing more")
        .to_string();
    // What both its lines said last, and where all of each is.
    assert_eq!(
        halted,
        format!(
            "gw halted before an answer\nits console said last:\n  [    0.000000] Secure boot \
             enabled\n  booting\n  [    8.7] reboot: System halted\nits daemon said last:\n  TESTD ok a:one [a:1]\nall its console said is \
             in {}\nall its daemon said is in {}",
            serial.display(),
            at.join("testd.log").display()
        )
    );
    drop(running);
}

/// Requirement: a wait on a machine whose test daemon was killed or
/// failed ends at once, naming systemd's line and the kernel's last kill
/// for memory before it -- never a wait of its whole patience on a
/// daemon that answers nothing more (the flagship's breaking run of
/// 2026-12-27). Technique: a stand-in machine's serial log, the lines
/// as the flagship's said them. Oracle: the error, and how long it took.
#[test]
fn a_machine_whose_daemon_ended_is_given_up_at_once_saying_why() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-ended-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    let serial = at.join("serial.log");
    std::fs::write(
        &serial,
        "[  960.2] Out of memory: Killed process 184737 (atomos-testd) total-vm:31272kB\n\
         [  975.4] Out of memory: Killed process 1060 (atomos-testd) total-vm:164112kB\n\
         [  975.6] systemd[1]: atomos-testd.service: Failed with result 'oom-kill'.\n",
    )
    .expect("written");
    let mut running = heard_on_a_stand_in(at, &serial);
    let started = std::time::Instant::now();
    let refused = running
        .until(
            "the summary of what it broke",
            Timeout::Boot.duration(),
            |said| said.contains("TESTD summary"),
        )
        .expect_err("a dead daemon answers nothing")
        .to_string();
    assert!(started.elapsed() < Timeout::Answer.duration(), "{refused}");
    assert!(
        refused.starts_with(
            "gw's test daemon ended before the summary of what it broke: [  975.6] \
             systemd[1]: atomos-testd.service: Failed with result 'oom-kill'.; the kernel's \
             last kill for memory before it: [  975.4] Out of memory: Killed process 1060 \
             (atomos-testd) total-vm:164112kB\n"
        ),
        "{refused}"
    );
    drop(running);
    // A daemon that ended with no kill for memory says its own line alone.
    assert_eq!(
        super::daemon_ended(
            "x\nsystemd[1]: atomos-testd.service: Failed with result 'exit-code'.\n",
            &[]
        )
        .as_deref(),
        Some("systemd[1]: atomos-testd.service: Failed with result 'exit-code'.")
    );
    assert_eq!(super::daemon_ended("TESTD summary 3 2 1\n", &[]), None);
}

/// Requirement: a reboot the test ordered whose machine never comes back
/// -- its order's span never closed -- still ends the wait at its own
/// bound, saying so: the span excuses the daemon's clean end, never the
/// wait. Technique: a stand-in machine's serial log of a stop that
/// started no boot after it, its bound none -- passed as soon as it is
/// read, so that no wall clock is waited on. Oracle: the error, which
/// names the bound and nothing of the daemon.
#[test]
fn a_reboot_that_never_comes_back_ends_the_wait_at_its_bound() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-unreturned-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    let serial = at.join("serial.log");
    std::fs::write(
        &serial,
        "[    0.000000] Secure boot enabled\n\
         [  211.8] atomos-testd[1034]: TESTD rebooting\n\
         [  211.9] systemd[1]: atomos-testd.service: Deactivated successfully.\n",
    )
    .expect("written");
    let mut running = heard_on_a_stand_in(at, &serial);
    running.ordered.borrow_mut().push((0, None));
    let refused = running
        .until(
            "every claim answered again",
            std::time::Duration::ZERO,
            |said| said.contains("TESTD summary"),
        )
        .expect_err("a machine that never came back answers nothing")
        .to_string();
    assert!(
        refused.starts_with("gw did not get as far as every claim answered again in "),
        "{refused}"
    );
    assert!(!refused.contains("test daemon ended"), "{refused}");
    drop(running);
}

/// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (a watch of the daemon's line reads none of the console).
#[test]
fn what_its_console_says_is_never_read_as_its_daemon_s_answer() {
    // Requirement: answers come from the daemon's own line alone
    // (docs/boot/testd.md, "Said on its line"). Technique: partition --
    // an answer on the console only, then on the daemon's line. Oracle:
    // what a watch of the daemon's line reads.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let serial = at.join("serial.log");
    // Its kernel's Secure Boot verdict first, as every boot says it.
    std::fs::write(
        &serial,
        "[    0.000000] Secure boot enabled\n[ 5.1] atomos-testd[9]: TESTD ok a:one [a:1]\nTESTD \
         summary 1 answered\n",
    )
    .expect("written");
    std::fs::write(at.join("testd.log"), b"").expect("written");
    let mut running = heard_on_a_stand_in(at, &serial);
    assert_eq!(
        running
            .watched(
                Heard::Daemon,
                "its summary",
                std::time::Duration::ZERO,
                &[],
                |said| said.contains("TESTD")
            )
            .expect("watched"),
        Watched::Waited(String::new())
    );
    assert_eq!(running.said().expect("read whole"), "");
    // Its console is read as its console, for what it asks.
    assert!(
        running
            .console()
            .expect("under Secure Boot")
            .contains("TESTD summary")
    );
    say(&at.join("testd.log"), &["TESTD summary 1 answered"]);
    assert_eq!(
        running.said().expect("read whole"),
        "TESTD summary 1 answered\n"
    );
    drop(running);
}

/// Verifies: REQ-TEST-3. Technique: fault-injection. Oracle: specification (damage fails the watch, naming the log, where and why; the record the test's own reset cut is excused).
#[test]
fn a_watch_fails_on_damage_on_the_daemon_s_line_but_for_the_record_its_reset_cut() {
    // Requirement: damage on the daemon's line fails what reads it,
    // unless the reset the test pressed caused it. Technique: fault
    // injection -- octets of another writer before the answer; then a
    // record cut short by the reset button the test pressed through a
    // stand-in hypervisor, and the next boot's records. Oracle: the
    // watch's error, as a read's; the answer past the reset's cut.
    use std::io::{BufRead as _, BufReader, Write as _};

    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let log = at.join("testd.log");
    let mut bytes = b"stray".to_vec();
    bytes.extend_from_slice(&records(&["TESTD summary 1 answered"]));
    std::fs::write(&log, &bytes).expect("written");
    let mut running = heard_on_a_stand_in(at, &at.join("serial.log"));
    let refused = running
        .until("its summary", Timeout::Answer.duration(), |said| {
            said.contains("TESTD summary")
        })
        .expect_err("damaged");
    let refused = atomos_error::said(refused.as_ref());
    assert_eq!(
        refused,
        format!(
            "gw's daemon said what is no record on its line, in {}, which no reset the test \
             caused explains:\n  octets 0 to 5: octets that begin no record",
            log.display()
        )
    );
    let read = running.said().expect_err("damaged");
    assert_eq!(atomos_error::said(read.as_ref()), refused);
    drop(running);
    // Its reset button pressed by the test: declared before it is.
    let other = tempfile::tempdir().expect("a directory of the test's own");
    let at = other.path();
    let log = at.join("testd.log");
    say(&log, &["TESTD summary 1 answered"]);
    let mut running = heard_on_a_stand_in(at, &at.join("serial.log"));
    let listener = std::os::unix::net::UnixListener::bind(
        running.directory.address(&running.qmp).expect("an address"),
    )
    .expect("bound");
    let qemu = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("connected");
        let mut writer = stream.try_clone().expect("cloned");
        let mut reader = BufReader::new(stream);
        writer
            .write_all(b"{\"QMP\": {\"version\": {}}}\n")
            .expect("greeted");
        let mut heard = Vec::new();
        for _ in 0..2 {
            let mut line = String::new();
            reader.read_line(&mut line).expect("heard");
            heard.push(line.trim().to_owned());
            writer.write_all(b"{\"return\": {}}\n").expect("answered");
        }
        heard
    });
    running.reset().expect("pressed");
    assert_eq!(
        qemu.join().expect("asked")[1],
        r#"{"execute":"system_reset"}"#
    );
    let cut = records(&[&format!("TESTD ok a:long [a:{}]", "9".repeat(200))]);
    written(&log, &cut[..40]);
    say(&log, &["TESTD booted 2", "TESTD summary 1 answered"]);
    assert_eq!(
        running
            .until("its summary again", Timeout::Answer.duration(), |said| {
                said.matches("TESTD summary").count() == 2
            })
            .expect("past the reset's cut"),
        "TESTD summary 1 answered\nTESTD booted 2\nTESTD summary 1 answered\n"
    );
    drop(running);
}

/// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (no line: nothing said, a watch refused at once, the console still watched).
#[test]
fn a_machine_without_a_line_to_its_daemon_is_never_waited_for_to_say_one() {
    // Partition: no daemon's line, where a neighbour that is no hub has
    // none. Oracle: `said` is nothing, a watch of the daemon's line an
    // error at once, a tell refused -- and its console watched still.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let serial = at.join("serial.log");
    std::fs::write(&serial, "atomos-init: up\n").expect("written");
    let mut running = running_on_a_stand_in(at, &serial);
    assert_eq!(running.said().expect("nothing to read"), "");
    let started = std::time::Instant::now();
    let refused = running
        .until("its summary", Timeout::Boot.duration(), |_| true)
        .expect_err("no line")
        .to_string();
    assert!(started.elapsed() < Timeout::Answer.duration());
    assert_eq!(refused, "gw has no line its daemon says anything on");
    assert_eq!(
        running.tell("ask").expect_err("no line").to_string(),
        "gw has no line to its daemon"
    );
    assert_eq!(
        running
            .until_heard(
                Heard::Console,
                "its start",
                Timeout::Answer.duration(),
                |said| said.contains("atomos-init")
            )
            .expect("its console"),
        "atomos-init: up\n"
    );
    // Waited out on its console: its console's words alone.
    let waited = running
        .until_heard(Heard::Console, "a halt", std::time::Duration::ZERO, |_| {
            false
        })
        .expect_err("waited out")
        .to_string();
    assert_eq!(
        waited,
        format!(
            "gw did not get as far as a halt in 0.0 s\nits console said last:\n  \
             atomos-init: up\nall its console said is in {}",
            at.join("serial.log").display()
        )
    );
    drop(running);
}

/// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (QEMU's words and both lines; a record left unfinished by it an error).
#[test]
fn a_machine_whose_qemu_stopped_is_said_with_qemu_s_words_and_both_lines() {
    // Partition of how a watch ends: QEMU stopped -- its daemon's last
    // record whole, then not. Oracle: `until`'s contract -- what QEMU
    // said, and what both lines said last; REQ-TEST-3 -- a record a
    // machine that ended left unfinished fails the read.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    std::fs::write(at.join("qemu.log"), "qemu: could not open the disk\n").expect("written");
    let mut running = heard_on_a_stand_in(at, &at.join("serial.log"));
    running.guest.stopped();
    running.guest = atomos_qemu::machine::Hypervisor::adopted(
        atomos_testkit::run::command("true")
            .spawn()
            .expect("true runs"),
    )
    .expect("held by its pidfd");
    let said = running
        .until("its summary", Timeout::Answer.duration(), |_| false)
        .expect_err("stopped")
        .to_string();
    assert_eq!(
        said,
        format!(
            "gw stopped (exit status: 0) before its summary\nQEMU said:\n  qemu: could not \
             open the disk\nall its console said is in {}\nall its daemon said is in {}",
            at.join("serial.log").display(),
            at.join("testd.log").display()
        )
    );
    // Its daemon's last record left unfinished as QEMU ended: no more of
    // it comes, and a read and a watch alike fail on it.
    let summary = records(&["TESTD summary 1 answered"]);
    written(&at.join("testd.log"), &summary[..10]);
    let unfinished = format!(
        "gw's daemon said what is no record on its line, in {}, which no reset the test \
         caused explains:\n  octets 0 to 10: a record not whole where the machine's QEMU \
         has ended",
        at.join("testd.log").display()
    );
    let read = running.said().expect_err("unfinished");
    assert_eq!(atomos_error::said(read.as_ref()), unfinished);
    let watched = running
        .until("its summary", Timeout::Answer.duration(), |_| true)
        .expect_err("unfinished");
    assert_eq!(atomos_error::said(watched.as_ref()), unfinished);
    drop(running);
}

/// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (one error, said by a tell and a watch alike).
#[test]
fn a_line_to_its_daemon_never_connected_refuses_a_tell_and_a_watch_alike() {
    // Partition: the line's socket outside the run's directory, which
    // its thread never connects. Oracle: one error, said by both.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let mut running = running_on_a_stand_in(at, &at.join("serial.log"));
    let elsewhere = PathBuf::from("/elsewhere/asked.sock");
    running.daemon = Some(taken_up(
        &running,
        Line::connected(at, elsewhere, at.join("testd.log")).expect("connecting"),
    ));
    let refused = atomos_error::said(running.tell("ask").expect_err("never connected").as_ref());
    let watched = atomos_error::said(
        running
            .until("its summary", Timeout::Answer.duration(), |_| true)
            .expect_err("never connected")
            .as_ref(),
    );
    assert_eq!(watched, refused);
    assert!(
        refused.starts_with("the line to gw's daemon at /elsewhere/asked.sock: "),
        "{refused}"
    );
    drop(running);
}

/// The question `running` waits to answer dated [`READ_AFTER`] back,
/// as though the console agent had had the while it takes to read the
/// line: set, rather than waited out.
fn asked_a_while_ago(running: &mut Running) {
    let typing = running.typing.as_mut().expect("a passphrase to type");
    let since = typing.asked.expect("a question waiting");
    typing.asked = Some(
        since
            .checked_sub(READ_AFTER)
            .expect("a moment after the boot"),
    );
}

#[test]
fn a_machine_that_halted_is_given_up_at_once_saying_so() {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-halted-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    let serial = at.join("serial.log");
    std::fs::write(
        &serial,
        "[    6.9] atomos-keyring[525]: the device vault: Permission denied\n\
         [    8.7] reboot: System halted\n",
    )
    .expect("written");
    // QEMU goes on running a halted machine.
    let mut running = heard_on_a_stand_in(at, &serial);
    let started = std::time::Instant::now();
    let refused = running
        .until(
            "the summary of its answers",
            Timeout::Boot.duration(),
            |said| said.contains("TESTD summary"),
        )
        .expect_err("a halted machine answers nothing")
        .to_string();
    assert!(started.elapsed() < Timeout::Answer.duration(), "{refused}");
    assert!(
        refused.starts_with("gw halted before the summary of its answers\n"),
        "{refused}"
    );
    assert!(refused.contains("Permission denied"), "{refused}");
    drop(running);
}

#[test]
fn every_machine_starts_on_a_fresh_tpm_of_its_own_gone_with_it() {
    // swtpm, which the mechanism and coverage stages require
    // (ci/host-setup.sh installs it), as every machine's TPM. A shallow
    // directory (§5d rule 31): the test connects to its socket by its
    // path.
    let temporary =
        atomos_testkit::shallow::directory("tpm").expect("a directory of the test's own");
    let at = temporary.path();
    let firmware = super::Firmware::enforcing_unread(b"the store".to_vec());
    let named = |name| Machine {
        name,
        ..gateway(&firmware)
    };
    let machine = named("gw");
    // What a start of the same machine before left of its TPM: a
    // machine's TPM is as fresh as its disk at every start.
    let state = at.join("gw.tpm");
    let earlier = b"an earlier start's".as_slice();
    std::fs::create_dir_all(&state).expect("made");
    std::fs::write(state.join("tpm2-00.permall"), earlier).expect("written");
    let super::Readied {
        variables,
        emulator,
    } = machine.readied(at).expect("readied");
    assert_eq!(variables, at.join("gw.vars.fd"));
    assert_eq!(std::fs::read(&variables).expect("written"), b"the store");
    // Manufactured afresh: its own seeds and endorsement keys, nothing
    // an earlier start left, certified by the run's authority.
    let seeds = std::fs::read(state.join("tpm2-00.permall")).expect("manufactured");
    assert_ne!(seeds, earlier, "nothing an earlier start left");
    let said = std::fs::read_to_string(at.join("gw.tpm.log")).expect("what it says");
    for manufactured in [
        "Successfully created EK certificate locally.",
        "Successfully created platform certificate locally.",
        "Successfully activated PCR banks sha256,sha384 among ",
        "Successfully authored TPM state.",
    ] {
        assert!(said.contains(manufactured), "{manufactured:?} in:\n{said}");
    }
    let authority = at.join("tpm-manufacturer/issuercert.pem");
    let certified_by = std::fs::read(&authority).expect("the run's authority");
    assert!(
        std::os::unix::net::UnixStream::connect(at.join("gw.tpm.sock")).is_ok(),
        "swtpm takes connections"
    );
    assert_eq!(emulator.tpm.state(), state);
    assert!(!atomos_testkit::run::has_ended(&emulator.process).expect("asked"));
    // Another machine of the run: a TPM of its own, made by the same
    // authority.
    let neighbour = named("files").readied(at).expect("readied");
    let theirs = std::fs::read(at.join("files.tpm/tpm2-00.permall")).expect("manufactured");
    assert_ne!(theirs, seeds, "one TPM's seeds are another's");
    assert_eq!(
        std::fs::read(&authority).expect("kept"),
        certified_by,
        "one authority a run"
    );
    drop(neighbour);
    let pid = emulator.process.id();
    drop(emulator);
    assert!(
        !state.exists() && !at.join("gw.tpm.sock").exists(),
        "its state gone with it"
    );
    // Stopped and waited for: no process of its number left.
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "swtpm stopped"
    );
    // Where its TPM cannot be started, said as its TPM's: its state a
    // file, which is no directory to take away.
    std::fs::write(&state, b"").expect("written");
    let refused = machine.readied(at).expect_err("no TPM");
    let said = atomos_error::said(refused.as_ref());
    assert!(
        said.starts_with("starting gw's TPM: making its state in "),
        "{said}"
    );
    std::fs::remove_file(&state).expect("removed");
    // Where its variables cannot be written, nothing is started.
    let nowhere = at.join("missing");
    let refused = machine.readied(&nowhere).expect_err("no directory");
    let said = atomos_error::said(refused.as_ref());
    assert!(said.contains("writing the firmware's variables"), "{said}");
    // A machine whose name no TPM can take is refused, saying so.
    let refused = Machine {
        name: "g,w",
        ..machine
    }
    .readied(at)
    .expect_err("no TPM can be called that");
    let said = atomos_error::said(refused.as_ref());
    assert!(
        said.contains("a TPM cannot be called \"g,w.tpm\""),
        "{said}"
    );
}

#[test]
fn a_tpm_whose_state_cannot_be_made_manufactured_or_said_is_not_started() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let tpm = || atomos_qemu::tpm::Tpm::named(at, "gw.tpm").expect("a name");
    let said = |refused: anyhow::Error| atomos_error::said(refused.as_ref());
    // Its state a file, which is no directory to take away.
    std::fs::write(at.join("gw.tpm"), b"").expect("written");
    let refused = super::emulated(tpm()).expect_err("no state");
    assert!(said(refused).starts_with("making its state in "));
    std::fs::remove_file(at.join("gw.tpm")).expect("removed");
    // A directory where its log would be.
    std::fs::create_dir(at.join("gw.tpm.log")).expect("made");
    let refused = super::emulated(tpm()).expect_err("no log");
    assert!(said(refused).starts_with("creating "));
    let refused =
        super::manufactured(&tpm(), Timeout::Answer.duration()).expect_err("no log to add to");
    assert!(said(refused).starts_with("opening "));
    std::fs::remove_dir(at.join("gw.tpm.log")).expect("removed");
    // A name so long that even its directory's descriptor leaves its
    // socket no address: its state made and manufactured -- swtpm is
    // told names -- and its socket refused, said.
    let long = format!("{}.tpm", "n".repeat(95));
    let refused =
        said(super::emulated(Tpm::named(at, &long).expect("a name")).expect_err("no socket"));
    assert!(refused.starts_with("listening on "), "{refused}");
    assert!(
        refused.contains("and a socket's address holds 107"),
        "{refused}"
    );
    assert!(
        at.join(&long).join("tpm2-00.permall").is_file(),
        "manufactured"
    );
    // No state readied for it: swtpm_setup refuses, in its words.
    std::fs::remove_dir_all(at.join("gw.tpm")).expect("removed");
    let refused = said(
        super::manufactured(&tpm(), Timeout::Answer.duration()).expect_err("nowhere to make it"),
    );
    assert!(
        refused.starts_with(&format!(
            "/usr/bin/swtpm_setup manufacturing {}: it ended (exit status: 1)\n",
            at.join("gw.tpm").display()
        )),
        "{refused}"
    );
}

#[test]
fn a_machine_of_the_longest_name_beside_the_image_under_a_deep_cache_starts_on_its_tpm() {
    // A run under a cache whose path alone is longer than a socket's
    // address holds, and a machine of the project's beside the image
    // with the longest name a machine has: once refused as "path must
    // be shorter than SUN_LEN" (2026-12-17).
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let run = deep_run(&temporary);
    let beside = run.join("beside");
    let name = longest_name();
    let firmware = super::Firmware::enforcing_unread(b"the store".to_vec());
    let line = SecretBox::new(Box::from("its passphrase"));
    let installed = run.join("setup.credential");
    let machine = Machine {
        name: &name,
        // Its passphrase typed at its console, a line to its daemon and
        // one it reads the world's time on: every socket a machine has.
        vault: Some(Opened {
            installed: &installed,
            by: By::Typed(&line),
        }),
        lines: Lines {
            asked: Some(Arc::default()),
            timekeeping: Some(run.join("image.qmp.sock")),
        },
        cards: vec![card(
            "52:54:00:00:30:01",
            None,
            &run.join("lan-0.card.sock").display().to_string(),
        )],
        ..gateway(&firmware)
    };
    // Its TPM manufactured, and swtpm started on its socket.
    let super::Readied {
        variables,
        mut emulator,
    } = machine.readied(&beside).expect("readied");
    assert!(!atomos_testkit::run::has_ended(&emulator.process).expect("asked"));
    let directory = Directory::open(&run).expect("the run's directory");
    let tpm = emulator.tpm.socket();
    assert!(tpm.as_os_str().len() > atomos_qemu::directory::ADDRESS_LENGTH);
    assert!(
        std::os::unix::net::UnixStream::connect(directory.address(&tpm).expect("an address"))
            .is_ok(),
        "swtpm takes connections"
    );
    // QEMU, started in the run's directory, handed each socket it
    // serves and told each other by its name there, the longest well
    // within what an address holds; and each reached from here through
    // the directory's descriptor.
    let described = machine.described(&run, &beside, &variables, &emulator.tpm);
    let told = described.arguments().expect("told");
    let served: Vec<PathBuf> = described
        .served()
        .expect("served")
        .into_iter()
        .map(|served| served.socket)
        .collect();
    assert_eq!(
        served,
        [
            beside.join(format!("{name}.serial.sock")),
            described.monitor.clone(),
            beside.join(format!("{name}.asked.sock")),
            beside.join(format!("{name}.clock.sock")),
        ]
    );
    let mut sockets = served.clone();
    sockets.extend([tpm, run.join("lan-0.card.sock")]);
    for socket in &sockets {
        let named = socket
            .strip_prefix(&run)
            .expect("below the run's directory");
        assert_eq!(
            told.iter()
                .any(|said| said.contains(&format!("={},", named.display()))
                    || said.ends_with(&format!("={}", named.display()))),
            !served.contains(socket),
            "{} in {told:?}",
            named.display()
        );
        let address = directory.address(socket).expect("an address");
        assert!(
            address.as_os_str().len() <= atomos_qemu::directory::ADDRESS_LENGTH,
            "{}",
            address.display()
        );
    }
    assert!(
        !told
            .iter()
            .any(|said| said.contains("path=/") && said.contains(".sock")),
        "no socket by its path: {told:?}"
    );
    // The world's clock answered on its port, which only the machine
    // that keeps one has.
    machine
        .timekept(&run, &described)
        .expect("answered from a thread of its own");
    gateway(&firmware)
        .timekept(&run, &described)
        .expect("nothing to answer");
    emulator.stopped();
    assert!(!emulator.tpm.state().exists(), "its state gone with it");
}

#[test]
#[ignore = "an oracle: needs swtpm, swtpm_setup and the pinned tpm2-tools, and the mechanism stage runs it"]
fn every_machine_s_tpm_is_manufactured_as_a_pc_s_by_what_tpm2_tools_ask() {
    // The TCG PC Client profile's TPM, as tpm2-tools read it of the state
    // a machine starts on: SHA-256 and SHA-384 active and SHA-1 not, the
    // RSA and the ECC endorsement keys at their TCG handles, each
    // certified at its NV index, the platform as well, written by the
    // platform and locked -- by the run's authority, not the host's.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let tpm = atomos_qemu::tpm::Tpm::named(at, "gw.tpm").expect("a name");
    tpm.readied().expect("readied");
    super::manufactured(&tpm, Timeout::Answer.duration()).expect("manufactured");
    let served = atomos_testkit::qemu::Served::of(&tpm);
    // The image's tpm2-tools, Debian's pinned (decision 0077).
    let asked = |tool: &str, arguments: &[&str]| {
        let out = served
            .told(atomos_testkit::run::pinned(tool))
            .args(arguments)
            .output()
            .expect("the tool runs");
        assert!(out.status.success(), "{tool} {arguments:?}: {out:?}");
        out.stdout
    };
    let text = |bytes: Vec<u8>| String::from_utf8(bytes).expect("text");
    let all = "[ 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, \
               21, 22, 23 ]";
    assert_eq!(
        text(asked("tpm2_getcap", &["pcrs"])),
        format!(
            "selected-pcrs:\n  - sha1: [ ]\n  - sha256: {all}\n  - sha384: {all}\n  \
             - sha512: [ ]\n"
        )
    );
    assert_eq!(
        text(asked("tpm2_getcap", &["handles-persistent"])),
        "- 0x81010001\n- 0x81010016\n"
    );
    assert_eq!(
        text(asked("tpm2_getcap", &["handles-nv-index"])),
        "- 0x1C00002\n- 0x1C00016\n- 0x1C08000\n"
    );
    for index in ["0x1c00002", "0x1c00016", "0x1c08000"] {
        let public = text(asked("tpm2_nvreadpublic", &[index]));
        for attribute in ["writelocked", "platformcreate", "ppwrite"] {
            assert!(
                public.contains(attribute),
                "{index}: {attribute}:\n{public}"
            );
        }
        // A certificate, issued by the run's authority.
        let certificate = asked("tpm2_nvread", &[index]);
        assert_eq!(certificate.first(), Some(&0x30), "{index}: DER");
        assert!(
            certificate
                .windows(b"swtpm-localca".len())
                .any(|name| name == b"swtpm-localca"),
            "{index}: issued by the run's authority"
        );
    }
    assert!(at.join("tpm-manufacturer/signkey.pem").is_file());
}

#[test]
fn a_program_that_ends_badly_is_said_with_its_words_and_one_that_ends_well_is_not() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let log = temporary.path().join("gw.tpm.log");
    let started = |script: &str| {
        atomos_testkit::run::command("sh")
            .args(["-c", script])
            .stderr(std::fs::File::create(&log).expect("the log"))
            .spawn()
            .expect("sh runs")
    };
    let refused = super::ended(
        Ok(started("echo 'Error: the state is not there' >&2; exit 1")),
        &log,
        Timeout::Answer.duration(),
    )
    .expect_err("it ended badly")
    .to_string();
    assert!(
        refused.starts_with("it ended (exit status: 1)\n"),
        "{refused}"
    );
    assert!(
        refused.contains("Error: the state is not there"),
        "{refused}"
    );
    assert!(
        super::ended(Ok(started("true")), &log, Timeout::Answer.duration()).is_ok(),
        "it ended well"
    );
    // And one that never started: said so, with why.
    let never = atomos_testkit::run::command(temporary.path().join("nothing")).spawn();
    let refused = atomos_error::said(
        super::ended(never, &log, Timeout::Answer.duration())
            .expect_err("not started")
            .as_ref(),
    );
    assert!(
        refused.starts_with("starting it: ") && refused.contains("No such file"),
        "{refused}"
    );
}

#[test]
fn a_program_that_does_not_end_is_stopped_once_its_patience_is_spent() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let program = atomos_testkit::run::command("sleep")
        .arg("60")
        .spawn()
        .expect("sleep runs");
    let pid = program.id();
    let refused = super::ended(
        Ok(program),
        &temporary.path().join("nothing.log"),
        std::time::Duration::ZERO,
    )
    .expect_err("it did not end")
    .to_string();
    assert_eq!(refused, "it did not end in 0.0 s");
    assert!(
        !Path::new(&format!("/proc/{pid}")).exists(),
        "stopped and waited for"
    );
}

#[test]
fn a_machine_stopped_takes_its_tpm_with_it() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let running = running_on_a_stand_in(at, &at.join("serial.log"));
    let state = running.tpm.tpm.state();
    std::fs::create_dir_all(&state).expect("its state");
    let (guest, tpm) = (running.guest.pid(), running.tpm.process.id());
    drop(running);
    for pid in [guest, tpm] {
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "{pid} stopped and waited for"
        );
    }
    assert!(!state.exists(), "its TPM's state taken away");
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

#[test]
fn a_line_said_to_the_daemon_is_answered_by_what_it_says_after_it() {
    use std::io::{BufRead as _, Write as _};
    let temporary = tempfile::Builder::new()
        .prefix("atomos-told-")
        .tempdir()
        .expect("a directory of the test's own");
    // Under a deep cache, the line of a machine of the longest name:
    // reached through the run's directory's descriptor.
    let run = deep_run(&temporary);
    let at = run.as_path();
    let socket = at.join(format!("{}.asked.sock", longest_name()));
    let testd = at.join("testd.log");
    // Said before the line was: not its answer.
    let serial = at.join("serial.log");
    std::fs::write(&serial, BOOTED).expect("written");
    say(&testd, &["TESTD broke a:b"]);
    let directory = Directory::open(at).expect("the run's directory");
    let listener =
        std::os::unix::net::UnixListener::bind(directory.address(&socket).expect("an address"))
            .expect("the line");
    // A whole record said in the same write as the cut one: the reader
    // asks of it whether it answers, and so says that it looked at the log
    // while the last record was cut -- the event the daemon waits for
    // before it says the rest.
    let beside = "TESTD heard a:b";
    let (looked, look) = std::sync::mpsc::channel();
    let daemon = {
        let testd = testd.clone();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("connected");
            let mut heard = String::new();
            std::io::BufReader::new(stream)
                .read_line(&mut heard)
                .expect("a line");
            let mut log = std::fs::OpenOptions::new()
                .append(true)
                .open(&testd)
                .expect("the log");
            // A record not whole yet, as QEMU hands it over in parts,
            // and then the rest of it.
            let answer = records(&[beside, "TESTD broke a:b\tit could not be broken: no"]);
            let (first, rest) = answer.split_at(answer.len() - 3);
            log.write_all(first).expect("written");
            log.flush().expect("flushed");
            atomos_testkit::waited::received(&look, Timeout::Answer)
                .expect("the reader's look while the record is cut, within Timeout::Answer");
            log.write_all(rest).expect("written");
            heard
        })
    };
    let mut running = Running {
        name: "gw".to_owned(),
        directory,
        guest: stand_in_qemu(),
        tpm: stand_in_tpm(at),
        serial: followed(&serial),
        errors: at.join("qemu.log"),
        qmp: at.join("qmp.sock"),
        typing: None,
        daemon: None,
        clock: super::Clock::Real,
        sealing: false,
        ordered: std::cell::RefCell::new(Vec::new()),
        secure_boot: (Verdict::Enabled, at.join("gw.vars.fd")),
    };
    running.daemon = Some(taken_up(
        &running,
        Line::connected(at, socket, testd).expect("connecting"),
    ));
    let answer = running
        .told("break a:b", Timeout::Answer.duration(), |line| {
            if line == beside {
                // Told at each look that finds it; the daemon hears the
                // first.
                let _ = looked.send(());
            }
            line.starts_with("TESTD broke a:b")
        })
        .expect("answered");
    assert_eq!(answer, "TESTD broke a:b\tit could not be broken: no");
    assert_eq!(daemon.join().expect("the daemon"), "break a:b\n");
    drop(running);
}

#[test]
fn a_machine_under_qemu_is_asked_as_any_round_asks_one() {
    // Requirement: a round and a disturbance ask a machine under QEMU
    // through [`Asked`] (M3.175), as they ask a stand-in. Technique:
    // interface test against a stand-in daemon on the machine's line;
    // oracle: what the daemon heard and what it said on its line, its
    // console's lines none of it.
    use std::io::BufRead as _;

    let temporary = tempfile::Builder::new()
        .prefix("atomos-asked-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    let socket = at.join("gw.asked.sock");
    let serial = at.join("serial.log");
    let testd = at.join("testd.log");
    std::fs::write(&serial, BOOTED).expect("written");
    let listener = std::os::unix::net::UnixListener::bind(&socket).expect("the line");
    let daemon = {
        let testd = testd.clone();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("connected");
            let mut heard = Vec::new();
            for line in std::io::BufReader::new(stream).lines().take(2) {
                let line = line.expect("a line");
                let answer = if line == "ask" {
                    "TESTD summary 1".to_owned()
                } else {
                    format!("TESTD ok {}", line.trim_start_matches("ask "))
                };
                say(&testd, &[&answer]);
                heard.push(line);
            }
            heard
        })
    };
    let mut running = running_on_a_stand_in(at, &serial);
    running.daemon = Some(taken_up(
        &running,
        Line::connected(at, socket, testd).expect("connecting"),
    ));
    let asked: &mut dyn Asked = &mut running;
    asked.tell("ask").expect("said");
    let round = asked
        .until("its round", Timeout::Answer.duration(), &|said| {
            said.contains("TESTD summary")
        })
        .expect("its round");
    assert_eq!(round, "TESTD summary 1\n");
    let answer = asked
        .told("ask a:b", Timeout::Answer.duration(), &|line| {
            line.starts_with("TESTD ok a:b")
        })
        .expect("answered");
    assert_eq!(answer, "TESTD ok a:b");
    assert_eq!(
        asked.said().expect("read whole"),
        "TESTD summary 1\nTESTD ok a:b\n"
    );
    assert_eq!(daemon.join().expect("the daemon"), ["ask", "ask a:b"]);
    drop(running);
}

/// State transition, oracle `inotify(7)` through the serial line's
/// follower: a line the machine says once the watch waits wakes it long
/// before its patience, the line cut by QEMU's writes waited past until
/// it ends.
#[test]
fn a_watch_is_woken_by_the_line_the_machine_says_long_before_its_patience() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let serial = at.join("serial.log");
    let mut running = running_on_a_stand_in(at, &serial);
    let (say, said) = std::sync::mpsc::channel::<&'static str>();
    let machine = std::thread::spawn(move || {
        for piece in said {
            appended(&serial, piece);
        }
    });
    for piece in [BOOTED, "booting\nTESTD sum", "mary 1\n"] {
        say.send(piece).expect("the machine listens");
    }
    let patience = Timeout::Boot.duration();
    let began = std::time::Instant::now();
    let watched = running
        .watched(Heard::Console, "its summary", patience, &[], |said| {
            said.lines().any(|line| line == "TESTD summary 1")
        })
        .expect("watched");
    assert!(
        began.elapsed() < patience,
        "woken by the line, not the patience"
    );
    assert_eq!(
        watched,
        Watched::Enough(format!("{BOOTED}booting\nTESTD summary 1\n"))
    );
    drop(say);
    machine.join().expect("the machine");
    drop(running);
}

/// State transition, oracle `pidfd_open(2)`: QEMU's end ends a watch at
/// once, long before its patience, saying how it ended and what it said
/// last.
#[test]
fn a_watch_ends_at_once_when_qemu_ends_saying_how() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let serial = at.join("serial.log");
    std::fs::write(&serial, "qemu: could not load the firmware\n").expect("said");
    let mut running = running_on_a_stand_in(at, &serial);
    running.guest = atomos_qemu::machine::Hypervisor::adopted(
        atomos_testkit::run::command("sh")
            .args(["-c", "exit 3"])
            .spawn()
            .expect("sh runs"),
    )
    .expect("held by its pidfd");
    let patience = Timeout::Boot.duration();
    let began = std::time::Instant::now();
    let stopped = running
        .watched(Heard::Console, "its summary", patience, &[], |_| false)
        .expect_err("QEMU ended")
        .to_string();
    assert!(
        began.elapsed() < patience,
        "woken by the end, not the patience"
    );
    assert!(
        stopped.starts_with("gw stopped (exit status: 3) before its summary\n"),
        "{stopped}"
    );
    assert!(stopped.contains("could not load the firmware"), "{stopped}");
    drop(running);
}

/// State transition of a passphrase asked for at the console, oracle
/// the console's own pacing ([`READ_AFTER`]): the watch, nothing else
/// said, wakes when the passphrase is due, types it, and is woken again
/// by what the machine says once it is typed.
#[test]
fn a_passphrase_asked_for_is_typed_when_it_is_due_though_nothing_else_is_said() {
    use std::io::Read as _;
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let serial = at.join("serial.log");
    std::fs::write(&serial, format!("booting\n{ASKED}\n")).expect("asked");
    let socket = at.join("serial.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).expect("the line");
    let mut running = running_on_a_stand_in(at, &serial);
    running.typing = Typing::at(
        Some(Opened {
            installed: &at.join("setup.credential"),
            by: By::Typed(&SecretBox::new(Box::from("abc123"))),
        }),
        Some(socket),
    );
    // The console, played: what is typed read, and the vault opened.
    let console = std::thread::spawn(move || {
        let (mut line, _) = listener.accept().expect("connected");
        let mut typed = [0_u8; 7];
        line.read_exact(&mut typed).expect("typed");
        appended(&serial, "the vault is open\n");
        typed
    });
    let patience = Timeout::Boot.duration();
    let began = std::time::Instant::now();
    let watched = running
        .watched(Heard::Console, "its vault", patience, &[], |said| {
            said.contains("the vault is open")
        })
        .expect("watched");
    assert!(matches!(watched, Watched::Enough(_)), "{watched:?}");
    let elapsed = began.elapsed();
    assert!(elapsed >= READ_AFTER, "typed once it was due: {elapsed:?}");
    assert!(
        elapsed < patience,
        "woken when it was due, not at the patience"
    );
    assert_eq!(&console.join().expect("the console"), b"abc123\r");
    drop(running);
}

/// Requirement: a machine whose QEMU stopped before what was waited for
/// is said by how it ended -- the code it exited with, or the signal that
/// ended it and whether its memory was dumped. Technique: equivalence
/// partitioning over a child's ends. Oracle: waitid(2)'s `CLD_EXITED`,
/// `CLD_KILLED` and `CLD_DUMPED`; signal(7)'s names.
#[test]
fn a_qemu_that_stopped_is_said_by_how_it_ended() {
    use atomos_syscall::process::ChildStatus;
    use atomos_syscall_process::process::Signal;
    assert_eq!(super::ended_as(ChildStatus::Exited(1)), "exit status: 1");
    assert_eq!(
        super::ended_as(ChildStatus::Killed(Signal::KILL)),
        "signal: SIGKILL"
    );
    assert_eq!(
        super::ended_as(ChildStatus::Dumped(Signal::SYS)),
        "signal: SIGSYS, its memory dumped"
    );
}

/// Requirement: each reboot or stop the test orders is known by where in
/// the machine's console it began and ended, so that its daemon's end
/// within one is that order's, never the daemon's death. Technique: state
/// transition -- no order standing, or one -- told in place, or no more.
/// Oracle: `Running::ordered`'s documentation.
#[test]
fn an_ordered_reboot_begins_where_none_stands_and_ends_once_told_no_more() {
    let mut ordered = Vec::new();
    super::ordering(&mut ordered, false, 5);
    assert!(ordered.is_empty(), "nothing standing to end: {ordered:?}");
    super::ordering(&mut ordered, true, 10);
    assert_eq!(ordered, [(10, None)]);
    super::ordering(&mut ordered, true, 20);
    assert_eq!(ordered, [(10, None)], "told again, the same order");
    super::ordering(&mut ordered, false, 30);
    assert_eq!(ordered, [(10, Some(30))]);
    super::ordering(&mut ordered, false, 40);
    assert_eq!(ordered, [(10, Some(30))], "ended once");
    super::ordering(&mut ordered, true, 50);
    assert_eq!(ordered, [(10, Some(30)), (50, None)]);
}

/// Verifies: REQ-TEST-851. Technique: state-transition. Oracle: specification (lent once its round is read; the run's again, for good, at its word, its cables, its reset button, its pause, how it reboots or its stop; a word before the lending takes nothing from it).
#[test]
fn the_run_lends_the_line_once_it_read_the_round_and_takes_it_back_as_it_acts() {
    // State transition of whose turn it is on a machine's line
    // (`DaemonLine`): the run's, lent to the hub's pulls, and the run's
    // again by its word, its cables, its reset button, its pause or how it
    // reboots -- and lent only once; a word before the lending leaves the
    // line to be lent. Oracle: the turn the line says after each, and a
    // machine without a line lending nothing.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let mut running = unaskable(at);
    running.lend();
    running.take_back();
    running.pulls_served().expect("no line, nothing to serve");
    assert!(pulling_daemon(&running).is_none());
    running.daemon = Some(taken_up(&running, unconnected(at.join("testd.log"))));
    let line = running.daemon().expect("its line");
    assert!(!line.lent() && !line.taken_back());
    // A word before the round is read: the line never lent, the run's
    // already, and lent all the same once the round is read.
    let _unheard = running.tell("before");
    assert!(!line.lent() && !line.taken_back());
    running.lend();
    assert!(line.lent() && !line.taken_back());
    // Its word: said or not -- nothing listens here -- the line is the
    // run's again, and lent no more.
    let _unheard = running.tell("ask");
    assert!(!line.lent() && line.taken_back());
    running.lend();
    assert!(line.taken_back());
    for acts in [
        |running: &mut Running| running.cable(0, false),
        |running: &mut Running| running.reset(),
        |running: &mut Running| running.paused(true),
        |running: &mut Running| running.reboots_in_place(true),
    ] {
        running.daemon = Some(taken_up(&running, unconnected(at.join("testd.log"))));
        let line = running.daemon().expect("its line");
        running.lend();
        assert!(line.lent());
        // Its hypervisor's socket has no address here: the act is refused,
        // and the line the run's all the same.
        assert!(acts(&mut running).is_err());
        assert!(line.taken_back());
    }
    // Stopped while its line is lent, as a run that failed meanwhile stops
    // it: the line let go first, the run's for good.
    running.daemon = Some(taken_up(&running, unconnected(at.join("testd.log"))));
    let line = running.daemon().expect("its line");
    running.lend();
    drop(running);
    assert!(line.taken_back() && !line.lent());
}

/// The line a hub of machines beside it waits on, as the pulls ask a
/// machine under QEMU for it ([`super::super::pulling::Beside`]).
fn pulling_daemon(running: &Running) -> Option<Arc<DaemonLine>> {
    super::super::pulling::Beside::daemon(running)
}

/// Verifies: REQ-TEST-851. Technique: fault-injection. Oracle: specification (the run's word on a lent line answered by its own answer, never the pull's said while it waited).
#[test]
fn a_line_told_while_a_pull_is_under_way_is_answered_by_its_own_answer() {
    // Requirement (pullasks' finding 3): the run's word on a line it lent
    // waits for the pull under way, and what it then reads as its answer
    // is said after its word -- never the pull's answer, said while it
    // waited. Technique: a stand-in daemon on a real socket; the pull's
    // answer said only once the run waits to take its line back. Oracle:
    // the answer the run reads, with an `answered` loose enough to take
    // either, and what the daemon heard.
    use std::io::BufRead as _;

    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let socket = at.join("gw.asked.sock");
    let testd = at.join("testd.log");
    let serial = at.join("serial.log");
    let listener = std::os::unix::net::UnixListener::bind(&socket).expect("the line");
    let daemon = {
        let testd = testd.clone();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("connected");
            let mut heard = Vec::new();
            // The pull's ask and the run's: the line stays open while QEMU's
            // end -- this test's -- does.
            for asked in std::io::BufReader::new(stream)
                .lines()
                .map_while(Result::ok)
                .take(2)
            {
                if asked == "ask a:b" {
                    say(&testd, &["TESTD ok a:b [x]"]);
                }
                heard.push(asked);
            }
            heard
        })
    };
    let mut running = running_on_a_stand_in(at, &serial);
    running.daemon = Some(taken_up(
        &running,
        Line::connected(at, socket, testd.clone()).expect("connecting"),
    ));
    let line = running.daemon().expect("its line");
    running.lend();
    line.ask("ask backup:pulled/files").expect("a pull asked");
    let answer = std::thread::scope(|scope| {
        scope.spawn(|| {
            let until = std::time::Instant::now() + Timeout::Answer.duration();
            while !line.taking_back() {
                assert!(std::time::Instant::now() < until, "the run never waited");
                std::thread::yield_now();
            }
            say(&testd, &["TESTD ok backup:pulled/files [pools.holds:20]"]);
            line.answered();
        });
        running.told("ask a:b", Timeout::Answer.duration(), |said| {
            said.starts_with("TESTD ok")
        })
    });
    assert_eq!(answer.expect("answered"), "TESTD ok a:b [x]");
    assert!(line.taken_back());
    drop(running);
    drop(line);
    assert_eq!(
        daemon.join().expect("the daemon"),
        ["ask backup:pulled/files", "ask a:b"]
    );
}

/// Verifies: REQ-TEST-851. Technique: state-transition. Oracle: specification (the line the run's for good once the rounds its pulls serve are said; a machine under QEMU asked as a hub's line).
#[test]
fn the_run_takes_its_line_back_once_the_rounds_its_pulls_serve_are_said() {
    // State transition (the coordinator's ruling on pullasks' finding 2):
    // the take-back after the prober, with a machine beside it that it
    // pulls and has said its round on its line; and a machine under QEMU
    // as a hub's line its pulls ask on. Oracle: the take-back ends well and
    // the line is the run's; what the hub's line says is what its daemon
    // said, and a wait whose patience is over said with what it waited for.
    use super::super::pulling::Line as _;

    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let serial = at.join("serial.log");
    std::fs::write(&serial, BOOTED).expect("written");
    let mut running = heard_on_a_stand_in(at, &serial);
    let beside = tempfile::tempdir().expect("the neighbour's directory");
    let qemu = stand_in_qemu();
    let (files, files_log) = super::super::lending::tests::heard(beside.path(), "files", "", &qemu);
    say(&files_log, &["TESTD summary 9 answered, 0 failed"]);
    let line = pulling_daemon(&running).expect("its line");
    line.pulls(vec![files]);
    running.lend();
    running.pulls_served().expect("files said its round");
    assert!(line.taken_back());
    // As a hub's line: what its daemon said, however a watch ended, and a
    // wait whose patience is over an error saying what was waited for.
    say(&at.join("testd.log"), &["TESTD summary 1 answered"]);
    let hub: &mut dyn super::super::pulling::Line = &mut running;
    assert_eq!(
        hub.said().expect("read whole"),
        "TESTD summary 1 answered\n"
    );
    assert_eq!(
        hub.watch("anything", std::time::Duration::ZERO, &[], &mut |_| false)
            .expect("watched"),
        "TESTD summary 1 answered\n"
    );
    let unanswered = hub
        .until("an answer", std::time::Duration::ZERO, &[], &mut |_| false)
        .expect_err("no answer said")
        .to_string();
    assert!(
        unanswered.starts_with("gw did not get as far as an answer in "),
        "{unanswered}"
    );
    assert!(
        hub.tell("ask").is_err(),
        "a line never connected refuses the ask"
    );
    hub.answered();
    drop(running);
}

/// Verifies: REQ-TEST-851. Technique: partition. Oracle: specification (how QEMU ended said as its status says it: an exit, a signal, a signal and a dump).
#[test]
fn how_qemu_ended_is_said_by_its_exit_or_its_signal() {
    use atomos_syscall::process::ChildStatus;
    use atomos_syscall_process::process::Signal;

    assert_eq!(super::ended_as(ChildStatus::Exited(1)), "exit status: 1");
    assert_eq!(
        super::ended_as(ChildStatus::Killed(Signal::TERM)),
        "signal: SIGTERM"
    );
    assert_eq!(
        super::ended_as(ChildStatus::Dumped(Signal::SYS)),
        "signal: SIGSYS, its memory dumped"
    );
}

/// Verifies: REQ-TEST-851. Technique: partition. Oracle: specification (one judgement of a machine's end for every watch: how QEMU ended and what it said, or the kernel's halt, each with the machine's last words).
#[test]
fn a_machine_gone_is_said_alike_by_every_watch_of_it() {
    // Partition of how a machine stands: going on, halted, its QEMU ended
    // how the watch knows -- with what QEMU said, and with nothing said --
    // and ended where the run reaped it first. Oracle: the one message
    // `gone` gives each, the stop before the halt.
    use atomos_syscall::process::ChildStatus;
    use atomos_syscall_process::process::Signal;

    use super::{Qemu, gone};

    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let errors = temporary.path().join("gw.qemu.log");
    let last = || "\nits console said last:\n  booted".to_owned();
    gone(("gw", "an answer"), (Qemu::Runs, &errors), false, last).expect("going on");
    let said = |gone: Result<(), anyhow::Error>| gone.expect_err("gone").to_string();
    assert_eq!(
        said(gone(("gw", "an answer"), (Qemu::Runs, &errors), true, last)),
        "gw halted before an answer\nits console said last:\n  booted"
    );
    assert_eq!(
        said(gone(
            ("gw", "an answer"),
            (Qemu::Ended(None), &errors),
            true,
            last
        )),
        "gw stopped before an answer\nits console said last:\n  booted"
    );
    std::fs::write(&errors, "qemu: terminating on signal 15\n").expect("QEMU's log");
    assert_eq!(
        said(gone(
            ("gw", "an answer"),
            (
                Qemu::Ended(Some(ChildStatus::Killed(Signal::TERM))),
                &errors
            ),
            false,
            last
        )),
        "gw stopped (signal: SIGTERM) before an answer\nQEMU said:\n  qemu: terminating on \
         signal 15\nits console said last:\n  booted"
    );
}
