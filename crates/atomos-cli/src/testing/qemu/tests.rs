// SPDX-License-Identifier: Apache-2.0

//! The tests of a machine under QEMU as `atomos test` starts it: how it is
//! described and started, how its console and its daemon's own line are
//! read and waited on, and how it is asked and stopped.

#![cfg(test)]

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use atomos_qemu::directory::Directory;
use atomos_qemu::launch::Launched;
use atomos_qemu::machine::{
    Accelerator, BLOCK, Bus, Capture, Card, Credential, Disk, Display, Format, Handed, Identity,
    Network, Place, Port, Processor, Reboot, Serial, Sound, Start, Written, mebibytes,
};
use atomos_qemu::tpm::Tpm;
use atomos_qemu::verdict::Verdict;
use atomos_secret::SecretBox;
use atomos_testkit::timeout::Timeout;

use super::super::daemon_line::tests::{records, say, written};
use super::{
    ASKED, Asked, Heard, Line, Lines, Machine, Opened, READ_AFTER, Running, Typing, Watched,
};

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
fn stand_in_qemu() -> atomos_qemu::machine::Hypervisor {
    atomos_qemu::machine::Hypervisor::adopted(
        atomos_testkit::run::command("sleep")
            .arg("60")
            .spawn()
            .expect("sleep runs"),
    )
    .expect("held by its pidfd")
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
/// process stands for QEMU, held as its launch holds it
/// ([`Launched::adopted`]).
fn running_on_a_stand_in(at: &Path, serial: &Path) -> Running {
    on_a_stand_in(at, serial, None, stand_in_qemu(), Vec::new())
}

/// [`running_on_a_stand_in`], with a line to its daemon at `socket` -- in
/// `at` -- whose log is `testd`: connected the first time it is used, as
/// its launch connects it ([`Launched::asked`]).
fn asked_on_a_stand_in(at: &Path, serial: &Path, socket: PathBuf, testd: PathBuf) -> Running {
    let mut running = on_a_stand_in(at, serial, None, stand_in_qemu(), asked_at(socket, &testd));
    running.daemon = Some(Line::logged(testd));
    running
}

/// The machine's line to its daemon, at `socket`, logged in `testd`.
fn asked_at(socket: PathBuf, testd: &Path) -> Vec<Port> {
    vec![Port {
        name: atomos_qemu::machine::TESTD_PORT.to_owned(),
        socket,
        log: Some(testd.to_owned()),
    }]
}

/// QEMU's end of a machine's line to its daemon, standing in `at`: a socket
/// listening at `gw.asked.sock` -- bound through the directory's descriptor,
/// as QEMU binds it, however deep `at` lies -- its one connection read and
/// let go until the machine's end closes it. Its path.
fn drained(at: &Path) -> PathBuf {
    let socket = at.join("gw.asked.sock");
    let directory = Directory::open(at).expect("the run's directory");
    let listener =
        std::os::unix::net::UnixListener::bind(directory.address(&socket).expect("an address"))
            .expect("the line");
    std::thread::spawn(move || {
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = std::io::copy(&mut stream, &mut std::io::sink());
        }
    });
    socket
}

/// A machine running in `at`, saying what it says to `serial`, a
/// passphrase typed at it on `typed` where it is given one: `qemu`
/// stands for its QEMU, held as its launch holds it
/// ([`Launched::adopted`]), its hypervisor's socket `gw.qmp.sock` in `at`.
fn on_a_stand_in(
    at: &Path,
    serial: &Path,
    typed: Option<PathBuf>,
    qemu: atomos_qemu::machine::Hypervisor,
    ports: Vec<Port>,
) -> Running {
    let described = described_on_a_stand_in(at, serial, typed, ports);
    let launched = Launched::adopted(qemu, &described, &at.join("qemu.log"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    Running {
        name: "gw".to_owned(),
        serial: launched.followed().expect("followed"),
        launched,
        qmp: described.monitor,
        typing: None,
        daemon: None,
        clock: super::Clock::Real,
        staged: false,
        secure_boot: (Verdict::Enabled, at.join("gw.vars.fd")),
    }
}

/// What [`on_a_stand_in`] describes: a machine held before its first
/// instruction in `at`, saying what it says to `serial` -- made, as QEMU's
/// log is before it starts -- typed at on `typed`, with `ports`.
fn described_on_a_stand_in(
    at: &Path,
    serial: &Path,
    typed: Option<PathBuf>,
    ports: Vec<Port>,
) -> atomos_qemu::machine::Machine {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(serial)
        .expect("the log");
    atomos_qemu::machine::Machine {
        accelerator: Accelerator::Emulated,
        processor: Processor::Newest,
        withheld: Vec::new(),
        processors: NonZeroU32::MIN,
        memory: mebibytes(64),
        identity: Identity::Virtual,
        reboot: Reboot::Ends,
        start: Start::Held,
        clock: None,
        directory: at.to_owned(),
        variables: at.join("gw.vars.fd"),
        tpm: None,
        serial: match typed {
            Some(socket) => Serial::Socket {
                socket,
                log: serial.to_owned(),
                listens: true,
            },
            None => Serial::Logged {
                log: serial.to_owned(),
            },
        },
        monitor: at.join("gw.qmp.sock"),
        disks: Vec::new(),
        cards: Vec::new(),
        handed: Vec::new(),
        credentials: Vec::new(),
        ports,
        display: Display::None,
        sound: Sound::None,
        measurement: None,
    }
}

/// [`running_on_a_stand_in`], its daemon saying what it says in
/// `testd.log` beside `serial`.
pub(in crate::testing) fn heard_on_a_stand_in(at: &Path, serial: &Path) -> Running {
    asked_on_a_stand_in(at, serial, drained(at), at.join("testd.log"))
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
    assert_eq!(Clock::Real.slower(), 1);
    // Twenty times on the virtual clock (measurement 0061).
    assert_eq!(Clock::Virtual.slower(), 20);
}

/// A boot as a test image's serial line begins it: the kernel's banner,
/// its verdict of Secure Boot -- what every boot is held to say
/// ([`super::Running::said`]) -- and a line of its own.
const BOOTED: &str = "[ 0.0] Linux version 6.12.0\n[ 0.0] Secure boot enabled\n[ 1.0] booted\n";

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
fn gateway(firmware: &super::Firmware) -> Machine<'_> {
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
                socket: PathBuf::from("/run/gw.asked.sock"),
                log: Some(PathBuf::from("/run/gw.testd.log")),
            }],
            display: Display::None,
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

/// A machine running in `at` as [`running_on_a_stand_in`] has it, nothing
/// answering on its hypervisor's socket: one whose hypervisor is never
/// asked.
pub(in crate::testing) fn unaskable(at: &Path) -> Running {
    running_on_a_stand_in(at, &at.join("serial.log"))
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
fn a_hypervisor_that_does_not_answer_is_said_by_its_socket_s_own_path() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let run = deep_run(&temporary);
    let mut running = running_on_a_stand_in(&run, &run.join("serial.log"));
    // A QMP that hangs up on whoever connects.
    let listener =
        std::os::unix::net::UnixListener::bind(running.launched.monitor()).expect("bound");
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

    use atomos_engine::deliver::SETUP_STAGED;

    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let run = deep_run(&temporary);
    let serial = run.join("serial.log");
    // Its first start, staged: nothing asked of its hypervisor yet.
    std::fs::write(
        &serial,
        format!("{BOOTED}atomos-init: the machine ID is 0123\n{SETUP_STAGED}\n"),
    )
    .expect("written");
    let mut running = heard_on_a_stand_in(&run, &serial);
    running.staged = true;
    let said = running
        .until_heard(
            Heard::Console,
            "its line",
            Timeout::Answer.duration(),
            |said| said.contains(SETUP_STAGED),
        )
        .expect("said");
    assert!(said.contains(SETUP_STAGED));
    assert!(running.staged, "still to start again");
    // The start after it: told over QMP that a reboot ends it again, once.
    let listener =
        std::os::unix::net::UnixListener::bind(running.launched.monitor()).expect("bound");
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
    let unstaged = running_on_a_stand_in(other.path(), &other.path().join("serial.log"));
    let mut both = super::past_their_staged_starts(vec![running, unstaged]).expect("started again");
    drop(both.pop());
    let mut running = both.pop().expect("the staged one");
    assert!(!running.staged, "ended by a reboot again");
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
        atomos_error::said(refused.as_ref()).starts_with(&format!(
            "gw: {}, the directory QEMU is started in, cannot be opened: ",
            gone.display()
        )),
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
    assert_eq!(
        refused,
        "gw: the machine cannot be told to QEMU: card 0 and card 1 are both bound to slot 0x10"
    );
}

#[test]
fn a_vault_s_passphrase_is_a_credential_from_a_file_or_typed_at_its_console() {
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
        Opened::Credential(Path::new("/run/vault.credential")),
        vec![PathBuf::from("/run/left-out.credential")],
    );
    assert_eq!(
        credited.credentials,
        [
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
    let typed = described(Opened::Typed(&line), Vec::new());
    assert_eq!(
        typed.serial,
        Serial::Socket {
            socket: PathBuf::from("/run/gw.serial.sock"),
            log: PathBuf::from("/run/gw.serial.log"),
            listens: true,
        }
    );
    assert_eq!(typed.credentials, []);
    let told = typed.arguments().expect("told").join(" ");
    assert!(!told.contains("the run's passphrase"), "{told}");
    // A reboot it asks for ends it -- but the one the stand-in for atomos
    // Setup ends the first start with, where the test stands in for it
    // (decision 0258), which starts it again in place.
    assert_eq!(credited.reboot, Reboot::Ends);
    assert_eq!(typed.reboot, Reboot::Ends);
    let staged = described(
        Opened::Staged(Path::new("/run/vault.credential")),
        Vec::new(),
    );
    assert_eq!(staged.reboot, Reboot::Restarts);
    // Typed where its console is a socket, and nowhere else.
    let typing = super::Typing::at(Some(Opened::Typed(&line))).expect("typed");
    assert_eq!((typing.answered, typing.asked), (0, None));
    assert_eq!(typing.line.expose_secret(), "the run's passphrase");
    let file = Path::new("/run/vault.credential");
    for vault in [
        Some(Opened::Staged(file)),
        Some(Opened::Credential(file)),
        None,
    ] {
        assert!(super::Typing::at(vault).is_none(), "{vault:?}");
    }
    assert_eq!(
        staged.credentials,
        [Credential::File(PathBuf::from("/run/vault.credential"))]
    );
    assert_eq!(
        staged.serial,
        Serial::Logged {
            log: PathBuf::from("/run/gw.serial.log")
        }
    );
}

#[test]
fn the_start_after_the_stand_in_for_setup_is_told_by_atomos_init_speaking_after_its_line() {
    use atomos_engine::deliver::SETUP_STAGED;

    use super::started_again_after_staging;

    let first = "atomos-init: the machine ID is 0123\n[  OK  ] Started units\n";
    assert!(!started_again_after_staging(first));
    let staged = format!("{first}{SETUP_STAGED}\n[  OK  ] Reached target reboot.target\n");
    assert!(!started_again_after_staging(&staged));
    assert!(started_again_after_staging(&format!(
        "{staged}BdsDxe: loading Boot0001\natomos-init: the machine ID is 0123\n"
    )));
    assert!(!started_again_after_staging(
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
    // A process to stand for QEMU, stopped when the machine is.
    let mut running = on_a_stand_in(
        at,
        &at.join("serial.log"),
        Some(socket),
        stand_in_qemu(),
        Vec::new(),
    );
    running.typing = Some(Typing {
        line: SecretBox::new(Box::from("abc123")),
        answered: 0,
        asked: None,
    });
    let once = format!("booting\n{ASKED}\n");
    // What is typed is told no one.
    let told = format!("{running:?}");
    assert!(
        told.contains("Typing") && !told.contains("abc123"),
        "{told}"
    );
    let answer = |running: &mut Running, said: &str| {
        let Running {
            typing, launched, ..
        } = running;
        typing
            .as_mut()
            .expect("a passphrase to type")
            .answer(launched, said)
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
/// was refused something late, and one that does not make it.
/// Oracle: testd's own line protocol (docs/boot/testd.md, "Asked on its
/// line"): asked once more at the end, its answer is the run's last
/// line for the claim, which is the claim's answer.
#[test]
fn the_end_of_a_run_asks_the_image_once_more_what_apparmor_refused() {
    use std::io::BufRead as _;
    let temporary = tempfile::Builder::new()
        .prefix("atomos-denied-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    let serial = at.join("serial.log");
    std::fs::write(&serial, "[    0.000000] Secure boot enabled\n").expect("what it said first");
    let log = at.join("testd.log");
    say(
        &log,
        &["TESTD ok hardening:apparmor/nothing_denied [hardening:-]"],
    );
    let socket = at.join("asked.sock");
    let directory = Directory::open(at).expect("the run's directory");
    let listener =
        std::os::unix::net::UnixListener::bind(directory.address(&socket).expect("an address"))
            .expect("the line to its daemon");
    let said = log.clone();
    // The daemon, asked on its line: a refusal since the first answer.
    let daemon = std::thread::spawn(move || {
        let (line, _) = listener.accept().expect("connected");
        let mut asked = String::new();
        std::io::BufReader::new(line)
            .read_line(&mut asked)
            .expect("asked");
        let refused = "TESTD failed hardening:apparmor/nothing_denied [hardening:-]\t\
                       AppArmor refused, in this boot:";
        say(&said, &[refused]);
        asked
    });
    let mut running = asked_on_a_stand_in(at, &serial, socket, log);
    let claims = "hardening:apparmor/nothing_denied\tthree\thardening:-\n";
    let carried = super::super::tests::wired("", claims, Vec::new());
    let told =
        super::super::booting::refusals(&mut running, &carried).expect("answered at the end");
    assert_eq!(
        daemon.join().expect("the daemon"),
        "ask hardening:apparmor/nothing_denied\n"
    );
    assert!(
        told.starts_with("TESTD failed hardening:apparmor/nothing_denied ") && told.ends_with('\n'),
        "{told}"
    );
    // An image that makes no such claim is not asked it.
    let carried = super::super::tests::wired("", "", Vec::new());
    assert_eq!(
        super::super::booting::refusals(&mut running, &carried).expect("not asked"),
        ""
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
                |said| said.contains("summary")
            )
            .expect("watched"),
        Watched::Waited("TESTD ok a:one [a:1]\n".to_owned())
    );
    // As a hub's line: what its daemon said, however the watch ended.
    assert_eq!(
        running
            .watch("anything", std::time::Duration::ZERO, &mut |_| true)
            .expect("watched"),
        "TESTD ok a:one [a:1]\n"
    );
    assert_eq!(
        running
            .watch("a summary", std::time::Duration::ZERO, &mut |_| false)
            .expect("watched"),
        "TESTD ok a:one [a:1]\n"
    );
    appended(&serial, "[    8.7] reboot: System halted\n");
    let halted = running
        .watch("an answer", Timeout::Boot.duration(), &mut |_| false)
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
    let listener =
        std::os::unix::net::UnixListener::bind(running.launched.monitor()).expect("bound");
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
    let mut running = on_a_stand_in(
        at,
        &at.join("serial.log"),
        None,
        atomos_qemu::machine::Hypervisor::adopted(
            atomos_testkit::run::command("true")
                .spawn()
                .expect("true runs"),
        )
        .expect("held by its pidfd"),
        asked_at(drained(at), &at.join("testd.log")),
    );
    running.daemon = Some(Line::logged(at.join("testd.log")));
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

/// Verifies: REQ-TEST-3. Technique: partition. Oracle: observation (the daemon's line connected as the machine starts, before anything is said on it).
#[test]
fn a_machine_s_line_to_its_daemon_is_connected_as_it_starts_where_it_has_one() {
    // Partition: a machine with a line to its daemon and its log, one whose
    // line has no log, and one with no line. Oracle: QEMU's stand-in end
    // has a connection waiting as soon as the machine's start made its
    // line -- the daemon's first word waits for one -- and a machine
    // without a logged line has none to read.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let serial = at.join("serial.log");
    let socket = at.join("gw.asked.sock");
    let testd = at.join("testd.log");
    let listener = std::os::unix::net::UnixListener::bind(&socket).expect("the line");
    listener.set_nonblocking(true).expect("not blocking");
    let described = described_on_a_stand_in(at, &serial, None, asked_at(socket.clone(), &testd));
    let launched = Launched::adopted(stand_in_qemu(), &described, &at.join("qemu.log"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let daemon = super::daemon_of(&described, &launched).expect("a line");
    assert_eq!(daemon.log(), testd);
    assert!(listener.accept().is_ok(), "connected as it started");
    let unlogged = vec![Port {
        name: atomos_qemu::machine::TESTD_PORT.to_owned(),
        socket,
        log: None,
    }];
    for ports in [unlogged, Vec::new()] {
        let described = described_on_a_stand_in(at, &serial, None, ports);
        let launched = Launched::adopted(stand_in_qemu(), &described, &at.join("qemu.log"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(super::daemon_of(&described, &launched).is_none());
    }
}

/// Verifies: REQ-TEST-3. Technique: scenario. Oracle: observation (QEMU's socket serves one client: every word on one connection, whoever says it).
#[test]
fn a_machine_s_daemon_is_asked_on_one_connection_whoever_asks() {
    // Scenario: the run tells the daemon a line, and the machine's launch
    // is asked to tell it another -- as any later caller of the launch
    // would. Oracle: QEMU's end, which serves one client, accepts one
    // connection and hears both lines on it.
    use std::io::BufRead as _;
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let socket = at.join("gw.asked.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).expect("the line");
    let mut running = asked_on_a_stand_in(at, &at.join("serial.log"), socket, at.join("testd.log"));
    running.tell("ask").expect("said");
    running
        .launched
        .tell("ask again")
        .expect("said on the same line");
    let (stream, _) = listener.accept().expect("connected");
    listener.set_nonblocking(true).expect("not blocking");
    assert!(listener.accept().is_err(), "no second connection");
    let mut heard = std::io::BufReader::new(stream);
    let mut lines = String::new();
    for _ in 0..2 {
        heard.read_line(&mut lines).expect("a line");
    }
    assert_eq!(lines, "ask\nask again\n");
    drop(running);
}

/// Verifies: REQ-TEST-3. Technique: partition. Oracle: specification (one error, said by a tell and a watch alike).
#[test]
fn a_line_to_its_daemon_never_connected_refuses_a_tell_and_a_watch_alike() {
    // Partition: the line's socket never made -- nothing of QEMU's listens
    // on it -- so its launch never connects it. Oracle: one error, said by
    // both, in the launch's words.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let socket = at.join("gw.asked.sock");
    let mut running = asked_on_a_stand_in(
        at,
        &at.join("serial.log"),
        socket.clone(),
        at.join("testd.log"),
    );
    let refused = atomos_error::said(running.tell("ask").expect_err("never connected").as_ref());
    let watched = atomos_error::said(
        running
            .until("its summary", Timeout::Answer.duration(), |_| true)
            .expect_err("never connected")
            .as_ref(),
    );
    assert_eq!(watched, refused);
    assert_eq!(
        refused,
        format!(
            "the line to gw's daemon: {} cannot be connected to: No such file or directory (os \
             error 2)",
            socket.display()
        )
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
        "[    6.9] atomos-keyring[525]: the runtime vault: Permission denied\n\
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
fn a_machine_whose_variables_or_tpm_cannot_be_had_is_refused_before_it_is_launched() {
    // Requirement: what this file does of a machine's start before its
    // launch -- its firmware's variables written, its TPM named -- each
    // refused saying what, nothing started. Technique: fault injection
    // -- a directory that is not there, a name no TPM can take. Oracle:
    // the words of the refusal. Its TPM's own life and manufacture are
    // the launch's (atomos_qemu::launch, its tests).
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let firmware = super::Firmware::enforcing_unread(b"the store".to_vec());
    let machine = gateway(&firmware);
    let nowhere = at.join("missing");
    let refused = machine.start(at, &nowhere).expect_err("no directory");
    let said = atomos_error::said(refused.as_ref());
    assert!(said.contains("writing the firmware's variables"), "{said}");
    let refused = Machine {
        name: "g,w",
        ..machine
    }
    .start(at, at)
    .expect_err("no TPM can be called that");
    let said = atomos_error::said(refused.as_ref());
    assert!(
        said.contains("a TPM cannot be called \"g,w.tpm\""),
        "{said}"
    );
    assert_eq!(
        std::fs::read(at.join("g,w.vars.fd")).expect("written"),
        b"the store"
    );
}

/// Verifies: REQ-TEST-3. Technique: partition. Oracle: relation (what is missing here, against what is absent of the needed files).
/// What is missing for a machine here: each needed file that is not
/// there, said with its package, and nothing but those, a clock that is
/// none atomos knows and KVM that cannot be opened.
#[test]
fn what_is_missing_here_is_each_needed_file_absent_and_nothing_else() {
    let missing = super::missing();
    for absent in super::absent(&super::NEEDED) {
        assert!(missing.contains(&absent), "{absent} not said: {missing:?}");
    }
    let absent = super::absent(&super::NEEDED);
    for said in &missing {
        assert!(
            absent.contains(said)
                || said.starts_with(&format!("{} cannot be opened (", super::KVM))
                || super::Clock::chosen().is_err_and(|why| &why == said),
            "{said}"
        );
    }
}

#[test]
fn what_a_machine_needs_and_is_not_there_is_said_with_its_package() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let there = temporary.path().join("qemu");
    std::fs::write(&there, b"").expect("written");
    let gone = temporary.path().join("swtpm");
    let directory = temporary.path().display().to_string();
    let (there, gone) = (there.display().to_string(), gone.display().to_string());
    assert_eq!(
        super::absent(&[
            (&there, "qemu-system-x86"),
            (&gone, "swtpm"),
            // A directory is no program.
            (&directory, "ovmf"),
        ]),
        [
            format!("{gone} is not there: Debian's swtpm installs it"),
            format!("{directory} is not there: Debian's ovmf installs it"),
        ]
    );
    // swtpm and what manufactures a TPM, and the firmware with its
    // variables: each said; QEMU by its machine.
    assert_eq!(
        super::NEEDED,
        [
            (atomos_qemu::tpm::SWTPM, "swtpm"),
            (atomos_qemu::tpm::SWTPM_SETUP, "swtpm-tools"),
            (atomos_qemu::tpm::SWTPM_LOCALCA, "swtpm-tools"),
            (atomos_qemu::SECURE_FIRMWARE, "ovmf"),
            (atomos_qemu::VARIABLES, "ovmf")
        ]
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
    let machine = Machine {
        name: &name,
        // Its passphrase typed at its console, a line to its daemon and
        // one it reads the world's time on: every socket a machine has.
        vault: Some(Opened::Typed(&line)),
        lines: Lines {
            asked: true,
            timekeeping: Some(run.join("image.qmp.sock")),
        },
        cards: vec![card(
            "52:54:00:00:30:01",
            None,
            &run.join("lan-0.card.sock").display().to_string(),
        )],
        ..gateway(&firmware)
    };
    // Its TPM, as its launch manufactures and emulates it
    // (atomos_qemu::launch, whose tests start swtpm under a deep cache).
    let variables = beside.join(format!("{name}.vars.fd"));
    let emulated = Tpm::named(&beside, &format!("{name}.tpm")).expect("a name");
    let directory = Directory::open(&run).expect("the run's directory");
    let tpm = emulated.socket();
    assert!(tpm.as_os_str().len() > atomos_qemu::directory::ADDRESS_LENGTH);
    // QEMU, started in the run's directory, handed each socket it
    // serves and told each other by its name there, the longest well
    // within what an address holds; and each reached from here through
    // the directory's descriptor.
    let described = machine.described(&run, &beside, &variables, &emulated);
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
            look.recv_timeout(Timeout::Answer.duration())
                .expect("the reader's look while the record is cut, within Timeout::Answer");
            log.write_all(rest).expect("written");
            heard
        })
    };
    let mut running = asked_on_a_stand_in(at, &serial, socket, testd);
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
    let mut running = asked_on_a_stand_in(at, &serial, socket, testd);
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
        .watched(Heard::Console, "its summary", patience, |said| {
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
    let mut running = on_a_stand_in(
        at,
        &serial,
        None,
        atomos_qemu::machine::Hypervisor::adopted(
            atomos_testkit::run::command("sh")
                .args(["-c", "exit 3"])
                .spawn()
                .expect("sh runs"),
        )
        .expect("held by its pidfd"),
        Vec::new(),
    );
    let patience = Timeout::Boot.duration();
    let began = std::time::Instant::now();
    let stopped = running
        .watched(Heard::Console, "its summary", patience, |_| false)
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
    let mut running = on_a_stand_in(at, &serial, Some(socket), stand_in_qemu(), Vec::new());
    running.typing = Typing::at(Some(Opened::Typed(&SecretBox::new(Box::from("abc123")))));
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
        .watched(Heard::Console, "its vault", patience, |said| {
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

/// Decision table of a watch's wake looked past: only a write that ended
/// no line, while the passphrase's moment has not come -- a guest that
/// writes without ending its line is never watched past that moment.
#[test]
fn a_wake_is_looked_past_only_when_it_ended_no_line_before_the_look_s_moment() {
    use atomos_qemu::serial::Ending;
    let now = std::time::Instant::now();
    let later = now.checked_add(READ_AFTER).expect("a moment later");
    let past = super::looked_past;
    assert!(past(Some(Ending::Grew), Some(3), 3, None, now));
    assert!(past(Some(Ending::Grew), Some(3), 3, Some(later), now));
    // Its moment come, or passed: looked at.
    assert!(!past(Some(Ending::Grew), Some(3), 3, Some(now), now));
    assert!(!past(Some(Ending::Grew), Some(3), 3, Some(now), later));
    // A line ended, the first look, or another wake: looked at.
    assert!(!past(Some(Ending::Grew), Some(3), 4, None, now));
    assert!(!past(Some(Ending::Grew), None, 3, None, now));
    for woken in [
        None,
        Some(Ending::Ended),
        Some(Ending::Told),
        Some(Ending::Deadline),
    ] {
        assert!(!past(woken, Some(3), 3, None, now), "{woken:?}");
    }
}
