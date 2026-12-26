// SPDX-License-Identifier: Apache-2.0

//! The tests of a machine run under QEMU for `atomos test`: its start, its
//! console and its line, its phases and its end.
#![cfg(test)]

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_qemu::directory::Directory;
use atomos_qemu::machine::{
    Accelerator, BLOCK, Bus, Capture, Card, Credential, Disk, Display, Format, Handed, Identity,
    Network, Place, Port, Processor, Reboot, Serial, Sound, Start, Written, mebibytes,
};
use atomos_qemu::tpm::Tpm;
use atomos_qemu::verdict::Verdict;
use atomos_secret::SecretBox;
use atomos_testkit::timeout::Timeout;

use super::{
    ASKED, Asked, Emulator, Lines, Machine, Opened, READ_AFTER, Running, Typing, Watched, said_last,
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

/// A machine running in `at`, saying what it says to `serial`: a
/// process stands for QEMU, another for its TPM.
pub(in crate::testing) fn running_on_a_stand_in(at: &Path, serial: PathBuf) -> Running {
    Running {
        name: "gw".to_owned(),
        directory: Directory::open(at).expect("the run's directory"),
        guest: atomos_testkit::run::command("sleep")
            .arg("60")
            .spawn()
            .expect("sleep runs"),
        tpm: stand_in_tpm(at),
        serial,
        errors: at.join("qemu.log"),
        qmp: at.join("qmp.sock"),
        typing: None,
        asked: None,
        clock: super::Clock::Real,
        staged: false,
        secure_boot: (Verdict::Enabled, at.join("gw.vars.fd")),
    }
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
                socket: PathBuf::from("/run/gw.asked.sock")
            }],
            display: Display::None,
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

#[test]
fn qemu_is_started_in_the_run_s_directory_told_what_the_machine_is() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let run = deep_run(&temporary);
    let tpm = Tpm::named(&run, "gw.tpm").expect("a name");
    let described = gateway(&FIRMWARE).described(&run, &run, &run.join("gw.vars.fd"), &tpm);
    let log = || std::fs::File::create(run.join("gw.qemu.log")).expect("its log");
    let qemu = super::qemu(&described, log()).expect("told");
    assert_eq!(qemu.get_program(), atomos_qemu::machine::QEMU);
    // In the run's directory, which its sockets are named in.
    assert_eq!(qemu.get_current_dir(), Some(run.as_path()));
    let told: Vec<String> = qemu
        .get_args()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    assert_eq!(told, described.arguments().expect("told"));
    assert!(
        told.contains(&"socket,id=monitor,path=gw.qmp.sock,server=on,wait=off".to_owned()),
        "{told:?}"
    );
    // A socket outside its directory: no QEMU, and why.
    let elsewhere = atomos_qemu::machine::Machine {
        monitor: temporary.path().join("qmp.sock"),
        ..described
    };
    let refused = super::qemu(&elsewhere, log()).expect_err("outside");
    assert!(
        atomos_error::said(&refused).starts_with("the socket "),
        "{}",
        atomos_error::said(&refused)
    );
}

/// A machine running in `at` as [`running_on_a_stand_in`] has it, its
/// hypervisor's socket outside the directory it was started in: one
/// whose hypervisor is never asked.
pub(in crate::testing) fn unaskable(at: &Path) -> Running {
    let mut running = running_on_a_stand_in(at, at.join("serial.log"));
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
    std::fs::write(
        &serial,
        "[    0.000000] Secure boot disabled\nTESTD summary 1 answered, 0 failed\n",
    )
    .expect("what it said");
    let mut running = running_on_a_stand_in(at, serial);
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
    let mut running = running_on_a_stand_in(at, serial.clone());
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
    let running = unaskable(at);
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
    let mut running = running_on_a_stand_in(&run, run.join("serial.log"));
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

    use atomos_test_image::fitting::SETUP_STAGED;

    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let run = deep_run(&temporary);
    let serial = run.join("serial.log");
    // Its first start, staged: nothing asked of its hypervisor yet.
    std::fs::write(
        &serial,
        format!("atomos-init: the machine ID is 0123\n{SETUP_STAGED}\n"),
    )
    .expect("written");
    let mut running = running_on_a_stand_in(&run, serial.clone());
    running.staged = true;
    running.qmp = run.join("gw.qmp.sock");
    let said = running
        .until("its line", Timeout::Answer.duration(), |said| {
            said.contains(SETUP_STAGED)
        })
        .expect("said");
    assert!(said.contains(SETUP_STAGED));
    assert!(running.staged, "still to start again");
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
    std::fs::write(
        &serial,
        format!(
            "{BOOTED}atomos-init: the machine ID is 0123\n{SETUP_STAGED}\nBdsDxe: loading\n\
                 {BOOTED}atomos-init: the machine ID is 0123\nTESTD summary\n"
        ),
    )
    .expect("written");
    // Waited for as a machine beside the image is, with one that the
    // test stands in for nothing for, which is not waited for.
    let other = tempfile::tempdir().expect("a directory of the test's own");
    let unstaged = running_on_a_stand_in(other.path(), other.path().join("serial.log"));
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
    let socket = || Some(PathBuf::from("/run/gw.serial.sock"));
    let typing = super::Typing::at(Some(Opened::Typed(&line)), socket()).expect("typed");
    assert_eq!(
        (typing.socket.as_path(), typing.answered, typing.asked),
        (Path::new("/run/gw.serial.sock"), 0, None)
    );
    assert_eq!(typing.line.expose_secret(), "the run's passphrase");
    assert!(super::Typing::at(Some(Opened::Typed(&line)), None).is_none());
    let file = Path::new("/run/vault.credential");
    for vault in [
        Some(Opened::Staged(file)),
        Some(Opened::Credential(file)),
        None,
    ] {
        assert!(super::Typing::at(vault, socket()).is_none(), "{vault:?}");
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
    use atomos_test_image::fitting::SETUP_STAGED;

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
    let mut running = Running {
        name: "gw".to_owned(),
        directory,
        // A process to stand for QEMU, stopped when the machine is.
        guest: atomos_testkit::run::command("sleep")
            .arg("60")
            .spawn()
            .expect("sleep runs"),
        tpm: stand_in_tpm(at),
        serial: at.join("serial.log"),
        errors: at.join("qemu.log"),
        qmp: at.join("qmp.sock"),
        typing: Some(Typing {
            socket,
            stream: None,
            line: SecretBox::new(Box::from("abc123")),
            answered: 0,
            asked: None,
        }),
        asked: None,
        clock: super::Clock::Real,
        staged: false,
        secure_boot: (Verdict::Enabled, at.join("gw.vars.fd")),
    };
    let once = format!("booting\n{ASKED}\n");
    // What is typed is told no one.
    let told = format!("{running:?}");
    assert!(
        told.contains("Typing") && !told.contains("abc123"),
        "{told}"
    );
    running.answer(&once).expect("nothing typed yet");
    asked_a_while_ago(&mut running);
    running.answer(&once).expect("typed");
    running.answer(&once).expect("not again");
    let twice = format!("{once}that passphrase does not open the vault\n{ASKED}\n");
    running.answer(&twice).expect("nothing typed yet");
    asked_a_while_ago(&mut running);
    running.answer(&twice).expect("typed again");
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
    use std::io::{BufRead as _, Write as _};
    let temporary = tempfile::Builder::new()
        .prefix("atomos-denied-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    let serial = at.join("serial.log");
    std::fs::write(
        &serial,
        "[    0.000000] Secure boot enabled\n\
             TESTD ok hardening:apparmor/nothing_denied [hardening:-]\n",
    )
    .expect("what it said first");
    let socket = at.join("asked.sock");
    let directory = Directory::open(at).expect("the run's directory");
    let listener =
        std::os::unix::net::UnixListener::bind(directory.address(&socket).expect("an address"))
            .expect("the line to its daemon");
    let said = serial.clone();
    // The daemon, asked on its line: a refusal since the first answer.
    let daemon = std::thread::spawn(move || {
        let (line, _) = listener.accept().expect("connected");
        let mut asked = String::new();
        std::io::BufReader::new(line)
            .read_line(&mut asked)
            .expect("asked");
        std::fs::OpenOptions::new()
            .append(true)
            .open(&said)
            .and_then(|mut file| {
                file.write_all(
                    b"TESTD failed hardening:apparmor/nothing_denied [hardening:-]\t\
                          AppArmor refused, in this boot:\n",
                )
            })
            .expect("answered");
        asked
    });
    let mut running = running_on_a_stand_in(at, serial);
    running.asked = Some((socket, None));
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
    const SAID: &str = "[    0.000000] Secure boot enabled\nbooting\nTESTD ok a:one [a:1]\n";
    let temporary = tempfile::Builder::new()
        .prefix("atomos-watched-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    let serial = at.join("serial.log");
    std::fs::write(&serial, SAID).expect("written");
    let mut running = running_on_a_stand_in(at, serial.clone());
    assert_eq!(
        running
            .watched("its answer", Timeout::Answer.duration(), |said| said
                .contains("TESTD ok a:one"))
            .expect("watched"),
        Watched::Enough(SAID.to_owned())
    );
    assert_eq!(
        running
            .watched("a summary", std::time::Duration::ZERO, |said| said
                .contains("summary"))
            .expect("watched"),
        Watched::Waited(SAID.to_owned())
    );
    // As a hub's line: what it said, however the watch ended.
    assert_eq!(
        running
            .watch("anything", std::time::Duration::ZERO, &mut |_| true)
            .expect("watched"),
        SAID
    );
    assert_eq!(
        running
            .watch("a summary", std::time::Duration::ZERO, &mut |_| false)
            .expect("watched"),
        SAID
    );
    std::fs::write(&serial, "[    8.7] reboot: System halted\n").expect("written");
    let halted = running
        .watch("an answer", Timeout::Boot.duration(), &mut |_| false)
        .expect_err("a halted machine says nothing more")
        .to_string();
    assert!(
        halted.starts_with("gw halted before an answer\n"),
        "{halted}"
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
    let mut running = running_on_a_stand_in(at, serial);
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
        mut emulator,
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
    assert!(emulator.process.try_wait().expect("asked").is_none());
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
fn what_a_machine_needs_and_is_not_there_is_said_with_its_package() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let there = temporary.path().join("qemu");
    std::fs::write(&there, b"").expect("written");
    let gone = temporary.path().join("swtpm");
    let directory = temporary.path().display().to_string();
    let (there, gone) = (there.display().to_string(), gone.display().to_string());
    assert_eq!(
        super::absent(&[
            (&there, atomos_qemu::machine::QEMU_PACKAGE),
            (&gone, "swtpm"),
            // A directory is no program.
            (&directory, "ovmf"),
        ]),
        [(gone, "swtpm".to_owned()), (directory, "ovmf".to_owned()),]
    );
    // QEMU, swtpm and what manufactures a TPM, and the firmware with
    // its variables: each said.
    assert_eq!(
        super::NEEDED,
        [
            (
                atomos_qemu::machine::QEMU,
                atomos_qemu::machine::QEMU_PACKAGE
            ),
            (atomos_qemu::tpm::SWTPM, "swtpm"),
            (atomos_qemu::tpm::SWTPM_SETUP, "swtpm-tools"),
            (atomos_qemu::tpm::SWTPM_LOCALCA, "swtpm-tools"),
            (atomos_qemu::SECURE_FIRMWARE, "ovmf"),
            (atomos_qemu::VARIABLES, "ovmf")
        ]
    );
}

/// Requirement: `atomos test` refuses a machine short of a test
/// machine's requirements by the table's ids, and only those short
/// (M15.54 B3). Technique: partition -- KVM refused, the firmware
/// missing, both held, KVM not asked (QEMU's own clock). Oracle: the
/// requirements table's ids and remedies.
#[test]
fn a_test_machine_short_of_a_requirement_is_refused_by_its_id() {
    let refused = atomos_engine::host::Kvm {
        refused: Some("Permission denied (os error 13)".to_owned()),
        virtual_machine: false,
        in_the_group: false,
    };
    let short = super::short_of(&atomos_engine::host::Found {
        kvm: Some(refused),
        firmware: Some(vec![("/usr/bin/swtpm".to_owned(), "swtpm".to_owned())]),
        ..atomos_engine::host::Found::default()
    });
    assert_eq!(short.len(), 2, "{short:?}");
    assert!(
        short[0].starts_with("test.kvm: /dev/kvm cannot be opened (Permission denied"),
        "{short:?}"
    );
    assert!(short[0].ends_with("ATOMOS_TEST_CLOCK=virtual"), "{short:?}");
    assert!(
        short[1].starts_with(
            "test.firmware: /usr/bin/swtpm is not there: Debian's swtpm installs it -- "
        ),
        "{short:?}"
    );
    let held = atomos_engine::host::Found {
        kvm: Some(atomos_engine::host::Kvm {
            refused: None,
            virtual_machine: false,
            in_the_group: true,
        }),
        firmware: Some(Vec::new()),
        ..atomos_engine::host::Found::default()
    };
    assert_eq!(super::short_of(&held), Vec::<String>::new());
    let on_its_own_clock = atomos_engine::host::Found { kvm: None, ..held };
    assert_eq!(super::short_of(&on_its_own_clock), Vec::<String>::new());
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
    // Its TPM manufactured, and swtpm started on its socket.
    let super::Readied {
        variables,
        mut emulator,
    } = machine.readied(&beside).expect("readied");
    assert!(emulator.process.try_wait().expect("asked").is_none());
    let directory = Directory::open(&run).expect("the run's directory");
    let tpm = emulator.tpm.socket();
    assert!(tpm.as_os_str().len() > atomos_qemu::directory::ADDRESS_LENGTH);
    assert!(
        std::os::unix::net::UnixStream::connect(directory.address(&tpm).expect("an address"))
            .is_ok(),
        "swtpm takes connections"
    );
    // QEMU, started in the run's directory, told each socket by its name
    // there, the longest well within what an address holds; and each
    // reached from here through the directory's descriptor.
    let described = machine.described(&run, &beside, &variables, &emulator.tpm);
    let told = described.arguments().expect("told");
    let sockets = [
        described.monitor.clone(),
        tpm,
        beside.join(format!("{name}.serial.sock")),
        beside.join(format!("{name}.asked.sock")),
        beside.join(format!("{name}.clock.sock")),
        run.join("lan-0.card.sock"),
    ];
    for socket in &sockets {
        let named = socket
            .strip_prefix(&run)
            .expect("below the run's directory");
        assert!(
            told.iter()
                .any(|said| said.contains(&format!("={},", named.display()))
                    || said.ends_with(&format!("={}", named.display()))),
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
    let running = running_on_a_stand_in(at, at.join("serial.log"));
    let state = running.tpm.tpm.state();
    std::fs::create_dir_all(&state).expect("its state");
    let (guest, tpm) = (running.guest.id(), running.tpm.process.id());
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
    let serial = at.join("serial.log");
    // Said before the line was: not its answer.
    std::fs::write(&serial, format!("{BOOTED}TESTD broke a:b\n")).expect("written");
    let directory = Directory::open(at).expect("the run's directory");
    let listener =
        std::os::unix::net::UnixListener::bind(directory.address(&socket).expect("an address"))
            .expect("the line");
    let daemon = {
        let serial = serial.clone();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("connected");
            let mut heard = String::new();
            std::io::BufReader::new(stream)
                .read_line(&mut heard)
                .expect("a line");
            let mut log = std::fs::OpenOptions::new()
                .append(true)
                .open(&serial)
                .expect("the log");
            // A line the console cut, and then the whole answer.
            log.write_all(b"[ 41.2] TESTD broke a:b\tit could not be broken: ")
                .expect("written");
            log.flush().expect("flushed");
            #[expect(
                clippy::disallowed_methods,
                reason = "debt (ci/pauses.tsv): the reader's look at the log while its last \
                              line is cut; the event would be that look, which `until` reports to \
                              no one"
            )]
            std::thread::sleep(std::time::Duration::from_millis(300));
            log.write_all(b"no\n").expect("written");
            heard
        })
    };
    let mut running = Running {
        name: "gw".to_owned(),
        directory,
        guest: atomos_testkit::run::command("sleep")
            .arg("60")
            .spawn()
            .expect("sleep runs"),
        tpm: stand_in_tpm(at),
        serial,
        errors: at.join("qemu.log"),
        qmp: at.join("qmp.sock"),
        typing: None,
        asked: Some((socket, None)),
        clock: super::Clock::Real,
        staged: false,
        secure_boot: (Verdict::Enabled, at.join("gw.vars.fd")),
    };
    let answer = running
        .told("break a:b", Timeout::Answer.duration(), |line| {
            line.contains("TESTD broke a:b")
        })
        .expect("answered");
    assert_eq!(
        answer,
        "[ 41.2] TESTD broke a:b\tit could not be broken: no"
    );
    assert_eq!(daemon.join().expect("the daemon"), "break a:b\n");
    drop(running);
}

#[test]
fn a_machine_under_qemu_is_asked_as_any_round_asks_one() {
    // Requirement: a round and a disturbance ask a machine under QEMU
    // through [`Asked`] (M3.175), as they ask a stand-in. Technique:
    // interface test against a stand-in daemon on the machine's line;
    // oracle: what the daemon heard and what its console says.
    use std::io::{BufRead as _, Write as _};

    let temporary = tempfile::Builder::new()
        .prefix("atomos-asked-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    let socket = at.join("gw.asked.sock");
    let serial = at.join("serial.log");
    std::fs::write(&serial, BOOTED).expect("written");
    let listener = std::os::unix::net::UnixListener::bind(&socket).expect("the line");
    let daemon = {
        let serial = serial.clone();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("connected");
            let mut heard = Vec::new();
            for line in std::io::BufReader::new(stream).lines().take(2) {
                let line = line.expect("a line");
                let answer = if line == "ask" {
                    "[ 2.0] TESTD summary 1\n".to_owned()
                } else {
                    format!("[ 3.0] TESTD ok {}\n", line.trim_start_matches("ask "))
                };
                let mut log = std::fs::OpenOptions::new()
                    .append(true)
                    .open(&serial)
                    .expect("the log");
                log.write_all(answer.as_bytes()).expect("written");
                heard.push(line);
            }
            heard
        })
    };
    let mut running = running_on_a_stand_in(at, serial);
    running.asked = Some((socket, None));
    let asked: &mut dyn Asked = &mut running;
    asked.tell("ask").expect("said");
    let round = asked
        .until("its round", Timeout::Answer.duration(), &|said| {
            said.contains("TESTD summary")
        })
        .expect("its round");
    assert!(round.ends_with("[ 2.0] TESTD summary 1\n"), "{round}");
    let answer = asked
        .told("ask a:b", Timeout::Answer.duration(), &|line| {
            line.contains("TESTD ok a:b")
        })
        .expect("answered");
    assert_eq!(answer, "[ 3.0] TESTD ok a:b");
    assert_eq!(
        asked.said().expect("under Secure Boot"),
        format!("{BOOTED}[ 2.0] TESTD summary 1\n[ 3.0] TESTD ok a:b\n")
    );
    assert_eq!(daemon.join().expect("the daemon"), ["ask", "ask a:b"]);
    drop(running);
}

/// A machine on a stand-in, its line a socket a stand-in daemon in
/// `daemon` serves, once connected: its directory, which is the
/// machine's, and the daemon's thread.
fn heard_from(
    daemon: impl FnOnce(std::os::unix::net::UnixStream) + Send + 'static,
) -> (tempfile::TempDir, Running, std::thread::JoinHandle<()>) {
    let temporary = tempfile::Builder::new()
        .prefix("atomos-heard-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    let socket = at.join("gw.asked.sock");
    let listener = std::os::unix::net::UnixListener::bind(&socket).expect("the line");
    let serving = std::thread::spawn(move || {
        let (stream, _) = listener.accept().expect("connected");
        daemon(stream);
    });
    let mut running = running_on_a_stand_in(at, at.join("serial.log"));
    running.asked = Some((socket, None));
    (temporary, running, serving)
}

/// The first line the stand-in daemon is told on `stream`, by a reader
/// of its own that drops what it read past the line: a test tells the
/// stand-in one line before it waits for it, never two.
fn first_told(stream: &std::os::unix::net::UnixStream) -> String {
    use std::io::BufRead as _;
    let mut line = String::new();
    std::io::BufReader::new(stream)
        .read_line(&mut line)
        .expect("a line");
    line
}

#[test]
fn what_a_daemon_says_again_is_heard_on_its_line_and_never_on_its_console() {
    // Requirement: a round a console threw lines of away is heard whole
    // where the daemon says it again, on its line (docs/boot/testd.md,
    // "said"). Technique: interface test against a stand-in daemon on
    // the line, the round in two parts; oracle: what it said there, and
    // the console untouched.
    use std::io::Write as _;
    const ROUND: &str = "TESTD round 1\nTESTD ok a:b [a:1]\n\
            TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt\n";
    let (_at, mut running, serving) = heard_from(|mut stream| {
        assert_eq!(first_told(&stream), "said\n");
        stream.write_all(&ROUND.as_bytes()[..10]).expect("written");
        stream.write_all(&ROUND.as_bytes()[10..]).expect("written");
        first_told(&stream);
    });
    let replay = running
        .again(1, Timeout::Answer.duration())
        .expect("its round");
    assert_eq!(replay.said, ROUND);
    assert_eq!(
        running.said().expect("its console read"),
        "",
        "nothing on its console"
    );
    drop(running);
    serving.join().expect("the daemon");
}

/// A round of a machine's console whose second answer a reset threw
/// away.
const SHORT: &str = "[ 2.0] atomos-testd[9]: TESTD ok a:one [a:1]\r\n\
        [ 2.1] atomos-testd[9]: TESTD summary 2 answered, 0 failed, 0 elsewhere, 0 unbuilt\r\n";

#[test]
fn a_round_whose_lines_add_up_is_taken_as_the_console_said_it_and_nothing_is_asked() {
    // Technique: example-based; oracle: the text unchanged, and the
    // machine never asked (it has no line, so asking would fail).
    let temporary = tempfile::Builder::new()
        .prefix("atomos-whole-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    let mut running = running_on_a_stand_in(at, at.join("serial.log"));
    let whole =
        "TESTD ok a:one [a:1]\nTESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt\n";
    let output = atomos_output::Output::new(false);
    for said in [whole, "[ 1.0] booted\n", ""] {
        assert_eq!(
            running.whole(&output, said.to_owned()).expect("whole"),
            said
        );
    }
    let why = running
        .whole(&output, SHORT.to_owned())
        .expect_err("no line to ask on");
    assert!(
        format!("{why:#}").starts_with(
            "gw: lines were lost on the console: its round's summary counts 2 answered"
        ),
        "{why:#}"
    );
    drop(running);
}

#[test]
fn a_round_the_console_lost_lines_of_is_heard_again_whole_on_the_line() {
    // Requirement: no answer of a machine under test is lost on its
    // console. Technique: interface test, the console's round short by
    // one answer and a stand-in daemon saying it again on the line;
    // oracle: the console's text and the round said again after it, its
    // last round whole -- and a round said short there too is an error
    // saying both.
    use std::io::Write as _;
    const AGAIN: &str = "TESTD round 1\nTESTD ok a:one [a:1]\nTESTD ok a:two [a:2]\n\
            TESTD summary 2 answered, 0 failed, 0 elsewhere, 0 unbuilt\n";
    let output = atomos_output::Output::new(false);
    let (_at, mut running, serving) = heard_from(|mut stream| {
        assert_eq!(first_told(&stream), "said\n");
        stream.write_all(AGAIN.as_bytes()).expect("written");
        first_told(&stream);
    });
    let said = running.whole(&output, SHORT.to_owned()).expect("whole");
    assert_eq!(said, format!("{SHORT}\n{AGAIN}"));
    assert!(atomos_test_world::round::last(&said).is_some_and(|tally| tally.whole()));
    drop(running);
    serving.join().expect("the daemon");

    let (_at, mut short, serving) = heard_from(|mut stream| {
        first_told(&stream);
        stream
            .write_all(b"TESTD summary 2 answered, 0 failed, 0 elsewhere, 0 unbuilt\n")
            .expect("written");
        first_told(&stream);
    });
    let why = short
        .whole(&output, SHORT.to_owned())
        .expect_err("short there too");
    assert!(
        format!("{why:#}").contains(
            "it said round 1 again on its line, and its round's summary counts 2 answered, 0 \
                 failed, 0 elsewhere, 0 unbuilt, and 0 of its 2 lines reached it"
        ),
        "{why:#}"
    );
    drop(short);
    serving.join().expect("the daemon");
}

#[test]
fn a_round_said_again_late_is_not_taken_for_the_round_the_console_lost_lines_of() {
    // Technique: fault injection, round 2 short by an answer on the
    // console, and the stand-in saying round 1 again first -- a `said`
    // asked earlier, answered late -- then round 2. Oracle: round 2's
    // lines after the console's, round 1's not among them.
    use std::io::Write as _;
    const FIRST: &str = "TESTD round 1\nTESTD ok a:one [a:1]\n\
            TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt\n";
    const SECOND: &str = "TESTD round 2\nTESTD ok a:one [a:1]\nTESTD ok a:two [a:2]\n\
            TESTD summary 2 answered, 0 failed, 0 elsewhere, 0 unbuilt\n";
    let console = format!("[ 3.0] atomos-testd[9]: TESTD round 2\r\n{SHORT}");
    let output = atomos_output::Output::new(false);
    let (_at, mut running, serving) = heard_from(|mut stream| {
        assert_eq!(first_told(&stream), "said\n");
        stream.write_all(FIRST.as_bytes()).expect("written");
        stream.write_all(SECOND.as_bytes()).expect("written");
        first_told(&stream);
    });
    let said = running.whole(&output, console.clone()).expect("whole");
    assert_eq!(said, format!("{console}\n{SECOND}"));
    drop(running);
    serving.join().expect("the daemon");
}

#[test]
fn a_line_that_ends_fails_or_stays_silent_is_said_so() {
    // Technique: fault injection on the stand-in's end of the line: it
    // hangs up having read what it was told, it goes away with part of
    // what it was told unread -- which the kernel reports as a reset --
    // and it says nothing until the patience is over. Oracle: each one's
    // own words.
    let (_at, mut ended, serving) = heard_from(|stream| {
        first_told(&stream);
    });
    let why = ended
        .again(1, Timeout::Answer.duration())
        .expect_err("ended");
    assert!(
        format!("{why:#}").contains("its line ended before it said round 1 again"),
        "{why:#}"
    );
    serving.join().expect("the daemon");

    // Gone with part of what it was told unread: the kernel says so to
    // the other end as a reset of the connection.
    let (_at, mut reset, serving) = heard_from(|stream| {
        let mut part = [0; 2];
        let read = std::io::Read::read(&mut &stream, &mut part).expect("a part");
        assert!(read > 0, "something was told");
    });
    let why = reset
        .again(1, Timeout::Answer.duration())
        .expect_err("reset");
    assert!(
        format!("{why:#}").starts_with("asking gw's daemon on its line, within ")
            && format!("{why:#}").contains(": its line failed before it said round 1 again: "),
        "{why:#}"
    );
    serving.join().expect("the daemon");

    // Silent until the line ends: what it reads after "said" is nothing
    // but the end, so that no later line it could miss is waited for.
    let (_at, mut silent, serving) = heard_from(|stream| {
        first_told(&stream);
        assert_eq!(first_told(&stream), "", "the line ended");
    });
    let why = silent.again(1, Duration::ZERO).expect_err("silent");
    assert!(
        format!("{why:#}").contains("its line failed before it said round 1 again"),
        "{why:#}"
    );
    drop(silent);
    serving.join().expect("the daemon");
}
