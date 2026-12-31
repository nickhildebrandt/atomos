// SPDX-License-Identifier: Apache-2.0

//! The tests of the machines `atomos test` starts in QEMU: how each is
//! described to QEMU, its lines, disks and cards, the passphrase typed at
//! its own serial line, and what a run reads of it -- with the stand-ins
//! for a running machine the other modules' tests start.

use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use atomos_qemu::directory::Directory;
use atomos_qemu::launch::Launched;
use atomos_qemu::machine::{
    Accelerator, BLOCK, Bus, Capture, Card, Credential, Disk, Display, End, Format, Handed,
    Identity, Iommu, Network, Place, Port, Processor, Reboot, Serial, Sound, Start, TESTD_PORT,
    Written, mebibytes,
};
use atomos_qemu::tpm::Tpm;
use atomos_qemu::verdict::Verdict;
use atomos_secret::SecretBox;
use atomos_testkit::timeout::Timeout;

use super::super::lending::DaemonLine;
use super::{
    ASKED, Asked, By, Lines, Machine, Opened, READ_AFTER, Running, Typing, Watched, answered,
};

/// A process to stand for QEMU, which runs until it is stopped.
fn sleeping() -> std::process::Child {
    atomos_testkit::run::command("sleep")
        .arg("60")
        .spawn()
        .expect("sleep runs")
}

/// The lines of a stand-in machine ([`stand_in`]): the log it is read by,
/// the socket its passphrase is typed on and the one its daemon is asked
/// on, where it has them, and its hypervisor's socket.
struct StandIn {
    serial: PathBuf,
    typed: Option<PathBuf>,
    asked: Option<PathBuf>,
    monitor: PathBuf,
}

impl StandIn {
    /// Read on `serial`, with no line typed or asked on, its hypervisor's
    /// socket `gw.qmp.sock` in `at`.
    fn read_on(at: &Path, serial: PathBuf) -> Self {
        Self {
            serial,
            typed: None,
            asked: None,
            monitor: at.join("gw.qmp.sock"),
        }
    }
}

/// The machine `gw` launched in `at` as far as a test launches one, with
/// `lines`: `qemu`, a process of the test's own, standing for QEMU, and
/// no TPM to stop.
fn stand_in(qemu: std::process::Child, at: &Path, lines: StandIn) -> Launched {
    let tpm = Tpm::named(at, "gw.tpm").expect("a name");
    let described = atomos_qemu::machine::Machine {
        serial: match lines.typed {
            Some(socket) => Serial::Socket {
                socket,
                log: lines.serial,
                listens: true,
            },
            None => Serial::Logged { log: lines.serial },
        },
        harness_line: None,
        monitor: lines.monitor,
        ports: lines
            .asked
            .into_iter()
            .map(|socket| Port {
                name: TESTD_PORT.to_owned(),
                end: End::Socket(socket),
            })
            .collect(),
        ..gateway(&FIRMWARE).described(at, at, &at.join("gw.vars.fd"), &tpm)
    };
    Launched::adopted(qemu, &described, &at.join("qemu.log")).expect("adopted")
}

/// The machine `name` beside the one under test, launched in `at` as far
/// as a test launches one: read on its console `<name>.serial.log`, asked
/// on `<name>.asked.sock`, its hypervisor at `<name>.qmp.sock`; `qemu`, a
/// process of the test's own, standing for its QEMU, and no TPM to stop.
pub(in crate::testing) fn launched_beside(
    at: &Path,
    name: &str,
    qemu: std::process::Child,
) -> Launched {
    let file = |kind: &str| at.join(format!("{name}.{kind}"));
    let tpm = Tpm::named(at, &format!("{name}.tpm")).expect("a name");
    let described = atomos_qemu::machine::Machine {
        serial: Serial::Logged {
            log: file("serial.log"),
        },
        harness_line: None,
        monitor: file("qmp.sock"),
        ports: vec![Port {
            name: TESTD_PORT.to_owned(),
            end: End::Socket(file("asked.sock")),
        }],
        ..gateway(&FIRMWARE).described(at, at, &file("vars.fd"), &tpm)
    };
    Launched::adopted(qemu, &described, &file("qemu.log")).expect("adopted")
}

/// A running machine `gw` in `at` whose QEMU is `launched`.
fn running_as(at: &Path, launched: Launched) -> Running {
    Running {
        transcript: (transcript_beside(launched.serial()), 0),
        name: "gw".to_owned(),
        qmp: at.join("gw.qmp.sock"),
        launched: Arc::new(launched),
        daemon: None,
        typing: None,
        clock: super::Clock::Real,
        sealing: false,
        ordered: std::cell::RefCell::new(Vec::new()),
        secure_boot: (Verdict::Enabled, at.join("gw.vars.fd")),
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

/// The transcript of the stand-in machine whose console is `serial`:
/// beside it, as the harness keeps a machine's.
pub(in crate::testing) fn transcript_beside(serial: &Path) -> PathBuf {
    serial.with_file_name(format!("gw.{}", super::TRANSCRIPT))
}

/// `text` said by the stand-in machine whose console is `serial`, in
/// place of what it said before: on its console, and each line of its
/// daemon's in it -- from its `TESTD ` on, where the line ended -- as a
/// record of its transcript ([`transcript_beside`]), as the daemon says
/// every line of its on both.
///
/// # Errors
///
/// Either file cannot be written.
pub(in crate::testing) fn said_on(
    serial: &Path,
    text: impl AsRef<str>,
) -> Result<(), std::io::Error> {
    std::fs::write(serial, text.as_ref())?;
    std::fs::write(transcript_beside(serial), "")?;
    transcribed(serial, text.as_ref())
}

/// `text` said after what the stand-in machine whose console is
/// `serial` said, as [`said_on`] says it.
///
/// # Errors
///
/// Either file cannot be written.
#[expect(
    clippy::disallowed_methods,
    reason = "a stand-in machine's console and transcript on the build host, appended as its daemon says them: no state of a machine (§5d rule 52)"
)]
pub(in crate::testing) fn said_after(serial: &Path, text: &str) -> Result<(), std::io::Error> {
    use std::io::Write as _;
    std::fs::OpenOptions::new()
        .append(true)
        .open(serial)?
        .write_all(text.as_bytes())?;
    transcribed(serial, text)
}

/// Each whole line of the daemon's in `text` written as a record of the
/// transcript beside `serial`, numbered on from those there.
#[expect(
    clippy::disallowed_methods,
    reason = "a stand-in machine's console and transcript on the build host, appended as its daemon says them: no state of a machine (§5d rule 52)"
)]
fn transcribed(serial: &Path, text: &str) -> Result<(), std::io::Error> {
    use std::io::Write as _;
    let file = transcript_beside(serial);
    let there = std::fs::read(&file).unwrap_or_default();
    let next = atomos_test_world::transcript::read(&there)
        .map_or(0, |read| read.said().lines().count())
        + 1;
    let records: String = text
        .split_inclusive('\n')
        .filter_map(|line| line.get(line.find("TESTD ")?..)?.strip_suffix('\n'))
        .zip(next..)
        .map(|(line, number)| {
            atomos_test_world::transcript::record(u64::try_from(number).unwrap_or(u64::MAX), line)
        })
        .collect();
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(file)?
        .write_all(records.as_bytes())
}

/// A machine running in `at`, saying what it says to `serial`, and its
/// daemon's lines to the transcript beside it ([`said_on`]): a process
/// stands for QEMU, another for its TPM.
pub(in crate::testing) fn running_on_a_stand_in(at: &Path, serial: PathBuf) -> Running {
    running_as(at, stand_in(sleeping(), at, StandIn::read_on(at, serial)))
}

/// A stand-in machine's log at `path`, opened to append to as its
/// daemon or its programs write it.
#[expect(
    clippy::disallowed_methods,
    reason = "a stand-in machine's logs on the build host, appended as its programs write them: no state of a machine (§5d rule 52)"
)]
pub(in crate::testing) fn appended(path: &Path) -> Result<std::fs::File, std::io::Error> {
    std::fs::OpenOptions::new().append(true).open(path)
}

/// The line to the daemon of `running`, a stand-in, taken up as its start
/// takes it up: on the machine as it was launched, its transcript read from
/// where it began.
pub(in crate::testing) fn taken_up(running: &Running) -> Arc<DaemonLine> {
    let line = Arc::new(DaemonLine::default());
    DaemonLine::taken_by(
        Some(&line),
        (&running.name, running.clock),
        &running.launched,
        &running.transcript,
    )
    .expect("a line");
    line
}

/// Each of `lines` said by the daemon whose transcript is `transcript`: a
/// record each, numbered on from those there, as the daemon says every
/// line of its.
#[expect(
    clippy::disallowed_methods,
    reason = "a stand-in machine's transcript on the build host, appended as its daemon says it: no state of a machine (§5d rule 52)"
)]
pub(in crate::testing) fn said_in(transcript: &Path, lines: &[&str]) {
    use std::io::Write as _;
    let there = std::fs::read(transcript).unwrap_or_default();
    let next = atomos_test_world::transcript::read(&there)
        .map_or(0, |read| read.said().lines().count())
        + 1;
    let records: String = lines
        .iter()
        .zip(next..)
        .map(|(line, number)| {
            atomos_test_world::transcript::record(u64::try_from(number).unwrap_or(u64::MAX), line)
        })
        .collect();
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(transcript)
        .and_then(|mut file| file.write_all(records.as_bytes()))
        .expect("said");
}

/// The next connection a test's own server `listener` accepts: as it
/// blocks, or, where the listener is set not to, none yet.
///
/// # Errors
///
/// What the kernel answered.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
pub(in crate::testing) fn accepted(
    listener: &std::os::unix::net::UnixListener,
) -> Result<std::os::unix::net::UnixStream, std::io::Error> {
    listener.accept().map(|(stream, _)| stream)
}

/// A machine running in `at` whose daemon answers each line said to it
/// on its line with the line `answers` makes of it. The daemon's thread
/// gives back every line it heard once the machine is gone -- the test
/// said at least one line to it, or the thread waits on its line still.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn answering_on_a_stand_in(
    at: &Path,
    mut answers: impl FnMut(&str) -> String + Send + 'static,
) -> (Running, std::thread::JoinHandle<Vec<String>>) {
    use std::io::BufRead as _;
    let socket = at.join("gw.asked.sock");
    let serial = at.join("serial.log");
    said_on(&serial, BOOTED).expect("written");
    let directory = Directory::open(at).expect("the run's directory");
    let listener =
        std::os::unix::net::UnixListener::bind(directory.address(&socket).expect("an address"))
            .expect("the line");
    let daemon = {
        let serial = serial.clone();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("connected");
            let mut heard = Vec::new();
            for line in std::io::BufReader::new(stream).lines() {
                let line = line.expect("a line");
                said_after(&serial, &format!("{}\n", answers(&line))).expect("written");
                heard.push(line);
            }
            heard
        })
    };
    let running = running_as(
        at,
        stand_in(
            sleeping(),
            at,
            StandIn {
                asked: Some(socket),
                ..StandIn::read_on(at, serial)
            },
        ),
    );
    (running, daemon)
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

/// Verifies: the coordinator's ruling of 2026-12-31 on the eight-hour
/// router -- the long run asked by its own word, `ATOMOS_TEST_LONG_RUN`, in
/// hours, and by no clock; never fewer than its resources are judged in
/// (the coordinator's ruling of 2027-01-01 on the two-hour proof).
/// Technique: boundary values -- none, 0, the shortest and the hour below
/// it, 24, 25, a word. Oracle: the ruling's hours, a day at most, the
/// shortest from the slope's own figures, and the refusal's words.
#[test]
fn a_long_run_lives_the_hours_it_is_told_and_a_day_at_most() {
    use super::LongRun;
    let shortest = LongRun::shortest();
    assert_eq!(LongRun::named(None), Ok(None));
    assert_eq!(
        LongRun::named(Some(&shortest.to_string())),
        Ok(Some(LongRun { hours: shortest }))
    );
    assert_eq!(LongRun::named(Some("8")), Ok(Some(LongRun { hours: 8 })));
    assert_eq!(LongRun::named(Some("24")), Ok(Some(LongRun { hours: 24 })));
    let below = (shortest - 1).to_string();
    for refused in ["0", &below, "25", "eight", "8h", ""] {
        assert_eq!(
            LongRun::named(Some(refused)),
            Err(format!(
                "ATOMOS_TEST_LONG_RUN says {refused:?}: it is how many hours the long run \
                 lives, {shortest} to 24: in fewer, the machine's resources are not sampled 10 \
                 times after their warm-up of 60 minutes, one every 10 minutes, which their \
                 slope is judged from"
            )),
        );
    }
}

/// Verifies: the coordinator's ruling of 2027-01-01 on the two-hour proof
/// -- the shortest long run a run may ask for leaves the machine's
/// resources at least [`endurance::MINIMUM`] samples after the warm-up,
/// and an hour fewer leaves too few: its verdict is the slope's, not
/// "too short to judge". Technique: boundary values around
/// [`super::LongRun::shortest`]. Oracle: the judgement itself,
/// [`endurance::Endured::judged`], of a level held flat, sampled every
/// [`endurance::EVERY`] from the run's start to its end.
#[test]
fn the_shortest_long_run_leaves_its_resources_enough_samples_to_be_judged() {
    use atomos_test_world::endurance::{self, Endured, Resource, Sample, Subject, Verdict};
    let judged = |hours: u32| {
        let lived = super::LongRun::HOUR * hours;
        let mut samples = Vec::new();
        let mut at = std::time::Duration::ZERO;
        while at <= lived {
            samples.push(Sample {
                at,
                level: 1,
                ceiling: 1 << 30,
            });
            at += endurance::EVERY;
        }
        Endured::judged(Resource::Memory, Subject::machine(), &samples).verdict
    };
    let shortest = super::LongRun::shortest();
    assert_eq!(judged(shortest), Verdict::Lasts);
    assert_eq!(judged(shortest - 1), Verdict::Unjudged);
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
        render_node: None,
        serial_console: false,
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
fn a_machine_is_described_with_the_display_and_the_render_node_it_is_given() {
    // Requirement: a machine of the project's has a screen that draws in
    // 3D on the render node its run chose, served on a socket of its own
    // in its directory; the prober has none, and draws on none.
    // Technique: equivalence partitioning -- a machine's screen and none.
    // Oracle: the harness's machine, whose GPU sits in its display's slot
    // and draws on the node it is told (atomos-qemu).
    let tpm = Tpm::named(Path::new("/run"), "gw.tpm").expect("a name");
    let node = Path::new("/dev/dri/renderD129");
    for (display, render_node) in [(Display::None, None), (Display::OF_A_MACHINE, Some(node))] {
        let machine = Machine {
            display,
            render_node,
            ..gateway(&FIRMWARE)
        };
        let described = machine.described(
            Path::new("/run"),
            Path::new("/run"),
            Path::new("/run/gw.vars.fd"),
            &tpm,
        );
        assert_eq!(described.display, display);
        assert_eq!(described.render_node.as_deref(), render_node);
        assert_eq!(described.screen, Path::new("/run/gw.screen.sock"));
        assert_eq!(
            described.slots().expect("placed").display.is_some(),
            display.draws_in_3d()
        );
        let told = described.arguments().expect("told").join(" ");
        assert_eq!(
            told.contains(
                " -display egl-headless,rendernode=/dev/dri/renderD129 -vnc vnc=unix:gw.screen.sock "
            ),
            display.draws_in_3d(),
            "{told}"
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
            stood_in: vec![PathBuf::from("/run/member-data-1.raw")],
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
    // sectors put it; a disk stood in for a pool's member is QEMU's usual.
    let machine = Machine {
        sector: atomos_image::sector::Size::Bytes4096,
        beside: super::Beside {
            stood_in: vec![PathBuf::from("/run/member-data-1.raw")],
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
            stood_in: vec![PathBuf::from("/run/member-data-1.raw")],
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
            // Its own serial line, kept, its passphrase typed at none;
            // the harness's after it, which its test image names its
            // console (REQ-TESTIMAGE-14).
            serial: Serial::Logged {
                log: PathBuf::from("/run/gw.own-line.serial.log")
            },
            harness_line: Some(Serial::Logged {
                log: PathBuf::from("/run/gw.serial.log")
            }),
            monitor: PathBuf::from("/run/gw.qmp.sock"),
            disks: vec![
                // Its one disk, never written, and first in the
                // firmware's order: no disk stood in for a pool's member
                // is tried before it.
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
                // The disk standing for a member of its pool, written.
                Disk {
                    file: PathBuf::from("/run/member-data-1.raw"),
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
            ports: the_gateway_s_ports(),
            display: Display::None,
            mode: atomos_qemu::machine::MODE,
            monitors: None,
            serial_loop: None,
            traced: None,
            iommu: Iommu::None,
            // Its screen's socket in its directory, which QEMU serves on
            // none: it has no screen.
            screen: PathBuf::from("/run/gw.screen.sock"),
            render_node: None,
            measurement: None,
            sound: Sound::None,
        }
    );
    placed_and_captured(&described);
}

/// The ports of the gateway the test before describes in `/run`, its
/// daemon asked on its line: that line, its journal beside its console,
/// and its daemon's transcript, which its judge reads.
fn the_gateway_s_ports() -> Vec<Port> {
    vec![
        Port {
            name: "de.ts13.atomos.testd".to_owned(),
            end: End::Socket(PathBuf::from("/run/gw.asked.sock")),
        },
        Port {
            name: "de.ts13.atomos.journal".to_owned(),
            end: End::File(PathBuf::from("/run/gw.journal.export")),
        },
        Port {
            name: "de.ts13.atomos.transcript".to_owned(),
            end: End::File(PathBuf::from("/run/gw.transcript")),
        },
    ]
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

/// A machine running in `at` as [`running_on_a_stand_in`] has it, whose
/// hypervisor hangs up on each of the first `times` that ask it, unasked:
/// one that cannot be asked. The thread that hangs up ends with them.
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
pub(in crate::testing) fn unaskable(
    at: &Path,
    times: usize,
) -> (Running, std::thread::JoinHandle<()>) {
    let running = running_on_a_stand_in(at, at.join("serial.log"));
    let listener =
        std::os::unix::net::UnixListener::bind(running.launched.monitor()).expect("bound");
    let hanging_up = std::thread::spawn(move || {
        for _ in 0..times {
            drop(listener.accept().expect("asked"));
        }
    });
    (running, hanging_up)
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
    said_on(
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
    said_on(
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
    said_on(
        &serial,
        format!("{BOOTED}TESTD summary 1 answered, 0 failed\n"),
    )
    .expect("what it said");
    assert!(running.said().is_ok());
    drop(running);
}

#[test]
fn a_hypervisor_that_cannot_be_asked_is_not_asked_saying_whose() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    // Its QMP hangs up on whoever asks.
    let (running, hanging_up) = unaskable(at, 4);
    for refused in [
        running.cable(0, false),
        running.reset(),
        running.paused(true),
        running.reboots_in_place(true),
    ] {
        let said = atomos_error::said(refused.expect_err("hung up on").as_ref());
        assert!(
            said.starts_with(&format!(
                "gw's hypervisor at {}: QMP",
                at.join("gw.qmp.sock").display()
            )),
            "{said}"
        );
    }
    assert!(running.ordered.borrow().is_empty(), "nothing ordered");
    hanging_up.join().expect("hung up");
    drop(running);
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_hypervisor_that_does_not_answer_is_said_by_its_socket_s_own_path() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let run = deep_run(&temporary);
    let qmp = run.join(format!("{}.qmp.sock", longest_name()));
    let mut running = running_as(
        &run,
        stand_in(
            sleeping(),
            &run,
            StandIn {
                monitor: qmp.clone(),
                ..StandIn::read_on(&run, run.join("serial.log"))
            },
        ),
    );
    running.qmp = qmp;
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
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_reboot_ends_it_again_once_the_start_after_the_stand_in_for_setup_is_under_way() {
    use std::io::{BufRead as _, BufReader, Write as _};

    let installed = atomos_test_image::fitting::setup_installed();
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let run = deep_run(&temporary);
    let serial = run.join("serial.log");
    // Its first start, the seal made: nothing asked of its hypervisor yet.
    std::fs::write(
        &serial,
        format!("atomos-init: the machine ID is 0123\n{installed}\n"),
    )
    .expect("written");
    let mut running = running_on_a_stand_in(&run, serial.clone());
    running.sealing = true;
    let said = running
        .until_console("its line", Timeout::Answer.duration(), |said| {
            said.contains(&installed)
        })
        .expect("said");
    assert!(said.contains(&installed));
    assert!(running.sealing, "still to start again");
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
    said_on(
        &serial,
        format!(
            "{BOOTED}atomos-init: the machine ID is 0123\n{installed}\nBdsDxe: loading\n\
                 {BOOTED}atomos-init: the machine ID is 0123\nTESTD summary\n"
        ),
    )
    .expect("written");
    // Waited for as a machine beside the image is, with one that the
    // test stands in for nothing for, which is not waited for.
    let other = tempfile::tempdir().expect("a directory of the test's own");
    let unsealing = running_on_a_stand_in(other.path(), other.path().join("serial.log"));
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

/// Verifies: REQ-TESTIMAGE-14. Technique: partition. Oracle: a virtual
/// machine's image names its first line a console, read with no second
/// (the kernel binds one serial port); one naming none on the second (below).
#[test]
fn a_machine_is_read_on_its_serial_console_where_its_image_names_one() {
    let tpm = Tpm::named(Path::new("/run"), "gw.tpm").expect("a name");
    let machine = Machine {
        serial_console: true,
        ..gateway(&FIRMWARE)
    };
    let run = Path::new("/run");
    let described = machine.described(run, run, Path::new("/run/gw.vars.fd"), &tpm);
    let read = PathBuf::from("/run/gw.serial.log");
    let logged = Serial::Logged { log: read };
    assert_eq!(
        (&described.serial, &described.harness_line),
        (&logged, &None)
    );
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
    // Its own line kept (REQ-TESTIMAGE-14).
    assert_eq!(
        credited.serial,
        Serial::Logged {
            log: PathBuf::from("/run/gw.own-line.serial.log")
        }
    );
    let line = SecretBox::new(Box::from("the run's passphrase"));
    let typed = described(opened(By::Typed(&line)), Vec::new());
    assert_eq!(
        typed.serial,
        Serial::Socket {
            socket: PathBuf::from("/run/gw.own-line.sock"),
            log: PathBuf::from("/run/gw.own-line.serial.log"),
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
    // Either way the harness reads it on its second line (REQ-TESTIMAGE-14).
    let harness = Some(Serial::Logged {
        log: PathBuf::from("/run/gw.serial.log"),
    });
    for machine in [&credited, &typed] {
        assert_eq!(machine.reboot, Reboot::Ends);
        assert_eq!(machine.harness_line, harness);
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
    // Typed where it is typed at its console -- whose line is then a
    // socket QEMU listens on (below) -- and nowhere else.
    let typing = super::Typing::at(Some(opened(By::Typed(&line)))).expect("typed");
    assert_eq!((typing.answered, typing.asked), (0, None));
    assert_eq!(typing.line.expose_secret(), "the run's passphrase");
    let file = Path::new("/run/vault.credential");
    for vault in [
        Some(opened(By::Tpm)),
        Some(opened(By::Credential(file))),
        None,
    ] {
        assert!(super::Typing::at(vault).is_none(), "{vault:?}");
    }
    assert_eq!(
        sealed.credentials,
        [Credential::File(PathBuf::from("/run/setup.credential"))]
    );
    assert_eq!(
        sealed.serial,
        Serial::Logged {
            log: PathBuf::from("/run/gw.own-line.serial.log")
        }
    );
}

#[test]
fn the_start_after_the_stand_in_for_setup_is_told_by_atomos_init_speaking_after_its_line() {
    use super::started_again_after_sealing;

    let installed = atomos_test_image::fitting::setup_installed();

    let first = "atomos-init: the machine ID is 0123\n[  OK  ] Started units\n";
    assert!(!started_again_after_sealing(first));
    let sealed = format!("{first}{installed}\n[  OK  ] Reached target reboot.target\n");
    assert!(!started_again_after_sealing(&sealed));
    assert!(started_again_after_sealing(&format!(
        "{sealed}BdsDxe: loading Boot0001\natomos-init: the machine ID is 0123\n"
    )));
    assert!(!started_again_after_sealing(
        "atomos-init: the machine ID is 0123\n"
    ));
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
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
    let socket = at.join(format!("beside/{}.own-line.sock", longest_name()));
    let directory = Directory::open(at).expect("the run's directory");
    let listener =
        std::os::unix::net::UnixListener::bind(directory.address(&socket).expect("an address"))
            .expect("the serial line");
    drop(directory);
    // A process to stand for QEMU, stopped when the machine is.
    let mut running = running_as(
        at,
        stand_in(
            sleeping(),
            at,
            StandIn {
                typed: Some(socket),
                ..StandIn::read_on(at, at.join("serial.log"))
            },
        ),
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
        answered(running.typing.as_mut(), &running.launched, said)
    };
    let due = answer(&mut running, &once).expect("nothing typed yet");
    let asked = running
        .typing
        .as_ref()
        .and_then(|typing| typing.asked)
        .expect("a question waiting");
    assert_eq!(due, Some(asked + READ_AFTER), "looked at again then");
    asked_a_while_ago(&mut running);
    assert_eq!(answer(&mut running, &once).expect("typed"), None);
    assert_eq!(answer(&mut running, &once).expect("not again"), None);
    let twice = format!("{once}that passphrase does not open the vault\n{ASKED}\n");
    assert!(
        answer(&mut running, &twice)
            .expect("nothing typed yet")
            .is_some()
    );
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

/// Verifies: STD-SEC-38 (a VM test with any refusal of any enforcer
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
        "TESTD failed hardening:nothing_refused [hardening:-]\t\
         refused 1 time(s) in this boot:"
            .to_owned()
    });
    said_after(
        &at.join("serial.log"),
        "TESTD ok hardening:nothing_refused [hardening:-]\n",
    )
    .expect("what it said first");
    let claims = "hardening:nothing_refused\tthree\thardening:-\n";
    let carried = super::super::tests::wired("", claims, Vec::new());
    let kept = "";
    let told = super::super::booting::refusals(&mut running, (&carried, kept))
        .expect("answered at the end");
    assert!(
        told.starts_with("TESTD failed hardening:nothing_refused ") && told.ends_with('\n'),
        "{told}"
    );
    // An image that makes no such claim is not asked it, nor one the run
    // left it out of by its own list (Q-187).
    let unmade = super::super::tests::wired("", "", Vec::new());
    assert_eq!(
        super::super::booting::refusals(&mut running, (&unmade, kept)).expect("not asked"),
        ""
    );
    let left = "system:hostname/live\nhardening:nothing_refused\n";
    assert_eq!(
        super::super::booting::refusals(&mut running, (&carried, left)).expect("not asked"),
        ""
    );
    drop(running);
    assert_eq!(
        heard.join().expect("the daemon"),
        ["ask hardening:nothing_refused"]
    );
    // An image that makes it, in a run that did not leave it out, whose
    // round did not answer it: a red of its own, never silence.
    let unanswered = at.join("unanswered.log");
    said_on(
        &unanswered,
        "[    0.000000] Secure boot enabled\nTESTD ok system:hostname/live [hostname:4]\n",
    )
    .expect("its round");
    let mut silent = running_on_a_stand_in(at, unanswered);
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
    const SAID: &str = "[    0.000000] Secure boot enabled\nbooting\nTESTD ok a:one [a:1]\n";
    // What its daemon said of it, as its transcript holds it.
    const ANSWERED: &str = "TESTD ok a:one [a:1]\n";
    let temporary = tempfile::Builder::new()
        .prefix("atomos-watched-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    let serial = at.join("serial.log");
    said_on(&serial, SAID).expect("written");
    let mut running = running_on_a_stand_in(at, serial.clone());
    assert_eq!(
        running
            .watched(
                super::Of::Transcript,
                "its answer",
                Timeout::Answer.duration(),
                &[],
                |said| said.contains("TESTD ok a:one")
            )
            .expect("watched"),
        Watched::Enough(ANSWERED.to_owned())
    );
    assert_eq!(
        running
            .watched(
                super::Of::Transcript,
                "a summary",
                std::time::Duration::ZERO,
                &[],
                |said| said.contains("summary")
            )
            .expect("watched"),
        Watched::Waited(ANSWERED.to_owned())
    );
    // Its console, where a wait is of it: every line, the daemon's
    // among them.
    assert_eq!(
        running
            .watched(
                super::Of::Console,
                "booting",
                std::time::Duration::ZERO,
                &[],
                |said| said.contains("booting")
            )
            .expect("watched"),
        Watched::Enough(SAID.to_owned())
    );
    // As a hub's line: what its daemon said, however the watch ended.
    assert_eq!(
        running
            .watch("anything", std::time::Duration::ZERO, &[], &mut |_| true)
            .expect("watched"),
        ANSWERED
    );
    assert_eq!(
        running
            .watch("a summary", std::time::Duration::ZERO, &[], &mut |_| false)
            .expect("watched"),
        ANSWERED
    );
    std::fs::write(&serial, "[    8.7] reboot: System halted\n").expect("written");
    let halted = running
        .watch("an answer", Timeout::Boot.duration(), &[], &mut |_| false)
        .expect_err("a halted machine says nothing more")
        .to_string();
    assert!(
        halted.starts_with("gw halted before an answer\n"),
        "{halted}"
    );
    drop(running);
}

#[test]
fn a_watch_is_woken_by_what_its_machine_says_and_by_qemu_s_end_never_by_its_patience() {
    // State transition, oracle `inotify(7)` and `pidfd_open(2)`: a wait
    // given the whole of a boot's patience ends once its daemon's line is
    // written by another, and once QEMU ends -- each its event; and where a
    // passphrase is to be typed, a wait ends by the moment the console
    // agent reads it, never later.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-woken-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    let serial = at.join("serial.log");
    said_on(&serial, BOOTED).expect("written");
    let mut running = running_on_a_stand_in(at, serial.clone());
    let saying = {
        let serial = serial.clone();
        std::thread::spawn(move || said_after(&serial, "[ 2.0] TESTD summary 0 answered\n"))
    };
    let said = running
        .until("its summary", Timeout::Boot.duration(), |said| {
            said.contains("TESTD summary")
        })
        .expect("said");
    saying.join().expect("the writer").expect("written");
    assert_eq!(said, "TESTD summary 0 answered\n");
    let began = std::time::Instant::now();
    assert_eq!(
        answered(None, &running.launched, ASKED).expect("nothing to type"),
        None,
        "nothing to type"
    );
    let mut typing = Typing {
        line: SecretBox::new(Box::from("abc123")),
        answered: 0,
        asked: Some(began),
    };
    assert_eq!(
        answered(Some(&mut typing), &running.launched, ASKED).expect("not yet typed"),
        Some(began + READ_AFTER),
        "looked at again when it is to be typed"
    );
    // A QEMU that ends while it is waited on: its pidfd ends the wait.
    let quick = atomos_testkit::run::command("sleep")
        .arg("0.2")
        .spawn()
        .expect("sleep runs");
    drop(running);
    let mut running = running_as(at, stand_in(quick, at, StandIn::read_on(at, serial)));
    let stopped = running
        .until("its next round", Timeout::Boot.duration(), |_| false)
        .expect_err("QEMU ended")
        .to_string();
    assert!(
        stopped.starts_with("gw stopped (exit status: 0) before its next round"),
        "{stopped}"
    );
    assert!(
        began.elapsed() < Timeout::Boot.duration(),
        "woken by its end"
    );
    drop(running);
}

#[test]
fn a_torn_transcript_is_red_and_a_record_qemu_s_end_cut_is_said_in_its_own_words() {
    // Verifies: REQ-TEST-893
    use atomos_test_world::transcript::record;
    let temporary = tempfile::Builder::new()
        .prefix("atomos-torn-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    let serial = at.join("serial.log");
    said_on(
        &serial,
        "[    0.000000] Secure boot enabled\nTESTD ok a:one [a:1]\n",
    )
    .expect("written");
    let mut running = running_on_a_stand_in(at, serial.clone());
    let transcript = transcript_beside(&serial);
    let first = record(1, "TESTD ok a:one [a:1]");
    // Record 2 lost: never a line read past it.
    std::fs::write(
        &transcript,
        format!("{first}{}", record(3, "TESTD summary")),
    )
    .expect("written");
    let torn = running.said().expect_err("a record lost").to_string();
    assert_eq!(
        torn,
        format!(
            "gw: {}, its test daemon's transcript from byte 0: {}",
            transcript.display(),
            atomos_error::said(&atomos_test_world::transcript::Torn::Lost {
                after: 1,
                number: 3,
                at: first.len(),
            })
        )
    );
    // QEMU ended inside record 2: the wait is red, and says so.
    std::fs::write(&transcript, format!("{first}2 13 TESTD summ")).expect("written");
    running.launched.stopped();
    let stopped = running
        .watched(
            super::Of::Transcript,
            "its summary",
            Timeout::Answer.duration(),
            &[],
            |_| false,
        )
        .expect_err("it stopped")
        .to_string();
    assert!(stopped.starts_with("gw stopped ("), "{stopped}");
    let cut = atomos_test_world::transcript::Torn::Cut {
        at: first.len(),
        there: "2 13 TESTD summ".len(),
    };
    assert!(
        stopped.contains(&format!(
            "its test daemon's transcript from byte 0: {}",
            atomos_error::said(&cut)
        )),
        "{stopped}"
    );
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

/// The daemon's transcript, never asked where the console says its unit
/// failed, or says no end at all.
fn unasked() -> Result<Vec<String>, String> {
    panic!("the transcript is asked only for a clean end no order explains")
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
    let mut running = running_on_a_stand_in(at, serial);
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
            "gw's test daemon ended before the summary of what it broke: the kernel killed \
                 its process for want of memory (systemd: oom-kill); the console: [  975.6] \
                 systemd[1]: atomos-testd.service: Failed with result 'oom-kill'.; the kernel's \
                 last kill for memory before it: [  975.4] Out of memory: Killed process 1060 \
                 (atomos-testd) total-vm:164112kB\n"
        ),
        "{refused}"
    );
    drop(running);
    // A daemon that ended with no kill for memory says what its result
    // means and its own line alone; a result systemd's table does not
    // name is one atomos does not know, never guessed.
    assert_eq!(
        super::daemon_ended(
            "x\nsystemd[1]: atomos-testd.service: Failed with result 'exit-code'.\n",
            &[],
            unasked
        )
        .as_deref(),
        Some(
            "its process exited with an error, an exit code other than nought (systemd: \
                 exit-code); the console: systemd[1]: atomos-testd.service: Failed with result \
                 'exit-code'."
        )
    );
    assert_eq!(
        super::daemon_ended(
            "systemd[1]: atomos-testd.service: Failed with result 'lost'.\n",
            &[],
            unasked
        )
        .as_deref(),
        Some(
            "a word atomos does not know (systemd: lost); the console: systemd[1]: \
                 atomos-testd.service: Failed with result 'lost'."
        )
    );
    assert_eq!(
        super::daemon_ended("TESTD summary 3 2 1\n", &[], unasked),
        None
    );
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
    let mut running = running_on_a_stand_in(at, serial);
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
        // A machine's screen, served on a socket, its passphrase typed at
        // its console, a line to its daemon and one it reads the world's
        // time on: every socket a machine has.
        display: Display::OF_A_MACHINE,
        render_node: Some(Path::new("/dev/dri/renderD128")),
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
    // Its TPM's socket bound, as its launch binds it for swtpm, however
    // deep it lies.
    let emulated = Tpm::named(&beside, &format!("{name}.tpm")).expect("a name");
    let listening = emulated.listening().expect("bound");
    let directory = Directory::open(&run).expect("the run's directory");
    let tpm = emulated.socket();
    assert!(tpm.as_os_str().len() > atomos_qemu::directory::ADDRESS_LENGTH);
    assert!(
        std::os::unix::net::UnixStream::connect(directory.address(&tpm).expect("an address"))
            .is_ok(),
        "the TPM's socket takes connections"
    );
    drop(listening);
    // QEMU, started in the run's directory, told each socket by its name
    // there, the longest well within what an address holds; and each
    // reached from here through the directory's descriptor.
    let described = machine.described(&run, &beside, &beside.join("vars.fd"), &emulated);
    let told = described.arguments().expect("told");
    let screen = beside.join(format!("{name}.screen.sock"));
    let sockets = [
        described.monitor.clone(),
        tpm,
        beside.join(format!("{name}.own-line.sock")),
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
    // The screen's, as `-vnc` takes a socket: by its name there too.
    let screen_named = screen
        .strip_prefix(&run)
        .expect("below the run's directory");
    assert!(
        told.contains(&format!("vnc=unix:{}", screen_named.display())),
        "{told:?}"
    );
    assert!(
        directory
            .address(&screen)
            .expect("an address")
            .as_os_str()
            .len()
            <= atomos_qemu::directory::ADDRESS_LENGTH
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
    atomos_qemu::launch::manufactured(
        &tpm,
        atomos_qemu::launch::Life::Fresh,
        &atomos_qemu::launch::Wall(Timeout::Answer.duration()),
    )
    .expect("manufactured");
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
fn a_machine_dropped_is_stopped_and_waited_for() {
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let running = running_on_a_stand_in(at, at.join("serial.log"));
    let qemu = running.launched.pid();
    drop(running);
    assert!(
        !Path::new(&format!("/proc/{qemu}")).exists(),
        "{qemu} stopped and waited for"
    );
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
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
    said_on(&serial, format!("{BOOTED}TESTD broke a:b\n")).expect("written");
    let transcript = transcript_beside(&serial);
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
        let transcript = transcript.clone();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("connected");
            let mut heard = String::new();
            std::io::BufReader::new(stream)
                .read_line(&mut heard)
                .expect("a line");
            let mut log = appended(&transcript).expect("the transcript");
            // A whole record, and in the same write one QEMU has written
            // part of; the rest of it once the reader looked.
            log.write_all(
                format!(
                    "2 {} {beside}\n3 42 TESTD broke a:b\tit could not be broken: ",
                    beside.len()
                )
                .as_bytes(),
            )
            .expect("written");
            log.flush().expect("flushed");
            look.recv_timeout(Timeout::Answer.duration())
                .expect("the reader's look while the record is cut, within Timeout::Answer");
            log.write_all(b"no\n").expect("written");
            heard
        })
    };
    drop(directory);
    let mut running = running_as(
        at,
        stand_in(
            sleeping(),
            at,
            StandIn {
                asked: Some(socket),
                ..StandIn::read_on(at, serial)
            },
        ),
    );
    assert_eq!(running.transcript.0, transcript);
    let answer = running
        .told("break a:b", Timeout::Answer.duration(), |line| {
            if line == beside {
                // Told at each look that finds it; the daemon hears the
                // first.
                let _ = looked.send(());
            }
            line.contains("TESTD broke a:b")
        })
        .expect("answered");
    assert_eq!(answer, "TESTD broke a:b\tit could not be broken: no");
    assert_eq!(daemon.join().expect("the daemon"), "break a:b\n");
    drop(running);
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_machine_under_qemu_is_asked_as_any_round_asks_one() {
    // Requirement: a round and a disturbance ask a machine under QEMU
    // through [`Asked`] (M3.175), as they ask a stand-in. Technique:
    // interface test against a stand-in daemon on the machine's line;
    // oracle: what the daemon heard and what its console says.
    use std::io::BufRead as _;

    let temporary =
        atomos_testkit::shallow::directory("cli-asked").expect("a directory of the test's own");
    let at = temporary.path();
    let socket = at.join("gw.asked.sock");
    let serial = at.join("serial.log");
    said_on(&serial, BOOTED).expect("written");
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
                said_after(&serial, &answer).expect("written");
                heard.push(line);
            }
            heard
        })
    };
    let mut running = running_as(
        at,
        stand_in(
            sleeping(),
            at,
            StandIn {
                asked: Some(socket),
                ..StandIn::read_on(at, serial)
            },
        ),
    );
    let asked: &mut dyn Asked = &mut running;
    asked.tell("ask").expect("said");
    let round = asked
        .until("its round", Timeout::Answer.duration(), &|said| {
            said.contains("TESTD summary")
        })
        .expect("its round");
    assert!(round.ends_with("TESTD summary 1\n"), "{round}");
    let answer = asked
        .told("ask a:b", Timeout::Answer.duration(), &|line| {
            line.contains("TESTD ok a:b")
        })
        .expect("answered");
    assert_eq!(answer, "TESTD ok a:b");
    assert_eq!(
        asked.said().expect("under Secure Boot"),
        "TESTD summary 1\nTESTD ok a:b\n",
        "what its daemon said, as its transcript holds it"
    );
    assert_eq!(daemon.join().expect("the daemon"), ["ask", "ask a:b"]);
    drop(running);
}

/// Verifies: REQ-TEST-851. Technique: state-transition. Oracle: specification (lent once its round is read; the run's again, for good, at its word, its cables, its reset button, its pause, how it reboots or its stop; a word before the lending takes nothing from it; the machine stopped by the run alone).
#[test]
fn the_run_lends_the_line_once_it_read_the_round_and_takes_it_back_as_it_acts() {
    // State transition of whose turn it is on a machine's line
    // (`DaemonLine`): the run's, lent to the hub's pulls, and the run's
    // again by its word, its cables, its reset button, its pause or how it
    // reboots -- and lent only once; a word before the lending leaves the
    // line to be lent. Oracle: the turn the line says after each, a machine
    // without a line lending nothing, and the machine stopped as the run
    // is dropped, though its line holds it still.
    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    // Its hypervisor's socket not there: every act refused.
    let mut running = running_on_a_stand_in(at, at.join("serial.log"));
    running.lend();
    running.take_back().expect("no line, nothing to take back");
    running.pulls_served().expect("no line, nothing to serve");
    assert!(pulling_daemon(&running).is_none());
    running.daemon = Some(taken_up(&running));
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
        running.daemon = Some(taken_up(&running));
        let line = running.daemon().expect("its line");
        running.lend();
        assert!(line.lent());
        assert!(acts(&mut running).is_err());
        assert!(line.taken_back());
    }
    // Stopped while its line is lent, as a run that failed meanwhile stops
    // it: the line let go first, the run's for good, and the machine
    // stopped by the run, whose line holds it on.
    running.daemon = Some(taken_up(&running));
    let line = running.daemon().expect("its line");
    running.lend();
    drop(running);
    assert!(line.taken_back() && !line.lent());
    let taken = line.taken().expect("taken up");
    assert!(
        taken.launched().ended().expect("asked").is_some(),
        "stopped by the run"
    );
}

/// The line a hub of machines beside it waits on, as the pulls ask a
/// machine under QEMU for it ([`super::super::pulling::Beside`]).
fn pulling_daemon(running: &Running) -> Option<Arc<DaemonLine>> {
    super::super::pulling::Beside::daemon(running)
}

/// Verifies: REQ-TEST-851. Technique: fault-injection. Oracle: specification (the run's word on a lent line answered by its own answer, never the pull's said while it waited).
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own server accepts its own client (decision 0381)"
)]
fn a_line_told_while_a_pull_is_under_way_is_answered_by_its_own_answer() {
    // Requirement (pullasks' finding 3): the run's word on a line it lent
    // waits for the pull under way, and what it then reads as its answer
    // is said after its word -- never the pull's answer, said while it
    // waited. Technique: a stand-in daemon on a real socket, the machine's
    // one line to it shared by the pull and the run; the pull's answer
    // said only once the run waits to take its line back. Oracle: the
    // answer the run reads, with an `answered` loose enough to take
    // either, and what the daemon heard, in order, on the one line.
    use std::io::BufRead as _;

    let temporary =
        atomos_testkit::shallow::directory("cli-line").expect("a directory of the test's own");
    let at = temporary.path();
    let socket = at.join("gw.asked.sock");
    let serial = at.join("serial.log");
    said_on(&serial, BOOTED).expect("written");
    let listener = std::os::unix::net::UnixListener::bind(&socket).expect("the line");
    let daemon = {
        let serial = serial.clone();
        std::thread::spawn(move || {
            let (stream, _) = listener.accept().expect("connected");
            let mut heard = Vec::new();
            // The pull's ask and the run's: the line stays open while the
            // machine does -- this test's.
            for asked in std::io::BufReader::new(stream)
                .lines()
                .map_while(Result::ok)
                .take(2)
            {
                if asked == "ask a:b" {
                    said_after(&serial, "TESTD ok a:b [x]\n").expect("written");
                }
                heard.push(asked);
            }
            heard
        })
    };
    let mut running = running_as(
        at,
        stand_in(
            sleeping(),
            at,
            StandIn {
                asked: Some(socket),
                ..StandIn::read_on(at, serial.clone())
            },
        ),
    );
    running.daemon = Some(taken_up(&running));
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
            said_after(&serial, "TESTD ok backup:pulled/files [pools.holds:20]\n")
                .expect("written");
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
    // pulls and has said its round on its transcript; and a machine under
    // QEMU as a hub's line its pulls ask on. Oracle: the take-back ends
    // well and the line is the run's; what the hub's line says is what its
    // daemon said, and a wait whose patience is over said with what it
    // waited for.
    use super::super::lending::tests::{StandIn as StandInQemu, heard, say};
    use super::super::pulling::Line as _;

    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let serial = at.join("serial.log");
    said_on(&serial, BOOTED).expect("written");
    let mut running = running_on_a_stand_in(at, serial.clone());
    running.daemon = Some(taken_up(&running));
    let beside = tempfile::tempdir().expect("the neighbour's directory");
    let (files, files_said) = heard(beside.path(), "files", "", StandInQemu::running());
    say(&files_said, &["TESTD summary 9 answered, 0 failed"]);
    let line = pulling_daemon(&running).expect("its line");
    line.pulls(vec![files]);
    running.lend();
    running.pulls_served().expect("files said its round");
    assert!(line.taken_back());
    // As a hub's line: what its daemon said, however a watch ended, and a
    // wait whose patience is over an error saying what was waited for.
    said_after(&serial, "TESTD summary 1 answered\n").expect("written");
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
        "a line nothing listens on refuses the ask"
    );
    hub.answered();
    drop(running);
}

/// Verifies: REQ-TEST-851. Technique: partition. Oracle: specification (one judgement of a machine gone for every watch of it: how QEMU ended and what it said, or the kernel's halt, each with what it said last; none for a patience over).
#[test]
fn a_machine_gone_is_said_alike_by_every_watch_of_it() {
    // Partition of how a watch of a machine ends without what it waited
    // for: its patience over, its kernel halted, its QEMU ended -- with
    // what QEMU said. Oracle: the one message `gone` gives each, the run's
    // and the hub's pulls' alike, and none for the patience.
    use std::os::unix::process::ExitStatusExt as _;

    use atomos_qemu::launch::{Overdue, Spent, Unsaid};

    let temporary = tempfile::tempdir().expect("a directory of the test's own");
    let at = temporary.path();
    let serial = at.join("serial.log");
    said_on(&serial, "[ 1.0] booted\n").expect("written");
    let running = running_on_a_stand_in(at, serial.clone());
    let gone = |unsaid: &Unsaid| {
        super::gone(
            ("gw", "an answer"),
            (&running.launched, &running.transcript),
            unsaid,
        )
        .map(|gone| gone.to_string())
    };
    let spent = Unsaid::Spent {
        spent: Spent(Box::new(Overdue(std::time::Duration::ZERO))),
        machines: vec![(0, "[ 1.0] booted".to_owned())],
    };
    assert_eq!(gone(&spent), None);
    assert_eq!(
        gone(&Unsaid::Halted { machine: 0 }),
        Some(format!(
            "gw halted before an answer\nit said last:\n  [ 1.0] booted\nall it said is in {}",
            serial.display()
        ))
    );
    std::fs::write(at.join("qemu.log"), "qemu: terminating on signal 15\n").expect("QEMU's log");
    let ended = Unsaid::Ended {
        status: std::process::ExitStatus::from_raw(15),
        machine: 0,
    };
    assert_eq!(
        gone(&ended),
        Some(format!(
            "gw stopped (signal: 15 (SIGTERM)) before an answer\nQEMU said:\n  qemu: terminating \
             on signal 15\nit said last:\n  [ 1.0] booted\nall it said is in {}",
            serial.display()
        ))
    );
}
