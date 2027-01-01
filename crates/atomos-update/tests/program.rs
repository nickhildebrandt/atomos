// SPDX-License-Identifier: Apache-2.0

//! The program, each of its parts as its unit starts it: on a machine in the
//! test's directory, with what each part says and the status it exits with.
//! And the program itself, started as its units start it on a machine that
//! is no slot's: each says so, and exits as its unit expects. The writer of
//! a push is `pushed.rs`'s.

mod common;

use std::ffi::OsString;

use atomos_image::disk;
use atomos_journal::message::update;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_testkit::timeout::Timeout;
use atomos_time_record::waiting::Waited;
use atomos_update::program::{Context, run_with};

use common::{Closed, Left, Machine, NEWER, RUNNING, ran, today};

/// The context a run on `machine` has: no wait for the clock asked of it
/// ([`common::never_waited`]).
fn context(machine: &Machine) -> Context {
    Context {
        root: machine.root().to_path_buf(),
        today: today(),
        idle: Timeout::Answer.duration(),
        credentials: None,
        clocks: common::clocks(false),
        boottime: atomos_update::braked::boottime,
        peak: common::held,
        wait_for_the_clock: common::never_waited,
        tpm: common::NO_TPM,
        trigger: Some("atomos-update-fallback.timer".to_owned()),
        floor_read: common::as_left,
        manager: atomos_journal::notify::Systemd::default(),
        boot: None,
    }
}

/// The check of the minimum as the unit runs it on a machine whose clock
/// nothing the machine reaches can set: the kernel asked once, every
/// verdict by the clock as the context reads it.
const HELD: [&str; 3] = ["floor", "check", atomos_image::floor::UNSETTABLE];

/// The same check as the raise runs it once it counted: no pass taken
/// away or left (roadmap M9.101).
const HELD_AFTER_THE_RAISE: [&str; 3] = ["floor", "held", atomos_image::floor::UNSETTABLE];

/// The same on a machine whose clock something can set: a verdict that
/// needs the clock waits for it, by the context's wait.
const HELD_SETTABLE: [&str; 3] = ["floor", "check", atomos_image::floor::SETTABLE];

/// `context`, the kernel saying the clock is set where `set`.
fn clocked(context: &Context, set: bool) -> Context {
    Context {
        clocks: if set { wall_set } else { wall_unset },
        ..context.clone()
    }
}

thread_local! {
    /// The day the test's wall clock gives ([`on_the_wall`]): [`today`]
    /// unless the test sets another, on the test's own thread.
    static WALL: std::cell::Cell<Option<atomos_vault::administrator::Day>> =
        const { std::cell::Cell::new(None) };
}

/// The clocks as [`common::now`] reads them, but the wall clock at noon of
/// the test's day ([`WALL`]) -- the day the check of the minimum judges by,
/// read with the kernel's word -- the kernel saying the clock is set where
/// `set`.
fn on_the_wall(set: bool) -> atomos_update::braked::Clocks {
    let day = WALL.with(std::cell::Cell::get).unwrap_or_else(today);
    atomos_update::braked::Clocks {
        wall: (day.number() * 86_400 + 43_200) * 1_000,
        synchronised: set,
        ..common::now()
    }
}

/// [`on_the_wall`], the clock set: a context's reader of the clocks.
#[expect(
    clippy::unnecessary_wraps,
    reason = "a context's reader of the clocks, whose type it takes"
)]
fn wall_set() -> Result<atomos_update::braked::Clocks, atomos_syscall_process::Errno> {
    Ok(on_the_wall(true))
}

/// [`on_the_wall`], the clock not set.
#[expect(
    clippy::unnecessary_wraps,
    reason = "a context's reader of the clocks, whose type it takes"
)]
fn wall_unset() -> Result<atomos_update::braked::Clocks, atomos_syscall_process::Errno> {
    Ok(on_the_wall(false))
}

/// The program's run with `arguments` in `context`: its status, and what
/// it said on its standard output.
fn answered(context: &Context, arguments: &[&str]) -> (u8, String) {
    let arguments: Vec<OsString> = std::iter::once("atomos-update")
        .chain(arguments.iter().copied())
        .map(OsString::from)
        .collect();
    let mut output = Vec::new();
    let status = run_with(arguments, context, &mut &b""[..], &mut output);
    (status, String::from_utf8(output).expect("text"))
}

/// The kernel's files of a machine of `blocks` memory blocks of 128 MiB,
/// one processor, UEFI with Secure Boot `secure_boot` -- the variable's
/// data byte -- a TPM 2.0, a disk of 32 GiB and a wired port, under the
/// root of `machine`.
fn kernel_of(machine: &Machine, blocks: u32, secure_boot: u8) {
    machine.write("sys/devices/system/cpu/online", "0\n");
    machine.write("sys/devices/system/memory/block_size_bytes", "8000000\n");
    for block in 0..blocks {
        machine.write(
            &format!("sys/devices/system/memory/memory{block}/online"),
            "1\n",
        );
    }
    machine.write("sys/class/tpm/tpm0/tpm_version_major", "2\n");
    machine.write(
        "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
        [6, 0, 0, 0, secure_boot],
    );
    machine.write("sys/block/vda/device/vendor", "0x1af4\n");
    machine.write("sys/block/vda/size", "67108864\n");
    machine.write("sys/block/vda/removable", "0\n");
    atomos_testkit::disks::plain_queue(machine.root(), "sys/block/vda");
    machine.write("sys/class/net/enp0s2/device/vendor", "0x1af4\n");
    machine.write("sys/class/net/enp0s2/type", "1\n");
}

#[test]
fn the_hardware_is_read_where_it_is_seen_and_recorded() {
    let machine = Machine::new(None);
    let context = context(&machine);
    // Two gibibytes, Secure Boot on: recorded -- the processor's
    // capabilities as CPUID answers here.
    kernel_of(&machine, 16, 1);
    let (status, said) = answered(&context, &["hardware"]);
    assert_eq!((status, said.as_str()), (0, ""), "held");
    let recorded = machine.updater().hardware().expect("recorded");
    let processor = atomos_hardware::cpuid::Processor::detected();
    assert_eq!((recorded.memory, recorded.cores), (2 << 30, 1));
    assert_eq!(
        recorded.had(),
        processor
            .capabilities
            .iter()
            .copied()
            .chain([
                atomos_hardware::capability::Capability::Tpm2,
                atomos_hardware::capability::Capability::Uefi,
                atomos_hardware::capability::Capability::SecureBoot,
                // No graphics card in PCI: a session would draw in software
                // on the firmware's framebuffer (decision 0407).
                atomos_hardware::capability::Capability::Graphics,
            ])
            .collect()
    );
    assert_eq!(recorded.secure_boot, atomos_hardware::sysfs::SecureBoot::On);
    assert_eq!(
        recorded.disks,
        [atomos_hardware::disk::Disk::from_line(
            "vda 34359738368 [vda] hdd 512/512 write-back \
             not-reported:the\\x20disk\\x20declares\\x20no\\x20zones\\x2c\\x20and\\x20its\\x20model\\x20is\\x20on\\x20no\\x20maker's\\x20list \
             not-reported:only\\x20ATA's\\x20IDENTIFY\\x20says\\x20it\\x2c\\x20and\\x20the\\x20disk\\x20is\\x20no\\x20ATA\\x20disk \
             no-raid"
        )
        .expect("a plain disk's line")]
    );
    assert_eq!(recorded.ports, ["enp0s2"]);
    assert!(recorded.graphics.is_empty(), "{recorded:?}");
    // The processor's flaws: its host's where it runs under a hypervisor,
    // which a build VM's does; where it does not, this machine's kernel
    // lists none.
    assert_eq!(
        recorded.flaws.word(),
        if processor.hypervisor {
            "host"
        } else {
            "not-reported"
        }
    );
    // Half a gibibyte, short of what any version of the tests needs:
    // recorded as it is, for the writer, which holds each version to it.
    for block in 4..16 {
        std::fs::remove_dir_all(machine.path(&format!("sys/devices/system/memory/memory{block}")))
            .expect("taken away");
    }
    assert_eq!(ran(&context, &["hardware"]), 0, "recorded as it is");
    assert_eq!(
        machine.updater().hardware().expect("recorded").memory,
        512 << 20
    );
    // Secure Boot turned off: said, the unit failed, recorded.
    kernel_of(&machine, 16, 0);
    assert_eq!(ran(&context, &["hardware"]), 1, "Secure Boot off");
    assert_eq!(
        machine.updater().hardware().expect("recorded").secure_boot,
        atomos_hardware::sysfs::SecureBoot::Off
    );
    kernel_of(&machine, 16, 1);
    // What cannot be read is said, and the last record taken away: no
    // record of a machine it no longer is.
    std::fs::remove_file(machine.path("sys/devices/system/cpu/online")).expect("taken away");
    assert_eq!(ran(&context, &["hardware"]), 1, "unread");
    assert!(
        machine.updater().hardware().is_err(),
        "the last record gone"
    );
    machine.write("sys/devices/system/cpu/online", "0\n");
    // A record that cannot be taken away, nor a directory to record in.
    let directory = machine.path(atomos_hardware::inventory::RECORDED.trim_start_matches('/'));
    std::fs::create_dir_all(directory.join(atomos_hardware::inventory::RECORD).join("x"))
        .expect("made");
    assert_eq!(
        ran(&context, &["hardware"]),
        1,
        "a record that is a directory"
    );
    std::fs::remove_dir_all(&directory).expect("gone");
    assert_eq!(ran(&context, &["hardware"]), 1, "nowhere to record it");
    // Somewhere to record it again: recorded.
    std::fs::create_dir_all(&directory).expect("made again");
    assert_eq!(ran(&context, &["hardware"]), 0, "recorded again");
}

/// Verifies: REQ-SEC-259. `processor-vulnerable` is not reported where
/// the kernel was started with `mitigations=off` (docs/requirements.md);
/// the hardware's unit, which `ProcSubset=pid` keeps from `/proc/cmdline`,
/// reads the kernel's command line from the
/// credential its manager hands it; handed none, a `Vulnerable` line is
/// unread, never judged as one the kernel says with its mitigations on.
/// Technique: partition (the credential handed saying `mitigations=off`;
/// no credentials at all). Oracle: specification; on a processor that
/// says it runs under a hypervisor, a build VM's, the flaws are its
/// host's whatever the command line says, so the machine records them
/// once more as a processor that says none has them read: the command
/// line the program is handed reaches the reader on every machine.
#[test]
fn the_kernel_s_command_line_is_read_from_the_credential_the_hardware_s_unit_is_handed() {
    let machine = Machine::new(None);
    kernel_of(&machine, 16, 1);
    machine.write("sys/devices/system/cpu/vulnerabilities/mds", "Vulnerable\n");
    let credentials = machine.path("run/credentials/atomos-update-hardware.service");
    std::fs::create_dir_all(&credentials).expect("made");
    std::fs::write(
        credentials.join(atomos_hardware::vulnerability::COMMAND_LINE_HANDED),
        "BOOT_IMAGE=/vmlinuz mitigations=off quiet\n",
    )
    .expect("handed");
    let hypervisor = atomos_hardware::cpuid::Processor::detected().hypervisor;
    let handed = Context {
        credentials: Some(credentials),
        ..context(&machine)
    };
    assert_eq!(ran(&handed, &["hardware"]), 0, "recorded");
    let flaws = machine.updater().hardware().expect("recorded").flaws;
    assert_eq!(
        flaws.word(),
        if hypervisor { "host" } else { "not-reported" },
        "{flaws:?}"
    );
    assert_eq!(ran(&context(&machine), &["hardware"]), 0, "recorded");
    let flaws = machine.updater().hardware().expect("recorded").flaws;
    if hypervisor {
        assert_eq!(flaws.word(), "host", "{flaws:?}");
    } else {
        assert_eq!(
            flaws.why_not().as_deref(),
            Some(
                "could not be read: the kernel's command line, which says whether it was \
                 started with mitigations=off, was handed to the reader by nothing"
            ),
        );
    }
    let bare = atomos_hardware::cpuid::Processor::default();
    let command_line =
        atomos_hardware::vulnerability::command_line_handed(handed.credentials.as_deref());
    let read = machine
        .updater()
        .record_hardware(command_line.as_deref(), &bare)
        .expect("recorded");
    assert_eq!(read.flaws.word(), "not-reported", "{:?}", read.flaws);
    let read = machine
        .updater()
        .record_hardware(None, &bare)
        .expect("recorded");
    assert_eq!(
        read.flaws.why_not().as_deref(),
        Some(
            "could not be read: the kernel's command line, which says whether it was started \
             with mitigations=off, was handed to the reader by nothing"
        ),
    );
}

/// Verifies: REQ-PLANE-14. Technique: boundary-value. Oracle: specification.
#[test]
fn a_machine_short_of_the_floor_its_image_carries_fails_the_reader_and_is_recorded() {
    let machine = Machine::new(None);
    let context = context(&machine);
    kernel_of(&machine, 16, 1);
    let floor_file = atomos_hardware::requirements::FLOOR_IN_IMAGE.trim_start_matches('/');
    let floor_of = |memory: u64, nvme: u64| {
        let floor = atomos_hardware::requirements::Level {
            memory,
            nvme,
            ..atomos_hardware::requirements::Level::default()
        };
        // As the build writes it: the header of every file atomos writes.
        format!(
            "# Written by atomos.\n{}",
            atomos_hardware::requirements::Requirements::new(&floor, &floor).lines()
        )
    };
    // On its floor, two gibibytes and no NVMe disk asked: held.
    machine.write(floor_file, floor_of(2 << 30, 0));
    assert_eq!(ran(&context, &["hardware"]), 0, "on its floor");
    // A floor of the plane's, 16 GiB and an NVMe disk of 256 GB, on two
    // gibibytes and a virtio disk: failed, and the machine recorded all the
    // same for the writer.
    machine.write(floor_file, floor_of(16 << 30, 256_000_000_000));
    assert_eq!(ran(&context, &["hardware"]), 1, "short of its floor");
    assert_eq!(
        machine.updater().hardware().expect("recorded").memory,
        2 << 30
    );
    // A floor that does not read, or none: failed.
    machine.write(floor_file, "minimum of nothing\n");
    assert_eq!(
        ran(&context, &["hardware"]),
        1,
        "a floor that does not read"
    );
    std::fs::remove_file(machine.path(floor_file)).expect("taken away");
    assert_eq!(ran(&context, &["hardware"]), 1, "no floor");
}

#[test]
fn a_server_s_admission_and_rejoin_run_as_their_units_start_them() {
    // Requirement: roadmap M5.244. Technique: the program as the units
    // start it, handed no credentials -- k3s's client of etcd not there.
    // Oracle: the exits the units expect -- the restart held, so that the
    // unit that starts the machine again is not started; the rejoin no
    // fault of the machine's.
    let machine = Machine::new(None);
    let context = context(&machine);
    assert_eq!(ran(&context, &["admission"]), 1);
    assert_eq!(ran(&context, &["rejoin"]), 0);
    // A renewal missed is no fault of the machine's either.
    assert_eq!(ran(&context, &["renew"]), 0);
}

#[test]
fn a_run_asked_for_nothing_it_does_or_on_no_slot_says_so() {
    let machine = Machine::new(None);
    let context = context(&machine);
    assert_eq!(ran(&context, &["upgrade"]), 2);
    assert_eq!(ran(&context, &[]), 2);
    assert_eq!(ran(&context, &["take"]), 2, "no slot named");
    // What udev links each device by: each slot's two partitions by where
    // they lie, whatever they hold.
    for (device, link) in [
        ("vda2", "a"),
        ("vda3", "a-verity"),
        ("vda4", "b"),
        ("vda5", "b-verity"),
    ] {
        assert_eq!(
            answered(&context, &["slot-of", device]),
            (0, format!("ATOMOS_SLOT={link}\n")),
            "{device}"
        );
    }
    for other in ["vda", "vda1", "sdb", "../vda", ".", ""] {
        assert_eq!(
            answered(&context, &["slot-of", other]),
            (0, String::new()),
            "{other:?}"
        );
    }
    // Said where udev went away: still 0, as udev expects of what it imports.
    let arguments = ["atomos-update", "slot-of", "vda2"].map(OsString::from);
    assert_eq!(run_with(arguments, &context, &mut &b""[..], &mut Closed), 0);
    // A machine that runs from no slot: nothing linked.
    std::fs::remove_dir_all(machine.path("sys/class/block/dm-0")).expect("removed");
    assert_eq!(answered(&context, &["slot-of", "vda2"]), (0, String::new()));
}

/// How often a part asked what its unit held at most, in
/// [`a_part_a_unit_starts_asks_what_its_unit_held_and_one_udev_or_a_person_starts_does_not`].
static ASKED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// What a unit held at most, as a part a unit starts asks it: counted in
/// [`ASKED`].
fn asked() -> Result<Option<atomos_peer::peak::Peak>, atomos_peer::peak::Error> {
    ASKED.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    common::held()
}

/// What a part udev or a person starts, and the brake's metrics, never ask.
fn never_asked() -> Result<Option<atomos_peer::peak::Peak>, atomos_peer::peak::Error> {
    panic!("a part udev or a person starts asked what a unit held")
}

std::thread_local! {
    /// Where the trial leaves its reason, for [`asked_before_the_reason`]:
    /// set by the test that runs the trial on this thread.
    static TRIAL_REASON_AT: std::cell::RefCell<Option<std::path::PathBuf>> =
        const { std::cell::RefCell::new(None) };
}

/// What a unit held, asked by the trial only while its reason is not there
/// yet: the reason starts the machine again at once (roadmap M9.103), so
/// everything the trial says is said before it.
fn asked_before_the_reason() -> Result<Option<atomos_peer::peak::Peak>, atomos_peer::peak::Error> {
    TRIAL_REASON_AT.with(|at| {
        let at = at.borrow();
        let reason = at.as_ref().expect("the reason's place set by the test");
        assert!(!reason.exists(), "asked after the reason was left");
    });
    ASKED_BEFORE.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    common::held()
}

/// How often [`asked_before_the_reason`] was asked.
static ASKED_BEFORE: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Requirement: roadmap M9.103 -- the trial says what its unit held, and
/// everything else it says, before it leaves its reason, which a path unit
/// turns into the machine's start again at once. Technique: scenario, a
/// version on trial whose boot did not complete with the version before
/// beside it. Oracle: the stand-in of what a unit held, which fails
/// where it is asked once the reason is there.
#[test]
fn the_trial_says_everything_before_it_leaves_its_reason() {
    use atomos_update::machine::{RESTART, Restart};
    let machine = Machine::new(None);
    let context = Context {
        peak: asked_before_the_reason,
        ..context(&machine)
    };
    machine.write(
        &format!(
            "efi/{}/atomos_{NEWER}+0-3.conf",
            atomos_image::entries::ENTRIES
        ),
        b"title atomos\n",
    );
    counted_in(&machine, &format!("atomos_{NEWER}+0-3.conf"));
    // The check of the minimum passed late, its pass there: the start the
    // early done struck, said by its name before the reason too.
    let pass = pass_of(&machine);
    std::fs::create_dir_all(pass.parent().expect("its directory")).expect("made");
    std::fs::write(&pass, format!("{RUNNING}\n")).expect("left");
    let reason = machine.path(RESTART).join(Restart::Trial.file());
    TRIAL_REASON_AT.with(|at| *at.borrow_mut() = Some(reason.clone()));
    assert_eq!(ran(&context, &["trial"]), 0);
    assert!(reason.is_file(), "the reason left");
    assert_eq!(ASKED_BEFORE.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// Verifies: REQ-UPDATE-227. Technique: partition. Oracle: specification.
///
/// The modes partitioned by their starter, and a part's exit: a part a
/// unit starts asks what its unit held as it ends, whatever it exits with;
/// one udev or a person starts, and the brake's metrics, which a reader
/// asks for every minute, ask nothing.
#[test]
fn a_part_a_unit_starts_asks_what_its_unit_held_and_one_udev_or_a_person_starts_does_not() {
    let machine = Machine::new(None);
    let unit = Context {
        peak: asked,
        ..context(&machine)
    };
    // A part udev starts: nothing asked. A part a unit starts that
    // succeeds, and one that fails: the hardware of a machine whose
    // kernel's files are not there.
    assert_eq!(ran(&unit, &["slot-of", "vda2"]), 0);
    assert_eq!(ASKED.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(ran(&unit, &["marked-good"]), 0);
    assert_eq!(ASKED.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(ran(&unit, &["hardware"]), 1);
    assert_eq!(ASKED.load(std::sync::atomic::Ordering::SeqCst), 2);
    // The trial says it itself, once, before its reason (roadmap M9.103):
    // where it leaves none, and where it fails.
    assert_eq!(ran(&unit, &["trial"]), 0);
    assert_eq!(ASKED.load(std::sync::atomic::Ordering::SeqCst), 3);
    // Its own reason one it cannot take away -- a directory in its place.
    std::fs::create_dir(
        machine
            .path(atomos_update::machine::RESTART)
            .join(atomos_update::machine::Restart::Trial.file()),
    )
    .expect("made");
    assert_eq!(ran(&unit, &["trial"]), 1);
    assert_eq!(ASKED.load(std::sync::atomic::Ordering::SeqCst), 4);
    // Nothing started: nothing asked.
    assert_eq!(ran(&unit, &["upgrade"]), 2);
    assert_eq!(ASKED.load(std::sync::atomic::Ordering::SeqCst), 4);
    let other = Context {
        peak: never_asked,
        ..context(&machine)
    };
    assert_eq!(ran(&other, &["slot-of", "vda2"]), 0);
    assert_eq!(ran(&other, &["brake"]), 0);
    // A connection to the brake's metrics that ends before any call.
    assert_eq!(ran(&other, &["brake", "metrics"]), 0);
}

/// Where the check of the minimum leaves its pass on `machine`
/// ([`atomos_image::floor::HELD`]).
fn pass_of(machine: &Machine) -> std::path::PathBuf {
    machine.path(&format!(
        "{}/{}",
        atomos_image::floor::DIRECTORY.trim_start_matches('/'),
        atomos_image::floor::HELD
    ))
}

/// What a stand-in for systemd on another thread read on `listening`, the
/// notify socket it stands in for, until a barrier came: each message, and
/// the count of descriptors beside it -- the barrier's let go as it is
/// read, as systemd lets it go (`sd_notify_barrier(3)`).
#[expect(
    clippy::disallowed_methods,
    reason = "a test's own wait for its peer's descriptor, granted by its file (ci/owners.tsv, decision 0149)"
)]
fn read_until_the_barrier(
    listening: std::os::unix::net::UnixDatagram,
) -> std::thread::JoinHandle<Vec<(Vec<u8>, usize)>> {
    std::thread::spawn(move || {
        let mut read = Vec::new();
        loop {
            let mut readable = [atomos_syscall::event::PollFd::new(
                &listening,
                atomos_syscall::event::PollFlags::IN,
            )];
            let ready = atomos_syscall::event::poll(
                &mut readable,
                Some(&atomos_syscall::time::Timespec::from(
                    Timeout::Answer.duration(),
                )),
            )
            .expect("waited");
            assert_eq!(ready, 1, "nothing told within the test's bound");
            let mut said = [0_u8; 64];
            let received = atomos_syscall::net::recvmsg(
                &listening,
                &mut said,
                atomos_syscall::net::RecvFlags::DONTWAIT,
            )
            .expect("told");
            let message = said[..received.length].to_vec();
            let barrier = message == b"BARRIER=1";
            read.push((message, received.descriptors.len()));
            if barrier {
                return read;
            }
        }
    })
}

/// Requirement: roadmap M24.107 -- the boot's check tells systemd its act
/// done, `READY=1` and the barrier after it, as it ends with a passing
/// verdict, its pass left, and never otherwise: a verdict below the
/// minimum says nothing, nor does the raise's `floor held`, which is no
/// unit's act; and a word that cannot be told fails the check, its pass
/// left all the same. Technique: state transition over the check's
/// verdicts, systemd stood in for by a socket of the test's own. Oracle:
/// `sd_notify(3)` and `sd_notify_barrier(3)`, the program's table of modes.
#[test]
fn the_boot_s_check_says_its_act_done_on_a_passing_verdict_alone() {
    let machine = Machine::new(None);
    let running_day = atomos_update::floor::day_of(RUNNING).expect("a day");
    let at = atomos_image::floor::count(running_day.number());
    // Shallow (§5d rule 31): the socket the program tells is bound by its
    // path, which `sockaddr_un` holds to 108 bytes.
    let directory = atomos_testkit::shallow::directory("notify").expect("a directory");
    let socket = directory.path().join("notify");
    let listening = std::os::unix::net::UnixDatagram::bind(&socket).expect("a socket to tell");
    let told = Context {
        manager: atomos_journal::notify::Systemd {
            socket: socket.to_str().map(str::to_owned),
            watchdog: None,
        },
        ..context(&machine)
    };
    machine.floor(at);
    let systemd = read_until_the_barrier(listening.try_clone().expect("the same socket"));
    assert_eq!(ran(&told, &HELD), 0);
    assert!(pass_of(&machine).is_file(), "the pass left first");
    assert_eq!(
        systemd.join().expect("the stand-in for systemd"),
        [(b"READY=1".to_vec(), 0), (b"BARRIER=1".to_vec(), 1)]
    );
    // Below the minimum, and the raise's judgement either way: nothing told.
    machine.floor(at + 1);
    assert_eq!(ran(&told, &HELD), 1);
    assert_eq!(ran(&told, &HELD_AFTER_THE_RAISE), 1);
    machine.floor(at);
    assert_eq!(ran(&told, &HELD_AFTER_THE_RAISE), 0);
    listening.set_nonblocking(true).expect("a look");
    assert_eq!(
        listening
            .recv(&mut [0_u8; 16])
            .expect_err("nothing told")
            .kind(),
        std::io::ErrorKind::WouldBlock
    );
    // A socket that is not there: the act done, its pass left, and the
    // check failed for the word it could not tell.
    let unheard = Context {
        manager: atomos_journal::notify::Systemd {
            socket: directory.path().join("gone").to_str().map(str::to_owned),
            watchdog: None,
        },
        ..context(&machine)
    };
    assert_eq!(ran(&unheard, &HELD), 1);
    assert!(pass_of(&machine).is_file(), "the act done all the same");
    let mode = atomos_update::program::MODES
        .iter()
        .filter(|mode| mode.says_its_act_done())
        .map(atomos_update::program::Mode::words)
        .collect::<Vec<_>>();
    assert_eq!(mode, [&["floor", "check", "<clock>"][..]]);
}

/// Requirement: roadmap M9.101 -- the pass `boot-complete.target` asserts
/// is the boot's check's alone (`floor check`): the raise's `floor held`
/// leaves none and takes none away; a clock word it does not know leaves
/// none; a pass an earlier run left that cannot be taken away fails the
/// check before it reads, and one that cannot be left fails it after.
/// Technique: state transition over the pass, each run's verdict given.
/// Oracle: the program's table of modes.
#[test]
fn only_the_boot_s_check_leaves_its_pass() {
    let machine = Machine::new(None);
    let context = context(&machine);
    let running_day = atomos_update::floor::day_of(RUNNING).expect("a day");
    let at = atomos_image::floor::count(running_day.number());
    let pass = pass_of(&machine);
    // The raise's run of it leaves no pass where it holds, and takes none
    // away where it does not: the boot's check alone says.
    machine.floor(at);
    assert_eq!(ran(&context, &HELD_AFTER_THE_RAISE), 0);
    assert!(!pass.exists(), "the raise's: no pass left");
    assert_eq!(ran(&context, &HELD), 0);
    machine.floor(at + 1);
    assert_eq!(ran(&context, &HELD_AFTER_THE_RAISE), 1);
    assert!(pass.is_file(), "the raise's: the check's pass kept");
    // A clock word the module never writes: 2, and no pass either.
    machine.floor(at);
    assert_eq!(ran(&context, &HELD), 0);
    assert_eq!(ran(&context, &["floor", "check", "sometimes"]), 2);
    assert!(!pass.exists(), "an unknown clock: no pass");
    assert_eq!(ran(&context, &["floor", "held", "sometimes"]), 2);
    // A pass an earlier run left that cannot be taken away -- a directory
    // in its place: the check fails before it reads anything.
    std::fs::create_dir_all(pass.join("kept")).expect("made");
    assert_eq!(ran(&context, &HELD), 1);
    std::fs::remove_dir_all(&pass).expect("taken away");
    // A pass that cannot be left -- something made in its place after the
    // check took it away, as it read: held, and failed, as no pass is none.
    let blocked = Context {
        floor_read: |context| {
            let pass = context.root.join(format!(
                "{}/{}",
                atomos_image::floor::DIRECTORY.trim_start_matches('/'),
                atomos_image::floor::HELD
            ));
            std::fs::create_dir_all(pass.join("kept")).expect("made");
            common::as_left(context)
        },
        ..context.clone()
    };
    assert_eq!(ran(&blocked, &HELD), 1);
    assert!(pass.is_dir(), "no pass left");
    std::fs::remove_dir_all(&pass).expect("taken away");
}

#[test]
fn the_minimum_is_held_to_the_version_that_runs() {
    // Decision 0078: `floor check` reads the TPM's counter -- the test's
    // stand-in, what it left as the check leaves it -- and holds it to the
    // version that runs. What `floor raise`
    // counts the TPM up to is the software TPM's oracle's (tests/floor.rs).
    let machine = Machine::new(None);
    let context = context(&machine);
    let running_day = atomos_update::floor::day_of(RUNNING).expect("a day");
    let at = atomos_image::floor::count(running_day.number());
    // Whether the check left its pass, which `boot-complete.target`
    // asserts (roadmap M9.101): on a passing verdict alone, and never one
    // an earlier run left.
    let pass = pass_of(&machine);
    // Counted to the day that runs already: held.
    assert_eq!(answered(&context, &HELD), (0, String::new()));
    assert_eq!(
        std::fs::read_to_string(&pass).expect("its pass"),
        format!("{RUNNING}\n")
    );
    // Counted once: held.
    machine.floor(1);
    assert_eq!(ran(&context, &HELD), 0);
    assert!(pass.is_file(), "held");
    // A day ahead of the version that runs -- started from the boot menu,
    // or an older UKI put on the ESP: not held, whether the clock's keeper set the
    // clock or not -- and the pass the run before left taken away.
    machine.floor(at + 1);
    for set in [true, false] {
        assert_eq!(ran(&clocked(&context, set), &HELD), 1, "set: {set}");
        assert!(!pass.exists(), "set: {set}: no pass");
    }
    machine.floor(at + 1);
    // After tomorrow, 2026-12-14: ahead of a clock its keeper set -- held, never
    // a trial failed for it. By a clock nobody set, which may be the
    // firmware's set back: below.
    let ahead = atomos_image::floor::count(today().days_later(2).number());
    machine.floor(ahead);
    assert_eq!(ran(&context, &HELD), 1);
    // Clocks that would not read: the clock taken as not set, said.
    let unread = Context {
        clocks: || Err(atomos_syscall_process::Errno::INVAL),
        ..context.clone()
    };
    assert_eq!(ran(&unread, &HELD), 1, "unread clocks");
    let context = clocked(&context, true);
    assert_eq!(ran(&context, &HELD), 0);
    assert_eq!(
        std::fs::read_to_string(&pass).expect("the pass of a minimum ahead"),
        format!("{RUNNING}\n")
    );
    machine.floor(at);
    // The version that runs is the one its image says (decision 0078,
    // amended 2026-12-23): its system entry renamed on the ESP to a newer
    // version's name, counted or not, changes nothing -- held.
    let renamed = "20261212t0000z";
    let listed = machine.path(&format!("efi/{}", atomos_image::entries::ENTRIES));
    for name in [
        format!("atomos_{renamed}.conf"),
        format!("atomos_{renamed}+2-1.conf"),
    ] {
        for entry in std::fs::read_dir(&listed).expect("listed") {
            std::fs::remove_file(entry.expect("an entry").path()).expect("taken away");
        }
        std::fs::write(listed.join(&name), b"title atomos\n").expect("written");
        assert_eq!(ran(&context, &HELD), 0, "{name}");
    }
    // An image that says a later version: held, counted or not -- the file
    // systemd-boot counts the boot in named for it.
    runs_as(&machine, renamed);
    assert_eq!(ran(&context, &HELD), 0);
    moved(
        Name::path(&listed.join(format!("atomos_{renamed}.conf"))),
        Name::path(&listed.join(format!("atomos_{renamed}+2-1.conf"))),
        Existing::Replaced,
    )
    .expect("counted");
    machine.counted_in(Some(&format!("atomos_{renamed}+2-1.conf")));
    assert_eq!(ran(&context, &HELD), 0, "on trial");
    machine.counted_in(None);
    // An image that says no version, or none written as one is, is not
    // held.
    for unversioned in ["NAME=atomos\n", "IMAGE_VERSION=TODAY\n"] {
        machine.says(unversioned);
        assert_eq!(ran(&context, &HELD), 1, "{unversioned:?}");
    }
    runs_as(&machine, RUNNING);
    // The TPM refused the check's read: not held, the cause named.
    let directory = atomos_image::floor::DIRECTORY.trim_start_matches('/');
    let failed = format!("{directory}/{}", atomos_image::floor::FAILED);
    machine.write(&failed, "the TPM was not reached: Could not load tcti\n");
    assert_eq!(ran(&context, &HELD), 1);
    std::fs::remove_file(machine.path(&failed)).expect("removed");
    // Nothing read of the TPM: not held.
    std::fs::remove_dir_all(machine.path(directory)).expect("removed");
    assert_eq!(ran(&context, &HELD), 1);
    assert_eq!(ran(&context, &["floor", "lower"]), 2);
    // No TPM reached: the check leaves why, and fails on it; `floor raise`
    // raises nothing.
    let unreached = Context {
        floor_read: atomos_update::program::read_the_tpm,
        manager: atomos_journal::notify::Systemd::default(),
        ..context.clone()
    };
    assert_eq!(ran(&unreached, &HELD), 1);
    assert!(machine.path(&failed).is_file());
    assert_eq!(
        answered(&unreached, &["floor", "raise"]),
        (1, String::new())
    );
}

thread_local! {
    /// What each wait for the clock a test's run asked was given, and
    /// whether the last one set the clock, on the test's own thread.
    static WAITS: std::cell::RefCell<(Vec<std::time::Duration>, bool)> =
        const { std::cell::RefCell::new((Vec::new(), false)) };
}

/// A wait for the clock that its keeper ends having set it: noted in
/// [`WAITS`], which [`clocks_as_waited`] then reads; said as a wait that
/// ended so is.
fn waited_set(within: std::time::Duration) -> (atomos_journal::Priority, String) {
    WAITS.with(|waits| {
        let mut waits = waits.borrow_mut();
        waits.0.push(within);
        waits.1 = true;
    });
    atomos_update::program::waited_said(&Ok(Waited::Synchronised { maximum_error: 1 }))
}

/// A wait for the clock that runs out with it not set: noted in [`WAITS`],
/// said as a wait that ran out is.
fn waited_unset(within: std::time::Duration) -> (atomos_journal::Priority, String) {
    WAITS.with(|waits| waits.borrow_mut().0.push(within));
    atomos_update::program::waited_said(&Ok(Waited::Elapsed { within }))
}

/// The clocks as the waits so far left them: [`common::now`] -- noon of
/// [`today`] by the wall clock -- the kernel saying the clock is set once a
/// wait set it ([`waited_set`]).
#[expect(
    clippy::unnecessary_wraps,
    reason = "a context's reader of the clocks, whose type it takes"
)]
fn clocks_as_waited() -> Result<atomos_update::braked::Clocks, atomos_syscall_process::Errno> {
    Ok(atomos_update::braked::Clocks {
        synchronised: WAITS.with(|waits| waits.borrow().1),
        ..common::now()
    })
}

/// The waits the runs since the last call asked, taken, and the clock left
/// not set.
fn waits_taken() -> Vec<std::time::Duration> {
    WAITS.with(|waits| std::mem::take(&mut *waits.borrow_mut()).0)
}

#[test]
fn the_minimum_s_check_waits_for_the_clock_where_its_verdict_needs_it_and_nowhere_else() {
    // Requirement: the brief trialoffline, decision 0078 as amended
    // 2026-12-26 -- a version of the minimum's day or later is held at
    // once, the clock neither set nor waited for, so that a version on
    // trial proves itself offline; a version of an earlier day, the one
    // verdict the clock decides, waits for it where something can set it,
    // two minutes at most, and is judged by the clock as the wait leaves it,
    // today read anew: below a minimum in force it fails whatever the clock
    // -- the rollback refused as before -- under a minimum after tomorrow it
    // passes as ahead only by a clock its keeper set, and fails closed with
    // none. Where nothing the machine reaches can set the clock, the kernel
    // is asked once and nothing waited for. A word for the clock the program
    // does not know: 2. Technique: equivalence partitioning over the version
    // against the minimum (of its day, of a later one, of an earlier one)
    // and the clock (set as the check began, set by the wait, never set),
    // every wait observed. Oracle: decision 0078's table "The clock a trial
    // is judged by", and the wait's patience,
    // `atomos_image::floor::CLOCK_PATIENCE`.
    let machine = Machine::new(None);
    let context = context(&machine);
    let running_day = atomos_update::floor::day_of(RUNNING).expect("a day");
    let at = atomos_image::floor::count(running_day.number());
    let patience = std::time::Duration::from_secs(u64::from(atomos_image::floor::CLOCK_PATIENCE));
    let waiting = |waited: fn(std::time::Duration) -> (atomos_journal::Priority, String)| Context {
        wait_for_the_clock: waited,
        clocks: clocks_as_waited,
        ..context.clone()
    };
    // Of the minimum's day, and of a later one -- the minimum first
    // counted, as a machine's first start leaves it: held at once, the
    // clock not set and never waited for ([`common::never_waited`]).
    for floor in [at, 1] {
        machine.floor(floor);
        assert_eq!(ran(&context, &HELD_SETTABLE), 0, "{floor}");
    }
    // Of an earlier day than a minimum in force: the clock waited for, two
    // minutes at most, and the version below it either way.
    machine.floor(at + 1);
    for waited in [waited_set, waited_unset] {
        assert_eq!(ran(&waiting(waited), &HELD_SETTABLE), 1);
        assert_eq!(waits_taken(), [patience]);
    }
    // The firmware's clock a year back as the check began, which makes
    // the minimum look ahead: judged by the day the wait leaves, which says
    // it is in force -- never by the day the check began on.
    let set_back = Context {
        today: "2025-12-13".parse().expect("a day"),
        ..waiting(waited_set)
    };
    assert_eq!(ran(&set_back, &HELD_SETTABLE), 1, "judged by a stale day");
    assert_eq!(waits_taken(), [patience]);
    // The same clock set by its keeper after the program began and before
    // the check read it -- the time service's first step during the TPM's
    // read: judged by the day of the reading that says it is set, at once.
    let stepped = Context {
        today: "2025-12-13".parse().expect("a day"),
        ..clocked(&context, true)
    };
    assert_eq!(
        ran(&stepped, &HELD_SETTABLE),
        1,
        "judged by the day it began on"
    );
    // Under a minimum after tomorrow: ahead -- held, said -- where the wait
    // ends with the clock set; held closed where it runs out.
    machine.floor(atomos_image::floor::count(today().days_later(2).number()));
    assert_eq!(ran(&waiting(waited_set), &HELD_SETTABLE), 0, "ahead");
    assert_eq!(waits_taken(), [patience]);
    assert_eq!(ran(&waiting(waited_unset), &HELD_SETTABLE), 1, "closed");
    assert_eq!(waits_taken(), [patience]);
    // The clock set as the check began: judged at once, nothing waited for.
    assert_eq!(ran(&clocked(&context, true), &HELD_SETTABLE), 0);
    // Nothing the machine reaches can set the clock: asked once, nothing
    // waited for, held closed.
    assert_eq!(ran(&context, &HELD), 1, "asked once");
    // A word for the clock no unit is written with.
    assert_eq!(ran(&context, &["floor", "held", "sometimes"]), 2);
    assert_eq!(waits_taken(), Vec::<std::time::Duration>::new());
}

#[test]
fn the_machine_s_wait_for_the_clock_answers_as_the_kernel_says_the_clock_stands() {
    // Requirement: decision 0078 as amended 2026-12-26 -- on a machine the
    // check of the minimum waits by the one wait for the clock, the time
    // service's, and says how it ended. Technique: the wait run on this
    // host with no time to wait, the kernel's word read beside it. Oracle:
    // `atomos_syscall::time::synchronised` over
    // `atomos_time_record::waiting::synchronisation`: information where the
    // clock is synchronised, a warning where it is not -- never the error of
    // a wait that failed.
    use atomos_journal::Priority;
    let (unsynchronised, maximum_error) = atomos_time_record::waiting::synchronisation()
        .expect("the kernel says how the clock stands");
    let (priority, said) = atomos_update::program::wait_for_the_clock(std::time::Duration::ZERO);
    let expected = if atomos_syscall::time::synchronised(unsynchronised, maximum_error) {
        Priority::Info
    } else {
        Priority::Warning
    };
    assert_eq!(priority, expected, "{said}");
}

#[test]
fn how_a_wait_for_the_clock_ended_is_said_at_the_priority_its_end_takes() {
    // Requirement: decision 0078 as amended 2026-12-26 -- the wait's end
    // said as the time service's `wait` said it in the unit's step before:
    // information where the clock is synchronised, a warning where it is
    // not, an error with its cause where the wait failed. Technique: every
    // end of a wait. Oracle: the wait's own words
    // (`atomos_time_record::waiting::Waited`'s).
    use atomos_journal::Priority;
    use atomos_time_record::waiting::Error;
    let ended = |waited: Waited| (waited, waited.to_string());
    let (synchronised, said) = ended(Waited::Synchronised { maximum_error: 3 });
    assert_eq!(
        atomos_update::program::waited_said(&Ok(synchronised)),
        (Priority::Info, said)
    );
    for waited in [
        Waited::Unsettable,
        Waited::Elapsed {
            within: std::time::Duration::from_secs(u64::from(atomos_image::floor::CLOCK_PATIENCE)),
        },
    ] {
        let (waited, said) = ended(waited);
        assert_eq!(
            atomos_update::program::waited_said(&Ok(waited)),
            (Priority::Warning, said)
        );
    }
    assert_eq!(
        atomos_update::program::waited_said(&Err(Error::Unwatched(
            atomos_syscall_process::Errno::NOENT
        ))),
        (
            Priority::Error,
            "the clock's changes could not be watched: No such file or directory (os error 2)"
                .to_owned()
        )
    );
}

#[test]
fn the_last_version_proven_and_marked_good_holds_beside_the_minimum_and_in_its_place() {
    // Review 3, minor 6, and decision 0094: the version marked good is
    // recorded in the TPM beside the counter, whatever the counter does
    // (`floor record`, the software TPM's oracle's in tests/floor.rs); the
    // check holds the version that runs to it at every start, and in the
    // minimum's place while it is after tomorrow by a clock its keeper set.
    let machine = Machine::new(None);
    let context = context(&machine);
    let at = atomos_image::floor::count(
        atomos_update::floor::day_of(RUNNING)
            .expect("a day")
            .number(),
    );
    // A record of a later day: the version that runs, of an earlier one,
    // fails the check with the minimum in force -- the record ahead of a
    // counter whose raise the TPM refused (the review of 2026-12-16,
    // finding 11).
    machine.proven(Left::Record(at + 3));
    assert_eq!(ran(&context, &HELD), 1, "below, in force");
    // A record not read, the minimum in force: held to the minimum alone
    // on this start, and said so.
    machine.proven(Left::Failed);
    assert_eq!(ran(&context, &HELD), 0, "unread, in force");
    // The minimum ahead of the clock: held to the record in its place.
    machine.proven(Left::Record(at + 3));
    machine.floor(atomos_image::floor::count(today().days_later(2).number()));
    let context = clocked(&context, true);
    assert_eq!(ran(&context, &HELD), 1, "below, ahead");
    machine.proven(Left::Record(at));
    assert_eq!(ran(&context, &HELD), 0);
    // Not of its size: never taken for a record.
    machine.write(
        &format!(
            "{}/{}",
            atomos_image::floor::DIRECTORY.trim_start_matches('/'),
            atomos_image::floor::proven::VALUE
        ),
        [0u8; 7],
    );
    assert!(matches!(
        atomos_update::machine::Machine::under(machine.root()).proven(),
        Err(atomos_update::machine::Error::Unrecorded { .. })
    ));
    // No TPM reached: `floor record` says so, writes nothing, and the raise
    // goes on.
    assert_eq!(ran(&context, &["floor", "record"]), 0);
}

/// Requirement: decision 0094, amended 2026-12-23 -- with the minimum
/// ahead of a clock its keeper set and no record of the last version marked
/// good, a version passes the check only where its own moment, signed in
/// its image, is of the last thirty days; a record taken away, written
/// under another Secure Boot state or not read locks no update out, and
/// holds a rollback past thirty days closed. Technique: boundary values --
/// the version that runs thirty and thirty-one days old -- across every
/// way the record is lost. Oracle: decision 0094 and
/// `atomos_update::floor::RECENT`.
#[test]
fn with_the_minimum_ahead_and_no_record_only_a_version_of_the_last_thirty_days_passes() {
    let machine = Machine::new(None);
    let context = context(&machine);
    // The minimum after tomorrow by a clock its keeper set, on each day asked.
    let context = clocked(&context, true);
    let day = |day: &str| -> atomos_vault::administrator::Day { day.parse().expect("a day") };
    let on = |today: &str| {
        WALL.with(|wall| wall.set(Some(day(today))));
        Context {
            today: day(today),
            ..context.clone()
        }
    };
    machine.floor(atomos_image::floor::count(day("2027-01-03").number()));
    let lost = [
        Left::Absent,
        Left::Unwritten,
        Left::Record(0),
        Left::Unbound,
        Left::Failed,
        Left::Nothing,
    ];
    // The version that runs, of 2026-12-01: twelve days old, and thirty --
    // passes, said as a warning naming why there is no record. A record of
    // none is no record either.
    for today in ["2026-12-13", "2026-12-31"] {
        for lost in lost {
            machine.proven(lost);
            assert_eq!(ran(&on(today), &HELD), 0, "{today} {lost:?}");
        }
    }
    // Thirty-one days old: held closed, the check failed.
    for lost in lost {
        machine.proven(lost);
        assert_eq!(
            ran(&on("2027-01-01"), &HELD),
            1,
            "{lost:?} thirty-one days old"
        );
    }
    // A record of its own day holds it, however old.
    machine.proven(Left::Record(atomos_image::floor::count(
        atomos_update::floor::day_of(RUNNING)
            .expect("a day")
            .number(),
    )));
    assert_eq!(ran(&on("2027-01-01"), &HELD), 0, "recorded");
}

/// The file systemd-boot counts this boot's try in, named on `machine` by
/// the firmware's variable as systemd-boot sets it: `name` in
/// `loader/entries`.
fn counted_in(machine: &Machine, name: &str) {
    let value = atomos_uefi_variables::Value::text_of(
        atomos_uefi_variables::Attributes::PERSISTENT_RUNTIME,
        &format!("\\loader\\entries\\{name}"),
    );
    machine.write(&loader_boot_count_path(), value.bytes());
}

/// Where the firmware's variable `LoaderBootCountPath` is, under the root.
fn loader_boot_count_path() -> String {
    format!(
        "{}/{}",
        atomos_uefi_variables::EFIVARS.trim_start_matches('/'),
        atomos_uefi_variables::Variable::LOADER_BOOT_COUNT_PATH.file_name()
    )
}

/// The reason to start the machine again `reason` left on `machine`, if any.
fn reason(machine: &Machine, reason: atomos_update::machine::Restart) -> Option<String> {
    std::fs::read_to_string(
        machine
            .path(atomos_update::machine::RESTART)
            .join(reason.file()),
    )
    .ok()
}

/// Requirement: decision 0067 -- a version on trial whose boot did not
/// complete starts the machine again where a version keeps a try, and
/// nothing else does; the decision is the program's, run confined, and
/// reaches systemd as a reason left where the unit that starts the machine
/// again is conditioned on it. Technique: state transition over the trial's
/// states, and the faults of each read and of the reason's write. Oracle:
/// decision 0067 and the Boot Loader Specification's boot counting.
#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the directories this test's machine made, closed to provoke and opened again"
)]
fn the_machine_is_started_again_on_trial_only_where_a_version_keeps_a_try() {
    use atomos_update::machine::{RESTART, Restart};
    let machine = Machine::new(None);
    let context = context(&machine);
    let listed =
        |name: &str| machine.path(&format!("efi/{}/{name}", atomos_image::entries::ENTRIES));
    let reasons = || {
        std::fs::read_dir(machine.path(RESTART))
            .expect("listed")
            .count()
    };
    // Its own reason a run cut short left -- before the unit that starts
    // the machine again was started on it -- taken away first; a version a
    // push wrote keeps its own, its restart waiting for its moment (M9.63).
    for left in [Restart::Written, Restart::Trial] {
        machine.write(&format!("{RESTART}/{}", left.file()), b"left\n");
    }
    // Not counted, or marked since: nothing to do, and no reason of its own
    // left.
    assert_eq!(ran(&context, &["trial"]), 0, "not counted");
    assert_eq!(reason(&machine, Restart::Trial), None, "its own taken away");
    assert_eq!(
        reason(&machine, Restart::Written).as_deref(),
        Some("left\n"),
        "the version written keeps its own"
    );
    std::fs::remove_file(machine.path(RESTART).join(Restart::Written.file())).expect("taken away");
    // Not counted, started by a check that failed -- by no timer -- beside
    // a version out of tries: said, and nothing repaired, no reason left
    // (decision 0067, amended 2026-12-27); by its timer, nothing said.
    let failed = Context {
        trigger: None,
        ..context.clone()
    };
    assert_eq!(
        ran(&failed, &["trial"]),
        0,
        "a unit failed, no version out of tries"
    );
    let entry = |name: &str| format!("efi/{}/{name}", atomos_image::entries::ENTRIES);
    machine.write(
        &entry(&format!("atomos_{NEWER}+0-3.conf")),
        b"title atomos\n",
    );
    assert_eq!(ran(&failed, &["trial"]), 0, "not counted, a unit failed");
    assert_eq!(reasons(), 0, "nothing repaired");
    assert_eq!(ran(&context, &["trial"]), 0, "not counted, by its timer");
    assert_eq!(reasons(), 0, "nothing repaired");
    // An ESP that does not list: nothing said of it, nothing done.
    let entries = format!("efi/{}", atomos_image::entries::ENTRIES);
    let moded = |path: &str, mode| {
        std::fs::set_permissions(
            machine.path(path),
            std::os::unix::fs::PermissionsExt::from_mode(mode),
        )
        .expect("set");
    };
    let listing = |mode| moded(&entries, mode);
    listing(0o300);
    let unlisted = ran(&failed, &["trial"]);
    listing(0o755);
    assert_eq!(unlisted, 0, "not counted, the ESP unlisted");
    assert_eq!(reasons(), 0, "nothing repaired");
    counted_in(&machine, &format!("atomos_{NEWER}+2-1.conf"));
    assert_eq!(ran(&context, &["trial"]), 0, "marked");
    assert_eq!(reason(&machine, Restart::Trial), None);
    // The new version's last try, the one before beside it counting none.
    // Setup's entries beside them count nothing.
    assert!(listed(&format!("atomos_{RUNNING}.conf")).is_file());
    assert!(listed(&format!("atomos_{RUNNING}-setup.conf")).is_file());
    machine.write(
        &entry(&format!("atomos_{NEWER}+0-3.conf")),
        b"title atomos\n",
    );
    counted_in(&machine, &format!("atomos_{NEWER}+0-3.conf"));
    assert_eq!(ran(&context, &["trial"]), 0, "the version before next");
    assert_eq!(
        reason(&machine, Restart::Trial).as_deref(),
        Some(
            "the version that runs is on trial, and its boot did not complete: the machine \
             starts again, a try counted off\n"
        )
    );
    // The unit that waits for the restart's moment, run for that reason:
    // at once, waiting on no one.
    assert_eq!(ran(&context, &["restart"]), 0, "started again at once");
    // A reason that cannot be left: the machine is not started again.
    std::fs::remove_file(machine.path(RESTART).join(Restart::Trial.file())).expect("taken away");
    let restart_mode = |mode| moded(RESTART, mode);
    restart_mode(0o500);
    let unwritten = ran(&context, &["trial"]);
    restart_mode(0o755);
    assert_eq!(unwritten, 1, "no reason left");
    assert_eq!(reasons(), 0);
    // Its own reason left before that cannot be taken away: nothing
    // decided.
    machine.write(&format!("{RESTART}/{}", Restart::Trial.file()), b"left\n");
    restart_mode(0o500);
    let kept = ran(&context, &["trial"]);
    restart_mode(0o755);
    assert_eq!(kept, 1, "a reason before that cannot be taken away");
    std::fs::remove_file(machine.path(RESTART).join(Restart::Trial.file())).expect("taken away");
    // Its last try, and no version beside it keeping one -- Setup's entry,
    // which counts no try, none either: the machine stays.
    std::fs::remove_file(listed(&format!("atomos_{RUNNING}.conf"))).expect("taken away");
    counted_in(&machine, &format!("atomos_{NEWER}+0-3.conf"));
    // No try left: failed, and no reason left.
    assert_eq!((ran(&context, &["trial"]), reasons()), (1, 0), "stays");
    // An ESP that does not list, and a variable that does not read.
    listing(0o300);
    let unlisted = ran(&context, &["trial"]);
    listing(0o755);
    assert_eq!(unlisted, 1, "unlisted");
    std::fs::remove_file(machine.path(&loader_boot_count_path())).expect("taken away");
    std::fs::create_dir_all(machine.path(&loader_boot_count_path()))
        .expect("a directory in its place");
    assert_eq!(ran(&context, &["trial"]), 1, "unread");
    // No firmware's variables at all: not taken for a boot not counted.
    std::fs::remove_dir_all(machine.updater().variables().place()).expect("taken away");
    assert_eq!(ran(&context, &["trial"]), 1, "no variables");
}

/// Requirement: decision 0078 -- the minimum is raised for a version marked
/// good on this boot or never on trial, skipped on trial or marked bad, and
/// where it cannot be said, the raise's unit fails rather than skip: a
/// minimum never raised and nobody told would be no minimum. Technique:
/// state transition over the boot's assessment, and each read's fault.
/// Oracle: systemd-bless-boot.service(8) (`good`, `clean`,
/// `indeterminate`, `bad`) and systemd.service(5) (`ExecCondition=`: 1 to
/// 254 skip, 255 fails).
#[test]
fn the_minimum_is_raised_marked_good_skipped_on_trial_and_failed_unsaid() {
    let machine = Machine::new(None);
    let context = context(&machine);
    let listed =
        |name: &str| machine.path(&format!("efi/{}/{name}", atomos_image::entries::ENTRIES));
    let assessed = || ran(&context, &["marked-good"]);
    // What the record's step ends with, past its unit's condition: it reads
    // the assessment itself (roadmap M9.100) -- marked good, it goes on to a
    // TPM this test does not reach, which it says and ends well on.
    let recorded = || ran(&context, &["floor", "record"]);
    // Never counted: clean.
    assert_eq!(assessed(), 0, "clean");
    assert_eq!(recorded(), 0, "clean");
    // Counted, and marked good since: its system entry under its name
    // alone.
    counted_in(&machine, &format!("atomos_{RUNNING}+2-1.conf"));
    assert_eq!(assessed(), 0, "good");
    // On trial, and marked bad.
    moved(
        Name::path(&listed(&format!("atomos_{RUNNING}.conf"))),
        Name::path(&listed(&format!("atomos_{RUNNING}+2-1.conf"))),
        Existing::Replaced,
    )
    .expect("counted");
    assert_eq!(assessed(), 1, "indeterminate");
    assert_eq!(recorded(), 1, "indeterminate");
    assert_eq!(
        answered(&context, &["floor", "raise"]),
        (1, String::new()),
        "indeterminate"
    );
    moved(
        Name::path(&listed(&format!("atomos_{RUNNING}+2-1.conf"))),
        Name::path(&listed(&format!("atomos_{RUNNING}+0-1.conf"))),
        Existing::Replaced,
    )
    .expect("marked bad");
    assert_eq!(assessed(), 1, "bad");
    assert_eq!(recorded(), 1, "bad");
    // Under none of its names, a name with no count, and an unread
    // variable: not known, and failed.
    moved(
        Name::path(&listed(&format!("atomos_{RUNNING}+0-1.conf"))),
        Name::path(&listed(&format!("atomos_{RUNNING}+1.conf"))),
        Existing::Replaced,
    )
    .expect("renamed otherwise");
    assert_eq!(assessed(), 255, "renamed");
    assert_eq!(recorded(), 1, "renamed");
    counted_in(&machine, &format!("atomos_{RUNNING}.conf"));
    assert_eq!(assessed(), 255, "no count");
    machine.write(&loader_boot_count_path(), [7, 0, 0, 0]);
    assert_eq!(assessed(), 255, "no file named");
    std::fs::remove_file(machine.path(&loader_boot_count_path())).expect("taken away");
    std::fs::create_dir_all(machine.path(&loader_boot_count_path()))
        .expect("a directory in its place");
    assert_eq!(assessed(), 255, "unread");
    std::fs::remove_dir_all(machine.updater().variables().place()).expect("taken away");
    assert_eq!(assessed(), 255, "no variables");
}

/// Requirement: the brief raiseunsaid -- after every pass of the raise,
/// whatever it ended with, `floor outstanding <clock>` judges and fails
/// nothing: no clock, a clock set, the minimum below the version that runs
/// or of its day, on trial, and the minimum unread, on a machine whose
/// clock something can set and on one whose clock nothing can; and a clock
/// word the module never writes is refused, 2, rather than warn with the
/// wrong remedy. What it says in each state is the unit test's of
/// `outstanding_judged`. Technique: state transition over the clock, the
/// minimum and the boot's assessment; equivalence partitioning of the
/// clock's word. Oracle: systemd.service(5) -- a failing `ExecStopPost=`
/// would fail the unit.
#[test]
fn what_is_outstanding_of_the_raise_is_judged_after_each_pass_and_fails_nothing() {
    use atomos_image::floor::{SETTABLE, UNSETTABLE};
    let machine = Machine::new(None);
    let unclocked = context(&machine);
    let clocked = clocked(&unclocked, true);
    let outstanding = |context: &Context| {
        let settable = ran(context, &["floor", "outstanding", SETTABLE]);
        let unsettable = ran(context, &["floor", "outstanding", UNSETTABLE]);
        assert_eq!(settable, unsettable, "{SETTABLE} and {UNSETTABLE} alike");
        settable
    };
    // A word the module never writes, and none.
    for asked in [
        &["floor", "outstanding", "sometimes"][..],
        &["floor", "outstanding"],
    ] {
        assert_eq!(ran(&unclocked, asked), 2, "{asked:?}");
    }
    // Counted once, as a machine's first start leaves it, never on trial:
    // with and without a clock.
    machine.floor(1);
    assert_eq!(outstanding(&unclocked), 0, "no clock");
    assert_eq!(outstanding(&clocked), 0, "a clock");
    // Raised to the day that runs.
    let running_day = atomos_update::floor::day_of(RUNNING).expect("a day");
    machine.floor(atomos_image::floor::count(running_day.number()));
    assert_eq!(outstanding(&unclocked), 0, "raised");
    // On trial.
    machine.floor(1);
    counted_in(&machine, &format!("atomos_{RUNNING}+2-1.conf"));
    let listed =
        |name: &str| machine.path(&format!("efi/{}/{name}", atomos_image::entries::ENTRIES));
    moved(
        Name::path(&listed(&format!("atomos_{RUNNING}.conf"))),
        Name::path(&listed(&format!("atomos_{RUNNING}+2-1.conf"))),
        Existing::Replaced,
    )
    .expect("counted");
    assert_eq!(ran(&unclocked, &["marked-good"]), 1, "on trial");
    assert_eq!(outstanding(&unclocked), 0, "on trial");
    // The minimum not read: nothing the minimum's units left.
    let directory = atomos_image::floor::DIRECTORY.trim_start_matches('/');
    std::fs::remove_dir_all(machine.path(directory)).expect("taken away");
    assert_eq!(outstanding(&unclocked), 0, "unread");
}

/// The program, started with `arguments` as `name`: its status and what it
/// said on standard error.
fn started(name: &std::path::Path, arguments: &[&str]) -> (Option<i32>, String) {
    let output = atomos_testkit::run::command(name)
        .args(arguments)
        .output()
        .expect("it runs");
    assert!(output.stdout.is_empty(), "{output:?}");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

#[test]
fn the_program_on_a_machine_that_is_no_slot_s_says_so_and_exits_as_its_units_expect() {
    let program = std::path::Path::new(env!("CARGO_BIN_EXE_atomos-update"));
    let (status, said) = started(program, &["upgrade"]);
    assert_eq!(status, Some(2));
    // Its entries on its standard error, as the journal's stream takes
    // them: the priority, then the message's name (decision 0256).
    assert!(
        said.starts_with(&format!("<3>[{}] ", update::MODE_UNKNOWN.id))
            && said.contains("\"upgrade\""),
        "{said}"
    );
    // The report, whose unit reads the machine's settings first: not there,
    // said, and failed.
    let (status, said) = started(program, &["report"]);
    assert_eq!(status, Some(1));
    assert!(
        said.starts_with(&format!("<3>[{}] ", update::REPORT_UNREAD.id))
            && said.contains("/etc/atomos/update"),
        "{said}"
    );
    // For udev: nothing linked where the machine runs from no slot, and
    // nothing failed.
    let (status, said) = started(program, &["slot-of", "vda"]);
    assert_eq!(status, Some(0));
    assert!(
        said.starts_with(&format!("<6>[{}] ", update::SLOT_LINK_UNREAD.id)),
        "{said}"
    );
    // The boot's check of the version's own networks, asked for none:
    // refused before the bus is asked.
    let (status, said) = started(program, &["networks", "held", ""]);
    assert_eq!(status, Some(2));
    assert!(
        said.starts_with(&format!(
            "<3>[{}] no network to check",
            update::UPDATE_NETWORKS_MISASKED.id
        )),
        "{said}"
    );
}

/// `machine` running `version`: so said by its image's `os-release`, its
/// UKI the one that runs copied under its name, and its entries beside it
/// (decision 0078).
fn runs_as(machine: &Machine, version: &str) {
    machine.says(&common::os_release(
        version,
        &atomos_update::manifest::Declared::administrators(common::administrators(&machine.key)),
    ));
    machine.write(
        &format!("efi/{}", disk::boot_image(version)),
        common::running_uki(),
    );
    machine.entries_of(version, "");
}

/// A table of standing that locks the key `[byte; 32]` by its digest, of
/// the moment `moment`.
fn locking(byte: u8, moment: u64) -> atomos_revocation::standing::Table {
    let locked = atomos_revocation::standing::Locked {
        digest: [byte; 32],
        act: [1; 32],
    };
    atomos_revocation::standing::Table::new(
        atomos_cryptography::tls::revocation::Moment(moment),
        &[],
        &[locked],
    )
    .expect("a table")
}

/// Verifies: REQ-REVOCATION-35. Technique: fault-injection. Oracle:
/// specification (0379 items 8, 9 and 15 and 0415 item 6, as amended on
/// 2026-12-31: a project without a plane carries in its image the table
/// its command line compiled, and every start installs it; a table not
/// installed keeps the last good one, said, and fails nothing).
///
/// The start's unit installs the table the image carries; with none in the
/// image it writes nothing; an image's table that does not read, or of an
/// earlier moment -- an image fallen back to --, leaves the table installed
/// as it was, or none where none was, whether a clock reads or not; and
/// none of these fails the unit. A unit that took any
/// table the image carries would lift the later table's lock.
#[test]
fn every_start_installs_the_table_of_standing_its_image_carries() {
    use atomos_revocation::standing::{DIRECTORY, PATH as TABLE};
    use atomos_update::standing::CARRIED;
    let machine = Machine::new(None);
    let context = context(&machine);
    assert_eq!(ran(&context, &["standing"]), 0, "nothing carried");
    assert!(!machine.path(TABLE).exists());
    // A table that does not read, and none held to answer.
    machine.write(CARRIED, b"atomos-revocation-project\n");
    assert_eq!(ran(&context, &["standing"]), 0, "unread, none held");
    assert!(!machine.path(TABLE).exists());
    // The unit's state directory, which systemd makes before it starts.
    std::fs::create_dir_all(machine.path(DIRECTORY)).expect("its state directory");
    let later = locking(0x70, 1_798_206_842_001);
    machine.write(CARRIED, later.write());
    assert_eq!(ran(&context, &["standing"]), 0, "installed");
    assert_eq!(
        std::fs::read(machine.path(TABLE)).expect("installed"),
        later.write()
    );
    machine.write(CARRIED, locking(0x71, 1_798_206_842_000).write());
    assert_eq!(ran(&context, &["standing"]), 0, "earlier");
    assert_eq!(
        std::fs::read(machine.path(TABLE)).expect("kept"),
        later.write()
    );
    machine.write(CARRIED, b"atomos-revocation-project\n");
    assert_eq!(ran(&context, &["standing"]), 0, "unread");
    assert_eq!(
        std::fs::read(machine.path(TABLE)).expect("kept"),
        later.write()
    );
    // The same where no clock reads: the last good table's age is not
    // known, and it answers all the same.
    let unclocked = Context {
        clocks: || Err(atomos_syscall_process::Errno::INVAL),
        ..context.clone()
    };
    assert_eq!(ran(&unclocked, &["standing"]), 0, "unread, no clock");
    assert_eq!(
        std::fs::read(machine.path(TABLE)).expect("kept"),
        later.write()
    );
}

/// Verifies: REQ-REVOCATION-35. Technique: fault-injection. Oracle:
/// specification (the coordinator's ruling 1 (a) on the block's review,
/// 2026-12-31: the table lies in a kept place, on the ESP where a machine
/// has no pool, so that a fallback to an older version keeps the later
/// table).
///
/// On a machine without a pool the table installed is kept on the ESP; a
/// start that lost the machine's state holds the ESP's later table's locks
/// over the image's, so an image fallen back to, carrying an earlier table,
/// still locks what the later one locked; a table planted on the ESP, of a
/// later moment and locking nothing, lifts nothing the image's table locks
/// and adds no row; and an ESP that cannot keep it fails nothing and leaves
/// the table installed. A unit that kept nothing across a start would
/// answer with the earlier table after the fallback; one that laid the
/// ESP's copy back as it is would take the planted table's word.
#[test]
fn a_machine_without_a_pool_keeps_its_table_of_standing_on_the_esp() {
    use atomos_revocation::standing::{DIRECTORY, PATH as TABLE};
    use atomos_update::esp::STANDING;
    use atomos_update::standing::CARRIED;
    let machine = Machine::new(None);
    let context = context(&machine);
    let esp = |file: &str| machine.path(atomos_update::machine::ESP).join(file);
    std::fs::create_dir_all(machine.path(DIRECTORY)).expect("its directory");
    let later = locking(0x70, 1_798_206_842_001);
    machine.write(CARRIED, later.write());
    assert_eq!(ran(&context, &["standing", "esp"]), 0, "installed");
    assert_eq!(std::fs::read(esp(STANDING)).expect("kept"), later.write());
    // A start after a fallback: the machine's state lost with the memory,
    // the image an older version's, carrying an earlier table.
    std::fs::remove_file(machine.path(TABLE)).expect("lost");
    let earlier = locking(0x71, 1_798_206_842_000);
    machine.write(CARRIED, earlier.write());
    assert_eq!(ran(&context, &["standing", "esp"]), 0, "fallen back");
    let answers = |machine: &Machine| {
        atomos_revocation::standing::Table::read(
            &std::fs::read(machine.path(TABLE)).expect("installed"),
        )
        .expect("a table")
    };
    let fallen_back = answers(&machine);
    let locked: Vec<u8> = fallen_back
        .locked()
        .iter()
        .map(|locked| locked.digest[0])
        .collect();
    assert_eq!(locked, [0x70, 0x71], "the later table's lock held");
    assert_eq!(fallen_back.moment(), earlier.moment());
    assert_eq!(std::fs::read(esp(STANDING)).expect("kept"), later.write());
    // A table planted on the ESP: later than any, locking nothing, standing
    // a key of its own.
    let planted = atomos_revocation::standing::Table::new(
        atomos_cryptography::tls::revocation::Moment(u64::MAX),
        &[atomos_revocation::standing::Row {
            subject: [0x72; 32],
            kind: atomos_revocation::standing::Kind::Device,
            role: atomos_revocation::standing::Role::Endpoint,
            public: atomos_revocation::standing::Public::Unnamed,
        }],
        &[],
    )
    .expect("a table");
    std::fs::write(esp(STANDING), planted.write()).expect("planted");
    std::fs::remove_file(machine.path(TABLE)).expect("lost");
    assert_eq!(ran(&context, &["standing", "esp"]), 0, "planted");
    let planted_over = answers(&machine);
    assert_eq!(planted_over.locked(), earlier.locked());
    assert_eq!(planted_over.rows(), []);
    std::fs::write(esp(STANDING), later.write()).expect("kept again");
    // Without the ESP's copy, the earlier table would answer.
    std::fs::remove_file(machine.path(TABLE)).expect("lost");
    assert_eq!(ran(&context, &["standing"]), 0, "kept nowhere");
    assert_ne!(
        std::fs::read(machine.path(TABLE)).expect("installed"),
        later.write()
    );
    // An ESP that cannot keep it: the table installed all the same.
    std::fs::remove_file(machine.path(TABLE)).expect("lost");
    let atomos = esp(STANDING);
    let atomos = atomos.parent().expect("its directory");
    std::fs::remove_dir_all(atomos).expect("taken away");
    std::fs::write(atomos, b"no directory").expect("a file in its place");
    assert_eq!(ran(&context, &["standing", "esp"]), 0, "unkept");
    assert_eq!(
        std::fs::read(machine.path(TABLE)).expect("installed"),
        locking(0x71, 1_798_206_842_000).write()
    );
}
