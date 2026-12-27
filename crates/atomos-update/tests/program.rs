// SPDX-License-Identifier: Apache-2.0

//! The program, each of its parts as its unit starts it: on a machine in the
//! test's directory, with what each part says and the status it exits with.
//! And the program itself, started as its units start it on a machine that
//! is no slot's: each says so, and exits as its unit expects. The writer of
//! a push is `pushed.rs`'s.

mod common;

use std::ffi::OsString;
use std::path::Path;

use atomos_image::disk;
use atomos_journal::message::update;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_testkit::timeout::Timeout;
use atomos_time_record::waiting::Waited;
use atomos_update::program::{Context, run_with};

use common::{Closed, Left, Machine, NEWER, RUNNING, today};

/// The context a run on `machine` has: no wait for the clock asked of it
/// ([`common::never_waited`]).
fn context(machine: &Machine) -> Context {
    Context {
        root: machine.root().to_path_buf(),
        today: today(),
        idle: Timeout::Answer.duration(),
        credentials: None,
        clocks: common::clocks(false),
        peak: common::held,
        wait_for_the_clock: common::never_waited,
        trigger: Some("atomos-update-fallback.timer".to_owned()),
    }
}

/// The check of the minimum as the unit runs it on a machine whose clock
/// nothing the machine reaches can set: the kernel asked once, every
/// verdict by the clock as the context reads it.
const HELD: [&str; 3] = ["floor", "held", atomos_image::floor::UNSETTABLE];

/// The same on a machine whose clock something can set: a verdict that
/// needs the clock waits for it, by the context's wait.
const HELD_SETTABLE: [&str; 3] = ["floor", "held", atomos_image::floor::SETTABLE];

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

/// The program's run with `arguments` in `context`.
fn ran(context: &Context, arguments: &[&str]) -> u8 {
    let arguments: Vec<OsString> = std::iter::once("atomos-update")
        .chain(arguments.iter().copied())
        .map(OsString::from)
        .collect();
    run_with(arguments, context, &mut &b""[..], &mut Vec::new())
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
    // Nothing started: nothing asked.
    assert_eq!(ran(&unit, &["upgrade"]), 2);
    assert_eq!(ASKED.load(std::sync::atomic::Ordering::SeqCst), 2);
    let other = Context {
        peak: never_asked,
        ..context(&machine)
    };
    assert_eq!(ran(&other, &["slot-of", "vda2"]), 0);
    assert_eq!(ran(&other, &["brake"]), 0);
    // A connection to the brake's metrics that ends before any call.
    assert_eq!(ran(&other, &["brake", "metrics"]), 0);
}

#[test]
fn the_minimum_is_held_to_the_version_that_runs_and_raised_to_its_day() {
    // Decision 0078: the units read the TPM's counter with tpm2-tools; the
    // program holds what they read to the version that runs, and says the
    // count it is raised to once that version is marked good.
    let machine = Machine::new(None);
    let context = context(&machine);
    let running_day = atomos_update::floor::day_of(RUNNING).expect("a day");
    let at = atomos_image::floor::count(running_day.number());
    // Counted to the day that runs already: held, and raised to its own.
    assert_eq!(answered(&context, &HELD), (0, String::new()));
    assert_eq!(
        answered(&context, &["floor", "raise"]),
        (0, format!("{at}\n"))
    );
    // Counted once, as the TPM leaves a counter first defined: raised to
    // the day that runs.
    machine.floor_count(1);
    assert_eq!(ran(&context, &HELD), 0);
    assert_eq!(
        answered(&context, &["floor", "raise"]),
        (0, format!("{at}\n"))
    );
    // A day ahead of the version that runs -- started from the boot menu,
    // or an older UKI put on the ESP: not held, whether the clock's keeper set the
    // clock or not, and raised to none past its own.
    machine.floor_count(at + 1);
    for set in [true, false] {
        assert_eq!(ran(&clocked(&context, set), &HELD), 1, "set: {set}");
    }
    assert_eq!(
        answered(&context, &["floor", "raise"]),
        (0, format!("{}\n", at + 1))
    );
    // After tomorrow, 2026-12-14: ahead of a clock its keeper set -- held, never
    // a trial failed for it, and raised to nothing, the raise's unit failed.
    // By a clock nobody set, which may be the firmware's set back: below.
    let ahead = atomos_image::floor::count(today().days_later(2).number());
    machine.floor_count(ahead);
    assert_eq!(ran(&context, &HELD), 1);
    // Clocks that would not read: the clock taken as not set, said.
    let unread = Context {
        clocks: || Err(atomos_syscall_process::Errno::INVAL),
        ..context.clone()
    };
    assert_eq!(ran(&unread, &HELD), 1, "unread clocks");
    let context = clocked(&context, true);
    assert_eq!(ran(&context, &HELD), 0);
    assert_eq!(answered(&context, &["floor", "raise"]), (1, String::new()));
    machine.floor_count(at);
    // The version that runs is the one its image says (decision 0078,
    // amended 2026-12-23): its UKI renamed on the ESP to a newer
    // version's name, counted or not, changes nothing -- held, and raised
    // to its own day.
    let renamed = "20261212T0000Z";
    for name in [
        disk::boot_image(renamed),
        format!("EFI/Linux/atomos_{renamed}+2-1.efi"),
    ] {
        let linux = machine.path("efi/EFI/Linux");
        for entry in std::fs::read_dir(&linux).expect("listed") {
            std::fs::remove_file(entry.expect("an entry").path()).expect("taken away");
        }
        machine.write(&format!("efi/{name}"), common::running_uki());
        assert_eq!(ran(&context, &HELD), 0, "{name}");
        assert_eq!(
            answered(&context, &["floor", "raise"]),
            (0, format!("{at}\n")),
            "{name}"
        );
    }
    // An image that says a later version: held, counted or not -- the file
    // systemd-boot counts the boot in named for it -- and raised to its
    // day.
    runs_as(&machine, renamed);
    assert_eq!(ran(&context, &HELD), 0);
    moved(
        Name::path(&machine.path(&format!("efi/{}", disk::boot_image(renamed)))),
        Name::path(&machine.path(&format!("efi/EFI/Linux/atomos_{renamed}+2-1.efi"))),
        Existing::Replaced,
    )
    .expect("counted");
    machine.counted_in(Some(&format!("atomos_{renamed}+2-1.efi")));
    assert_eq!(ran(&context, &HELD), 0, "on trial");
    assert_eq!(
        answered(&context, &["floor", "raise"]),
        (0, format!("{}\n", at + 11))
    );
    machine.counted_in(None);
    // A version from after tomorrow is not raised to; an image that says
    // no version, or none written as one is, is neither held nor raised.
    let ahead = "20261215T0000Z";
    runs_as(&machine, ahead);
    assert_eq!(answered(&context, &["floor", "raise"]), (1, String::new()));
    for unversioned in ["NAME=atomos\n", "IMAGE_VERSION=TODAY\n"] {
        machine.says(unversioned);
        assert_eq!(
            answered(&context, &["floor", "raise"]),
            (1, String::new()),
            "{unversioned:?}"
        );
        assert_eq!(ran(&context, &HELD), 1, "{unversioned:?}");
    }
    runs_as(&machine, RUNNING);
    // The TPM refused the unit that reads it: neither, the cause named.
    let directory = atomos_image::floor::DIRECTORY.trim_start_matches('/');
    let failed = format!("{directory}/{}", atomos_image::floor::FAILED);
    machine.write(&failed, "reached\nERROR: Could not load tcti\n");
    assert_eq!(ran(&context, &HELD), 1);
    assert_eq!(answered(&context, &["floor", "raise"]), (1, String::new()));
    std::fs::remove_file(machine.path(&failed)).expect("removed");
    // Nothing read of the TPM: neither.
    std::fs::remove_dir_all(machine.path(directory)).expect("removed");
    assert_eq!(ran(&context, &HELD), 1);
    assert_eq!(answered(&context, &["floor", "raise"]), (1, String::new()));
    assert_eq!(ran(&context, &["floor", "lower"]), 2);
    // Where the unit went away before it read the answer.
    machine.floor(1);
    let arguments = ["atomos-update", "floor", "raise"].map(OsString::from);
    assert_eq!(run_with(arguments, &context, &mut &b""[..], &mut Closed), 1);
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
        machine.floor_count(floor);
        assert_eq!(ran(&context, &HELD_SETTABLE), 0, "{floor}");
    }
    // Of an earlier day than a minimum in force: the clock waited for, two
    // minutes at most, and the version below it either way.
    machine.floor_count(at + 1);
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
    machine.floor_count(atomos_image::floor::count(today().days_later(2).number()));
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
    // recorded in the TPM beside the counter, whatever the counter does;
    // the check holds the version that runs to it at every start, and in
    // the minimum's place while it is after tomorrow by a clock its keeper set.
    use atomos_image::floor::DIRECTORY;
    use atomos_image::floor::proven::{self, NEXT, REPLACE, written};
    let machine = Machine::new(None);
    let context = context(&machine);
    let at = atomos_image::floor::count(
        atomos_update::floor::day_of(RUNNING)
            .expect("a day")
            .number(),
    );
    let directory = DIRECTORY.trim_start_matches('/');
    let next = machine.path(&format!("{directory}/{NEXT}"));
    let replace = machine.path(&format!("{directory}/{REPLACE}"));
    // What the unit's commands do with what the program left: written into
    // the TPM, and read back.
    let written_by_the_commands = || {
        let bytes = std::fs::read(&next).expect("left to be written");
        std::fs::remove_file(&next).expect("taken");
        let _ = std::fs::remove_file(&replace);
        let count = u64::from_be_bytes(bytes.try_into().expect("eight bytes"));
        machine.proven(Left::Record(count));
    };
    let asked = machine.path(&format!("{directory}/{}", proven::ASKED));
    // None at its handle, as at a machine's first start: raised to the day
    // of the version that runs, and the ask marked, which `floor recorded` reads
    // back once the commands ran and takes away: the record said written
    // after the TPM holds it, never before.
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert_eq!(std::fs::read(&next).expect("left"), written(at));
    assert_eq!(std::fs::read(&asked).expect("marked"), written(at));
    assert!(!replace.exists());
    cut_before_the_write(&context, (&next, &asked), at);
    written_by_the_commands();
    assert_eq!(ran(&context, &["floor", "recorded"]), 0);
    assert!(!asked.exists(), "the mark kept after the write");
    // The raise records nothing of its own any more: the counter alone.
    assert_eq!(
        answered(&context, &["floor", "raise"]),
        (0, format!("{at}\n"))
    );
    assert!(!next.exists());
    assert_eq!(ran(&context, &["floor", "recorded"]), 0, "nothing asked");
    // Of that day already: nothing left to write.
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(!next.exists(), "recorded again");
    // A record of a later day: the version that runs, of an earlier one,
    // fails the check with the minimum in force -- the record ahead of a
    // counter whose raise the TPM refused (the review of 2026-12-16,
    // finding 11) -- and is never recorded lower.
    machine.proven(Left::Record(at + 3));
    assert_eq!(ran(&context, &HELD), 1, "below, in force");
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(!next.exists(), "never recorded lower");
    // A record not read, the minimum in force: held to the minimum alone
    // on this start, and said so.
    machine.proven(Left::Failed);
    assert_eq!(ran(&context, &HELD), 0, "unread, in force");
    // The minimum ahead of the clock: held to the record in its place.
    machine.proven(Left::Record(at + 3));
    machine.floor_count(atomos_image::floor::count(today().days_later(2).number()));
    let context = clocked(&context, true);
    assert_eq!(ran(&context, &HELD), 1, "below, ahead");
    machine.proven(Left::Record(at));
    assert_eq!(ran(&context, &HELD), 0);
    // A record not read, of another program's index, or not of its size:
    // never taken for one taken away, never written -- it may hold a later
    // day -- and, the minimum ahead, held to as no record (finding 3).
    for unread in [Left::Failed, Left::Nothing] {
        machine.proven(unread);
        assert_eq!(ran(&context, &["floor", "record"]), 0);
        assert!(!next.exists(), "{unread:?} written");
    }
    machine.proven(Left::Record(at));
    machine.write(
        &format!("{directory}/{}", atomos_image::floor::proven::VALUE),
        [0u8; 7],
    );
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(!next.exists(), "seven bytes written");
    machine.write(
        &format!("{directory}/{}", atomos_image::floor::proven::PUBLIC),
        "0x1a70002:\n  name: 000b00\n  attributes:\n    value: 0x22040004\n  size: 8\n",
    );
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(!next.exists(), "another program's index written");
    // A record that cannot be left for the commands, or one left before
    // that cannot be taken away: said, and the raise goes on.
    machine.proven(Left::Record(0));
    std::fs::create_dir(&next).expect("a directory in its place");
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    machine.proven(Left::Record(at + 3));
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(next.is_dir(), "taken away");
    std::fs::remove_dir(&next).expect("taken away");
    machine.proven(Left::Unbound);
    std::fs::create_dir(&replace).expect("a directory in its place");
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(
        !next.exists(),
        "left to be written without taking it away first"
    );
    std::fs::remove_dir(&replace).expect("taken away");
    // A version of a day after tomorrow -- a build host's clock ahead -- is
    // recorded never: the minimum is raised to no such version.
    machine.proven(Left::Record(0));
    let behind = Context {
        today: atomos_update::floor::day_of(RUNNING)
            .expect("a day")
            .days_later(-2),
        ..context.clone()
    };
    assert_eq!(ran(&behind, &["floor", "record"]), 0);
    assert!(!next.exists(), "a version of the future recorded");
    // An image that says no version is recorded never: said, and the
    // raise goes on.
    machine.says("NAME=atomos\n");
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(!next.exists(), "a version nothing says recorded");
    machine.says(&format!("IMAGE_VERSION={RUNNING}\n"));
    // Nothing read of the TPM: said, and nothing recorded.
    std::fs::remove_dir_all(machine.path(directory)).expect("removed");
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(!next.exists(), "recorded unread");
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
    use atomos_image::floor::DIRECTORY;
    use atomos_image::floor::proven::{NEXT, REPLACE};
    let machine = Machine::new(None);
    let context = context(&machine);
    let directory = DIRECTORY.trim_start_matches('/');
    let next = machine.path(&format!("{directory}/{NEXT}"));
    let replace = machine.path(&format!("{directory}/{REPLACE}"));
    let written_by_the_commands = || {
        let bytes = std::fs::read(&next).expect("left to be written");
        std::fs::remove_file(&next).expect("taken");
        let _ = std::fs::remove_file(&replace);
        let count = u64::from_be_bytes(bytes.try_into().expect("eight bytes"));
        machine.proven(Left::Record(count));
    };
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
    machine.floor_count(atomos_image::floor::count(day("2027-01-03").number()));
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
    // The wall clock on the test's own day again, as the context's.
    WALL.with(|wall| wall.set(None));
    // Defined and never written, as by hand: none, written by the raise.
    machine.floor_count(atomos_image::floor::count(today().days_later(2).number()));
    machine.proven(Left::Unwritten);
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(next.exists() && !replace.exists(), "unwritten not raised");
    std::fs::remove_file(&next).expect("taken");
    // A record not read is never written, whoever asks to raise it.
    let raised = atomos_update::machine::Machine::under(machine.root()).record_next(
        today(),
        atomos_update::floor::Proven::Lost(atomos_update::floor::Lost::Unread),
    );
    assert!(matches!(raised, Ok(false)), "{raised:?}");
    assert!(
        !next.exists() && !replace.exists(),
        "an unread record raised"
    );
    // Taken away: raised once marked good, defined anew by the commands.
    machine.proven(Left::Absent);
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(next.exists() && !replace.exists());
    written_by_the_commands();
    assert_eq!(ran(&context, &HELD), 0);
    // Written under another Secure Boot state: raised, and the index taken
    // away first.
    machine.proven(Left::Unbound);
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(next.exists() && replace.exists());
    written_by_the_commands();
    assert!(!replace.exists());
}

#[test]
fn what_floor_recorded_finds_otherwise_is_said_and_never_fails_the_raise() {
    // Decision 0094: `floor recorded` says the record written only where
    // the TPM holds the day asked for; anything else is a warning, and the
    // raise goes on. Technique: partition of what it reads -- another
    // record, a mark not of a record's size, the version that runs not
    // read.
    use atomos_image::floor::proven::{ASKED, written};
    let machine = Machine::new(None);
    let context = context(&machine);
    let directory = atomos_image::floor::DIRECTORY.trim_start_matches('/');
    let asked = format!("{directory}/{ASKED}");
    let at = atomos_image::floor::count(
        atomos_update::floor::day_of(RUNNING)
            .expect("a day")
            .number(),
    );
    // Another record than the one asked for: said, the mark taken away.
    machine.proven(Left::Record(at - 1));
    machine.write(&asked, written(at));
    assert_eq!(ran(&context, &["floor", "recorded"]), 0);
    assert!(!machine.path(&asked).exists(), "another record");
    // A mark not of a record's size: said, and taken away all the same.
    machine.write(&asked, [0u8; 7]);
    assert_eq!(ran(&context, &["floor", "recorded"]), 0);
    assert!(!machine.path(&asked).exists(), "seven bytes");
    // The version that runs not read -- its image's `os-release` gone:
    // said, and the raise goes on.
    std::fs::remove_file(machine.path(atomos_update::release::FILE))
        .expect("the image's os-release");
    machine.write(&asked, written(at));
    assert_eq!(ran(&context, &["floor", "recorded"]), 0);
}

/// The record of the count `at` left to be written at `next` and its ask
/// marked at `asked`, cut before the unit's commands wrote it, as a stop's
/// `SIGKILL` cuts them: nothing written, `floor recorded` says so and
/// takes the mark away, and the next start marked good asks again.
fn cut_before_the_write(context: &Context, (next, asked): (&Path, &Path), at: u64) {
    std::fs::remove_file(next).expect("taken");
    assert_eq!(ran(context, &["floor", "recorded"]), 0);
    assert!(!asked.exists(), "the mark of a cut write kept");
    assert_eq!(ran(context, &["floor", "record"]), 0);
    assert_eq!(
        std::fs::read(asked).expect("marked again"),
        atomos_image::floor::proven::written(at)
    );
}

/// The file systemd-boot counts this boot's try in, named on `machine` by
/// the firmware's variable as systemd-boot sets it: `name` in `EFI/Linux`.
fn counted_in(machine: &Machine, name: &str) {
    let mut bytes = vec![7, 0, 0, 0];
    for unit in format!("\\EFI\\Linux\\{name}").encode_utf16().chain([0]) {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    machine.write(&loader_boot_count_path(), bytes);
}

/// Where the firmware's variable `LoaderBootCountPath` is, under the root.
fn loader_boot_count_path() -> String {
    format!(
        "{}/{}",
        atomos_update::machine::EFIVARS,
        atomos_init::slot::LOADER_BOOT_COUNT_PATH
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
fn the_machine_is_started_again_on_trial_only_where_a_version_keeps_a_try() {
    use atomos_update::machine::{RESTART, Restart};
    let machine = Machine::new(None);
    let context = context(&machine);
    let linux = |name: &str| machine.path(&format!("efi/EFI/Linux/{name}"));
    let reasons = || {
        std::fs::read_dir(machine.path(RESTART))
            .expect("listed")
            .count()
    };
    // Reasons a run cut short left -- before the unit that starts the
    // machine again was started on them -- taken away first.
    for left in [Restart::Written, Restart::Trial] {
        machine.write(&format!("{RESTART}/{}", left.file()), b"left\n");
    }
    // Not counted, or marked since: nothing to do, and no reason left.
    assert_eq!(ran(&context, &["trial"]), 0, "not counted");
    assert_eq!(reasons(), 0, "the reasons left before taken away");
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
    machine.write(&format!("efi/EFI/Linux/atomos_{NEWER}+0-3.efi"), b"MZ");
    assert_eq!(ran(&failed, &["trial"]), 0, "not counted, a unit failed");
    assert_eq!(reasons(), 0, "nothing repaired");
    assert_eq!(ran(&context, &["trial"]), 0, "not counted, by its timer");
    assert_eq!(reasons(), 0, "nothing repaired");
    // An ESP that does not list: nothing said of it, nothing done.
    let listing = |mode| {
        std::fs::set_permissions(
            machine.path("efi/EFI/Linux"),
            std::os::unix::fs::PermissionsExt::from_mode(mode),
        )
        .expect("set");
    };
    listing(0o300);
    let unlisted = ran(&failed, &["trial"]);
    listing(0o755);
    assert_eq!(unlisted, 0, "not counted, the ESP unlisted");
    assert_eq!(reasons(), 0, "nothing repaired");
    counted_in(&machine, &format!("atomos_{NEWER}+2-1.efi"));
    assert_eq!(ran(&context, &["trial"]), 0, "marked");
    assert_eq!(reason(&machine, Restart::Trial), None);
    // The new version's last try, the one before beside it counting none.
    assert!(linux(&format!("atomos_{RUNNING}.efi")).is_file());
    machine.write(&format!("efi/EFI/Linux/atomos_{NEWER}+0-3.efi"), b"MZ");
    counted_in(&machine, &format!("atomos_{NEWER}+0-3.efi"));
    assert_eq!(ran(&context, &["trial"]), 0, "the version before next");
    assert_eq!(
        reason(&machine, Restart::Trial).as_deref(),
        Some(
            "the version that runs is on trial, and its boot did not complete: the machine \
             starts again, a try counted off\n"
        )
    );
    // A reason that cannot be left: the machine is not started again.
    std::fs::remove_file(machine.path(RESTART).join(Restart::Trial.file())).expect("taken away");
    let restart_mode = |mode| {
        std::fs::set_permissions(
            machine.path(RESTART),
            std::os::unix::fs::PermissionsExt::from_mode(mode),
        )
        .expect("set");
    };
    restart_mode(0o500);
    let unwritten = ran(&context, &["trial"]);
    restart_mode(0o755);
    assert_eq!(unwritten, 1, "no reason left");
    assert_eq!(reasons(), 0);
    // Reasons left before that cannot be taken away: nothing decided.
    std::fs::remove_dir(machine.path(RESTART)).expect("taken away");
    assert_eq!(
        ran(&context, &["trial"]),
        1,
        "the reasons before not taken away"
    );
    std::fs::create_dir(machine.path(RESTART)).expect("made again");
    machine.write(&format!("{RESTART}/{}", Restart::Written.file()), b"left\n");
    restart_mode(0o500);
    let kept = ran(&context, &["trial"]);
    restart_mode(0o755);
    assert_eq!(kept, 1, "a reason before that cannot be taken away");
    std::fs::remove_file(machine.path(RESTART).join(Restart::Written.file())).expect("taken away");
    // Its last try, and no version beside it keeping one: the machine
    // stays.
    std::fs::remove_file(linux(&format!("atomos_{RUNNING}.efi"))).expect("taken away");
    counted_in(&machine, &format!("atomos_{NEWER}+0-3.efi"));
    assert_eq!(ran(&context, &["trial"]), 1, "no try left");
    // An ESP that does not list, and a variable that does not read.
    let mode = |mode| {
        std::fs::set_permissions(
            machine.path("efi/EFI/Linux"),
            std::os::unix::fs::PermissionsExt::from_mode(mode),
        )
        .expect("set");
    };
    mode(0o300);
    let unlisted = ran(&context, &["trial"]);
    mode(0o755);
    assert_eq!(unlisted, 1, "unlisted");
    std::fs::remove_file(machine.path(&loader_boot_count_path())).expect("taken away");
    std::fs::create_dir_all(machine.path(&loader_boot_count_path()))
        .expect("a directory in its place");
    assert_eq!(ran(&context, &["trial"]), 1, "unread");
    // No firmware's variables at all: not taken for a boot not counted.
    std::fs::remove_dir_all(machine.path(atomos_update::machine::EFIVARS)).expect("taken away");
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
    let linux = |name: &str| machine.path(&format!("efi/EFI/Linux/{name}"));
    let assessed = || ran(&context, &["marked-good"]);
    // Never counted: clean.
    assert_eq!(assessed(), 0, "clean");
    // Counted, and marked good since: its UKI under its name alone.
    counted_in(&machine, &format!("atomos_{RUNNING}+2-1.efi"));
    assert_eq!(assessed(), 0, "good");
    // On trial, and marked bad.
    moved(
        Name::path(&linux(&format!("atomos_{RUNNING}.efi"))),
        Name::path(&linux(&format!("atomos_{RUNNING}+2-1.efi"))),
        Existing::Replaced,
    )
    .expect("counted");
    assert_eq!(assessed(), 1, "indeterminate");
    moved(
        Name::path(&linux(&format!("atomos_{RUNNING}+2-1.efi"))),
        Name::path(&linux(&format!("atomos_{RUNNING}+0-1.efi"))),
        Existing::Replaced,
    )
    .expect("marked bad");
    assert_eq!(assessed(), 1, "bad");
    // Under none of its names, a name with no count, and an unread
    // variable: not known, and failed.
    moved(
        Name::path(&linux(&format!("atomos_{RUNNING}+0-1.efi"))),
        Name::path(&linux(&format!("atomos_{RUNNING}+1.efi"))),
        Existing::Replaced,
    )
    .expect("renamed otherwise");
    assert_eq!(assessed(), 255, "renamed");
    counted_in(&machine, &format!("atomos_{RUNNING}.efi"));
    assert_eq!(assessed(), 255, "no count");
    machine.write(&loader_boot_count_path(), [7, 0, 0, 0]);
    assert_eq!(assessed(), 255, "no file named");
    std::fs::remove_file(machine.path(&loader_boot_count_path())).expect("taken away");
    std::fs::create_dir_all(machine.path(&loader_boot_count_path()))
        .expect("a directory in its place");
    assert_eq!(assessed(), 255, "unread");
    std::fs::remove_dir_all(machine.path(atomos_update::machine::EFIVARS)).expect("taken away");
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
    machine.floor_count(1);
    assert_eq!(outstanding(&unclocked), 0, "no clock");
    assert_eq!(outstanding(&clocked), 0, "a clock");
    // Raised to the day that runs.
    let running_day = atomos_update::floor::day_of(RUNNING).expect("a day");
    machine.floor_count(atomos_image::floor::count(running_day.number()));
    assert_eq!(outstanding(&unclocked), 0, "raised");
    // On trial.
    machine.floor_count(1);
    counted_in(&machine, &format!("atomos_{RUNNING}+2-1.efi"));
    let linux = |name: &str| machine.path(&format!("efi/EFI/Linux/{name}"));
    moved(
        Name::path(&linux(&format!("atomos_{RUNNING}.efi"))),
        Name::path(&linux(&format!("atomos_{RUNNING}+2-1.efi"))),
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
        said.starts_with(&format!("<3>[{}] ", update::MODE_UNKNOWN.name))
            && said.contains("\"upgrade\""),
        "{said}"
    );
    // The report, whose unit reads the machine's settings first: not there,
    // said, and failed.
    let (status, said) = started(program, &["report"]);
    assert_eq!(status, Some(1));
    assert!(
        said.starts_with(&format!("<3>[{}] ", update::REPORT_UNREAD.name))
            && said.contains("/etc/atomos/update"),
        "{said}"
    );
    // For udev: nothing linked where the machine runs from no slot, and
    // nothing failed.
    let (status, said) = started(program, &["slot-of", "vda"]);
    assert_eq!(status, Some(0));
    assert!(
        said.starts_with(&format!("<6>[{}] ", update::SLOT_LINK_UNREAD.name)),
        "{said}"
    );
    // The boot's check of the version's own networks, asked for none:
    // refused before the bus is asked.
    let (status, said) = started(program, &["networks", "held", ""]);
    assert_eq!(status, Some(2));
    assert!(
        said.starts_with(&format!(
            "<3>[{}] no network to check",
            update::UPDATE_NETWORKS_MISASKED.name
        )),
        "{said}"
    );
}

/// `machine` running `version`: so said by its image's `os-release`, its
/// UKI the one that runs copied under its name (decision 0078).
fn runs_as(machine: &Machine, version: &str) {
    machine.says(&common::os_release(
        version,
        &atomos_update::manifest::Declared::administrators(common::administrators(&machine.key)),
    ));
    machine.write(
        &format!("efi/{}", disk::boot_image(version)),
        common::running_uki(),
    );
}
