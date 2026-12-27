// SPDX-License-Identifier: Apache-2.0

//! The program, each of its parts as its unit starts it: on a machine in the
//! test's directory, with what each part says and the status it exits with.
//! And the program itself, started as its units start it on a machine that
//! is no slot's: each says so, and exits as its unit expects. The writer of
//! a push is `pushed.rs`'s.

mod common;

use std::ffi::OsString;

use atomos_image::disk;
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_testkit::timeout::Timeout;
use atomos_update::program::{Context, run_with};

use common::{Closed, Left, Machine, NEWER, RUNNING, ran, today};

/// The context a run on `machine` has.
fn context(machine: &Machine) -> Context {
    Context {
        root: machine.root().to_path_buf(),
        today: today(),
        idle: Timeout::Answer.duration(),
        credentials: None,
        clocks: common::clocks(false),
        tpm: common::NO_TPM,
    }
}

/// `context`, the kernel saying the clock is set where `set`.
fn clocked(context: &Context, set: bool) -> Context {
    Context {
        clocks: common::clocks(set),
        ..context.clone()
    }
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
    assert_eq!(
        recorded,
        atomos_hardware::inventory::Inventory {
            memory: 2 << 30,
            cores: 1,
            capabilities: atomos_hardware::cpuid::capabilities()
                .into_iter()
                .chain([
                    atomos_hardware::capability::Capability::Tpm2,
                    atomos_hardware::capability::Capability::Uefi,
                    atomos_hardware::capability::Capability::SecureBoot,
                ])
                .collect(),
            secure_boot: atomos_hardware::sysfs::SecureBoot::On,
            disks: vec![atomos_hardware::inventory::Disk {
                name: "vda".to_owned(),
                bytes: 32 << 30,
                identity: "vda".to_owned(),
                nvme: false,
            }],
            ports: vec!["enp0s2".to_owned()],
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

#[test]
fn the_minimum_is_held_to_the_version_that_runs() {
    // Decision 0078: `floor read` leaves the TPM's counter for `floor
    // held`, which holds it to the version that runs. What `floor raise`
    // counts the TPM up to is the software TPM's oracle's (tests/floor.rs).
    let machine = Machine::new(None);
    let context = context(&machine);
    let running_day = atomos_update::floor::day_of(RUNNING).expect("a day");
    let at = atomos_image::floor::count(running_day.number());
    // Counted to the day that runs already: held.
    assert_eq!(answered(&context, &["floor", "held"]), (0, String::new()));
    // Counted once: held.
    machine.floor(1);
    assert_eq!(ran(&context, &["floor", "held"]), 0);
    // A day ahead of the version that runs -- started from the boot menu,
    // or an older UKI put on the ESP: not held, whether the clock's keeper set the
    // clock or not.
    machine.floor(at + 1);
    for set in [true, false] {
        assert_eq!(
            ran(&clocked(&context, set), &["floor", "held"]),
            1,
            "set: {set}"
        );
    }
    // After tomorrow, 2026-12-14: ahead of a clock its keeper set -- held, never
    // a trial failed for it. By a clock nobody set, which may be the
    // firmware's set back: below.
    let ahead = atomos_image::floor::count(today().days_later(2).number());
    machine.floor(ahead);
    assert_eq!(ran(&context, &["floor", "held"]), 1);
    // Clocks that would not read: the clock taken as not set, said.
    let unread = Context {
        clocks: || Err(atomos_syscall_process::Errno::INVAL),
        ..context.clone()
    };
    assert_eq!(ran(&unread, &["floor", "held"]), 1, "unread clocks");
    let context = clocked(&context, true);
    assert_eq!(ran(&context, &["floor", "held"]), 0);
    machine.floor(at);
    // The version that runs is the one its image says (decision 0078,
    // amended 2026-12-23): its UKI renamed on the ESP to a newer
    // version's name, counted or not, changes nothing -- held.
    let renamed = "20261212t0000z";
    for name in [
        disk::boot_image(renamed),
        format!("EFI/Linux/atomos_{renamed}+2-1.efi"),
    ] {
        let linux = machine.path("efi/EFI/Linux");
        for entry in std::fs::read_dir(&linux).expect("listed") {
            std::fs::remove_file(entry.expect("an entry").path()).expect("taken away");
        }
        machine.write(&format!("efi/{name}"), common::running_uki());
        assert_eq!(ran(&context, &["floor", "held"]), 0, "{name}");
    }
    // An image that says a later version: held, counted or not -- the file
    // systemd-boot counts the boot in named for it.
    runs_as(&machine, renamed);
    assert_eq!(ran(&context, &["floor", "held"]), 0);
    moved(
        Name::path(&machine.path(&format!("efi/{}", disk::boot_image(renamed)))),
        Name::path(&machine.path(&format!("efi/EFI/Linux/atomos_{renamed}+2-1.efi"))),
        Existing::Replaced,
    )
    .expect("counted");
    machine.counted_in(Some(&format!("atomos_{renamed}+2-1.efi")));
    assert_eq!(ran(&context, &["floor", "held"]), 0, "on trial");
    machine.counted_in(None);
    // An image that says no version, or none written as one is, is not
    // held.
    for unversioned in ["NAME=atomos\n", "IMAGE_VERSION=TODAY\n"] {
        machine.says(unversioned);
        assert_eq!(ran(&context, &["floor", "held"]), 1, "{unversioned:?}");
    }
    runs_as(&machine, RUNNING);
    // The TPM refused `floor read`: not held, the cause named.
    let directory = atomos_image::floor::DIRECTORY.trim_start_matches('/');
    let failed = format!("{directory}/{}", atomos_image::floor::FAILED);
    machine.write(&failed, "the TPM was not reached: Could not load tcti\n");
    assert_eq!(ran(&context, &["floor", "held"]), 1);
    std::fs::remove_file(machine.path(&failed)).expect("removed");
    // Nothing read of the TPM: not held.
    std::fs::remove_dir_all(machine.path(directory)).expect("removed");
    assert_eq!(ran(&context, &["floor", "held"]), 1);
    assert_eq!(ran(&context, &["floor", "lower"]), 2);
    // No TPM reached: `floor read` leaves why, and `floor held` fails on it;
    // `floor raise` raises nothing.
    assert_eq!(ran(&context, &["floor", "read"]), 0);
    assert_eq!(ran(&context, &["floor", "held"]), 1);
    assert!(machine.path(&failed).is_file());
    assert_eq!(answered(&context, &["floor", "raise"]), (1, String::new()));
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
    assert_eq!(ran(&context, &["floor", "held"]), 1, "below, in force");
    // A record not read, the minimum in force: held to the minimum alone
    // on this start, and said so.
    machine.proven(Left::Failed);
    assert_eq!(ran(&context, &["floor", "held"]), 0, "unread, in force");
    // The minimum ahead of the clock: held to the record in its place.
    machine.proven(Left::Record(at + 3));
    machine.floor(atomos_image::floor::count(today().days_later(2).number()));
    let context = clocked(&context, true);
    assert_eq!(ran(&context, &["floor", "held"]), 1, "below, ahead");
    machine.proven(Left::Record(at));
    assert_eq!(ran(&context, &["floor", "held"]), 0);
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
    let on = |today: &str| Context {
        today: day(today),
        ..context.clone()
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
            assert_eq!(ran(&on(today), &["floor", "held"]), 0, "{today} {lost:?}");
        }
    }
    // Thirty-one days old: held closed, the check failed.
    for lost in lost {
        machine.proven(lost);
        assert_eq!(
            ran(&on("2027-01-01"), &["floor", "held"]),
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
    assert_eq!(ran(&on("2027-01-01"), &["floor", "held"]), 0, "recorded");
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
    counted_in(&machine, &format!("atomos_{NEWER}+2-1.efi"));
    assert_eq!(ran(&context, &["trial"]), 0, "marked");
    assert_eq!(reason(&machine, Restart::Trial), None);
    // The new version's last try, the one before ranked below it.
    moved(
        Name::path(&linux(&format!("atomos_{RUNNING}.efi"))),
        Name::path(&linux(&format!("atomos_{RUNNING}+1.efi"))),
        Existing::Refused,
    )
    .expect("ranked");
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
    // Its fallback boot, its one try counted: the machine stays.
    moved(
        Name::path(&linux(&format!("atomos_{RUNNING}+1.efi"))),
        Name::path(&linux(&format!("atomos_{RUNNING}+0-1.efi"))),
        Existing::Refused,
    )
    .expect("counted");
    counted_in(&machine, &format!("atomos_{RUNNING}+0-1.efi"));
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
    .expect("ranked below");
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
    assert!(
        said.starts_with("<3>atomos-update: asked [\"upgrade\"]"),
        "{said}"
    );
    // The report, whose unit reads the machine's settings first: not there,
    // said, and failed.
    let (status, said) = started(program, &["report"]);
    assert_eq!(status, Some(1));
    assert!(
        said.starts_with("<3>atomos-update: reading /etc/atomos/update"),
        "{said}"
    );
    // For udev: nothing linked where the machine runs from no slot, and
    // nothing failed.
    let (status, said) = started(program, &["slot-of", "vda"]);
    assert_eq!(status, Some(0));
    assert!(said.starts_with("<6>atomos-update: "), "{said}");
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
