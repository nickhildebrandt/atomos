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
use atomos_syscall_process::replacement::{Existing, Name, moved};
use atomos_testkit::timeout::Timeout;
use atomos_update::program::{Context, run_with};

use common::{Closed, Left, Machine, NEWER, RUNNING, running_manifest, today};

/// The context a run on `machine` has.
fn context(machine: &Machine) -> Context {
    Context {
        root: machine.root().to_path_buf(),
        today: today(),
        idle: Timeout::Answer.duration(),
        credentials: None,
        clocks: common::clocks(false),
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
    let status = run_with(arguments, context, &mut output);
    (status, String::from_utf8(output).expect("text"))
}

/// The program's run with `arguments` in `context`.
fn ran(context: &Context, arguments: &[&str]) -> u8 {
    let arguments: Vec<OsString> = std::iter::once("atomos-update")
        .chain(arguments.iter().copied())
        .map(OsString::from)
        .collect();
    run_with(arguments, context, &mut Vec::new())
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
fn the_hardware_is_read_where_it_is_seen_recorded_and_held_to_what_runs() {
    let machine = Machine::new(None);
    let context = context(&machine);
    // Two gibibytes, and everything else the version that runs needs: held,
    // and recorded -- the processor's capabilities as CPUID answers here.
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
        [atomos_hardware::inventory::Disk {
            name: "vda".to_owned(),
            bytes: 32 << 30,
            identity: "vda".to_owned(),
            nvme: false,
        }]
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
    // Half a gibibyte, short of what the version that runs needs: a
    // reader's fault or a changed machine, the unit failed -- and recorded
    // all the same, for the writer.
    for block in 4..16 {
        std::fs::remove_dir_all(machine.path(&format!("sys/devices/system/memory/memory{block}")))
            .expect("taken away");
    }
    assert_eq!(ran(&context, &["hardware"]), 1, "contradicted");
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
    // A version nobody proves is compared to nothing.
    kernel_of(&machine, 16, 1);
    let proof = machine.path(&format!("efi/{}", disk::boot_manifest(common::RUNNING)));
    let kept = std::fs::read(&proof).expect("the proof");
    std::fs::remove_file(&proof).expect("taken away");
    assert_eq!(ran(&context, &["hardware"]), 0, "nothing to compare");
    std::fs::write(&proof, kept).expect("put back");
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
    // The machine's own facts unread: nothing compared, the unit failed.
    std::fs::create_dir_all(&directory).expect("made again");
    std::fs::remove_file(machine.path(atomos_update::settings::FILE)).expect("taken away");
    assert_eq!(ran(&context, &["hardware"]), 1, "no settings");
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
    assert_eq!(run_with(arguments, &context, &mut Closed), 0);
    // A machine that runs from no slot: nothing linked.
    std::fs::remove_dir_all(machine.path("sys/class/block/dm-0")).expect("removed");
    assert_eq!(answered(&context, &["slot-of", "vda2"]), (0, String::new()));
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
    assert_eq!(answered(&context, &["floor", "held"]), (0, String::new()));
    assert_eq!(
        answered(&context, &["floor", "raise"]),
        (0, format!("{at}\n"))
    );
    // Counted once, as the TPM leaves a counter first defined: raised to
    // the day that runs.
    machine.floor_count(1);
    assert_eq!(ran(&context, &["floor", "held"]), 0);
    assert_eq!(
        answered(&context, &["floor", "raise"]),
        (0, format!("{at}\n"))
    );
    // A day ahead of the version that runs -- started from the boot menu,
    // or an older UKI put on the ESP: not held, whether the clock's keeper set the
    // clock or not, and raised to none past its own.
    machine.floor_count(at + 1);
    for set in [true, false] {
        assert_eq!(
            ran(&clocked(&context, set), &["floor", "held"]),
            1,
            "set: {set}"
        );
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
    assert_eq!(ran(&context, &["floor", "held"]), 1);
    // Clocks that would not read: the clock taken as not set, said.
    let unread = Context {
        clocks: || Err(atomos_syscall_process::Errno::INVAL),
        ..context.clone()
    };
    assert_eq!(ran(&unread, &["floor", "held"]), 1, "unread clocks");
    let context = clocked(&context, true);
    assert_eq!(ran(&context, &["floor", "held"]), 0);
    assert_eq!(answered(&context, &["floor", "raise"]), (1, String::new()));
    machine.floor_count(at);
    // The version that runs as the manifest beside its UKI proves it
    // (decision 0078). Started under the name of another version, its own
    // manifest renamed with it -- an older UKI renamed newer -- neither held
    // nor raised; with none there and the minimum anchored -- a proven
    // version raised it, and the manifest was taken away -- the same,
    // counted or not; with none there and the minimum at its first count
    // -- the manifest taken away before the first boot was marked good --
    // its name held to the minimum, said,
    // counted or not, and raised to the count it has.
    let renamed = "20261212T0000Z";
    runs_as(&machine, renamed, Some(RUNNING));
    assert_eq!(ran(&context, &["floor", "held"]), 1);
    assert_eq!(answered(&context, &["floor", "raise"]), (1, String::new()));
    runs_as(&machine, renamed, None);
    assert_eq!(ran(&context, &["floor", "held"]), 1, "anchored, unproven");
    assert_eq!(answered(&context, &["floor", "raise"]), (1, String::new()));
    machine.floor_count(1);
    assert_eq!(ran(&context, &["floor", "held"]), 0, "unanchored, unproven");
    assert_eq!(
        answered(&context, &["floor", "raise"]),
        (0, "1\n".to_owned())
    );
    // The UKI that runs renamed as systemd-boot counts a boot in it.
    let counted = |existing| {
        moved(
            Name::path(&machine.path(&format!("efi/{}", disk::boot_image(renamed)))),
            Name::path(&machine.path(&format!("efi/EFI/Linux/atomos_{renamed}+2-1.efi"))),
            existing,
        )
        .expect("counted");
    };
    counted(Existing::Refused);
    assert_eq!(ran(&context, &["floor", "held"]), 0, "on trial, unanchored");
    machine.floor_count(at);
    assert_eq!(ran(&context, &["floor", "held"]), 1, "on trial, anchored");
    // Proven, counted -- the file systemd-boot counts the boot in is the
    // one held to the manifest: held and raised.
    runs_as(&machine, renamed, Some(renamed));
    // Over the UKI counted above, which the one laid again replaces.
    counted(Existing::Replaced);
    machine.counted_in(Some(&format!("atomos_{renamed}+2-1.efi")));
    assert_eq!(ran(&context, &["floor", "held"]), 0);
    assert_eq!(
        answered(&context, &["floor", "raise"]),
        (0, format!("{}\n", at + 11))
    );
    machine.counted_in(None);
    // A version from after tomorrow is not raised to, though its manifest
    // proves it; one of no day has no manifest that reads.
    let ahead = "20261215T0000Z";
    runs_as(&machine, ahead, Some(ahead));
    assert_eq!(answered(&context, &["floor", "raise"]), (1, String::new()));
    machine.write("etc/os-release", "IMAGE_VERSION=TODAY\n");
    machine.write(
        &format!("efi/{}", disk::boot_manifest("TODAY")),
        b"atomos-update 1\n",
    );
    assert_eq!(answered(&context, &["floor", "raise"]), (1, String::new()));
    assert_eq!(ran(&context, &["floor", "held"]), 1);
    machine.proven_by(&running_manifest(&machine.key));
    machine.write("etc/os-release", format!("IMAGE_VERSION={RUNNING}\n"));
    // The TPM refused the unit that reads it: neither, the cause named.
    let directory = atomos_image::floor::DIRECTORY.trim_start_matches('/');
    let failed = format!("{directory}/{}", atomos_image::floor::FAILED);
    machine.write(&failed, "reached\nERROR: Could not load tcti\n");
    assert_eq!(ran(&context, &["floor", "held"]), 1);
    assert_eq!(answered(&context, &["floor", "raise"]), (1, String::new()));
    std::fs::remove_file(machine.path(&failed)).expect("removed");
    // Nothing read of the TPM: neither.
    std::fs::remove_dir_all(machine.path(directory)).expect("removed");
    assert_eq!(ran(&context, &["floor", "held"]), 1);
    assert_eq!(answered(&context, &["floor", "raise"]), (1, String::new()));
    assert_eq!(ran(&context, &["floor", "lower"]), 2);
    // Where the unit went away before it read the answer.
    machine.floor(1);
    let arguments = ["atomos-update", "floor", "raise"].map(OsString::from);
    assert_eq!(run_with(arguments, &context, &mut Closed), 1);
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
    assert_eq!(ran(&context, &["floor", "held"]), 1, "below, in force");
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(!next.exists(), "never recorded lower");
    // A record not read, the minimum in force: held to the minimum alone
    // on this start, and said so.
    machine.proven(Left::Failed);
    assert_eq!(ran(&context, &["floor", "held"]), 0, "unread, in force");
    // The minimum ahead of the clock: held to the record in its place.
    machine.proven(Left::Record(at + 3));
    machine.floor_count(atomos_image::floor::count(today().days_later(2).number()));
    let context = clocked(&context, true);
    assert_eq!(ran(&context, &["floor", "held"]), 1, "below, ahead");
    machine.proven(Left::Record(at));
    assert_eq!(ran(&context, &["floor", "held"]), 0);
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
    // A version that nothing proves is recorded never.
    std::fs::remove_file(machine.path(&format!(
        "efi/{}",
        atomos_image::disk::boot_manifest(RUNNING)
    )))
    .expect("the manifest taken away");
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(!next.exists(), "an unproven version recorded");
    // Nothing read of the TPM, the version not known to be proven: said,
    // and nothing recorded.
    std::fs::remove_dir_all(machine.path(directory)).expect("removed");
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(!next.exists(), "recorded unread");
}

#[test]
fn with_the_minimum_ahead_and_no_record_only_an_update_still_taken_passes_and_records_itself() {
    // Decision 0094, the review of 2026-12-16 (finding 2): a record taken
    // away, written under another Secure Boot state or not read locks no
    // update out while the minimum is ahead, and holds a rollback closed.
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
    machine.floor_count(atomos_image::floor::count(today().days_later(2).number()));
    let context = clocked(&context, true);
    // With no record, the version that runs passes while the minimum is
    // ahead where an update an administrator signed for this machine, and
    // still taken, proves it (finding 2): the running version's is one,
    // taken to 2026-12-31. A record of none is no record either.
    for lost in [
        Left::Absent,
        Left::Unwritten,
        Left::Record(0),
        Left::Unbound,
        Left::Failed,
        Left::Nothing,
    ] {
        machine.proven(lost);
        assert_eq!(ran(&context, &["floor", "held"]), 0, "{lost:?}");
    }
    // Defined and never written, as by hand: none, written by the raise.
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
    // Past its day, or proven by a build's proof alone: held closed.
    let past = Context {
        today: "2027-01-01".parse().expect("a day"),
        ..context.clone()
    };
    machine.floor_count(atomos_image::floor::count(
        "2027-01-03"
            .parse::<atomos_vault::administrator::Day>()
            .expect("a day")
            .number(),
    ));
    for lost in [
        Left::Absent,
        Left::Unwritten,
        Left::Record(0),
        Left::Unbound,
        Left::Failed,
    ] {
        machine.proven(lost);
        assert_eq!(ran(&past, &["floor", "held"]), 1, "{lost:?} past its day");
    }
    // The proof of a build of an earlier day: held closed, and a record of
    // none -- what the first start of an older version, after the counter
    // and the record were taken away and another counter pumped ahead,
    // finds -- is no record that lets it pass.
    let mut proof = running_manifest(&machine.key);
    proof.purpose = atomos_update::manifest::Purpose::Proof;
    machine.proven_by(&proof);
    for lost in [Left::Absent, Left::Record(0)] {
        machine.proven(lost);
        assert_eq!(ran(&context, &["floor", "held"]), 1, "a build's proof");
    }
    the_proof_of_a_build_on_its_day_records_the_version_installed(&machine, &context);
    machine.proven_by(&running_manifest(&machine.key));
    machine.floor_count(atomos_image::floor::count(today().days_later(2).number()));
    // Taken away: raised once marked good, defined anew by the commands.
    machine.proven(Left::Absent);
    assert_eq!(ran(&context, &["floor", "record"]), 0);
    assert!(next.exists() && !replace.exists());
    written_by_the_commands();
    assert_eq!(ran(&context, &["floor", "held"]), 0);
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
    // The version that runs not read -- the minimum's unit left no count:
    // said, and the raise goes on.
    std::fs::remove_file(machine.path(&format!("{directory}/{}", atomos_image::floor::COUNT)))
        .expect("the count the floor's unit left");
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

/// The rest of the test before, on `machine` judged as `context` says:
/// the proof of the build of the version that runs, as an installation lays
/// it beside its UKI -- signed the day after the version was built, a build
/// spanning midnight -- admits it with no record and the minimum ahead on
/// that day alone, as the first start of a machine installed that day is
/// (decision 0094); the record is then raised to its day. The day after,
/// held closed.
fn the_proof_of_a_build_on_its_day_records_the_version_installed(
    machine: &Machine,
    context: &Context,
) {
    use atomos_image::floor::DIRECTORY;
    use atomos_image::floor::proven::{NEXT, written};
    let day = |day: &str| -> atomos_vault::administrator::Day { day.parse().expect("a day") };
    let mut proof = running_manifest(&machine.key);
    proof.purpose = atomos_update::manifest::Purpose::Proof;
    proof.expires = day("2026-12-02");
    machine.proven_by(&proof);
    machine.floor_count(atomos_image::floor::count(day("2026-12-05").number()));
    let installed = Context {
        today: day("2026-12-02"),
        ..context.clone()
    };
    let next = machine.path(&format!("{}/{NEXT}", DIRECTORY.trim_start_matches('/')));
    for lost in [Left::Absent, Left::Record(0), Left::Unbound] {
        machine.proven(lost);
        assert_eq!(ran(&installed, &["floor", "held"]), 0, "{lost:?} installed");
    }
    machine.proven(Left::Absent);
    assert_eq!(ran(&installed, &["floor", "record"]), 0);
    let at = atomos_update::floor::day_of(RUNNING).expect("a day");
    assert_eq!(
        std::fs::read(&next).expect("left"),
        written(atomos_image::floor::count(at.number()))
    );
    std::fs::remove_file(&next).expect("taken");
    let after = Context {
        today: day("2026-12-03"),
        ..context.clone()
    };
    assert_eq!(ran(&after, &["floor", "held"]), 1, "the day after");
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

/// `machine` running `version`: so named by `atomos-init`, its UKI the one
/// that runs copied under its name -- and beside it the manifest of
/// `signed` for that UKI, where one is given, or none (decision 0078).
fn runs_as(machine: &Machine, version: &str, signed: Option<&str>) {
    machine.write("etc/os-release", format!("IMAGE_VERSION={version}\n"));
    let _ = std::fs::remove_file(machine.path(&format!("efi/{}", disk::boot_manifest(version))));
    machine.write(
        &format!("efi/{}", disk::boot_image(version)),
        common::running_uki(),
    );
    if let Some(signed) = signed {
        let mut manifest = running_manifest(&machine.key);
        signed.clone_into(&mut manifest.version);
        let at = machine.path(&format!("efi/{}", disk::boot_manifest(version)));
        machine.proven_by(&manifest);
        if signed != version {
            moved(
                Name::path(&machine.path(&format!("efi/{}", disk::boot_manifest(signed)))),
                Name::path(&at),
                Existing::Refused,
            )
            .expect("renamed with it");
        }
    }
}
