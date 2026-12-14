// SPDX-License-Identifier: Apache-2.0

//! The program, each of its parts as its unit starts it: on a machine in the
//! test's directory, the writer asking a fetcher behind a socket, which
//! fetches over HTTPS from a project's update address on the loopback --
//! the whole way, with what each part says and the status it exits with.
//! And the program itself, started as its units start it on a machine that
//! is no slot's: each says so, and exits as its unit expects.

mod common;

use std::ffi::OsString;
use std::io::{BufReader, Read as _};
use std::os::unix::net::UnixListener;
use std::process::Command;

use atomos_image::disk;
use atomos_testkit::timeout::Timeout;
use atomos_update::program::{Context, run_with};
use atomos_update::source::Handed;

use common::published::{Published, identity};
use common::{Machine, NEWER, RUNNING, Update, today};

/// The machine with its update address at `published`, and the context a
/// run on it has: an agent that trusts `identity`'s certificate alone.
fn context(machine: &Machine, published: &Published, identity: &str) -> Context {
    machine.write(
        atomos_update::settings::FILE,
        format!("project office\nmachine gw\nfrom {}\n", published.url()),
    );
    let agent = atomos_https::agent_trusting_only(
        ureq::Agent::config_builder()
            .https_only(true)
            .timeout_global(Some(Timeout::Answer.duration())),
        identity,
    )
    .expect("the certificate trusted");
    Context {
        root: machine.root().to_path_buf(),
        agent,
        today: today(),
        idle: Timeout::Answer.duration(),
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

/// The program's run with `arguments` in `context`.
fn ran(context: &Context, arguments: &[&str]) -> u8 {
    let arguments: Vec<OsString> = std::iter::once("atomos-update")
        .chain(arguments.iter().copied())
        .map(OsString::from)
        .collect();
    run_with(arguments, context, &mut &b""[..], &mut Vec::new())
}

/// The fetcher behind the machine's socket, as systemd starts it for each
/// connection: `fetch`, the connection its standard input and output.
fn fetcher_behind_the_socket(context: Context) -> std::thread::JoinHandle<()> {
    let socket = context.root.join(atomos_update::source::SOCKET);
    std::fs::create_dir_all(socket.parent().expect("its directory")).expect("made");
    // Bound by its path, as systemd binds it: the test's directory is under
    // the target's, whose path a socket's address holds.
    let listener = UnixListener::bind(&socket).expect("bound");
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else {
                return;
            };
            let mut input = BufReader::new(stream.try_clone().expect("its reading half"));
            let mut output = stream;
            run_with(
                ["atomos-update", "fetch"].map(OsString::from),
                &context,
                &mut input,
                &mut output,
            );
        }
    })
}

#[test]
fn the_writer_writes_what_the_fetcher_fetched_over_https_and_says_so() {
    let identity = identity();
    let machine = Machine::new(None);
    let update = Update::of(NEWER);
    for (name, bytes) in update.served(&machine.key) {
        machine.write(&format!("published/gw/{name}"), bytes);
    }
    let published = Published::start(&machine.path("published"), &identity);
    let context = context(&machine, &published, &identity);
    let _fetcher = fetcher_behind_the_socket(context.clone());
    // A UKI of a version no slot holds that the ESP will not let go of: said,
    // and left.
    machine.write("efi/EFI/Linux/atomos_20261001T0800Z.efi/kept", b"");
    assert_eq!(ran(&context, &["newer"]), 0, "a newer version");
    // A minimum ahead of the clock, said at the highest priority: a newer
    // version all the same, held to the version that runs alone.
    let in_force = atomos_image::floor::count(
        atomos_update::floor::day_of(RUNNING)
            .expect("a day")
            .number(),
    );
    machine.floor_count(atomos_image::floor::count(today().days_later(30).number()));
    assert_eq!(ran(&context, &["newer"]), 0, "ahead");
    machine.floor_count(in_force);
    // No manifest beside the UKI that runs, the minimum anchored: the
    // manifest taken away -- said at the highest priority, and a newer
    // version all the same, held to the minimum alone, as no version is
    // believed to run (review 3, major 2). At the minimum's first count --
    // a disk an older build laid -- said, and a newer version all the same,
    // held to the name it was started under and the minimum (decision
    // 0078).
    let kept = machine.path(&format!("efi/{}", disk::boot_manifest(RUNNING)));
    let manifest = std::fs::read(&kept).expect("kept");
    std::fs::remove_file(&kept).expect("taken away");
    assert_eq!(ran(&context, &["newer"]), 0, "anchored, unproven");
    machine.floor_count(1);
    assert_eq!(ran(&context, &["newer"]), 0, "unanchored, unproven");
    machine.floor_count(in_force);
    std::fs::write(&kept, manifest).expect("kept again");
    // Not while the version that runs is on trial.
    let running = machine.path(&format!("efi/EFI/Linux/atomos_{RUNNING}.efi"));
    let counted = machine.path(&format!("efi/EFI/Linux/atomos_{RUNNING}+2-1.efi"));
    std::fs::rename(&running, &counted).expect("counted");
    assert_eq!(ran(&context, &["newer"]), 1, "on trial");
    std::fs::rename(&counted, &running).expect("blessed");
    // Into the free slot alone.
    assert_eq!(ran(&context, &["write", "a"]), 1, "the running slot");
    assert_eq!(ran(&context, &["write", "c"]), 1, "no slot");
    // Asked for once a newer version, once with the minimum ahead, and
    // twice with the version that runs unproven, anchored or not.
    assert_eq!(published.fetched("gw/manifest"), 4);
    assert_eq!(ran(&context, &["write", "b"]), 0, "written");
    assert_eq!(published.fetched(&format!("gw/{NEWER}.root.raw")), 1);
    let (system, _) = machine.slot_b();
    assert_eq!(system[..update.system.len()], update.system[..]);
    // Written, and the version before started again over it: neither
    // written again nor the machine started again.
    assert_eq!(ran(&context, &["newer"]), 1, "passed over");
    // Its last step cut short by a power cut -- the version that runs not
    // ranked below -- finished at the next pass, nothing fetched again.
    let ranked = machine.path(&format!("efi/EFI/Linux/atomos_{RUNNING}+1.efi"));
    std::fs::rename(&ranked, &running).expect("the ranking undone");
    assert_eq!(ran(&context, &["newer"]), 0, "not ranked");
    assert_eq!(ran(&context, &["write", "b"]), 0, "ranked");
    assert!(ranked.is_file());
    assert_eq!(published.fetched(&format!("gw/{NEWER}.root.raw")), 1);
    // Started once, and the machine back on the version before: the same.
    let placed = machine.path(&format!("efi/EFI/Linux/atomos_{NEWER}+3-0.efi"));
    let tried = machine.path(&format!("efi/EFI/Linux/atomos_{NEWER}+2-1.efi"));
    std::fs::rename(&placed, &tried).expect("tried");
    assert_eq!(ran(&context, &["newer"]), 1, "gone back from");
    std::fs::rename(&tried, &placed).expect("untried");
    // Once it runs -- its system the one verified -- marked good, there is
    // nothing newer, and nothing to write.
    machine.write("etc/os-release", format!("IMAGE_VERSION={NEWER}\n"));
    machine.booted(&update.manifest.root_hash);
    std::fs::rename(
        machine.path(&format!("efi/EFI/Linux/atomos_{NEWER}+3-0.efi")),
        machine.path(&format!("efi/EFI/Linux/atomos_{NEWER}.efi")),
    )
    .expect("blessed");
    assert_eq!(ran(&context, &["newer"]), 1, "it runs");
    assert_eq!(ran(&context, &["write", "b"]), 1, "nothing to write");
    // A newer one that did not start is not tried again.
    machine.write("etc/os-release", format!("IMAGE_VERSION={RUNNING}\n"));
    machine.booted(&common::RUNNING_ROOT);
    machine.write(&format!("efi/EFI/Linux/atomos_{NEWER}+0-3.efi"), b"MZ");
    assert_eq!(ran(&context, &["newer"]), 1, "it did not start");
    // A manifest no administrator signed fails the unit.
    machine.write(
        "published/gw/manifest",
        update
            .manifest
            .signed(&atomos_vault::administrator::PrivateKey::generate().expect("a key"))
            .expect("signed"),
    );
    assert_eq!(ran(&context, &["newer"]), 255, "refused");
    // One past its day is said as a warning: nothing on the machine is
    // wrong, and the unit is not failed for it.
    let mut stale = update.manifest.clone();
    stale.expires = "2026-12-01".parse().expect("a day");
    machine.write(
        "published/gw/manifest",
        stale.signed(&machine.key).expect("signed"),
    );
    assert_eq!(ran(&context, &["newer"]), 1, "expired");
}

#[test]
fn an_address_out_of_reach_or_a_part_not_all_there_yet_is_tried_again() {
    let identity = identity();
    let machine = Machine::new(None);
    let update = Update::of(NEWER);
    let served = update.served(&machine.key);
    for (name, bytes) in &served {
        machine.write(&format!("published/gw/{name}"), bytes);
    }
    let published = Published::start(&machine.path("published"), &identity);
    let context = context(&machine, &published, &identity);
    let _fetcher = fetcher_behind_the_socket(context.clone());
    // The server's copy of the system not all there yet: as many bytes as
    // it has, handed over whole -- the slot cleared, the version not noted.
    let system = format!("{NEWER}.root.raw");
    machine.write(
        &format!("published/gw/{system}"),
        &served[&system][..served[&system].len() / 2],
    );
    assert_eq!(ran(&context, &["write", "b"]), 1, "not all there");
    let (written, _) = machine.slot_b();
    assert!(written.iter().all(|byte| *byte == 0), "the slot cleared");
    // No fault of the version's: it is newer still, tried at the next pass.
    assert_eq!(ran(&context, &["newer"]), 0, "not noted");
    // A part the server does not have: it answers with a line saying so,
    // which is no part, and its hash refuses it. Failed twice, the version
    // waits a day.
    std::fs::remove_file(machine.path(&format!("published/gw/{system}"))).expect("taken away");
    assert_eq!(ran(&context, &["write", "b"]), 1, "not there");
    assert_eq!(ran(&context, &["newer"]), 1, "waiting");
    assert_eq!(ran(&context, &["write", "b"]), 1, "waiting");
    machine.write(&format!("published/gw/{system}"), &served[&system]);
    let tomorrow = Context {
        today: today().days_later(1),
        ..context.clone()
    };
    assert_eq!(ran(&tomorrow, &["newer"]), 0, "tried again");
    assert_eq!(ran(&tomorrow, &["write", "b"]), 0, "written");
    // An address out of reach: a warning, and the unit not failed.
    let gone = published.url();
    drop(published);
    machine.write(
        atomos_update::settings::FILE,
        format!("project office\nmachine gw\nfrom {gone}\n"),
    );
    assert_eq!(ran(&context, &["newer"]), 1, "out of reach");
}

#[test]
fn the_fetcher_fetches_what_it_is_asked_for_and_nothing_else() {
    let identity = identity();
    let machine = Machine::new(None);
    machine.write("published/gw/manifest", b"atomos-update 1\n");
    let published = Published::start(&machine.path("published"), &identity);
    let context = context(&machine, &published, &identity);
    // What it hands on, as the writer reads it: the file, or what reading
    // said of a file not handed over whole.
    let fetch = |asked: &[u8]| {
        let mut output = Vec::new();
        let status = run_with(
            ["atomos-update", "fetch"].map(OsString::from),
            &context,
            &mut &asked[..],
            &mut output,
        );
        let mut read = Vec::new();
        let read = Handed::from(&output[..])
            .read_to_end(&mut read)
            .map(|_| read)
            .map_err(|error| error.kind());
        (status, read)
    };
    let cut = Err(std::io::ErrorKind::UnexpectedEof);
    assert_eq!(fetch(b"manifest\n"), (0, Ok(b"atomos-update 1\n".to_vec())));
    assert_eq!(fetch(b"../../etc/shadow\n"), (1, cut));
    // A part the server does not have: OpenSSL's server answers with a line
    // saying so, which is handed on as it is -- no part, which the writer
    // holds to the manifest's hash. A server's 404 is the fetcher's own
    // test's (`fetch::tests`).
    let (status, handed) = fetch(format!("{NEWER}.efi\n").as_bytes());
    assert_eq!(status, 0);
    let handed = String::from_utf8(handed.expect("handed whole")).expect("text");
    assert!(handed.starts_with("Error opening"), "{handed}");
    machine.write(atomos_update::settings::FILE, "colour blue\n");
    assert_eq!(fetch(b"manifest\n").0, 1);
}

/// A standard output that takes nothing: udev's, gone.
struct Closed;

impl std::io::Write for Closed {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        Err(std::io::ErrorKind::BrokenPipe.into())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[test]
fn a_run_asked_for_nothing_it_does_or_on_no_slot_says_so() {
    let machine = Machine::new(None);
    let context = Context {
        root: machine.root().to_path_buf(),
        agent: atomos_update::fetch::agent(),
        today: today(),
        idle: Timeout::Answer.duration(),
    };
    assert_eq!(ran(&context, &["upgrade"]), 2);
    assert_eq!(ran(&context, &[]), 2);
    assert_eq!(ran(&context, &["write"]), 2, "no slot named");
    // No fetcher behind the socket: the writer asks nobody, says so as a
    // warning, and is tried again at the timer's next pass -- the unit not
    // failed for an address that cannot be reached.
    assert_eq!(ran(&context, &["newer"]), 1);
    assert_eq!(ran(&context, &["write", "b"]), 1);
    // Systemd starts the free slot's writer alone: B, as the machine runs
    // from A.
    assert_eq!(ran(&context, &["free", "b"]), 0);
    assert_eq!(ran(&context, &["free", "a"]), 1, "the slot that runs");
    assert_eq!(ran(&context, &["free", "c"]), 1, "no slot");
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
    // A machine that runs from no slot: no slot is free, and nothing
    // linked.
    std::fs::remove_dir_all(machine.path("sys/class/block/dm-0")).expect("removed");
    assert_eq!(ran(&context, &["free", "b"]), 255);
    assert_eq!(answered(&context, &["slot-of", "vda2"]), (0, String::new()));
}

#[test]
fn the_minimum_is_held_to_the_version_that_runs_and_raised_to_its_day() {
    // Decision 0078: the units read the TPM's counter with tpm2-tools; the
    // program holds what they read to the version that runs, and says the
    // count it is raised to once that version is marked good.
    let machine = Machine::new(None);
    let context = Context {
        root: machine.root().to_path_buf(),
        agent: atomos_update::fetch::agent(),
        today: today(),
        idle: Timeout::Answer.duration(),
    };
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
    // or an older UKI put on the ESP: not held, whether chrony set the
    // clock or not, and raised to none past its own.
    machine.floor_count(at + 1);
    for set in [true, false] {
        machine.clock_set(set);
        assert_eq!(ran(&context, &["floor", "held"]), 1, "set: {set}");
    }
    assert_eq!(
        answered(&context, &["floor", "raise"]),
        (0, format!("{}\n", at + 1))
    );
    // After tomorrow, 2026-12-14: ahead of a clock chrony set -- held, never
    // a trial failed for it, and raised to nothing, the raise's unit failed.
    // By a clock nobody set, which may be the firmware's set back: below.
    let ahead = atomos_image::floor::count(today().days_later(2).number());
    machine.floor_count(ahead);
    assert_eq!(ran(&context, &["floor", "held"]), 1);
    machine.clock_set(true);
    assert_eq!(ran(&context, &["floor", "held"]), 0);
    assert_eq!(answered(&context, &["floor", "raise"]), (1, String::new()));
    machine.floor_count(at);
    // The version that runs as the manifest beside its UKI proves it
    // (decision 0078). Started under the name of another version, its own
    // manifest renamed with it -- an older UKI renamed newer -- neither held
    // nor raised; with none there and the minimum anchored -- a proven
    // version raised it, and the manifest was taken away -- the same,
    // counted or not; with none there and the minimum at its first count
    // -- a disk an older build laid -- its name held to the minimum, said,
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
    std::fs::rename(
        machine.path(&format!("efi/{}", disk::boot_image(renamed))),
        machine.path(&format!("efi/EFI/Linux/atomos_{renamed}+2-1.efi")),
    )
    .expect("counted");
    assert_eq!(ran(&context, &["floor", "held"]), 0, "on trial, unanchored");
    machine.floor_count(at);
    assert_eq!(ran(&context, &["floor", "held"]), 1, "on trial, anchored");
    // Proven, counted -- the file systemd-boot counts the boot in is the
    // one held to the manifest: held and raised.
    runs_as(&machine, renamed, Some(renamed));
    std::fs::rename(
        machine.path(&format!("efi/{}", disk::boot_image(renamed))),
        machine.path(&format!("efi/EFI/Linux/atomos_{renamed}+2-1.efi")),
    )
    .expect("counted");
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
    machine.proven_by(&common::running_manifest());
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
    assert_eq!(run_with(arguments, &context, &mut &b""[..], &mut Closed), 1);
}

#[test]
fn while_the_minimum_is_ahead_the_last_version_proven_and_marked_good_holds_in_its_place() {
    // Review 3, minor 6: the raise records the version marked good,
    // whatever the counter does; while the minimum is after tomorrow by a
    // clock chrony set, the check holds the version that runs to it.
    let machine = Machine::new(None);
    let context = Context {
        root: machine.root().to_path_buf(),
        agent: atomos_update::fetch::agent(),
        today: today(),
        idle: Timeout::Answer.duration(),
    };
    let at = atomos_image::floor::count(
        atomos_update::floor::day_of(RUNNING)
            .expect("a day")
            .number(),
    );
    assert_eq!(
        answered(&context, &["floor", "raise"]),
        (0, format!("{at}\n"))
    );
    machine.floor_count(atomos_image::floor::count(today().days_later(2).number()));
    machine.clock_set(true);
    assert_eq!(ran(&context, &["floor", "held"]), 0);
    // In the minimum's place while it is ahead: the last version proven and
    // marked good, as the raise recorded it -- a version of an earlier day
    // fails the check (review 3, minor 6), and so does a record that does
    // not read, closed, until a version marked good records itself again,
    // which it does whatever the counter does.
    let proven = machine.path(&format!(
        "{}/{}",
        atomos_image::floor::STATE.trim_start_matches('/'),
        atomos_image::floor::PROVEN
    ));
    assert_eq!(
        std::fs::read_to_string(&proven).expect("recorded"),
        format!("{RUNNING}\n")
    );
    std::fs::write(&proven, "20261205T0000Z\n").expect("a later one recorded");
    assert_eq!(
        ran(&context, &["floor", "held"]),
        1,
        "below the last proven"
    );
    assert_eq!(answered(&context, &["floor", "raise"]), (1, String::new()));
    assert_eq!(
        std::fs::read_to_string(&proven).expect("recorded"),
        "20261205T0000Z\n",
        "never recorded lower"
    );
    for garbled in ["", "20261205T0000Z", "../20261205T0000Z\n", "TODAY\n"] {
        std::fs::write(&proven, garbled).expect("garbled");
        assert_eq!(ran(&context, &["floor", "held"]), 1, "{garbled:?}");
    }
    assert_eq!(answered(&context, &["floor", "raise"]), (1, String::new()));
    assert_eq!(
        std::fs::read_to_string(&proven).expect("recorded"),
        format!("{RUNNING}\n")
    );
    assert_eq!(ran(&context, &["floor", "held"]), 0);
    // A record that does not read, and one that cannot be written: the
    // check closed, the raise said and carried on.
    std::fs::remove_file(&proven).expect("taken away");
    std::fs::create_dir(&proven).expect("a directory in its place");
    assert_eq!(ran(&context, &["floor", "held"]), 1, "unread");
    assert_eq!(answered(&context, &["floor", "raise"]), (1, String::new()));
    std::fs::remove_dir(&proven).expect("taken away");
}

#[test]
fn the_machine_is_started_again_on_trial_only_where_a_version_keeps_a_try() {
    let identity = identity();
    let machine = Machine::new(None);
    // Nothing fetched: an address served, and never asked.
    machine.write("published/gw/manifest", b"");
    let published = Published::start(&machine.path("published"), &identity);
    let context = context(&machine, &published, &identity);
    let variable = format!(
        "{}/{}",
        atomos_update::machine::EFIVARS,
        atomos_init::slot::LOADER_BOOT_COUNT_PATH
    );
    let counted_in = |name: &str| {
        let mut bytes = vec![7, 0, 0, 0];
        for unit in format!("\\EFI\\Linux\\{name}").encode_utf16().chain([0]) {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        machine.write(&variable, bytes);
    };
    let linux = |name: &str| machine.path(&format!("efi/EFI/Linux/{name}"));
    // Not counted, or marked since.
    assert_eq!(ran(&context, &["trial"]), 1, "not counted");
    counted_in(&format!("atomos_{NEWER}+2-1.efi"));
    assert_eq!(ran(&context, &["trial"]), 1, "marked");
    // The new version's last try, the one before ranked below it.
    std::fs::rename(
        linux(&format!("atomos_{RUNNING}.efi")),
        linux(&format!("atomos_{RUNNING}+1.efi")),
    )
    .expect("ranked");
    machine.write(&format!("efi/EFI/Linux/atomos_{NEWER}+0-3.efi"), b"MZ");
    counted_in(&format!("atomos_{NEWER}+0-3.efi"));
    assert_eq!(ran(&context, &["trial"]), 0, "the version before next");
    // Its fallback boot, its one try counted: the machine stays.
    std::fs::rename(
        linux(&format!("atomos_{RUNNING}+1.efi")),
        linux(&format!("atomos_{RUNNING}+0-1.efi")),
    )
    .expect("counted");
    counted_in(&format!("atomos_{RUNNING}+0-1.efi"));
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
    assert_eq!(unlisted, 255, "unlisted");
    std::fs::remove_file(machine.path(&variable)).expect("taken away");
    std::fs::create_dir_all(machine.path(&variable)).expect("a directory in its place");
    assert_eq!(ran(&context, &["trial"]), 255, "unread");
}

/// The program, started with `arguments` as `name`: its status and what it
/// said on standard error.
fn started(name: &std::path::Path, arguments: &[&str]) -> (Option<i32>, String) {
    let output = Command::new(name)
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
    let (status, said) = started(program, &["newer"]);
    assert_eq!(status, Some(255));
    assert!(
        said.starts_with("<3>atomos-update: reading /etc/atomos/update"),
        "{said}"
    );
    assert_eq!(started(program, &["write", "b"]).0, Some(1));
    assert_eq!(started(program, &["free", "b"]).0, Some(255));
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
        let mut manifest = common::running_manifest();
        signed.clone_into(&mut manifest.version);
        let at = machine.path(&format!("efi/{}", disk::boot_manifest(version)));
        machine.proven_by(&manifest);
        if signed != version {
            std::fs::rename(
                machine.path(&format!("efi/{}", disk::boot_manifest(signed))),
                at,
            )
            .expect("renamed with it");
        }
    }
}
