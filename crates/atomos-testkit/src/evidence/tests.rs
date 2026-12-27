// SPDX-License-Identifier: Apache-2.0

//! A test's record held to what it is for (roadmap M0.268): complete,
//! its phases adding up to its time, the phase made slower the one that
//! grew, held to its bounds, and with no secret in it.

use std::fmt::Write as _;
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime};

use atomos_test_record::qemu::KEPT_BREAKERS;

use super::{
    Activity, BREAKERS, Bounds, DAEMON_LOG, KEPT_DAEMON, RUN_CONSOLE, Recording, State,
    TYPED_SECRET, Unkept, Watched, begin, begin_for, begin_in, begin_timed, cased, end,
    export_entries, heard, journal_masked, phase, placed, program, reset, shutting_down, spoken_in,
    started, swept, told, waiting,
};
use crate::contention::{Beside, Contention, Pressure};
use crate::run::Run;
use crate::timeout::Timeout;

/// The events of the timeline at `path`, read as the format's readers
/// read a file whose closing bracket was left off.
fn events(path: &Path) -> Vec<atomos_json::Value> {
    let text = std::fs::read_to_string(path).expect("the timeline");
    let read: atomos_json::Value =
        atomos_json::from_str(&format!("{text}\n]")).expect("a JSON array once closed");
    read.as_array().expect("an array").clone()
}

/// The complete events of `test`'s own track in `events`, in order.
fn own(events: &[atomos_json::Value], test: &str) -> Vec<atomos_json::Value> {
    let track = events
        .iter()
        .find(|event| event["ph"] == "M" && event["args"]["name"] == test)
        .map(|event| event["tid"].clone())
        .expect("the test's track, named after it");
    events
        .iter()
        .filter(|event| event["ph"] == "X" && event["tid"] == track)
        .cloned()
        .collect()
}

/// A number of an event.
fn number(event: &atomos_json::Value, field: &str) -> u64 {
    event[field].as_u64().expect("whole microseconds")
}

/// What the gzip file at `path` holds.
fn unpacked(path: &Path) -> String {
    let mut text = String::new();
    flate2::read::GzDecoder::new(std::fs::File::open(path).expect("kept"))
        .read_to_string(&mut text)
        .expect("gzip");
    text
}

/// A workspace and a record beside it, in a directory of the test's
/// own.
fn places() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let workspace = directory.path().join("workspace");
    std::fs::create_dir(&workspace).expect("made");
    let record = directory.path().join("record");
    (directory, workspace, record)
}

/// The functions of the source `source` that fetch the parts before
/// they take their workspace, by name.
fn fetched_first(source: &str) -> Vec<String> {
    let (mut named, mut taken, mut found) = (String::new(), false, Vec::new());
    for line in source.lines() {
        if let Some(rest) = line.trim_start().strip_prefix("fn ") {
            named = rest.split('(').next().unwrap_or(rest).to_owned();
            taken = false;
        }
        if line.contains("Parts::fetched()") && !taken && !found.contains(&named) {
            found.push(named.clone());
        }
        taken |= line.contains("workspace()");
    }
    found
}

#[test]
fn every_qemu_test_takes_its_workspace_before_it_fetches_its_parts() {
    // Technique: a standard held as a check over the sources (the
    // review of M0.268, finding 2). Oracle: the rule -- what a test
    // does before it takes its workspace is in no record, so the
    // fetch comes after; a function that fetches first is named.
    assert_eq!(
        fetched_first(
            "fn a() {\n    let at = workspace();\n    Parts::fetched();\n}\n\
                 fn b() {\n    Parts::fetched();\n    Parts::fetched();\n    let at = workspace();\n}\n\
                 fn c() {\n    Parts::fetched();\n}\n"
        ),
        ["b", "c"]
    );
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut files: Vec<_> = std::fs::read_dir(root.join("qemu"))
        .expect("the tests listed")
        .map(|entry| entry.expect("an entry").path())
        .chain([root.join("qemu.rs")])
        .filter(|path| path.extension().is_some_and(|extension| extension == "rs"))
        .collect();
    files.sort();
    let mut fetching = 0;
    for file in &files {
        let source = std::fs::read_to_string(file).expect("the tests read");
        fetching += usize::from(source.contains("Parts::fetched()"));
        assert_eq!(
            fetched_first(&source),
            Vec::<String>::new(),
            "{}",
            file.display()
        );
    }
    assert!(
        fetching >= 4,
        "the QEMU tests fetch parts in {fetching} files"
    );
}

std::thread_local! {
    /// The time a test's own clock says: when the thread first asked,
    /// and moved on only by [`later`].
    static NOW: std::cell::Cell<Instant> = std::cell::Cell::new(Instant::now());
}

/// A test's own clock.
fn held() -> Instant {
    NOW.with(std::cell::Cell::get)
}

/// The test's own clock moved on by `milliseconds`.
fn later(milliseconds: u64) {
    NOW.with(|now| now.set(now.get() + Duration::from_millis(milliseconds)));
}

/// The spans of `test`'s track in `read` but its whole, each with its
/// phase, its name and how long it took, the test's own work left out
/// -- after holding that they follow one another from the whole's
/// start without a gap or an overlap and add up to the whole, to the
/// microsecond.
fn following(read: &[atomos_json::Value], test: &str) -> Vec<(String, String, u64)> {
    let spans = own(read, test);
    let (whole, parts): (Vec<_>, Vec<_>) = spans.iter().partition(|event| event["cat"] == "route");
    assert_eq!(whole.len(), 1, "{read:?}");
    let mut after = number(whole[0], "ts");
    for part in &parts {
        assert_eq!(
            number(part, "ts"),
            after,
            "each span where the one before ended: {read:?}"
        );
        after += number(part, "dur");
    }
    assert_eq!(
        after - number(whole[0], "ts"),
        number(whole[0], "dur"),
        "the phases add up to the test's time"
    );
    parts
        .iter()
        .map(|event| {
            (
                event["cat"].as_str().expect("a phase").to_owned(),
                event["name"].as_str().expect("a name").to_owned(),
                number(event, "dur"),
            )
        })
        .filter(|(phase, _, _)| phase != "other")
        .collect()
}

/// `line` added to the console at `serial`, and what it says now heard.
fn says(serial: &Path, line: &str) {
    let mut said = std::fs::read_to_string(serial).unwrap_or_default();
    said.push_str(line);
    std::fs::write(serial, &said).expect("written");
    heard(serial);
}

#[test]
fn a_recorded_test_s_phases_follow_one_another_and_add_up_to_its_time() {
    // Technique: state transition, through every phase the harness
    // marks and every change a console says, timed by the test's own
    // clock (review finding 5: no bet on how a loaded machine
    // schedules). Oracle: the record's invariant -- the test's track
    // holds spans that follow one another without a gap or an overlap,
    // each as long as the clock moved inside it, and adding up to the
    // test whole's, to the microsecond -- and the Trace Event Format's
    // complete events.
    let (_directory, workspace, record) = places();
    let test = "evidence::a_recorded_test";
    begin_timed(
        test,
        &workspace,
        &record,
        (Bounds::KEPT, held, Contention::now),
    )
    .expect("begun");
    later(1);
    {
        let _built = phase(Activity::Build, "1 atomos build");
        later(30);
    }
    {
        let _laid = phase(Activity::Install, "the disk laid out");
        let _inner = phase(Activity::Program, "2 qemu-img");
        later(5);
    }
    later(2);
    let serial = workspace.join("serial.log");
    std::fs::write(&serial, "").expect("an empty console");
    // Its daemon's line beside it, what the record's claims are read from.
    std::fs::write(
        workspace.join(DAEMON_LOG),
        records(&["TESTD ok vault:opened_by/tpm [vault:1]"]),
    )
    .expect("written");
    {
        let _starting = started(&serial, &workspace);
        later(3);
    }
    let waited = waiting(&serial);
    later(4);
    says(&serial, "EFI stub: loaded\nTESTD round 1 st");
    later(6);
    says(&serial, "arts\nTESTD ok vault:opened_by/tpm [vault:1]\n");
    later(7);
    says(&serial, "reboot: Restarting system\nTESTD summary 1 ok\n");
    later(8);
    drop(waited);
    {
        let _asked = waiting(&serial);
        later(9);
    }
    {
        let _told = told(&serial, "ask");
        later(2);
    }
    reset(&serial);
    {
        let _again = waiting(&serial);
        later(11);
    }
    {
        let _down = shutting_down(&serial);
        later(12);
        says(&serial, "reboot: Power down\n");
    }
    later(1);
    end(true).expect("kept");

    let read = events(&record.join("timeline.json"));
    let whole = own(&read, test)
        .into_iter()
        .find(|event| event["cat"] == "route")
        .expect("the test whole");
    assert_eq!(whole["name"], test);
    assert_eq!(whole["args"]["outcome"], "ran");
    assert_eq!(number(&whole, "dur"), 101_000, "the clock moved 101 ms");
    let named = following(&read, test);
    let expected = [
        ("build", "1 atomos build", 30_000),
        ("install", "the disk laid out", 0),
        ("program", "2 qemu-img", 5_000),
        ("install", "the disk laid out", 0),
        ("start", "start 1 of the machine", 3_000),
        ("start", "start 1 of the machine", 10_000),
        ("asked-inside", "claims of start 1 of the machine", 7_000),
        ("start", "start 2 of the machine", 0),
        ("asked-inside", "claims of start 2 of the machine", 8_000),
        ("asked-inside", "asked of the machine", 9_000),
        ("asked-inside", "ask told the daemon of the machine", 2_000),
        ("start", "start 3 of the machine", 11_000),
        ("shutdown", "shutdown of the machine", 12_000),
    ];
    assert_eq!(
        named,
        expected
            .iter()
            .map(|(phase, name, took)| ((*phase).to_owned(), (*name).to_owned(), *took))
            .collect::<Vec<_>>()
    );
    assert!(!record.join("left-out").exists(), "everything kept");
    assert_eq!(
        unpacked(&record.join("consoles").join("1-serial.log.gz")),
        std::fs::read_to_string(&serial).expect("the console")
    );
}

#[test]
fn a_phase_made_slower_is_the_phase_whose_span_grew() {
    // Technique: metamorphic -- the same test recorded twice by its own
    // clock, one phase made 200 ms slower the second time. Oracle: the
    // phase made slower grew by exactly 200 ms, and no other phase
    // grew at all.
    let record = |slower: u64| {
        let (directory, workspace, record) = places();
        begin_timed(
            "evidence::slower",
            &workspace,
            &record,
            (Bounds::KEPT, held, Contention::now),
        )
        .expect("begun");
        later(1);
        {
            let _built = phase(Activity::Build, "1 atomos build");
            later(10);
        }
        {
            let _started = phase(Activity::Start, "start 1 of the machine");
            later(10 + slower);
        }
        end(true).expect("kept");
        let read = events(&record.join("timeline.json"));
        let mut by_phase: Vec<(String, u64)> = Vec::new();
        for event in own(&read, "evidence::slower") {
            let phase = event["cat"].as_str().expect("a phase").to_owned();
            match by_phase.iter_mut().find(|(known, _)| *known == phase) {
                Some((_, sum)) => *sum += number(&event, "dur"),
                None => by_phase.push((phase, number(&event, "dur"))),
            }
        }
        drop(directory);
        by_phase
    };
    let before = record(0);
    let after = record(200);
    let grew: Vec<(String, i128)> = after
        .iter()
        .zip(&before)
        .map(|((phase, took), (same, was))| {
            assert_eq!(phase, same, "the same phases in the same order");
            (phase.clone(), i128::from(*took) - i128::from(*was))
        })
        .collect();
    assert_eq!(
        grew,
        [
            ("other".to_owned(), 0),
            ("build".to_owned(), 0),
            ("start".to_owned(), 200_000),
            ("route".to_owned(), 200_000)
        ]
    );
}

#[test]
fn a_failed_case_s_record_is_kept_aside_until_the_next_one_fails() {
    // Requirement: the review's smaller point -- a property test runs
    // one test many times, each case's record replacing the one before,
    // so that a case that failed lost its record to the next. Technique:
    // state transition over a process's runs of one test (first, after
    // a pass, after a failure, a second failure). Oracle: the module's
    // rule -- the last failed case's record kept as `<record>.failed`,
    // and what an earlier process set aside taken away by the first
    // run of this one.
    let (directory, workspace, record) = places();
    let aside = directory.path().join("record.failed");
    std::fs::create_dir_all(aside.join("an-earlier-process")).expect("made");
    let run = |passed: bool, case: &str| {
        begin_in(case, &workspace, &record, Bounds::KEPT).expect("begun");
        end(passed).expect("kept");
    };
    run(true, "evidence::case-1");
    assert!(!aside.exists(), "an earlier process's taken away");
    run(false, "evidence::case-2");
    run(true, "evidence::case-3");
    assert!(record.join("timeline.json").is_file(), "the case after it");
    let failed = events(&aside.join("timeline.json"));
    assert!(
        failed
            .iter()
            .any(|event| event["name"] == "evidence::case-2"),
        "{failed:?}"
    );
    run(false, "evidence::case-4");
    run(false, "evidence::case-5");
    let failed = events(&aside.join("timeline.json"));
    assert!(
        failed
            .iter()
            .any(|event| event["name"] == "evidence::case-4"),
        "the last failed case before this one: {failed:?}"
    );
}

#[test]
fn a_program_run_to_its_end_is_a_phase_told_where_its_timeline_and_consoles_go() {
    // Technique: partition of programs (one that writes its timeline
    // and keeps a console, one that fails, one told a timeline and a
    // consoles' directory of the test's own). Oracle: the record's
    // layout -- programs/<n>.json, the console found where the program
    // was told to keep it, the event named by the number -- and the
    // variables' one names.
    let (_directory, workspace, record) = places();
    begin_in("evidence::programs", &workspace, &record, Bounds::KEPT).expect("begun");
    let script = format!(
        "printf '[\\n' > \"${0}\" && mkdir -p \"${1}/run\" && \
             printf 'TESTD a\\n' > \"${1}/run/gw01.serial.log\"",
        super::TIMINGS,
        super::CONSOLES
    );
    let ran = Run::new("/bin/sh")
        .args(["-c", script.as_str()])
        .timeout(Timeout::Start)
        .output()
        .expect("ran");
    assert!(ran.status.success());
    let failed = Run::new("/bin/sh")
        .args(["-c", "exit 3"])
        .timeout(Timeout::Start)
        .output()
        .expect("ran");
    assert_eq!(failed.status.code(), Some(3));
    let own_timeline = workspace.join("own.json");
    let own_consoles = workspace.join("own");
    Run::new("/bin/sh")
        .args(["-c", script.as_str()])
        .env(super::TIMINGS, &own_timeline)
        .env(super::CONSOLES, &own_consoles)
        .timeout(Timeout::Start)
        .output()
        .expect("ran");
    end(true).expect("kept");
    assert_eq!(
        std::fs::read_to_string(record.join("programs/1.json")).expect("its timeline"),
        "[\n"
    );
    assert!(own_timeline.is_file(), "a timeline the test named its own");
    assert!(!record.join("programs/3.json").exists());
    assert!(
        own_consoles.join("run/gw01.serial.log").is_file(),
        "consoles kept where the test said"
    );
    assert_eq!(
        unpacked(&record.join("consoles/1-consoles-1-run-gw01.serial.log.gz")),
        "TESTD a\n"
    );
    assert_eq!(
        unpacked(&record.join("consoles/2-own-run-gw01.serial.log.gz")),
        "TESTD a\n"
    );
    let read = events(&record.join("timeline.json"));
    let programs: Vec<(String, String)> = own(&read, "evidence::programs")
        .iter()
        .filter(|event| event["cat"] == "program")
        .map(|event| {
            (
                event["name"].as_str().expect("a name").to_owned(),
                event["args"]["outcome"]
                    .as_str()
                    .expect("an outcome")
                    .to_owned(),
            )
        })
        .collect();
    assert_eq!(
        programs,
        [
            ("1 sh".to_owned(), "ran".to_owned()),
            ("2 sh".to_owned(), "failed".to_owned()),
            ("3 sh".to_owned(), "ran".to_owned())
        ]
    );
}

#[test]
fn atomos_is_a_phase_by_its_command_and_every_other_program_one_of_its_own() {
    // Technique: equivalence classes of a program's command line.
    // Oracle: the phases the module names, and their words as a
    // timeline's phases are written: lower case, joined by hyphens.
    let of = |program: &str, arguments: &[&str]| {
        let arguments: Vec<&std::ffi::OsStr> = arguments.iter().map(std::ffi::OsStr::new).collect();
        super::activity_of_program(std::ffi::OsStr::new(program), &arguments)
    };
    assert_eq!(
        of("/t/release/atomos", &["--yes", "build", "gw01"]),
        Activity::Build
    );
    assert_eq!(of("atomos", &["install", "gw01"]), Activity::Install);
    assert_eq!(of("atomos", &["test", "gw01.efi"]), Activity::Tested);
    assert_eq!(of("atomos", &["validate"]), Activity::Program);
    assert_eq!(of("atomos", &["--version"]), Activity::Program);
    assert_eq!(of("/usr/bin/qemu-img", &["create", "a"]), Activity::Program);
    assert_eq!(of("atomos-cli", &["build"]), Activity::Program);
    let words: Vec<&str> = [
        Activity::Build,
        Activity::Install,
        Activity::Start,
        Activity::AskedInside,
        Activity::Shutdown,
        Activity::Tested,
        Activity::Program,
        Activity::Other,
    ]
    .iter()
    .map(|phase| phase.word())
    .collect();
    assert_eq!(
        words,
        [
            "build",
            "install",
            "start",
            "asked-inside",
            "shutdown",
            "atomos-test",
            "program",
            "other"
        ]
    );
    assert!(words.iter().all(|word| {
        word.bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte == b'-')
    }));
    let (_directory, workspace, record) = places();
    begin_in("evidence::named", &workspace, &record, Bounds::KEPT).expect("begun");
    let atomos = std::ffi::OsStr::new("/t/atomos");
    let arguments = [std::ffi::OsStr::new("--yes"), std::ffi::OsStr::new("build")];
    let (marked, told) = program(atomos, &arguments);
    drop(marked);
    end(true).expect("kept");
    assert_eq!(
        told,
        [
            (super::TIMINGS, record.join("programs/1.json")),
            (super::CONSOLES, workspace.join("consoles/1"))
        ]
    );
    let read = events(&record.join("timeline.json"));
    assert!(
        own(&read, "evidence::named")
            .iter()
            .any(|event| event["name"] == "1 atomos build" && event["cat"] == "build"),
        "{read:?}"
    );
}

#[test]
fn a_record_is_held_to_its_bounds_and_says_what_it_left_out() {
    // Technique: boundary of a console's length (within its head and
    // tail, beyond them) and of the record's room (a console that fits,
    // one that does not, a program's timeline larger than the room).
    // Oracle: the bounds the module states -- the record's files
    // together within it, a cut console its first and last whole lines
    // with the line between, and each file not kept named.
    let (_directory, workspace, record) = places();
    let bounds = Bounds {
        record: 2600,
        head: 40,
        tail: 3000,
        claims: 0,
    };
    begin_in("evidence::bounded", &workspace, &record, bounds).expect("begun");
    // Four hundred lines of 21 bytes: the first whole within the head,
    // and the last 142 within the tail.
    let lines = (0..400).fold(String::new(), |mut lines, n| {
        let _ = writeln!(lines, "line {n:03} of the boot");
        lines
    });
    std::fs::write(workspace.join("serial.log"), &lines).expect("a long console");
    std::fs::write(workspace.join("short.serial.log"), "one line\n").expect("written");
    // Text no compressor makes much smaller: more than the room.
    let noise: String = std::iter::successors(Some(0x9e37_79b9_7f4a_7c15_u64), |state| {
        // xorshift64 (Marsaglia, 2003): bytes no compressor shrinks.
        let state = state ^ (state << 13);
        let state = state ^ (state >> 7);
        Some(state ^ (state << 17))
    })
    .take(4000)
    .enumerate()
    .map(|(n, state)| {
        if n % 50 == 49 {
            '\n'
        } else {
            char::from(b'!' + u8::try_from(state % 94).expect("below 94"))
        }
    })
    .collect();
    let gateway = workspace.join("gw01");
    std::fs::create_dir(&gateway).expect("made");
    std::fs::write(gateway.join("gw01.serial.log"), &noise).expect("written");
    // Its daemon's line the same noise, a record a line: more than the room.
    let said: Vec<&str> = noise.lines().collect();
    std::fs::write(gateway.join("gw01.testd.log"), records(&said)).expect("written");
    // Not consoles, and a link, which is never followed.
    std::fs::write(workspace.join("xserial.log"), "no console").expect("written");
    std::fs::write(workspace.join("disk.qcow2"), "a disk").expect("written");
    std::os::unix::fs::symlink(
        gateway.join("gw01.serial.log"),
        workspace.join("link.serial.log"),
    )
    .expect("linked");
    // A program's timeline too large for the record.
    drop(program(
        std::ffi::OsStr::new("atomos"),
        &[std::ffi::OsStr::new("build")],
    ));
    std::fs::write(record.join("programs/1.json"), "x".repeat(5000)).expect("written");
    end(true).expect("kept");

    let mut size = 0;
    let mut files = vec![record.clone()];
    while let Some(path) = files.pop() {
        for entry in std::fs::read_dir(&path).expect("read").flatten() {
            if entry.file_type().expect("a type").is_dir() {
                files.push(entry.path());
            } else if entry.file_name() != "left-out" {
                size += entry.metadata().expect("its size").len();
            }
        }
    }
    assert!(size <= bounds.record, "{size} bytes in the record");
    let cut = unpacked(&record.join("consoles/2-serial.log.gz"));
    assert!(
        cut.starts_with("line 000 of the boot\n[the record leaves out "),
        "{cut}"
    );
    assert!(
        cut.contains("in whole lines]\nline 258 of the boot\n")
            && cut.ends_with("line 398 of the boot\nline 399 of the boot\n"),
        "{cut}"
    );
    let left = 400 * 21 - 21 - 142 * 21;
    assert!(cut.contains(&format!("leaves out {left} bytes")), "{cut}");
    assert_eq!(
        unpacked(&record.join("consoles/3-short.serial.log.gz")),
        "one line\n"
    );
    assert!(!record.join("consoles/1-gw01-gw01.serial.log.gz").exists());
    assert!(!record.join("programs/1.json").exists());
    let left_out = std::fs::read_to_string(record.join("left-out")).expect("said");
    assert!(
        left_out.contains("programs/1.json: 5000 bytes"),
        "{left_out}"
    );
    assert!(left_out.contains("gw01/gw01.serial.log: "), "{left_out}");
    assert!(
        left_out.contains("gw01/gw01.testd.log: ")
            && left_out.contains(" bytes compressed, more than"),
        "{left_out}"
    );
    assert!(!record.join("daemon/1-gw01-gw01.testd.log.gz").exists());
    let kept: Vec<String> = std::fs::read_dir(record.join("consoles"))
        .expect("read")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(kept.len(), 2, "{kept:?}");
}

/// Verifies: REQ-TEST-850. Technique: partition, boundary. Oracle: specification (each breaking run's lines kept under `breakers/` whether the test passed or not, a secret withheld; one larger than the room left named in `left-out`).
#[test]
fn what_each_breaker_did_is_kept_in_the_record_of_a_test_that_passed() {
    let (_directory, workspace, record) = places();
    let bounds = Bounds {
        record: 3000,
        ..Bounds::KEPT
    };
    begin_in("evidence::breakers", &workspace, &record, bounds).expect("begun");
    let token = ["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].concat();
    let failed = "TESTD broken failed a:b [c:1]\tclosed\tasked=TESTD failed a:b [c:1]\\tclosed";
    std::fs::write(
        workspace.join("gw.breakers.log"),
        format!("{failed}\nTESTD broken held d:e [f:1]\tsaid {token}\n"),
    )
    .expect("written");
    // A run's own, larger than the room the record has left.
    let run = workspace.join("run").join("broken");
    std::fs::create_dir_all(&run).expect("made");
    std::fs::write(run.join(BREAKERS), "x".repeat(5000)).expect("written");
    // No breaking run's: another name.
    std::fs::write(workspace.join("xbreakers.log"), "not kept").expect("written");
    end(true).expect("kept");
    assert_eq!(
        std::fs::read_to_string(record.join(KEPT_BREAKERS).join("1-gw.breakers.log"))
            .expect("kept"),
        format!("{failed}\nTESTD broken held d:e [f:1]\tsaid <withheld>\n")
    );
    let kept = std::fs::read_dir(record.join(KEPT_BREAKERS)).expect("read");
    assert_eq!(kept.count(), 1, "the run's own left out");
    let left_out = std::fs::read_to_string(record.join("left-out")).expect("said");
    assert!(
        left_out.contains("run/broken/breakers.log: 5000 bytes, more than the "),
        "{left_out}"
    );
}

/// The records of `lines`, as a daemon writes them on its line.
fn records(lines: &[&str]) -> Vec<u8> {
    lines
        .iter()
        .flat_map(|line| atomos_test_world::record::encoded(line).expect("a line a record carries"))
        .collect()
}

#[test]
fn a_test_that_passed_keeps_every_answer_its_machines_said_and_one_that_failed_too() {
    // Technique: a passing and a failing run of one test, each with an
    // answer on a machine's daemon's line and one on `atomos test`'s own
    // console -- as `atomos test` keeps them in the workspace -- and lines
    // that are no answer. Oracle: the record's `claims` (roadmap M0.268):
    // every answer, as its writer writes it, numbered by its line in
    // `daemon/`, whatever the test's outcome.
    let held = "TESTD ok system:hostname/live [hostname:4]\t\ttook=1\t\
                    kind=file-equals\tasked=/etc/hostname\\tgw\traw=gw\tat=1798134594123";
    let run = "TESTD run ok uki:built [-]\t\tkind=uki\tasked=q\traw=v\tat=7";
    for passed in [true, false] {
        let (_directory, workspace, record) = places();
        begin_in("evidence::answered", &workspace, &record, Bounds::KEPT).expect("begun");
        std::fs::write(
            workspace.join("serial.log"),
            format!("Welcome to gw!\n{held}\r\n"),
        )
        .expect("written");
        std::fs::write(
            workspace.join(DAEMON_LOG),
            records(&[held, "TESTD round 2"]),
        )
        .expect("written");
        std::fs::write(workspace.join(RUN_CONSOLE), format!("{run}\nTESTD run\n"))
            .expect("written");
        end(passed).expect("kept");
        assert_eq!(
            std::fs::read_to_string(record.join(crate::claims::CLAIMS)).expect("kept"),
            format!("1\t{run}\n2\t{held}\n"),
            "passed: {passed}"
        );
        assert_eq!(
            unpacked(&record.join(KEPT_DAEMON).join("2-testd.log.gz")),
            String::from_utf8(records(&[held, "TESTD round 2"])).expect("text"),
        );
        assert_eq!(
            unpacked(&record.join(KEPT_DAEMON).join("1-atomos-test.serial.log.gz")),
            String::from_utf8(records(&[run, "TESTD run"])).expect("text"),
        );
    }
}

#[test]
fn every_daemon_s_line_is_read_beside_its_console_first_and_once() {
    // Technique: partition of the consoles -- one with its daemon's line
    // beside it, one with none -- and of the lines, one beside a console
    // and one under the workspace that no console found has beside it (a
    // prober's). Oracle: `spoken_in`'s contract: the lines in the
    // consoles' order, then every other daemon's line, none twice, and the
    // consoles that have none.
    let (_directory, workspace, _record) = places();
    let deep = workspace.join("prober");
    std::fs::create_dir_all(&deep).expect("a directory");
    for file in [
        workspace.join("gw.serial.log"),
        workspace.join("gw.testd.log"),
        workspace.join("desk.serial.log"),
        deep.join("prober.testd.log"),
    ] {
        std::fs::write(file, "").expect("written");
    }
    let found = [
        workspace.join("gw.serial.log"),
        workspace.join("desk.serial.log"),
    ];
    assert_eq!(
        spoken_in(&workspace, &found),
        (
            vec![
                workspace.join("gw.testd.log"),
                deep.join("prober.testd.log")
            ],
            vec![workspace.join("desk.serial.log")]
        )
    );
}

#[test]
fn an_answer_torn_on_the_console_and_whole_on_the_daemon_s_line_is_kept_whole() {
    // Technique: example of the effect runs' tear (2026-12-28: about 150
    // answers a whole look) -- a kernel's message written into the middle
    // of an answer on the serial console, the same answer whole on the
    // daemon's line. Oracle: the daemon's line's record, which says its
    // line whole: the claims keep the answer as the daemon wrote it, and
    // the console is kept as it was.
    let held = "TESTD ok system:hostname/live [hostname:4]\t\ttook=1\t\
                    kind=file-equals\tasked=/etc/hostname\\tgw\traw=gw\tat=1798134594123";
    let (before, after) = held.split_at(60);
    let console = format!("{before}[   86.204246] 32-bit emulation disabled\n{after}\n");
    let (_directory, workspace, record) = places();
    begin_in("evidence::torn", &workspace, &record, Bounds::KEPT).expect("begun");
    std::fs::write(workspace.join("gw.serial.log"), &console).expect("written");
    std::fs::write(workspace.join("gw.testd.log"), records(&[held])).expect("written");
    end(true).expect("kept");
    assert_eq!(
        std::fs::read_to_string(record.join(crate::claims::CLAIMS)).expect("kept"),
        format!("1\t{held}\n")
    );
    assert_eq!(
        unpacked(&record.join("consoles/1-gw.serial.log.gz")),
        console
    );
}

#[test]
fn an_answer_torn_on_a_speaker_s_line_is_kept_whole_and_refused_as_a_defect() {
    // Technique: fault injection of a writer's defect -- a whole record
    // on the daemon's line whose answer is cut before its origin closes.
    // Oracle: the rule of `claims`: a speaker's line is written whole by
    // its one writer, so that a torn answer there is a defect -- the
    // record's end is an error naming the line and the torn answer, and
    // the record keeps the line as the evidence of it.
    let torn = "TESTD ok system:hostname/live [hostname:4";
    let (_directory, workspace, record) = places();
    begin_in("evidence::defect", &workspace, &record, Bounds::KEPT).expect("begun");
    std::fs::write(workspace.join("serial.log"), "Welcome to gw!\n").expect("written");
    let daemon = workspace.join(DAEMON_LOG);
    std::fs::write(&daemon, records(&[torn])).expect("written");
    let refused = end(true).expect_err("a torn answer");
    assert_eq!(
        atomos_error::said(&refused),
        format!(
            "{} holds an answer its writer tore, a defect of the writer: {torn:?}",
            daemon.display()
        )
    );
    assert_eq!(
        unpacked(&record.join(KEPT_DAEMON).join("1-testd.log.gz")),
        String::from_utf8(records(&[torn])).expect("text")
    );
    assert_eq!(
        std::fs::read_to_string(record.join(crate::claims::CLAIMS)).expect("kept"),
        ""
    );
}

#[test]
fn what_of_a_daemon_s_line_is_no_record_and_a_console_without_one_are_said() {
    // Technique: fault injection -- a daemon's line with octets that
    // begin no record before a whole one and a record cut short at its
    // end, and a machine's console with no daemon's line beside it.
    // Oracle: the module's rule: never silent -- `left-out` names each
    // stretch with where it lies and why, and the console with no line;
    // the whole record is kept and read.
    let held = "TESTD ok a:b [x:1]\t\ttook=1\tkind=k\tasked=q\traw=v\tat=7";
    let (_directory, workspace, record) = places();
    begin_in("evidence::lost", &workspace, &record, Bounds::KEPT).expect("begun");
    let mut octets = b"noise".to_vec();
    octets.extend_from_slice(&records(&[held]));
    let whole = octets.len();
    octets.extend_from_slice(&records(&[held])[..9]);
    let gateway = workspace.join("gw");
    std::fs::create_dir(&gateway).expect("made");
    std::fs::write(gateway.join("serial.log"), "Welcome to gw!\n").expect("written");
    std::fs::write(gateway.join(DAEMON_LOG), &octets).expect("written");
    std::fs::write(workspace.join("firmware.serial.log"), "BdsDxe\n").expect("written");
    end(true).expect("kept");
    let daemon = gateway.join(DAEMON_LOG);
    let left_out = std::fs::read_to_string(record.join("left-out")).expect("said");
    assert_eq!(
        left_out,
        format!(
            "{}: no daemon's line beside it (testd.log); the claims read no answer of its\n\
             {}: octets 0 to 5: octets that begin no record, not kept\n\
             {}: octets {whole} to {}: {}, not kept\n",
            workspace.join("firmware.serial.log").display(),
            daemon.display(),
            daemon.display(),
            whole + 9,
            atomos_test_world::lost::UNENDED
        )
    );
    assert_eq!(
        std::fs::read_to_string(record.join(crate::claims::CLAIMS)).expect("kept"),
        format!("1\t{held}\n")
    );
    assert_eq!(
        unpacked(&record.join(KEPT_DAEMON).join("1-gw-testd.log.gz")),
        String::from_utf8(records(&[held])).expect("text")
    );
}

#[test]
fn a_line_no_record_carries_once_withheld_from_is_said_and_not_kept() {
    // Technique: boundary of a record's length -- a line as long as a
    // record carries, which a typed line withheld from makes two octets
    // longer. Oracle: the record's grammar (no record carries more than
    // `LONGEST` octets) and the module's rule that nothing is left out
    // silently: the line is not kept, and is said with its length.
    let typed = "passw0rd".to_owned();
    let longest = atomos_test_world::record::LONGEST;
    let line = format!("{typed}{}", "a".repeat(longest - typed.len()));
    let (directory, _workspace, _record) = places();
    let daemon = directory.path().join(DAEMON_LOG);
    std::fs::write(&daemon, records(&[&line, "TESTD round 1"])).expect("written");
    let said = super::spoken(&daemon, std::slice::from_ref(&typed)).expect("read");
    let unread = super::spoken(directory.path(), &[]).expect_err("a directory is no line");
    assert_eq!(
        atomos_error::said(&unread),
        format!(
            "the test's record could not be kept: {}: Is a directory (os error 21)",
            directory.path().display()
        )
    );
    assert_eq!(said.lines, ["TESTD round 1"]);
    assert_eq!(said.records, [records(&["TESTD round 1"])]);
    assert_eq!(
        said.lost,
        [format!(
            "a line withheld from: a line of {} octets is longer than a record carries ({longest})",
            longest + 2
        )]
    );
}

#[test]
fn a_daemon_s_line_longer_than_its_bounds_keeps_its_first_and_last_whole_records() {
    // Technique: boundary of a daemon's line's length -- within the head
    // and tail together, and beyond them. Oracle: the bounds the module
    // states: a cut line its first records within the head and its last
    // within the tail, whole, a record between saying how much was left
    // out; every byte of it read as records.
    let lines: Vec<String> = (0..40).map(|n| format!("TESTD line {n:02}")).collect();
    let said: Vec<&str> = lines.iter().map(String::as_str).collect();
    let one = records(&said[..1]).len();
    let bounds = Bounds {
        head: u64::try_from(3 * one + 1).expect("small"),
        tail: u64::try_from(5 * one + 2).expect("small"),
        ..Bounds::KEPT
    };
    assert_eq!(
        super::records_cut(&[records(&said[..1])], bounds),
        records(&said[..1])
    );
    let each: Vec<Vec<u8>> = said.iter().map(|&line| records(&[line])).collect();
    let cut = super::records_cut(&each, bounds);
    let reading = atomos_test_world::record::read(&cut);
    assert!(
        reading.damaged.is_empty() && reading.pending == 0,
        "{reading:?}"
    );
    let mut expected: Vec<String> = lines[..3].to_vec();
    expected.push(format!(
        "[the record leaves out {} bytes of this line here: it keeps a line's first {} and its \
         last {} bytes, in whole records]",
        32 * one,
        bounds.head,
        bounds.tail
    ));
    expected.extend_from_slice(&lines[35..]);
    assert_eq!(reading.lines, expected);
}

#[test]
fn a_record_whose_daemon_said_a_summary_and_no_answer_is_kept_whole_and_refused() {
    // Technique: fault injection, a reader that finds none of a
    // daemon's answers -- a daemon's line that holds its summary and no
    // line that reads as an answer. Oracle: the rule of `claims` (roadmap
    // M0.268): no pass with nothing behind it -- the record's end is an
    // error naming the daemon's line, and the record keeps its lines and
    // its empty claims as the evidence of why.
    let (_directory, workspace, record) = places();
    begin_in("evidence::unanswered", &workspace, &record, Bounds::KEPT).expect("begun");
    let serial = workspace.join("serial.log");
    let daemon = workspace.join(DAEMON_LOG);
    let summary = "TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged";
    let said = format!("Welcome to gw!\n[    9.3] atomos-testd[664]: {summary}\r\n");
    std::fs::write(&serial, &said).expect("written");
    std::fs::write(&daemon, records(&[summary])).expect("written");
    let refused = end(true).expect_err("a summary and no answer");
    assert_eq!(
        atomos_error::said(&refused),
        format!(
            "the test's record keeps no answer in its claims, while {} holds a test daemon's \
                 summary: its machines' answers were not read",
            daemon.display()
        )
    );
    assert_eq!(
        std::fs::read_to_string(record.join(crate::claims::CLAIMS)).expect("kept"),
        ""
    );
    assert_eq!(unpacked(&record.join("consoles/1-serial.log.gz")), said);
    assert_eq!(
        unpacked(&record.join(KEPT_DAEMON).join("1-testd.log.gz")),
        String::from_utf8(records(&[summary])).expect("text")
    );
}

#[test]
fn every_secret_said_in_a_console_or_a_timeline_is_withheld() {
    // Technique: example, a token on a console and in a program's
    // timeline. Oracle: the one redaction -- what the repository's
    // secrets scan finds is the withheld word in the record.
    let (_directory, workspace, record) = places();
    begin_in("evidence::secret", &workspace, &record, Bounds::KEPT).expect("begun");
    let token = ["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].concat();
    std::fs::write(workspace.join("serial.log"), format!("said {token}\n")).expect("written");
    drop(program(
        std::ffi::OsStr::new("atomos"),
        &[std::ffi::OsStr::new("build")],
    ));
    std::fs::write(
        record.join("programs/1.json"),
        format!("[\n{{\"name\":\"{token}\"}}"),
    )
    .expect("written");
    end(true).expect("kept");
    let console = unpacked(&record.join("consoles/1-serial.log.gz"));
    assert_eq!(console, "said <withheld>\n");
    let timeline = std::fs::read_to_string(record.join("programs/1.json")).expect("kept");
    assert_eq!(timeline, "[\n{\"name\":\"<withheld>\"}");
}

/// A journal in journald's export format: an entry of text fields, one
/// with a binary field -- a message over two lines -- and one cut short
/// in its binary field, as a machine stopped mid-write leaves it.
fn exported(message: &str) -> Vec<u8> {
    let mut export = b"__CURSOR=s=1\nMESSAGE=Starting wpa_supplicant\n_PID=1\n\n".to_vec();
    export.extend_from_slice(b"__CURSOR=s=2\nMESSAGE\n");
    export.extend_from_slice(&u64::try_from(message.len()).expect("short").to_le_bytes());
    export.extend_from_slice(message.as_bytes());
    export.extend_from_slice(b"\n_PID=2\n\n__CURSOR=s=3\nMESSAGE\n\x40\0\0\0\0\0\0\0cut");
    export
}

#[test]
fn a_failed_test_keeps_every_machine_s_journal_and_a_passed_one_none() {
    // Technique: equivalence classes of a test's end (failed, passed)
    // and of a workspace's files (the harness's machine's journal, one
    // `atomos test` kept in its run and the same copied beside its
    // console, a file that is none). Oracle: the record's journals,
    // unpacked byte for byte as each machine wrote it -- an entry with
    // nothing to withhold is kept as written -- numbered in the order
    // of their paths, the copy kept once and said.
    for passed in [false, true] {
        let (_directory, workspace, record) = places();
        begin_in("evidence::journals", &workspace, &record, Bounds::KEPT).expect("begun");
        let own = exported("first line\nsecond line");
        std::fs::write(workspace.join("journal.export"), &own).expect("written");
        std::fs::create_dir_all(workspace.join("consoles/1/a1b2")).expect("made");
        let tested = b"MESSAGE=the machine under test\n\n".to_vec();
        std::fs::write(workspace.join("consoles/1/a1b2/gw.journal.export"), &tested)
            .expect("written");
        std::fs::create_dir_all(workspace.join("cache/test/a1b2")).expect("made");
        std::fs::write(workspace.join("cache/test/a1b2/gw.journal.export"), &tested)
            .expect("written");
        std::fs::write(workspace.join("consoles/1/a1b2/gw.export"), "none").expect("written");
        end(passed).expect("kept");
        let journals = record.join("journals");
        if passed {
            assert!(!journals.exists(), "a passed test keeps no journal");
            continue;
        }
        let mut names: Vec<String> = std::fs::read_dir(&journals)
            .expect("kept")
            .map(|entry| {
                entry
                    .expect("an entry")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        assert_eq!(
            names,
            [
                "1-cache-test-a1b2-gw.journal.export.gz",
                "2-journal.export.gz"
            ]
        );
        let left_out = std::fs::read_to_string(record.join("left-out")).expect("kept");
        assert!(
            left_out.lines().any(|line| line
                == "consoles/1/a1b2/gw.journal.export: the same journal as \
                        cache/test/a1b2/gw.journal.export, kept once"),
            "{left_out}"
        );
        let bytes = |name: &str| {
            let mut kept = Vec::new();
            flate2::read::GzDecoder::new(std::fs::File::open(journals.join(name)).expect("kept"))
                .read_to_end(&mut kept)
                .expect("gzip");
            kept
        };
        assert_eq!(bytes("1-cache-test-a1b2-gw.journal.export.gz"), tested);
        // Its whole entries as written; the one cut short ends it.
        let whole = own.len() - b"__CURSOR=s=3\nMESSAGE\n\x40\0\0\0\0\0\0\0cut".len();
        let mut expected = own[..whole].to_vec();
        expected.extend_from_slice(b"__CURSOR=s=3\n\n");
        assert_eq!(bytes("2-journal.export.gz"), expected);
    }
}

/// The entries of `export` as text, each field a name and a value.
fn entries_of(export: &[u8]) -> Vec<Vec<(String, String)>> {
    export_entries(export)
        .into_iter()
        .map(|entry| {
            entry
                .into_iter()
                .map(|field| {
                    (
                        String::from_utf8(field.name).expect("a name"),
                        String::from_utf8_lossy(&field.value).into_owned(),
                    )
                })
                .collect()
        })
        .collect()
}

/// A field `name` of the value `value`, as [`entries_of`] gives one.
fn field(name: &str, value: &str) -> (String, String) {
    (name.to_owned(), value.to_owned())
}

#[test]
fn a_journal_entry_that_holds_a_secret_is_written_again_without_it() {
    // Technique: equivalence classes of a field (text, binary) and of
    // a secret (one the scan finds in a value, a line the test typed,
    // one found only by a value's name, a private key printed line by
    // line, none). Oracle: the export format's own rules -- a text
    // field `NAME=value`, a binary one its name, its length in eight
    // bytes little-endian and its value -- read back field by field.
    let token = ["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].concat();
    let password = ["Zq8#vR2!", "mXp4tLw9"].concat();
    let typed = vec!["a passphrase for an acceptance test".to_owned()];
    let mut export =
        format!("MESSAGE=token {token}\n_PID=7\n\nMESSAGE=nothing here\n\n").into_bytes();
    let binary = format!("typed {}\nthen more", typed[0]);
    export.extend_from_slice(b"MESSAGE\n");
    export.extend_from_slice(&u64::try_from(binary.len()).expect("short").to_le_bytes());
    export.extend_from_slice(binary.as_bytes());
    export.extend_from_slice(b"\n\n");
    export.extend_from_slice(format!("PASSWORD={password}\n_PID=8\n\n").as_bytes());
    let armour = [
        ["-----BEGIN ", "OPENSSH ", "PRIVATE KEY-----"].concat(),
        "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW".to_owned(),
        ["-----END ", "OPENSSH ", "PRIVATE KEY-----"].concat(),
    ];
    for (number, line) in armour.iter().enumerate() {
        export.extend_from_slice(
            format!("__CURSOR=s=k\nMESSAGE={line}\n_PID=9\n_BOOT_ID=b\n\n").as_bytes(),
        );
        if number == 0 {
            // Another program's line inside the armour: not its writer's.
            export.extend_from_slice(b"MESSAGE=another program's line\n_PID=10\n_BOOT_ID=b\n\n");
        }
    }
    export.extend_from_slice(b"MESSAGE=after the key\n_PID=9\n\n");
    // An armour's first line that no last line follows, as a program
    // that names one in a message writes it: withheld to the boot's end.
    let opened = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
    for (message, boot) in [
        (format!("expected {opened} in its place"), "b"),
        ("its next line".to_owned(), "b"),
        ("the next boot".to_owned(), "c"),
    ] {
        export.extend_from_slice(
            format!("MESSAGE={message}\n_PID=11\n_BOOT_ID={boot}\n\n").as_bytes(),
        );
    }
    // A value given to a name beside a binary field that holds a NUL, as
    // a crash's record keeps a process's environment beside its memory.
    export.extend_from_slice(format!("ENVIRON=PASSWORD={password}\nAUXV\n").as_bytes());
    export.extend_from_slice(b"\x03\0\0\0\0\0\0\0\0\x01\0\n\n");
    let withheld = || {
        vec![
            field("__CURSOR", "s=k"),
            field("MESSAGE", "<withheld>"),
            field("_PID", "<withheld>"),
            field("_BOOT_ID", "b"),
        ]
    };
    assert_eq!(
        entries_of(&journal_masked(&export, &typed)),
        [
            vec![field("MESSAGE", "token <withheld>"), field("_PID", "7")],
            vec![field("MESSAGE", "nothing here")],
            vec![field("MESSAGE", "typed <withheld>\nthen more")],
            vec![field("PASSWORD", "<withheld>"), field("_PID", "<withheld>")],
            withheld(),
            vec![
                field("MESSAGE", "another program's line"),
                field("_PID", "10"),
                field("_BOOT_ID", "b")
            ],
            withheld(),
            withheld(),
            vec![field("MESSAGE", "after the key"), field("_PID", "9")],
            withheld()[1..].to_vec(),
            withheld()[1..].to_vec(),
            vec![
                field("MESSAGE", "the next boot"),
                field("_PID", "11"),
                field("_BOOT_ID", "c")
            ],
            vec![
                field("ENVIRON", "PASSWORD=<withheld>"),
                field("AUXV", "\0\u{1}\0")
            ],
        ]
    );
    // Nothing to withhold: the journal as it was, byte for byte, a
    // binary field that holds no line's end with it.
    let mut plain = b"MESSAGE=nothing here\n\nMESSAGE\n\x03\0\0\0\0\0\0\0a\x01b\n\n".to_vec();
    plain.extend_from_slice(b"_PID=1\n\n");
    assert_eq!(journal_masked(&plain, &typed), plain);
}

#[test]
fn an_entry_cut_short_keeps_its_whole_fields_and_every_entry_after_it() {
    // Technique: equivalence classes of where a machine stopped
    // mid-write before it started again and wrote on (in a binary
    // field's value, in its length, in a text field, between fields,
    // at the file's end), of a field that says `__CURSOR=` in its text,
    // and boundary value of a length (the largest). Oracle: the entries
    // written whole before and after each cut, in their order, and the
    // cut entry's whole fields; an entry begins as journalctl writes
    // one, its cursor and then its time.
    let begun = |number: &str| format!("__CURSOR=s={number}\n__REALTIME_TIMESTAMP={number}\n");
    let mut export = format!("{}MESSAGE=first boot\n\n\n", begun("1")).into_bytes();
    export.extend_from_slice(begun("2").as_bytes());
    export.extend_from_slice(b"MESSAGE\n\x08\0\0\0\0\0\0\0part");
    export.extend_from_slice(format!("{}MESSAGE=second boot\n\n", begun("3")).as_bytes());
    export.extend_from_slice(format!("{}MESSAGE=cut he", begun("4")).as_bytes());
    export.extend_from_slice(format!("{}MESSAGE=third boot\n\n", begun("5")).as_bytes());
    export.extend_from_slice(format!("{}MESSAGE=whole\n", begun("6")).as_bytes());
    export.extend_from_slice(format!("{}MESSAGE=fourth boot\n\n", begun("7")).as_bytes());
    export.extend_from_slice(format!("{}MESSAGE\n", begun("8")).as_bytes());
    export.extend_from_slice(&u64::MAX.to_le_bytes());
    export.extend_from_slice(b"__CURSOR=s=8b in a value\n");
    export.extend_from_slice(format!("{}MESSAGE=fifth boot\n\n", begun("9")).as_bytes());
    export.extend_from_slice(
        format!(
            "{}MESSAGE=it says __CURSOR=s=x in its text\n\n",
            begun("10")
        )
        .as_bytes(),
    );
    export.extend_from_slice(format!("{}MESSAGE=cut at the e", begun("11")).as_bytes());
    let cursor = |number: &str| {
        vec![
            field("__CURSOR", &format!("s={number}")),
            field("__REALTIME_TIMESTAMP", number),
        ]
    };
    let booted = |number: &str, boot: &str| {
        let mut entry = cursor(number);
        entry.push(field("MESSAGE", boot));
        entry
    };
    let expected = [
        booted("1", "first boot"),
        cursor("2"),
        booted("3", "second boot"),
        cursor("4"),
        booted("5", "third boot"),
        booted("6", "whole"),
        booted("7", "fourth boot"),
        cursor("8"),
        booted("9", "fifth boot"),
        booted("10", "it says __CURSOR=s=x in its text"),
        cursor("11"),
    ];
    assert_eq!(entries_of(&export), expected);
    // Kept as read: every entry ended by its empty line.
    assert_eq!(entries_of(&journal_masked(&export, &[])), expected);
    // A cut with no cursor after it: nothing more is read.
    assert_eq!(
        entries_of(b"__CURSOR=s=1\n\n__CURSOR=s=2\nMESSAGE\n\x09\0\0\0\0\0\0\0truncated\0"),
        [
            vec![field("__CURSOR", "s=1")],
            vec![field("__CURSOR", "s=2")]
        ]
    );
}

#[test]
fn a_line_a_test_types_into_a_program_is_withheld_from_its_record() {
    // Technique: boundary values of a typed line's length (one short
    // of the shortest memorized secret, the shortest), on the test's
    // thread and on one that records nothing. Oracle: the console as
    // kept -- the long line withheld wherever it stands, the short one
    // left, since it may be any word.
    let short = "y".repeat(TYPED_SECRET - 1);
    let long = "z".repeat(TYPED_SECRET);
    let (_directory, workspace, record) = places();
    let (at, into) = (workspace.clone(), record.clone());
    let (said_short, said_long) = (short.clone(), long.clone());
    std::thread::Builder::new()
        .name("evidence::typed".to_owned())
        .spawn(move || {
            begin_in("evidence::typed", &at, &into, Bounds::KEPT).expect("begun");
            drop(Run::new("true").stdin(format!("{said_short}\r\n{said_long}\n")));
            std::fs::write(
                at.join("serial.log"),
                format!("{said_short} and {said_long}, twice {said_long}\n"),
            )
            .expect("written");
            end(true).expect("kept");
        })
        .expect("a thread")
        .join()
        .expect("recorded");
    assert_eq!(
        unpacked(&record.join("consoles/1-serial.log.gz")),
        format!("{short} and <withheld>, twice <withheld>\n")
    );
}

#[test]
fn a_test_that_fails_is_recorded_failed_in_the_phase_it_failed_in() {
    // Technique: fault injection, a panic inside a phase. Oracle: the
    // record's outcomes -- the phase the panic ended and the test whole
    // `failed`, the phase before it `ran`.
    let (_directory, workspace, record) = places();
    let (into, test) = (record.clone(), "evidence::failing");
    std::thread::Builder::new()
        .name(test.to_owned())
        .spawn(move || {
            begin_in(test, &workspace, &into, Bounds::KEPT).expect("begun");
            drop(phase(Activity::Build, "1 atomos build"));
            let failed = std::panic::catch_unwind(|| {
                let _started = phase(Activity::Start, "start 1 of the machine");
                panic!("a claim did not hold");
            });
            assert!(failed.is_err());
            end(false).expect("kept");
        })
        .expect("a thread")
        .join()
        .expect("recorded");
    let read = events(&record.join("timeline.json"));
    let outcome = |phase: &str| {
        own(&read, test)
            .iter()
            .find(|event| event["cat"] == phase)
            .map(|event| event["args"]["outcome"].clone())
    };
    assert_eq!(outcome("build"), Some("ran".into()));
    assert_eq!(outcome("start"), Some("failed".into()));
    assert_eq!(outcome("route"), Some("failed".into()));
}

#[test]
fn nothing_is_recorded_on_a_thread_that_records_no_test() {
    // Technique: partition, a thread without a recording. Oracle: the
    // module's rule -- only the test's own thread is recorded; every
    // mark there is no phase and no file.
    let serial = Path::new("/nonexistent/serial.log");
    drop(phase(Activity::Build, "nothing"));
    let (marked, environment) = program(std::ffi::OsStr::new("atomos"), &[]);
    drop(marked);
    assert_eq!(environment, []);
    drop(started(serial, Path::new("/nonexistent")));
    drop(waiting(serial));
    heard(serial);
    reset(serial);
    drop(shutting_down(serial));
    drop(told(serial, "ask"));
    end(true).expect("nothing to keep");
}

#[test]
fn a_machine_the_harness_did_not_start_is_waited_for_as_the_test_s_own_work() {
    // Technique: partition of machines (one started, one not, one
    // outside the workspace). Oracle: the names the module gives each.
    let (_directory, workspace, record) = places();
    begin_in("evidence::unknown", &workspace, &record, Bounds::KEPT).expect("begun");
    let unknown = workspace.join("other.serial.log");
    drop(waiting(&unknown));
    drop(shutting_down(&unknown));
    drop(told(&unknown, "full"));
    // Reset, it is no machine of the record's: nothing begins.
    reset(&unknown);
    let outside = Path::new("/elsewhere/gw01");
    drop(started(&outside.join("serial.log"), outside));
    let inside = workspace.join("gw02");
    drop(started(&inside.join("serial.log"), &inside));
    drop(started(&inside.join("serial.log"), &inside));
    end(true).expect("kept");
    let read = events(&record.join("timeline.json"));
    let names: Vec<String> = own(&read, "evidence::unknown")
        .iter()
        .filter(|event| event["cat"] != "route")
        .map(|event| event["name"].as_str().expect("a name").to_owned())
        .filter(|name| name != "the test's own work")
        .collect();
    assert_eq!(
        names,
        [
            format!("shutdown of {}", unknown.display()),
            format!("full told the daemon of {}", unknown.display()),
            "start 1 of /elsewhere/gw01".to_owned(),
            "start 1 of gw02".to_owned(),
            "start 2 of gw02".to_owned(),
        ]
    );
    let left_out = std::fs::read_to_string(record.join("left-out")).expect("said");
    assert!(
        left_out.contains("/elsewhere/gw01/serial.log: not there"),
        "{left_out}"
    );
}

#[test]
fn a_console_is_read_by_whole_lines_and_moves_a_machine_on_in_the_order_it_says() {
    // Technique: state transition over every state and marker, a line
    // split across two readings, a console written anew and one that
    // cannot be read. Oracle: the module's rules of what a console
    // says, and the bytes read: what was read before never again.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let console = directory.path().join("gw01.serial.log");
    let mut watched = Watched {
        label: "gw01".to_owned(),
        starts: 1,
        began: 1,
        earlier: Vec::new(),
        seen: 0,
        state: State::Starting,
    };
    let mut heard = |said: &str| {
        std::fs::write(&console, said).expect("written");
        let changes = watched.heard(&console);
        (changes, watched.seen)
    };
    assert_eq!(
        heard("TESTD ok"),
        (Vec::new(), 0),
        "a line still being written"
    );
    let first = "TESTD ok a\nreboot: Restarting system\nTESTD ok b\nreboot: System halted\n";
    assert_eq!(
        heard(first),
        (
            vec![
                (
                    Activity::AskedInside,
                    "claims of start 1 of gw01".to_owned()
                ),
                (Activity::Start, "start 2 of gw01".to_owned()),
                (
                    Activity::AskedInside,
                    "claims of start 2 of gw01".to_owned()
                ),
                (Activity::Shutdown, "shutdown of gw01".to_owned()),
            ],
            u64::try_from(first.len()).expect("a length")
        )
    );
    watched.state = State::Up;
    assert_eq!(watched.waited().0, Activity::AskedInside);
    // What was read is not read again: a first part changed in place
    // says nothing more.
    let said = format!(
        "{}\nTESTD late\nreboot: Power down\n",
        "x".repeat(first.len() - 1)
    );
    let mut heard = |said: &str| {
        std::fs::write(&console, said).expect("written");
        watched.heard(&console)
    };
    assert_eq!(
        heard(&said),
        [(Activity::Shutdown, "shutdown of gw01".to_owned())],
        "up, the test daemon's line begins nothing"
    );
    assert_eq!(heard(&said), Vec::new(), "nothing new");
    let again = format!("{said}TESTD after\nreboot: Restarting system\n");
    assert_eq!(
        heard(&again),
        [(Activity::Start, "start 3 of gw01".to_owned())],
        "down, only a restart"
    );
    // Written anew, shorter than what was read: read again from its
    // beginning, bytes that are no UTF-8 among it.
    std::fs::write(&console, b"\xff\xfeTESTD a\n").expect("written");
    assert_eq!(
        watched.heard(&console),
        [(
            Activity::AskedInside,
            "claims of start 3 of gw01".to_owned()
        )]
    );
    assert_eq!(watched.seen, 10);
    std::fs::remove_file(&console).expect("removed");
    assert_eq!(watched.heard(&console), Vec::new(), "gone: nothing yet");
    assert_eq!(
        watched.heard(directory.path()),
        Vec::new(),
        "a directory: nothing read"
    );
}

#[test]
fn a_record_is_placed_in_the_run_or_beside_the_profile_and_old_ones_are_swept() {
    // Technique: partition of the run named (named, empty, none) and
    // of a program's path (in a profile, at the root); boundary of a
    // record's age. Oracle: the places and the age the module states.
    let program = Path::new("/w/built/profile/deps/qemu-1a2b");
    assert_eq!(
        placed(Some("/w/target/ci/7-9/qemu".into()), program, "t::a").expect("placed"),
        (PathBuf::from("/w/target/ci/7-9/qemu/qemu-1a2b/t::a"), None)
    );
    let alone = PathBuf::from("/w/built/profile/qemu-records");
    assert_eq!(
        placed(Some("".into()), program, "t::a").expect("placed"),
        (alone.join("qemu-1a2b/t::a"), Some(alone.clone()))
    );
    assert_eq!(
        placed(None, program, "t::a").expect("placed").1,
        Some(alone)
    );
    // Cargo's build directory laid out by package: the same profile.
    let by_package = Path::new("/w/built/profile/build/atomos-cli/5e6f/out/qemu-5e6f");
    assert_eq!(
        placed(None, by_package, "t::a").expect("placed"),
        (
            PathBuf::from("/w/built/profile/qemu-records/qemu-5e6f/t::a"),
            Some(PathBuf::from("/w/built/profile/qemu-records"))
        )
    );
    let unplaced = placed(None, Path::new("/"), "t::a").expect_err("no profile");
    assert!(matches!(unplaced, Unkept::Unplaced { .. }));
    let unplaced = placed(None, Path::new("/w/built/profile/qemu-1a2b"), "t::a")
        .expect_err("in no deps/ or build/");
    assert!(matches!(unplaced, Unkept::Unplaced { .. }));
    assert!(atomos_error::said(&unplaced).contains("names no profile's directory"));
    // A name that is no directory's, which would place the record on
    // the program's directory or outside it, is refused.
    for test in ["", ".", "..", "a/b", "/a", "a/"] {
        let unnamed = placed(Some("/w/target/ci/7-9".into()), program, test)
            .expect_err("no directory's name");
        assert!(
            atomos_error::said(&unnamed).contains("has no name a record can be kept under"),
            "{test:?}: {}",
            atomos_error::said(&unnamed)
        );
    }

    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let alone = directory.path().join("qemu-records");
    let now = SystemTime::now();
    for (program, test, age) in [
        (
            "qemu-old",
            "t::old",
            Some(super::KEPT_FOR + super::KEPT_FOR / 7),
        ),
        ("qemu-new", "t::young", Some(super::KEPT_FOR / 7)),
        ("qemu-new", "t::unwritten", None),
    ] {
        let record = alone.join(program).join(test);
        std::fs::create_dir_all(&record).expect("made");
        if let Some(age) = age {
            let timeline = std::fs::File::create(record.join("timeline.json")).expect("made");
            timeline.set_modified(now - age).expect("dated");
        }
    }
    swept(&alone, now - super::KEPT_FOR);
    assert!(
        !alone.join("qemu-old").exists(),
        "an old record and its program's empty directory"
    );
    assert!(alone.join("qemu-new/t::young").is_dir());
    assert!(
        alone.join("qemu-new/t::unwritten").is_dir(),
        "one being written"
    );

    // Begun outside a run: placed beside the profile, the old swept.
    let profile = directory.path().join("debug");
    let program = profile.join("deps").join("qemu-3c4d");
    let old = profile.join("qemu-records/qemu-gone/t::old");
    std::fs::create_dir_all(&old).expect("made");
    std::fs::File::create(old.join("timeline.json"))
        .expect("made")
        .set_modified(now - super::KEPT_FOR - super::KEPT_FOR / 7)
        .expect("dated");
    let workspace = directory.path().join("workspace");
    begin_for("t::alone", &workspace, (None, &program), now).expect("begun");
    end(true).expect("kept");
    assert!(
        profile
            .join("qemu-records/qemu-3c4d/t::alone/timeline.json")
            .is_file()
    );
    assert!(!old.exists());
    // In a run: in the directory of its records.
    let records = directory.path().join("ci/1-2/qemu");
    begin_for(
        "t::run",
        &workspace,
        (Some(records.clone().into()), &program),
        now,
    )
    .expect("begun");
    end(true).expect("kept");
    assert!(records.join("qemu-3c4d/t::run/timeline.json").is_file());
}

#[test]
fn a_test_begun_is_recorded_where_its_program_and_run_place_it() {
    // Technique: example, the entry the workspace takes. Oracle: the
    // place `placed` gives this program in this environment.
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let test = "evidence::tests::a_test_begun_is_recorded_where_its_program_and_run_place_it";
    begin(test, directory.path()).expect("begun");
    end(true).expect("kept");
    let program = std::env::current_exe().expect("this program");
    let (record, _) = placed(std::env::var_os(super::RECORDS), &program, test).expect("placed");
    assert!(record.join("timeline.json").is_file());
    // A workspace without a console: said so, never silently.
    assert_eq!(
        std::fs::read_to_string(record.join("left-out")).expect("said"),
        super::NO_CONSOLE
    );
    std::fs::remove_dir_all(&record).expect("taken away");
}

#[test]
fn a_record_that_cannot_be_made_or_written_is_said() {
    // Technique: fault injection -- a record under a file, a timeline
    // on the full device (ENOSPC), a program's timeline that is a
    // directory, the claims' file that is one. Oracle: §6a, nothing silent: each an error naming
    // what could not be kept.
    let (directory, workspace, record) = places();
    let file = directory.path().join("a-file");
    std::fs::write(&file, "").expect("written");
    let refused = begin_in(
        "evidence::under",
        &workspace,
        &file.join("record"),
        Bounds::KEPT,
    );
    assert!(matches!(refused, Err(Unkept::File { .. })), "{refused:?}");

    std::fs::create_dir_all(&record).expect("made");
    let full = directory.path().join("full");
    std::fs::create_dir_all(&full).expect("made");
    std::os::unix::fs::symlink("/dev/full", full.join("timeline.json")).expect("linked");
    let recording = Recording::begun(
        "evidence::full",
        &workspace,
        &full,
        (Bounds::KEPT, Instant::now, Contention::now),
    )
    .expect("the full device opens");
    let unwritten = recording.ended(true).expect_err("ENOSPC");
    assert!(
        atomos_error::said(&unwritten).contains("the test's timeline could not be written on"),
        "{}",
        atomos_error::said(&unwritten)
    );

    begin_in("evidence::directory", &workspace, &record, Bounds::KEPT).expect("begun");
    drop(program(
        std::ffi::OsStr::new("atomos"),
        &[std::ffi::OsStr::new("build")],
    ));
    std::fs::create_dir(record.join("programs/1.json")).expect("a directory in its place");
    let unread = end(true).expect_err("a directory is no timeline");
    assert!(
        atomos_error::said(&unread).contains("programs/1.json"),
        "{}",
        atomos_error::said(&unread)
    );

    // The claims' file a directory (EISDIR): the answers kept nowhere,
    // said, naming the file.
    let (_claimed, workspace, record) = places();
    begin_in("evidence::claims", &workspace, &record, Bounds::KEPT).expect("begun");
    let claims = record.join(crate::claims::CLAIMS);
    std::fs::create_dir(&claims).expect("a directory in its place");
    let unkept = end(true).expect_err("a directory keeps no claims");
    assert!(
        atomos_error::said(&unkept).contains(&claims.display().to_string()),
        "{}",
        atomos_error::said(&unkept)
    );

    // A second record on the thread of one: refused, the first kept
    // on, its record left where it is.
    let first = directory.path().join("first");
    begin_in("evidence::first", &workspace, &first, Bounds::KEPT).expect("begun");
    let second = begin_in("evidence::second", &workspace, &record, Bounds::KEPT)
        .expect_err("one record a thread");
    assert!(
        atomos_error::said(&second).contains("the test evidence::first is recorded already"),
        "{}",
        atomos_error::said(&second)
    );
    end(true).expect("the first kept");
    assert!(first.join("timeline.json").is_file());
}

#[test]
fn a_machine_s_console_that_cannot_be_read_is_said_as_the_record_ends() {
    // Technique: fault injection, a directory where a machine's console
    // is. Oracle: §6a, nothing silent: the record's end is an error
    // naming the console and the system's reason, not claims that
    // leave its answers out.
    let (directory, workspace, record) = places();
    let serial = directory.path().join("machine.serial.log");
    std::fs::create_dir(&serial).expect("a directory in its place");
    begin_in("evidence::unreadable", &workspace, &record, Bounds::KEPT).expect("begun");
    drop(started(&serial, directory.path()));
    let unread = end(true).expect_err("a directory is no console");
    assert_eq!(
        atomos_error::said(&unread),
        format!(
            "the test's record could not be kept: {}: Is a directory (os error 21)",
            serial.display()
        )
    );
}

/// The metadata events of `name` in `read`, each one's arguments.
fn described(read: &[atomos_json::Value], name: &str) -> Vec<atomos_json::Value> {
    read.iter()
        .filter(|event| event["ph"] == "M" && event["name"] == name)
        .map(|event| event["args"].clone())
        .collect()
}

/// The names of the files in `directory`, sorted.
fn listed(directory: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(directory)
        .expect("listed")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    names.sort();
    names
}

/// Verifies: REQ-CI-6102. Technique: state-transition. Oracle: specification.
#[test]
fn a_machine_started_again_keeps_each_start_s_console_under_its_own_number() {
    // Transitions: a machine's first start, its start again on the same
    // console, which is written anew, a reset, and a third start; beside
    // it a machine started once and a console a program kept. Oracle: each start's
    // console kept whole in its turn, named by its start, and said by
    // a metadata event with its machine and start; a program's console
    // by its program; each earlier start's console moved aside in the
    // workspace, none of it in the record but its kept copy.
    let (_directory, workspace, record) = places();
    begin_in("evidence::again", &workspace, &record, Bounds::KEPT).expect("begun");
    let gw01 = workspace.join("gw01");
    std::fs::create_dir_all(&gw01).expect("made");
    let serial = gw01.join("serial.log");
    let other = workspace.join("serial.log");
    // Each console's daemon's line beside it, which says nothing here.
    for line in [gw01.join(DAEMON_LOG), workspace.join(DAEMON_LOG)] {
        std::fs::write(line, "").expect("written");
    }
    for (start, said) in ["the first boot\n", "the second boot\n", "the third boot\n"]
        .into_iter()
        .enumerate()
    {
        {
            let _starting = started(&serial, &gw01);
            // QEMU writes the console anew.
            std::fs::write(&serial, said).expect("written");
        }
        if start == 0 {
            let _starting = started(&other, &workspace);
            std::fs::write(&other, "a machine started once\n").expect("written");
        }
        if start == 1 {
            // A reset goes on on the same console, and counts a start.
            reset(&serial);
        }
    }
    let kept_by_a_program = workspace.join("consoles/2/gw02.serial.log");
    std::fs::create_dir_all(kept_by_a_program.parent().expect("a directory")).expect("made");
    std::fs::write(&kept_by_a_program, "kept by atomos test\n").expect("written");
    std::fs::write(workspace.join("consoles/2/gw02.testd.log"), "").expect("written");
    end(true).expect("kept");

    let consoles = record.join("consoles");
    let names = listed(&consoles);
    assert_eq!(
        names,
        [
            "1-gw01-serial.log-start-1.gz",
            "2-gw01-serial.log-start-2.gz",
            "3-gw01-serial.log-start-4.gz",
            "4-serial.log.gz",
            "5-consoles-2-gw02.serial.log.gz",
        ],
        "each start its own, nothing else: {names:?}"
    );
    for (start, said) in [(1, "the first boot\n"), (2, "the second boot\n")] {
        assert_eq!(
            std::fs::read_to_string(gw01.join(format!("serial.log.start-{start}")))
                .expect("moved aside"),
            said
        );
    }
    for (kept, said) in [
        ("1-gw01-serial.log-start-1.gz", "the first boot\n"),
        ("2-gw01-serial.log-start-2.gz", "the second boot\n"),
        ("3-gw01-serial.log-start-4.gz", "the third boot\n"),
    ] {
        assert_eq!(unpacked(&consoles.join(kept)), said);
    }
    let read = events(&record.join("timeline.json"));
    assert_eq!(
        described(&read, super::CONSOLE),
        [
            atomos_json::json!({"file": "consoles/1-gw01-serial.log-start-1.gz",
                "inside": "gw01/serial.log", "machine": "gw01", "start": 1}),
            atomos_json::json!({"file": "consoles/2-gw01-serial.log-start-2.gz",
                "inside": "gw01/serial.log", "machine": "gw01", "start": 2}),
            atomos_json::json!({"file": "consoles/3-gw01-serial.log-start-4.gz",
                "inside": "gw01/serial.log", "machine": "gw01", "start": 4}),
            atomos_json::json!({"file": "consoles/4-serial.log.gz",
                "inside": "serial.log", "machine": "the machine", "start": 1}),
            atomos_json::json!({"file": "consoles/5-consoles-2-gw02.serial.log.gz",
                "inside": "consoles/2/gw02.serial.log", "program": 2}),
        ]
    );
    let names: Vec<String> = own(&read, "evidence::again")
        .iter()
        .map(|event| event["name"].as_str().expect("a name").to_owned())
        .filter(|name| name.starts_with("start "))
        .collect();
    assert_eq!(
        names,
        [
            "start 1 of gw01",
            "start 1 of the machine",
            "start 2 of gw01",
            "start 4 of gw01"
        ],
        "a reset counts a start, as the record's phases do"
    );
    assert!(!record.join("left-out").exists());
}

/// Verifies: REQ-CI-6102. Technique: fault-injection. Oracle: specification.
#[test]
fn a_start_again_with_no_console_to_keep_is_said() {
    // Each failure of the move aside: the machine started again before
    // its console was ever written -- nothing to move -- and a console
    // whose place aside is taken by a directory the kernel will not
    // replace; each said in left-out with its own reason, never a file
    // of nothing, the next start's console kept.
    let (_directory, workspace, record) = places();
    begin_in("evidence::unwritten", &workspace, &record, Bounds::KEPT).expect("begun");
    let serial = workspace.join("serial.log");
    // Its daemon's line beside it, which says nothing here.
    std::fs::write(workspace.join(DAEMON_LOG), "").expect("written");
    drop(started(&serial, &workspace));
    drop(started(&serial, &workspace));
    std::fs::write(&serial, "the second boot\n").expect("written");
    std::fs::create_dir_all(workspace.join("serial.log.start-2/taken")).expect("made");
    drop(started(&serial, &workspace));
    std::fs::write(&serial, "the third boot\n").expect("written");
    end(true).expect("kept");
    let left_out = std::fs::read_to_string(record.join("left-out")).expect("said");
    let lines: Vec<&str> = left_out.lines().collect();
    assert_eq!(lines.len(), 2, "{left_out}");
    assert_eq!(
        lines[0],
        "serial.log, start 1 of the machine: no console was there to keep as it was \
         started again"
    );
    assert!(
        lines[1].starts_with(
            "serial.log, start 2 of the machine: its console could not be moved aside as \
             it was started again: "
        ),
        "{left_out}"
    );
    assert_eq!(
        unpacked(&record.join("consoles/3-serial.log-start-3.gz")),
        "the third boot\n"
    );
    assert!(!record.join("consoles/1-serial.log-start-1.gz").exists());
    assert!(!record.join("consoles/2-serial.log-start-2.gz").exists());
}

/// Verifies: REQ-CI-6102. Technique: partition. Oracle: specification.
#[test]
fn a_test_that_tells_its_case_keeps_its_record_under_the_case_s_name() {
    // Partition: the case told while the record runs, told before it
    // began, and none; an earlier record of the case taken away, the
    // other case's and the test's own left as they are.
    let (directory, workspace, record) = places();
    let named = |case: &str| directory.path().join(format!("record[{case}]"));
    std::fs::create_dir_all(named("v2").join("stale")).expect("an earlier record");
    begin_in("evidence::cased", &workspace, &record, Bounds::KEPT).expect("begun");
    cased("v2");
    end(true).expect("kept");
    assert!(named("v2").join("timeline.json").is_file());
    assert!(
        !named("v2").join("stale").exists(),
        "the earlier taken away"
    );
    assert!(!record.exists(), "kept under the case's name alone");

    cased("v3");
    begin_in("evidence::cased", &workspace, &record, Bounds::KEPT).expect("begun");
    end(false).expect("kept");
    assert!(named("v3").join("timeline.json").is_file());
    assert!(
        named("v2").join("timeline.json").is_file(),
        "the other case's"
    );

    // The next record of the same test, after a failed one, and no case.
    begin_in("evidence::cased", &workspace, &record, Bounds::KEPT).expect("begun");
    end(true).expect("kept");
    assert!(record.join("timeline.json").is_file());
    assert!(named("v3").join("timeline.json").is_file());
}

/// The load a test of the record meets: each reading's totals a
/// microsecond each more than the one before, for the host and the
/// test's group, with three other tests and two builds beside it.
fn load() -> Contention {
    static READ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let total = READ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    let pressure = Pressure {
        ten: 0.0,
        sixty: 0.0,
        total,
    };
    Contention {
        processors: Some(pressure),
        disks: Some(pressure),
        memory: None,
        beside: Some(Beside {
            processors: Some(pressure),
            disks: None,
            memory: None,
            tests: 3,
            builds: 2,
        }),
    }
}

/// Verifies: REQ-CI-6103. Technique: partition. Oracle: specification.
#[test]
fn a_record_says_where_its_test_ran_and_the_load_it_met() {
    // Partition of what a reading holds: a wait read and one not, the
    // host's and the test's, and what ran beside it. Oracle: the record's
    // metadata event of its host, its processors and its workspace, and
    // the counters of each reading, the last at the test's end -- one
    // where the test is quicker than a reading's interval, more where a
    // loaded machine holds it longer, each the same: the totals grow by a
    // microsecond a reading.
    let (_directory, workspace, record) = places();
    begin_timed(
        "evidence::loaded",
        &workspace,
        &record,
        (Bounds::KEPT, Instant::now, load),
    )
    .expect("begun");
    end(true).expect("kept");
    let read = events(&record.join("timeline.json"));
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").expect("a host's name");
    let processors = std::thread::available_parallelism().expect("processors");
    assert_eq!(
        described(&read, super::RECORD),
        [atomos_json::json!({
            "host": host.trim(),
            "package": "atomos-testkit",
            "processors": processors.get(),
            "workspace": workspace.display().to_string(),
        })]
    );
    let counted = |name: &str, each: atomos_json::Value| {
        let readings: Vec<atomos_json::Value> = read
            .iter()
            .filter(|event| event["ph"] == "C" && event["name"] == name)
            .map(|event| event["args"].clone())
            .collect();
        assert!(
            !readings.is_empty() && readings.iter().all(|reading| *reading == each),
            "{name}: {readings:?}"
        );
    };
    counted(
        super::HOST_WAITED,
        atomos_json::json!({"processors": 1, "disks": 1}),
    );
    counted(super::TEST_WAITED, atomos_json::json!({"processors": 1}));
    counted(super::BESIDE, atomos_json::json!({"tests": 3, "builds": 2}));
}
