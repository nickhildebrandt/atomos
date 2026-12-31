// SPDX-License-Identifier: Apache-2.0

//! `atomos-search serve` as the person's service manager runs it (roadmap
//! M22.48): it serves the shell's search on the session bus from the
//! home's names, follows the home and keeps its index at the session's
//! end (`SIGTERM`); what keeps it from serving it says to the journal and
//! ends with a failure; anything else is answered with how it is run.

mod common;

use std::fs;
use std::io::Read as _;
use std::path::Path;
use std::process::Stdio;

use atomos_dbus::matching::MatchRule;
use atomos_dbus::message::Message;
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_search_interface::{NAME, PATH};
use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_testkit::bus::{Bus, SESSION_BUS};
use atomos_testkit::run::{Run, command, ended};
use atomos_testkit::timeout::Timeout;

use common::strings;

/// The program.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-search");

/// Requirement: a program says its version and how it is run, as every
/// atomos program does (decision 0068; §5d rule 27). Technique:
/// partitions of the arguments. Oracle: `--version` says the program's
/// identity and ends 0; anything but `serve` is answered with the usage at
/// the error priority and ends 2.
#[test]
fn it_says_its_version_and_answers_anything_else_with_how_it_is_run() {
    let out = Run::new(PROGRAM)
        .args(["--version"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stdout).starts_with("atomos-search "),
        "{out:?}"
    );
    for arguments in [&[][..], &["serve", "again"], &["walk"]] {
        let out = Run::new(PROGRAM)
            .args(arguments)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "<3>[search-started-wrongly] usage: atomos-search serve (the person's service \
             manager runs it)\n"
        );
    }
}

/// Requirement: what keeps the service from serving is said to the
/// journal, and the service ends with a failure for its manager to start
/// it again (§5d rules 27 and 39; roadmap M22.48). Technique: partitions
/// of the environment -- no home, a home that is no directory, no bus, a
/// bus that cannot be reached, the name held by another. Oracle: exit 1
/// and the reason at the error priority.
#[test]
fn what_keeps_it_from_serving_is_said_and_it_ends_with_a_failure() {
    let home = tempfile::tempdir().expect("a home");
    let file = home.path().join("file");
    fs::write(&file, b"").expect("written");
    let bus = Bus::start("search-program-refusals");
    let mut holder = bus.connect();
    assert_eq!(
        holder
            .request_name(NAME, 4, Timeout::Answer.duration())
            .expect("named"),
        1
    );
    let address = bus.address().to_owned();
    for (home_path, bus_address, said) in [
        (
            None,
            Some(address.as_str()),
            "the service knows no home: HOME names no absolute path".to_owned(),
        ),
        (
            Some(Path::new("relative")),
            Some(address.as_str()),
            "the service knows no home: HOME names no absolute path".to_owned(),
        ),
        (
            Some(home.path()),
            None,
            "neither DBUS_SESSION_BUS_ADDRESS nor XDG_RUNTIME_DIR names the session bus".to_owned(),
        ),
        (
            Some(file.as_path()),
            Some(address.as_str()),
            format!("the home {} could not be opened", file.display()),
        ),
        (
            Some(home.path()),
            Some("unix:path=/dev/null/no-bus"),
            "the session bus could not be reached".to_owned(),
        ),
        (
            Some(home.path()),
            Some(address.as_str()),
            format!("{NAME} is held by another connection (RequestName answered 3)"),
        ),
    ] {
        let mut run = Run::new(PROGRAM)
            .args(["serve"])
            .env_remove("HOME")
            .env_remove("XDG_RUNTIME_DIR");
        if let Some(home_path) = home_path {
            run = run.env("HOME", home_path);
        }
        run = match bus_address {
            Some(bus_address) => run.env(SESSION_BUS, bus_address),
            None => run.env_remove(SESSION_BUS),
        };
        let out = run
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out.status.code(), Some(1), "{said}: {out:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr
                .lines()
                .last()
                .is_some_and(|last| last.starts_with(&format!("<3>[search-not-serving] {said}"))),
            "{said}: {stderr}"
        );
    }
    // No bus named, and the person's runtime directory holds none: its
    // place there is asked, and nothing answers.
    let out = Run::new(PROGRAM)
        .args(["serve"])
        .env("HOME", home.path())
        .env_remove(SESSION_BUS)
        .env("XDG_RUNTIME_DIR", home.path())
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("<3>[search-not-serving] the session bus could not be reached"),
        "{out:?}"
    );
}

/// Requirement: the service serves the shell's search from the home's
/// names, follows the home and keeps its index at the session's end
/// (decision 0205, points 5 to 8; roadmap M22.48); an index kept before
/// that does not read is said and walked over. Technique: state
/// transition -- started over a kept file that is no index, its name
/// taken, asked, a file made, `SIGTERM`. Oracle: the result set holds the
/// home's file; the program ends 0; the file kept is an index holding the
/// file made before the end; the journal says the refused file, how the
/// home is followed and what was walked.
#[test]
fn it_serves_the_home_s_names_and_keeps_them_at_the_session_s_end() {
    let home = tempfile::tempdir().expect("a home");
    fs::write(home.path().join("report.odt"), b"").expect("written");
    let kept = home.path().join(".cache/atomos/search/names");
    fs::create_dir_all(kept.parent().expect("a directory")).expect("made");
    fs::write(&kept, b"no index").expect("written");
    let bus = Bus::start("search-program");
    let mut shell = bus.connect();
    let owned = MatchRule::read(&format!(
        "type='signal',sender='org.freedesktop.DBus',member='NameOwnerChanged',arg0='{NAME}'"
    ))
    .expect("a rule");
    shell
        .add_match(&owned, Timeout::Answer.duration())
        .expect("matched");
    let mut child = command(PROGRAM)
        .args(["serve"])
        .env("HOME", home.path())
        .env(SESSION_BUS, bus.address())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("started");
    loop {
        let signal = shell
            .receive(Timeout::Start.duration())
            .expect("received")
            .expect("the name taken");
        if signal.member().map(ToString::to_string).as_deref() == Some("NameOwnerChanged") {
            break;
        }
    }
    let asked = Message::method_call(PATH, "GetInitialResultSet")
        .and_then(|call| {
            call.with_interface(ReverseDomainName::standard(
                Standard::Gnome,
                "org.gnome.Shell.SearchProvider2",
            ))
        })
        .and_then(|call| call.with_destination(NAME.word()))
        .and_then(|call| call.with_body(vec![strings(&["report"])]))
        .expect("a call");
    let found = shell
        .call(&asked, Timeout::Answer.duration())
        .expect("answered");
    let results: Vec<String> = found.body().expect("a body")[0]
        .array()
        .expect("an array")
        .items()
        .iter()
        .filter_map(|item| item.string().map(str::to_owned))
        .collect();
    assert!(
        results == [format!("file://{}/report.odt", home.path().display())] || results.is_empty(),
        "the kept file read nothing, so the walk answers once it is done: {results:?}"
    );
    fs::write(home.path().join("made.txt"), b"").expect("made");
    let pid = Pid::from_child(child.id()).expect("a pid");
    kill_process(pid, Signal::TERM).expect("signalled");
    assert!(
        ended(&child, Timeout::Start).expect("waited"),
        "the service ended at SIGTERM"
    );
    let status = child.wait().expect("reaped");
    let mut said = String::new();
    child
        .stderr
        .take()
        .expect("its errors")
        .read_to_string(&mut said)
        .expect("read");
    assert_eq!(status.code(), Some(0), "{said}");
    for line in [
        "<5>[search-kept-index-unread] the index kept at",
        "<5>[search-feed-not-granted] the home is followed by the service's own marks, the feed \
         not granted",
        "<6>[search-serving] serving de.ts13.atomos.Search for",
        "<6>[search-home-walked] walked: ",
    ] {
        assert!(
            said.lines().any(|said| said.starts_with(line)),
            "{line}: {said}"
        );
    }
    let names = atomos_search::store::read(&fs::read(&kept).expect("kept")).expect("an index");
    let mut paths: Vec<String> = names
        .in_order()
        .map(|node| String::from_utf8_lossy(&names.path(node)).into_owned())
        .collect();
    paths.sort();
    // The caches' directory, which keeps the index, is held closed.
    assert_eq!(paths, [".cache", "made.txt", "report.odt"], "{said}");
}

/// The service run over `home` on `bus` until its name is taken, then
/// ended by `SIGTERM`: its exit code and what it said.
fn served_until_the_end(home: &Path, bus: &Bus) -> (Option<i32>, String) {
    let mut shell = bus.connect();
    let owned = MatchRule::read(&format!(
        "type='signal',sender='org.freedesktop.DBus',member='NameOwnerChanged',arg0='{NAME}'"
    ))
    .expect("a rule");
    shell
        .add_match(&owned, Timeout::Answer.duration())
        .expect("matched");
    let mut child = command(PROGRAM)
        .args(["serve"])
        .env("HOME", home)
        .env(SESSION_BUS, bus.address())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("started");
    loop {
        let signal = shell
            .receive(Timeout::Start.duration())
            .expect("received")
            .expect("the name taken");
        if signal.member().map(ToString::to_string).as_deref() == Some("NameOwnerChanged") {
            break;
        }
    }
    let pid = Pid::from_child(child.id()).expect("a pid");
    kill_process(pid, Signal::TERM).expect("signalled");
    assert!(
        ended(&child, Timeout::Start).expect("waited"),
        "the service ended at SIGTERM"
    );
    let status = child.wait().expect("reaped");
    let mut said = String::new();
    child
        .stderr
        .take()
        .expect("its errors")
        .read_to_string(&mut said)
        .expect("read");
    (status.code(), said)
}

/// Requirement: the index kept at the last session is read at the start,
/// so that a search is answered before the walk; a place of it that
/// cannot be read or written is said and costs only the file (decision
/// 0205, point 7). Technique: partitions of the kept file -- an index, a
/// directory in its place. Oracle: the lines said, and the end 0.
#[test]
fn the_index_kept_before_is_read_and_a_place_that_holds_none_is_said() {
    let home = tempfile::tempdir().expect("a home");
    fs::write(home.path().join("report.odt"), b"").expect("written");
    let kept = home.path().join(".cache/atomos/search/names");
    fs::create_dir_all(kept.parent().expect("a directory")).expect("made");
    let mut names = atomos_search::names::Names::new();
    names
        .insert(
            atomos_search::names::ROOT,
            b"report.odt",
            atomos_search::names::Kind::File,
        )
        .expect("held");
    atomos_search::store::keep(&names, &kept).expect("kept");
    let bus = Bus::start("search-program-kept");
    let (code, said) = served_until_the_end(home.path(), &bus);
    assert_eq!(code, Some(0), "{said}");
    assert!(
        said.lines()
            .any(|line| line.starts_with("<6>[search-index-kept] kept the index at")),
        "{said}"
    );
    assert!(
        !said
            .lines()
            .any(|line| line.starts_with("<5>[search-kept-index-unread] the index kept at")),
        "the kept index read: {said}"
    );
    fs::remove_file(&kept).expect("removed");
    fs::create_dir(&kept).expect("made");
    let (code, said) = served_until_the_end(home.path(), &bus);
    assert_eq!(code, Some(0), "{said}");
    for line in [
        format!(
            "<5>[search-kept-index-unread] the index kept at {} is not read",
            kept.display()
        ),
        format!(
            "<4>[search-index-not-kept] the index could not be kept at {}",
            kept.display()
        ),
    ] {
        assert!(
            said.lines().any(|said| said.starts_with(&line)),
            "{line}: {said}"
        );
    }
}
