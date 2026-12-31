// SPDX-License-Identifier: Apache-2.0

//! `atomos-testd take-memory`, the hog of `exhaustion:out_of_memory`
//! (decision 0354): it takes memory until its decoy ends, until a process
//! it keeps ends, or until its time is over, and says which, each in an
//! exit status of its own; and it is refused what it cannot watch or is not
//! told whole. Here the decoy and the kept processes are holders of the
//! daemon's own (`fill-memory --held`), each ended by the test where the
//! kernel's killer would end it, and every wait is for the hog's end, never
//! for a while.

use std::process::Output;

use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_testkit::run::{Kept, Run};
use atomos_testkit::timeout::Timeout;

/// The daemon.
const TESTD: &str = env!("CARGO_BIN_EXE_atomos-testd");

/// A process for the hog to watch: a holder of a mebibyte, until it is
/// ended -- kept by the starter the testkit keeps a program beside a test
/// with, killed and reaped as it is dropped.
fn holder() -> Kept {
    Kept::started(TESTD, ["fill-memory", "--held", "1"])
        .unwrap_or_else(|error| panic!("a holder: {}", atomos_error::said(&error)))
}

/// `holder`'s process.
fn pid(holder: &Kept) -> Pid {
    Pid::from_raw(i32::try_from(holder.id()).expect("a pid")).expect("a pid")
}

/// `holder` ended by `SIGKILL`, as the kernel's killer ends a process, and
/// left unreaped until it is dropped: the hog opens its process still, as
/// it would a process the killer ended.
fn killed(holder: &Kept) {
    kill_process(pid(holder), Signal::KILL).expect("SIGKILL sent");
}

/// The hog started with `arguments`, its end waited for within
/// [`Timeout::Answer`] and its words read.
fn hog(arguments: &[String]) -> Output {
    Run::new(TESTD)
        .args(std::iter::once("take-memory").chain(arguments.iter().map(String::as_str)))
        .timeout(Timeout::Answer)
        .output()
        .unwrap_or_else(|error| panic!("the hog: {}", atomos_error::said(&error)))
}

/// What the hog said on its standard output, a line.
fn the_hog_s_line(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).trim_end().to_owned()
}

/// The hog, told `seconds` and `pace` and to watch `decoy` and `kept`,
/// started on a thread of its own, so that the test ends one of them
/// while it takes.
fn taking(seconds: u32, pace: u32, decoy: &Kept, kept: &Kept) -> std::thread::JoinHandle<Output> {
    let arguments = vec![
        seconds.to_string(),
        pace.to_string(),
        decoy.id().to_string(),
        kept.id().to_string(),
    ];
    std::thread::spawn(move || hog(&arguments))
}

/// Requirement: the hog stops at its decoy's end, says what it took and
/// ends well. Technique: the decoy ended while the hog takes. Oracle: the
/// usage's exit status 0 and its line.
#[test]
fn the_hog_stops_at_its_decoy_s_end_and_ends_well() {
    let (decoy, kept) = (holder(), holder());
    let decoy_id = decoy.id();
    let hog = taking(60, 16, &decoy, &kept);
    killed(&decoy);
    let out = hog.join().expect("the hog's thread");
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    let line = the_hog_s_line(&out);
    let taken: usize = line
        .strip_prefix("atomos-testd took ")
        .and_then(|rest| {
            rest.strip_suffix(&format!(
                " MiB: the kernel ended the decoy, process {decoy_id}"
            ))
        })
        .and_then(|taken| taken.parse().ok())
        .unwrap_or_else(|| panic!("{line}"));
    // At 16 MiB a second it took no more than its pace let it over the
    // answer's time.
    assert!(
        taken <= 16 * usize::try_from(Timeout::Answer.duration().as_secs() + 1).expect("seconds"),
        "{line}"
    );
}

/// Requirement: the hog stops at the end of a process it keeps, says
/// which, and ends with its own status. Technique: the kept process ended
/// while the hog takes, its decoy running. Oracle: exit status 3 and its
/// line.
#[test]
fn the_hog_stops_at_a_kept_process_s_end_and_names_it() {
    let (decoy, kept) = (holder(), holder());
    let kept_id = kept.id();
    let hog = taking(60, 16, &decoy, &kept);
    killed(&kept);
    let out = hog.join().expect("the hog's thread");
    assert_eq!(out.status.code(), Some(3), "{out:?}");
    let line = the_hog_s_line(&out);
    assert!(
        line.starts_with("atomos-testd took ")
            && line.ends_with(&format!(" MiB: process {kept_id}, which was kept, ended")),
        "{line}"
    );
}

/// Requirement: the hog takes no longer than its time, at its pace, and
/// says that the kernel ended no decoy. Technique: a second at a mebibyte a
/// second, nothing ended. Oracle: exit status 2; a step at its start and
/// the one its pace makes due at the second's end.
#[test]
fn the_hog_ends_its_time_at_its_pace_and_says_no_decoy_ended() {
    let (decoy, kept) = (holder(), holder());
    let out = taking(1, 1, &decoy, &kept)
        .join()
        .expect("the hog's thread");
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    assert_eq!(
        the_hog_s_line(&out),
        // One step at once, the next due after a second -- by which the
        // time ran out.
        "atomos-testd took 1 MiB in 1 s, and the kernel ended no decoy"
    );
}

/// Requirement: a hog that cannot watch its decoy, or a process it keeps,
/// takes nothing, and says why; one not told whole is refused with its
/// usage. Technique: a process ID above any the kernel gives out, as the
/// decoy and as a kept process; and each word missing or no number.
/// Oracle: exit status 1 and its words.
#[test]
fn a_hog_that_cannot_watch_or_is_not_told_whole_takes_nothing() {
    let out = hog(&["5".to_owned(), "1".to_owned(), i32::MAX.to_string()]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let why = String::from_utf8_lossy(&out.stderr);
    assert!(
        why.starts_with(&format!(
            "take-memory: process {} could not be watched: ",
            i32::MAX
        )),
        "{why}"
    );
    assert!(out.stdout.is_empty(), "{out:?}");
    // A decoy it watches, and a kept process it cannot: nothing taken
    // either.
    let decoy = holder();
    let out = hog(&[
        "5".to_owned(),
        "1".to_owned(),
        decoy.id().to_string(),
        i32::MAX.to_string(),
    ]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let why = String::from_utf8_lossy(&out.stderr);
    assert!(
        why.starts_with(&format!(
            "take-memory: process {} could not be watched: ",
            i32::MAX
        )),
        "{why}"
    );
    assert!(out.stdout.is_empty(), "{out:?}");
    for arguments in [&[][..], &["5", "1"], &["5", "1", "nobody"]] {
        let out = hog(&arguments
            .iter()
            .map(|word| (*word).to_owned())
            .collect::<Vec<_>>());
        assert_eq!(out.status.code(), Some(1), "{arguments:?}: {out:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "take-memory: usage: take-memory <seconds> <mebibytes-a-second> <decoy> [<kept>...]\n"
        );
    }
}
