// SPDX-License-Identifier: Apache-2.0

//! What `atomos-media-policy` does run as a program: says its version, as
//! every atomos program does (decision 0068); takes no other argument; and
//! refuses to start, said, without the person's state home and runtime
//! directory its unit names, or where the daemon does not answer
//! there.

use atomos_journal::message::media_policy::{MEDIA_POLICY_ENDED, MEDIA_POLICY_NOT_STARTED};

/// The program.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-media-policy");

/// Verifies: decision 0068. Technique: specification based. Oracle: the
/// identity line every atomos program says.
#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = atomos_testkit::run::Run::new(PROGRAM)
        .args(["--version"])
        .output()
        .expect("the program runs");
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-media-policy"))
    );
}

/// The one entry `out` said on its standard error, asserted an error of
/// the policy's not starting: its text.
fn not_started(out: &std::process::Output) -> String {
    let said = String::from_utf8_lossy(&out.stderr);
    let text = said
        .strip_prefix(&format!("<3>[{}] ", MEDIA_POLICY_NOT_STARTED.id))
        .and_then(|text| text.strip_suffix('\n'))
        .unwrap_or_else(|| panic!("one error of {}: {said}", MEDIA_POLICY_NOT_STARTED.id));
    assert!(!text.contains('\n'), "{said}");
    text.to_owned()
}

/// Verifies: REQ-MEDIAPOLICY-11, §6 (a program says why it refuses).
/// Technique: fault injection, partition of what it is started with. Oracle: its exit status, the
/// message its entry is an instance of, and the cause it names; for an argument, the
/// command-line standard's refusal of an option its tree does not declare (D-20261223-0659-4).
#[test]
fn the_program_refuses_an_argument_and_what_its_unit_does_not_give_it() {
    let out = atomos_testkit::run::Run::new(PROGRAM)
        .args(["--play"])
        .output()
        .expect("the program runs");
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(said.contains("unrecognized option '--play'"), "{said}");

    let out = atomos_testkit::run::Run::new(PROGRAM)
        .env_remove("XDG_STATE_HOME")
        .output()
        .expect("the program runs");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(not_started(&out).contains("XDG_STATE_HOME"));

    let state = atomos_testkit::shallow::directory("media-policy-program")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let out = atomos_testkit::run::Run::new(PROGRAM)
        .env("XDG_STATE_HOME", state.path())
        .env_remove("XDG_RUNTIME_DIR")
        .output()
        .expect("the program runs");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(not_started(&out).contains("XDG_RUNTIME_DIR"));

    let out = atomos_testkit::run::Run::new(PROGRAM)
        .env("XDG_STATE_HOME", state.path())
        .env("XDG_RUNTIME_DIR", state.path().join("gone"))
        .output()
        .expect("the program runs");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(not_started(&out).contains("runtime directory"));

    // A runtime directory with no daemon in it: the daemon's socket is
    // not there to be connected to.
    let out = atomos_testkit::run::Run::new(PROGRAM)
        .env("XDG_STATE_HOME", state.path())
        .env("XDG_RUNTIME_DIR", state.path())
        .output()
        .expect("the program runs");
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(not_started(&out).contains("PipeWire's daemon"), "{out:?}");
}

/// Verifies: REQ-MEDIAPOLICY-11, REQ-MEDIAPOLICY-13. Technique: scenario,
/// the program started as its unit starts it against the person's daemon,
/// then the daemon ended. Oracle: what it told the service manager, its
/// exit status, and the entry it said why in.
#[test]
fn the_program_says_it_is_ready_and_ends_with_its_daemon_saying_why() {
    use std::io::Read as _;

    let daemon = atomos_testkit::pipewire::Daemon::started();
    let state = atomos_testkit::shallow::directory("media-policy-program")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let notify = state.path().join("notify");
    let systemd = std::os::unix::net::UnixDatagram::bind(&notify)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let mut child = atomos_testkit::run::orphanless(PROGRAM)
        .env("XDG_STATE_HOME", state.path())
        .env("XDG_RUNTIME_DIR", daemon.runtime())
        .env("NOTIFY_SOCKET", &notify)
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        atomos_testkit::peers::readable(&systemd, atomos_testkit::timeout::Timeout::Start),
        "the program said nothing to the service manager in time"
    );
    let mut told = [0_u8; 64];
    let length = systemd
        .recv(&mut told)
        .unwrap_or_else(|error| panic!("not ready in time: {}", atomos_error::said(&error)));
    assert_eq!(&told[..length], b"READY=1");

    drop(daemon);
    assert!(
        atomos_testkit::run::ended(&child, atomos_testkit::timeout::Timeout::Answer)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        "the program ends with its daemon"
    );
    let status = child
        .wait()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(status.code(), Some(1));
    let mut said = String::new();
    child
        .stderr
        .take()
        .expect("its standard error")
        .read_to_string(&mut said)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        said.contains(&format!("[{}] PipeWire's daemon", MEDIA_POLICY_ENDED.id)),
        "{said}"
    );
}
