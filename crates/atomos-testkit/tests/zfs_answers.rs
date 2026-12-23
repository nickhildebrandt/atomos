// SPDX-License-Identifier: Apache-2.0

//! Each kind of call the backup's programs make of `zfs`
//! (`atomos_testkit::zfs_answers::STEPS`), made of a `zfs` below a dataset
//! of their own and held to what OpenZFS answered when they were recorded
//! (Q-454, decision 0058): the differential oracle of the model of `zfs`
//! the programs' tests run against (`data/zfs-answers/model/zfs`), which
//! every host holds, and of a machine's OpenZFS, which only a machine with
//! a pool holds -- a QEMU test hands this target's program to the pooled
//! machine, built by `cargo test --no-run`, and runs
//! [`openzfs_answers_as_recorded_where_a_dataset_is_handed`] there as root,
//! the dataset handed by [`BELOW`] (`atomos-cli`,
//! `tests/acceptance/pooled.rs`).
//!
//! The calls are made here, each a program started with its arguments as
//! they are -- no shell stands between -- and a pipeline two programs
//! joined by a pipe; the module says what they answered.

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::Path;
use std::process::{Command, Stdio};

use atomos_testkit::run::command;
use atomos_testkit::zfs_answers::{
    ANSWERS, ONE, Otherwise, STEPS, Said, Step, arguments, ended, held,
};

/// The variable a machine's dataset is handed in by, which the calls are
/// made below.
const BELOW: &str = "ATOMOS_ZFS_ANSWERS_BELOW";

/// The model of `zfs`.
const MODEL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/data/zfs-answers/model/zfs");

/// The calls of [`STEPS`] made of `zfs` -- each a new command of it --
/// below the dataset `root`, the key and what each call said kept in a
/// directory of the test's own: the transcript, normalised. `root` is
/// destroyed before the first call and after the last, however the calls
/// end.
fn played(zfs: &dyn Fn() -> Command, root: &str) -> String {
    let work = tempfile::Builder::new()
        .prefix("atomos-zfs-answers-")
        .tempdir()
        .expect("a directory of the test's own");
    let place = work.path().display().to_string();
    let cleared = Cleared { zfs, root };
    cleared.clear();
    keyed(&work.path().join("key"));
    let mut said = Said::below(root, &place);
    for step in STEPS {
        match *step {
            Step::Call {
                words,
                own,
                ordered,
            } => {
                said.line(&format!("$ zfs {words}"));
                let out = zfs()
                    .args(arguments(words, root, &place))
                    .stdin(Stdio::null())
                    .output()
                    .unwrap_or_else(|error| panic!("zfs {words}: {}", atomos_error::said(&error)));
                said.printed(&String::from_utf8_lossy(&out.stdout), own, ordered);
                said.complained(&String::from_utf8_lossy(&out.stderr));
                said.line(&format!("exit {}", ended(out.status)));
            }
            Step::Piped { send, receive } => {
                said.line(&format!("$ zfs {send} | zfs {receive}"));
                let answered = sent(
                    zfs,
                    [send, receive].map(|words| arguments(words, root, &place)),
                    work.path(),
                );
                said.complained(&answered.sent_complained);
                said.line(&format!("sent {}", answered.sent));
                said.printed(&answered.printed, &[], true);
                said.complained(&answered.complained);
                said.line(&format!("exit {}", answered.received));
            }
        }
    }
    drop(cleared);
    said.transcript()
}

/// The dataset the calls are made below, destroyed -- the hold its first
/// snapshot may have been left with let go first -- when this goes, a
/// failed test's among them.
struct Cleared<'a> {
    /// The `zfs` it is destroyed by.
    zfs: &'a dyn Fn() -> Command,
    /// The dataset.
    root: &'a str,
}

impl Cleared<'_> {
    /// The dataset destroyed, whatever `zfs` says of it.
    fn clear(&self) {
        let snapshot = format!("{}/data@{ONE}", self.root);
        for words in [
            &["release", "atomos-newest", snapshot.as_str()][..],
            &["destroy", "-r", self.root],
        ] {
            // Nothing to destroy is as good as destroyed: what it said is
            // nobody's.
            let _ = (self.zfs)()
                .args(words)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

impl Drop for Cleared<'_> {
    fn drop(&mut self) {
        self.clear();
    }
}

/// 32 random bytes written at `key`, only its owner's, a key that was not
/// there before.
fn keyed(key: &Path) {
    let mut bytes = [0_u8; 32];
    File::open("/dev/urandom")
        .and_then(|mut random| random.read_exact(&mut bytes))
        .expect("32 random bytes");
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(key)
        .and_then(|mut file| file.write_all(&bytes))
        .expect("the key written");
}

/// What a pipeline answered.
struct Answered {
    /// What the send complained of.
    sent_complained: String,
    /// How the send ended.
    sent: i32,
    /// What the receive printed.
    printed: String,
    /// What the receive complained of.
    complained: String,
    /// How the receive ended.
    received: i32,
}

/// `zfs <send> | zfs <receive>`, `words` the two calls' arguments, what
/// each said kept in `work`'s files: the stream the receive left -- it
/// refuses one at its first record -- read to its end, so that the send
/// ends as it would have, not by a pipe closed under it, then the send
/// waited for.
fn sent(zfs: &dyn Fn() -> Command, words: [Vec<String>; 2], work: &Path) -> Answered {
    let [sending_words, receiving_words] = words;
    let file = |name: &str| File::create(work.join(name)).expect("a file of the work's");
    let (mut stream, into) = std::io::pipe().expect("a pipe");
    let mut sending = zfs()
        .args(sending_words)
        .stdin(Stdio::null())
        .stdout(into)
        .stderr(file("sent"))
        .spawn()
        .expect("the send started");
    let received = zfs()
        .args(receiving_words)
        .stdin(stream.try_clone().expect("the pipe's end"))
        .stdout(file("out"))
        .stderr(file("err"))
        .status()
        .expect("the receive ran");
    std::io::copy(&mut stream, &mut std::io::sink()).expect("the stream read to its end");
    let sent = sending.wait().expect("the send ended");
    let read = |name: &str| {
        String::from_utf8_lossy(&std::fs::read(work.join(name)).expect("a file of the work's"))
            .into_owned()
    };
    Answered {
        sent_complained: read("sent"),
        sent: ended(sent),
        printed: read("out"),
        complained: read("err"),
        received: ended(received),
    }
}

/// The model of `zfs` in the state `state`, its pool `backups` made.
fn the_model(state: &Path) -> impl Fn() -> Command {
    let state = state.to_owned();
    let model = move || {
        let mut zfs = command(MODEL);
        zfs.env("S", &state);
        zfs
    };
    let pool = model()
        .args(["create", "backups"])
        .output()
        .expect("the model runs");
    assert!(pool.status.success(), "{pool:?}");
    model
}

/// Requirement: Q-454, the model the backup's programs' tests run against
/// answers as OpenZFS does. Technique: differential testing. Oracle: the
/// answers recorded from OpenZFS.
#[test]
fn the_model_of_zfs_answers_each_call_the_programs_make_as_openzfs_answered_it() {
    let state = tempfile::tempdir().expect("a directory of the test's own");
    let transcript = played(&the_model(state.path()), "backups/atomos-zfs-answers");
    if let Err(otherwise) = held(&transcript, ANSWERS) {
        panic!("{}\n\n{transcript}", atomos_error::said(&otherwise));
    }
}

/// Technique: fault injection, one call refused. The model refuses the
/// call a file of its state's `fails` names, with what the file says: the
/// root's encryption, asked at the recording's line 27, is refused, so the
/// line after it -- `> off` recorded -- is named, and nothing before it.
#[test]
fn a_call_the_model_refuses_is_named_at_the_first_line_that_differs() {
    let state = tempfile::tempdir().expect("a directory of the test's own");
    let fails = state.path().join("fails");
    std::fs::create_dir(&fails).expect("made");
    std::fs::write(
        fails.join("get_-H_-o_value_encryption_backups_atomos-zfs-answers"),
        "refused\n",
    )
    .expect("written");
    let transcript = played(&the_model(state.path()), "backups/atomos-zfs-answers");
    let otherwise = held(&transcript, ANSWERS).expect_err("a call refused");
    assert_eq!(
        otherwise,
        Otherwise::Differs {
            line: 28,
            answered: "! refused".to_owned(),
            recorded: Some("> off".to_owned()),
        }
    );
    assert!(transcript.contains("$ zfs get -H -o value encryption ROOT\n! refused\nexit 1\n"));
}

/// Technique: a `zfs` that prints nothing and ends well. Every step is
/// said, each with how it ended: the transcript's shape, without a pool.
#[test]
fn a_zfs_that_answers_nothing_is_said_step_by_step() {
    let transcript = played(&|| command("true"), "p/r");
    let expected = STEPS.iter().fold(String::new(), |expected, step| {
        expected
            + &match *step {
                Step::Call { words, .. } => format!("$ zfs {words}\nexit 0\n"),
                Step::Piped { send, receive } => {
                    format!("$ zfs {send} | zfs {receive}\nsent 0\nexit 0\n")
                }
            }
    });
    assert_eq!(transcript, expected);
}

/// Requirement: Q-454, OpenZFS of this release answers the calls as it
/// did when they were recorded. Technique: differential testing, on the
/// machine with a pool a QEMU test hands this program to, as root, the
/// dataset the calls are made below handed by [`BELOW`]. Oracle: the
/// answers recorded. Where no dataset is handed, OpenZFS is not here to
/// be asked: ZFS's device is not there either, or the test fails saying
/// how to ask it.
#[test]
fn openzfs_answers_as_recorded_where_a_dataset_is_handed() {
    let Some(root) = std::env::var_os(BELOW) else {
        assert!(
            !Path::new("/dev/zfs").exists(),
            "this machine has ZFS: hand a dataset to make the calls below in {BELOW}"
        );
        return;
    };
    let root = root.to_string_lossy();
    let transcript = played(&|| command("zfs"), &root);
    if let Err(otherwise) = held(&transcript, ANSWERS) {
        panic!("{}\n\n{transcript}", atomos_error::said(&otherwise));
    }
}
