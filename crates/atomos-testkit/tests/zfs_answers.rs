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
//! a parent dataset handed by [`BELOW`] (`atomos-cli`,
//! `tests/acceptance/pooled.rs`). The calls make a fresh dataset of their
//! own below it, refused where it is there already, and destroy only that:
//! the dataset handed is never touched.
//!
//! The calls are made here, each a program started with its arguments as
//! they are -- no shell stands between -- and a pipeline two programs
//! joined by a pipe; the module says what they answered.

use std::fs::{File, OpenOptions};
use std::io::{Read as _, Write as _};
use std::path::Path;
use std::process::Stdio;

use atomos_testkit::run::{Command, command, reaped};
use atomos_testkit::timeout::Timeout;
use atomos_testkit::zfs_answers::{
    ANSWERS, ONE, Otherwise, STEPS, Said, Step, arguments, ended, held,
};

/// The variable a machine's dataset is handed in by: the parent the calls'
/// own dataset is made fresh below, never itself touched.
const BELOW: &str = "ATOMOS_ZFS_ANSWERS_BELOW";

/// The model of `zfs`.
const MODEL: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/data/zfs-answers/model/zfs");

/// A dataset of the calls' own below `parent`, its name not there before:
/// `atomos-zfs-answers-` and 16 random hexadecimal digits.
fn fresh(parent: &str) -> String {
    let mut bytes = [0_u8; 8];
    File::open("/dev/urandom")
        .and_then(|mut random| random.read_exact(&mut bytes))
        .expect("8 random bytes");
    let digits = u64::from_be_bytes(bytes);
    format!("{parent}/atomos-zfs-answers-{digits:016x}")
}

/// The calls of [`STEPS`] made of `zfs` -- each a new command of it --
/// below the dataset `root`, the key and what each call said kept in a
/// directory of the test's own: the transcript, normalised. The first call
/// makes `root`, without `-p`; where it is refused -- `root` there already
/// -- the test fails and nothing is destroyed. Only a `root` this made is
/// destroyed, after the last call, however the calls end.
fn played(zfs: &dyn Fn() -> Command, root: &str) -> String {
    let work = tempfile::Builder::new()
        .prefix("atomos-zfs-answers-")
        .tempdir()
        .expect("a directory of the test's own");
    let place = work.path().display().to_string();
    keyed(&work.path().join("key"));
    let mut said = Said::below(root, &place);
    let mut cleared = None;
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
                if cleared.is_none() {
                    assert!(
                        out.status.success(),
                        "{root} was not made fresh, so nothing is touched: zfs {words} said {}",
                        String::from_utf8_lossy(&out.stderr)
                    );
                    cleared = Some(Cleared {
                        zfs,
                        root,
                        armed: true,
                    });
                }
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
    if let Some(mut cleared) = cleared {
        cleared.armed = false;
        assert!(
            cleared.clear(),
            "{root}, made for the calls, was not destroyed"
        );
    }
    said.transcript()
}

/// The dataset the calls made for themselves, destroyed -- the hold its
/// first snapshot may have been left with let go first -- when this goes
/// armed, a failed test's.
struct Cleared<'a> {
    /// The `zfs` it is destroyed by.
    zfs: &'a dyn Fn() -> Command,
    /// The dataset, made by the calls' first.
    root: &'a str,
    /// Whether going destroys it: a test that ends well destroys it itself
    /// and holds it destroyed.
    armed: bool,
}

impl Cleared<'_> {
    /// The dataset destroyed: whether `zfs destroy -r` ended well. The
    /// release before it may find no hold to let go, which is as good.
    fn clear(&self) -> bool {
        let snapshot = format!("{}/data@{ONE}", self.root);
        let quiet = |words: &[&str]| {
            (self.zfs)()
                .args(words)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|status| status.success())
        };
        quiet(&["release", "atomos-newest", snapshot.as_str()]);
        quiet(&["destroy", "-r", self.root])
    }
}

impl Drop for Cleared<'_> {
    fn drop(&mut self) {
        if self.armed {
            // A test failing already: what the destroy said cannot be held
            // to more than that.
            self.clear();
        }
    }
}

/// 32 random bytes written at `key`, only its owner's, a key that was not
/// there before.
fn keyed(key: &Path) {
    let mut bytes = [0_u8; 32];
    File::open("/dev/urandom")
        .and_then(|mut random| random.read_exact(&mut bytes))
        .expect("32 random bytes");
    atomos_testkit::mode::creating(OpenOptions::new().write(true).create_new(true), 0o600)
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
    let sent = reaped(&mut sending, Timeout::Answer).expect("the send ended");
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

/// The names of the datasets at and below `dataset` in the model's state.
fn listed(zfs: &dyn Fn() -> Command, dataset: &str) -> String {
    let out = zfs()
        .args(["list", "-H", "-o", "name", "-r", dataset])
        .output()
        .expect("the model runs");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The safety requirement of a test handed a machine's dataset: the calls
/// make their dataset themselves, so the first is a `create` of the root
/// alone, without `-p`, which ZFS refuses for a dataset that is there.
#[test]
fn the_calls_first_make_their_root_and_nothing_else() {
    assert!(
        matches!(
            STEPS.first(),
            Some(Step::Call {
                words: "create -u -o canmount=off -o mountpoint=none ROOT",
                ..
            })
        ),
        "{:?}",
        STEPS.first()
    );
}

/// Technique: fault injection, a root that is there already, a dataset
/// below it. The calls stop at the first, which ZFS refuses, and destroy
/// nothing: the root and what is below it are left whole.
#[test]
fn a_root_there_already_is_refused_and_left_whole() {
    let state = tempfile::tempdir().expect("a directory of the test's own");
    let model = the_model(state.path());
    for dataset in ["backups/taken", "backups/taken/inside"] {
        let made = model()
            .args(["create", "-u", dataset])
            .status()
            .expect("the model runs");
        assert!(made.success(), "{dataset}");
    }
    let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        played(&model, "backups/taken")
    }));
    let said = refused.expect_err("a root there already is refused");
    let said = said.downcast_ref::<String>().map_or("", String::as_str);
    assert!(
        said.contains("backups/taken was not made fresh, so nothing is touched"),
        "{said}"
    );
    assert_eq!(
        listed(&model, "backups/taken"),
        "backups/taken\nbackups/taken/inside\n"
    );
    let calls = std::fs::read_to_string(state.path().join("calls")).expect("the calls");
    assert!(
        !calls.contains("destroy") && !calls.contains("release"),
        "{calls}"
    );
}

/// Technique: the parent a machine hands, a sibling below it. The calls
/// are made below a fresh dataset of their own beneath the parent, every
/// destroy names only it, and the parent and the sibling are left as they
/// were.
#[test]
fn below_a_parent_handed_only_the_calls_own_fresh_dataset_is_destroyed() {
    let state = tempfile::tempdir().expect("a directory of the test's own");
    let model = the_model(state.path());
    for dataset in ["backups/handed", "backups/handed/sibling"] {
        let made = model()
            .args(["create", "-u", dataset])
            .status()
            .expect("the model runs");
        assert!(made.success(), "{dataset}");
    }
    let root = fresh("backups/handed");
    let digits = root
        .strip_prefix("backups/handed/atomos-zfs-answers-")
        .expect("a dataset below the parent");
    assert!(
        digits.len() == 16 && digits.bytes().all(|digit| digit.is_ascii_hexdigit()),
        "{root}"
    );
    assert_ne!(root, fresh("backups/handed"), "each name fresh");
    let transcript = played(&model, &root);
    if let Err(otherwise) = held(&transcript, ANSWERS) {
        panic!("{}\n\n{transcript}", atomos_error::said(&otherwise));
    }
    assert_eq!(
        listed(&model, "backups/handed"),
        "backups/handed\nbackups/handed/sibling\n"
    );
    let calls = std::fs::read_to_string(state.path().join("calls")).expect("the calls");
    let destroys: Vec<&str> = calls
        .lines()
        .filter(|call| call.starts_with("zfs destroy"))
        .collect();
    assert!(
        !destroys.is_empty()
            && destroys.iter().all(|call| call
                .rsplit(' ')
                .next()
                .is_some_and(|it| it.starts_with(&root))),
        "{destroys:?}"
    );
}

/// Requirement: Q-454, OpenZFS of this release answers the calls as it
/// did when they were recorded. Technique: differential testing, on the
/// machine with a pool a QEMU test hands this program to, as root, the
/// parent the calls make their fresh dataset below handed by [`BELOW`].
/// Oracle: the answers recorded. Where no parent is handed, OpenZFS is not
/// here to be asked: ZFS's device is not there either, or the test fails
/// saying how to ask it.
#[test]
fn openzfs_answers_as_recorded_where_a_dataset_is_handed() {
    let Some(parent) = std::env::var_os(BELOW) else {
        assert!(
            !Path::new("/dev/zfs").exists(),
            "this machine has ZFS: hand a parent dataset in {BELOW}; the calls make a fresh \
             dataset of their own below it and destroy only that"
        );
        return;
    };
    let root = fresh(&parent.to_string_lossy());
    let transcript = played(&|| command("zfs"), &root);
    if let Err(otherwise) = held(&transcript, ANSWERS) {
        panic!("{}\n\n{transcript}", atomos_error::said(&otherwise));
    }
}
