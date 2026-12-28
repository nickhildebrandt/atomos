// SPDX-License-Identifier: Apache-2.0

//! The warden's refusals (line K's M15.84, carried by roadmap M24.6): what
//! even a namespace cannot take away, what a warden of the builder's own id
//! cannot, and a warden whose build could not give it its ids.

use std::path::{Path, PathBuf};

use super::{
    OWNED_BY_THE_RANGE, ROOM, SENTINEL, directories, laid_on_disk, path_only, sandbox_in, set_mode,
    shell, take_away_asked, with_a_shell,
};

/// What the namespace cannot take away either -- this process's own list of
/// descriptors, which no one may change -- is refused, naming it and what
/// the warden said. Where the subordinate ids cannot be mapped, under
/// `no_new_privs`, the warden has the builder's own id alone: a tree of the
/// builder's, closed to its owner, is taken away all the same, and one of
/// the range's ids is refused, saying why no warden of those ids could
/// start (technique: equivalence classes -- the builder's tree and the
/// range's, each with and without the ids; oracle: the tree's presence and
/// the refusal's text).
pub(super) fn not_taken_away(work: &Path) {
    let fixed = take_away_asked(Path::new("/proc/self/fd"), false);
    let said = String::from_utf8_lossy(&fixed.stderr);
    assert!(!fixed.status.success(), "{said}");
    assert!(said.contains("/proc/self/fd"), "{said}");
    assert!(said.contains("the warden could not take it away"), "{said}");
    assert!(said.contains("it said: "), "{said}");

    let own = work.join("own");
    std::fs::create_dir_all(own.join("shut/inside")).expect("directories");
    set_mode(&own.join("shut"), 0o500);
    let unmapped = take_away_asked(&own, true);
    assert!(
        unmapped.status.success(),
        "{}",
        String::from_utf8_lossy(&unmapped.stderr)
    );
    assert!(
        !own.exists(),
        "the builder's own, taken away with its own id"
    );

    let beside = work.join("sandboxes");
    let sandbox = sandbox_in(&beside);
    let mut tree = with_a_shell();
    sandbox
        .run(&mut tree, &shell(OWNED_BY_THE_RANGE), (&path_only(), ROOM))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // Laid in the tree on disk by the next run, under the range's ids
    // (Q-308: what the programs made is staged from the image before it).
    laid_on_disk(&sandbox, &mut tree);
    let Ok([kept]) = <[PathBuf; 1]>::try_from(directories(&beside)) else {
        panic!("one sandbox, one directory");
    };
    let left = work.join("left");
    atomos_syscall_process::replacement::moved(
        atomos_syscall_process::replacement::Name::path(&kept.join("root")),
        atomos_syscall_process::replacement::Name::path(&left),
        atomos_syscall_process::replacement::Existing::Replaced,
    )
    .expect("its tree, as a kill leaves it");
    drop(sandbox);
    let unmapped = take_away_asked(&left, true);
    let taken = take_away_asked(&left, false);
    let said = String::from_utf8_lossy(&unmapped.stderr);
    assert!(!unmapped.status.success(), "{said}");
    assert!(
        said.contains("with the builder's own id alone, and a warden given the subordinate ids"),
        "{said}"
    );
    assert!(said.contains("no_new_privs"), "{said}");
    assert!(
        taken.status.success(),
        "{}",
        String::from_utf8_lossy(&taken.stderr)
    );
    assert!(!left.exists(), "taken away where the ids could be mapped");
}

/// A warden whose build could not give it its ids -- told so with `n`, as
/// the build tells it where the mapping failed -- takes nothing away and
/// ends saying why (technique: error guessing, the build's half played by
/// the test; oracle: the warden's exit, its words, and the directory still
/// there).
pub(super) fn not_given_its_ids(work: &Path) {
    use std::io::{Read as _, Write as _};
    let warded = work.join("warded");
    std::fs::create_dir_all(warded.join("inside")).expect("a directory");
    let mut child = atomos_testkit::run::command(std::env::current_exe().expect("this binary"))
        .args([SENTINEL.as_ref(), warded.as_os_str(), "ward".as_ref()])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("started");
    let mut said = [0u8; 1];
    child
        .stdout
        .take()
        .expect("its standard output")
        .read_exact(&mut said)
        .expect("it says it has a namespace");
    assert_eq!(&said, b"u");
    let mut told = child.stdin.take().expect("its standard input");
    told.write_all(b"n").expect("told");
    drop(told);
    let in_time = atomos_testkit::run::ended(&child, atomos_testkit::timeout::Timeout::Start)
        .expect("waited for");
    let ended = atomos_testkit::run::finished(child, atomos_testkit::timeout::Timeout::Answer)
        .expect("its end");
    assert!(in_time, "it ended at once");
    let words = String::from_utf8_lossy(&ended.stderr);
    assert!(!ended.status.success(), "{words}");
    assert!(
        words.contains("the build could not give the warden its ids"),
        "{words}"
    );
    assert!(warded.join("inside").exists(), "nothing taken away");
}
