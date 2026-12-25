// SPDX-License-Identifier: Apache-2.0

//! The room a run's programs may write (Q-308): its bytes and its files
//! held by the kernel, and a run without a room, or with one past the
//! machine, refused before anything runs.

use std::path::Path;

use atomos_modulekit::room::Room;

use super::{path_only, sandbox_in, shell, with_a_shell};

/// Verifies: Q-308. Technique: boundary (at, just over). Oracle: specification (the room).
/// The build's upper layer a tmpfs bounded by the kernel, `size=`: a run's
/// programs may write their room's bytes to the byte, and a run that
/// writes one more fails, naming the room and that it filled it, and
/// changes nothing -- and every run has a fresh room, the failed one's gone
/// with it.
pub(super) fn held_to_its_bytes(work: &Path) {
    let room = Room::mebibytes(1, 8);
    let sandbox = sandbox_in(work);
    let mut tree = with_a_shell();
    let writing = |bytes: u64| shell(&format!("busybox head -c {bytes} /dev/zero > /written"));
    sandbox
        .run(&mut tree, &writing(1 << 20), (&path_only(), room))
        .unwrap_or_else(|error| panic!("a room's bytes fit it: {}", atomos_error::said(&error)));
    assert_eq!(
        tree.read("/written").map(<[u8]>::len),
        Some(1 << 20),
        "every byte of the room was written and came back"
    );

    let mut other = with_a_shell();
    let Err(error) = sandbox.run(&mut other, &writing((1 << 20) + 1), (&path_only(), room)) else {
        panic!("a byte past the room was written");
    };
    let said = atomos_error::said(&error);
    assert!(
        said.contains("of the 1MiB in 8 files their step may write: every byte of it (Q-308)"),
        "{said}"
    );
    assert!(
        !other.exists("/written"),
        "a run that failed changes nothing"
    );

    let mut again = with_a_shell();
    sandbox
        .run(&mut again, &writing(1 << 20), (&path_only(), room))
        .unwrap_or_else(|error| panic!("the next run's room: {}", atomos_error::said(&error)));
    assert!(again.exists("/written"));
}

/// Verifies: Q-308. Technique: boundary (at, just over). Oracle: specification (the room).
/// `nr_inodes=`: a run's programs may make their room's files and no more,
/// the sandbox's own places not counted against them; one file more fails,
/// saying it filled the room's files.
pub(super) fn held_to_its_files(work: &Path) {
    let room = Room::mebibytes(1, 8);
    let sandbox = sandbox_in(work);
    let making = |files: u32| {
        shell(&format!(
            "for n in $(busybox seq {files}); do busybox touch /made-$n; done"
        ))
    };
    let mut tree = with_a_shell();
    sandbox
        .run(&mut tree, &making(8), (&path_only(), room))
        .unwrap_or_else(|error| panic!("a room's files fit it: {}", atomos_error::said(&error)));
    assert!((1..=8).all(|n| tree.exists(&format!("/made-{n}"))));

    let mut other = with_a_shell();
    let Err(error) = sandbox.run(&mut other, &making(9), (&path_only(), room)) else {
        panic!("a file past the room was made");
    };
    let said = atomos_error::said(&error);
    assert!(said.contains("every file of it (Q-308)"), "{said}");
    assert!(
        !other.exists("/made-1"),
        "a run that failed changes nothing"
    );
}

/// Verifies: Q-308. Technique: partition (no room, a room past the machine). Oracle: specification (the decision's words).
/// A step without a room is an error, and the memory and swap the bounds
/// need are checked: a grant lent no room -- as one no step lends -- is
/// refused before a program runs, and so is a room larger than what this
/// machine has free, before anything is written out.
pub(super) fn nothing_runs_without_a_room(work: &Path) {
    let sandbox = sandbox_in(work);
    let mut tree = with_a_shell();
    let unlent = atomos_engine::run::Supplied {
        sandbox: &sandbox,
        supplies: None,
        room: None,
    };
    let door: &dyn atomos_modulekit::facility::Facility = &unlent;
    let Err(refused) = door.run(&mut tree, &shell("echo ran > /ran"), &path_only()) else {
        panic!("a grant without a room ran");
    };
    assert!(
        refused.0.contains("came without a room") && refused.0.contains("Q-308"),
        "{}",
        refused.0
    );
    assert!(!tree.exists("/ran"), "nothing ran");

    let machine = atomos_engine::sandbox::room::Machine::this();
    let past = (machine.memory + machine.swap) / (1 << 20) + 1;
    let Err(error) = sandbox.run(
        &mut tree,
        &shell("echo ran > /ran"),
        (
            &path_only(),
            Room::large(past.max(1024), 1, "a test's, past the machine"),
        ),
    ) else {
        panic!("a room past the machine ran");
    };
    let said = atomos_error::said(&error);
    assert!(
        said.contains("more than this machine has free for them now"),
        "{said}"
    );
    assert!(!tree.exists("/ran"), "nothing ran");
}
