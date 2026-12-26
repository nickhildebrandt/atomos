// SPDX-License-Identifier: Apache-2.0

//! The build host proven by the real set-up before a build needs it
//! (M15.54, build-host B2): the probe through every step of a run, the
//! change times every run measures, and a namespace that maps its user
//! alone.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_engine::sandbox;

use super::{
    LIMITED, ROOM, UNMAPPED, directories, path_only, sandbox_in, set_mode, shell, with_a_shell,
};

/// Requirement: the build host is proven by the real set-up, every step of a
/// run, before a build needs it (M15.54, build-host B2). Technique: state
/// transition through the probe's steps on a machine that runs the
/// sandbox, and under `no_new_privs`, which stops it at its first. Oracle:
/// the steps' order ([`sandbox::Step::ALL`]), and change times on the gate's
/// file systems kept finer than the guard of the layer below needs.
pub(super) fn probed(work: &Path) {
    let sandbox = sandbox_in(work);
    let probed = sandbox.probe();
    assert_eq!(probed.failed, None, "{:?}", probed.failed);
    let unit = probed.granularity.expect("measured");
    assert!(sandbox::fine_enough(unit), "{unit:?}");
    // The probe's own files are gone: its attributes' file and its
    // timestamps' file; the tree it laid is the empty image's.
    let Ok([kept]) = <[PathBuf; 1]>::try_from(directories(work)) else {
        panic!("one sandbox, one directory");
    };
    let measured = std::fs::read_dir(&kept)
        .expect("readable")
        .flatten()
        .filter(|entry| {
            entry
                .file_name()
                .to_string_lossy()
                .starts_with("timestamps")
        })
        .count();
    assert_eq!(measured, 0, "every timestamps file is gone");
    assert!(!kept.join("root/attributes").exists());
    // A second probe of the same sandbox: the same.
    assert_eq!(sandbox.probe().failed, None);
    // Under no_new_privs the ids cannot be mapped: its first step, the
    // ids', and nothing after it.
    let refused = std::thread::scope(|scope| {
        scope
            .spawn(|| {
                atomos_syscall::thread::set_no_new_privs(true)
                    .expect("no_new_privs on this thread");
                sandbox.probe()
            })
            .join()
            .expect("a thread")
    });
    let failed = refused.failed.expect("refused");
    assert_eq!(failed.step, sandbox::Step::Ids);
    assert!(failed.step.of_the_ids());
    assert!(failed.said.contains("no_new_privs"), "{}", failed.said);
}

/// Requirement: every run, not the probe alone, proves the change times of
/// the file system the layers are on before it writes the tree out, since
/// the guard of the layer below the programs relies on them (M15.6,
/// M15.54). Technique: error guessing -- the sandbox's directory made one
/// its own user cannot write a file in, so that the measurement cannot be
/// made. Oracle: the run refused at its step `timestamps` with `EACCES`,
/// before the ids' warden or the tree, and the probe names the same step.
pub(super) fn timestamps_every_run(work: &Path) {
    let sandbox = sandbox_in(work);
    let Ok([kept]) = <[PathBuf; 1]>::try_from(directories(work)) else {
        panic!("one sandbox, one directory");
    };
    set_mode(&kept, 0o500);
    let mut tree = with_a_shell();
    let ran = sandbox.run(&mut tree, &shell("true"), (&path_only(), ROOM));
    let probed = sandbox.probe();
    set_mode(&kept, 0o700);
    let error = ran.expect_err("refused");
    let said = atomos_error::said(&error);
    let code = atomos_syscall_process::Errno::ACCESS.raw_os_error();
    assert!(
        matches!(
            error,
            sandbox::Error::SetUp {
                step: sandbox::Step::Timestamps,
                errno: Some(errno),
                ..
            } if errno == code
        ),
        "{said}"
    );
    assert!(said.contains("could not be measured"), "{said}");
    assert!(!kept.join("root").exists(), "nothing was written out");
    let failed = probed.failed.expect("refused");
    assert_eq!(failed.step, sandbox::Step::Timestamps);
    assert_eq!(probed.granularity, None);
}

/// Requirement: `newuidmap`'s verdict is the one that counts for the
/// sandbox's ids, and a probe refused it names its step (M15.54, B2,
/// build-host #9). Technique: state transition -- a user namespace of the
/// test's own that maps its user alone, where the set-user-ID helper runs
/// without its privilege, as in a namespace any program can make. Oracle:
/// `user_namespaces(7)`: a set-user-ID file whose owner the namespace does
/// not map gives no privilege, so the helper's write of the map is refused.
///
/// And where the namespace allows no user namespace in it
/// (`max_user_namespaces`, which a user namespace's root sets for its own),
/// the sandbox's own process is refused one with `ENOSPC`: the step comes
/// back from that process's record, and the limit is named as its cause
/// (the warden's and the record's path, B2).
pub(super) fn probed_unmapped(work: &Path) {
    // `newuidmap`'s refusal is its exit, no answer of the kernel's.
    for (limited, expected) in [
        (false, "mapping"),
        (true, "namespaces ENOSPC kernel-switch"),
    ] {
        let mut probe = atomos_testkit::run::command(std::env::current_exe().expect("this binary"));
        probe.args([UNMAPPED, &work.display().to_string()]);
        if limited {
            probe.arg(LIMITED);
        }
        let said = probe.output().expect("started");
        let printed = String::from_utf8_lossy(&said.stdout);
        assert!(said.status.success(), "{said:?}");
        assert_eq!(printed.trim(), expected, "{said:?}");
    }
}

/// This process in a user namespace of its own that maps its user alone --
/// made while it has one thread, as unshare(2) asks -- then a sandbox in
/// `beside` probed from there: prints the step that failed.
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
pub(super) fn unmapped_probe(beside: &Path, limited: bool) -> ExitCode {
    let (uid, gid) = (
        atomos_syscall::process::getuid().as_raw(),
        atomos_syscall::process::getgid().as_raw(),
    );
    atomos_syscall_process::thread::unshare(atomos_syscall_process::thread::UnshareFlags::NEWUSER)
        .expect("a user namespace of its own");
    std::fs::write("/proc/self/setgroups", "deny").expect("setgroups denied");
    std::fs::write("/proc/self/uid_map", format!("0 {uid} 1")).expect("its user mapped");
    std::fs::write("/proc/self/gid_map", format!("0 {gid} 1")).expect("its group mapped");
    if limited {
        std::fs::write("/proc/sys/user/max_user_namespaces", "0").expect("no user namespace");
    }
    let probed = sandbox_in(beside).probe();
    let said = probed.failed.as_ref().map_or_else(
        || "none".to_owned(),
        |failed| {
            let causes: Vec<&str> = failed.causes.iter().map(sandbox::Cause::id).collect();
            format!(
                "{} {} {}",
                failed.step.word(),
                failed.errno_name().unwrap_or_default(),
                causes.join(",")
            )
        },
    );
    println!("{said}");
    ExitCode::SUCCESS
}
