// SPDX-License-Identifier: Apache-2.0

//! What `atomos-testd confinement` asks of the kernel, asked of this host's:
//! each layer's refusal seen in a child that laid it, and the same attack
//! run in a child that did not -- the breaker, which shows that the
//! refusal is the layer's and no other's (decision 0139 as amended
//! 2026-12-30). The claims on the image ask the same of the image's kernel
//! through the QEMU test.

use std::os::unix::process::ExitStatusExt as _;
use std::process::ExitStatus;

use atomos_syscall_process::Errno;
use atomos_syscall_process::process::Signal;
use atomos_testkit::run::Run;

/// `atomos-testd` with `words`: how it ended, and what it said on its
/// standard output and then on its standard error.
fn testd_ended(words: &[&str]) -> (ExitStatus, String) {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
        .args(words)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = [out.stdout, out.stderr].concat();
    (out.status, String::from_utf8_lossy(&said).into_owned())
}

/// The exit of a child whose attack was refused with `EACCES`: the error's
/// number.
const ACCESS_REFUSED: i32 = Errno::ACCESS.raw_os_error();

/// The signal a filter's refusal ends a process with.
const SIGSYS: i32 = Signal::SYS.as_raw();

/// Verifies: REQ-PERM-126, REQ-PERM-293. Technique: fault-injection.
/// Oracle: landlock(7), seccomp(2), mmap(2) -- `EACCES`, `SIGSYS`.
///
/// Under its layer each attack is refused -- a directory opened under the
/// Landlock domain that grants nothing with `EACCES`; a call off the list,
/// and the program mapped to be run with `mmap` on the list, by `SIGSYS`
/// -- the protection's refusal, not the call's -- while new memory mapped
/// to be read and written runs under the same filter. The breaker: a child
/// that laid no layer makes each attack, and none is refused. Memory made
/// runnable after it was mapped (`mprotect`) is asked of no kernel until
/// the owner grants `mprotect(2)` its place (mpr-1).
#[test]
fn each_layer_refuses_its_attack_and_without_it_the_attack_runs() {
    for (layer, attack, code, signal) in [
        ("access", "open", Some(ACCESS_REFUSED), None),
        ("calls", "unlisted", None, Some(SIGSYS)),
        ("calls", "executable", None, Some(SIGSYS)),
        ("calls", "written", Some(0), None),
        ("none", "open", Some(0), None),
        ("none", "unlisted", Some(0), None),
        ("none", "executable", Some(0), None),
        ("none", "written", Some(0), None),
    ] {
        let (ended, said) = testd_ended(&["confinement-within", layer, attack]);
        assert_eq!(
            (ended.code(), ended.signal()),
            (code, signal),
            "{attack} under {layer}: {said}"
        );
    }
}

/// Verifies: REQ-PERM-126. Technique: scenario. Oracle: specification.
///
/// Each claim's question, whole: where the test holds no capability, each
/// says what the kernel refused; where it holds one, `seccomp` is refused
/// as asked of a privileged process, and Landlock, which asks none, says
/// its refusal all the same.
#[test]
fn each_claim_says_what_the_kernel_refused() {
    let (ended, said) = testd_ended(&["confinement", "landlock"]);
    assert!(ended.success(), "{ended:?}: {said}");
    assert!(
        said.starts_with("the kernel speaks Landlock ABI ")
            && said.ends_with(
                "; a directory that opened under no layer was refused EACCES under its domain\n"
            ),
        "{said}"
    );
    let held = atomos_syscall::thread::capabilities().expect("read");
    let (ended, said) = testd_ended(&["confinement", "seccomp"]);
    if (held.effective | held.permitted).is_empty() {
        assert!(ended.success(), "{ended:?}: {said}");
        assert!(
            said.starts_with(
                "a process without capabilities, under its filter, was ended by SIGSYS"
            ),
            "{said}"
        );
    } else {
        assert_eq!(ended.code(), Some(1), "{said}");
    }
}
