// SPDX-License-Identifier: Apache-2.0

//! A program action of either sandbox (roadmap M15.93, M24.72): the
//! confinement every program runs under -- its limits, `no_new_privs`, its
//! filter -- and the environment fixed over its grant's.

use std::collections::BTreeSet;
use std::path::Path;

use atomos_modulekit::rootfs::Entry;

use super::{Ran as _, path_only, sandbox_in, shell, with_a_shell};

/// Verifies: REQ-PERM-187, REQ-PERM-189, REQ-PERM-191. Technique:
/// partition. Oracle: proc(5)'s `status` and `limits` -- no new
/// privileges, a filter, each bound soft and hard, or this machine's
/// hard limit where it is lower, and the descriptors' and the stack's
/// pairs as systemd gives them, whatever this machine's soft limits --
/// and the environment fixed over the grant's `TZ`, which is gone.
pub(super) fn confined_limited_and_fixed(work: &Path) {
    use atomos_syscall_process::limit::{Resource, getrlimit};

    let mut environment = path_only();
    environment.insert("TZ".to_owned(), "Europe/Berlin".to_owned());
    let produced = sandbox_in(work)
        .ran(
            with_a_shell(),
            &shell(
                "grep -E '^(NoNewPrivs|Seccomp):' /proc/self/status > /status
                 cat /proc/self/limits > /limits
                 env > /environment",
            ),
            &environment,
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let read =
        |path: &str| String::from_utf8_lossy(produced.read(path).expect("written")).into_owned();
    let status = read("/status");
    assert!(status.contains("NoNewPrivs:\t1"), "{status}");
    // 2: a filter (SECCOMP_MODE_FILTER).
    assert!(status.contains("Seccomp:\t2"), "{status}");
    let limits = read("/limits");
    let limit = |name: &str| -> Vec<String> {
        limits
            .lines()
            .find(|line| line.starts_with(name))
            .map_or_else(Vec::new, |line| {
                line[name.len()..]
                    .split_whitespace()
                    .take(2)
                    .map(str::to_owned)
                    .collect()
            })
    };
    for (name, resource, wanted) in [
        ("Max data size", Resource::Data, 16 << 30),
        ("Max file size", Resource::FileSize, 16 << 30),
        ("Max processes", Resource::Processes, 8192),
        ("Max core file size", Resource::Core, 0),
    ] {
        let hard = getrlimit(resource).expect("read").maximum;
        let bound = hard.map_or(wanted, |hard| hard.min(wanted)).to_string();
        assert_eq!(limit(name), [bound.clone(), bound], "{limits}");
    }
    // The pairs, exactly: select(2)'s `FD_SETSIZE` under systemd's hard
    // limit of descriptors, and the kernel's 8 MiB of stack under none.
    assert_eq!(limit("Max open files"), ["1024", "524288"], "{limits}");
    assert_eq!(
        limit("Max stack size"),
        ["8388608", "unlimited"],
        "{limits}"
    );
    let environment: BTreeSet<String> = read("/environment").lines().map(str::to_owned).collect();
    for fixed in [
        "TZ=UTC",
        "LANG=C.UTF-8",
        "LC_ALL=C.UTF-8",
        "PATH=/usr/bin:/bin",
    ] {
        assert!(environment.contains(fixed), "{fixed}: {environment:?}");
    }
    assert!(!environment.contains("TZ=Europe/Berlin"), "{environment:?}");
}

/// Verifies: REQ-PERM-189. Technique: partition. Oracle: seccomp(2)'s
/// `SECCOMP_RET_ERRNO`: `ENOSYS` for `io_uring_setup`, `keyctl` and `bpf`,
/// socket(2)'s `EAFNOSUPPORT` for a packet socket and netlink(7)'s
/// `EPROTONOSUPPORT` for an audit socket; each program ends with its error.
pub(super) fn answered_unsupported(work: &Path) {
    use std::fmt::Write as _;

    use atomos_testkit_programs::machine_code::{UNSUPPORTED, calling};

    // (the program, its call, the call's arguments, its answer)
    let calls: [(&str, &str, [u32; 3], i32); 5] = [
        ("io_uring_setup", "io_uring_setup", [0; 3], UNSUPPORTED),
        ("keyctl", "keyctl", [0; 3], UNSUPPORTED),
        ("bpf", "bpf", [0; 3], UNSUPPORTED),
        ("packet", "socket", [17, 3, 0], 97),
        ("audit", "socket", [16, 3, 9], 93),
    ];
    let mut image = with_a_shell();
    let mut script = String::new();
    for (name, call, arguments, _) in calls {
        let call: atomos_syscall::seccomp::SystemCall = call.parse().expect("a call");
        image
            .put(
                &format!("/usr/bin/{name}"),
                Entry::file(calling(call.number(), arguments), 0o755),
            )
            .expect("written");
        writeln!(script, "/usr/bin/{name}; echo $? > /{name}").expect("a string takes it");
    }
    let produced = sandbox_in(work)
        .ran(image, &shell(&script), &path_only())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for (name, _, _, answer) in calls {
        let said = produced.read(&format!("/{name}")).expect("written");
        assert_eq!(said, format!("{answer}\n").as_bytes(), "{name}");
    }
}
