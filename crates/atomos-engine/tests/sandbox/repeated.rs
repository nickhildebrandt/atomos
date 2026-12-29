// SPDX-License-Identifier: Apache-2.0

//! A recipe's plan sees the machine the sandbox describes, as a recipe's
//! commands do (roadmap M24.72), and the variations harness builds it
//! twice and compares the two (REQ-BUILD-725).

use std::path::Path;

use atomos_engine::sandbox::{Access, Laid, Laying, Realisation, Release, Unrepeated};
use atomos_modulekit::rootfs::Rootfs;
use atomos_recipe::plan::{Plan, Step};

use super::realise::{plan, words};
use super::{ROOM, sandbox_in, with_a_shell};

/// What `command` says, captured into the destination's `into`.
fn captured(command: &[&str], into: &str) -> Step {
    Step::Capture {
        directory: "/build".to_owned(),
        command: words(command),
        into: format!("/destination/{into}"),
    }
}

/// The trees a plan is handed: an input of three files at
/// `/inputs/three`, and `/tools` carried, holding three files.
fn handed() -> (Rootfs, Rootfs) {
    let mut input = Rootfs::new();
    let mut tools = Rootfs::new();
    for name in ["a", "b", "c"] {
        input
            .write(&format!("/{name}"), name.as_bytes(), 0o644)
            .expect("an input's file");
        tools
            .write(&format!("/{name}"), name.as_bytes(), 0o644)
            .expect("a carried file");
    }
    (input, tools)
}

/// A realisation of `plan` on the shell's root, handed `release`, `input`
/// at `/inputs/three` and `tools` carried at `/tools`, given `jobs`.
fn realisation<'a>(
    (root, plan): (&'a Rootfs, &'a Plan),
    release: &'a [Release<'a>],
    laid: &'a [Laid<'a>],
    jobs: u32,
) -> Realisation<'a> {
    Realisation {
        recipe: "three",
        root,
        plan,
        release: None,
        releases: release,
        certificate: None,
        crates: &[],
        laid,
        jobs,
        room: ROOM,
        laying: Laying::InOrder,
    }
}

/// Verifies: REQ-BUILD-721, REQ-BUILD-722, REQ-BUILD-723, REQ-BUILD-724.
/// Technique: the requirement's scenario -- a plan's program reads the
/// machine as a recipe's does -- and partition: a plan handed nothing and
/// one handed a release, an input and a carried place. Oracle: the floor's
/// release, Linux 6.6 (Q-308), one processor, the fixed environment over
/// the plan's, the places one file system in memory; and the description,
/// which is the sandbox's first whatever a plan is handed, and names no
/// place a plan is handed.
pub(super) fn a_plan_sees_the_described_machine_whatever_it_is_handed(work: &Path) {
    let sandbox = sandbox_in(work);
    let root = with_a_shell();
    let nothing = plan(Vec::new());
    let (_, first) = sandbox
        .realise(&realisation((&root, &nothing), &[], &[], 1))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let reading = plan(vec![
        captured(&["busybox", "uname", "-n"], "node"),
        captured(&["busybox", "uname", "-r"], "release"),
        captured(&["busybox", "nproc"], "nproc"),
        captured(&["busybox", "id", "-u"], "user"),
        captured(&["busybox", "cat", "/etc/passwd"], "passwd"),
        captured(&["busybox", "stat", "-f", "-c", "%T", "/build"], "build-fs"),
        captured(&["busybox", "stat", "-f", "-c", "%T", "/tools"], "tools-fs"),
        captured(
            &["busybox", "stat", "-f", "-c", "%T", "/destination"],
            "destination-fs",
        ),
        captured(&["busybox", "cat", "/proc/self/environ"], "environment"),
    ]);
    let (input, tools) = handed();
    let laid = [
        Laid {
            path: "/inputs/three",
            tree: &input,
            access: Access::Linked,
        },
        Laid {
            path: "/tools",
            tree: &tools,
            access: Access::Carried,
        },
    ];
    let releases = [Release {
        file: "three-1.0.tar.gz",
        bytes: b"not unpacked",
    }];
    let (made, seen) = sandbox
        .realise(&realisation((&root, &reading), &releases, &laid, 4))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let read = |file: &str| {
        String::from_utf8_lossy(
            made.destination
                .read(&format!("/{file}"))
                .unwrap_or_else(|| panic!("{file} written")),
        )
        .trim_end()
        .to_owned()
    };
    for (file, expected) in [
        ("node", "localhost"),
        ("release", "6.6.0"),
        ("nproc", "1"),
        ("user", "0"),
        ("passwd", "root:x:0:0:root:/tmp/home:/bin/sh"),
        ("build-fs", "tmpfs"),
        ("tools-fs", "tmpfs"),
        ("destination-fs", "tmpfs"),
    ] {
        assert_eq!(read(file), expected, "{file}");
    }
    let environment = read("environment");
    for variable in [
        "TZ=UTC",
        "USER=root",
        "HOME=/tmp/home",
        "PYTHONHASHSEED=0",
        "MAKEFLAGS=-j4",
    ] {
        assert!(
            environment.split('\0').any(|given| given == variable),
            "{variable}: {environment:?}"
        );
    }
    assert_eq!(seen, first, "one machine, whatever the plan is handed");
    assert_eq!(sandbox.described().as_ref(), Some(&first));
    let record = String::from_utf8_lossy(&first.record).into_owned();
    assert!(
        record
            .lines()
            .any(|line| line.starts_with("mount\t/build\t")),
        "{record}"
    );
    assert!(
        !record.lines().any(|line| {
            ["mount\t/inputs", "mount\t/releases", "mount\t/tools"]
                .iter()
                .any(|handed| line.starts_with(handed))
        }),
        "what a plan is handed is no part of the machine:\n{record}"
    );
}

/// Verifies: REQ-BUILD-725. Technique: the requirement's scenario -- a
/// plan that copies its input and keeps a carried place, built twice by
/// the harness -- and error guessing, both builds asked of one sandbox.
/// Oracle: the harness's rule: a repeatable build comes back once, with
/// what its programs saw, and two builds of one directory are refused.
pub(super) fn a_repeatable_plan_built_twice_is_one_build(work: &Path) {
    let (first, second) = (sandbox_in(work), sandbox_in(work));
    let root = with_a_shell();
    let copying = plan(vec![
        Step::Run {
            directory: "/build".to_owned(),
            command: words(&["busybox", "cp", "/inputs/three/a", "/destination/a"]),
        },
        Step::Write {
            path: "/tools/d".to_owned(),
            lines: words(&["made"]),
        },
    ]);
    let (input, tools) = handed();
    let laid = [
        Laid {
            path: "/inputs/three",
            tree: &input,
            access: Access::Linked,
        },
        Laid {
            path: "/tools",
            tree: &tools,
            access: Access::Carried,
        },
    ];
    let asked = realisation((&root, &copying), &[], &laid, 4);
    let (made, seen) = first
        .repeated(&second, &asked)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(made.destination.read("/a"), Some(&b"a"[..]));
    assert_eq!(
        made.carried
            .get("/tools")
            .and_then(|tools| tools.read("/d")),
        Some(&b"made\n"[..])
    );
    assert_eq!(second.described().as_ref(), Some(&seen));
    assert!(
        matches!(first.repeated(&first, &asked), Err(Unrepeated::OneSandbox)),
        "two builds of one directory are no variation"
    );
}

/// Verifies: REQ-BUILD-725. Technique: error guessing -- the harness's
/// own breakers, one for each variation: a plan that writes the time, one
/// that reads the order of a carried place's entries, one that reads the
/// order of a read-only input's -- laid on the work directory's disk, as
/// every handed tree is --, and one whose output follows its number of
/// jobs. Oracle: the comparison of two builds'
/// results (`release compare`'s): each is refused, naming the file that
/// differs and what of it.
pub(super) fn each_variation_finds_its_breaker(work: &Path) {
    let root = with_a_shell();
    let (input, tools) = handed();
    let laid = [
        Laid {
            path: "/inputs/three",
            tree: &input,
            access: Access::Linked,
        },
        Laid {
            path: "/tools",
            tree: &tools,
            access: Access::Carried,
        },
    ];
    for (case, step, file) in [
        (
            "the time",
            captured(&["busybox", "date", "+%s"], "time"),
            "/destination/time",
        ),
        (
            "a carried place's order",
            captured(&["busybox", "find", "/tools"], "order"),
            "/destination/order",
        ),
        (
            "an input's order",
            captured(&["busybox", "find", "/inputs/three"], "input-order"),
            "/destination/input-order",
        ),
        (
            "the jobs",
            captured(&["busybox", "cat", "/proc/self/environ"], "environment"),
            "/destination/environment",
        ),
    ] {
        let (first, second) = (sandbox_in(work), sandbox_in(work));
        let breaking = plan(vec![step]);
        match first.repeated(&second, &realisation((&root, &breaking), &[], &laid, 4)) {
            Err(Unrepeated::Differs { path, what }) => {
                assert_eq!((path.as_str(), what), (file, "what it holds"), "{case}");
            }
            other => panic!("{case}: {other:?}"),
        }
    }
}
