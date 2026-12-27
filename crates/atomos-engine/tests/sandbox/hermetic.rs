// SPDX-License-Identifier: Apache-2.0

//! The machine a recipe's build sees (roadmap M24.72): the same on every
//! build machine by construction, and described by the sandbox itself.

use std::collections::BTreeMap;
use std::path::Path;

use atomos_modulekit::facility::{Recipe, Source};
use atomos_modulekit::rootfs::Entry;
use atomos_testkit::machine_code::{UNSUPPORTED, calling};

use super::{path_only, recipe_built, sandbox_in, shell, with_a_shell};

/// What a recipe's program reads of the machine, each into a file of its
/// output.
const READ_OF_THE_MACHINE: &str = "set -e
     uname -s > /destination/system
     uname -n > /destination/node
     uname -r > /destination/release
     uname -v > /destination/version
     uname -m > /destination/machine
     cat /proc/version > /destination/proc-version
     cat /proc/sys/kernel/osrelease > /destination/osrelease
     cat /proc/sys/kernel/random/boot_id > /destination/boot-id
     nproc > /destination/nproc
     grep -c ^processor /proc/cpuinfo > /destination/processors
     grep -o avx2 /proc/cpuinfo > /destination/avx2
     grep MemTotal /proc/meminfo > /destination/meminfo
     free | grep Mem: > /destination/free
     id -u > /destination/user
     cat /etc/passwd > /destination/passwd
     echo \"$HOME\" > /destination/home
     ls -A \"$HOME\" | wc -l > /destination/home-entries
     stat -f -c %T /build > /destination/build-fs
     stat -f -c %T /tmp > /destination/tmp-fs
     cat /source/source.txt > /destination/source
     stat -c %Y /source/source.txt > /destination/source-time
     umask > /destination/umask
     /usr/bin/busybox cat /proc/$$/environ > /destination/environment
     :";

/// The environment the program of [`READ_OF_THE_MACHINE`] sees, in its
/// order, given `PATH`, `TZ`, `HOME`, `USER`, `LANG` and `PYTHONHASHSEED`.
const SEEN_ENVIRONMENT: [&str; 12] = [
    "HOME=/tmp/home",
    "LANG=C.UTF-8",
    "LC_ALL=C.UTF-8",
    "LOGNAME=root",
    "PATH=/usr/bin:/bin",
    "PERL_HASH_SEED=0",
    "PERL_PERTURB_KEYS=0",
    "PYTHONHASHSEED=0",
    "SHELL=/bin/sh",
    "TMPDIR=/tmp",
    "TZ=UTC",
    "USER=root",
];

/// Verifies: REQ-BUILD-721, REQ-BUILD-722, REQ-BUILD-723. Technique: the
/// requirement's scenario -- a program reads each thing basebuildplan §4
/// names of the machine (the kernel's names, procfs's files, the
/// processors, the memory, the account, its home, the places it writes,
/// its environment) -- and partition across build machines: every value
/// is a constant, whatever this machine's kernel, processors and memory
/// are. Oracle: the floor's release, Linux 6.6 (Q-308); the machine the
/// sandbox's own description (`Sandbox::described`) records for the same
/// build; and for the environment, the fixed list over the build's own and
/// nothing else, in the order of the names' bytes, the build's `TZ`,
/// `HOME`, `USER`, `LANG` and `PYTHONHASHSEED` losing to the fixed ones and
/// its `PATH` kept over the sandbox's default.
pub(super) fn a_recipe_sees_the_description_s_machine(work: &Path) {
    let mut given = path_only();
    for (name, value) in [
        ("TZ", "Europe/Berlin"),
        ("HOME", "/home/somebody"),
        ("USER", "somebody"),
        ("LANG", "de_DE.UTF-8"),
        ("PYTHONHASHSEED", "random"),
    ] {
        given.insert(name.to_owned(), value.to_owned());
    }
    let sandbox = sandbox_in(work);
    let root = with_a_shell();
    let recipe = Recipe {
        root: &root,
        sources: &[Source {
            name: "source.txt",
            contents: b"the source\n",
        }],
        declared: &BTreeMap::new(),
        space: atomos_modulekit::facility::SPACE,
    };
    let built = sandbox
        .build(&recipe, &shell(READ_OF_THE_MACHINE), &given)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let read = |path: &str| {
        String::from_utf8_lossy(built.read(path).unwrap_or_else(|| panic!("{path} written")))
            .trim_end()
            .to_owned()
    };
    let version = "#1 SMP PREEMPT_DYNAMIC Mon Oct 30 00:00:00 UTC 2023";
    for (file, seen) in [
        ("/system", "Linux".to_owned()),
        ("/node", "localhost".to_owned()),
        ("/release", "6.6.0".to_owned()),
        ("/version", version.to_owned()),
        ("/machine", "x86_64".to_owned()),
        (
            "/proc-version",
            format!("Linux version 6.6.0 (atomos) {version}"),
        ),
        ("/osrelease", "6.6.0".to_owned()),
        (
            "/boot-id",
            "a70a0000-0000-4000-8000-000000000072".to_owned(),
        ),
        ("/nproc", "1".to_owned()),
        ("/processors", "1".to_owned()),
        ("/avx2", "avx2".to_owned()),
        ("/meminfo", "MemTotal:       33554432 kB".to_owned()),
        ("/user", "0".to_owned()),
        ("/passwd", "root:x:0:0:root:/tmp/home:/bin/sh".to_owned()),
        ("/home", "/tmp/home".to_owned()),
        ("/home-entries", "0".to_owned()),
        ("/build-fs", "tmpfs".to_owned()),
        ("/tmp-fs", "tmpfs".to_owned()),
        ("/source", "the source".to_owned()),
        ("/source-time", "0".to_owned()),
        ("/umask", "0022".to_owned()),
    ] {
        assert_eq!(read(file), seen, "{file}");
    }
    // free(1) says sysinfo(2)'s memory, or meminfo's, in KiB.
    let free = read("/free");
    assert_eq!(free.split_whitespace().nth(1), Some("33554432"), "{free}");
    // The shell's own environment as the sandbox gave it, in its order --
    // the variables by their names' bytes --, nothing the shell added.
    assert_eq!(
        read("/environment")
            .split('\0')
            .filter(|variable| !variable.is_empty())
            .collect::<Vec<_>>(),
        SEEN_ENVIRONMENT
    );
    // The sandbox described the machine the program read.
    let described = sandbox.described().expect("described by the build");
    let record = String::from_utf8_lossy(&described.record).into_owned();
    for line in [
        "uname\trelease\t\"6.6.0\"",
        "uname\tnode\t\"localhost\"",
        "sysinfo\tmemory\t\"34359738368\"",
        "affinity\tprocessors\t\"[0]\"",
        "environment\tPYTHONHASHSEED\t\"0\"",
    ] {
        assert!(
            record.lines().any(|found| found == line),
            "{line}:\n{record}"
        );
    }
    let path = format!("default\tPATH\t\"{}\"", atomos_recipe::toolchain::PATH);
    assert!(
        record.lines().any(|found| found == path),
        "{path}:\n{record}"
    );
}

/// Verifies: REQ-BUILD-720. Technique: boundary -- the first and last
/// numbers past the floor's last call that the build machine's kernel has,
/// and a call of the floor near its end. Oracle: Linux 6.6's table
/// (Q-308): `futex_wake` (454, Linux 6.7) and `mseal` (462, Linux 6.10) are
/// answered as calls the kernel does not have (`ENOSYS`), on a build
/// machine whose kernel has them, and `futex_waitv` (449) is answered by
/// the kernel, whatever it says of the arguments. `uretprobe` (335), which
/// a kernel that has it runs before any filter sees it, is named in the
/// sandbox's documentation as not hidden.
pub(super) fn a_call_past_the_floor_is_one_the_kernel_lacks(work: &Path) {
    use std::fmt::Write as _;

    let calls = [
        ("futex-wake", 454, true),
        ("mseal", 462, true),
        ("futex-waitv", 449, false),
    ];
    let mut root = with_a_shell();
    let mut script = String::new();
    for (name, number, _) in calls {
        root.put(
            &format!("/usr/bin/{name}"),
            Entry::file(calling(number, [0, 0, 0]), 0o755),
        )
        .expect("written");
        writeln!(script, "/usr/bin/{name}; echo $? > /destination/{name}")
            .expect("a string takes it");
    }
    let recipe = Recipe {
        root: &root,
        sources: &[],
        declared: &BTreeMap::new(),
        space: atomos_modulekit::facility::SPACE,
    };
    let built = sandbox_in(work)
        .build(&recipe, &shell(&script), &path_only())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    for (name, _, past) in calls {
        let status: i32 = String::from_utf8_lossy(
            built
                .read(&format!("/{name}"))
                .unwrap_or_else(|| panic!("{name} written")),
        )
        .trim()
        .parse()
        .expect("a status");
        assert_eq!(status == UNSUPPORTED, past, "{name}: {status}");
    }
}

/// Verifies: REQ-BUILD-724. Technique: partition -- the description a
/// build of nothing gives, those two builds of different recipes and of
/// different spaces give in the same sandbox, and that of a second
/// sandbox, in a directory of its own.
/// Oracle: the description is the sandbox's, not a build's: one record and
/// one digest, whatever is built and wherever the sandbox's directory is,
/// and each part basebuildplan §4 names is in it.
pub(super) fn every_build_sees_the_one_described_machine(work: &Path) {
    let sandbox = sandbox_in(work);
    let described = sandbox
        .describe(&with_a_shell())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let record = String::from_utf8_lossy(&described.record).into_owned();
    for part in [
        "uname",
        "sysinfo",
        "affinity",
        "file",
        "environment",
        "default",
        "mount",
        "limit",
        "status",
        "security",
        "setting",
        "filter",
        "ids",
        "place",
        "device",
    ] {
        assert!(
            record
                .lines()
                .any(|line| line.split('\t').next() == Some(part)),
            "{part}:\n{record}"
        );
    }
    for (script, space) in [
        (
            "echo one > /destination/one",
            atomos_modulekit::facility::SPACE,
        ),
        ("echo two > /destination/two", 1 << 30),
    ] {
        let root = with_a_shell();
        sandbox
            .build(
                &Recipe {
                    root: &root,
                    sources: &[],
                    declared: &BTreeMap::new(),
                    space,
                },
                &shell(script),
                &path_only(),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(sandbox.described().as_ref(), Some(&described));
    }
    // A second sandbox among the others in `work`, in a directory of its
    // own.
    let again = sandbox_in(work)
        .describe(&with_a_shell())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        again.record,
        described.record,
        "{}",
        String::from_utf8_lossy(&again.record)
    );
    assert_eq!(again.digest, described.digest);
}

/// Verifies: REQ-BUILD-722. Technique: the requirement's scenario, a
/// build that leaves a file in its home, built twice. Oracle: each build
/// finds its `HOME` empty, nothing of the last there.
pub(super) fn a_build_finds_its_home_empty_whatever_the_last_left(work: &Path) {
    let script = "ls -A \"$HOME\" > /destination/found; echo left > \"$HOME/.gitconfig\"";
    for _ in 0..2 {
        let built = recipe_built(work, script, &BTreeMap::new())
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(built.read("/found"), Some(&b""[..]));
    }
}

/// What a recipe's program reads of its own environment: the variables it
/// were started with, in their order, as the kernel keeps them -- the
/// shell's own, each ended by NUL, so that what the shell adds and the
/// order it passes them on in are no part of it -- read by a child it
/// forks, never by its last command, which a shell runs in its own place
/// with the environment it made.
const READ_OF_THE_ENVIRONMENT: &str =
    "/usr/bin/busybox cat /proc/$$/environ > /destination/environment\n:";

/// Verifies: REQ-BUILD-722. Technique: property -- builds given variables
/// of names the sandbox fixes, of the name it gives a default of, and of
/// names it knows nothing of, with any value. Oracle: the rule itself,
/// worked out here apart from the sandbox: the build's variables, each
/// fixed one over them, the default `PATH` where the build names none, in
/// the order of the names' bytes -- never the order the build gave them
/// in, nor any variable of this machine.
pub(super) fn the_environment_is_fixed_in_one_order_whatever_the_build_gives(work: &Path) {
    use proptest::prelude::{Just, prop_oneof};
    use proptest::test_runner::TestRunner;

    let fixed = [
        ("HOME", "/tmp/home"),
        ("LANG", "C.UTF-8"),
        ("LC_ALL", "C.UTF-8"),
        ("LOGNAME", "root"),
        ("PERL_HASH_SEED", "0"),
        ("PERL_PERTURB_KEYS", "0"),
        ("PYTHONHASHSEED", "0"),
        ("SHELL", "/bin/sh"),
        ("TMPDIR", "/tmp"),
        ("TZ", "UTC"),
        ("USER", "root"),
    ];
    let name = prop_oneof![
        Just("TZ".to_owned()),
        Just("HOME".to_owned()),
        Just("LANG".to_owned()),
        Just("PYTHONHASHSEED".to_owned()),
        Just("PATH".to_owned()),
        "X_[A-Z]{1,6}",
        "[a-z][a-z0-9_]{0,6}",
    ];
    let offers = proptest::collection::btree_map(name, "[ -~]{0,12}", 0..8);
    // Each case is a build of its own -- a sandbox laid, a shell run, its
    // output read back -- so a few dozen, not the tier's hundreds.
    let mut configuration = atomos_testkit::properties::with_cases(24);
    // A runner outside proptest's macro knows no source file to keep a
    // failing case beside: the case is said in the failure instead.
    configuration.failure_persistence = None;
    let mut runner = TestRunner::new(configuration);
    let sandbox = sandbox_in(work);
    let root = with_a_shell();
    runner
        .run(&offers, |offer| {
            let built = sandbox
                .build(
                    &Recipe {
                        root: &root,
                        sources: &[],
                        declared: &BTreeMap::new(),
                        space: atomos_modulekit::facility::SPACE,
                    },
                    &shell(READ_OF_THE_ENVIRONMENT),
                    &offer,
                )
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let mut wanted = offer.clone();
            for (name, value) in fixed {
                wanted.insert(name.to_owned(), value.to_owned());
            }
            wanted
                .entry("PATH".to_owned())
                .or_insert_with(|| atomos_recipe::toolchain::PATH.to_owned());
            let seen = String::from_utf8_lossy(built.read("/environment").expect("written"))
                .split('\0')
                .filter(|variable| !variable.is_empty())
                .map(str::to_owned)
                .collect::<Vec<_>>();
            let wanted: Vec<String> = wanted
                .iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect();
            proptest::prop_assert_eq!(seen, wanted);
            Ok(())
        })
        .unwrap_or_else(|failure| panic!("{}", atomos_error::said(&failure)));
}

/// Verifies: REQ-BUILD-723. Technique: boundary -- a space past every
/// machine's memory and swap, and a space of nought, which tmpfs reads as
/// no bound. Oracle: Q-308: a recipe whose bound the machine cannot hold,
/// or that bounds nothing, is refused by name, the sandbox's directory
/// left entry for entry as it was, nothing laid.
pub(super) fn a_space_beyond_the_machine_is_refused_before_anything_is_laid(work: &Path) {
    let root = with_a_shell();
    let sandbox = sandbox_in(work);
    let before = entries_under(work);
    let built = |space: u64| {
        sandbox
            .build(
                &Recipe {
                    root: &root,
                    sources: &[],
                    declared: &BTreeMap::new(),
                    space,
                },
                &shell("echo built > /destination/built"),
                &path_only(),
            )
            .expect_err("a space no machine builds in")
    };
    let refused = built(u64::MAX);
    assert!(
        matches!(
            refused,
            atomos_engine::sandbox::Error::Space {
                space: u64::MAX,
                ..
            }
        ),
        "{}",
        atomos_error::said(&refused)
    );
    assert!(
        atomos_error::said(&refused).contains("bytes of memory and swap together (Q-308)"),
        "{}",
        atomos_error::said(&refused)
    );
    let refused = built(0);
    assert!(
        matches!(refused, atomos_engine::sandbox::Error::NoSpace { space: 0 }),
        "{}",
        atomos_error::said(&refused)
    );
    assert_eq!(
        entries_under(work),
        before,
        "nothing is laid before the refusal"
    );
    assert_eq!(sandbox.described(), None);
}

/// Every path under `top`, each with its kind, sorted.
fn entries_under(top: &Path) -> Vec<(std::path::PathBuf, String)> {
    let mut found = Vec::new();
    let mut open = vec![top.to_path_buf()];
    while let Some(directory) = open.pop() {
        for entry in std::fs::read_dir(&directory).expect("a directory of the work") {
            let entry = entry.expect("an entry");
            let kind = entry.file_type().expect("its kind");
            if kind.is_dir() {
                open.push(entry.path());
            }
            found.push((entry.path(), format!("{kind:?}")));
        }
    }
    found.sort();
    found
}
