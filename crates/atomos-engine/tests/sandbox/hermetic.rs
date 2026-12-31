// SPDX-License-Identifier: Apache-2.0

//! The machine a recipe's build sees (roadmap M24.72): the same on every
//! build machine by construction, and described by the sandbox itself.

use std::collections::BTreeMap;
use std::path::Path;

use atomos_modulekit::facility::{Recipe, Source};
use atomos_modulekit::room::Room;
use atomos_modulekit::rootfs::Entry;
use atomos_testkit_programs::machine_code::{UNSUPPORTED, calling};

use super::{ROOM, path_only, recipe_built, sandbox_in, shell, with_a_shell};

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
     cd /proc/sys
     cat kernel/randomize_va_space vm/mmap_rnd_bits vm/mmap_rnd_compat_bits \
         fs/protected_fifos fs/protected_hardlinks fs/protected_regular \
         fs/protected_symlinks | tr '\\n' ' ' > /destination/settings
     cd /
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
     stat -c %F /run/jobserver > /destination/jobserver
     /usr/bin/busybox cat /proc/$$/environ > /destination/environment
     :";

/// The environment the program of [`READ_OF_THE_MACHINE`] sees, in its
/// order, given `PATH`, `TZ`, `HOME`, `USER`, `LANG` and `PYTHONHASHSEED`.
const SEEN_ENVIRONMENT: [&str; 13] = [
    "HOME=/tmp/home",
    "LANG=C.UTF-8",
    "LC_ALL=C.UTF-8",
    "LOGNAME=root",
    "MAKEFLAGS=--jobserver-auth=fifo:/run/jobserver",
    "PATH=/usr/bin:/bin",
    "PERL_HASH_SEED=0",
    "PERL_PERTURB_KEYS=0",
    "PYTHONHASHSEED=0",
    "SHELL=/bin/sh",
    "TMPDIR=/tmp",
    "TZ=UTC",
    "USER=root",
];

/// Verifies: REQ-BUILD-721, REQ-BUILD-722, REQ-BUILD-723, REQ-BUILD-783.
/// Technique: the requirement's scenario -- a program reads each thing
/// basebuildplan §4 names of the machine (the kernel's names, procfs's
/// files, the processors, the memory, the account, its home, the places it
/// writes, its environment, the run's job server at its one path) -- and
/// partition across build machines: every value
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
    };
    let built = sandbox
        .build(&recipe, &shell(READ_OF_THE_MACHINE), (&given, ROOM))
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
        // The kernel's settings a build reads, the sandbox's own whatever
        // this machine's are (acts-r9, 2026-12-30 07:42).
        ("/settings", "2 28 8 1 1 1 1".to_owned()),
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
        ("/jobserver", "fifo".to_owned()),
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
        "setting\tkernel/randomize_va_space\t\"2\"",
        "setting\tfs/protected_regular\t\"1\"",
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
    };
    let built = sandbox_in(work)
        .build(&recipe, &shell(&script), (&path_only(), ROOM))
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
/// different rooms give in the same sandbox, and that of a second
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
    for (script, room) in [
        ("echo one > /destination/one", ROOM),
        ("echo two > /destination/two", Room::mebibytes(128, 8192)),
    ] {
        let root = with_a_shell();
        sandbox
            .build(
                &Recipe {
                    root: &root,
                    sources: &[],
                    declared: &BTreeMap::new(),
                },
                &shell(script),
                (&path_only(), room),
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
        ("MAKEFLAGS", "--jobserver-auth=fifo:/run/jobserver"),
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
                    },
                    &shell(READ_OF_THE_ENVIRONMENT),
                    (&offer, ROOM),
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

/// Verifies: REQ-BUILD-723. Technique: boundary -- a room past what the
/// machine has free, every byte of a room written, and a mebibyte past
/// its bound. Oracle: Q-308: the places a recipe's build writes are held to
/// its step's room as a run's upper layer is -- a room the machine cannot
/// hold is refused before anything is laid, the sandbox's directory left
/// entry for entry as it was; a build that writes past the bound fails,
/// saying that it filled it, and gives nothing back; the next build has a
/// fresh room.
pub(super) fn a_recipe_is_held_to_its_step_s_room(work: &Path) {
    let root = with_a_shell();
    let sandbox = sandbox_in(work);
    let built = |script: &str, bound: Room| {
        sandbox.build(
            &Recipe {
                root: &root,
                sources: &[],
                declared: &BTreeMap::new(),
            },
            &shell(script),
            (&path_only(), bound),
        )
    };
    let machine = atomos_engine::sandbox::room::Machine::this();
    let past = (machine.memory + machine.swap) / (1 << 20) + 1;
    let before = entries_under(work);
    let refused = built(
        "echo built > /destination/built",
        Room::large(past.max(1024), 1, "a test's, past the machine"),
    )
    .expect_err("a room past the machine");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("more than this machine has free for them now"),
        "{said}"
    );
    assert_eq!(
        entries_under(work),
        before,
        "nothing is laid before the refusal"
    );
    assert_eq!(sandbox.described(), None);

    let small = Room::mebibytes(1, 8);
    let writing = |bytes: u64| format!("busybox head -c {bytes} /dev/zero > /destination/written");
    let written = built(&writing(1 << 20), small)
        .unwrap_or_else(|error| panic!("a room's bytes fit it: {}", atomos_error::said(&error)));
    assert_eq!(
        written.read("/written").map(<[u8]>::len),
        Some(1 << 20),
        "every byte of the room was written and came back"
    );
    let filled = built(&writing(3 << 20), small).expect_err("a mebibyte past the bound");
    let said = atomos_error::said(&filled);
    assert!(
        matches!(filled, atomos_engine::sandbox::Error::Held { .. })
            && said.contains("their run may hold: every byte of it"),
        "{said}"
    );
    built(&writing(1 << 20), small)
        .unwrap_or_else(|error| panic!("the next build's room: {}", atomos_error::said(&error)));
}

/// Verifies: REQ-BUILD-721. Technique: error guessing -- a program of the
/// build reaches for the process that answers for its machine, PID 1 of
/// its PID namespace: it attaches to it, opens its memory and follows its
/// descriptors; and a program makes itself undumpable before it asks the
/// machine's name. Oracle: the deny filter's list, which answers `ptrace`
/// as a call the kernel does not have (`ENOSYS`); proc(5): another
/// process's `mem`, and where each of its `fd` leads, take ptrace(2)'s
/// access mode, which a process
/// that is not dumpable grants only to `CAP_SYS_PTRACE`, which no program
/// holds -- while the answers that process writes into its programs'
/// memory need none: `uname` and `nproc` see the described machine around
/// the refusals; and a program undumpable by its own choice is not written
/// into, and the build fails saying so.
pub(super) fn a_program_attaches_to_nothing_that_answers_for_it(work: &Path) {
    // ptrace(2): its number 101, PTRACE_ATTACH 16.
    let mut root = with_a_shell();
    for (name, program) in [
        ("attach", calling(101, [16, 1, 0])),
        ("undumpable", undumpable_then_named()),
    ] {
        root.put(&format!("/usr/bin/{name}"), Entry::file(program, 0o755))
            .expect("written");
    }
    let sandbox = sandbox_in(work);
    let built = |script: &str| {
        sandbox.build(
            &Recipe {
                root: &root,
                sources: &[],
                declared: &BTreeMap::new(),
            },
            &shell(script),
            (&path_only(), ROOM),
        )
    };
    let read = built(
        "uname -r > /destination/before
         /usr/bin/attach; echo $? > /destination/attach
         if (exec 3</proc/1/mem) 2>/dev/null; then echo opened; else echo refused; fi \
             > /destination/memory
         ls /proc/1/fd | wc -l > /destination/descriptors
         for held in /proc/1/fd/*; do readlink \"$held\" 2>/dev/null; done \
             > /destination/followed
         uname -r > /destination/after
         nproc > /destination/nproc",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let unsupported = UNSUPPORTED.to_string();
    for (file, seen) in [
        ("/before", "6.6.0"),
        ("/attach", unsupported.as_str()),
        ("/memory", "refused"),
        // Its descriptors' names are its user's to list; where each
        // leads is not.
        ("/followed", ""),
        ("/after", "6.6.0"),
        ("/nproc", "1"),
    ] {
        let found = read.read(file).unwrap_or_else(|| panic!("{file} written"));
        assert_eq!(String::from_utf8_lossy(found).trim(), seen, "{file}");
    }
    let descriptors: u32 = String::from_utf8_lossy(read.read("/descriptors").expect("counted"))
        .trim()
        .parse()
        .expect("a count");
    assert!(descriptors > 0, "it holds descriptors to follow");
    let refused = built("/usr/bin/undumpable").expect_err("an undumpable caller");
    let said = atomos_error::said(&refused);
    assert!(
        said.contains("which waits in uname, could not be opened"),
        "{said}"
    );
}

/// A program of x86-64 that makes itself undumpable, `prctl(PR_SET_DUMPABLE,
/// 0)`, then asks the machine's name into its stack, `uname(2)`, and ends
/// with the call's error number.
///
/// `mov eax, 157; mov edi, 4; xor esi, esi; syscall; sub rsp, 512; mov
/// rdi, rsp; mov eax, 63; syscall; neg eax; mov edi, eax; mov eax, 60;
/// syscall`.
fn undumpable_then_named() -> Vec<u8> {
    atomos_testkit_programs::machine_code::program_of_64_bits(&[
        0xb8, 0x9d, 0, 0, 0, 0xbf, 4, 0, 0, 0, 0x31, 0xf6, 0x0f, 0x05, 0x48, 0x81, 0xec, 0, 2, 0,
        0, 0x48, 0x89, 0xe7, 0xb8, 0x3f, 0, 0, 0, 0x0f, 0x05, 0xf7, 0xd8, 0x89, 0xc7, 0xb8, 0x3c,
        0, 0, 0, 0x0f, 0x05,
    ])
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
