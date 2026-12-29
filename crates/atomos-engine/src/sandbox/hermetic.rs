// SPDX-License-Identifier: Apache-2.0

//! The machine a recipe's build sees (roadmap M24.72; the owner's one build
//! environment everywhere the same, D-20261224-0027, and builds repeatable
//! bit for bit, D-20261224-0010): one machine, the same on every build
//! machine, made by construction rather than by hoping a build looks at
//! nothing.
//!
//! What a program could learn of the machine it runs on, and how each is
//! fixed (basebuildplan §4):
//!
//! - **the kernel's identity**: `uname(2)` is answered by the sandbox, not
//!   the kernel -- the call waits in a seccomp filter's listener, which
//!   writes [`Machine`]'s names into the caller's buffer and answers `0`
//!   ([`answer`], carried out by `atomos_confinement::notify`);
//!   `/proc/version` and the `sys/kernel` files that say the same are files
//!   of the sandbox's own, bound over the kernel's;
//! - **the kernel's interface**: the calls of the floor kernel, Linux 6.6
//!   (`atomos_syscall::seccomp::FLOOR`, Q-308), and no later one -- the
//!   program actions' filter answers a newer call as one the kernel lacks,
//!   and a build machine whose kernel is older is refused by name
//!   ([`kernel_at_the_floor`]). The one constant gives the filter its
//!   calls and the build its release;
//! - **the processors and the memory**: `sched_getaffinity(2)` and
//!   `sysinfo(2)` answered as `uname` is, `/proc/cpuinfo`, `/proc/stat` and
//!   `/proc/meminfo` files of the sandbox's own: [`Machine::PROCESSORS`]
//!   processor of x86-64's third level and [`Machine::MEMORY`] bytes.
//!   Parallelism is the run's job server's, never a count of processors
//!   (roadmap M15.122): its named pipe is bound at
//!   [`atomos_recipe_runner::JOBSERVER`] and every program is told it in
//!   `MAKEFLAGS` ([`atomos_recipe_runner::makeflags`]), so that a build
//!   machine of 64 processors and one of 4 give a build the same command
//!   lines and the same view, and differ only in how many tokens come --
//!   but for OpenZFS's configure, still given the build machine's
//!   `available_parallelism` as its `TEST_JOBS`, which configure would
//!   otherwise set from the one processor answered here, so that two such
//!   machines give it two command lines (roadmap M24.99, M24.72's waits);
//! - **the account**: one id, root of the namespace, with a passwd(5) and
//!   a group(5) of the one name, and a `HOME` of its own that is empty;
//! - **the environment**: [`ENVIRONMENT`] over whatever the build gives,
//!   [`DEFAULTS`] under it, and only what it gives besides -- never the
//!   build machine's own;
//! - **the places a build writes**: one file system in memory, bound at
//!   each of [`PLACES`] -- the executor's own names (`atomos_recipe::plan`),
//!   so that a recipe's build has one layout whichever way it runs -- held
//!   to the room of the step the recipe is built for (Q-308,
//!   [`super::room`]), which the build machine's memory and swap are held
//!   to before the first step, so that a block's size, an entry's type and
//!   the order of a directory never follow the build machine's disk;
//! - **the kernel's settings**: those a build reads of how the kernel lays
//!   memory out and what it refuses of links, files of the sandbox's own
//!   with one value each ([`SETTINGS`]), whatever the build machine's are;
//! - **the limits**: the program actions' limits, the descriptors and the
//!   stack among them as the pairs systemd gives every service, lowered to
//!   a build machine's own hard limit where that is lower, never refused.
//!
//! What a build sees is then read back by the sandbox itself and kept as
//! the environment's description ([`describe`]): never written by hand,
//! so that a change of the sandbox that changes the view changes its
//! digest, and one that does not, does not.
//!
//! What cannot be hidden without a virtual machine, which the owner ruled
//! out (D-20261224-0027), is named, never pretended (docs/build/sandbox.md,
//! "What is not hidden"): the processor's own answer to `CPUID` -- every
//! recipe names its target, and native processor options stay refused
//! (`atomos_recipe::profile`) --, the vDSO's clock, `getcpu` and
//! `getrandom`, which no filter sees, the processor `rseq` says a thread
//! runs on, and a kernel's behaviour beneath what a file of procfs says of
//! it.

use std::ffi::OsString;
use std::fmt::Write as _;
use std::path::Path;

use atomos_confinement::notify::{Answer, Unanswered};
use atomos_recipe::plan::{BUILD, DESTINATION, SOURCE};
use atomos_syscall::seccomp::{self, Notification, SystemCall};

use super::{Error, OrUnavailable as _};

/// The release [`Machine::VERSION`] is the day of, and that version: a
/// floor raised without its own day refuses to build, rather than tell a
/// build one kernel's release and another's version.
const VERSIONED: ((u32, u32), &str) = (
    (6, 6),
    "#1 SMP PREEMPT_DYNAMIC Mon Oct 30 00:00:00 UTC 2023",
);
const _: () = assert!(VERSIONED.0.0 == seccomp::FLOOR.0 && VERSIONED.0.1 == seccomp::FLOOR.1);

/// The machine a recipe's build sees.
pub(super) struct Machine;

impl Machine {
    /// The kernel's name.
    pub(super) const SYSTEM: &'static str = "Linux";
    /// The host name: the UTS namespace's, which the sandbox sets.
    pub(super) const NODE: &'static str = "localhost";
    /// The NIS domain name, as a kernel that was never given one says it.
    pub(super) const DOMAIN: &'static str = "(none)";
    /// The kernel's version: the floor's first build, Linux 6.6's, on the
    /// day of its release (2023-10-30) -- the floor's ([`VERSIONED`]).
    pub(super) const VERSION: &'static str = VERSIONED.1;
    /// The architecture.
    pub(super) const ARCHITECTURE: &'static str = "x86_64";
    /// The processors a build sees: one, so that nothing that counts them
    /// makes more work at once than the job server hands out
    /// ([`crate::jobs`]), on the smallest build machine as on the largest.
    pub(super) const PROCESSORS: usize = 1;
    /// The bytes of memory a build sees: 32 GiB.
    pub(super) const MEMORY: u64 = 32 << 30;
    /// The boot's ID, a random UUID's form, the same on every boot of the
    /// machine a build sees.
    pub(super) const BOOT: &'static str = "a70a0000-0000-4000-8000-000000000072";

    /// The kernel's release: the floor's first, `6.6.0`.
    pub(super) fn release() -> String {
        let (major, minor) = seccomp::FLOOR;
        format!("{major}.{minor}.0")
    }
}

/// The kernel this process runs on, held to the floor
/// (`atomos_syscall::seccomp::FLOOR`, Q-308): a build machine whose kernel
/// is older has calls a build is told it has missing, and is refused by
/// its release, before anything is laid.
///
/// # Errors
///
/// [`Error::BelowTheFloor`], naming the release; [`Error::Unavailable`]
/// where the kernel's names could not be read.
pub(super) fn kernel_at_the_floor() -> Result<(), Error> {
    let names = atomos_syscall::system::uname()
        .or_unavailable("the build machine's kernel could not be named")?;
    at_the_floor(&names.release)
}

/// A kernel of `release` held to the floor ([`kernel_at_the_floor`]).
fn at_the_floor(release: &[u8]) -> Result<(), Error> {
    if seccomp::below_the_floor(release) {
        let (major, minor) = seccomp::FLOOR;
        return Err(Error::BelowTheFloor {
            release: String::from_utf8_lossy(release).into_owned(),
            floor: format!("{major}.{minor}"),
        });
    }
    Ok(())
}

/// The calls the sandbox answers in the kernel's place: the machine's
/// names, its memory and the processors a thread may run on.
pub(super) const ANSWERED: [&str; 3] = ["uname", "sysinfo", "sched_getaffinity"];

/// Every call of [`ANSWERED`], by its number.
pub(super) fn answered() -> Vec<SystemCall> {
    ANSWERED
        .iter()
        .filter_map(|name| name.parse().ok())
        .collect()
}

/// Where every program of a recipe's build has its home: in the build's
/// own `/tmp`, made empty before the first program -- the executor's own
/// (`atomos-recipe-runner`'s `HOME`), so that nothing of a person's, a
/// cargo or a git configuration, reaches a build, whichever way it runs.
pub(super) const HOME: &str = "/tmp/home";

/// The environment every program of a recipe's build is given over what
/// the build gives it: who it runs as, where its home is, where it makes
/// files of its own, and the seeds of Python's and Perl's hashes, which
/// order what their programs iterate -- Mesa's generators, OpenSSL's
/// `Configure` and the kernel's scripts iterate hashes. Beside the program
/// actions' own (`TZ`, `LANG`, `LC_ALL`).
pub(super) const ENVIRONMENT: [(&str, &str); 8] = [
    ("HOME", HOME),
    ("LOGNAME", "root"),
    ("PERL_HASH_SEED", "0"),
    ("PERL_PERTURB_KEYS", "0"),
    ("PYTHONHASHSEED", "0"),
    ("SHELL", "/bin/sh"),
    ("TMPDIR", "/tmp"),
    ("USER", "root"),
];

/// The environment every program of a recipe's build is given where the
/// build names none of the same name: the search path for programs, the
/// executor's (`atomos_recipe::toolchain::PATH`) -- the tools of a pass,
/// then LLVM's, then the root's -- which a recipe that names its own, as
/// data its key holds, sets aside. Never the build machine's.
pub(super) const DEFAULTS: [(&str, &str); 1] = [("PATH", atomos_recipe::toolchain::PATH)];

/// The places a recipe's build writes, each where it is in the root and
/// its mode there: the release's sources, a build apart from them, where
/// it installs, and `/tmp` -- `atomos_recipe::plan`'s names, the
/// executor's. One file system in memory, bound at each: one bound for
/// all of them, the room of the recipe's step ([`super::room`]), and what
/// `statfs(2)` says of each the same. A bound, not a reservation: memory
/// is taken as files are written.
pub(super) const PLACES: [(&str, u32); 4] = [
    (SOURCE, 0o755),
    (BUILD, 0o755),
    (DESTINATION, 0o755),
    ("/tmp", 0o1777),
];

/// The files of the machine a build sees, each by where it is bound in
/// the root and what it holds: procfs's files that name the kernel, the
/// processors and the memory, the kernel's settings a build reads, and the
/// one account's databases.
pub(super) fn files() -> Vec<(&'static str, Vec<u8>)> {
    let release = Machine::release();
    let line = |text: &str| format!("{text}\n").into_bytes();
    [
        (
            "proc/version",
            line(&format!(
                "{} version {release} (atomos) {}",
                Machine::SYSTEM,
                Machine::VERSION
            )),
        ),
        ("proc/cmdline", line("ro")),
        ("proc/cpuinfo", cpuinfo().into_bytes()),
        ("proc/meminfo", meminfo().into_bytes()),
        ("proc/stat", stat().into_bytes()),
        ("proc/loadavg", line("0.00 0.00 0.00 1/1 1")),
        ("proc/uptime", line("0.00 0.00")),
        ("proc/sys/kernel/ostype", line(Machine::SYSTEM)),
        ("proc/sys/kernel/osrelease", line(&release)),
        ("proc/sys/kernel/version", line(Machine::VERSION)),
        ("proc/sys/kernel/random/boot_id", line(Machine::BOOT)),
        ("proc/sys/kernel/pid_max", line("4194304")),
        ("proc/sys/kernel/threads-max", line("262144")),
        ("proc/sys/kernel/perf_event_paranoid", line("2")),
        ("proc/sys/kernel/yama/ptrace_scope", line("1")),
        ("proc/sys/vm/overcommit_memory", line("0")),
        ("proc/sys/vm/max_map_count", line("65530")),
        ("proc/sys/fs/file-max", line("9223372036854775807")),
        ("proc/sys/fs/nr_open", line("1073741816")),
        ("proc/sys/fs/inotify/max_user_watches", line("1048576")),
        ("proc/sys/fs/inotify/max_user_instances", line("128")),
        ("proc/sys/fs/inotify/max_queued_events", line("16384")),
        (
            "etc/passwd",
            line(&format!("root:x:0:0:root:{HOME}:/bin/sh")),
        ),
        ("etc/group", line("root:x:0:")),
    ]
    .into_iter()
    .chain(SETTINGS.map(|(place, value)| (place, line(value))))
    .collect()
}

/// The kernel's settings a build reads, each by its place in the root, and
/// the one value the sandbox shows of it on every build machine (acts-r9,
/// 2026-12-30 07:42: a machine is never refused for its settings, and
/// what a build reads of them is written here): where the kernel lays a
/// program's memory out and how many bits of it are random -- Linux's
/// full randomisation and x86-64's `CONFIG_ARCH_MMAP_RND_BITS` and its
/// compat bits as Debian builds its kernel --, and what it refuses of
/// links, named pipes and files in a directory others may write, as
/// systemd's `sysctl.d/50-default.conf` sets them. What the kernel does
/// beneath them is the build machine's own and is not hidden
/// (docs/build/sandbox.md, "What is not hidden").
pub(super) const SETTINGS: [(&str, &str); 7] = [
    ("proc/sys/kernel/randomize_va_space", "2"),
    ("proc/sys/vm/mmap_rnd_bits", "28"),
    ("proc/sys/vm/mmap_rnd_compat_bits", "8"),
    ("proc/sys/fs/protected_fifos", "1"),
    ("proc/sys/fs/protected_hardlinks", "1"),
    ("proc/sys/fs/protected_regular", "1"),
    ("proc/sys/fs/protected_symlinks", "1"),
];

/// The processor's flags of x86-64's third level, as `/proc/cpuinfo` says
/// them: the baseline's, the second level's and the third's (the psABI's
/// levels).
const FLAGS: &str = "fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 \
                     clflush mmx fxsr sse sse2 ht syscall nx lm cx16 lahf_lm popcnt pni ssse3 \
                     sse4_1 sse4_2 movbe xsave osxsave avx f16c fma avx2 bmi1 bmi2 abm";

/// `/proc/cpuinfo` of [`Machine::PROCESSORS`] processors of x86-64's
/// third level.
fn cpuinfo() -> String {
    (0..Machine::PROCESSORS).fold(String::new(), |mut info, processor| {
        let _ = write!(
            info,
            "processor\t: {processor}\nvendor_id\t: atomos\ncpu family\t: 6\nmodel\t\t: 0\n\
             model name\t: x86-64-v3\nstepping\t: 0\ncpu MHz\t\t: 1000.000\n\
             cache size\t: 0 KB\nphysical id\t: 0\nsiblings\t: {count}\n\
             core id\t\t: {processor}\ncpu cores\t: {count}\napicid\t\t: {processor}\n\
             fpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: 13\nwp\t\t: yes\n\
             flags\t\t: {FLAGS}\nbogomips\t: 2000.00\nclflush size\t: 64\n\
             cache_alignment\t: 64\naddress sizes\t: 48 bits physical, 48 bits virtual\n\
             power management:\n\n",
            count = Machine::PROCESSORS
        );
        info
    })
}

/// `/proc/meminfo` of [`Machine::MEMORY`] bytes, half of them free, and no
/// swap.
fn meminfo() -> String {
    let total = Machine::MEMORY >> 10;
    let free = total / 2;
    [
        ("MemTotal", total),
        ("MemFree", free),
        ("MemAvailable", free),
        ("Buffers", 0),
        ("Cached", 0),
        ("SwapCached", 0),
        ("SwapTotal", 0),
        ("SwapFree", 0),
        ("Shmem", 0),
        ("CommitLimit", total / 2),
        ("Committed_AS", 0),
        ("Hugepagesize", 2048),
    ]
    .iter()
    .fold(String::new(), |mut info, (name, kib)| {
        // As the kernel writes each: the name and its colon in sixteen
        // places, the number in eight.
        let _ = writeln!(info, "{:<16}{kib:>8} kB", format!("{name}:"));
        info
    })
}

/// `/proc/stat` of [`Machine::PROCESSORS`] processors, booted at the
/// epoch, which have done nothing yet.
fn stat() -> String {
    let idle = "0 0 0 0 0 0 0 0 0 0";
    let mut stat = format!("cpu  {idle}\n");
    for processor in 0..Machine::PROCESSORS {
        let _ = writeln!(stat, "cpu{processor} {idle}");
    }
    stat.push_str(
        "intr 0\nctxt 0\nbtime 0\nprocesses 1\nprocs_running 1\nprocs_blocked 0\n\
         softirq 0 0 0 0 0 0 0 0 0 0 0\n",
    );
    stat
}

/// `uname(2)`'s `struct utsname` of [`Machine`]: six names of 65 bytes,
/// each ended by NUL.
pub(super) fn names() -> Vec<u8> {
    let release = Machine::release();
    [
        Machine::SYSTEM,
        Machine::NODE,
        release.as_str(),
        Machine::VERSION,
        Machine::ARCHITECTURE,
        Machine::DOMAIN,
    ]
    .iter()
    .flat_map(|name| {
        let mut field = [0u8; 65];
        let bytes = name.as_bytes();
        let length = bytes.len().min(64);
        field[..length].copy_from_slice(&bytes[..length]);
        field
    })
    .collect()
}

/// `sysinfo(2)`'s `struct sysinfo` of [`Machine`]: no time up and no load,
/// [`Machine::MEMORY`] bytes of memory with half of them free, no swap,
/// one process; each field at the offset the C library's structure has it.
pub(super) fn information() -> Vec<u8> {
    atomos_syscall::system::information_written(Machine::MEMORY, Machine::MEMORY / 2, 1)
}

/// The processors a thread may run on, as `sched_getaffinity(2)` writes
/// them into a mask of `length` bytes: [`Machine::PROCESSORS`] bits from
/// the first, in a mask of eight bytes -- the size a kernel of no more than
/// 64 processors answers with -- or nothing where `length` is less or is no
/// multiple of eight, which the kernel refuses itself.
pub(super) fn affinity(length: u64) -> Option<Vec<u8>> {
    if length < 8 || length % 8 != 0 {
        return None;
    }
    let mask: u64 = (1 << Machine::PROCESSORS) - 1;
    Some(mask.to_le_bytes().to_vec())
}

/// The answer of `notification`'s call for [`Machine`]: what it writes,
/// where, and what it returns -- the listener's decision, which
/// `atomos_confinement::notify` carries out, the one way a listener
/// answers (decision 0139 as amended 2026-12-26). A mask the kernel would
/// refuse is let run, for the kernel's refusal is the answer; a call the
/// sandbox does not answer is said.
pub(super) fn answer(notification: &Notification) -> Result<Answer, Unanswered> {
    let call = u32::try_from(notification.number)
        .ok()
        .and_then(SystemCall::from_number)
        .map_or("an unknown call", SystemCall::word);
    let [first, second, third, ..] = notification.arguments;
    Ok(match call {
        "uname" => Answer::Written {
            written: names(),
            at: first,
            value: 0,
        },
        "sysinfo" => Answer::Written {
            written: information(),
            at: first,
            value: 0,
        },
        "sched_getaffinity" => match affinity(second) {
            Some(mask) => Answer::Written {
                written: mask,
                at: third,
                value: 8,
            },
            None => Answer::Run,
        },
        call => return Err(Unanswered::NotAnswered { call }),
    })
}

/// The machine's files laid in `machine` -- a file system in memory of the
/// sandbox's own -- and each bound, read-only, over its place in `root`
/// where the root has that place as a file: procfs's own, for a build
/// machine whose kernel has them, and the account's databases.
pub(super) fn lay_files(machine: &Path, root: &Path) -> Result<(), Error> {
    for (place, contents) in files() {
        let source = machine.join(place.replace('/', "-"));
        std::fs::write(&source, contents).map_err(|source_error| Error::Io {
            path: source.display().to_string(),
            source: source_error,
        })?;
        let target = root.join(place);
        if std::fs::symlink_metadata(&target).is_ok_and(|found| found.is_file()) {
            super::recipe::bound(
                &source,
                &target,
                atomos_syscall::mount::MountFlags::RDONLY
                    | atomos_syscall::mount::MountFlags::NOSUID
                    | atomos_syscall::mount::MountFlags::NODEV,
            )?;
        }
    }
    Ok(())
}

/// The environment a recipe's programs are given over what the build gives
/// them, as the runner's start takes it: the program actions' own and
/// [`ENVIRONMENT`], and each of [`DEFAULTS`] the build has none of by its
/// name, as `named` says.
pub(super) fn environment(named: impl Fn(&str) -> bool) -> Vec<(OsString, OsString)> {
    over()
        .into_iter()
        .chain(
            DEFAULTS
                .iter()
                .filter(|&&(name, _)| !named(name))
                .map(|&(name, value)| (name.into(), value.into())),
        )
        .collect()
}

/// The program actions' own environment, [`ENVIRONMENT`] and the run's
/// job server ([`the_job_server`]): what every program of a recipe's
/// build is given over what the build gives it.
fn over() -> Vec<(OsString, OsString)> {
    super::action::fixed()
        .into_iter()
        .chain(
            ENVIRONMENT
                .iter()
                .map(|&(name, value)| (name.into(), value.into())),
        )
        .chain([the_job_server()])
        .collect()
}

/// The run's job server as every program of a recipe's build is told it,
/// over whatever the build gives: `MAKEFLAGS` naming the pipe the sandbox
/// binds at [`atomos_recipe_runner::JOBSERVER`]
/// ([`atomos_recipe_runner::makeflags`]). The sandbox's alone, which binds
/// the pipe, in a recipe's shape and a plan's alike -- never the plan's,
/// nor the runner's facility (roadmap M15.122).
pub(super) fn the_job_server() -> (OsString, OsString) {
    ("MAKEFLAGS".into(), atomos_recipe_runner::makeflags().into())
}

/// Where the programs' process writes the description of what a recipe's
/// build sees, beside the tree: read by the build once the run has ended.
pub(super) const DESCRIPTION: &str = "description";

/// The machine's files laid for the programs' process of a recipe or a
/// plan: a file system in memory of its own at `machine`, the shape's
/// place for them, and every file of [`files`] bound from it over its place
/// in `merged`, the root to be -- before the root is changed, while the
/// place is still in sight.
pub(super) fn the_machine_laid(machine: &Path, merged: &Path) -> Result<(), Error> {
    atomos_syscall::mount::mount(
        "tmpfs",
        machine,
        "tmpfs",
        atomos_syscall::mount::MountFlags::NOSUID
            | atomos_syscall::mount::MountFlags::NODEV
            | atomos_syscall::mount::MountFlags::NOEXEC,
        "mode=0755,size=1m,nr_inodes=64",
    )
    .or_unavailable("the files of the machine a build sees could not be laid")?;
    lay_files(machine, merged)
}

/// The machine named as [`Machine`] names it: its host name and its NIS
/// domain name, which a new UTS namespace takes from the build machine's.
pub(super) fn name_the_machine() -> Result<(), Error> {
    atomos_syscall::system::sethostname(Machine::NODE.as_bytes())
        .or_unavailable("the machine a build sees could not be named")?;
    atomos_syscall::system::setdomainname(Machine::DOMAIN.as_bytes())
        .or_unavailable("the machine a build sees could not be given its domain")
}

/// Variables of an environment, each by its name and value.
type Variables = Vec<(OsString, OsString)>;

/// The description of what a program this process starts now sees,
/// written to `file`: for a `recipe`, the variables the sandbox gives it
/// over the build's own and those it gives where the build names none --
/// the build's own are the recipe's, which its key holds --; for a plan,
/// none, as a plan's programs are given its variables alone, which its key
/// holds; and the filter it runs under, `answered` handed to the listener.
pub(super) fn described(
    mut file: std::fs::File,
    recipe: bool,
    answered: &[SystemCall],
) -> Result<(), Error> {
    use std::io::Write as _;
    let (over, under): (Variables, Variables) = if recipe {
        let under = DEFAULTS
            .iter()
            .map(|&(name, value)| (name.into(), value.into()))
            .collect();
        (over(), under)
    } else {
        (Vec::new(), Vec::new())
    };
    let record = super::description::describe(
        (&over, &under),
        &atomos_confinement::program::filter(answered),
    );
    file.write_all(&record)
        .or_unavailable("the description of what a build sees could not be written")
}

/// The confinement of a program action laid on the runner, which every
/// program it starts inherits ([`super::action::confine`]); for a recipe, with the
/// calls the sandbox answers for the machine its build sees, and what
/// answers them, listening (roadmap M24.72): the calls, and what answers
/// them, to ask once the programs have run whether it failed.
pub(super) fn confine_answering(
    recipe: bool,
    writable: &[std::path::PathBuf],
) -> Result<
    (
        Vec<SystemCall>,
        Option<atomos_confinement::notify::Answering>,
    ),
    Error,
> {
    let answered = if recipe { answered() } else { Vec::new() };
    // What answers them is started first, under the programs' filter of
    // its own and not the one with the listener, so that none of its own
    // calls waits for it.
    let answering = if recipe {
        Some(
            atomos_confinement::notify::Answering::ready(
                answer,
                atomos_confinement::program::filter(&[]),
            )
            .or_unavailable("the sandbox could not start what answers for the machine")?,
        )
    } else {
        None
    };
    // A listener where calls are answered, and none where none are
    // (`atomos_confinement::program::confine`): handed to what answers
    // them, which is there exactly then.
    let listener = super::action::confine(&answered, writable)?;
    if let Some((answering, listener)) = answering.as_ref().zip(listener) {
        answering
            .listen(listener)
            .or_unavailable("the sandbox could not hand over what answers for the machine")?;
    }
    Ok((answered, answering))
}

/// A run whose programs went through, failed where what answers for the
/// machine let a call run (`failure`): a program saw this machine.
pub(super) fn unanswered(failure: Option<String>) -> Result<(), Error> {
    failure.map_or(Ok(()), |why| Err(Error::Unavailable { why }))
}

#[cfg(test)]
mod tests {
    use atomos_confinement::notify::{Answer, Unanswered};
    use atomos_syscall::seccomp::{Notification, SystemCall};

    use super::{Machine, affinity, answer, files, meminfo, names};

    /// Verifies: REQ-BUILD-721. Technique: scenario. Oracle: uname(2)'s
    /// `struct new_utsname` (`include/uapi/linux/utsname.h`): six fields of
    /// 65 bytes, each its name ended by NUL, the release third.
    #[test]
    fn the_names_are_laid_as_the_kernel_lays_them() {
        let laid = names();
        assert_eq!(laid.len(), 6 * 65);
        let field = |at: usize| {
            let bytes = laid.get(at * 65..(at + 1) * 65).expect("six fields");
            let end = bytes.iter().position(|&byte| byte == 0).expect("ended");
            String::from_utf8(bytes.get(..end).expect("within").to_vec()).expect("text")
        };
        assert_eq!(
            (0..6).map(field).collect::<Vec<_>>(),
            [
                "Linux",
                "localhost",
                "6.6.0",
                Machine::VERSION,
                "x86_64",
                "(none)"
            ]
        );
    }

    /// Verifies: REQ-BUILD-721. Technique: boundary -- a mask of
    /// seven, eight, twelve and sixteen bytes. Oracle: `sched_getaffinity(2)`:
    /// the kernel refuses a length below its mask's size or no multiple of
    /// a `long`, and writes its mask of eight bytes, which it returns.
    #[test]
    fn the_processors_mask_is_one_processor_where_the_kernel_would_write_one() {
        assert_eq!(affinity(7), None);
        assert_eq!(affinity(8), Some(vec![1, 0, 0, 0, 0, 0, 0, 0]));
        assert_eq!(affinity(12), None);
        assert_eq!(affinity(16), Some(vec![1, 0, 0, 0, 0, 0, 0, 0]));
    }

    /// Verifies: REQ-BUILD-721. Technique: scenario. Oracle: the kernel's
    /// `fs/proc/meminfo.c`: the name and its colon in sixteen places, the
    /// number of KiB in eight, then ` kB`.
    #[test]
    fn the_memory_is_said_as_procfs_says_it() {
        assert_eq!(
            meminfo().lines().next(),
            Some("MemTotal:       33554432 kB")
        );
        let file = |place: &str| {
            files()
                .into_iter()
                .find(|(found, _)| *found == place)
                .map(|(_, contents)| String::from_utf8(contents).expect("text"))
        };
        assert_eq!(
            file("proc/sys/kernel/osrelease").as_deref(),
            Some("6.6.0\n")
        );
        assert_eq!(
            file("etc/passwd").as_deref(),
            Some("root:x:0:0:root:/tmp/home:/bin/sh\n")
        );
    }

    /// Verifies: REQ-BUILD-721. Technique: exhaustive -- every name of
    /// [`super::ANSWERED`]. Oracle: the crate's one table of calls: a name
    /// it does not know would be handed to the kernel, unanswered.
    #[test]
    fn every_answered_call_is_one_of_the_table() {
        assert_eq!(super::answered().len(), super::ANSWERED.len());
    }

    /// Verifies: REQ-BUILD-721. Technique: decision-table -- each answered
    /// call, a mask the kernel refuses, and a call the sandbox does not
    /// answer. Oracle: the calls' own arguments: `uname` and `sysinfo`
    /// write at their first, `sched_getaffinity` at its third.
    #[test]
    fn each_answered_call_is_written_where_its_caller_asked() {
        let asked = |call: &str, arguments: [u64; 6]| Notification {
            id: 1,
            pid: 2,
            number: i32::try_from(call.parse::<SystemCall>().expect("a call").number())
                .expect("small"),
            architecture: atomos_syscall::seccomp::AUDIT_ARCH_X86_64,
            arguments,
        };
        assert_eq!(
            answer(&asked("uname", [0x1000, 0, 0, 0, 0, 0])).ok(),
            Some(Answer::Written {
                written: names(),
                at: 0x1000,
                value: 0
            })
        );
        assert!(matches!(
            answer(&asked("sysinfo", [0x2000, 0, 0, 0, 0, 0])),
            Ok(Answer::Written {
                at: 0x2000,
                value: 0,
                ..
            })
        ));
        assert!(matches!(
            answer(&asked("sched_getaffinity", [0, 128, 0x3000, 0, 0, 0])),
            Ok(Answer::Written {
                at: 0x3000,
                value: 8,
                ..
            })
        ));
        assert_eq!(
            answer(&asked("sched_getaffinity", [0, 4, 0x3000, 0, 0, 0])).ok(),
            Some(Answer::Run)
        );
        assert!(matches!(
            answer(&asked("getpid", [0; 6])),
            Err(Unanswered::NotAnswered { call: "getpid" })
        ));
    }

    /// Verifies: REQ-BUILD-722. Technique: decision-table -- a build that
    /// names a `PATH` and one that names none, against the fixed list.
    /// Oracle: the executor's rule (`atomos-recipe-runner`'s `variables`):
    /// the search path the sandbox gives where the build names none, the
    /// build's own where it names one, and every fixed variable over the
    /// build's whatever it names.
    #[test]
    fn the_search_path_is_the_sandbox_s_where_the_build_names_none() {
        let said = |environment: Vec<(std::ffi::OsString, std::ffi::OsString)>| {
            environment
                .into_iter()
                .map(|(name, value)| {
                    format!("{}={}", name.to_string_lossy(), value.to_string_lossy())
                })
                .collect::<Vec<_>>()
        };
        let bare = said(super::environment(|_| false));
        assert!(
            bare.contains(&format!("PATH={}", atomos_recipe::toolchain::PATH)),
            "{bare:?}"
        );
        assert!(bare.contains(&"HOME=/tmp/home".to_owned()), "{bare:?}");
        let named = said(super::environment(|name| name == "PATH"));
        assert!(
            !named.iter().any(|variable| variable.starts_with("PATH=")),
            "{named:?}"
        );
        assert_eq!(named.len() + 1, bare.len());
        assert!(named.contains(&"TZ=UTC".to_owned()), "{named:?}");
    }

    /// Verifies: REQ-BUILD-720. Technique: scenario, and boundary -- the
    /// release before the floor and the floor's own. Oracle: this build
    /// machine's kernel, which `uname(2)` names: every machine the tests
    /// run on is at the floor or above it, so the check lets it build; a
    /// release below the floor is refused by name.
    #[test]
    fn this_machine_s_kernel_is_at_the_floor() {
        assert!(super::kernel_at_the_floor().is_ok());
        assert!(super::at_the_floor(b"6.6.0").is_ok());
        let refused = super::at_the_floor(b"6.5.13").expect_err("below the floor");
        assert!(
            matches!(
                &refused,
                super::super::Error::BelowTheFloor { release, floor }
                    if release == "6.5.13" && floor == "6.6"
            ),
            "{refused:?}"
        );
        assert_eq!(
            atomos_error::said(&refused),
            "the build machine runs Linux 6.5.13, and a recipe's build is given the calls of Linux \
             6.6: it builds on Linux 6.6 or later (Q-308)"
        );
    }

    /// Verifies: REQ-BUILD-721. Technique: partition -- a root without the
    /// places the files are bound over, and a place for them that is not
    /// there. Oracle: the files are laid whatever the root has, bound only
    /// over a file the root has -- here none, so nothing is mounted -- and
    /// a file that cannot be laid is said by its path.
    #[test]
    fn the_machine_s_files_are_laid_and_bound_only_over_files_the_root_has() {
        let machine = tempfile::tempdir().expect("a directory");
        let root = tempfile::tempdir().expect("a directory");
        super::lay_files(machine.path(), root.path()).expect("laid");
        let laid = std::fs::read_dir(machine.path()).expect("read").count();
        assert_eq!(laid, files().len());
        let missing = machine.path().join("absent");
        let refused = super::lay_files(&missing, root.path()).expect_err("no place");
        assert!(
            atomos_error::said(&refused).contains(&missing.display().to_string()),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Verifies: REQ-BUILD-721. Technique: partition -- no failure of what
    /// answers for the machine, and one. Oracle: the runner's rule: a run
    /// whose programs went through fails where a call was let run, saying
    /// which.
    #[test]
    fn a_run_fails_where_what_answers_for_the_machine_let_a_call_run() {
        assert!(super::unanswered(None).is_ok());
        let failed = super::unanswered(Some("process 7 no longer waits in uname".to_owned()));
        assert!(
            matches!(&failed, Err(super::Error::Unavailable { why }) if why.contains("uname")),
            "{failed:?}"
        );
    }
}
