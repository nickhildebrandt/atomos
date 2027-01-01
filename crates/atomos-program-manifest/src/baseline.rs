// SPDX-License-Identifier: Apache-2.0

//! The directives every service gets, whatever it asked for.

/// The directives every service gets, whatever it asked for.
///
/// [§12]'s baseline, plus the ones that cost nothing and close something. Each
/// is here because turning it off would need an argument, and there is nowhere
/// to make one.
///
/// `MemoryDenyWriteExecute` is in it, and what cannot live under it is a
/// **named exception** ([`crate::Exception::Browser`], §15.6) rather than a field: a
/// caller says what it is running, not which directive to drop.
///
/// One that is **deliberately absent** is worth saying out loud, because its
/// absence looks like an oversight. `PrivateDevices` takes away
/// `/dev/net/tun`, which is what a VPN needs, and the block devices an
/// installer needs. Taking every device away and handing some back is a
/// blanket the caller then fights; device access is a **positive grant**,
/// like a capability ([`crate::Device`]), and lives in the caller's manifest
/// where a reviewer can see it (§12).
///
/// [§12]: ../../../CONTRIBUTING.md
pub const BASELINE: &[(&str, &str)] = &[
    // The one that makes the others hold: no child of this can gain rights
    // the parent did not have.
    ("NoNewPrivileges", "yes"),
    // The filesystem is read-only except for what the service was given.
    ("ProtectSystem", "strict"),
    ("ProtectHome", "yes"),
    // What it writes to its temporary directories is its own, in a file
    // system in memory of its own -- a tenth of the memory, systemd's own
    // bound for one -- and gone when it stops; and so is the memory it
    // shares between its processes. Neither is the machine's, where one
    // service could fill half the memory for everybody (Q-229). Nothing
    // written into the shared memory runs: `noexec` is said where the file
    // system is made, as `NoExecPaths=/dev/shm` beside it would replace it
    // with the machine's ([`WRITE_XOR_EXECUTE`]).
    ("PrivateTmp", "disconnected"),
    ("TemporaryFileSystem", "/dev/shm:mode=1777,noexec"),
    // A process table with nothing else in it.
    ("ProtectProc", "invisible"),
    ("ProcSubset", "pid"),
    // The kernel is not the service's business.
    ("ProtectKernelTunables", "yes"),
    ("ProtectKernelModules", "yes"),
    ("ProtectKernelLogs", "yes"),
    ("ProtectControlGroups", "yes"),
    ("ProtectClock", "yes"),
    ("ProtectHostname", "yes"),
    // No setuid binary it drops can be used to climb back out.
    ("RestrictSUIDSGID", "yes"),
    ("RemoveIPC", "yes"),
    ("RestrictRealtime", "yes"),
    ("RestrictNamespaces", "yes"),
    ("LockPersonality", "yes"),
    ("SystemCallArchitectures", "native"),
    // The set a well-behaved service uses, and nothing beyond it but
    // `memfd_secret(2)`, which systemd puts in no set: every secret
    // atomos-secret's types hold is kept in the memory it makes, which the
    // kernel itself does not map, and a program refused it ends saying so
    // -- it never falls back to ordinary memory. In the baseline, not in
    // each holder's own filter as archreview-r56 had it (the coordinator's
    // ruling of 2026-12-27, decision 0156's amendment of that day, item
    // 6): the call gives a program memory of its own alone, bounded by its
    // memory-lock limit; nearly every program links the secret type
    // through a shared crate, and a refused call would end it. A program
    // that holds no secret makes no such call: the memory is made at its
    // first secret.
    ("SystemCallFilter", "@system-service memfd_secret"),
    ("SystemCallErrorNumber", "EPERM"),
    // No page is both writable and executable, so nothing this service was
    // talked into downloading becomes something it runs. The runtimes that
    // compile while they run are §15.6's named exception. The directive
    // alone does not hold it: what does is [`WRITE_XOR_EXECUTE`], which
    // follows it in every unit that has it and goes with it from every one
    // that has it lifted -- the `noexec` of the unit's own `/dev/shm` above
    // stays even there: a browser maps its shared memory readable and
    // writable, never executable.
    ("MemoryDenyWriteExecute", "yes"),
    // What it creates is readable by nobody else.
    ("UMask", "0077"),
    // Devices are a positive grant (§12): the standard pseudo devices,
    // `/dev/null` and `/dev/urandom` among them, and what the caller was
    // granted -- where systemd's own default lets a unit that listed nothing
    // reach every device there is.
    ("DevicePolicy", "closed"),
];

/// What holds write-xor-execute beside `MemoryDenyWriteExecute=yes`, in
/// this order, after it and after every allowed system call: the directive
/// alone does not (archreview-r163 R163-3; systemd issue 45482). On Linux
/// 6.3 and later systemd lays it as `prctl(PR_SET_MDWE)`, which judges each
/// mapping alone and refuses a mapping both writable and executable and a
/// page made executable later, but not code written through one mapping and
/// mapped executable through another (measured on atomos-build3 and -build10,
/// 2026-12-31, systemd 257.13 and Linux 6.12.122/123), three ways:
///
/// - **System V's shared memory:** a segment written through one attach
///   runs through a second, `SHM_RDONLY|SHM_EXEC`. Its calls are refused
///   (`EPERM`, the baseline's [`BASELINE`] error) after the allow list,
///   where a refusal takes them out of it -- before it, systemd reads the
///   first line as a list of the calls refused and allows them again.
/// - **A file written where the unit writes:** mapped executable, it runs.
///   Nothing is executable but `/usr`, which `ProtectSystem=strict` leaves
///   read-only, and the temporary directories are not. `NoExecPaths=/`
///   reaches no mount systemd makes for the unit itself -- its own `/tmp`,
///   `/var/tmp` and `/dev/shm` and every directory it is granted to write --
///   nor the machine's `/dev`, which a unit of root's may write
///   (systemd.exec(5): the settings do "not extend to submounts"; measured):
///   so each is named, `/dev` and the temporary directories here, the
///   shared memory's where it is made ([`BASELINE`]'s `noexec`), and each
///   place the unit is granted to write by the unit writer after every
///   grant ([`crate::written_places_unexecuted`]).
/// - **A memory file** (`memfd_create(2)`), written and mapped executable,
///   **stays open**: no wall of a unit refuses it, and refusing the call
///   would refuse every sealed memory file atomos's own code makes. The
///   kernel's `vm.memfd_noexec` does not close it: it makes a memory file
///   `MFD_NOEXEC_SEAL`, which takes its execute bits, and a mapping
///   executable asks none of them -- such a file mapped executable ran
///   (measured, as above). What closes it is the mandatory access control
///   refusing a memory file's execution to every domain (decision 0451;
///   `memfd_file execute`, granted by no case: 07-selinuxmanifest1).
///
/// A fourth way, past every mapping, **stays open** too: a process writes
/// its own read-and-execute text through `/proc/self/mem`, which the
/// kernel forces past the mapping's protection, and runs what it wrote
/// (measured on atomos-build18, 2026-12-31, under every closure here and
/// `ProtectProc=invisible`: Debian's Linux 6.12 is built
/// `CONFIG_PROC_MEM_ALWAYS_FORCE=y`). No wall of a unit refuses it; the
/// kernel's own `proc_mem.force_override=never` on its command line does,
/// a block of its own (mdwewalls' report, archreview-r163 R163-3).
///
/// One constant, so that every unit holding the directive holds the same:
/// a system unit's walls ([`crate::Walls`]), a person's sound units among
/// them, a package's daemon's drop-in, the units atomos ships written by
/// hand, and the Console's host spawn, a unit of a person's service manager
/// -- the refused calls alone, as a mount namespace there would hide root's
/// processes from it, its temporary places the login's, not executable, and
/// its home executable until the mandatory access control refuses a file's
/// execution there (07-selinuxmanifest1) --, until they are derived from
/// [`BASELINE`] (05-unitexposurerest2, item 10, which keeps this constant).
pub const WRITE_XOR_EXECUTE: &[(&str, &str)] = &[
    ("SystemCallFilter", "~shmat shmget"),
    ("NoExecPaths", "/ /dev /tmp /var/tmp"),
    ("ExecPaths", "/usr"),
];

/// Why a program that opens files beneath a directory with `openat2(2)`
/// cannot run under `RestrictSUIDSGID=`, said in every unit that leaves it
/// out for that -- a system unit's ([`crate::Walls::decided`]) and a unit
/// of a person's service manager alike: systemd's seccomp rule for the
/// directive cannot read the flags `openat2` holds in a struct, so it
/// answers the call `ENOSYS` as a whole (systemd.exec(5); systemd's
/// `seccomp_restrict_sxid`), and the program has no other way to open
/// beneath a directory through no link (decisions 0114 and 0205). Measured
/// on atomos-build2, 2026-12-25: `openat2` with `RESOLVE_BENEATH` ran under
/// `NoNewPrivileges=yes` and answered `ENOSYS` once `RestrictSUIDSGID=yes`
/// was added. Each unit says beside it why the lift costs it nothing.
pub const OPENS_BENEATH: &str = "it opens files beneath a directory with openat2(2), which the \
                                 seccomp rule of RestrictSUIDSGID= answers ENOSYS as a whole, \
                                 as it cannot read the flags openat2 holds in a struct \
                                 (systemd.exec(5))";

/// How a program's unit refuses it realtime scheduling for itself: the
/// one or the other in every unit, never neither, never both (decision
/// 0253, amended 2026-12-30).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Realtime {
    /// By the baseline's filter, `RestrictRealtime=yes`: every program but
    /// one granted realtime from outside.
    #[default]
    Filtered,
    /// By its realtime limit at 0, soft and hard (`LimitRTPRIO=0`), in the
    /// filter's place, with [`REALTIME_LIMITED_BECAUSE`] said above it: a
    /// program whose threads are granted realtime scheduling from outside
    /// alone, by `atomos-realtime` -- the sound stack's units alone, whose
    /// one list is `atomos_config::media::REALTIME_LIMITED`.
    Limited,
}

/// Why a program whose threads are granted realtime scheduling from
/// outside alone ([`Realtime::Limited`]) has its
/// realtime limit at 0, soft and hard (`LimitRTPRIO=0`), in place of the
/// baseline's `RestrictRealtime=yes`: a comment line each, said above the
/// limit in every unit that has it (decision 0253, amended 2026-12-30; the
/// coordinator's ruling of that day on denialsall's review).
pub const REALTIME_LIMITED_BECAUSE: [&str; 8] = [
    "LimitRTPRIO=0 in place of RestrictRealtime=yes: the same wall, set by the kernel",
    "(decision 0253). A process of the unit is refused SCHED_FIFO, SCHED_RR and",
    "SCHED_DEADLINE, with SCHED_RESET_ON_FORK and without (EPERM), and none raises",
    "the limit again: its hard limit is 0, and it holds no CAP_SYS_RESOURCE.",
    "atomos-realtime grants a thread realtime from outside. RestrictRealtime='s",
    "filter refused, and had the kernel record, module-rt's SCHED_OTHER with",
    "SCHED_RESET_ON_FORK on every start, which is no realtime policy; the limit",
    "refuses what nobody asks.",
];
