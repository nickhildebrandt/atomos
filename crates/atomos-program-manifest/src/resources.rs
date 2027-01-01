// SPDX-License-Identifier: Apache-2.0

//! How much of the machine a program may use: every unit that runs beyond
//! its start bounded in its tasks and its memory, its memory throttled
//! before anything ends it (decision 0411 item 8).

/// A mebibyte, the step a bound of memory is said in.
const MIB: u64 = 1 << 20;

/// What a bound of memory holds over the most a part was measured to hold:
/// a quarter to spare, in whole mebibytes -- measurement 0193's margin over
/// a measured peak, which the peaks of the runs that measured it stay well
/// inside. The one rule both a unit's throttle ([`Memory::Throttled`]) and
/// what an image's requirements count a measured part by
/// (`atomos_config::requirements::Measured::share`) are worked out by, so
/// that what an image is required to have for a part is what its unit may
/// hold before it is throttled.
///
/// ```
/// use atomos_program_manifest::spared;
///
/// // 2.5 MiB held at most: 3.125 MiB, the next whole mebibyte.
/// assert_eq!(spared(5 << 19), 4 << 20);
/// assert_eq!(spared(0), 0);
/// ```
#[must_use]
pub const fn spared(peak: u64) -> u64 {
    peak.saturating_add(peak.div_ceil(4))
        .div_ceil(MIB)
        .saturating_mul(MIB)
}

/// What bounds a long-running service's memory (decision 0411 item 8):
/// a throttle, above which the kernel takes back what it can of the
/// service's own and makes its allocations wait, and which never ends it --
/// and, where the bound is a security property, an end above the throttle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Memory {
    /// Throttled above this many bytes (`MemoryHigh=`), and never ended for
    /// its memory: its need -- what it was measured to hold at most, or
    /// what follows from what it does -- with the margin [`spared`] gives
    /// it. What it holds beyond is taken back from it first, before
    /// anything of the machine's beside it, and it lives on, slower.
    Throttled(u64),
    /// Throttled above `high` bytes as [`Self::Throttled`] is, and ended
    /// above `most` (`MemoryMax=`): for a parser of input an attacker
    /// writes, where the bound is a security property -- what such input
    /// makes it hold is the attacker's, and the end bounds it --, and for
    /// nothing else. The throttle comes first, so that legitimate input
    /// that asks more of it than its need -- a burst -- slows it rather than
    /// ends it; the end, above it, bounds what no throttle stops: memory the
    /// kernel cannot take back. `parses` says what it parses, in its unit.
    Ended {
        /// What it is throttled above: its need, with the margin [`spared`]
        /// gives it; below `most`.
        high: u64,
        /// The most it may hold: the largest input it takes.
        most: u64,
        /// What hostile input it parses, said in its unit beside the bound.
        parses: &'static str,
    },
    /// Its account's, counted and bounded with everything else of the
    /// account's (Q-229, measurement 0193): for a unit run in a person's or
    /// a seat session's account slice ([`crate::Slice::Account`],
    /// [`crate::Slice::Session`]), or one that opens a login session, whose
    /// processes logind moves into the session's scope -- a bound of the
    /// unit's own would bound what the account's bounds already do, or
    /// nothing at all.
    Persons,
    /// The workload's, as the workload it is (decision 0152 §4): for a unit
    /// that divides its control group among what the operator runs in it --
    /// k3s, whose pods are the operator's ([`crate::Exception::ContainerHost`])
    /// -- which a bound of its own would hold to less than what the operator
    /// declared it.
    Delegated,
    /// Neither throttled nor ended, `because` its unit says: for a program
    /// every other unit of the machine waits for, which must never stand
    /// still at a bound while they wait -- the keyring, whose derivation
    /// of a vault's key takes the memory the vault was made with
    /// (decision 0411 item 8, the coordinator's ruling of 2026-12-31 on
    /// unitbounds' decision 2). What it may hold is counted in the image's
    /// requirements instead, and its tasks are bounded.
    Unthrottled {
        /// Why nothing bounds it, said in its unit.
        because: &'static str,
    },
}

impl Memory {
    /// The directives its unit says it by, and their values: a throttle,
    /// and an end above it for a parser of hostile input; none for one
    /// bounded by its account's or the workload's slice, nor for one
    /// unthrottled.
    #[must_use]
    pub fn directives(self) -> Vec<(&'static str, String)> {
        match self {
            Self::Throttled(bytes) => vec![("MemoryHigh", sized(bytes))],
            Self::Ended { high, most, .. } => {
                vec![("MemoryHigh", sized(high)), ("MemoryMax", sized(most))]
            }
            Self::Persons | Self::Delegated | Self::Unthrottled { .. } => Vec::new(),
        }
    }

    /// What it is throttled above, in bytes, where it is throttled.
    #[must_use]
    pub const fn high(self) -> Option<u64> {
        match self {
            Self::Throttled(high) | Self::Ended { high, .. } => Some(high),
            Self::Persons | Self::Delegated | Self::Unthrottled { .. } => None,
        }
    }

    /// Why its unit says it so, one line beside the directive: what a
    /// reader of the unit and the build's audit read.
    #[must_use]
    pub fn because(self) -> String {
        match self {
            Self::Throttled(_) => {
                "Its memory throttled above its need, never ended for it (decision 0411 item 8)."
                    .to_owned()
            }
            Self::Ended { parses, .. } => format!(
                "Its memory throttled above its need, and ended above its bound, a security \
                 property: it parses {parses} (decision 0411 item 8)."
            ),
            Self::Persons => "Its memory bounded with its account's, by its account's slice \
                              (Q-229)."
                .to_owned(),
            Self::Delegated => "Its memory bounded as the workload it divides among what it \
                                runs, by the workload's slice (decision 0152 item 4)."
                .to_owned(),
            Self::Unthrottled { because } => {
                format!("Its memory neither throttled nor ended: {because} (decision 0411 item 8).")
            }
        }
    }
}

/// `bytes` as systemd reads a size: in whole mebibytes where it is a whole
/// number of them, `64M`, else in bytes.
fn sized(bytes: u64) -> String {
    if bytes.is_multiple_of(MIB) && bytes > 0 {
        format!("{}M", bytes / MIB)
    } else {
        bytes.to_string()
    }
}

/// How much of the machine a service may use, and what of it is counted.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Limits {
    /// What bounds its memory ([`Memory`]): every service that runs beyond
    /// its start has one ([`crate::ProgramManifest::unbounded`]).
    pub memory: Option<Memory>,
    /// A ceiling on processes and threads (`TasksMax=`): every service that
    /// runs beyond its start has one, cheap and safe
    /// ([`crate::ProgramManifest::unbounded`]).
    pub tasks: Option<u32>,
    /// A share of one core, as a percentage: `50%` is half a core.
    pub cpu: Option<String>,
    /// How long it may run, as systemd writes a span: `30s`, `6h` -- a
    /// oneshot to its end (`TimeoutStartSec=`, its start being its run),
    /// any other from its start (`RuntimeMaxSec=`). Past it the unit
    /// fails, said as a timeout (decision 0051's rule, on the machine).
    pub time: Option<String>,
    /// A ceiling on open files, soft and hard alike (`LimitNOFILE=`): above
    /// systemd's 1024 where that is too few -- one for each client a daemon
    /// holds open --, or below it for a program that holds a known few,
    /// whose hard ceiling it lowers from systemd's 524288 as well -- a
    /// link's engine of the atomos Network Manager, before the program
    /// lowers its own.
    pub files: Option<u32>,
    /// Whether what it reads from and writes to block devices is counted
    /// (`IOAccounting=`): said, beside its processor time and its memory
    /// peak, in the line systemd logs as it stops -- which systemd logs
    /// where a run read or wrote more than a mebibyte, however little it
    /// held. For a service that writes a device, so that each run says
    /// what it wrote and held at most, on a console that ends with it
    /// (measurement 0240).
    pub io_counted: bool,
    /// How much memory it may lock in, as systemd writes a size
    /// (`LimitMEMLOCK=`, soft and hard alike), the kernel's bound on what
    /// `mlock(2)` takes; the calls that lock are `@system-service`'s own
    /// (`@memlock` is in it in systemd 257), so no filter is added. For the
    /// one service that holds files in memory (decision 0400); none locks
    /// anything otherwise, and the bound is the kernel's default.
    pub locked: Option<String>,
}

impl Limits {
    /// Bounded in `tasks` and throttled above `need` bytes with the margin
    /// [`spared`] gives it: the bounds of a long-running service of
    /// atomos's own whose need is measured or follows from what it does.
    #[must_use]
    pub fn throttled(need: u64, tasks: u32) -> Self {
        Self {
            memory: Some(Memory::Throttled(spared(need))),
            tasks: Some(tasks),
            ..Self::default()
        }
    }

    /// Bounded in `tasks`, throttled above `need` bytes with the margin
    /// [`spared`] gives it, and ended above `most`, a parser of the hostile
    /// input `parses` names ([`Memory::Ended`]).
    #[must_use]
    pub fn ended(need: u64, most: u64, parses: &'static str, tasks: u32) -> Self {
        Self {
            memory: Some(Memory::Ended {
                high: spared(need),
                most,
                parses,
            }),
            tasks: Some(tasks),
            ..Self::default()
        }
    }

    /// Bounded in `tasks`, its memory its account's or its session's
    /// ([`Memory::Persons`]): the bounds of a unit of a person's session.
    #[must_use]
    pub fn persons(tasks: u32) -> Self {
        Self {
            memory: Some(Memory::Persons),
            tasks: Some(tasks),
            ..Self::default()
        }
    }
}
