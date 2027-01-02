// SPDX-License-Identifier: Apache-2.0

//! `capture boot`: how long the machine took to start -- the
//! decemberplan's #20, and the kernel's own stamps up to the end of its
//! memory's setting up (finding B7-61, measurement 0208: what
//! `init_on_free=1` costs a machine's start on real hardware).
//!
//! - **The service manager's timing**, as `systemd-analyze` says it, asked
//!   as root of the system's manager on its private socket
//!   ([`PRIVATE`]), peer to peer, as the harness asks a person's manager
//!   ([`crate::manager`]): the manager's own timestamps
//!   (`FirmwareTimestampMonotonic` to `FinishTimestampMonotonic`), its
//!   default target, every unit it has loaded (`ListUnits`) with the four
//!   timestamps of its last activation and what it is ordered after
//!   (`After`), and of each timer whether it is `Persistent`. From them,
//!   computed here as `systemd-analyze` computes them (systemd 257,
//!   `src/analyze/`): `boot/time.txt` (`systemd-analyze time`),
//!   `boot/blame.tsv` (`blame`, each unit's activation in microseconds,
//!   the longest first) and `boot/critical-chain.txt` (`critical-chain`)
//!   of the default target, of every persistent timer and of
//!   [`FSTRIM`] -- whether each such timer starts only once the records'
//!   dataset is mounted (decision 0094's note, finding B4-437); and
//!   `boot/units.tsv`, every unit's raw timestamps and its `After`, so that
//!   each is computed again offline.
//! - **The kernel's stamps**, `boot/kernel.txt`: the kernel's log
//!   (`/dev/kmsg`) from its first record to the one `mem_init` ends with
//!   (`Memory: ...K/...K available`), each record as the kernel writes it,
//!   its stamp in microseconds since the kernel started, and its
//!   `mem auto-init:` line, which says whether pages are written over as
//!   they are freed (`heap free:on`, `init_on_free=1`); beside it
//!   `/proc/cmdline` and `/proc/meminfo`, for the memory the stamps are
//!   of. A log whose first records were overwritten since the boot is
//!   said, never failed.
//!
//! A unit's name holds a partition's or a file system's UUID
//! (`dev-disk-by\x2duuid-...device`), a command line the root's: every
//! member is text the check writes the machine's identifiers out of
//! ([`Check::scrubbed`]), and the record counts what it took, by kind.
//! The machine without a system manager's socket has nothing to say:
//! unmet.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use atomos_dbus::connection::Error as Bus;
use atomos_dbus::message::{self, Message};
use atomos_dbus::peer_to_peer::PeerConnection;
use atomos_dbus::specified::PROPERTIES;
use atomos_dbus::value::{Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};

use super::Captured;
use super::archive::Archive;
use super::firmware::kernel_records;
use super::privacy::{Check, Finding, places_said};
use crate::closing::MEMINFO;
use crate::machine::Machine;
use crate::manager::{ANSWER, INTERFACE, NAME, PATH, UNIT};

/// The system's manager's private socket, which only root reaches
/// (systemd 257's `/run/systemd/private`).
pub const PRIVATE: &str = "/run/systemd/private";

/// The interface of a timer's object.
pub const TIMER: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1.Timer");

/// atomos's timer of the file systems' trimming, whose chain is said
/// whether or not it is persistent.
pub const FSTRIM: &str = "atomos-fstrim.timer";

/// What `critical-chain.txt` begins with, as `systemd-analyze` says it.
pub const CHAIN_HEADING: &str = "The time when unit became active or started is printed after the \"@\" character.\nThe time the unit took to start is printed after the \"+\" character.\n";

/// The line `mem_init` ends the kernel's setting up of its memory with.
pub const MEMORY: &str = "Memory: ";

/// The line that says how the kernel writes over memory as it hands it
/// out and takes it back.
pub const AUTO_INIT: &str = "mem auto-init:";

/// `systemd-analyze`'s units of a time span, the largest first, each its
/// microseconds and its suffix (`format_timespan`).
const SPANS: [(u64, &str); 9] = [
    (31_557_600_000_000, "y"),
    (2_629_800_000_000, "month"),
    (604_800_000_000, "w"),
    (86_400_000_000, "d"),
    (3_600_000_000, "h"),
    (60_000_000, "min"),
    (1_000_000, "s"),
    (1_000, "ms"),
    (1, "us"),
];

/// A minute, in microseconds: below it, a span is said in dot notation.
const MINUTE: u64 = 60_000_000;

/// The precision `systemd-analyze` says its spans to: a millisecond.
const ACCURACY: u64 = 1_000;

/// The manager's own timestamps of the boot, in microseconds of the
/// monotonic clock -- the firmware's and the loader's counted back from
/// the kernel's start, as systemd keeps them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Boot {
    /// How long before the kernel the firmware started.
    pub firmware: u64,
    /// How long before the kernel the boot loader started.
    pub loader: u64,
    /// When the initrd's manager started; nought without an initrd.
    pub initrd: u64,
    /// When the manager of the root started.
    pub userspace: u64,
    /// When the boot's last job ended; nought while it runs.
    pub finish: u64,
    /// The default target.
    pub target: String,
}

/// A unit's last activation, in microseconds of the monotonic clock, as
/// the manager keeps it (`InactiveExitTimestampMonotonic` to
/// `InactiveEnterTimestampMonotonic`): nought where it has not been.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Times {
    /// When it began to activate.
    pub activating: u64,
    /// When it became active.
    pub activated: u64,
    /// When it began to deactivate.
    pub deactivating: u64,
    /// When it became inactive.
    pub deactivated: u64,
}

impl Times {
    /// How long it took to start, as `systemd-analyze` takes it: from its
    /// activating to its being active, or, where it never was, to its being
    /// inactive again; nought where neither came after.
    #[must_use]
    pub const fn activation(&self) -> u64 {
        if let Some(span) = self.activated.checked_sub(self.activating) {
            span
        } else if let Some(span) = self.deactivated.checked_sub(self.activating) {
            span
        } else {
            0
        }
    }
}

/// A unit the manager has loaded, its timing and its order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UnitTimes {
    /// Its name.
    pub name: String,
    /// Its last activation.
    pub times: Times,
    /// The units it is ordered after.
    pub after: Vec<String>,
    /// Whether it is a timer that catches up what it missed while the
    /// machine was off (`Persistent=`); none for a unit that is no timer.
    pub persistent: Option<bool>,
}

impl UnitTimes {
    /// Its timing, where it has one: none where it never began to
    /// activate, which `systemd-analyze` leaves out.
    #[must_use]
    pub const fn timed(&self) -> Option<&Times> {
        if self.times.activating == 0 {
            None
        } else {
            Some(&self.times)
        }
    }
}

/// `microseconds` as `systemd-analyze` says a span to the millisecond
/// (`format_timespan`, accuracy `USEC_PER_MSEC`): `2.345s`, `345ms`,
/// `1min 2.345s`, `0`.
#[must_use]
pub fn timespan(microseconds: u64) -> String {
    if microseconds == 0 {
        return "0".to_owned();
    }
    let mut said = String::new();
    let mut left = microseconds;
    let mut something = false;
    for (span, suffix) in SPANS {
        if left == 0 || (left < ACCURACY && something) {
            break;
        }
        if left < span {
            continue;
        }
        let whole = left / span;
        let mut part = left % span;
        let separator = if said.is_empty() { "" } else { " " };
        // A span below a minute with a remainder is said in dot notation,
        // to as many digits as its unit has below the accuracy.
        let mut digits = 0_usize;
        if left < MINUTE && part > 0 {
            let mut unit = span;
            while unit > 1 {
                digits += 1;
                unit /= 10;
            }
            let mut accuracy = ACCURACY;
            while accuracy > 1 && digits > 0 {
                part /= 10;
                digits -= 1;
                accuracy /= 10;
            }
        }
        if digits > 0 {
            let _ = write!(said, "{separator}{whole}.{part:0digits$}{suffix}");
            left = 0;
        } else {
            let _ = write!(said, "{separator}{whole}{suffix}");
            left %= span;
        }
        something = true;
    }
    said
}

/// What `systemd-analyze time` says of `boot`, its default target's
/// timing found in `units`.
#[must_use]
pub fn time(boot: &Boot, units: &[UnitTimes]) -> String {
    if boot.finish == 0 {
        return "the boot has not finished: the manager says no FinishTimestampMonotonic\n"
            .to_owned();
    }
    let mut said = "Startup finished in ".to_owned();
    if boot.firmware > 0 {
        let _ = write!(
            said,
            "{} (firmware) + ",
            timespan(boot.firmware.saturating_sub(boot.loader))
        );
    }
    if boot.loader > 0 {
        let _ = write!(said, "{} (loader) + ", timespan(boot.loader));
    }
    let kernel = if boot.initrd > 0 {
        boot.initrd
    } else {
        boot.userspace
    };
    let _ = write!(said, "{} (kernel)", timespan(kernel));
    if boot.initrd > 0 {
        let _ = write!(
            said,
            " + {} (initrd)",
            timespan(boot.userspace.saturating_sub(boot.initrd))
        );
    }
    let _ = writeln!(
        said,
        " + {} (userspace) = {}",
        timespan(boot.finish.saturating_sub(boot.userspace)),
        timespan(boot.firmware + boot.finish)
    );
    let activated = units
        .iter()
        .find(|unit| unit.name == boot.target)
        .map_or(0, |unit| unit.times.activated);
    if activated > 0 {
        let _ = writeln!(
            said,
            "{} reached after {} in userspace.",
            boot.target,
            timespan(activated.saturating_sub(boot.userspace))
        );
    } else {
        let _ = writeln!(said, "{} was never reached.", boot.target);
    }
    said
}

/// What `systemd-analyze blame` says of `units`, a line each: its name and
/// how long it took to start in microseconds, the longest first; a unit
/// that took no time is left out.
#[must_use]
pub fn blame(units: &[UnitTimes]) -> String {
    let mut timed: Vec<(u64, &str)> = units
        .iter()
        .filter_map(|unit| {
            unit.timed()
                .map(|times| (times.activation(), unit.name.as_str()))
        })
        .filter(|(activation, _)| *activation > 0)
        .collect();
    timed.sort_by(|one, other| other.0.cmp(&one.0).then(one.1.cmp(other.1)));
    let mut said = "unit\tmicroseconds\n".to_owned();
    for (activation, name) in timed {
        let _ = writeln!(said, "{name}\t{activation}");
    }
    said
}

/// Every unit of `units`, a line each, with its four timestamps, whether
/// it is a persistent timer and what it is ordered after: what the chains
/// are computed from, kept so that they are computed again offline.
#[must_use]
pub fn table(units: &[UnitTimes]) -> String {
    let mut said =
        "unit\tinactive-exit\tactive-enter\tactive-exit\tinactive-enter\tpersistent\tafter\n"
            .to_owned();
    for unit in units {
        let persistent = match unit.persistent {
            Some(true) => "yes",
            Some(false) => "no",
            None => "-",
        };
        let _ = writeln!(
            said,
            "{}\t{}\t{}\t{}\t{}\t{persistent}\t{}",
            unit.name,
            unit.times.activating,
            unit.times.activated,
            unit.times.deactivating,
            unit.times.deactivated,
            unit.after.join(" ")
        );
    }
    said
}

/// The critical chain of `root`, as `systemd-analyze critical-chain` says
/// it (systemd 257, `analyze-critical-chain.c`, without its colours and
/// with its tree drawn in ASCII): `root` with how long it took, then
/// below each unit the units it is ordered after that became active
/// last -- of those active before the boot finished -- each with when it
/// became active since userspace started (`@`) and how long it took
/// (`+`), a unit met again said `...`.
#[must_use]
pub fn critical_chain(boot: &Boot, units: &[UnitTimes], root: &str) -> String {
    let by_name: BTreeMap<&str, &UnitTimes> = units
        .iter()
        .map(|unit| (unit.name.as_str(), unit))
        .collect();
    let mut said = String::new();
    let root_times = by_name.get(root).and_then(|unit| unit.timed());
    match root_times {
        Some(times) if times.activation() > 0 => {
            let _ = writeln!(said, "{root} +{}", timespan(times.activation()));
        }
        Some(times) if times.activated > boot.userspace => {
            let _ = writeln!(
                said,
                "{root} @{}",
                timespan(times.activated - boot.userspace)
            );
        }
        Some(_) => {
            let _ = writeln!(said, "{root}");
        }
        None => {}
    }
    let mut met = vec![root.to_owned()];
    below(boot, &by_name, root, 0, 0, &mut met, &mut said);
    said
}

/// Whether `times` count in a chain: active, and before the boot
/// finished (`times_in_range`).
const fn in_range(boot: &Boot, times: &Times) -> bool {
    times.activated > 0 && times.activated <= boot.finish
}

/// The chain below `name`, at `level`, `branches` the levels above whose
/// trees go on, each unit met kept in `met`, written to `said`
/// (`list_dependencies_one`).
fn below(
    boot: &Boot,
    named: &BTreeMap<&str, &UnitTimes>,
    name: &str,
    level: usize,
    branches: u64,
    met: &mut Vec<String>,
    said: &mut String,
) {
    let Some(unit) = named.get(name) else {
        return;
    };
    let timing = |dependency: &str| named.get(dependency).and_then(|unit| unit.timed()).copied();
    let mut after: Vec<&String> = unit.after.iter().collect();
    after
        .sort_by_key(|dependency| std::cmp::Reverse(timing(dependency).map_or(0, |t| t.activated)));
    let longest = after
        .iter()
        .filter_map(|dependency| timing(dependency))
        .filter(|times| in_range(boot, times))
        .map(|times| times.activated)
        .max()
        .unwrap_or(0);
    if longest == 0 {
        return;
    }
    let chained: Vec<(&String, Times)> = after
        .into_iter()
        .filter_map(|dependency| timing(dependency).map(|times| (dependency, times)))
        .filter(|(_, times)| in_range(boot, times) && times.activated == longest)
        .collect();
    let count = chained.len();
    for (index, (dependency, times)) in chained.into_iter().enumerate() {
        let last = index + 1 == count;
        let deeper = (branches << 1) | u64::from(!last);
        line(said, level, branches, last, dependency, Some(&times), boot);
        if met.iter().any(|known| known == dependency) {
            line(said, level + 1, deeper, true, "...", None, boot);
            continue;
        }
        met.push(dependency.clone());
        below(boot, named, dependency, level + 1, deeper, met, said);
        if last {
            break;
        }
    }
}

/// One line of a chain: its tree to `level`, `name`, and its timing where
/// it has one (`list_dependencies_print`).
fn line(
    said: &mut String,
    level: usize,
    branches: u64,
    last: bool,
    name: &str,
    times: Option<&Times>,
    boot: &Boot,
) {
    for depth in (1..=level).rev() {
        let going_on = depth <= 64 && branches & (1 << (depth - 1)) != 0;
        said.push_str(if going_on { "| " } else { "  " });
    }
    said.push_str(if last { "`-" } else { "|-" });
    match times {
        Some(times) if times.activation() > 0 => {
            let _ = writeln!(
                said,
                "{name} @{} +{}",
                timespan(times.activating.saturating_sub(boot.userspace)),
                timespan(times.activation())
            );
        }
        Some(times) if times.activated > boot.userspace => {
            let _ = writeln!(
                said,
                "{name} @{}",
                timespan(times.activated - boot.userspace)
            );
        }
        _ => {
            let _ = writeln!(said, "{name}");
        }
    }
}

/// The units whose critical chains are said: the default target, every
/// persistent timer by name, and [`FSTRIM`] where it is loaded.
#[must_use]
pub fn chained(boot: &Boot, units: &[UnitTimes]) -> Vec<String> {
    let mut roots = vec![boot.target.clone()];
    let mut timers: Vec<&str> = units
        .iter()
        .filter(|unit| unit.persistent == Some(true) || unit.name == FSTRIM)
        .map(|unit| unit.name.as_str())
        .collect();
    timers.sort_unstable();
    roots.extend(timers.into_iter().map(str::to_owned));
    roots
}

/// What the kernel's log says up to the end of `mem_init`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Kernel {
    /// The records kept, each as the kernel wrote it (`<priority>,
    /// <sequence>,<microseconds>,<flags>;<text>`), a line each: from the
    /// first to [`MEMORY`]'s, and the [`AUTO_INIT`] line where it came
    /// later.
    pub kept: String,
    /// The sequence number of the log's first record: nought where the
    /// log holds the boot's first.
    pub first: Option<u64>,
    /// The stamp of [`MEMORY`]'s record, in microseconds since the kernel
    /// started; none where the log no longer holds it.
    pub memory: Option<u64>,
    /// Whether pages are written over as they are freed, as [`AUTO_INIT`]
    /// says (`heap free:on`); none where it says nothing.
    pub freed_written_over: Option<bool>,
}

/// A record's sequence number, stamp and text, from its line as
/// `/dev/kmsg` writes it; none for a line that continues a record
/// (` KEY=value`) or has no header.
fn record(line: &str) -> Option<(u64, u64, &str)> {
    let (header, text) = line.split_once(';')?;
    let mut fields = header.split(',');
    let _priority = fields.next()?;
    let sequence = fields.next()?.parse().ok()?;
    let stamp = fields.next()?.parse().ok()?;
    Some((sequence, stamp, text))
}

/// What `log`, `/dev/kmsg`'s lines from its start, says up to the end of
/// `mem_init`.
#[must_use]
pub fn kernel(log: &str) -> Kernel {
    let mut kernel = Kernel::default();
    let mut ended = false;
    let mut auto_init = None;
    for line in log.lines() {
        let Some((sequence, stamp, text)) = record(line) else {
            continue;
        };
        let _first = kernel.first.get_or_insert(sequence);
        if let Some(said) = text.strip_prefix(AUTO_INIT) {
            kernel.freed_written_over = if said.contains("heap free:on") {
                Some(true)
            } else if said.contains("heap free:off") {
                Some(false)
            } else {
                None
            };
            if ended {
                auto_init = Some(line);
            }
        }
        if ended {
            continue;
        }
        kernel.kept.push_str(line);
        kernel.kept.push('\n');
        if text.starts_with(MEMORY) {
            kernel.memory = Some(stamp);
            ended = true;
        }
    }
    if !ended {
        // The log no longer reaches back to mem_init's end: none of what
        // it holds is of the stamps, but the auto-init line, where it is.
        kernel.kept = log
            .lines()
            .filter(|line| record(line).is_some_and(|(_, _, text)| text.starts_with(AUTO_INIT)))
            .fold(String::new(), |mut kept, line| {
                let _ = writeln!(kept, "{line}");
                kept
            });
    } else if let Some(line) = auto_init {
        kernel.kept.push_str(line);
        kernel.kept.push('\n');
    }
    kernel
}

/// What `kernel` and the machine's `MemTotal` (`meminfo`'s line) say, a
/// sentence each.
#[must_use]
pub fn kernel_said(kernel: &Kernel, meminfo: Option<&str>) -> Vec<String> {
    let mut said = Vec::new();
    if let Some(first) = kernel.first.filter(|first| *first > 0) {
        said.push(format!(
            "the kernel's log begins at its record {first}: the boot's first records were overwritten before this capture"
        ));
    }
    said.push(kernel.memory.map_or_else(
        || {
            "the kernel's log holds no line of mem_init's end (Memory:), so its stamp is not known"
                .to_owned()
        },
        |stamp| {
            format!(
                "mem_init ended {stamp} microseconds after the kernel started, by the kernel's log"
            )
        },
    ));
    said.push(format!(
        "pages written over as they are freed (init_on_free): {}",
        match kernel.freed_written_over {
            Some(true) => "on",
            Some(false) => "off",
            None => "unsaid",
        }
    ));
    // The kernel's account read by its one parser; said in kibibytes, as
    // the file says it.
    let account = meminfo.map(|meminfo| {
        atomos_syscall_process::meminfo::read(meminfo.as_bytes()).map(|account| account.total())
    });
    said.push(match account {
        Some(Ok(Some(total))) => format!("the machine's memory: MemTotal {} kB", total / 1024),
        Some(Err(_)) => format!(
            "the machine's memory is unsaid ({MEMINFO} is no account of the memory as the kernel writes one)"
        ),
        _ => format!("the machine's memory is unsaid ({MEMINFO} has no MemTotal)"),
    });
    said
}

/// Why the system's manager could not be asked.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// Its socket was not reached, or did not authenticate.
    #[error("the system's manager at {address} was not reached")]
    Unreached {
        /// The address.
        address: String,
        /// Why not.
        #[source]
        source: Bus,
    },
    /// A call failed: refused, unanswered, or the connection lost.
    #[error("the system's manager did not answer {method}")]
    Unanswered {
        /// The method.
        method: &'static str,
        /// Why not.
        #[source]
        source: Bus,
    },
    /// An answer was of another shape than its method's.
    #[error("the system's manager answered {method} with no {what}")]
    Shape {
        /// The method.
        method: &'static str,
        /// What it lacked.
        what: &'static str,
    },
    /// A message could not be made: a unit's object that breaks D-Bus's
    /// grammar of a path, which no answer of the manager's does.
    #[error(transparent)]
    Message(#[from] message::Error),
}

/// The system's manager on its private socket.
struct System {
    connection: PeerConnection,
}

impl System {
    /// The manager of `machine`, connected.
    fn of(machine: &Machine) -> Result<Self, Error> {
        let address = format!("unix:path={}", machine.path(PRIVATE).display());
        let connection = PeerConnection::open(&address, ANSWER)
            .map_err(|source| Error::Unreached { address, source })?;
        Ok(Self { connection })
    }

    /// `method` of `interface` called on `path` with `body`: its answer's
    /// first value.
    fn call(
        &mut self,
        method: &'static str,
        path: &str,
        interface: ReverseDomainName,
        body: Vec<Value>,
    ) -> Result<Value, Error> {
        let call = Message::method_call(path, method)?
            .with_interface(interface)?
            .with_destination(NAME)?
            .with_body(body)?;
        let answer = self
            .connection
            .call(&call, ANSWER)
            .map_err(|source| Error::Unanswered { method, source })?;
        answer
            .body()
            .ok()
            .and_then(<[Value]>::first)
            .cloned()
            .ok_or(Error::Shape {
                method,
                what: "value",
            })
    }

    /// Every property of `interface` of the object `path`.
    fn properties(&mut self, path: &str, interface: ReverseDomainName) -> Result<Array, Error> {
        match self.call(
            "GetAll",
            path,
            PROPERTIES,
            vec![Value::from(interface.word())],
        )? {
            Value::Array(properties) => Ok(properties),
            _ => Err(Error::Shape {
                method: "GetAll",
                what: "properties",
            }),
        }
    }

    /// The manager's timestamps, its default target, and every unit it
    /// has loaded with its timing.
    fn timing(&mut self) -> Result<(Boot, Vec<UnitTimes>), Error> {
        let manager = self.properties(PATH, INTERFACE)?;
        let Value::String(target) = self.call("GetDefaultTarget", PATH, INTERFACE, Vec::new())?
        else {
            return Err(Error::Shape {
                method: "GetDefaultTarget",
                what: "unit",
            });
        };
        let boot = Boot {
            firmware: microseconds(&manager, "FirmwareTimestampMonotonic")?,
            loader: microseconds(&manager, "LoaderTimestampMonotonic")?,
            initrd: microseconds(&manager, "InitRDTimestampMonotonic")?,
            userspace: microseconds(&manager, "UserspaceTimestampMonotonic")?,
            finish: microseconds(&manager, "FinishTimestampMonotonic")?,
            target,
        };
        let Value::Array(listed) = self.call("ListUnits", PATH, INTERFACE, Vec::new())? else {
            return Err(Error::Shape {
                method: "ListUnits",
                what: "units",
            });
        };
        let mut units = Vec::new();
        for item in listed.items() {
            let (name, path) = match item.fields() {
                Some(
                    [
                        Value::String(name),
                        _,
                        _,
                        _,
                        _,
                        _,
                        Value::ObjectPath(path),
                        ..,
                    ],
                ) => (name.clone(), path.to_string()),
                _ => {
                    return Err(Error::Shape {
                        method: "ListUnits",
                        what: "unit's name and object",
                    });
                }
            };
            let properties = self.properties(&path, UNIT)?;
            let times = Times {
                activating: microseconds(&properties, "InactiveExitTimestampMonotonic")?,
                activated: microseconds(&properties, "ActiveEnterTimestampMonotonic")?,
                deactivating: microseconds(&properties, "ActiveExitTimestampMonotonic")?,
                deactivated: microseconds(&properties, "InactiveEnterTimestampMonotonic")?,
            };
            let after = properties
                .entry("After")
                .and_then(Value::variant)
                .and_then(Value::array)
                .map_or_else(Vec::new, |after| {
                    after
                        .items()
                        .iter()
                        .filter_map(Value::string)
                        .map(str::to_owned)
                        .collect()
                });
            let persistent = if std::path::Path::new(&name)
                .extension()
                .is_some_and(|ending| ending == "timer")
            {
                let said = self.call(
                    "Get",
                    &path,
                    PROPERTIES,
                    vec![Value::from(TIMER.word()), Value::from("Persistent")],
                )?;
                Some(
                    said.variant()
                        .and_then(Value::boolean)
                        .ok_or(Error::Shape {
                            method: "Get",
                            what: "Persistent",
                        })?,
                )
            } else {
                None
            };
            units.push(UnitTimes {
                name,
                times,
                after,
                persistent,
            });
        }
        Ok((boot, units))
    }
}

/// The timestamp `name` of `properties`, in microseconds.
fn microseconds(properties: &Array, name: &'static str) -> Result<u64, Error> {
    match properties.entry(name).and_then(Value::variant) {
        Some(Value::Uint64(microseconds)) => Ok(*microseconds),
        _ => Err(Error::Shape {
            method: "GetAll",
            what: name,
        }),
    }
}

/// The boot's timing and the kernel's stamps captured on `machine`, every
/// member scrubbed by `check`.
#[must_use]
pub fn captured(machine: &Machine, check: &Check) -> Captured {
    if !machine.path(PRIVATE).exists() {
        return Captured {
            unmet: Some(format!(
                "the machine has no system manager to ask ({PRIVATE} is not there)"
            )),
            ..Captured::default()
        };
    }
    let mut members: Vec<(String, String)> = Vec::new();
    let mut evidence = Vec::new();
    match System::of(machine).and_then(|mut system| system.timing()) {
        Ok((boot, units)) => {
            let said = time(&boot, &units);
            evidence.extend(said.lines().map(str::to_owned));
            let roots = chained(&boot, &units);
            let chains: Vec<String> = roots
                .iter()
                .map(|root| critical_chain(&boot, &units, root))
                .collect();
            evidence.push(format!(
                "{} units loaded, {} of them timed; the critical chains of {}",
                units.len(),
                units.iter().filter(|unit| unit.timed().is_some()).count(),
                roots.join(", ")
            ));
            members.push(("boot/time.txt".to_owned(), said));
            members.push(("boot/blame.tsv".to_owned(), blame(&units)));
            members.push((
                "boot/critical-chain.txt".to_owned(),
                format!("{CHAIN_HEADING}\n{}", chains.join("\n")),
            ));
            members.push(("boot/units.tsv".to_owned(), table(&units)));
        }
        Err(error) => evidence.push(format!(
            "the system's manager was not asked: {}",
            atomos_error::said(&error)
        )),
    }
    match kernel_records(machine) {
        Ok(log) => {
            let read = kernel(&log);
            let meminfo = machine.text(MEMINFO).ok();
            evidence.extend(kernel_said(&read, meminfo.as_deref()));
            members.push(("boot/kernel.txt".to_owned(), read.kept));
            members.extend(
                meminfo.map(|meminfo| (MEMINFO.trim_start_matches('/').to_owned(), meminfo)),
            );
            members.extend(
                machine
                    .text("/proc/cmdline")
                    .ok()
                    .map(|cmdline| ("proc/cmdline".to_owned(), cmdline)),
            );
        }
        Err(error) => evidence.push(format!(
            "the kernel's log was not read: {}",
            atomos_error::said(&error)
        )),
    }
    let mut archive = Archive::default();
    let mut taken: Vec<Finding> = Vec::new();
    for (name, text) in members {
        let (scrubbed, findings) = check.scrubbed(text.as_bytes());
        taken.extend(findings);
        archive.put(name, scrubbed);
    }
    evidence.push(places_said(&taken).map_or_else(
        || "the boot's timing and the kernel's log held no identifier of the machine".to_owned(),
        |places| format!("the boot's timing and the kernel's log: {places}"),
    ));
    let unmet = archive
        .is_empty()
        .then(|| "neither the system's manager nor the kernel's log was read".to_owned());
    Captured {
        archive,
        evidence,
        unmet,
    }
}

#[cfg(test)]
mod tests {
    use std::thread::JoinHandle;

    use atomos_dbus::message::Message;
    use atomos_dbus::names::ObjectPath;
    use atomos_dbus::signature::Type;
    use atomos_dbus::value::{Array, Value};

    use super::{
        Boot, CHAIN_HEADING, FSTRIM, Kernel, PRIVATE, Times, UnitTimes, blame, captured, chained,
        critical_chain, kernel, kernel_said, table, time, timespan,
    };
    use crate::capture::privacy::{Check, Identifier, Kind, Value as Identified};
    use crate::machine::Machine;

    /// A unit named `name`, activating at `activating` and active at
    /// `activated`, ordered after `after`.
    fn unit(name: &str, activating: u64, activated: u64, after: &[&str]) -> UnitTimes {
        UnitTimes {
            name: name.to_owned(),
            times: Times {
                activating,
                activated,
                ..Times::default()
            },
            after: after.iter().map(|&after| after.to_owned()).collect(),
            persistent: None,
        }
    }

    /// A boot of a machine with an initrd, finished at 9 s.
    fn boot() -> Boot {
        Boot {
            firmware: 7_123_000,
            loader: 2_345_000,
            initrd: 1_234_000,
            userspace: 3_234_000,
            finish: 9_000_000,
            target: "graphical.target".to_owned(),
        }
    }

    /// A boot's units: the target after the display manager and the
    /// network, which became active together; the display manager after
    /// the basic target, the network after it too.
    fn units() -> Vec<UnitTimes> {
        let mut units = vec![
            unit(
                "graphical.target",
                8_500_000,
                8_500_000,
                &["display.service", "network.service", "late.service"],
            ),
            unit("display.service", 6_000_000, 8_000_000, &["basic.target"]),
            unit(
                "network.service",
                7_000_000,
                8_000_000,
                &["basic.target", "never.service"],
            ),
            unit("basic.target", 5_000_000, 5_000_000, &["sysinit.target"]),
            unit("sysinit.target", 4_000_000, 4_500_000, &[]),
            // After the boot finished: in no chain.
            unit("late.service", 9_100_000, 9_500_000, &[]),
            unit("never.service", 0, 0, &[]),
            unit("records.mount", 4_600_000, 4_700_000, &["sysinit.target"]),
        ];
        let mut timer = unit(
            "logrotate.timer",
            5_100_000,
            5_100_000,
            &["records.mount", "sysinit.target"],
        );
        timer.persistent = Some(true);
        units.push(timer);
        let mut quiet = unit("quiet.timer", 5_100_000, 5_100_000, &[]);
        quiet.persistent = Some(false);
        units.push(quiet);
        units.push(unit(FSTRIM, 5_200_000, 5_200_000, &["records.mount"]));
        units
    }

    #[test]
    fn a_span_is_said_as_systemd_analyze_says_it() {
        for (microseconds, said) in [
            (0, "0"),
            (999, "999us"),
            (345_678, "345ms"),
            (2_345_678, "2.345s"),
            (2_005_000, "2.005s"),
            (2_000_000, "2s"),
            (62_345_678, "1min 2.345s"),
            (3_600_000_000, "1h"),
            (90_061_000_000, "1d 1h 1min 1s"),
        ] {
            assert_eq!(timespan(microseconds), said, "{microseconds}");
        }
    }

    #[test]
    fn a_unit_s_activation_is_to_its_being_active_or_inactive_again() {
        let times = |activating, activated, deactivated| Times {
            activating,
            activated,
            deactivating: 0,
            deactivated,
        };
        assert_eq!(times(10, 25, 0).activation(), 15);
        assert_eq!(times(10, 0, 40).activation(), 30);
        assert_eq!(times(10, 0, 0).activation(), 0);
        assert_eq!(unit("x", 0, 5, &[]).timed(), None);
    }

    #[test]
    fn the_boot_s_phases_are_said_as_systemd_analyze_time_says_them() {
        assert_eq!(
            time(&boot(), &units()),
            "Startup finished in 4.778s (firmware) + 2.345s (loader) + 1.234s (kernel) + 2s (initrd) + 5.766s (userspace) = 16.123s\ngraphical.target reached after 5.266s in userspace.\n"
        );
        let without = Boot {
            firmware: 0,
            loader: 0,
            initrd: 0,
            target: "multi-user.target".to_owned(),
            ..boot()
        };
        assert_eq!(
            time(&without, &units()),
            "Startup finished in 3.234s (kernel) + 5.766s (userspace) = 9s\nmulti-user.target was never reached.\n"
        );
        let running = Boot {
            finish: 0,
            ..boot()
        };
        assert_eq!(
            time(&running, &[]),
            "the boot has not finished: the manager says no FinishTimestampMonotonic\n"
        );
    }

    #[test]
    fn blame_lists_each_timed_unit_the_longest_first() {
        assert_eq!(
            blame(&units()),
            "unit\tmicroseconds\ndisplay.service\t2000000\nnetwork.service\t1000000\nsysinit.target\t500000\nlate.service\t400000\nrecords.mount\t100000\n"
        );
    }

    #[test]
    fn the_target_s_chain_follows_what_became_active_last_before_it() {
        assert_eq!(
            critical_chain(&boot(), &units(), "graphical.target"),
            "graphical.target @5.266s\n\
             |-display.service @2.766s +2s\n\
             | `-basic.target @1.766s\n\
             |   `-sysinit.target @766ms +500ms\n\
             `-network.service @3.766s +1s\n\
             \x20 `-basic.target @1.766s\n\
             \x20   `-...\n"
        );
    }

    #[test]
    fn a_persistent_timer_s_chain_shows_whether_it_waited_for_the_records() {
        let units = units();
        assert_eq!(
            chained(&boot(), &units),
            ["graphical.target", FSTRIM, "logrotate.timer"]
        );
        assert_eq!(
            critical_chain(&boot(), &units, "logrotate.timer"),
            "logrotate.timer @1.866s\n`-records.mount @1.366s +100ms\n  `-sysinit.target @766ms +500ms\n"
        );
        assert_eq!(
            critical_chain(&boot(), &units, "display.service"),
            "display.service +2s\n`-basic.target @1.766s\n  `-sysinit.target @766ms +500ms\n"
        );
        // A unit the manager does not have: no line, as systemd-analyze
        // writes none; one active before userspace: its name alone.
        assert_eq!(critical_chain(&boot(), &units, "gone.service"), "");
        let early = vec![unit("early.target", 1_000, 1_000, &[])];
        assert_eq!(
            critical_chain(&boot(), &early, "early.target"),
            "early.target\n"
        );
    }

    #[test]
    fn every_unit_s_timing_is_kept_for_offline() {
        let units = units();
        let said = table(&units);
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(
            lines[0],
            "unit\tinactive-exit\tactive-enter\tactive-exit\tinactive-enter\tpersistent\tafter"
        );
        assert_eq!(lines.len(), units.len() + 1);
        assert!(lines.contains(
            &"logrotate.timer\t5100000\t5100000\t0\t0\tyes\trecords.mount sysinit.target"
        ));
        assert!(lines.contains(&"quiet.timer\t5100000\t5100000\t0\t0\tno\t"));
        assert!(lines.contains(&"sysinit.target\t4000000\t4500000\t0\t0\t-\t"));
    }

    /// A kernel's log from its start: its header, the memory, a line
    /// continued, `mem_init`'s end and what came after.
    const LOG: &str = "6,0,0,-;Linux version 6.12.57+deb13-amd64\n\
                       6,1,0,-;Command line: BOOT_IMAGE=/vmlinuz init_on_free=1\n\
                       6,2,15,-;mem auto-init: stack:all(zero), heap alloc:on, heap free:on\n\
                       \x20SUBSYSTEM=cpu\n\
                       6,3,412345,-;Memory: 31957772K/33193600K available\n\
                       6,4,412400,-;SLUB: HWalign=64\n\
                       6,5,412401,-;Memory: said again, past the end\n";

    #[test]
    fn the_kernel_s_log_is_kept_to_mem_init_s_end() {
        let read = kernel(LOG);
        assert_eq!(
            read,
            Kernel {
                kept: "6,0,0,-;Linux version 6.12.57+deb13-amd64\n\
                       6,1,0,-;Command line: BOOT_IMAGE=/vmlinuz init_on_free=1\n\
                       6,2,15,-;mem auto-init: stack:all(zero), heap alloc:on, heap free:on\n\
                       6,3,412345,-;Memory: 31957772K/33193600K available\n"
                    .to_owned(),
                first: Some(0),
                memory: Some(412_345),
                freed_written_over: Some(true),
            }
        );
        assert_eq!(
            kernel_said(&read, Some("MemFree: 1 kB\nMemTotal:       32554328 kB\n")),
            [
                "mem_init ended 412345 microseconds after the kernel started, by the kernel's log",
                "pages written over as they are freed (init_on_free): on",
                "the machine's memory: MemTotal 32554328 kB",
            ]
        );
        // The auto-init line after mem_init's end is kept beside it.
        let later = "6,0,0,-;first\n6,1,90,-;Memory: 1K/2K available\n6,2,95,-;mem auto-init: heap free:off\n";
        let read = kernel(later);
        assert_eq!(read.kept, later);
        assert_eq!(read.freed_written_over, Some(false));
        assert_eq!(
            kernel("6,0,0,-;mem auto-init: stack:off\n").freed_written_over,
            None
        );
    }

    #[test]
    fn a_log_whose_first_records_were_overwritten_is_said_and_not_failed() {
        let read = kernel(
            "6,812,9000000,-;mem auto-init: heap free:on\n6,813,9000001,-;usb 1-1: new device\n",
        );
        assert_eq!(read.memory, None);
        assert_eq!(read.first, Some(812));
        assert_eq!(read.kept, "6,812,9000000,-;mem auto-init: heap free:on\n");
        assert_eq!(
            kernel_said(&read, None),
            [
                "the kernel's log begins at its record 812: the boot's first records were overwritten before this capture",
                "the kernel's log holds no line of mem_init's end (Memory:), so its stamp is not known",
                "pages written over as they are freed (init_on_free): on",
                "the machine's memory is unsaid (/proc/meminfo has no MemTotal)",
            ]
        );
        assert_eq!(
            kernel_said(&read, Some("MemTotal: many\n"))[3],
            "the machine's memory is unsaid (/proc/meminfo is no account of the memory as the kernel writes one)"
        );
        assert_eq!(kernel(""), Kernel::default());
    }

    /// How the played system manager answers.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Played {
        /// As systemd does.
        Whole,
        /// Every call refused.
        Refusing,
        /// A unit's properties without its timestamps.
        Untimed,
        /// Its answers of other shapes.
        Garbled,
        /// A timer's `Persistent` of another type.
        Unpersisted,
        /// Its properties answered with no body.
        Bodiless,
        /// Its default target answered as a number.
        Untargeted,
        /// Its units answered as text.
        Unlisted,
        /// Its units answered as structures of one field.
        Misshapen,
    }

    /// The unit named for a partition's UUID, as systemd escapes its
    /// device's path.
    const DEVICE: &str =
        "dev-disk-by\\x2dpartuuid-a1b2c3d4\\x2de5f6\\x2d4789\\x2d8abc\\x2ddef012345678.device";

    /// The partition's UUID.
    const PARTITION: [u8; 16] = [
        0xa1, 0xb2, 0xc3, 0xd4, 0xe5, 0xf6, 0x47, 0x89, 0x8a, 0xbc, 0xde, 0xf0, 0x12, 0x34, 0x56,
        0x78,
    ];

    /// The units the played manager lists: its name, its object, its
    /// timestamps and what it is after.
    fn listed() -> Vec<(&'static str, &'static str, [u64; 4], Vec<&'static str>)> {
        vec![
            (
                "graphical.target",
                "/org/freedesktop/systemd1/unit/graphical_2etarget",
                [8_000_000, 8_000_000, 0, 0],
                vec![DEVICE, "atomos-fstrim.timer"],
            ),
            (
                DEVICE,
                "/org/freedesktop/systemd1/unit/device",
                [3_500_000, 4_000_000, 0, 0],
                vec![],
            ),
            (
                FSTRIM,
                "/org/freedesktop/systemd1/unit/atomos_2dfstrim_2etimer",
                [5_000_000, 5_000_000, 0, 0],
                vec![DEVICE],
            ),
        ]
    }

    /// The system's manager played on `machine`'s private socket, each
    /// call answered as `played` says, until its connection ends.
    fn played(machine: &Machine, played: Played) -> JoinHandle<Vec<String>> {
        crate::manager::tests::serving(&machine.path(PRIVATE), move |call, _| {
            (vec![answer(call, played)], false)
        })
    }

    /// What the played manager answers `call` with.
    #[expect(
        clippy::too_many_lines,
        reason = "one arm for each way the played manager answers, read together"
    )]
    fn answer(call: &Message, played: Played) -> Message {
        let reply = |body: Vec<Value>| {
            Message::method_return(call)
                .and_then(|reply| reply.with_body(body))
                .expect("a reply")
        };
        if played == Played::Refusing {
            return Message::error(call, atomos_dbus::specified::ACCESS_DENIED, "no")
                .expect("an error");
        }
        let member = call.member().map_or_default(ToString::to_string);
        let object = call.path().map_or_default(ToString::to_string);
        let garbled = played == Played::Garbled;
        match member.as_str() {
            "GetAll" if object == super::PATH => {
                if garbled {
                    return reply(vec![Value::from("bare")]);
                }
                if played == Played::Bodiless {
                    return reply(Vec::new());
                }
                reply(vec![Value::Array(Array::variant_dictionary(
                    [
                        ("FirmwareTimestampMonotonic", 7_000_000),
                        ("LoaderTimestampMonotonic", 2_000_000),
                        ("InitRDTimestampMonotonic", 1_000_000),
                        ("UserspaceTimestampMonotonic", 3_000_000),
                        ("FinishTimestampMonotonic", 9_000_000),
                    ]
                    .map(|(name, value)| (name.to_owned(), Value::Uint64(value))),
                ))])
            }
            "GetDefaultTarget" if played == Played::Untargeted => reply(vec![Value::Uint32(1)]),
            "GetDefaultTarget" => reply(vec![Value::from("graphical.target")]),
            "ListUnits" if played == Played::Unlisted => reply(vec![Value::from("units")]),
            "ListUnits" if played == Played::Misshapen => {
                let element = Type::Struct(vec![Type::String]);
                let items = vec![Value::Struct(vec![Value::from("x.service")])];
                reply(vec![Value::Array(
                    Array::new(element, items).expect("an array"),
                )])
            }
            "ListUnits" => {
                let element = Type::Struct(vec![
                    Type::String,
                    Type::String,
                    Type::String,
                    Type::String,
                    Type::String,
                    Type::String,
                    Type::ObjectPath,
                    Type::Uint32,
                    Type::String,
                    Type::ObjectPath,
                ]);
                let items = listed()
                    .into_iter()
                    .map(|(name, path, _, _)| {
                        let object =
                            |text: &str| Value::ObjectPath(ObjectPath::read(text).expect("a path"));
                        let text = |text: &str| Value::from(text);
                        Value::Struct(vec![
                            text(name),
                            text("a unit"),
                            text("loaded"),
                            text("active"),
                            text("active"),
                            text(""),
                            object(path),
                            Value::Uint32(0),
                            text(""),
                            object("/"),
                        ])
                    })
                    .collect();
                reply(vec![Value::Array(
                    Array::new(element, items).expect("an array"),
                )])
            }
            "GetAll" => {
                let (_, _, [activating, activated, deactivating, deactivated], after) = listed()
                    .into_iter()
                    .find(|(_, path, _, _)| *path == object)
                    .expect("a listed unit");
                let mut properties = vec![(
                    "After".to_owned(),
                    Value::Array(
                        Array::new(Type::String, after.into_iter().map(Value::from).collect())
                            .expect("an array"),
                    ),
                )];
                if played != Played::Untimed {
                    properties.extend(
                        [
                            ("InactiveExitTimestampMonotonic", activating),
                            ("ActiveEnterTimestampMonotonic", activated),
                            ("ActiveExitTimestampMonotonic", deactivating),
                            ("InactiveEnterTimestampMonotonic", deactivated),
                        ]
                        .map(|(name, value)| (name.to_owned(), Value::Uint64(value))),
                    );
                }
                reply(vec![Value::Array(Array::variant_dictionary(properties))])
            }
            // The timer's `Persistent`.
            _ => {
                let persistent = if played == Played::Unpersisted {
                    Value::from("yes")
                } else {
                    Value::Boolean(false)
                };
                reply(vec![Value::Variant(Box::new(persistent))])
            }
        }
    }

    /// A machine under a shallow directory -- a socket's path holds 107
    /// bytes (§5d rule 31) -- with a kernel's log, its memory and its
    /// command line.
    fn shallow() -> (atomos_testkit::shallow::Directory, Machine) {
        let directory = atomos_testkit::shallow::directory("boot").expect("a directory");
        let machine = Machine::under(directory.path());
        for path in ["/dev", "/proc"] {
            std::fs::create_dir_all(machine.path(path)).expect("laid out");
        }
        for (path, text) in [
            ("/dev/kmsg", LOG),
            ("/proc/meminfo", "MemTotal:       32554328 kB\n"),
            (
                "/proc/cmdline",
                "root=PARTUUID=a1b2c3d4-e5f6-4789-8abc-def012345678 init_on_free=1\n",
            ),
        ] {
            machine.write(path, text).expect("written");
        }
        (directory, machine)
    }

    /// The check of the played machine's partition.
    fn check() -> Check {
        Check::of(&[
            Identifier::new(Kind::PartitionUuid, Identified::Uuid(PARTITION))
                .expect("an identifier"),
        ])
        .expect("searchable")
    }

    /// The member `name` of `captured`'s archive, as text.
    fn member(captured: &crate::capture::Captured, name: &str) -> Option<String> {
        captured
            .archive
            .members()
            .find(|(member, _)| *member == name)
            .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
    }

    #[test]
    fn the_boot_is_captured_from_its_manager_and_its_kernel_with_the_partition_written_out() {
        let (_directory, machine) = shallow();
        let served = played(&machine, Played::Whole);
        let captured = captured(&machine, &check());
        served.join().expect("the played manager");
        assert_eq!(captured.unmet, None);
        let names: Vec<&str> = captured.archive.members().map(|(name, _)| name).collect();
        assert_eq!(
            names,
            [
                "boot/blame.tsv",
                "boot/critical-chain.txt",
                "boot/kernel.txt",
                "boot/time.txt",
                "boot/units.tsv",
                "proc/cmdline",
                "proc/meminfo",
            ]
        );
        for (name, bytes) in captured.archive.members() {
            assert_eq!(check().found(bytes), None, "{name}");
        }
        let chain = member(&captured, "boot/critical-chain.txt").expect("the chains");
        assert!(chain.starts_with(CHAIN_HEADING), "{chain}");
        assert!(chain.contains("atomos-fstrim.timer @2s\n"), "{chain}");
        assert!(!chain.contains("a1b2c3d4"), "{chain}");
        assert!(
            member(&captured, "boot/units.tsv")
                .expect("the units")
                .contains("atomos-fstrim.timer\t5000000\t5000000\t0\t0\tno\t")
        );
        assert_eq!(
            member(&captured, "proc/cmdline").as_deref(),
            Some("root=PARTUUID=00000000-0000-0000-0000-000000000000 init_on_free=1\n")
        );
        assert_eq!(
            captured.evidence[..4],
            [
                "Startup finished in 5s (firmware) + 2s (loader) + 1s (kernel) + 2s (initrd) + 6s (userspace) = 16s",
                "graphical.target reached after 5s in userspace.",
                "3 units loaded, 3 of them timed; the critical chains of graphical.target, atomos-fstrim.timer",
                "mem_init ended 412345 microseconds after the kernel started, by the kernel's log",
            ]
        );
        assert!(
            captured.evidence.last().is_some_and(|said| said
                .starts_with("the boot's timing and the kernel's log: written over")
                && said.contains("partition UUID")),
            "{:?}",
            captured.evidence
        );
    }

    #[test]
    fn a_manager_that_refuses_or_answers_otherwise_is_said_and_the_kernel_still_kept() {
        for (played_as, said) in [
            (
                Played::Refusing,
                "the system's manager was not asked: the system's manager did not answer GetAll",
            ),
            (
                Played::Garbled,
                "the system's manager was not asked: the system's manager answered GetAll with no properties",
            ),
            (
                Played::Untimed,
                "the system's manager was not asked: the system's manager answered GetAll with no InactiveExitTimestampMonotonic",
            ),
            (
                Played::Unpersisted,
                "the system's manager was not asked: the system's manager answered Get with no Persistent",
            ),
            (
                Played::Bodiless,
                "the system's manager was not asked: the system's manager answered GetAll with no value",
            ),
            (
                Played::Untargeted,
                "the system's manager was not asked: the system's manager answered GetDefaultTarget with no unit",
            ),
            (
                Played::Unlisted,
                "the system's manager was not asked: the system's manager answered ListUnits with no units",
            ),
            (
                Played::Misshapen,
                "the system's manager was not asked: the system's manager answered ListUnits with no unit's name and object",
            ),
        ] {
            let (_directory, machine) = shallow();
            let served = played(&machine, played_as);
            let captured = captured(&machine, &check());
            served.join().expect("the played manager");
            assert!(
                captured.evidence[0].starts_with(said),
                "{played_as:?}: {:?}",
                captured.evidence
            );
            assert!(member(&captured, "boot/kernel.txt").is_some());
            assert_eq!(member(&captured, "boot/time.txt"), None);
        }
    }

    #[test]
    fn a_manager_whose_socket_is_not_served_and_a_kernel_log_that_does_not_read_are_said() {
        let directory = atomos_testkit::shallow::directory("boot").expect("a directory");
        let machine = Machine::under(directory.path());
        // The socket's place holds a file no manager listens on.
        std::fs::create_dir_all(machine.path("/run/systemd")).expect("laid out");
        machine.write(PRIVATE, "").expect("written");
        let captured = captured(&machine, &check());
        assert!(
            captured.evidence[0].starts_with(
                "the system's manager was not asked: the system's manager at unix:path="
            )
        );
        assert!(captured.evidence[1].starts_with("the kernel's log was not read: "));
        assert_eq!(
            captured.evidence[2],
            "the boot's timing and the kernel's log held no identifier of the machine"
        );
        assert!(captured.archive.is_empty());
        assert_eq!(
            captured.unmet.as_deref(),
            Some("neither the system's manager nor the kernel's log was read")
        );
    }

    #[test]
    fn a_machine_without_a_system_manager_is_unmet() {
        let directory = tempfile::tempdir().expect("a directory");
        let captured = captured(&Machine::under(directory.path()), &check());
        assert_eq!(
            captured.unmet.as_deref(),
            Some("the machine has no system manager to ask (/run/systemd/private is not there)")
        );
        assert!(captured.archive.is_empty());
    }
}
