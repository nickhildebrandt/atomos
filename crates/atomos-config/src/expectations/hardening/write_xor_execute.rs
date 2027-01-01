// SPDX-License-Identifier: Apache-2.0

//! Write-xor-execute held by the act, not by the directive's text
//! (archreview-r163 R163-3, REQ-SEC-37): `MemoryDenyWriteExecute=yes`, laid
//! by systemd 257 on Linux 6.3 and later as `prctl(PR_SET_MDWE)`, judges
//! each mapping alone, so what holds it is what follows it in every unit
//! (`atomos_program_manifest::WRITE_XOR_EXECUTE`): System V's shared memory
//! refused, and nothing a unit may write mapped executable. Each way is
//! attempted by `atomos-testd write-xor-execute` in a transient unit of the
//! walls the manifest compiler writes and the places the unit writer
//! grants, as the kernel answers it; a memory file, which no wall of a unit
//! closes, is said open by name in every row, never passed.

use atomos_program_manifest::{Directories, Network, ProgramManifest, WRITE_XOR_EXECUTE};

use super::super::{
    Breaker, Check, Expectation, Level, Origin, Outcome, Section, a_filter_s_error, dropped_in,
    quoted, refusing_a_call,
};
use super::helpers::as_a_property;
use crate::schema::Config;

/// The name of the claim's program's state and runtime directories.
const DIRECTORY: &str = "atomos-write-execute";

/// The way the act says open in every row: a memory file, mapped
/// executable, which no wall of a unit refuses.
const OPEN: &str = "open:memory-file";

/// How the walls close a way.
#[derive(Debug, Clone, Copy)]
enum Closed {
    /// By System V's calls refused after the allow list.
    Calls,
    /// By the shared memory's file system made unexecutable where it is
    /// made.
    SharedMemory,
    /// By the place made unexecutable (`NoExecPaths=`).
    Place(&'static str),
}

/// A way a row of the claim asks, by `atomos-testd write-xor-execute`'s
/// word for it, and how the walls close it.
#[derive(Debug, Clone, Copy)]
struct Way {
    /// Its word.
    word: &'static str,
    /// How it is closed.
    closed: Closed,
}

/// The state directory the claim's unit is granted, as the system's
/// manager makes it.
const STATE: &str = "/var/lib/atomos-write-execute";

/// The runtime directory it is granted.
const RUNTIME: &str = "/run/atomos-write-execute";

/// Every way the walls close, each a row.
const WAYS: [Way; 6] = [
    Way {
        word: "segment",
        closed: Closed::Calls,
    },
    Way {
        word: "shared-memory",
        closed: Closed::SharedMemory,
    },
    Way {
        word: "temporary",
        closed: Closed::Place("/tmp"),
    },
    Way {
        word: "var-temporary",
        closed: Closed::Place("/var/tmp"),
    },
    Way {
        word: "state",
        closed: Closed::Place(STATE),
    },
    Way {
        word: "runtime",
        closed: Closed::Place(RUNTIME),
    },
];

/// The program whose walls the act is attempted under: one that keeps
/// state and a runtime directory, and answers over a local socket alone --
/// systemd-run 257 takes no `RestrictAddressFamilies=none` for a transient
/// unit (measured on atomos-build14, 2026-12-23).
fn program() -> ProgramManifest {
    ProgramManifest {
        network: Network::Unix,
        directories: Directories {
            state: vec![DIRECTORY.to_owned()],
            runtime: vec![DIRECTORY.to_owned()],
            ..Directories::default()
        },
        ..ProgramManifest::new(
            "atomos-write-execute",
            "Writes code where it may and asks the kernel to map it executable",
        )
    }
}

/// The lines of the claim's unit, as the unit file says them, comments
/// left out: the walls the manifest compiler writes, its directories as
/// the unit writer grants them, and, last, the places they grant made
/// unexecutable, as the unit writer says them
/// (`atomos_program_manifest::written_places_unexecuted`: `%S` and `%t`,
/// the system's manager's `/var/lib` and `/run`, which a transient unit
/// takes resolved).
fn unit_lines() -> Vec<String> {
    let mut lines: Vec<String> = program()
        .walls()
        .lines()
        .into_iter()
        .filter(|line| !line.starts_with('#'))
        .collect();
    lines.extend([
        format!("StateDirectory={DIRECTORY}"),
        format!("RuntimeDirectory={DIRECTORY}"),
        format!("NoExecPaths={STATE} {RUNTIME}"),
    ]);
    lines
}

/// [`unit_lines`] without what holds the directive -- its closures, the
/// places made unexecutable, and the shared memory's `noexec` -- the
/// directive kept: the unit the negative control runs in, as the baseline
/// was before them.
fn control_lines() -> Vec<String> {
    control_lines_of(&unit_lines())
}

/// Every place the unit's lines `lines` make unexecutable, in their order.
fn unexecutable(lines: &[String]) -> Vec<&str> {
    lines
        .iter()
        .filter_map(|line| line.strip_prefix("NoExecPaths="))
        .flat_map(str::split_ascii_whitespace)
        .collect()
}

/// The command that runs `atomos-testd write-xor-execute` with `asked` in
/// the transient unit `unit` of `lines`, under a user of the moment.
fn run(unit: &str, lines: &[String], asked: &[&str]) -> Vec<String> {
    [
        "systemd-run",
        "--quiet",
        "--wait",
        "--pipe",
        "--collect",
        &format!("--unit={unit}.service"),
        "--property=DynamicUser=yes",
    ]
    .into_iter()
    .map(str::to_owned)
    .chain(lines.iter().map(|line| as_a_property(line)))
    .chain(
        [super::super::reading::TESTD, "write-xor-execute"]
            .into_iter()
            .chain(asked.iter().copied())
            .map(str::to_owned),
    )
    .collect()
}

/// That each way past `MemoryDenyWriteExecute=` the walls close is refused
/// by the kernel to a unit's process, and that the memory file stays open,
/// said by name.
///
/// Verifies: REQ-SEC-37. Technique: one case each way, attempted as an
/// attacker would. Oracle: the kernel's answer, read back -- `EPERM` or
/// `EACCES` to the executable mapping.
///
/// Broken, each row, by a drop-in over its unit that reopens its way alone
/// (measured on atomos-build8, 2026-12-31, in transient units of the build
/// account's own manager, which reads a drop-in as the system's does; the
/// system's own the breaker run on an image shows): System V's calls
/// allowed again after their refusal; the shared memory made executable
/// (`ExecPaths=`, which replaces the unit's own file system with the
/// machine's); and for a place, its `NoExecPaths=` taken back -- the empty
/// assignment, which a drop-in over a transient unit takes, and every other
/// place laid again --, as `ExecPaths=` nested inside it does not.
pub(super) fn write_xor_execute_held() -> Vec<Expectation> {
    let lines = unit_lines();
    let control = control_lines();
    WAYS.iter()
        .flat_map(|way| {
            let unit = format!("atomos-write-execute-{}", way.word);
            let reopened = reopened(*way, &lines, place_of(*way));
            let closed = Expectation {
                breaker: dropped_in(&format!("{unit}.service"), Section::Service, &reopened),
                id: format!("hardening:write_xor_execute/{}", way.word),
                level: Level::Three,
                origin: Origin::defaulted("hardening"),
                check: provoking(
                    *way,
                    Check::CommandSucceeds {
                        argv: run(&unit, &lines, &[way.word, OPEN]),
                    },
                ),
            };
            [closed, controlled(*way, &control)]
        })
        .collect()
}

/// The negative control of `way`: the same act, in a unit of `control`'s
/// lines -- the directive without what holds it --, seen to map
/// executable what it wrote. Broken by the way's closure laid over the
/// unit by a drop-in: System V's calls refused after the allow list, or
/// the way's place made unexecutable.
///
/// Verifies: REQ-SEC-37. Technique: negative control. Oracle: the
/// kernel's answer, read back -- the executable mapping made.
fn controlled(way: Way, control: &[String]) -> Expectation {
    let unit = format!("atomos-write-execute-control-{}", way.word);
    let file = format!("{unit}.service");
    let closure = closure(way, place_of(way));
    Expectation {
        breaker: match way.closed {
            Closed::Calls => refusing_a_call(&file, &closure, REFUSED),
            Closed::SharedMemory | Closed::Place(_) => {
                dropped_in(&file, Section::Service, &closure)
            }
        },
        id: format!("hardening:write_xor_execute/control/{}", way.word),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: run(&unit, control, &["control", way.word]),
        },
    }
}

/// The call System V's way is refused first: the act makes its segment
/// before it attaches it, and the unit's filter answers the making with an
/// error, which the kernel records (a test image's `SYSTEMD_LOG_SECCOMP=1`).
const REFUSED: &str = "shmget";

/// `check`, of a row that asks `way` refused: where the unit's filter
/// refuses it -- System V's calls --, the refusal declared, which
/// `hardening:nothing_refused` then excuses ([`Check::Provoking`]) and
/// without which the row fails.
fn provoking(way: Way, check: Check) -> Check {
    match way.closed {
        Closed::Calls => Check::Provoking {
            provoked: a_filter_s_error(REFUSED),
            claim: Box::new(check),
        },
        Closed::SharedMemory | Closed::Place(_) => check,
    }
}

/// The walls of a person's host spawn the rows below are asked under
/// (`atomos-modules`' `person.rs`, whose unit holds each line, which its
/// tests hold to these): no namespace of its own -- what it writes is the
/// person's -- and the calls of a service but System V's shared memory.
pub const A_PERSON_S_HOST_SPAWN: &[&str] = &[
    "NoNewPrivileges=yes",
    "LockPersonality=yes",
    "RestrictRealtime=yes",
    "RestrictSUIDSGID=yes",
    "SystemCallArchitectures=native",
    "RestrictAddressFamilies=AF_UNIX",
    "MemoryDenyWriteExecute=yes",
    "SystemCallFilter=@system-service memfd_secret",
    "SystemCallFilter=~@privileged @resources",
    "SystemCallErrorNumber=EPERM",
    "RestrictNamespaces=yes",
    "UMask=0077",
    "KeyringMode=private",
    "SystemCallFilter=~shmat shmget",
];

/// The way a person's host spawn holds closed: System V's calls.
const SPAWN_CLOSED: &str = "segment";

/// The ways a person's host spawn leaves to their login -- whose `/tmp`,
/// `/var/tmp` and `/dev/shm` are `pam_namespace`'s, in memory and not
/// executable, the user manager's too (`atomos-modules`' `memory.rs`) --
/// and the memory file, which nothing refuses.
const SPAWN_LEFT: [&str; 4] = [
    "shared-memory",
    "temporary",
    "var-temporary",
    "open:memory-file",
];

/// The rows of write-xor-execute of a person's host spawn, in the service
/// manager of the first person of a desktop, whose session opens at boot:
/// under the spawn's walls ([`A_PERSON_S_HOST_SPAWN`]) System V's calls are
/// refused, with its control, and its places are the login's. None on a
/// machine without a desktop: no person's manager runs there. A person's
/// daemons are units of the system's manager, held by the rows above.
///
/// Verifies: REQ-SEC-37. Technique: one case each way, attempted as an
/// attacker would, as the person. Oracle: the kernel's answer, read back.
pub(super) fn write_xor_execute_held_by_the_host_spawn(config: &Config) -> Vec<Expectation> {
    let Some(person) = config
        .desktop
        .as_ref()
        .and_then(|desktop| desktop.value.users.first())
        .map(|person| person.value.clone())
    else {
        return Vec::new();
    };
    let manager = Manager { person };
    let spawn: Vec<String> = A_PERSON_S_HOST_SPAWN
        .iter()
        .map(|line| (*line).to_owned())
        .collect();
    let unit = "atomos-write-execute-spawn";
    let (breaks, mends) = manager.dropped_in(unit, "SystemCallFilter=shmat shmget\n");
    let held = Expectation {
        // Reopened, the act maps what it asks: another answer than the
        // refusal the claim says.
        breaker: Breaker::Commands {
            breaks,
            mends,
            outcome: Outcome::Otherwise,
        },
        id: "hardening:write_xor_execute/spawn".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: Check::Provoking {
            provoked: a_filter_s_error(REFUSED),
            claim: Box::new(manager.run(
                unit,
                &spawn,
                &[&[SPAWN_CLOSED][..], &SPAWN_LEFT[..]].concat(),
            )),
        },
    };
    let unit = "atomos-write-execute-spawn-control";
    let uncalled: Vec<String> = spawn
        .into_iter()
        .filter(|line| line != "SystemCallFilter=~shmat shmget")
        .collect();
    // Its break refuses the segment: the refusal declared.
    let (breaks, mends) = manager.dropped_in(unit, "SystemCallFilter=~shmat shmget\n");
    let controlled = Expectation {
        breaker: Breaker::Refusing {
            breaks,
            mends,
            outcome: Outcome::Otherwise,
            provoked: a_filter_s_error(REFUSED),
        },
        id: "hardening:write_xor_execute/spawn/control".to_owned(),
        level: Level::Three,
        origin: Origin::defaulted("hardening"),
        check: manager.run(unit, &uncalled, &["control", SPAWN_CLOSED]),
    };
    vec![held, controlled]
}

/// What reopens `way` alone over a unit of `lines`: System V's calls
/// allowed again, the shared memory made executable, or its place, `place`
/// as the unit's manager names it, its `NoExecPaths=` taken back and every
/// other place laid again.
fn reopened(way: Way, lines: &[String], place: &str) -> String {
    match way.closed {
        Closed::Calls => "SystemCallFilter=shmat shmget\n".to_owned(),
        Closed::SharedMemory => "ExecPaths=/dev/shm\n".to_owned(),
        Closed::Place(_) => {
            let others: Vec<&str> = unexecutable(lines)
                .into_iter()
                .filter(|other| *other != place)
                .collect();
            format!("NoExecPaths=\nNoExecPaths={}\n", others.join(" "))
        }
    }
}

/// What closes `way` alone over its negative control: its place, `place`
/// as the unit's manager names it, made unexecutable, or the closure of
/// its own.
fn closure(way: Way, place: &str) -> String {
    match way.closed {
        Closed::Calls => "SystemCallFilter=~shmat shmget\n".to_owned(),
        Closed::SharedMemory => "NoExecPaths=/dev/shm\n".to_owned(),
        Closed::Place(_) => format!("NoExecPaths={place}\n"),
    }
}

/// The place `way` writes in as the system's manager names it; nothing for
/// a way of no place.
const fn place_of(way: Way) -> &'static str {
    match way.closed {
        Closed::Place(place) => place,
        Closed::Calls | Closed::SharedMemory => "",
    }
}

/// A person's service manager, as root reaches it
/// (`--user --machine=<person>@.host`).
struct Manager {
    /// The person.
    person: String,
}

impl Manager {
    /// Its word to `systemctl` and `systemd-run`.
    fn machine(&self) -> String {
        format!("--machine={}@.host", self.person)
    }

    /// The check that runs `atomos-testd write-xor-execute` with `asked` in
    /// the transient unit `unit` of `lines`, in the person's manager.
    fn run(&self, unit: &str, lines: &[String], asked: &[&str]) -> Check {
        let argv: Vec<String> = [
            "systemd-run".to_owned(),
            "--user".to_owned(),
            self.machine(),
            "--quiet".to_owned(),
            "--wait".to_owned(),
            "--pipe".to_owned(),
            "--collect".to_owned(),
            format!("--unit={unit}.service"),
        ]
        .into_iter()
        .chain(lines.iter().map(|line| as_a_property(line)))
        .chain(
            [super::super::reading::TESTD, "write-xor-execute"]
                .into_iter()
                .chain(asked.iter().copied())
                .map(str::to_owned),
        )
        .collect();
        Check::CommandSucceeds { argv }
    }

    /// A drop-in over `unit` of the person's manager with `lines`, laid at
    /// runtime where every user manager reads units (`/run/systemd/user`),
    /// and taken away again, the manager told each time: what breaks, and
    /// what mends.
    fn dropped_in(&self, unit: &str, lines: &str) -> (String, String) {
        let directory = format!("/run/systemd/user/{unit}.service.d");
        let file = format!("{directory}/atomos-broken.conf");
        let reload = format!("systemctl --user {} daemon-reload", quoted(&self.machine()));
        let text = format!("{}\n{lines}", Section::Service.header());
        (
            format!(
                "mkdir -p {} && printf %s {} > {} && {reload}",
                quoted(&directory),
                quoted(&text),
                quoted(&file)
            ),
            format!("rm {} && {reload}", quoted(&file)),
        )
    }
}

/// `lines` without what holds the directive -- its closures, the places
/// made unexecutable, and the shared memory's `noexec` -- the directive
/// kept: a negative control's unit.
fn control_lines_of(lines: &[String]) -> Vec<String> {
    let closures: Vec<String> = WRITE_XOR_EXECUTE
        .iter()
        .map(|(directive, value)| format!("{directive}={value}"))
        .collect();
    lines
        .iter()
        .filter(|line| !closures.contains(line) && !line.starts_with("NoExecPaths="))
        .map(|line| match line.strip_prefix("TemporaryFileSystem=") {
            Some(value) => format!("TemporaryFileSystem={}", value.replace(",noexec", "")),
            None => line.clone(),
        })
        .collect()
}

/// That every unit of `units` -- the daemons atomos confines, by a unit of
/// its own or a drop-in over a package's -- that holds
/// `MemoryDenyWriteExecute=yes` holds what holds it, as systemd shows the
/// unit it loaded (`super::super::unit_baseline::write_xor_execute_shown_by`):
/// the real units, beside the rows' transient ones, so that a writer that
/// stopped writing the closures is seen. At least one holds the directive.
/// Broken by a drop-in over `broken`, one of them, that takes its
/// `NoExecPaths=` back.
///
/// Verifies: REQ-SEC-37. Technique: exhaustive over the confined units.
/// Oracle: `systemctl show`, as measured (`ClosureShown`).
pub(super) fn write_xor_execute_in_every_unit(units: &[String], broken: &str) -> Expectation {
    let each: Vec<String> = units
        .iter()
        .map(|unit| {
            let said = quoted(unit);
            format!(
                "if [ \"$(systemctl show -P MemoryDenyWriteExecute {said})\" = yes ]; then \
                 n=$((n+1)); {} || {{ echo {said}: what holds the directive is not there; \
                 exit 1; }}; fi",
                super::super::unit_baseline::write_xor_execute_shown_by(unit)
            )
        })
        .collect();
    Expectation {
        breaker: dropped_in(broken, Section::Service, "NoExecPaths=\n"),
        id: "hardening:write_xor_execute/units".to_owned(),
        level: Level::Two,
        origin: Origin::defaulted("hardening"),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!("n=0; {}; [ \"$n\" -gt 0 ]", each.join("; ")),
            ],
        },
    }
}
