// SPDX-License-Identifier: Apache-2.0

//! The units of the atomos Network Manager's engines (roadmap M21.6): the
//! socket the reconciler connects to and the template of an engine, as
//! `network_engines::unit` writes them -- each directive what the module
//! derives it from --, and, as oracles, systemd's own measure of an
//! engine's exposure under its ceiling, broken by a capability,
//! systemd's own reading of the template's filter, which allows every call
//! the engine makes from its start, and a user's systemd running the
//! engines' socket beside a reconciler that restarts.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};

use atomos_modulekit::rootfs::Rootfs;
use atomos_modules::network_engines::{DESCRIPTORS, MEMORY, SOCKET, UNIT, unit};
use atomos_modules::systemd::{self, Service};
use atomos_network_manager::engine::confinement::LIMITS;
use atomos_program_manifest::{Capability, ProgramManifest};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

use common::files::text;
use common::units::values_of;

/// The account the reconciler runs as on the machines these units are
/// written for.
const RECONCILER: &str = "atomos-network";

/// The template's path.
fn template() -> String {
    format!("/etc/systemd/system/{UNIT}@.service")
}

/// The socket unit's path.
fn socket() -> String {
    format!("/etc/systemd/system/{UNIT}.socket")
}

/// An image holding `service`'s units alone.
fn units_image(service: &Service) -> Rootfs {
    let mut rootfs = Rootfs::new();
    systemd::install(&mut rootfs, atomos_modules::systemd::ID, service)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    rootfs
}

/// Verifies: REQ-PERM-267. Technique: specification-based. Oracle: the
/// program's own definitions.
///
/// The units name the program's places and bounds by constants of their
/// own, as the modules name a program's: here, where both are known, they
/// are the program's -- the socket the reconciler connects to, and the
/// limits the engine sets itself.
#[test]
fn the_units_socket_and_bounds_are_the_program_s_own() {
    assert_eq!(SOCKET, atomos_network_manager::engine::interface::SOCKET);
    assert_eq!(MEMORY << 20, LIMITS.address_space);
    assert_eq!(u64::from(DESCRIPTORS), LIMITS.descriptors);
}

/// Verifies: REQ-PERM-267. Technique: specification-based. Oracle:
/// systemd.exec(5) -- a unit's `RuntimeDirectory=` is taken away whenever
/// the unit stops -- and the coordinator's ruling on the enginehosting
/// review (2026-12-26).
///
/// The engines' socket is in a directory of the socket unit's own, made
/// as it listens and readable by every account: never in the reconciler's
/// runtime directory, the directory of its own socket, which systemd takes
/// away whenever the reconciler stops.
#[test]
fn the_engines_socket_is_in_a_directory_of_its_unit_s_own() {
    let directory = Path::new(SOCKET).parent().expect("a directory");
    assert_eq!(directory, Path::new("/run").join(UNIT));
    assert_ne!(
        Some(directory),
        Path::new(atomos_network_manager::program::SOCKET).parent()
    );
    let listening = text(&units_image(&unit(RECONCILER, 1)), &socket());
    assert_eq!(
        values_of(&listening, "DirectoryMode"),
        ["0755"],
        "{listening}"
    );
}

/// The units a test starts in its user's systemd, stopped and their
/// directories taken away when it ends, however it ends.
struct Started {
    /// The units, each by its whole name.
    units: Vec<String>,
    /// The directory standing for `/run`, under the user's runtime
    /// directory.
    root: PathBuf,
}

impl Started {
    /// `arguments` run as `systemd-run --user`, a unit of the test's own.
    fn run(arguments: &[String]) {
        let out = Run::new("systemd-run")
            .args(["--user", "--quiet", "--collect"])
            .args(arguments)
            .timeout(Timeout::Start)
            .output()
            .expect("systemd-run runs");
        assert!(out.status.success(), "{arguments:?}: {out:?}");
    }

    /// `verb` asked of the user's systemd for `units`.
    fn systemctl(verb: &str, units: &[String]) -> std::process::Output {
        Run::new("systemctl")
            .args(["--user", verb])
            .args(units)
            .timeout(Timeout::Start)
            .output()
            .expect("systemctl runs")
    }
}

impl Drop for Started {
    fn drop(&mut self) {
        let _ = Self::systemctl("stop", &self.units);
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// Verifies: REQ-PERM-267. Technique: scenario, with a breaker. Oracle:
/// systemd itself, a user's manager running the units.
///
/// The engines' socket where the build writes it, and with the directory's
/// mode it writes -- its `/run` moved under the test's own directory of
/// the user's runtime directory -- listens beside a reconciler that has
/// the reconciler's runtime directory; the reconciler restarted, the
/// socket is still reached. The breaker: the same socket at its former
/// place, in the reconciler's runtime directory, which systemd took away
/// with the restart -- nothing is reached there again. (A transient socket
/// of `systemd-run` starts a service of its own name, never a template's
/// instance: each listener here hands its one service the listening socket
/// (`Accept=no`), which keeps it and accepts nothing, the kernel completing
/// a connection into its queue -- the place is what is held, not who
/// answers.)
#[test]
#[ignore = "an oracle: needs systemd-run systemctl, and the mechanism stage runs it"]
fn systemd_keeps_the_engines_socket_listening_when_the_reconciler_restarts() {
    let runtime =
        PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").expect("the user's runtime directory"));
    let unique = format!("atomos-engines-{}", std::process::id());
    let started = Started {
        units: [
            "reconciler.service",
            "engine.socket",
            "engine.service",
            "former.socket",
            "former.service",
        ]
        .map(|unit| format!("{unique}-{unit}"))
        .to_vec(),
        root: runtime.join(&unique),
    };
    let placed = |path: &str| {
        started
            .root
            .join(path.strip_prefix("/run/").expect("a place of /run"))
    };
    let reconciler = Path::new(atomos_network_manager::program::SOCKET)
        .parent()
        .and_then(|directory| directory.strip_prefix("/run/").ok())
        .expect("the reconciler's runtime directory");
    Started::run(&[
        format!("--unit={unique}-reconciler"),
        format!(
            "--property=RuntimeDirectory={unique}/{}",
            reconciler.display()
        ),
        "--property=RuntimeMaxSec=120".to_owned(),
        "sleep".to_owned(),
        "120".to_owned(),
    ]);
    let listening = text(&units_image(&unit(RECONCILER, 1)), &socket());
    let mode = values_of(&listening, "DirectoryMode")[0];
    let engines = placed(values_of(&listening, "ListenStream")[0]);
    let former = placed(&format!(
        "/run/{}/{}",
        reconciler.display(),
        Path::new(SOCKET)
            .file_name()
            .expect("a name")
            .to_string_lossy()
    ));
    for (name, at) in [("engine", &engines), ("former", &former)] {
        Started::run(&[
            format!("--unit={unique}-{name}"),
            format!("--socket-property=ListenStream={}", at.display()),
            format!("--socket-property=DirectoryMode={mode}"),
            "--property=RuntimeMaxSec=120".to_owned(),
            "sleep".to_owned(),
            "120".to_owned(),
        ]);
        UnixStream::connect(at)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
    }
    let restarted = Started::systemctl("restart", &started.units[..1]);
    assert!(restarted.status.success(), "{restarted:?}");
    UnixStream::connect(&engines).unwrap_or_else(|error| {
        panic!(
            "no engine reached after the reconciler's restart: {}",
            atomos_error::said(&error)
        )
    });
    let gone = UnixStream::connect(&former).expect_err("the former place's socket was taken away");
    assert_eq!(
        gone.kind(),
        std::io::ErrorKind::NotFound,
        "{}",
        atomos_error::said(&gone)
    );
}

/// Verifies: REQ-PERM-267. Technique: equivalence partitioning over what
/// an engine does, each directive its derivation's. Oracle: the module's
/// derivation -- systemd.socket(5), systemd.exec(5),
/// systemd.resource-control(5) -- and the program's own socket and limits.
#[test]
fn an_engine_s_units_hold_it_to_what_it_does() {
    let image = units_image(&unit(RECONCILER, 3));
    let engine = text(&image, &template());
    let listening = text(&image, &socket());
    assert!(!image.exists(&format!("/etc/systemd/system/{UNIT}.service")));
    // Its connection at descriptor 3 alone: no standard stream is it.
    assert_eq!(
        values_of(&engine, "StandardInput"),
        Vec::<&str>::new(),
        "{engine}"
    );
    assert_eq!(
        values_of(&engine, "StandardOutput"),
        ["journal"],
        "{engine}"
    );
    assert_eq!(values_of(&engine, "StandardError"), ["journal"], "{engine}");
    assert_eq!(
        values_of(&engine, "ExecStart"),
        [format!("{} engine", atomos_programs::NETWORK_MANAGER.path)],
        "{engine}"
    );
    // A user of the moment, no capability and no network.
    assert_eq!(values_of(&engine, "DynamicUser"), ["yes"], "{engine}");
    assert_eq!(values_of(&engine, "User"), Vec::<&str>::new(), "{engine}");
    assert_eq!(
        values_of(&engine, "AmbientCapabilities"),
        Vec::<&str>::new()
    );
    assert_eq!(
        values_of(&engine, "CapabilityBoundingSet"),
        [""],
        "{engine}"
    );
    assert_eq!(values_of(&engine, "PrivateNetwork"), ["yes"], "{engine}");
    assert_eq!(
        values_of(&engine, "RestrictAddressFamilies"),
        ["none"],
        "{engine}"
    );
    assert_eq!(values_of(&engine, "NoNewPrivileges"), ["yes"], "{engine}");
    assert_eq!(values_of(&engine, "ProtectSystem"), ["strict"], "{engine}");
    assert_eq!(
        values_of(&engine, "PrivateTmp"),
        ["disconnected"],
        "{engine}"
    );
    assert_eq!(values_of(&engine, "PrivateDevices"), ["yes"], "{engine}");
    // Its bounds, its own limits'.
    assert_eq!(
        values_of(&engine, "MemoryMax"),
        [format!("{}M", LIMITS.address_space >> 20)],
        "{engine}"
    );
    assert_eq!(
        values_of(&engine, "LimitNOFILE"),
        [LIMITS.descriptors.to_string()],
        "{engine}"
    );
    assert_eq!(values_of(&engine, "TasksMax"), ["1"], "{engine}");
    // Its calls: the baseline's -- those it confines itself by among them
    // -- and nothing that needs a capability.
    assert_eq!(
        values_of(&engine, "SystemCallFilter"),
        [
            "@system-service memfd_secret",
            "~@privileged",
            "~@resources",
            "~shmat shmget"
        ],
        "{engine}"
    );
    // Started again by the reconciler, never by systemd.
    assert_eq!(values_of(&engine, "Restart"), ["no"], "{engine}");
    // Its socket: the reconciler's alone, where the program connects.
    assert_eq!(
        values_of(&listening, "ListenStream"),
        [SOCKET],
        "{listening}"
    );
    assert_eq!(values_of(&listening, "Accept"), ["yes"], "{listening}");
    assert_eq!(
        values_of(&listening, "SocketUser"),
        [RECONCILER],
        "{listening}"
    );
    assert_eq!(values_of(&listening, "SocketMode"), ["0600"], "{listening}");
    assert_eq!(
        values_of(&listening, "MaxConnections"),
        ["6"],
        "{listening}"
    );
}

/// Verifies: REQ-PERM-267. Technique: boundary values -- no link that
/// hears neighbours, one, and more than a socket counts. Oracle: the
/// module's derivation, two connections for each link, at least one link's.
#[test]
fn an_engine_s_socket_serves_twice_as_many_connections_as_links_hear() {
    for (links, connections) in [
        (0, "2"),
        (1, "2"),
        (2, "4"),
        (usize::MAX, &*u32::MAX.to_string()),
    ] {
        let listening = text(&units_image(&unit(RECONCILER, links)), &socket());
        assert_eq!(
            values_of(&listening, "MaxConnections"),
            [connections],
            "{links}: {listening}"
        );
    }
}

/// The ceiling an engine's template says, as the build writes it from its
/// walls, in tenths.
fn engine_ceiling() -> u32 {
    let template = text(&units_image(&unit(RECONCILER, 1)), &template());
    atomos_modules::systemd::exposure::said(&template)
        .expect("a ceiling")
        .0
}

/// What `systemd-analyze security --offline` says of an engine's instance
/// of `service`'s template: whether it is under the ceiling an engine's
/// template says ([`engine_ceiling`]), the line with its score, and all it said.
fn engine_scored(service: &Service) -> (bool, String, String) {
    common::oracle::exposure(
        &units_image(service),
        &format!("{UNIT}@0.service"),
        &[atomos_programs::NETWORK_MANAGER.path],
        engine_ceiling(),
    )
}

/// Verifies: REQ-PERM-267. Technique: an independent oracle, with
/// breakers. Oracle: `systemd-analyze security --offline`, systemd's own
/// measure of an instance as the build writes its template, held under
/// the ceiling the template says, which the booted machine is held to; the
/// same unit granted either capability its reconciler holds is over it.
#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn systemd_analyze_scores_an_engine_under_its_ceiling_and_one_given_a_capability_over_it() {
    let (passes, score, said) = engine_scored(&unit(RECONCILER, 1));
    assert!(
        !said.contains("System call deny list defined"),
        "the engine runs on a deny list:\n{said}"
    );
    assert!(
        passes,
        "the engine over {}: {score}\n{said}",
        engine_ceiling()
    );
    eprintln!("an engine: {score}");
    // What its directives leave open, each with its weight.
    for open in said.lines().filter(|line| {
        line.split_whitespace()
            .last()
            .is_some_and(|weight| weight.parse::<f32>().is_ok_and(|weight| weight > 0.0))
    }) {
        eprintln!("  open: {open}");
    }
    for capability in [Capability::ManageNetwork, Capability::RawSocket] {
        let engine = unit(RECONCILER, 1);
        let broken = Service {
            accepting: engine.accepting.clone(),
            ..Service::declared(ProgramManifest {
                capabilities: vec![capability],
                ..(*engine.program).clone()
            })
            .in_layer(engine.layer)
        };
        let (passes, score, said) = engine_scored(&broken);
        eprintln!("an engine given {capability:?}: {score}");
        assert!(
            !passes,
            "an engine given {capability:?} is still under {}: {score}\n{said}",
            engine_ceiling()
        );
    }
}

/// Every group `systemd-analyze syscall-filter` names -- Debian's, pinned
/// (decision 0077) -- each with what it holds: calls, and the groups it
/// includes.
fn groups() -> BTreeMap<String, Vec<String>> {
    let out = atomos_testkit::run::pinned("systemd-analyze")
        .args(["syscall-filter", "--no-pager"])
        .env("LANG", "C")
        .output()
        .expect("systemd-analyze runs");
    assert!(out.status.success(), "{out:?}");
    let listed = String::from_utf8(out.stdout).expect("text");
    let mut groups = BTreeMap::<String, Vec<String>>::new();
    let mut group = None;
    for line in listed.lines() {
        if let Some(named) = line.strip_prefix('@') {
            group = Some(format!("@{}", named.trim()));
        } else if let (Some(group), Some(member)) = (&group, line.strip_prefix("    ")) {
            if !member.starts_with('#') {
                groups
                    .entry(group.clone())
                    .or_default()
                    .push(member.trim().to_owned());
            }
        } else {
            group = None;
        }
    }
    groups
}

/// The calls `entry` names -- a call, or a group with every group it
/// includes -- as `groups` holds them.
fn expanded(groups: &BTreeMap<String, Vec<String>>, entry: &str, into: &mut BTreeSet<String>) {
    if entry.starts_with('@') {
        let members = groups
            .get(entry)
            .unwrap_or_else(|| panic!("systemd names no group {entry}"));
        for member in members {
            expanded(groups, member, into);
        }
    } else {
        into.insert(entry.to_owned());
    }
}

/// The calls the template's `SystemCallFilter=` lines allow, as systemd
/// reads them: every allowed group's, less every refused one's.
fn allowed_by(groups: &BTreeMap<String, Vec<String>>, engine: &str) -> BTreeSet<String> {
    let (mut allowed, mut refused) = (BTreeSet::new(), BTreeSet::new());
    for line in values_of(engine, "SystemCallFilter") {
        for entry in line.split_whitespace() {
            match entry.strip_prefix('~') {
                Some(entry) => expanded(groups, entry, &mut refused),
                None => expanded(groups, entry, &mut allowed),
            }
        }
    }
    allowed.difference(&refused).cloned().collect()
}

/// Every system call a link's engine makes from its start, as its trace
/// shows them: the Network Manager's start list, held to the trace by its
/// own test.
const START_SYSTEM_CALLS: &str =
    include_str!("../../atomos-network-manager/data/engine-start-system-calls");

/// The calls of the engine's start list: those its trace shows it making
/// from its start.
fn start_calls() -> BTreeSet<String> {
    START_SYSTEM_CALLS
        .lines()
        .map(|line| line.split('#').next().unwrap_or_default().trim())
        .filter(|call| !call.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Verifies: REQ-PERM-267, REQ-PERM-186. Technique: an independent oracle,
/// with a breaker. Oracle: `systemd-analyze syscall-filter`, systemd's own
/// groups, read as the template's filter names them: every call the
/// engine's trace shows it making from its start is allowed -- the unit's
/// filter a wall around the engine's own, never a reason it cannot start
/// --; and the template with `@sandbox` refused besides refuses the calls
/// the engine confines itself by, which the baseline's `@default` holds.
#[test]
#[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
fn systemd_analyze_allows_every_call_of_an_engine_s_start_and_not_with_its_sandbox_refused() {
    let groups = groups();
    let engine = text(&units_image(&unit(RECONCILER, 1)), &template());
    let started = start_calls();
    assert!(started.contains("seccomp"), "{started:?}");
    let allowed = allowed_by(&groups, &engine);
    let refused: Vec<&String> = started.difference(&allowed).collect();
    assert!(
        refused.is_empty(),
        "the unit refuses {refused:?}:\n{engine}"
    );
    let broken = format!("{engine}SystemCallFilter=~@sandbox\n");
    let allowed = allowed_by(&groups, &broken);
    let refused: BTreeSet<&str> = started.difference(&allowed).map(String::as_str).collect();
    assert!(
        refused.contains("seccomp") && refused.contains("landlock_restrict_self"),
        "{refused:?}"
    );
}
