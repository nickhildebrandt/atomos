// SPDX-License-Identifier: Apache-2.0

//! The `AppArmor` profile of a system service, laid beside its unit (roadmap
//! M4.9, Q-576): compiled from the service's manifest by the manifest's own
//! compiler ([`atomos_program_manifest::Profile`]) -- the one description its
//! unit's walls come from (decision 0323) -- each path as the manifest
//! names it, and written under [`PROFILES`], where `AppArmor`'s parser
//! reads a profile's text. A program named through a link is mapped where
//! its trace sees the kernel map it: resolving the link here would read the
//! image beyond what the installing step declares.
//!
//! A system service's ([`Class::System`]), and a trusted service of a
//! person's session's whose manifest enforces its profile ([`Class::Session`],
//! M4.9's second part, begun by the units that enforce theirs: the
//! coordinator's ruling D-20261230-0038-3, a new unit brings its own
//! profile): the places of the person's such a service is shown lie bound
//! beneath its own runtime directory, which its profile grants it as its own.
//! Another session's service waits for M4.9's second part, a browser is the
//! sandbox's (M22.3), and the container host's every wall is lifted by the
//! owner's grant (§15.17).

use atomos_config::layers::Layer;
use atomos_modulekit::effects::Place;
use atomos_modulekit::module::Error;
use atomos_program_manifest::facts::{PARSER, PARSER_NAME, POLICY, PROFILES, PROFILES_LOADER};
use atomos_program_manifest::{
    ABI, AddressFamily, Capability, Class, Handed, Kind, Observed, ProgramManifest, Restart, Root,
    SocketType, User,
};

use super::accepting::Address;
use super::sockets::Framing;
use super::{ID, Ordering, Service};
use crate::systemfile::SystemFile;

/// How long the profiles' loader may take: the profiles of a machine,
/// compiled for the running kernel and loaded in one run, took 164 to 516
/// ms for a desktop's 21 and at most 2,105 ms for a router's 42
/// ([measurement 0526]); a loader that takes longer is stuck, and the
/// services it loads for do not start.
///
/// [measurement 0526]: ../../../../docs/measurements/0526-loading-the-system-services-apparmor-profiles-at-boot.md
const LOADER_LIMIT: &str = "30s";

/// The system services' trace: what each did at boot beyond its profile,
/// as the kernel recorded it in a test guest with the profiles in complain
/// mode -- a row a profile's name, its access and what it reached -- which
/// the QEMU tier holds and writes (roadmap M4.9).
const TRACE: &str = include_str!("../../data/apparmor-trace.tsv");

/// The `AppArmor` profile of `service`, as the file it is laid as, if it has
/// one ([`profiled`]): compiled before anything of the service is written,
/// so that a service whose profile cannot be said leaves nothing behind.
///
/// # Errors
///
/// [`Error::Unsupported`] for a path its manifest names that a profile
/// cannot say ([`atomos_program_manifest::Unsayable`]), naming it; and for
/// a row of the trace that does not read ([`Unread`]), said whole.
pub(super) fn compiled(service: &Service) -> Result<Option<SystemFile>, Error> {
    if !profiled(&service.program) {
        return Ok(None);
    }
    let observed = traced(TRACE, &service.program.name).map_err(|unread| Error::Unsupported {
        module: ID,
        problem: atomos_error::said(&unread),
    })?;
    let profile = service
        .program
        .profile(&handed(service), &observed)
        .map_err(|unsayable| Error::Unsupported {
            module: ID,
            problem: atomos_error::said(&unsayable),
        })?;
    Ok(Some(SystemFile {
        path: path_of(&profile.name),
        contents: profile.text(),
        because: format!(
            "the AppArmor profile of the {} service, compiled from its manifest as its unit is \
             (decision 0323)",
            profile.name
        ),
    }))
}

/// The one unit that loads every enforced profile of a machine into the
/// kernel before any service it confines starts ([`PROFILES_LOADER`]), for
/// the enforced system services `profiles` -- their names, each its
/// profile's ([`ProgramManifest::enforced`]) -- and none where there is
/// none: `AppArmor`'s parser, run once over every one of their files in
/// the order of their names, asked to replace each in the kernel's policy,
/// compiled afresh for the running kernel (`--skip-cache`: the image keeps
/// no cache of its own) -- root's ([`Root::Policy`]), holding
/// `CAP_MAC_ADMIN` and nothing else, run once at each start, early,
/// weighed to the kernel's killer as the base is, and started by nothing
/// but those services, each of which wants it and is ordered after it --
/// waited for by a shutdown, in systemd's own slice and in conflict with
/// nothing ([`super::AtShutdown::Awaited`]): the unit that puts a halting
/// desktop's consoles back on the screen is one of them, and a halt
/// queues its start, which needs its profile loaded, before it queues its
/// own stop. A profile the parser refuses is not loaded and fails
/// the loader, which loads the others all the same (measurement 0558); the
/// service whose profile is missing is refused its start by systemd,
/// naming the profile, and never runs unconfined, while the others start
/// under theirs.
pub(crate) fn loader(profiles: &[String]) -> Option<Service> {
    let mut paths: Vec<String> = profiles.iter().map(|name| path_of(name)).collect();
    paths.sort();
    paths.dedup();
    if paths.is_empty() {
        return None;
    }
    let mut argv = vec![PARSER, "--replace", "--skip-cache", "--"];
    argv.extend(paths.iter().map(String::as_str));
    let mut program = ProgramManifest::new(
        PROFILES_LOADER,
        "Load the enforced AppArmor profiles of the system services",
    )
    .running(&argv);
    program.kind = Kind::Standing;
    program.restart = Restart::Never;
    program.user = User::Root(Root::Policy);
    program.capabilities = vec![Capability::LoadConfinement];
    // The profiles and the ABI they are written against: without any of
    // them the loader fails as its unit is set up, naming the path.
    program.readable = paths;
    program.readable.push(format!("{PROFILES}/{ABI}"));
    program.writable = vec![POLICY.to_owned()];
    program.limits.time = Some(LOADER_LIMIT.to_owned());
    // Ordered by the units it loads for alone (`Wants=`, `After=`): a
    // `Before=` here would order each of them after it as well, whatever
    // its unit says, and its claim of the order could not be broken.
    let mut loader = Service::declared(program).in_layer(Layer::Clock);
    loader.ordering = Ordering::Early;
    // Never stopped ahead of a start a halt has queued: a shutdown that
    // ended the loader, or the slice of a layer it stood in, would cancel
    // its start still to come, and the start of every unit waiting for it
    // with it -- the consoles' unit of a halting desktop among them, which
    // a shutdown waits for (decision 0152 point 2 as amended 2026-12-30,
    // the coordinator's ruling of 2026-12-30 14:45).
    loader.at_shutdown = super::AtShutdown::Awaited;
    Some(loader)
}

/// Whether `program` has a profile of its own: a system service always, a
/// trusted service of a person's session where its manifest enforces it
/// ([`Class::profiled`]).
fn profiled(program: &ProgramManifest) -> bool {
    let class = program.class();
    class == Class::System
        || (class.profiled() && program.apparmor == atomos_program_manifest::Enforcement::Enforced)
}

/// Why `service` cannot be written as its profile asks, if it cannot: a
/// profile enforced on a program of a class that has none to enforce
/// ([`Class::profiled`]), or on a unit the claims do not name
/// ([`atomos_config::expectations::ENFORCED`]); the right to load the
/// kernel's policy held by any program but the loader, or the loader
/// holding any other; a loader by any other name than the one
/// ([`PROFILES_LOADER`]), whose unit is one file, so that a machine has one
/// at most; and `AppArmor`'s parser named by any unit's command but the
/// loader's ([`loader`]) -- the one way a profile reaches the kernel.
pub(super) fn unsayable(service: &Service) -> Option<String> {
    let program = &service.program;
    if program.apparmor == atomos_program_manifest::Enforcement::Enforced {
        if !program.class().profiled() {
            return Some(format!(
                "its AppArmor profile is enforced, and a program of the class {:?} has no \
                 profile of its own to enforce",
                program.class()
            ));
        }
        let unit = format!("{}.service", program.name);
        if !atomos_config::expectations::is_enforced(&unit) {
            return Some(format!(
                "its AppArmor profile is enforced, and {unit} is not among the units the claims \
                 hold enforced (atomos_config::expectations::ENFORCED)"
            ));
        }
    }
    let policy = program.user == User::Root(Root::Policy);
    let loads = program.capabilities.contains(&Capability::LoadConfinement);
    if loads != policy || (policy && program.capabilities != [Capability::LoadConfinement]) {
        return Some(
            "CAP_MAC_ADMIN, which loads the kernel's confinement policy, is the profiles' \
             loader's alone, and the loader holds nothing else"
                .to_owned(),
        );
    }
    let commands: Vec<Vec<String>> = std::iter::once(program.argv())
        .chain(program.commands.iter().map(|command| command.argv.clone()))
        .chain(program.start_before.iter().cloned())
        .chain(program.start_after.iter().cloned())
        .chain(program.stop_after.iter().cloned())
        .chain(std::iter::once(program.reload.clone()))
        .chain(service.run_if.iter().map(|command| command.argv.clone()))
        .filter(|argv| !argv.is_empty())
        .collect();
    // Named anywhere in a command -- by its path, by its name to a shell
    // or to `env` -- it is run.
    let names_the_parser = |argv: &Vec<String>| argv.iter().any(|word| word.contains(PARSER_NAME));
    let runs_the_parser_alone =
        |argv: &Vec<String>| argv.first().is_some_and(|first| first == PARSER);
    if program.class() == Class::PolicyLoader {
        // One loader, by its one name: a second would be a second way into
        // the kernel's policy, and a second parser's start.
        if program.name != PROFILES_LOADER {
            return Some(format!(
                "it is a second loader of profiles, root's with CAP_MAC_ADMIN: every enforced \
                 profile is loaded by the one loader, {PROFILES_LOADER}"
            ));
        }
        // The parser, once, and nothing else.
        return (commands.len() != 1 || !commands.iter().all(runs_the_parser_alone)).then(|| {
            format!(
                "it is the profiles' loader, root's with CAP_MAC_ADMIN, which runs {PARSER} \
                 once and nothing else"
            )
        });
    }
    commands.iter().any(names_the_parser).then(|| {
        format!(
            "it runs {PARSER}, which the profiles' loader alone runs: a profile reaches the \
             kernel by the one loader, {PROFILES_LOADER}"
        )
    })
}

/// The accesses of a trace's row a profile is compiled with, as
/// [`Observed`]: a read, an execution, a connection to a local socket.
const GRANTED: [&str; 3] = ["read", "execute", "connect"];

/// The accesses of a trace's row no trace grants: each one the service's
/// manifest does not say yet -- a file written, a capability, a socket, a
/// signal, a reading of another process, a mount, anything else the kernel
/// mediates.
const UNGRANTED: [&str; 7] = [
    "file",
    "capability",
    "network",
    "signal",
    "ptrace",
    "mount",
    "other",
];

/// The form of the rows of the system services' trace
/// (crates/atomos-modules/data/apparmor-trace.tsv), by which its one
/// writer, the QEMU test of their profiles, writes each row and the unit
/// builder reads it, so that no row reads otherwise than it was written
/// (coretech-r93 A93-1): the profile, the access, what it reached -- three
/// columns a tab apart, none empty, none holding a tab or a line's end.
pub const TRACE_FORM: atomos_tsv::Form<3> = atomos_tsv::Form::new(["profile", "access", "reached"]);

/// A line of a trace the unit builder cannot read as a row: refused whole,
/// never passed over, since a row that read otherwise than it was written
/// could grant what nobody wrote (coretech-r93 A93-1).
#[derive(Debug, thiserror::Error)]
#[error("line {line} of the AppArmor trace, {row:?}, is no row of it: {why}")]
pub(super) struct Unread {
    /// Its line, counted from one.
    line: usize,
    /// The line, as the trace holds it.
    row: String,
    /// What makes it none.
    why: String,
}

/// What `trace` -- [`TRACE`]'s form, [`TRACE_FORM`] -- recorded of the
/// profile `name`'s reads, executions and connections: its own rows, and,
/// for an instance of a template (`<template>@<instance>`), the template's
/// (`<template>@`), each `%i` in them the instance. The rows of an access
/// of [`UNGRANTED`] are passed over by name: no trace grants them.
///
/// # Errors
///
/// [`Unread`] for the first line of the trace, whoever's row it is, that
/// is no row of [`TRACE_FORM`]; that holds a control character; whose
/// access is neither of [`GRANTED`] nor of [`UNGRANTED`]; or that grants
/// what is no absolute path.
fn traced(trace: &str, name: &str) -> Result<Vec<Observed>, Unread> {
    let instance = name
        .split_once('@')
        .filter(|(_, instance)| !instance.is_empty())
        .map(|(template, instance)| (format!("{template}@"), instance));
    let unread = |line: usize, why: String| Unread {
        line,
        row: trace
            .lines()
            .nth(line.saturating_sub(1))
            .unwrap_or_default()
            .to_owned(),
        why,
    };
    let mut observed = Vec::new();
    for row in TRACE_FORM.rows(trace) {
        let atomos_tsv::Fields {
            line,
            values: [profile, access, reached],
        } = row.map_err(|refused| unread(refused.line, refused.misfit.to_string()))?;
        if [profile, access, reached]
            .iter()
            .any(|value| value.chars().any(char::is_control))
        {
            return Err(unread(line, "it holds a control character".to_owned()));
        }
        if !GRANTED.contains(&access) && !UNGRANTED.contains(&access) {
            return Err(unread(
                line,
                format!("its access `{access}` is none the trace knows"),
            ));
        }
        if GRANTED.contains(&access) && !reached.starts_with('/') {
            return Err(unread(
                line,
                "it grants what is no absolute path".to_owned(),
            ));
        }
        // A template's rows are its instances': `%i` names none in the
        // template itself.
        let reached = if profile == name && !name.ends_with('@') {
            reached.to_owned()
        } else {
            match &instance {
                Some((template, instance)) if profile == template => {
                    reached.replace("%i", instance)
                }
                _ => continue,
            }
        };
        match access {
            "read" => observed.push(Observed::Read(reached)),
            "execute" => observed.push(Observed::Executed(reached)),
            "connect" => observed.push(Observed::Connected(reached)),
            _ => {}
        }
    }
    Ok(observed)
}

/// What `service`'s unit hands its program beside its manifest: the
/// commands it is asked whether to start by (`ExecCondition=`), and every
/// socket its socket unit binds for it -- a local one it listens on, the
/// TCP port or the local path it accepts on, the addresses it serves.
fn handed(service: &Service) -> Handed {
    let mut sockets = Vec::new();
    if let Some(listening) = &service.listening {
        let kind = match listening.framing {
            Framing::Records => SocketType::Seqpacket,
            Framing::Stream => SocketType::Stream,
        };
        sockets.push((AddressFamily::Unix, kind));
    }
    if let Some(accepting) = &service.accepting {
        match accepting.at {
            // A port alone is bound on every address, IPv6's with IPv4's
            // mapped where the machine has IPv6, IPv4's where it has not
            // (systemd.socket(5), `ListenStream=`).
            Address::Port { .. } => sockets.extend([
                (AddressFamily::Inet6, SocketType::Stream),
                (AddressFamily::Inet, SocketType::Stream),
            ]),
            Address::Path { .. } | Address::Shared { .. } => {
                sockets.push((AddressFamily::Unix, SocketType::Stream));
            }
        }
    }
    if let Some(serving) = &service.serving {
        // Its addresses are IPv4's.
        if !serving.datagrams.is_empty() {
            sockets.push((AddressFamily::Inet, SocketType::Dgram));
        }
        if !serving.streams.is_empty() {
            sockets.push((AddressFamily::Inet, SocketType::Stream));
        }
    }
    Handed {
        conditions: service
            .run_if
            .iter()
            .map(|command| command.argv.clone())
            .collect(),
        sockets,
    }
}

/// Where the profile of the program `name` lies.
fn path_of(name: &str) -> String {
    format!("{PROFILES}/{name}")
}

/// The place `service`'s profile is laid at, if it has one ([`profiled`]):
/// what the step that installs it declares it writes, beside its unit.
pub(super) fn place(service: &Service) -> Option<Place> {
    profiled(&service.program).then(|| Place::path(path_of(&service.program.name)))
}

/// The place the profile of the system service whose unit is the file
/// `unit` -- `<name>.service` -- is laid at: what a step that declares a
/// system service's unit by its file declares beside it.
#[must_use]
pub(crate) fn beside(unit: &str) -> Place {
    Place::path(path_of(unit.strip_suffix(".service").unwrap_or(unit)))
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::effects::Place;
    use atomos_program_manifest::{
        AddressFamily, Capability, Command, Enforcement, Exception, Kind, Observed,
        ProgramManifest, Restart, Root, Slice, SocketType, User,
    };

    use super::super::accepting::{Accepting, Address, Answers};
    use super::super::serving::Serving;
    use super::super::sockets::{Framing, Listening};
    use super::super::{Service, render, written_by};
    use super::{
        GRANTED, TRACE, TRACE_FORM, UNGRANTED, compiled, handed, loader, place, traced, unsayable,
    };

    /// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle:
    /// specification.
    ///
    /// A profile's rows of a trace, each access of its own: a read, an
    /// execution and a connection fed to its compiler as observed, in the
    /// trace's order; every other access, another profile's rows and the
    /// trace's comments passed over; and an instance of a template fed the
    /// template's rows, its name for `%i`.
    #[test]
    fn a_profile_is_fed_its_own_reads_executions_and_connections_of_the_trace() {
        let trace = "# the thing\n\
                     thing\tread\t/etc/localtime\n\
                     other\tread\t/etc/passwd\n\
                     thing\tcapability\tchown\n\
                     thing\texecute\t/usr/bin/true\n\
                     thing\tfile\t/var/lib/thing/x w\n\
                     thing\tconnect\t/run/dbus/system_bus_socket\n";
        let traced = |trace, name| traced(trace, name).expect("a trace that reads");
        assert_eq!(
            traced(trace, "thing"),
            [
                Observed::Read("/etc/localtime".to_owned()),
                Observed::Executed("/usr/bin/true".to_owned()),
                Observed::Connected("/run/dbus/system_bus_socket".to_owned()),
            ]
        );
        assert_eq!(traced(trace, "else"), []);
        // A template's rows for each of its instances, `%i` the instance's
        // name; no other template's, and none for the template itself.
        let templated = "kea@\tread\t/etc/kea/subnets/%i.json\n\
                         kea@private\tread\t/etc/kea/private-only\n\
                         keas@\tread\t/etc/keas/%i\n";
        assert_eq!(
            traced(templated, "kea@guests"),
            [Observed::Read("/etc/kea/subnets/guests.json".to_owned())]
        );
        assert_eq!(
            traced(templated, "kea@private"),
            [
                Observed::Read("/etc/kea/subnets/private.json".to_owned()),
                Observed::Read("/etc/kea/private-only".to_owned()),
            ]
        );
        assert_eq!(traced(templated, "kea@"), []);
    }

    /// Verifies: STD-SEC-38, M4.9 (coretech-r93 A93-1). Technique:
    /// partition over how a line fails to read as a row: a column missing,
    /// one too many, an empty one, a carriage return, another control
    /// character, an access the trace does not know, a grant of no path --
    /// each of another profile's row too. Oracle: specification (the
    /// trace's form, `TRACE_FORM`, and the vocabulary its writer writes).
    ///
    /// A line of the trace that does not read is refused, said whole with
    /// its line and why, whoever's row it is -- never passed over, so that
    /// a row read otherwise than it was written grants nothing; the
    /// accesses that grant nothing read, and are passed over by name.
    #[test]
    fn a_row_of_the_trace_that_does_not_read_is_refused_whole_never_passed_over() {
        for (row, why) in [
            ("thing\tread", "has no column `reached`"),
            (
                "thing\tread\t/etc/passwd\textra",
                "has more columns than its 3",
            ),
            ("thing\tread\t ", "has the column `reached` empty"),
            ("\tread\t/etc/passwd", "has the column `profile` empty"),
            (
                "thing\tread\t/etc/pass\rwd",
                "has a carriage return in the column `reached`",
            ),
            (
                "thing\tread\t/etc/pass\u{1b}wd",
                "it holds a control character",
            ),
            (
                "thing\twrite\t/etc/passwd",
                "its access `write` is none the trace knows",
            ),
            (
                "thing\tread\tetc/passwd",
                "it grants what is no absolute path",
            ),
            ("other\tread", "has no column `reached`"),
            (
                "other\tgrant\t/etc/shadow",
                "its access `grant` is none the trace knows",
            ),
        ] {
            let trace = format!("# the trace\nthing\tread\t/etc/localtime\n{row}\n");
            let unread = traced(&trace, "thing").expect_err(row);
            assert_eq!(unread.line, 3, "{row:?}");
            let said = unread.to_string();
            assert!(
                said.starts_with(&format!(
                    "line 3 of the AppArmor trace, {row:?}, is no row of it: "
                )),
                "{said}"
            );
            assert!(said.contains(why), "{said}");
        }
        // The accesses no trace grants read, and are passed over by name.
        let ungranted = UNGRANTED.iter().fold(String::new(), |mut trace, access| {
            trace.push_str("thing\t");
            trace.push_str(access);
            trace.push_str("\t/etc/shadow w\n");
            trace
        });
        assert_eq!(traced(&ungranted, "thing").expect("rows that read"), []);
    }

    /// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle:
    /// specification.
    ///
    /// Every row of the trace the unit builder reads is a profile, an access
    /// of the trace's vocabulary and what it reached, once each and in
    /// order: a row the builder would pass over unread fails here.
    #[test]
    fn every_row_of_the_trace_is_a_profile_an_access_and_what_it_reached() {
        let rows: Vec<&str> = TRACE
            .lines()
            .filter(|line| !line.starts_with('#'))
            .collect();
        for row in TRACE_FORM.rows(TRACE) {
            let [_, access, reached] = row.expect("a row of the trace's form").values;
            assert!(
                GRANTED.contains(&access) || UNGRANTED.contains(&access),
                "{access}"
            );
            // What a profile is compiled with is a path it can say.
            assert!(
                !GRANTED.contains(&access) || reached.starts_with('/'),
                "{reached}"
            );
        }
        // Every whole line of the trace was written by its form.
        assert_eq!(
            TRACE_FORM.rows(TRACE).count(),
            rows.len(),
            "a blank line among the rows"
        );
        assert!(rows.is_sorted() && rows.windows(2).all(|pair| pair[0] != pair[1]));
    }

    /// Verifies: STD-SEC-38, M4.9 (archreview-r144-9 (b)). Technique:
    /// partition over the steps a person's or a session's number stands
    /// in. Oracle: specification (systemd.special(7): `user-UID.slice`,
    /// `user@UID.service`; sd-login(3): sessions; file-hierarchy(7):
    /// `/run/user/UID`).
    ///
    /// No row of the trace names a person's user ID or a login session's ID
    /// -- the test guest's, which every other machine's person and session
    /// are not: each is said by its token, which the profile compiles to a
    /// pattern (`atomos_program_manifest::TRACED_STEPS`), so that no
    /// profile refuses anyone else what it grants the guest's person.
    #[test]
    fn no_row_of_the_trace_names_a_person_or_a_session_by_its_number() {
        let number = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit());
        let session = |text: &str| number(text.strip_prefix('c').unwrap_or(text));
        let between = |step: &str, before: &str, after: &str| {
            step.strip_prefix(before)
                .and_then(|rest| rest.strip_suffix(after))
                .map(str::to_owned)
        };
        for row in TRACE.lines().filter(|line| !line.starts_with('#')) {
            let reached = row.splitn(3, '\t').nth(2).unwrap_or_default();
            let steps: Vec<&str> = reached.split('/').collect();
            for (at, step) in steps.iter().enumerate() {
                let parent = steps[..at].join("/");
                let named = between(step, "user-", ".slice").is_some_and(|uid| number(&uid))
                    || between(step, "user@", ".service").is_some_and(|uid| number(&uid))
                    || between(step, "session-", ".scope").is_some_and(|id| session(&id))
                    || (number(step) && (parent == "/run/user" || parent == "/run/systemd/users"))
                    || (session(step) && parent == "/run/systemd/sessions");
                assert!(!named, "{row:?} names {step:?}");
            }
        }
        let realtime: Vec<&str> = TRACE
            .lines()
            .filter(|line| line.starts_with("atomos-realtime\t"))
            .collect();
        assert!(
            realtime.contains(&"atomos-realtime\tread\t/run/systemd/users/%U"),
            "{realtime:?}"
        );
    }

    /// Verifies: STD-SEC-38, M4.9. Technique: partition over the
    /// directories of roots, the trust module's two. Oracle: specification
    /// (update-ca-certificates(8): the hashed links of `/etc/ssl/certs`
    /// lead to the roots there).
    ///
    /// No row of the trace names a root of the trust store by its file:
    /// which root a service opens is the one its server's chain ends in, or
    /// the first its store's check finds -- each said by its directory's
    /// token, `%R`, which the profile compiles to everything beneath it
    /// (`atomos_program_manifest::TRACED_STEPS`).
    #[test]
    fn no_row_of_the_trace_names_a_root_of_the_trust_store_by_its_file() {
        let directories = [
            crate::trust::bundle::DISTRIBUTED,
            crate::trust::bundle::LOCAL,
        ];
        for row in TRACE.lines().filter(|line| !line.starts_with('#')) {
            let reached = row.splitn(3, '\t').nth(2).unwrap_or_default();
            for directory in directories {
                let beneath = reached
                    .strip_prefix(directory)
                    .and_then(|rest| rest.strip_prefix('/'));
                assert!(
                    beneath.is_none_or(|rest| rest.is_empty() || rest == "%R"),
                    "{row:?} names a root beneath {directory}"
                );
            }
        }
        assert!(
            TRACE
                .lines()
                .any(|line| line == "atomos-time\tread\t/usr/share/ca-certificates/%R"),
            "the time service's roots"
        );
    }

    /// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
    ///
    /// What a step that runs no program says it writes (Q-106): the
    /// profile beside the unit, for a system service's alone.
    #[test]
    fn a_system_service_s_step_declares_its_profile_among_what_it_writes() {
        let program = ProgramManifest::new("thing", "A thing").running(&["/usr/bin/thing"]);
        let written = written_by(&Service::declared(program.clone()));
        assert!(
            written.contains(&Place::path("/etc/apparmor.d/thing")),
            "{written:?}"
        );
        let browser = ProgramManifest {
            user: User::Fixed("someone".to_owned()),
            slice: Slice::Account(1000),
            ..program
        }
        .excepted(Exception::Browser);
        let written = written_by(&Service::declared(browser));
        assert!(
            !written.contains(&Place::path("/etc/apparmor.d/thing")),
            "{written:?}"
        );
    }

    /// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
    ///
    /// What a unit hands its program beside the manifest, by every kind of
    /// socket systemd binds for it (systemd.socket(5)): a local one it
    /// listens on, records or a stream; a TCP port it accepts on, IPv6's
    /// and IPv4's; a local path it accepts on, its own or shared; the IPv4
    /// addresses it serves, datagrams and streams -- and the commands it is
    /// asked whether to start by (systemd.service(5), `ExecCondition=`).
    #[test]
    fn what_a_unit_hands_its_program_is_each_socket_it_binds_and_each_condition() {
        let service = || Service::declared(ProgramManifest::new("thing", "A thing"));
        let listening = |framing| Service {
            listening: Some(Listening {
                path: "/run/thing/socket".to_owned(),
                mode: 0o666,
                owner: None,
                framing,
            }),
            ..service()
        };
        assert_eq!(
            handed(&listening(Framing::Records)).sockets,
            [(AddressFamily::Unix, SocketType::Seqpacket)]
        );
        assert_eq!(
            handed(&listening(Framing::Stream)).sockets,
            [(AddressFamily::Unix, SocketType::Stream)]
        );
        let accepting = |at| Service {
            accepting: Some(Accepting {
                at,
                connections: 4,
                answers: Answers::InTheJournal,
                together: None,
            }),
            ..service()
        };
        assert_eq!(
            handed(&accepting(Address::Port {
                port: 7443,
                per_source: 2,
                interfaces: vec!["lan".to_owned()],
            }))
            .sockets,
            [
                (AddressFamily::Inet6, SocketType::Stream),
                (AddressFamily::Inet, SocketType::Stream),
            ]
        );
        for at in [
            Address::Path {
                path: "/run/thing/socket".to_owned(),
                account: "thing".to_owned(),
            },
            Address::Shared {
                path: "/run/thing/socket".to_owned(),
                per_account: 2,
            },
        ] {
            assert_eq!(
                handed(&accepting(at)).sockets,
                [(AddressFamily::Unix, SocketType::Stream)]
            );
        }
        let serving = |datagrams: Vec<u16>, streams: Vec<u16>| Service {
            serving: Some(Serving {
                addresses: vec!["192.168.10.1".to_owned()],
                datagrams,
                streams,
                from: vec!["192.168.10.0/24".to_owned()],
            }),
            ..service()
        };
        assert_eq!(
            handed(&serving(vec![123], vec![4460])).sockets,
            [
                (AddressFamily::Inet, SocketType::Dgram),
                (AddressFamily::Inet, SocketType::Stream),
            ]
        );
        assert_eq!(handed(&serving(vec![], vec![])).sockets, []);
        let asked = Service {
            run_if: vec![Command::of(&[
                "/usr/lib/atomos/atomos-time",
                "--synchronised",
            ])],
            ..service()
        };
        assert_eq!(
            handed(&asked).conditions,
            [vec![
                "/usr/lib/atomos/atomos-time".to_owned(),
                "--synchronised".to_owned()
            ]]
        );
        assert_eq!(
            handed(&service()),
            atomos_program_manifest::Handed::default()
        );
    }

    /// A system service whose profile is enforced.
    fn enforced() -> Service {
        Service::declared(ProgramManifest {
            apparmor: Enforcement::Enforced,
            ..ProgramManifest::new("atomos-zfs-arc", "A thing").running(&["/usr/bin/thing"])
        })
    }

    /// The profiles' loader for the enforced services `names`.
    fn loader_of(names: &[&str]) -> Option<Service> {
        loader(
            &names
                .iter()
                .map(|name| (*name).to_owned())
                .collect::<Vec<_>>(),
        )
    }

    /// Verifies: STD-SEC-38, STD-SEC-77, M4.9. Technique: partition over
    /// the number of enforced profiles and their order. Oracle:
    /// specification (`apparmor_parser(8)`; the coordinator's conditions of
    /// 2026-12-29: the parser root's alone with `CAP_MAC_ADMIN`, the files
    /// it reads named; and of 2026-12-30 on simpler-r31 E2: one loader unit
    /// and one parser run for every enforced profile).
    ///
    /// The loader of the enforced profiles: one unit, `PROFILES_LOADER`,
    /// whose one command is the parser asked to replace every enforced
    /// profile, each once, in the order of their names whatever the order
    /// they came in, compiled afresh, as root of its own case, holding
    /// `CAP_MAC_ADMIN` and nothing else, reading the profiles and their ABI,
    /// writing the kernel's policy alone, once at each start, early, in the
    /// base's own slice, ordered by the services alone; none where no
    /// profile is enforced.
    #[test]
    fn every_enforced_profile_is_loaded_by_one_run_of_the_parser_before_its_service() {
        let loading = loader_of(&[
            "atomos-zfs-arc",
            "atomos-device-vault-record",
            "atomos-device-vault-kept",
            "atomos-zfs-arc",
        ])
        .expect("the enforced profiles' loader");
        let program = &loading.program;
        assert_eq!(program.name, "atomos-apparmor-profiles");
        assert_eq!(
            program.argv(),
            [
                "/usr/sbin/apparmor_parser",
                "--replace",
                "--skip-cache",
                "--",
                "/etc/apparmor.d/atomos-device-vault-kept",
                "/etc/apparmor.d/atomos-device-vault-record",
                "/etc/apparmor.d/atomos-zfs-arc",
            ]
        );
        assert!(program.commands.is_empty(), "{:?}", program.commands);
        assert_eq!(program.user, User::Root(Root::Policy));
        assert_eq!(program.capabilities, [Capability::LoadConfinement]);
        assert_eq!(
            program.readable,
            [
                "/etc/apparmor.d/atomos-device-vault-kept",
                "/etc/apparmor.d/atomos-device-vault-record",
                "/etc/apparmor.d/atomos-zfs-arc",
                "/etc/apparmor.d/abi/4.0",
            ]
        );
        assert_eq!(program.writable, ["/sys/kernel/security/apparmor"]);
        assert_eq!(program.kind, Kind::Standing);
        assert_eq!(program.restart, Restart::Never);
        assert_eq!(program.limits.time.as_deref(), Some("30s"));
        assert_eq!(loading.ordering, super::super::Ordering::Early);
        assert_eq!(loading.layer, atomos_config::layers::Layer::Clock);
        // Ordered by its services alone: a `Before=` here would order them
        // after it whatever their own units say.
        assert!(loading.before.is_empty(), "{:?}", loading.before);
        assert!(loading.activation.is_on_demand());
        assert_eq!(unsayable(&loading), None);
        assert_eq!(super::super::sayable::unsayable(&loading), None);
        // Its unit, the one file the step that lays it writes.
        assert_eq!(
            written_by(&loading),
            [Place::path(
                "/etc/systemd/system/atomos-apparmor-profiles.service"
            )]
        );
        // None where no profile is enforced.
        assert!(loader(&[]).is_none());
    }

    /// Verifies: STD-SEC-77, M4.9, decision 0152 point 2 as amended
    /// 2026-12-30. Technique: partition over what a shutdown does to the
    /// services it loads for. Oracle: specification (`systemd.unit(5)`:
    /// `Conflicts=` stops the unit where the other starts and cancels its
    /// start still queued; `systemd.special(7)`: every slice but
    /// `system.slice` stops at a shutdown; decision 0269 point 3; the
    /// coordinator's ruling of 2026-12-30 14:45).
    ///
    /// The one loader is waited for by a shutdown -- in systemd's own slice,
    /// ordered before `shutdown.target`, in conflict with nothing --
    /// whether it loads the profile of the consoles' unit a halt waits for
    /// or only profiles of services a shutdown ends, so that a halt never
    /// cancels its start ahead of the consoles' unit's; and the consoles'
    /// unit wants it and starts after it, in the same slice.
    #[test]
    fn a_shutdown_waits_for_the_one_loader_as_for_the_consoles_unit() {
        use super::super::AtShutdown;
        let halted = crate::desktop::consoles_halted();
        assert_eq!(halted.at_shutdown, AtShutdown::Awaited);
        for names in [
            &["atomos-consoles-halted"][..],
            &["atomos-zfs-arc", "atomos-consoles-halted"],
            &["atomos-zfs-arc"],
        ] {
            let loading = loader_of(names).expect("a profile is enforced");
            assert_eq!(loading.at_shutdown, AtShutdown::Awaited, "{names:?}");
            assert_eq!(super::super::sayable::unsayable(&loading), None);
            let laid = render(&loading).text().expect("it says itself");
            for line in ["Before=shutdown.target", "Slice=system.slice"] {
                assert!(laid.lines().any(|said| said == line), "{line}: {laid}");
            }
            assert!(!laid.contains("Conflicts="), "{laid}");
        }
        let unit = render(&halted).text().expect("it says itself");
        for line in [
            "AppArmorProfile=atomos-consoles-halted",
            "Wants=atomos-apparmor-profiles.service",
            "After=atomos-apparmor-profiles.service",
            "Slice=system.slice",
        ] {
            assert!(unit.lines().any(|said| said == line), "{line}: {unit}");
        }
        assert!(!unit.contains("atomos-profile@"), "{unit}");
    }

    /// Verifies: STD-SEC-38, M4.9. Technique: partition over the class and
    /// the enforcement. Oracle: specification (the coordinator's ruling
    /// D-20261230-0038-3: a new unit brings its own profile, never a row of
    /// the unprofiled).
    ///
    /// A trusted service of a person's session whose manifest enforces its
    /// profile has one compiled from its manifest and laid beside its unit,
    /// its own runtime directory -- where the person's places are bound --
    /// granted it as its own; one whose profile is laid alone has none yet
    /// (M4.9's second part), and neither has an app.
    #[test]
    fn a_session_s_service_has_its_own_profile_where_its_manifest_enforces_it() {
        let mut program = enforced().program.0.clone();
        program.slice = Slice::Session(1000);
        program.directories.runtime = vec!["atomos-zfs-arc".to_owned()];
        let session = Service::declared(program.clone());
        let laid = compiled(&session)
            .expect("its profile can be said")
            .expect("a profile of its own");
        assert_eq!(laid.path, "/etc/apparmor.d/atomos-zfs-arc");
        assert!(
            laid.contents
                .lines()
                .any(|line| line.trim().starts_with("/run/atomos-zfs-arc/** ")),
            "{}",
            laid.contents
        );
        assert_eq!(
            place(&session),
            Some(Place::path("/etc/apparmor.d/atomos-zfs-arc"))
        );
        let unenforced = Service::declared(ProgramManifest {
            apparmor: Enforcement::Laid,
            ..program.clone()
        });
        let app = Service::declared(program.excepted(Exception::Browser));
        for service in [unenforced, app] {
            assert_eq!(
                compiled(&service).expect("nothing to say"),
                None,
                "{service:?}"
            );
            assert_eq!(place(&service), None, "{service:?}");
        }
    }

    /// Verifies: STD-SEC-38, STD-SEC-77, M4.9. Technique: partition.
    /// Oracle: specification (`systemd.exec(5)`: `AppArmorProfile=`
    /// without `-` fails the start where the profile is not loaded;
    /// `systemd.unit(5)`: a restart of a unit `Wants=` names restarts
    /// nothing that wants it).
    ///
    /// An enforced service's unit names its profile without `-`, wants the
    /// one loader and is ordered after it, each on a line of its own; a
    /// service whose profile is laid alone names neither.
    #[test]
    fn an_enforced_unit_names_its_profile_and_starts_after_the_one_loader() {
        let unit = render(&enforced()).text().expect("it says itself");
        for line in [
            "AppArmorProfile=atomos-zfs-arc",
            "Wants=atomos-apparmor-profiles.service",
            "After=atomos-apparmor-profiles.service",
        ] {
            assert!(unit.lines().any(|said| said == line), "{line}: {unit}");
        }
        let laid = render(&Service::declared(ProgramManifest::new(
            "atomos-zfs-arc",
            "A thing",
        )))
        .text()
        .expect("it says itself");
        assert!(!laid.contains("AppArmorProfile"), "{laid}");
        assert!(!laid.contains("atomos-apparmor-profiles"), "{laid}");
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: STD-SEC-77, M4.9 (the coordinator's ruling of
        /// 2026-12-30 on simpler-r31 E2). Technique: property-based, over
        /// every subset of `ENFORCED` in any order, each with a name
        /// repeated or not. Oracle: specification.
        ///
        /// Exactly one loader where a profile is enforced and none where
        /// none is; its one command the parser over exactly the subset's
        /// profiles, each once, in the order of their names; and every
        /// enforced unit of the subset wanting it and ordered after it.
        #[test]
        fn one_loader_loads_exactly_the_enforced_profiles_and_every_one_waits_for_it(
            subset in proptest::strategy::Strategy::prop_shuffle(proptest::sample::subsequence(
                atomos_config::expectations::ENFORCED.to_vec(),
                0..=atomos_config::expectations::ENFORCED.len(),
            )),
            repeated in proptest::bool::ANY,
        ) {
            let mut names: Vec<String> = subset
                .iter()
                .map(|unit| unit.trim_end_matches(".service").to_owned())
                .collect();
            if let Some(first) = names.first().cloned().filter(|_| repeated) {
                names.push(first);
            }
            let loading = loader(&names);
            proptest::prop_assert_eq!(loading.is_some(), !subset.is_empty());
            let Some(loading) = loading else {
                return Ok(());
            };
            let mut paths: Vec<String> = subset
                .iter()
                .map(|unit| format!("/etc/apparmor.d/{}", unit.trim_end_matches(".service")))
                .collect();
            paths.sort();
            let mut argv = vec![
                "/usr/sbin/apparmor_parser".to_owned(),
                "--replace".to_owned(),
                "--skip-cache".to_owned(),
                "--".to_owned(),
            ];
            argv.extend(paths);
            proptest::prop_assert_eq!(loading.program.argv(), argv);
            proptest::prop_assert_eq!(unsayable(&loading), None);
            for unit in &subset {
                let service = Service::declared(ProgramManifest {
                    apparmor: Enforcement::Enforced,
                    ..ProgramManifest::new(unit.trim_end_matches(".service"), "A thing")
                        .running(&["/usr/bin/thing"])
                });
                proptest::prop_assert_eq!(unsayable(&service), None);
                let text = render(&service).text().expect("it says itself");
                for line in [
                    "Wants=atomos-apparmor-profiles.service",
                    "After=atomos-apparmor-profiles.service",
                ] {
                    proptest::prop_assert!(text.lines().any(|said| said == line), "{line}: {text}");
                }
            }
        }
    }

    /// Verifies: STD-SEC-38, M4.9. Technique: partition over the units the
    /// claims hold enforced and not. Oracle: specification (the
    /// coordinator's ruling D-20261230-0038-3; `ENFORCED`'s template row).
    ///
    /// A trusted service of a person's session that enforces its profile is
    /// written where the claims hold its unit enforced -- an instance of a
    /// template's row, the sound policy's -- and refused as the unit is
    /// written where they hold it not, as a system service's is.
    #[test]
    fn a_session_s_service_is_refused_a_profile_the_claims_do_not_hold() {
        let session = |name: &str| {
            Service::declared(ProgramManifest {
                apparmor: Enforcement::Enforced,
                slice: Slice::Session(1000),
                ..ProgramManifest::new(name, "A thing")
            })
        };
        assert_eq!(unsayable(&session("atomos-media-policy@1000")), None);
        assert!(
            unsayable(&session("atomos-unclaimed")).is_some_and(|why| why.contains("ENFORCED")),
            "{:?}",
            unsayable(&session("atomos-unclaimed"))
        );
    }

    /// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle:
    /// specification (the coordinator's conditions of 2026-12-29: no other
    /// unit may start the parser; and of 2026-12-30 on simpler-r31 E2: one
    /// loader).
    ///
    /// Refused as the unit is written: a profile enforced on a program of a
    /// class without a profile of its own (an app's), or on a unit the
    /// claims do not hold enforced (a session's service's: the test
    /// above); the parser named by a unit that is no loader, by any of its
    /// commands, by its path or to a shell; a loader that runs anything but
    /// the parser, once; a second loader, by any other name than the one;
    /// and `CAP_MAC_ADMIN` held by anything but the loader, or the loader
    /// holding anything else.
    #[test]
    fn the_parser_is_run_by_the_one_loader_alone_and_it_runs_nothing_else() {
        let app = Service::declared(
            ProgramManifest {
                apparmor: Enforcement::Enforced,
                ..ProgramManifest::new("atomos-zfs-arc", "A thing")
            }
            .excepted(Exception::Browser),
        );
        assert!(
            unsayable(&app).is_some_and(|why| why.contains("App")),
            "{:?}",
            unsayable(&app)
        );
        let parser = "/usr/sbin/apparmor_parser";
        let running = Service::declared(
            ProgramManifest::new("atomos-zfs-arc", "A thing").running(&[parser, "-r", "/x"]),
        );
        let before = Service::declared(ProgramManifest {
            start_before: vec![vec![parser.to_owned()]],
            ..ProgramManifest::new("atomos-zfs-arc", "A thing").running(&["/usr/bin/thing"])
        });
        let asked = Service {
            run_if: vec![Command::of(&[parser])],
            ..Service::declared(
                ProgramManifest::new("atomos-zfs-arc", "A thing").running(&["/usr/bin/thing"]),
            )
        };
        let by_a_shell =
            Service::declared(ProgramManifest::new("atomos-zfs-arc", "A thing").running(&[
                "/bin/sh",
                "-c",
                "apparmor_parser -r /x",
            ]));
        for service in [running, before, asked, by_a_shell] {
            assert!(
                unsayable(&service).is_some_and(|why| why.contains("the profiles' loader alone")),
                "{:?}",
                unsayable(&service)
            );
        }
        let mut loading = loader_of(&["atomos-zfs-arc"]).expect("a loader");
        loading.program.0.start_after = vec![vec!["/usr/bin/true".to_owned()]];
        let other = Service::declared(ProgramManifest {
            user: User::Root(Root::Policy),
            capabilities: vec![Capability::LoadConfinement],
            ..ProgramManifest::new("atomos-apparmor-profiles", "y").running(&["/usr/bin/true"])
        });
        for service in [loading, other] {
            assert!(
                unsayable(&service).is_some_and(|why| why.contains("once and nothing else")),
                "{:?}",
                unsayable(&service)
            );
        }
        // A second loader, by another name: the parser's start and the way
        // into the kernel's policy are the one loader's.
        let mut second = loader_of(&["atomos-zfs-arc"]).expect("a loader");
        second.program.0.name = "atomos-profile@atomos-zfs-arc".to_owned();
        assert!(
            unsayable(&second)
                .is_some_and(|why| why.contains("a second loader")
                    && why.contains("atomos-apparmor-profiles")),
            "{:?}",
            unsayable(&second)
        );
        // The right to load the policy: the loader's alone, and all it
        // holds.
        let mut widened = loader_of(&["atomos-zfs-arc"]).expect("a loader");
        widened.program.0.capabilities.push(Capability::Administer);
        let mut narrowed = loader_of(&["atomos-zfs-arc"]).expect("a loader");
        narrowed.program.0.capabilities.clear();
        let holding = Service::declared(ProgramManifest {
            user: User::Root(Root::Sizing),
            capabilities: vec![Capability::LoadConfinement],
            ..ProgramManifest::new("x", "y").running(&["/usr/bin/true"])
        });
        for service in [widened, narrowed, holding] {
            assert!(
                unsayable(&service).is_some_and(|why| why.contains("CAP_MAC_ADMIN")),
                "{:?}",
                unsayable(&service)
            );
        }
        // Enforced on a unit the claims do not hold enforced.
        let unclaimed = Service::declared(ProgramManifest {
            apparmor: Enforcement::Enforced,
            ..ProgramManifest::new("atomos-thing", "A thing").running(&["/usr/bin/thing"])
        });
        assert!(
            unsayable(&unclaimed).is_some_and(|why| why.contains("ENFORCED")),
            "{:?}",
            unsayable(&unclaimed)
        );
        assert_eq!(unsayable(&enforced()), None);
    }
}
