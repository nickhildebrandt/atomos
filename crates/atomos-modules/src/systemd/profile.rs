// SPDX-License-Identifier: Apache-2.0

//! The `AppArmor` profile of a system service whose profile is enforced,
//! laid beside its unit (roadmap M4.9, Q-576; the block enforcedonly):
//! compiled from the service's manifest by the manifest's own compiler
//! ([`atomos_program_manifest::Profile`]) -- the one description its unit's
//! walls come from (decision 0323) -- with what the record of observed
//! reach holds of it ([`super::reach`]), each path as the manifest names
//! it, and written under [`PROFILES`], where `AppArmor`'s parser reads a
//! profile's text. A program named through a link is mapped where its
//! trace sees the kernel map it: resolving the link here would read the
//! image beyond what the installing step declares. A profile no loader
//! loads confines nothing, and is laid nowhere.
//!
//! A system service's alone ([`Class::System`]): a trusted service of a
//! person's session is written with what its session holds (M4.9's second
//! part), a browser is the sandbox's (M22.3), and the container host's every
//! wall is lifted by the owner's grant (§15.17).

use atomos_config::layers::Layer;
use atomos_modulekit::effects::Place;
use atomos_modulekit::module::Error;
use atomos_program_manifest::facts::{PARSER, PARSER_NAME, POLICY, PROFILES, PROFILES_LOADER};
use atomos_program_manifest::{
    ABI, AddressFamily, Capability, Class, Enforcement, Handed, Kind, ProgramManifest, Restart,
    Root, SocketType, User,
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

/// The `AppArmor` profile of `service`, as the file it is laid as, if it is a
/// system service's whose profile is enforced: compiled before anything of
/// the service is written, so that a service whose profile cannot be said
/// leaves nothing behind.
///
/// # Errors
///
/// [`Error::Unsupported`] for a path its manifest names that a profile
/// cannot say ([`atomos_program_manifest::Unsayable`]), naming it; and for
/// a line of the record of observed reach, or of the reach kept by hand,
/// that does not read ([`super::reach::Unread`]), said whole.
pub(super) fn compiled(service: &Service) -> Result<Option<SystemFile>, Error> {
    compiled_from(service, super::reach::RECORD)
}

/// [`compiled`], from the record of observed reach `record` and the reach
/// kept by hand.
///
/// # Errors
///
/// As [`compiled`]'s.
fn compiled_from(service: &Service, record: &str) -> Result<Option<SystemFile>, Error> {
    if !service.program.enforced() {
        return Ok(None);
    }
    let observed = super::reach::observed(record, super::reach::KEPT, &service.program.name)
        .map_err(|unread| Error::Unsupported {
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
    program.reason(
        POLICY,
        "it loads the service's profile into the kernel's policy there",
    );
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

/// Why `service` cannot be written as its profile asks, if it cannot: a
/// profile enforced on a program that is no system service, which has none
/// to enforce ([`Class`]), or on a unit the claims do not name
/// ([`atomos_config::expectations::ENFORCED`]); the right to load the
/// kernel's policy held by any program but the loader, or the loader
/// holding any other; a loader by any other name than the one
/// ([`PROFILES_LOADER`]), whose unit is one file, so that a machine has one
/// at most; and `AppArmor`'s parser named by any unit's command but the
/// loader's ([`loader`]) -- the one way a profile reaches the kernel.
pub(super) fn unsayable(service: &Service) -> Option<String> {
    let program = &service.program;
    if program.apparmor == Enforcement::Enforced {
        if program.class() != Class::System {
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

/// The place `service`'s profile is laid at, if its profile is enforced
/// ([`ProgramManifest::enforced`]): what the step that installs it
/// declares it writes, beside its unit.
pub(super) fn place(service: &Service) -> Option<Place> {
    service
        .program
        .enforced()
        .then(|| Place::path(path_of(&service.program.name)))
}

/// The place the profile of the system service whose unit is the file
/// `unit` -- `<name>.service` -- is laid at, its profile enforced: what a
/// step that declares an enforced system service's unit by its file
/// declares beside it.
#[must_use]
pub(crate) fn beside(unit: &str) -> Place {
    Place::path(path_of(unit.strip_suffix(".service").unwrap_or(unit)))
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::effects::Place;
    use atomos_program_manifest::{
        AddressFamily, Capability, Command, Enforcement, Exception, Kind, ProgramManifest, Restart,
        Root, Slice, SocketType, User,
    };

    use super::super::accepting::{Accepting, Address, Answers};
    use super::super::serving::Serving;
    use super::super::sockets::{Framing, Listening};
    use super::super::{Service, render, written_by};
    use super::{compiled_from, handed, loader, unsayable};

    /// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle: specification.
    ///
    /// What a step that runs no program says it writes (Q-106): the
    /// profile beside the unit, for a system service's whose profile is
    /// enforced alone -- not one laid and loaded by nothing (the block
    /// enforcedonly), nor any other class's.
    #[test]
    fn an_enforced_system_service_s_step_declares_its_profile_among_what_it_writes() {
        let program = ProgramManifest {
            apparmor: Enforcement::Enforced,
            ..ProgramManifest::new("atomos-zfs-arc", "A thing").running(&["/usr/bin/thing"])
        };
        let profile = Place::path("/etc/apparmor.d/atomos-zfs-arc");
        let written = written_by(&Service::declared(program.clone()));
        assert!(written.contains(&profile), "{written:?}");
        let unenforced = ProgramManifest {
            apparmor: Enforcement::Unprofiled,
            ..program.clone()
        };
        let browser = ProgramManifest {
            user: User::Fixed("someone".to_owned()),
            slice: Slice::Account(1000),
            ..program
        }
        .excepted(Exception::Browser);
        for other in [unenforced, browser] {
            let written = written_by(&Service::declared(other));
            assert!(!written.contains(&profile), "{written:?}");
        }
    }

    /// Verifies: STD-SEC-38, M4.9 (coretech-r93 A93-1; the block
    /// enforcedonly). Technique: error guessing (a record whose line does
    /// not read). Oracle: specification.
    ///
    /// An enforced service whose record of observed reach holds a line that
    /// does not read -- whoever's row it is -- is refused, the line said
    /// whole; an unenforced one reads no record and is laid no profile.
    #[test]
    fn a_record_line_that_does_not_read_refuses_the_enforced_service_said_whole() {
        let enforced = ProgramManifest {
            apparmor: Enforcement::Enforced,
            ..ProgramManifest::new("atomos-zfs-arc", "A thing").running(&["/usr/bin/thing"])
        };
        let record = "# the record\nother\tgrant\t/etc/shadow\tapparmor\trouter\n";
        let refused = compiled_from(&Service::declared(enforced.clone()), record)
            .expect_err("a record that does not read");
        let said = atomos_error::said(&refused);
        assert!(
            said.contains("line 2 of the record of observed reach"),
            "{said}"
        );
        assert!(
            said.contains("`grant` is no access the record knows"),
            "{said}"
        );
        let unenforced = ProgramManifest {
            apparmor: Enforcement::Unprofiled,
            ..enforced.clone()
        };
        assert!(
            compiled_from(&Service::declared(unenforced), record)
                .expect("no record read")
                .is_none()
        );
        let laid = compiled_from(
            &Service::declared(enforced),
            "atomos-zfs-arc\tread\t/etc/hostid\tapparmor\trouter\n",
        )
        .expect("a record that reads")
        .expect("its profile");
        assert!(
            laid.contents.contains("/etc/hostid r,"),
            "{}",
            laid.contents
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

    /// Every unit `ENFORCED` names, a kind of every pool's as the units of
    /// two pools, each once.
    fn enforced_units() -> Vec<String> {
        atomos_config::expectations::ENFORCED
            .iter()
            .flat_map(|enforced| [enforced.unit("data"), enforced.unit("tank")])
            .collect::<std::collections::BTreeSet<String>>()
            .into_iter()
            .collect()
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
        // Its unit and the listing of what it may do, the files the step
        // that lays it writes.
        assert_eq!(
            written_by(&loading),
            [
                Place::path("/etc/systemd/system/atomos-apparmor-profiles.service"),
                Place::path("/usr/share/doc/atomos/rights/atomos-apparmor-profiles.md"),
            ]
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

    /// Verifies: STD-SEC-38, STD-SEC-77, M4.9. Technique: partition.
    /// Oracle: specification (`systemd.exec(5)`: `AppArmorProfile=`
    /// without `-` fails the start where the profile is not loaded;
    /// `systemd.unit(5)`: a restart of a unit `Wants=` names restarts
    /// nothing that wants it).
    ///
    /// An enforced service's unit names its profile without `-`, wants the
    /// one loader and is ordered after it, each on a line of its own; a
    /// service whose profile is not enforced names neither.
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
        /// every subset of `ENFORCED` in any order -- a kind of every pool's
        /// as two pools' units --, each with a name repeated or not.
        /// Oracle: specification.
        ///
        /// Exactly one loader where a profile is enforced and none where
        /// none is; its one command the parser over exactly the subset's
        /// profiles, each once, in the order of their names; and every
        /// enforced unit of the subset wanting it and ordered after it.
        #[test]
        fn one_loader_loads_exactly_the_enforced_profiles_and_every_one_waits_for_it(
            subset in proptest::strategy::Strategy::prop_shuffle(proptest::sample::subsequence(
                enforced_units(),
                0..=enforced_units().len(),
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

    /// Verifies: STD-SEC-38, M4.9. Technique: partition. Oracle:
    /// specification (the coordinator's conditions of 2026-12-29: no other
    /// unit may start the parser; and of 2026-12-30 on simpler-r31 E2: one
    /// loader).
    ///
    /// Refused as the unit is written: a profile enforced on a program that
    /// is no system service, or on a unit the claims do not hold enforced;
    /// the parser named by a unit that is no loader, by any of its
    /// commands, by its path or to a shell; a loader that runs anything but
    /// the parser, once; a second loader, by any other name than the one;
    /// and `CAP_MAC_ADMIN` held by anything but the loader, or the loader
    /// holding anything else.
    #[test]
    fn the_parser_is_run_by_the_one_loader_alone_and_it_runs_nothing_else() {
        let session = Service::declared(ProgramManifest {
            apparmor: Enforcement::Enforced,
            slice: Slice::Account(1000),
            ..ProgramManifest::new("atomos-zfs-arc", "A thing")
        });
        assert!(
            unsayable(&session).is_some_and(|why| why.contains("Session")),
            "{:?}",
            unsayable(&session)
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
            user: User::Root(Root::KernelParameters),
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
