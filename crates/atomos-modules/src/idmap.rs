// SPDX-License-Identifier: Apache-2.0

//! `idmap` -- what a person's user namespaces need of an image: the map
//! service `atomos-idmap`, which writes the users and groups maps of a
//! namespace of the person's (decision 0325 point 7, decision 0298 section
//! 6; roadmap M3.306), and its clients at newuidmap(1)'s and newgidmap(1)'s
//! interface, `atomos-newuidmap` and `atomos-newgidmap`, linked at
//! `/usr/bin/newuidmap` and `/usr/bin/newgidmap`, the names every rootless
//! tool executes -- util-linux's `unshare --map-auto`, a container tool.
//!
//! A base module: the configuration cannot name it, and every machine that
//! declares a person carries it, beside the person's range of subordinate
//! ids, which the users module writes -- and lays it, by the step
//! [`laying`] makes, its first. No file of it carries a set-ID bit
//! or a file capability (decision 0325): the two capabilities the kernel
//! asks of a map's writer in the namespace's parent, `CAP_SETUID` and
//! `CAP_SETGID` (`user_namespaces(7)`), are the service's, from its unit, and
//! nothing else is.
//!
//! The service is an instance per connection to a socket every account may
//! connect to -- it judges who connected itself, by the kernel's
//! `SO_PEERCRED` --, at most [`PER_PERSON`] of one account's at once and
//! [`CONNECTIONS`] in all; it runs as an account of its own, reads the
//! account and range records it judges by, and reads and writes under
//! `/proc` as its caller alone, once it took the caller's ids
//! ([`Pids::MapsCallers`]), under its own `AppArmor` profile, enforced.

use atomos_config::accounts::{IDMAP, subordinates};
use atomos_config::schema::Config;
use atomos_modulekit::effects::Place;
use atomos_modulekit::module::{Error, Module, ModuleId, Runs};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;
use atomos_program_manifest::{
    Capability, Enforcement, Limits, Network, Pids, ProgramManifest, Restart, User,
};
use atomos_programs::Program;

use crate::account::{self, Account};
use crate::systemd::{self, Accepting, Address, Answers, Service};

/// The name the build log uses.
pub const ID: ModuleId = ModuleId::new("idmap");

/// The service's name: its account's, its template's (`atomos-idmap@`), its
/// socket's and its profile's.
pub const NAME: &str = IDMAP.name;

/// Where the service's socket is: `atomos_idmap_interface::SOCKET`, built
/// here again by the one macro of atomos's namespace (decision 0319), so
/// that the build links nothing of the service's (held equal to it by this
/// crate's test).
pub const SOCKET: &str = atomos_namespace::varlink_socket!("atomos-idmap", "IdMap");

/// How many connections one account may hold at once: a tool asks a
/// namespace's two maps one after the other, and a second tool beside it
/// two more. Below [`CONNECTIONS`], so that one person holding theirs never
/// keeps another from being served.
pub const PER_PERSON: u32 = 4;

/// How many connections the machine serves at once, each an instance of
/// one task: four persons' [`PER_PERSON`], more than ask at one moment --
/// an instance lives for one call --, and few enough that the tasks its
/// instances may hold fit the workload's bound beside the other services'
/// on a machine of the least memory (the bounded desktop's 1024 MiB).
pub const CONNECTIONS: u32 = 16;

/// What one instance may hold in memory: a call of the most extents the
/// kernel takes is under 64 KiB, and the program confines its own address
/// space below this (`atomos_idmap::confinement::LIMITS`).
const MEMORY: &str = "16M";

/// How long one instance may run, from its start: the service waits at most
/// 10 s for the call (`atomos_idmap_interface::PATIENCE`) and as long for
/// its answer to be taken; past this the instance is ended, said as a
/// timeout -- a deadline on each answer, whatever the program does.
const DEADLINE: &str = "25s";

/// What the service reads that it cannot start without: the source of the
/// ranges, the accounts it names a caller by -- without NSS, which would
/// load a library of the configuration's choosing -- and the two range
/// records. On a machine with a person each is there: Debian's base lays
/// the first two, the users module the others.
pub const READS: [&str; 4] = [
    atomos_accounts::subid::NSSWITCH,
    account::PASSWD,
    atomos_accounts::subid::SUBUID,
    atomos_accounts::subid::SUBGID,
];

/// The clients and the names a rootless tool executes them by: each a link
/// in `/usr/bin` to its program.
pub const CLIENTS: [(&Program, &str); 2] = [
    (&atomos_programs::NEWUIDMAP, "/usr/bin/newuidmap"),
    (&atomos_programs::NEWGIDMAP, "/usr/bin/newgidmap"),
];

/// The programs this module runs, each everyone's to run: the service, as
/// its unit starts it, and the clients, as a person's tools execute them --
/// none with a set-ID bit (decision 0325).
const RUNS: [Runs; 3] = [
    Runs {
        program: &atomos_programs::IDMAP,
        mode: 0o755,
    },
    Runs {
        program: &atomos_programs::NEWUIDMAP,
        mode: 0o755,
    },
    Runs {
        program: &atomos_programs::NEWGIDMAP,
        mode: 0o755,
    },
];

/// The map service: its socket, every account's to connect to, an instance
/// per connection, a bound on the connections at once and on each
/// account's; its own account, with `CAP_SETUID` and `CAP_SETGID` alone,
/// ambient and as the whole bounding set; no network and no socket of its
/// own (`PrivateNetwork=yes`, `RestrictAddressFamilies=none`); the machine's
/// processes behind `ProtectProc=invisible`, its caller's shown to it as
/// their ids ([`Pids::MapsCallers`]); the records it reads; one thread, a
/// deadline, never started again; its `AppArmor` profile enforced.
#[must_use]
pub fn service() -> Service {
    let program = ProgramManifest {
        capabilities: vec![Capability::SwitchUser],
        limits: Limits {
            memory: Some(MEMORY.to_owned()),
            tasks: Some(1),
            time: Some(DEADLINE.to_owned()),
            ..Limits::default()
        },
        // An instance serves its one connection: ended, its client sees the
        // end and asks again with a connection of its own.
        restart: Restart::Never,
        // An account of its own: its instances take each caller's
        // effective ids, which a user of the moment's would share with
        // nobody else's files and the next service given its uid.
        user: User::Fixed(NAME.to_owned()),
        pids: Pids::MapsCallers,
        readable: READS.iter().map(|path| (*path).to_owned()).collect(),
        apparmor: Enforcement::Enforced,
        ..ProgramManifest::new(NAME, "Write the maps of a person's user namespaces")
            .program(&atomos_programs::IDMAP, &[])
            .reaching(Network::None)
    };
    Service {
        accepting: Some(Accepting {
            at: Address::Shared {
                path: SOCKET.to_owned(),
                per_account: PER_PERSON,
            },
            connections: CONNECTIONS,
            // It speaks Varlink over the connection itself, and says its
            // lines on its standard error.
            answers: Answers::InTheJournal,
        }),
        ..Service::declared(program)
    }
}

/// Whether a machine of `config` declares a person: one with a range of
/// subordinate ids, whose user namespaces the service maps.
#[must_use]
pub fn carried(config: &Config) -> bool {
    !subordinates(&config.users).is_empty()
}

/// Where the link `link` in `/usr/bin` points for `program`: its file's
/// name where it lies in `/usr/bin` too, else its place under `/usr`,
/// relative, so that the link points at the program whatever the tree is
/// mounted on -- during a build, never `/`.
fn link_target(program: &Program, link: &str) -> String {
    fn directory(path: &str) -> &str {
        path.rsplit_once('/').map_or("", |(directory, _)| directory)
    }
    if directory(program.path) == directory(link) {
        program
            .path
            .rsplit_once('/')
            .map_or(program.path, |(_, name)| name)
            .to_owned()
    } else {
        format!(
            "..{}",
            program.path.strip_prefix("/usr").unwrap_or(program.path)
        )
    }
}

/// The map service and its clients laid into `image`: its account, its
/// socket, template and profile with its loader, and the two links to the
/// clients, whose programs the engine lays beside them (`RUNS`).
///
/// # Errors
///
/// [`Error::Tree`] naming a file that could not be written, and what the
/// account and unit writers refuse.
pub fn install(image: &mut Rootfs) -> Result<(), Error> {
    account::install(image, &Account::service(&IDMAP))?;
    systemd::install(image, ID, &service())?;
    for (program, link) in CLIENTS {
        image
            .link(link, &link_target(program, link))
            .map_err(|error| Error::tree(ID, format!("linking {link}"), error))?;
    }
    Ok(())
}

/// The module.
#[derive(Debug)]
pub struct IdMap;

impl Module for IdMap {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The account it runs as and its units.
        &[account::ID, systemd::ID]
    }

    fn programs(&self) -> &'static [Runs] {
        &RUNS
    }

    /// Wherever a person is declared: the condition its units and links
    /// are written on.
    fn runs(&self, config: &Config, _: &Program) -> bool {
        carried(config)
    }
}

/// The input that marks the step of the users module that lays the map
/// service ([`laying`]): its value is this module's word.
pub const LAYS: &str = "lays";

/// The step `module` plans that lays the map service and its clients
/// ([`install`]), on a machine of `config` that declares a person: the
/// users module's, the first of its steps -- the persons' accounts and
/// their keys read the account files its account is written into, and
/// nothing of its own reads theirs; an instance reads them when a person
/// asks. A step of a module that plans legacy steps already
/// (`ci/legacy-modules.tsv`), so that no module of its own is a new debt:
/// the users row names it, and the users module's conversion
/// (convertaccounts) converts it with the module.
#[must_use]
pub fn laying(module: ModuleId, config: &Config) -> Option<Step> {
    if !carried(config) {
        return None;
    }
    // Its socket starts at boot, which the preset decides.
    let step = systemd::presets::deciding(Step::new(
        module,
        "Lay the map service of the persons' user namespaces and newuidmap's and newgidmap's \
         clients",
        crate::limits::WRITES,
    ))
    .with(LAYS, ID.word());
    // The account it makes, in the four databases.
    let step = account::DATABASES.iter().fold(step, |step, file| {
        step.reads(Place::path(file)).writes(Place::path(file))
    });
    Some(
        systemd::written_by(&service())
            .into_iter()
            .chain(CLIENTS.iter().map(|(_, link)| Place::path(*link)))
            .fold(step, Step::writes),
    )
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::rootfs::{Content, Rootfs};

    use super::{CLIENTS, install, link_target};

    /// Verifies: REQ-ENV-9. Technique: partition -- a client in `/usr/bin`
    /// beside its link, and one in another directory under `/usr`. Oracle:
    /// symlink(7), a relative target read from the link's directory.
    #[test]
    fn a_client_s_link_points_at_its_program_relative_to_usr_bin() {
        let beside = atomos_programs::Program {
            path: "/usr/bin/atomos-newuidmap",
            ..atomos_programs::NEWUIDMAP
        };
        assert_eq!(
            link_target(&beside, "/usr/bin/newuidmap"),
            "atomos-newuidmap"
        );
        let apart = atomos_programs::Program {
            path: "/usr/libexec/atomos/atomos-newuidmap",
            ..atomos_programs::NEWUIDMAP
        };
        assert_eq!(
            link_target(&apart, "/usr/bin/newuidmap"),
            "../libexec/atomos/atomos-newuidmap"
        );
    }

    /// Verifies: REQ-ENV-9. Technique: the one laying. Oracle: decision
    /// 0325 -- no file it lays carries a set-ID bit; the links name the
    /// table's programs.
    #[test]
    fn the_service_and_the_clients_links_are_laid_and_nothing_is_set_id() {
        let mut image = Rootfs::new();
        install(&mut image).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        for (program, link) in CLIENTS {
            assert_eq!(
                image.entry(link).map(|entry| entry.content.clone()),
                Some(Content::Symlink(link_target(program, link))),
                "{link}"
            );
        }
        for (path, entry) in image.entries() {
            assert_eq!(entry.mode & 0o6000, 0, "{path} is set-ID");
            assert!(
                !entry.xattrs.contains_key("security.capability"),
                "{path} carries a file capability"
            );
        }
        assert!(image.exists("/etc/systemd/system/atomos-idmap@.service"));
        assert!(image.exists("/etc/systemd/system/atomos-idmap.socket"));
        assert!(image.exists("/etc/apparmor.d/atomos-idmap"));
    }
}
