// SPDX-License-Identifier: Apache-2.0

//! The person's search of their files' names (decision 0205): the feed of
//! a home's changes, units of the system's, and the search service, a unit
//! of the person's service manager, with its bus file and its desktop
//! entry, laid by the session's step.

use atomos_modulekit::build::Build;
use atomos_modulekit::module::Error;
use atomos_program_manifest::{
    Capability, Exception, Limits, Network, ProgramManifest, Restart, User,
};

use super::{
    FEED_MEMORY, FEEDS, FEEDS_PER_PERSON, ID, SEARCH_BUS_FILE, SEARCH_BUS_NAME, SEARCH_ENTRY,
    SEARCH_FEED_NAME, SEARCH_FEED_SOCKET, SEARCH_UNIT_NAME,
};
use crate::account::{self, Account};
use crate::systemd::person::{self, Starter, Unit};
use crate::systemd::{self, Accepting, Address, Answers, Service};
use crate::systemfile::{self, SystemFile};

/// The feed of a person's home's changes (decision 0205 point 6): an
/// instance for each connection to its socket, which every person may
/// connect to -- it judges the caller by `SO_PEERCRED` itself -- and none
/// more than [`FEEDS_PER_PERSON`] times at once; an account of its own,
/// [`SEARCH_FEED_NAME`], whose one capability is `CAP_SYS_ADMIN`, ambient,
/// which alone may mark a whole file system, and which it gives up once the
/// mark is made; no socket of its own at all, its connection handed to it;
/// under the baseline, with the calls of fanotify and every home there to
/// be opened, none written ([`Exception::ChangeFeed`]); and, as it opens
/// them with `openat2(2)` (its row of the table of programs,
/// [`ProgramManifest::opens_beneath`]), `RestrictSUIDSGID=` left out of its
/// walls, harmless as it writes nowhere -- no directory of its own, no
/// writable path -- which the unit writer holds. One thread.
#[must_use]
pub fn search_feed() -> Service {
    let program = ProgramManifest {
        capabilities: vec![Capability::Administer],
        limits: Limits {
            memory: Some(FEED_MEMORY.to_owned()),
            tasks: Some(1),
            ..Limits::default()
        },
        // An instance started again would hold the connection mid-feed,
        // reading frames' asks as Varlink: ended, its peer sees the end at
        // once and asks again with a connection of its own.
        restart: Restart::Never,
        // An account of its own rather than a user of the moment: systemd
        // lays `RestrictSUIDSGID=` on every unit of a user of the moment
        // (`DynamicUser=` implies it), which its walls leave out for the
        // openat2(2) it opens the homes with.
        user: User::Fixed(SEARCH_FEED_NAME.to_owned()),
        ..ProgramManifest::new(
            SEARCH_FEED_NAME,
            "Feed a person's search service the changes of their home",
        )
        .program(&atomos_programs::SEARCH_FEED, &[])
        .reaching(Network::None)
        .excepted(Exception::ChangeFeed)
    };
    Service {
        accepting: Some(Accepting {
            at: Address::Shared {
                path: SEARCH_FEED_SOCKET.to_owned(),
                per_account: FEEDS_PER_PERSON,
            },
            connections: FEEDS,
            // It speaks Varlink over the connection itself, and says its
            // lines on its standard error.
            answers: Answers::InTheJournal,
            together: None,
        }),
        ..Service::declared(program)
    }
}

/// The search service's unit, of the person's service manager: a D-Bus
/// service of the session's infrastructure, started with the graphical
/// session or by its name, as `atomos-search serve`, opening local sockets
/// alone.
#[must_use]
pub fn search_unit() -> Unit {
    Unit::Infrastructure {
        name: SEARCH_UNIT_NAME.to_owned(),
        description: "The person's search of their files' names".to_owned(),
        bus_name: SEARCH_BUS_NAME.word().to_owned(),
        program: &atomos_programs::SEARCH,
        arguments: vec!["serve".to_owned()],
        local_sockets_only: true,
        unswapped: false,
        starter: Starter::GraphicalSession {
            because: vec![
                "The session's infrastructure: the person's index of names, and the".to_owned(),
                "desktop shell's provider of file names (decision 0205, roadmap M22.48)."
                    .to_owned(),
            ],
        },
    }
}

/// The session bus's file that starts the search service for its name: by
/// systemd, never by the bus itself.
#[must_use]
pub fn search_bus_file() -> String {
    format!(
        "[D-BUS Service]\n\
         Name={SEARCH_BUS_NAME}\n\
         Exec=/bin/false\n\
         SystemdService={SEARCH_UNIT_NAME}.service\n"
    )
}

/// Files's application identifier, its icon's name: the search service's
/// entry heads its results by Files's name and icon, as GNOME's does. Files
/// has one in the table of programs, or the build fails here.
const FILES_IDENTIFIER: &str = match atomos_programs::FILES.identifier {
    Some(identifier) => identifier.word(),
    None => panic!("Files has an application identifier in the table of programs"),
};

/// The search service's desktop entry: hidden from every list, there so
/// that the shell knows it for the provider of the overview's file results
/// it is (`Implements=`, decision 0262 point 1), headed as GNOME heads them,
/// by Files' name and icon.
#[must_use]
pub fn search_entry() -> String {
    let search = atomos_programs::SEARCH.path;
    format!(
        "[Desktop Entry]\n\
         Type=Application\n\
         Name=Files\n\
         Icon={FILES_IDENTIFIER}\n\
         Exec={search} serve\n\
         NoDisplay=true\n\
         Implements=org.gnome.Shell.SearchProvider2;\n"
    )
}

/// The search's units and files laid into the image: the feed's, units of
/// the system's, and the search service's, a unit of `person`'s service
/// manager.
pub(super) fn search_laid(build: &mut Build<'_>, person: &str) -> Result<(), Error> {
    account::install(
        build.image,
        &Account::service(&atomos_config::accounts::SEARCH_FEED),
    )?;
    systemd::install(build.image, ID, &search_feed())?;
    person::install(
        build.image,
        person,
        &search_unit(),
        &super::session_environment(),
    )?;
    for (path, contents, because) in [
        (
            SEARCH_BUS_FILE,
            search_bus_file(),
            "the search service started for its name on the session bus (desktop)",
        ),
        (
            SEARCH_ENTRY,
            search_entry(),
            "the search service, the desktop shell's provider of the overview's file results \
             (desktop)",
        ),
    ] {
        systemfile::install(
            build.image,
            &SystemFile {
                path: path.to_owned(),
                contents,
                because: because.to_owned(),
            },
        )?;
    }
    Ok(())
}
