// SPDX-License-Identifier: Apache-2.0

//! A desktop session on the machine's screen, for the people it names
//! (Q-465: a desktop is what a configuration with a desktop session is,
//! never a label).
//!
//! Absent means the machine has no desktop session: nothing graphical, no
//! browser, no manual in HTML. Present, the block says the one thing nothing
//! else in the file can: **who** sits at the machine -- `users`, persons'
//! accounts the file's `users` declares. What every desktop session carries
//! follows from the block being there, and is not written:
//!
//! - **the atomos Manual**, built as HTML with its own offline search, at
//!   [`MANUAL`], where every app's Help opens its page (the owner,
//!   2026-12-20: no Help app, no online fallback);
//! - **a browser** that opens it, Chromium, the default for `text/html` the
//!   freedesktop way, so that a page handed to the desktop opens in it;
//! - **the atomos Desktop**: the person's session at boot -- the Desktop
//!   root of atomos's one table of programs (`atomos_programs::desktop_of`):
//!   the session's own programs, the compositor, atomos's own Secret
//!   Service (decision 0242) and the Settings among them, and the
//!   applications the block takes, each with the programs it needs -- the
//!   Clocks their alarm service and the broker that wakes the machine for
//!   it (decision 0138), the compositor the grant of realtime scheduling
//!   (decision 0253) -- and the data each declares, the settings schemas
//!   at [`SCHEMAS`] (roadmap M12.1).
//! - **the scanners**: atomos's scan service, the one owner of every
//!   scanner of the local networks, which serves the apps
//!   `de.ts13.atomos.Scanner` at [`SCAND_SOCKET`] (decision 0224): a service
//!   of the machine's the Desktop root takes, whatever app is chosen.
//!
//! **Which applications** is the one choice the block may write, and need
//! not (the owner, 2026-12-22: the desktop in sensible blocks): absent, the
//! desktop takes every one, the atomos Desktop Utilities an image carries
//! -- an application added to the images reaches it by itself; `without` names those
//! it leaves out, and every other comes, a new one too; `applications`
//! names the ones it takes, and those alone -- `[]` the session alone. The
//! two are one choice said two ways, so exactly one of them, or neither, is
//! written ([`Desktop::chosen`]). Each name is the application's in the
//! one table of programs ([`Application`]), its program's one word written
//! as every value of the file is, `text_editor`; what an application needs
//! comes with it by its need edges and is never named.
//!
//! Until the login screen exists (M22.17) the session opens at boot; until
//! the walls between persons stand (REQ-LOGIN-175) it is for the block's
//! **one** person.

use atomos_programs::Program;
use atomos_yaml::Spanned;
use serde::Deserialize;

use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind, Shape, Shaped, Value, Word};

/// Where the atomos Manual's HTML is on a machine with a desktop session: the
/// path Debian's package lays it at too (Q-407), and the one every app's Help
/// opens a page under (`atomos_desktop_kit::help::DIRECTORY`).
pub const MANUAL: &str = "/usr/share/doc/atomos/html";

/// The stem of a person's session's unit: the person signed in on the
/// seat, and the compositor in the session -- the `desktop` module's, each
/// person's its instance ([`session_unit`]).
pub const SESSION: &str = "atomos-desktop";

/// What a places unit's name holds before its person.
const PLACES_UNIT_BEFORE: &str = "atomos-session-places-";

/// What a places unit's name holds after its person.
const PLACES_UNIT_AFTER: &str = ".service";

/// The unit of `person`'s session, with `.service`: [`SESSION`]'s instance
/// for the person's account, `atomos-desktop@<account>.service`, which the
/// login daemon starts once it judged the person's password
/// (`atomos_login::caller::session_unit`) and the authority lets it start
/// alone (`atomos_authority_model::rights::DESKTOP`) -- named here for the
/// module that writes it and the claims that ask the machine about it.
#[must_use]
pub fn session_unit(person: &str) -> String {
    format!("{SESSION}@{person}.service")
}

/// The unit that makes the places of `person`'s home their session sees,
/// as `person`, holding no right (D-20261226-1659) -- the `storage`
/// module's, named here for the units that want it and the ceiling that
/// holds it.
#[must_use]
pub fn places_unit(person: &str) -> String {
    format!("{PLACES_UNIT_BEFORE}{person}{PLACES_UNIT_AFTER}")
}

/// Where in the unit `unit` the person stands whose places it makes
/// ([`places_unit`] read back), as a byte range of `unit`: `None` for a
/// unit of another name.
#[must_use]
pub fn places_unit_person(unit: &str) -> Option<std::ops::Range<usize>> {
    let person = unit
        .strip_prefix(PLACES_UNIT_BEFORE)?
        .strip_suffix(PLACES_UNIT_AFTER)?;
    (!person.is_empty()).then(|| PLACES_UNIT_BEFORE.len()..PLACES_UNIT_BEFORE.len() + person.len())
}

/// The browser's desktop entry, which a desktop session's `text/html` opens
/// in: Chromium's, as Debian's package installs it.
pub const BROWSER: &str = "chromium.desktop";

/// The name the alarm service owns on the person's session bus, and the
/// identity its notifications are shown under: the GPL crate's
/// `interface::NAME`, written here again so that no program that links
/// this crate is conveyed under the GPL for a name (CONTRIBUTING §11), and
/// held equal to it by that crate's test.
pub const ALARMS_BUS_NAME: atomos_namespace::ReverseDomainName =
    atomos_namespace::name!("Clocks", "Alarms");

/// The Clocks app's identifier: its icon's name, which the alarm service's
/// notifications show, its unit's (`app-<identifier>.service`) and its name
/// on the session bus, which the alarm service activates it by for a
/// ringing alarm where no notification server runs. The GPL crates'
/// `interface::CLOCKS`, written here again and held equal to it by the
/// alarm service's test, as [`ALARMS_BUS_NAME`] is.
pub const CLOCKS: atomos_namespace::ReverseDomainName = atomos_namespace::name!("Clocks");

/// The word `atomos-init`, which every image carries in its root at its
/// place in the one table of programs (`atomos_programs::INIT`), is run
/// with by [`CONSOLES_UNIT`]: it puts every console back on the screen
/// that the kernel's line keeps them off (decision 0269), so that a
/// failure never leaves the firmware's logo standing.
/// `atomos_init::boot::CONSOLES_ONTO_THE_SCREEN`, held equal to it by the
/// build's test.
pub const CONSOLES_WORD: &str = "consoles-onto-the-screen";

/// The unit that runs it, as root, where a failure starts it: emergency
/// and rescue mode, and the desktop's login screen once its compositor
/// failed for good. `atomos_init::boot::CONSOLES_UNIT`, held equal to it alike.
pub const CONSOLES_UNIT: &str = "atomos-consoles.service";

/// The unit that runs it, as root, where a unit whose failure halts the
/// machine fails (`OnFailure=`, decision 0269 point 3): the same program
/// and word as [`CONSOLES_UNIT`], started for that one reason, so that its
/// start says why and nothing is asked of systemd's manager. A shutdown
/// waits for it, where it ends [`CONSOLES_UNIT`], whose start a failed
/// session queues as an ordinary power-off stops it: the consoles go on
/// the screen before a halt, and never on the way of a power-off. Held
/// under an exposure ceiling of its own, claimed of its file alone: no
/// claim asks it running, for it runs only as a failure halts the machine.
pub const CONSOLES_HALTED_UNIT: &str = "atomos-consoles-halted.service";

/// How long the atomos Desktop's compositor may go without telling systemd
/// it is alive while it works (`WatchdogSec=`) -- a person's session's and
/// a graphical kiosk's alike, one program with one loop: past it, systemd
/// takes it for hung -- stopped by a signal, or caught in a turn -- and
/// ends it, and the unit's own `Restart=` decides what follows. Its loop
/// tells systemd every half of it while it works, and that it rests once
/// half of it passed with nothing to do (`atomos_journal::notify::Watch`).
pub const COMPOSITOR_WATCHDOG: std::time::Duration = std::time::Duration::from_secs(10);

// Whole seconds, as [`compositor_watchdog_span`] writes it.
const _: () = assert!(COMPOSITOR_WATCHDOG.subsec_nanos() == 0);

/// [`COMPOSITOR_WATCHDOG`] as the unit writes it (`WatchdogSec=`) and
/// systemd says it (`Watchdog timeout (limit 10s)!`): whole seconds.
#[must_use]
pub fn compositor_watchdog_span() -> String {
    format!("{}s", COMPOSITOR_WATCHDOG.as_secs())
}

/// The units systemd's emergency and rescue modes run in, over each of
/// which the desktop's module lays a drop-in that starts [`CONSOLES_UNIT`]
/// before what the mode says. Here, beside the unit it starts; the
/// hardening module lays atomos-init's message over the same units on
/// every image, by this one list (`atomos_modules::hardening::MESSAGES`).
/// `atomos_init::slot::RESCUE_UNITS`, held equal to it by the build's
/// test.
pub const RESCUE_UNITS: [&str; 2] = ["emergency.service", "rescue.service"];

/// What of the atomos Desktop an image carries, by what its screen shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Carried {
    /// A desktop session's: the programs the Desktop root takes with the
    /// applications its block chooses ([`atomos_programs::desktop_of`]) --
    /// its session's own, and each application chosen with what it needs.
    Session(Vec<&'static Program>),
    /// The compositor alone (`atomos-compositor` of the table of programs):
    /// a graphical kiosk's, which
    /// shows one program in it and has no shell, no app and no service of
    /// a person's session (the owner, 2026-12-22).
    Compositor,
}

impl Carried {
    /// The programs of the atomos Desktop it carries, in the table's order.
    #[must_use]
    pub fn programs(&self) -> Vec<&'static Program> {
        match self {
            Self::Session(programs) => programs.clone(),
            Self::Compositor => vec![&atomos_programs::COMPOSITOR],
        }
    }
}

/// What of the atomos Desktop `config`'s image carries: a desktop
/// session's programs, of the applications its block chooses, for a
/// desktop session; the compositor alone for a kiosk on a graphical
/// display; and nothing else -- a kiosk on the console, or no screen of the
/// machine's own.
#[must_use]
pub fn carried(config: &crate::schema::Config) -> Option<Carried> {
    if let Some(desktop) = &config.desktop {
        return Some(Carried::Session(atomos_programs::desktop_of(
            desktop.value.chosen(),
        )));
    }
    config
        .kiosk
        .as_ref()
        .filter(|kiosk| kiosk.value.shown_on() == crate::schema::kiosk::Display::Graphical)
        .map(|_| Carried::Compositor)
}

/// Whether `config`'s machine runs the scan service (decision 0224): it
/// declares a desktop session, and the Desktop root takes the scan service
/// (`atomos_programs::desktop`) -- which it does once the service is
/// carried, after its reach is held to the scanners a browse found (roadmap
/// M22.130). Its unit, its socket, its account, its kept place, the
/// firewall's way in for a browse's answers and what is claimed of it all
/// follow this one fact.
#[must_use]
pub fn scans(config: &crate::schema::Config) -> bool {
    config.desktop.is_some() && atomos_programs::desktop().contains(&&atomos_programs::SCAND)
}

/// The scan service's unit, which its socket starts (decision 0224).
pub const SCAND_UNIT: &str = "atomos-scand.service";

/// Whether `config`'s machine runs the grant of realtime scheduling
/// (decision 0253): it declares a desktop session whose programs
/// ([`carried`]) take the grant -- an application chosen needs it. The
/// claims ask it on this one fact; the desktop module lays the grant's unit
/// and its bus policy by the same programs carried, so the two cannot part.
#[must_use]
pub fn realtime(config: &crate::schema::Config) -> bool {
    config.desktop.is_some()
        && carried(config)
            .is_some_and(|carried| carried.programs().contains(&&atomos_programs::REALTIME))
}

/// The name the grant of realtime scheduling owns on the system bus,
/// RealtimeKit's, which its one object and its interface are named after:
/// the program's own `service::NAME`, written here again because the
/// configuration depends on no program of the machine's, and held equal to
/// it by the desktop module's test.
pub const REALTIME_BUS_NAME: &str = "org.freedesktop.RealtimeKit1";

/// The grant's one object on the system bus: the program's own
/// `service::PATH`, held equal to it as [`REALTIME_BUS_NAME`] is.
pub const REALTIME_OBJECT: &str = "/org/freedesktop/RealtimeKit1";

/// The words the grant's journal finds a starvation of its canary by -- its
/// warning as it demotes, and each refusal during the time it refuses: the
/// program's own `canary::UNHEARD_WORDS`, held equal to it as
/// [`REALTIME_BUS_NAME`] is.
pub const REALTIME_CANARY_UNHEARD: &str = "the canary went unheard";

/// Where the scan service's socket listens, the one place an app connects
/// to: the program's own `serving::SOCKET`, written here again because the
/// configuration depends on no program of the machine's, and held equal to
/// it by the desktop module's test.
pub const SCAND_SOCKET: &str = "/run/atomos-scand/de.ts13.atomos.Scanner";

/// Where the kit's compiled settings schemas are, with the schema files
/// they are compiled from: a directory of the atomos Desktop's own, named
/// to GLib by `GSETTINGS_SCHEMA_DIR`, so that Debian's
/// `/usr/share/glib-2.0/schemas/gschemas.compiled`, which its packages'
/// triggers compile, stays theirs.
pub const SCHEMAS: &str = "/usr/share/atomos/desktop/schemas";

/// The manual's table of contents, as the build that made this atomos read
/// it: what [`pages`] reads the desktop's pages from, so that the pages a
/// machine is held to carry are the manual's own list, never a second one.
const SUMMARY: &str = include_str!("../../../../manual/src/SUMMARY.md");

/// The heading of the manual's part about the desktop, in [`SUMMARY`].
const PART: &str = "# The atomos Desktop";

/// The desktop session.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Desktop {
    /// The people who sit at the machine: persons' accounts `users`
    /// declares, each once -- one, until the walls between persons stand
    /// (REQ-LOGIN-175). Required: a desktop session is for the people it
    /// names.
    pub users: Vec<Spanned<String>>,

    /// The applications the desktop takes, these alone, each once: `[]` for
    /// the session alone. Not beside `without`; absent, with it absent too,
    /// every application.
    #[serde(default)]
    pub applications: Option<Spanned<Vec<Spanned<Application>>>>,

    /// The applications the desktop leaves out, each once, of every one it
    /// would take: an application atomos adds later comes all the same. Not
    /// beside `applications`.
    #[serde(default)]
    pub without: Option<Spanned<Vec<Spanned<Application>>>>,
}

impl Desktop {
    /// Whether the machine logs `person` in as it starts, with nothing
    /// asked: the one person [`Desktop::opened_at_boot`] names.
    #[must_use]
    pub fn logs_in(&self, person: &str) -> bool {
        self.opened_at_boot()
            .is_some_and(|named| named.value == person)
    }
}

impl Desktop {
    /// The applications the desktop takes, in the table's order: those
    /// `applications` names, or every one but those `without` names, or
    /// every one ([`atomos_programs::applications`]).
    #[must_use]
    pub fn chosen(&self) -> Vec<&'static Program> {
        let named = |list: &Spanned<Vec<Spanned<Application>>>, program: &Program| {
            list.value.iter().any(|named| named.value.0 == program)
        };
        atomos_programs::applications()
            .into_iter()
            .filter(|program| {
                self.applications
                    .as_ref()
                    .is_none_or(|list| named(list, program))
                    && !self
                        .without
                        .as_ref()
                        .is_some_and(|list| named(list, program))
            })
            .collect()
    }

    /// The person whose session opens at boot with nothing asked, where one
    /// does: the block's one person, as every desktop opens until persons
    /// have their ways to sign in at the login screen -- a stopgap with its
    /// last day (ci/temporary-code.tsv, M22.16, Q-712), which
    /// 07-setuppersons turns to the login screen (decisions-r110 R110-1); no
    /// field or setting selects it. The one place that says it -- what the
    /// session's units are laid for, what its claims ask, the login screen's
    /// console and what the finding `session-opens-unasked` names each read
    /// it here, so that they agree by construction.
    #[must_use]
    pub fn opened_at_boot(&self) -> Option<&Spanned<String>> {
        self.users.first()
    }
}

/// An application of the atomos Desktop, as a configuration names it
/// ([`name`]) -- `text_editor`, `files`, `clocks` -- one of those a desktop
/// chooses among ([`atomos_programs::applications`]), read from the one
/// table of programs, so that an application atomos adds is a name the
/// configuration takes with nothing else to change.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Application(pub &'static Program);

/// An application's name is a word of the one list the table of programs
/// holds ([`atomos_programs::APPLICATIONS`]), generated from the
/// manifests: a closed list like every other of the registry (the
/// coordinator, 2026-12-27, ruling on Application's closed list).
impl Shaped for Application {
    const SHAPE: Shape = Shape::Value(Value::Word(&WORDS));
}

/// The words of [`atomos_programs::APPLICATIONS`], each with its help, as
/// the registry writes a closed list: made from the one list when this
/// crate is built, never a second list typed beside it.
const WORDS: [Word; atomos_programs::APPLICATIONS.len()] = {
    const NONE: Word = Word { word: "", help: "" };
    let mut words = [NONE; atomos_programs::APPLICATIONS.len()];
    let mut at = 0;
    while at < words.len() {
        let application = &atomos_programs::APPLICATIONS[at];
        words[at] = Word {
            word: application.word,
            help: application.help,
        };
        at += 1;
    }
    words
};

impl std::fmt::Debug for Application {
    /// By the name a configuration writes, which a refusal shows.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&name(self.0))
    }
}

impl<'de> Deserialize<'de> for Application {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let word = String::deserialize(deserializer)?;
        atomos_programs::APPLICATIONS
            .iter()
            .find(|application| application.word == word)
            .map(|application| Self(application.program))
            .ok_or_else(|| serde::de::Error::custom(unknown(&word)))
    }
}

/// The name a configuration writes `program` by: an application's word of
/// the one list ([`atomos_programs::APPLICATIONS`]) -- `text_editor` for
/// `atomos-text-editor`, as every value of the file is written (rules.md,
/// "Words") --, and a program of the session, which no configuration
/// names, by its one word ([`Program::word`]) written the same way --
/// `system_settings` for `atomos-system-settings`.
#[must_use]
pub fn name(program: &Program) -> String {
    atomos_programs::APPLICATIONS
        .iter()
        .find(|application| application.program == program)
        .map_or_else(
            || program.word().replace('-', "_"),
            |application| application.word.to_owned(),
        )
}

/// What a name of no application is refused with: the nearest names, and
/// every name there is.
fn unknown(word: &str) -> String {
    let words: Vec<&str> = atomos_programs::APPLICATIONS
        .iter()
        .map(|application| application.word)
        .collect();
    let near = atomos_yaml::near::nearest(word, words.iter().copied());
    let meant = if near.is_empty() {
        String::new()
    } else {
        format!(", did you mean {}?", atomos_yaml::near::either(&near))
    };
    format!(
        "`{word}` is no application of the atomos Desktop{meant} -- an application is one of \
         {}; the session's own programs, the Settings among them, come with every desktop and \
         are never named",
        atomos_yaml::near::either(&words)
    )
}

impl Described for Desktop {
    const BLOCK: &'static Block = {
        let (users, applications, without) = match None::<&Self> {
            Some(Self {
                users,
                applications,
                without,
            }) => (Some(users), Some(applications), Some(without)),
            None => (None, None, None),
        };
        &Block {
            name: "Desktop",
            help: "The desktop session.",
            closed: true,
            fields: &[
                Field::of(
                    users,
                    "users",
                    Kind::Fact,
                    Absence::Refused(
                        "the people who sit at the machine, persons `users` declares; nobody is \
                            guessed to, and a session for nobody is refused",
                    ),
                    "The people who sit at the machine: persons' accounts `users` declares, each \
                        once -- one, until the walls between persons stand (REQ-LOGIN-175). \
                        Required: a desktop session is for the people it names.",
                ),
                Field::of(
                    applications,
                    "applications",
                    Kind::Narrowing,
                    Absence::Nothing(
                        "none: every application of the atomos Desktop Utilities, one atomos adds \
                            later too",
                    ),
                    "The applications the desktop takes, these alone, each once: `[]` for the \
                        session alone. Not beside `without`; absent, with it absent too, every \
                        application.",
                ),
                Field::of(
                    without,
                    "without",
                    Kind::Narrowing,
                    Absence::Nothing(
                        "none: every application of the atomos Desktop Utilities, one atomos adds \
                            later too",
                    ),
                    "The applications the desktop leaves out, each once, of every one it would \
                        take: an application atomos adds later comes all the same. Not beside \
                        `applications`.",
                ),
            ],
        }
    };
}

/// The HTML pages of the manual's desktop part, relative to [`MANUAL`],
/// in the order its table of contents lists them: `desktop/index.html`, the
/// overview, then a page each app's Help opens, `desktop/calculator.html`.
///
/// Read from the manual's own table of contents, its part `The atomos
/// Desktop`: a page listed there is a page the build makes (mdBook writes
/// `<page>.md` as `<page>.html`), and a page added there is one every
/// desktop is held to carry, with nothing else to change.
#[must_use]
pub fn pages() -> Vec<String> {
    pages_of(SUMMARY)
}

/// [`pages`], of the table of contents `summary`.
fn pages_of(summary: &str) -> Vec<String> {
    summary
        .lines()
        .skip_while(|line| line.trim() != PART)
        .skip(1)
        .take_while(|line| !line.starts_with('#'))
        .filter_map(|line| {
            let (_, link) = line.trim_start().strip_prefix("- [")?.split_once("](")?;
            let page = link.strip_suffix(')')?.strip_suffix(".md")?;
            Some(format!("{page}.html"))
        })
        .collect()
}

/// Check the block on its own terms: somebody named, each person once;
/// the applications said one way, each once. Whether each person is one
/// `users` declares, and what the block goes with, is coherence; `without`
/// written empty is refused before, as every field written with nothing in
/// it is (`[]` says nothing `without` absent does not).
///
/// # Errors
///
/// [`Error::Invalid`] at a block that names nobody, at an account or an
/// application named twice, or at `without` beside `applications`.
pub(super) fn validate(path: &str, desktop: &Spanned<Desktop>) -> Result<(), Error> {
    if desktop.value.users.is_empty() {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: super::at(desktop),
            field: "desktop.users".to_owned(),
            problem: "a desktop session for nobody".to_owned(),
            expected: "the persons' accounts that sit at the machine: users: [ada]".to_owned(),
            found: "[]".to_owned(),
            remedy: "name the people the machine's screen is for, each a person `users` \
                     declares; a machine whose screen is for nobody writes no `desktop`"
                .to_owned(),
        }
        .at());
    }
    super::once(path, &desktop.value.users, "desktop.users", "account")?;
    if let Some(applications) = &desktop.value.applications {
        super::once(
            path,
            &applications.value,
            "desktop.applications",
            "application",
        )?;
    }
    let Some(without) = &desktop.value.without else {
        return Ok(());
    };
    if desktop.value.applications.is_some() {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: super::at(without),
            field: "desktop.without".to_owned(),
            problem: "the applications chosen twice, by the ones taken and by the ones left out"
                .to_owned(),
            expected: "`applications` or `without`, or neither for every application".to_owned(),
            found: "both".to_owned(),
            remedy: "write `applications` for these alone, or `without` for every application \
                     but these, an application atomos adds later among them: one of them"
                .to_owned(),
        }
        .at());
    }
    super::once(path, &without.value, "desktop.without", "application")
}

#[cfg(test)]
mod tests {
    use super::{pages_of, places_unit, places_unit_person, scans};

    #[test]
    fn the_pages_are_the_desktop_part_of_the_table_of_contents_and_nothing_else() {
        let summary = "# Summary\n\n- [Introduction](index.md)\n\n# The atomos Desktop\n\n\
                       - [The atomos Desktop](desktop/index.md)\n  - [Calculator](desktop/\
                       calculator.md)\n  - [Draft]()\n\n# Reference\n\n- [Commands](reference/\
                       commands.md)\n";
        assert_eq!(
            pages_of(summary),
            ["desktop/index.html", "desktop/calculator.html"]
        );
        // A table of contents without the part names no page.
        assert_eq!(
            pages_of("# Summary\n\n- [Introduction](index.md)\n"),
            Vec::<String>::new()
        );
    }

    /// Requirement: the scan service runs on a machine that declares a
    /// desktop session, where the Desktop root takes it, and on no other
    /// -- and on none while it is not carried, until its reach is held to
    /// the scanners a browse found (decision 0224, roadmap M22.130, the
    /// coordinator, 2026-12-24). Technique: equivalence partitioning, a
    /// desktop machine and one without a desktop. Oracle: the table of
    /// programs, whose Desktop root takes a program only once it is
    /// carried.
    #[test]
    fn the_scan_service_runs_where_a_desktop_takes_it_and_only_once_it_is_carried() {
        let config = |source: &str| {
            crate::recommended::on("domain: home.arpa\n", source).expect("the case reads")
        };
        let desktop = config(
            "target: vm\nusers:\n  - name: ada\n    service: false\n    shell: /bin/bash\n\
             desktop:\n  users: [ada]\n",
        );
        let taken = atomos_programs::desktop().contains(&&atomos_programs::SCAND);
        assert_eq!(taken, atomos_programs::SCAND.carried());
        assert_eq!(scans(&desktop), taken);
        // Not carried until block 02-scanaddress holds its reach.
        assert!(!scans(&desktop));
        assert!(!scans(&config("target: vm\n")));
    }

    #[test]
    fn a_places_unit_s_person_is_read_back_where_its_name_holds_it() {
        // Technique: round trip, with a person whose name the unit's own
        // words hold, and the names around it. Oracle: `places_unit`.
        for person in ["ada", "session", "places", "e"] {
            let unit = places_unit(person);
            let at = places_unit_person(&unit).expect(person);
            assert_eq!(&unit[at], person);
        }
        for other in [
            "atomos-session-places-.service",
            "atomos-session-places-ada",
            "atomos-session-ada.service",
            "sshd.service",
        ] {
            assert_eq!(places_unit_person(other), None, "{other}");
        }
    }

    /// Requirement: the compositor's watchdog is written as the unit's
    /// `WatchdogSec=` reads it and as systemd says it when it ends the
    /// compositor, in whole seconds (roadmap M22.634). Technique: example.
    /// Oracle: `systemd.time(7)`'s span, `Watchdog timeout (limit 10s)!`.
    #[test]
    fn the_compositor_s_watchdog_is_written_in_whole_seconds() {
        assert_eq!(super::compositor_watchdog_span(), "10s");
    }
}
