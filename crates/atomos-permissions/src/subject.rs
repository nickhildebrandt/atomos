// SPDX-License-Identifier: Apache-2.0

//! Who asks for a resource: a [`Subject`], told by the permission service
//! from what the kernel and the image say of the asking process, never from
//! the process's own word (decision 0274, point 3).
//!
//! - An **app** by its sandbox: the unit it runs in below the apps' slice,
//!   as `atomos_peer::unit` reads an app's unit (decision 0227) -- the one
//!   reader of that name, which this crate never spells. Its id is a D-Bus
//!   name, as the freedesktop specifications make an application's id. An
//!   app told by a unit the image did not install -- a transient one, or
//!   one read from a file the person wrote, as
//!   `atomos_systemd_client::unit::Unit::installed` judges -- is asked "only this
//!   time" alone ([`Subject::app`]): any process of the person's may make
//!   a unit of an app's name.
//! - A **service** of the image by its system unit: installed under
//!   `/usr`, not transient (rulebook R22.35, whole). Only the project grants
//!   it anything.
//! - A **unit** of the person's own service manager that is no app's: one
//!   of the image's user units, or one the person started (`systemd-run
//!   --user`, the manager reading units from the image alone, R22.51). Its
//!   group is the person's to join, so it is granted by the person's consent
//!   alone (R22.35 as decision 0274 annotates it).
//! - A **transient** unit of the person's: one the manager made at a call
//!   (`systemd-run --user`, `StartTransientUnit`), as its `Transient`
//!   property says -- never as its name looks. Any later call may make one
//!   of the same name doing anything else, so it is never remembered
//!   ([`Subject::remembered`]), held "only this time" alone.
//! - A **session** of logind's that is no app's and no unit's: an SSH or
//!   a console login, a greeter -- a process in the session's scope
//!   (`session-<id>.scope`, as `atomos_peer::unit::Group::session` reads
//!   it), by the session's ID. The scope is not delegated, but the session
//!   is the person: granted by the person's consent alone, and never
//!   remembered -- logind gives the ID again at the next boot, to whatever
//!   logs in then.
//! - A **terminal**: a command the person runs in a Console tab, by the
//!   tab -- the 128 random bits its shell's unit is named by
//!   (`atomos_peer::unit::TERMINAL_PREFIX`). Which process of the tab asks
//!   is the kernel's word (its session and foreground process group, the
//!   presence's third clause, `atomos_access::presence`), never the
//!   executable's path, which any process of the person's may run. Granted
//!   by the person's consent alone, and never remembered: the tab's bits
//!   name nothing once it is closed (permissionseverywhere sections 3 and
//!   12; decision 0274, section 3 as amended 2026-12-28).
//!
//! A subject is written `<kind>:<name>`: `app:org.gnome.Maps`,
//! `service:atomos-forecasts.service`, `unit:backup.service`,
//! `transient:run-u7.service`, `session:c4`,
//! `terminal:0123456789abcdef0123456789abcdef`. A name that is not one of
//! its kind is no subject: a subject is made only through [`Subject::new`],
//! [`Subject::app`], [`Subject::unit`], [`Subject::terminal`] or read,
//! never otherwise, so that none written breaks the line it is written in.
//! A subject read is remembered by its kind alone; one told from a unit the
//! image did not install is never written ([`crate::table`]).

use std::fmt;
use std::str::FromStr;

use atomos_peer::unit;
use atomos_systemd_client::unit::Unit;

/// Bytes of a unit's name at most, as of every systemd unit name
/// (systemd.unit(5)); an app's id is bounded by its units' names, as
/// `atomos_app_id::AppId` bounds it.
pub const NAME: usize = 255;

/// Bytes of a session's ID at most: its scope's name,
/// `session-<id>.scope`, is a unit's, [`NAME`] bytes at most.
pub const SESSION: usize = NAME - "session-.scope".len();

/// The kind of a subject.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Kind {
    /// A confined app, by its id.
    App,
    /// A system unit of the image, by its name.
    Service,
    /// A unit of the person's own service manager, by its name.
    Unit,
    /// A unit the person's own service manager made at a call, by its
    /// name: never remembered.
    Transient,
    /// A logind session's scope -- an SSH or a console login, a greeter --,
    /// by the session's ID: never remembered.
    Session,
    /// A command in a Console tab, by the tab's ID: never remembered.
    Terminal,
}

/// Who asks: a kind and a name of that kind, and whether what told it
/// names it again ([`Subject::remembered`]). An app told by a transient
/// scope of its name is another subject than the app as the image
/// installed it: nothing given to the one reaches the other. What is held
/// by the name alone -- a containment, the history -- holds it by
/// [`Subject::as_named`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Subject {
    kind: Kind,
    name: String,
    remembered: bool,
}

/// A subject that cannot be.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// No `<kind>:` before the name, or a kind of none of them.
    #[error(
        "{0:?} names no subject: app:, service:, unit:, transient:, session: or terminal: and a \
         name"
    )]
    Kind(String),
    /// An app's id that is no D-Bus name.
    #[error(
        "{0:?} is no app's id: two or more elements of letters, digits, `_` and `-`, joined by \
         dots, none beginning with a digit, and every name of its unit 255 bytes at most"
    )]
    App(String),
    /// A unit's name that is no service's.
    #[error(
        "{0:?} is no service unit's name: letters, digits and `:_.@-\\`, ending in `.service`, \
         255 bytes at most"
    )]
    Unit(String),
    /// A unit an app is told by that `atomos_peer::unit` reads as no app's
    /// (decision 0227).
    #[error("{0:?} is named as no app's unit by systemd's convention")]
    NoAppUnit(String),
    /// A unit of the person's that `atomos_peer::unit` reads as an app's
    /// or a terminal's shell's (decision 0227): an app is told by its
    /// sandbox and a terminal's command by its tab, never as a unit.
    #[error("{0:?} is named as an app's or a terminal's unit, never as a unit of the person's")]
    AppUnit(String),
    /// A session's ID that is none of logind's.
    #[error("{0:?} is no session's ID: letters and digits, {most} bytes at most", most = SESSION)]
    Session(String),
    /// A tab's ID that is not the 128 bits its shell's unit is named by.
    #[error("{0:?} is no tab's ID: 32 lowercase hexadecimal digits")]
    Terminal(String),
    /// A unit a terminal is told by that is no terminal's shell's.
    #[error("{0:?} is no unit of a shell a terminal started")]
    NoTerminalUnit(String),
}

impl Kind {
    /// Every kind, in the order subjects sort.
    pub const ALL: [Self; 6] = [
        Self::App,
        Self::Service,
        Self::Unit,
        Self::Transient,
        Self::Session,
        Self::Terminal,
    ];

    /// The word it is written with, before the name.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Service => "service",
            Self::Unit => "unit",
            Self::Transient => "transient",
            Self::Session => "session",
            Self::Terminal => "terminal",
        }
    }

    /// Whether a subject of the kind is named by what names it again, all
    /// else being as the image installed it: never a unit made at a call,
    /// whose name the next call may give another, a session, whose ID
    /// logind gives again after a boot, nor a terminal's tab, whose ID
    /// names nothing once it is closed.
    #[must_use]
    pub fn lasting(self) -> bool {
        !matches!(self, Self::Transient | Self::Session | Self::Terminal)
    }
}

impl Subject {
    /// The subject of kind `kind` named `name`.
    ///
    /// # Errors
    ///
    /// [`Error`] for a name that is not one of its kind: an app's id that
    /// is no D-Bus name, a unit's that is no service unit's or is an app's,
    /// a session's ID that is none of logind's, a tab's that is not its
    /// 128 bits.
    pub fn new(kind: Kind, name: &str) -> Result<Self, Error> {
        let refusal: Option<fn(String) -> Error> = match kind {
            Kind::App if name.parse::<atomos_app_id::AppId>().is_err() => Some(Error::App),
            Kind::Unit | Kind::Transient if is_an_app_s(name) => Some(Error::AppUnit),
            Kind::Service | Kind::Unit | Kind::Transient if !is_service(name) => Some(Error::Unit),
            Kind::Session if !is_session(name) => Some(Error::Session),
            Kind::Terminal if !is_tab(name) => Some(Error::Terminal),
            _ => None,
        };
        match refusal {
            Some(refused) => Err(refused(name.to_owned())),
            None => Ok(Self {
                kind,
                name: name.to_owned(),
                remembered: kind.lasting(),
            }),
        }
    }

    /// The unit of the person's own service manager named `name`, made at
    /// a call where its `Transient` property says so (`org.freedesktop.
    /// systemd1.Unit`, systemd.unit(5)): a transient unit, else a unit.
    ///
    /// # Errors
    ///
    /// [`Error::Unit`] or [`Error::AppUnit`] as [`Subject::new`] says.
    pub fn unit(name: &str, transient: bool) -> Result<Self, Error> {
        let kind = if transient {
            Kind::Transient
        } else {
            Kind::Unit
        };
        Self::new(kind, name)
    }

    /// The app whose unit is `unit`, as the app's own manager describes it:
    /// the app `atomos_peer::unit` reads the unit's name as (systemd's
    /// convention, decision 0227), remembered only where the unit is as
    /// the image installed it -- not transient, its file and every drop-in
    /// under `/usr` ([`Unit::installed`], the one judgement of that,
    /// R22.35). A transient unit named as the app -- `systemd-run --user
    /// --scope --slice=app.slice --unit=app-org.example.Maps-1` -- or one
    /// read from a file the person wrote is the app all the same, asked
    /// "only this time": what the person granted the app for good is not
    /// its (decision 0274).
    ///
    /// # Errors
    ///
    /// [`Error::NoAppUnit`] for a unit named as no app's, and
    /// [`Error::App`] for one named as an app whose id is no D-Bus name.
    pub fn app(unit: &Unit) -> Result<Self, Error> {
        let id =
            atomos_app_id::app_named(&unit.id).ok_or_else(|| Error::NoAppUnit(unit.id.clone()))?;
        let app = Self::new(Kind::App, &id)?;
        Ok(Self {
            remembered: unit.installed(),
            ..app
        })
    }

    /// The terminal whose shell's unit is `unit`: the tab its 128 bits
    /// name, read as `atomos_peer::unit` names a terminal's shell's unit
    /// ([`unit::terminal_tab`], the one reader of that name).
    ///
    /// # Errors
    ///
    /// [`Error::NoTerminalUnit`] for a unit that is no terminal's shell's.
    pub fn terminal(unit: &str) -> Result<Self, Error> {
        match unit::terminal_tab(unit) {
            Some(tab) => Self::new(Kind::Terminal, tab),
            None => Err(Error::NoTerminalUnit(unit.to_owned())),
        }
    }

    /// Its kind.
    #[must_use]
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// Its name: the app's id, the unit's name, the session's or the
    /// tab's ID.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether only the person's consent grants it anything: a unit of the
    /// person's, transient or not, a session of the person's, a command in
    /// the person's terminal. None is told by anything the person's own
    /// processes cannot change, so nothing the project grants by identity
    /// reaches it.
    #[must_use]
    pub fn consent_only(&self) -> bool {
        matches!(
            self.kind,
            Kind::Unit | Kind::Transient | Kind::Session | Kind::Terminal
        )
    }

    /// Whether the person may be asked for it: a service of the image has
    /// no person to ask, and has what the project grants it or nothing.
    #[must_use]
    pub fn asks_the_person(&self) -> bool {
        self.kind != Kind::Service
    }

    /// Whether an answer for it may be kept beyond its instance: not for a
    /// transient unit, whose name the next call may give another, a
    /// session or a terminal's tab, which nothing names again ([`Kind::lasting`]),
    /// nor for an app told by a unit the image did not install
    /// ([`Subject::app`]) -- each is asked "only this time" alone, and no
    /// answer kept for good reaches it.
    #[must_use]
    pub fn remembered(&self) -> bool {
        self.remembered
    }

    /// The subject as its text names it -- its kind and name, remembered
    /// as its kind is --: what the history writes and reads back, whatever
    /// told the subject.
    #[must_use]
    pub fn as_named(&self) -> Self {
        Self {
            remembered: self.kind.lasting(),
            ..self.clone()
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

impl fmt::Display for Subject {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}:{}", self.kind, self.name)
    }
}

impl FromStr for Subject {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        let (word, name) = text
            .split_once(':')
            .ok_or_else(|| Error::Kind(text.to_owned()))?;
        let kind = Kind::ALL
            .into_iter()
            .find(|kind| kind.word() == word)
            .ok_or_else(|| Error::Kind(text.to_owned()))?;
        Self::new(kind, name)
    }
}

/// Whether `name` is a service unit's name: systemd's characters of a unit
/// name -- ASCII letters, digits and `:_.@-\` -- something before
/// `.service`, and [`NAME`] bytes at most (systemd.unit(5)).
fn is_service(name: &str) -> bool {
    name.len() <= NAME
        && name
            .strip_suffix(".service")
            .is_some_and(|stem| !stem.is_empty())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b":_.@-\\".contains(&byte))
}

/// Whether `name` is a unit `atomos_peer::unit` reads as an app's
/// ([`atomos_app_id::app_named`], systemd's convention: the image's own unit of an
/// app, an instance or a scope of one) or as a terminal's shell's
/// ([`unit::is_terminal`]). The reader's own grammar, never a second.
fn is_an_app_s(name: &str) -> bool {
    unit::is_terminal(name) || atomos_app_id::app_named(name).is_some()
}

/// Whether `name` is a session's ID as logind gives one: ASCII letters and
/// digits, one at least (systemd's `session_id_valid()`), and [`SESSION`]
/// bytes at most, so that its scope's name is a unit's.
fn is_session(name: &str) -> bool {
    (1..=SESSION).contains(&name.len()) && name.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

/// Whether `name` is a tab's ID: what names its shell's unit, as
/// `atomos_peer::unit` reads that name ([`unit::is_terminal`]) -- the
/// reader's own grammar, never a second.
fn is_tab(name: &str) -> bool {
    unit::is_terminal(&format!("{}{name}.service", unit::TERMINAL_PREFIX))
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use atomos_peer::unit;
    use atomos_systemd_client::unit::{ActiveState, LoadState, Unit};

    use super::{Error, Kind, SESSION, Subject};

    /// A tab's ID, as its shell's unit is named.
    const TAB: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn each_kind_reads_back_from_its_text() {
        let terminal = format!("terminal:{TAB}");
        for (text, kind) in [
            ("app:org.gnome.Maps", Kind::App),
            ("service:atomos-forecasts.service", Kind::Service),
            ("unit:backup@daily.service", Kind::Unit),
            ("transient:run-u7.service", Kind::Transient),
            ("session:c4", Kind::Session),
            (terminal.as_str(), Kind::Terminal),
        ] {
            let subject = Subject::from_str(text).unwrap();
            assert_eq!(subject.to_string(), text);
            assert_eq!(subject.kind(), kind);
            assert_eq!(
                Some(subject.name()),
                text.split_once(':').map(|(_, name)| name)
            );
        }
    }

    /// Verifies: R22.35. Technique: partition over texts of no kind.
    /// Oracle: the kinds' words (decision 0274, section 3 as amended
    /// 2026-12-28).
    #[test]
    fn a_text_without_a_known_kind_names_no_subject() {
        for text in ["org.gnome.Maps", "flatpak:org.gnome.Maps", ":x"] {
            assert_eq!(Subject::from_str(text), Err(Error::Kind(text.to_owned())));
        }
        assert!(
            Error::Kind("x".to_owned())
                .to_string()
                .ends_with("app:, service:, unit:, transient:, session: or terminal: and a name")
        );
    }

    #[test]
    fn a_subject_is_made_only_with_a_name_of_its_kind() {
        assert_eq!(
            Subject::new(Kind::Session, "c1 camera allowed\nsession:c2"),
            Err(Error::Session("c1 camera allowed\nsession:c2".to_owned()))
        );
        assert_eq!(
            Subject::new(Kind::App, "x"),
            Err(Error::App("x".to_owned()))
        );
        assert!(Subject::new(Kind::Service, "a.service").is_ok());
    }

    /// Verifies: R22.35. Technique: partition. Oracle: specification --
    /// decision 0239: an app's id is a D-Bus well-known name, as
    /// `atomos_app_id::AppId`, the one grammar of an app's ID, takes
    /// it.
    #[test]
    fn an_app_s_id_is_a_d_bus_name() {
        // Every name of its unit, up to `app-<id>@4294967295.service`, 255
        // bytes at most.
        let longest = format!("a.{}", "b".repeat(255 - 23 - 2));
        for good in [
            "org.gnome.Maps",
            "a.b",
            "org.example.App_2",
            "de.ts13.my-app",
            longest.as_str(),
        ] {
            assert!(Subject::new(Kind::App, good).is_ok(), "{good}");
        }
        let longer = format!("{longest}c");
        for bad in [
            "maps",
            "org..Maps",
            "org.gnome.",
            ".org.gnome",
            "org.3d.Viewer",
            "org.gnome.Maps ",
            "org.gnome/Maps",
            "org.gn\u{f6}me.Maps",
            longer.as_str(),
        ] {
            assert_eq!(
                Subject::new(Kind::App, bad),
                Err(Error::App(bad.to_owned())),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_unit_is_named_as_a_service() {
        assert_eq!(
            Subject::from_str("service:sshd.socket"),
            Err(Error::Unit("sshd.socket".to_owned()))
        );
        assert_eq!(
            Subject::from_str("unit:.service"),
            Err(Error::Unit(".service".to_owned()))
        );
        assert_eq!(
            Subject::from_str("unit:my unit.service"),
            Err(Error::Unit("my unit.service".to_owned()))
        );
        let longest = format!("{}.service", "u".repeat(247));
        assert!(Subject::from_str(&format!("unit:{longest}")).is_ok());
        assert!(Subject::from_str(&format!("unit:u{longest}")).is_err());
    }

    /// Verifies: R22.35. Technique: partition. Oracle: specification --
    /// decision 0274, point 3: an app is told by its sandbox, never as a
    /// unit of the person's; every form systemd's convention names an app's
    /// unit by (`docs/DESKTOP_ENVIRONMENTS.md`, v263) -- the image's own unit,
    /// an escaped `-`, an instance, a launcher's instance, a scope -- and a
    /// terminal's shell are refused as a unit and as a transient unit.
    #[test]
    fn a_unit_named_as_an_app_s_is_never_a_unit_of_the_person_s() {
        for name in [
            atomos_app_id::app_unit("org.gnome.Maps"),
            atomos_app_id::app_unit("org.gnome.Sound-Recorder"),
            "app-org.gnome.Maps@1.service".to_owned(),
            "app-atomos-org.gnome.Maps@1.service".to_owned(),
            "app-gnome-org.gnome.Maps.service".to_owned(),
            "app-backup.service".to_owned(),
            format!("{}{TAB}.service", unit::TERMINAL_PREFIX),
        ] {
            for kind in [Kind::Unit, Kind::Transient] {
                assert_eq!(
                    Subject::new(kind, &name),
                    Err(Error::AppUnit(name.clone())),
                    "{kind}:{name}"
                );
            }
        }
    }

    /// Requirement: a unit of the person's own is a subject by its name.
    /// Technique: names outside every app unit form, one of them
    /// beginning as systemd's made-up names do. Oracle: systemd.unit(5)'s
    /// unit names.
    #[test]
    fn a_unit_named_as_no_app_s_is_a_unit_of_the_person_s() {
        for name in [
            "backup@daily.service",
            "run-u7.service",
            "application.service",
        ] {
            assert!(Subject::new(Kind::Unit, name).is_ok(), "{name}");
            assert!(Subject::new(Kind::Transient, name).is_ok(), "{name}");
        }
    }

    /// Verifies: R22.35. Technique: boundary values of the ID's length, and partition over its
    /// characters. Oracle: systemd's `session_id_valid()` -- letters and digits -- and its scope's
    /// name, a unit's of 255 bytes at most.
    ///
    /// A session is told by the ID logind gives it, and by no other name (permissionseverywhere
    /// section 3, weak spot 2).
    #[test]
    fn a_session_is_named_by_logind_s_id() {
        let longest = "s".repeat(SESSION);
        assert_eq!(
            format!("session-{longest}.scope").len(),
            super::NAME,
            "the longest ID's scope is a unit's longest name"
        );
        for good in ["1", "c4", "C42", longest.as_str()] {
            let session = Subject::new(Kind::Session, good).unwrap();
            assert_eq!(session.name(), good);
        }
        let longer = format!("{longest}s");
        for bad in [
            "",
            "c-4",
            "c_4",
            "c4.scope",
            "c 4",
            "c\u{e9}",
            longer.as_str(),
        ] {
            assert_eq!(
                Subject::new(Kind::Session, bad),
                Err(Error::Session(bad.to_owned())),
                "{bad}"
            );
        }
        assert_eq!(
            Error::Session("c-4".to_owned()).to_string(),
            "\"c-4\" is no session's ID: letters and digits, 241 bytes at most"
        );
    }

    /// Verifies: R22.35. Technique: the shell's unit and each way a unit is not one, partitioned.
    /// Oracle: `atomos_peer::unit::is_terminal`, the one reader of the name.
    ///
    /// A command in a terminal is told by its tab, as its shell's unit names it, and by no path
    /// (decision 0274, section 3 as amended 2026-12-28; permissionseverywhere section 12).
    #[test]
    fn a_terminal_is_told_by_its_shell_s_unit_and_named_by_its_tab() {
        let shell = format!("{}{TAB}.service", unit::TERMINAL_PREFIX);
        let terminal = Subject::terminal(&shell).unwrap();
        assert_eq!(terminal.kind(), Kind::Terminal);
        assert_eq!(terminal.to_string(), format!("terminal:{TAB}"));
        assert_eq!(Subject::from_str(&terminal.to_string()), Ok(terminal));
        let upper = TAB.to_uppercase();
        for unit in [
            format!("{}{upper}.service", unit::TERMINAL_PREFIX),
            format!("{}{TAB}0.service", unit::TERMINAL_PREFIX),
            format!("{}{TAB}.scope", unit::TERMINAL_PREFIX),
            format!("app-atomos-console-{TAB}.service"),
            "app-org.gnome.Console.service".to_owned(),
        ] {
            assert_eq!(
                Subject::terminal(&unit),
                Err(Error::NoTerminalUnit(unit.clone())),
                "{unit}"
            );
        }
        for bad in [upper.as_str(), &TAB[1..], "/usr/bin/ffmpeg", ""] {
            assert_eq!(
                Subject::new(Kind::Terminal, bad),
                Err(Error::Terminal(bad.to_owned())),
                "{bad}"
            );
        }
        assert_eq!(
            Error::NoTerminalUnit("u.service".to_owned()).to_string(),
            "\"u.service\" is no unit of a shell a terminal started"
        );
        assert!(
            Error::Terminal("x".to_owned())
                .to_string()
                .contains("32 lowercase hexadecimal digits")
        );
    }

    /// A subject of each kind, in [`Kind::ALL`]'s order.
    fn one_of_each() -> Vec<Subject> {
        [
            "app:org.gnome.Maps".to_owned(),
            "service:a.service".to_owned(),
            "unit:a.service".to_owned(),
            "transient:a.service".to_owned(),
            "session:c1".to_owned(),
            format!("terminal:{TAB}"),
        ]
        .into_iter()
        .map(|text| Subject::from_str(&text).unwrap())
        .collect()
    }

    #[test]
    fn only_the_person_s_units_sessions_and_terminals_are_granted_by_consent_alone() {
        let consent: Vec<bool> = one_of_each().iter().map(Subject::consent_only).collect();
        assert_eq!(consent, [false, false, true, true, true, true]);
    }

    #[test]
    fn a_service_alone_is_never_asked_for() {
        let asked: Vec<bool> = one_of_each().iter().map(Subject::asks_the_person).collect();
        assert_eq!(asked, [true, false, true, true, true, true]);
        let kinds: Vec<Kind> = one_of_each().iter().map(Subject::kind).collect();
        assert_eq!(kinds, Kind::ALL);
    }

    /// Verifies: REQ-PERM-284. Technique: every kind. Oracle: the kinds' identities.
    ///
    /// No answer is kept for good for what nothing names again -- a unit made at a call, a session,
    /// a terminal's tab -- so that no remembered "allow" can reach one (permissionseverywhere
    /// section 3, weak spot 7; decision 0274, section 3 as amended 2026-12-28).
    #[test]
    fn a_unit_made_at_a_call_a_session_and_a_terminal_are_never_remembered() {
        let remembered: Vec<bool> = one_of_each().iter().map(Subject::remembered).collect();
        assert_eq!(remembered, [true, true, true, false, false, false]);
        let lasting: Vec<bool> = Kind::ALL.into_iter().map(Kind::lasting).collect();
        assert_eq!(lasting, remembered);
    }

    /// Verifies: R22.35. Technique: partition. Oracle: specification --
    /// decision 0274: an app is told by the unit its manager describes,
    /// read as the app's by `atomos_peer::unit`, and remembered only where
    /// `atomos_systemd_client::unit::Unit::installed` judges the unit the
    /// image's.
    #[test]
    fn an_app_told_by_a_unit_the_image_did_not_install_is_never_remembered() {
        let described = |id: &str, transient: bool, fragment: &str| Unit {
            id: id.to_owned(),
            load_state: LoadState::Loaded,
            active_state: ActiveState::Active,
            sub_state: "running".to_owned(),
            transient,
            fragment: fragment.to_owned(),
            drop_ins: Vec::new(),
        };
        let own = described(
            "app-org.example.Maps.service",
            false,
            "/usr/lib/systemd/user/app-org.example.Maps.service",
        );
        let app = Subject::app(&own).unwrap();
        assert_eq!(app, Subject::from_str("app:org.example.Maps").unwrap());
        assert!(app.remembered());
        for told in [
            described("app-org.example.Maps-1.scope", true, ""),
            described(
                "app-org.example.Maps@2.service",
                false,
                "/home/a/.config/systemd/user/app-org.example.Maps@.service",
            ),
            Unit {
                drop_ins: vec!["/run/user/1000/systemd/user.control/x.conf".to_owned()],
                ..own.clone()
            },
        ] {
            let app = Subject::app(&told).unwrap();
            assert_eq!(app.kind(), Kind::App, "{told:?}");
            assert_eq!(app.name(), "org.example.Maps", "{told:?}");
            assert!(!app.remembered(), "{told:?}");
            let installed = Subject::from_str("app:org.example.Maps").unwrap();
            assert_ne!(app, installed);
            assert_eq!(app.as_named(), installed);
        }
        assert_eq!(
            Subject::app(&described("run-u7.scope", true, "")),
            Err(Error::NoAppUnit("run-u7.scope".to_owned()))
        );
        assert_eq!(
            Subject::app(&described("app-chromium-12.scope", true, "")),
            Err(Error::App("chromium".to_owned()))
        );
        assert_eq!(
            Error::NoAppUnit("run-u7.scope".to_owned()).to_string(),
            "\"run-u7.scope\" is named as no app's unit by systemd's convention"
        );
    }

    /// Requirement: a transient unit is never remembered, told by the
    /// manager's `Transient` property and never by its name (archreview
    /// r11, R11-2). Technique: the property's two values, crossed with a
    /// name systemd makes up and a name a person gives. Oracle:
    /// systemd.unit(5)'s `Transient`, which no name implies.
    #[test]
    fn a_transient_unit_is_never_remembered_whatever_its_name() {
        for name in ["run-u42.service", "backup.service"] {
            let transient = Subject::unit(name, true).unwrap();
            assert_eq!(transient.kind(), Kind::Transient);
            assert!(!transient.remembered());
            let installed = Subject::unit(name, false).unwrap();
            assert_eq!(installed.kind(), Kind::Unit);
            assert!(installed.remembered());
        }
        let remembered = |text: &str| Subject::from_str(text).unwrap().remembered();
        assert!(remembered("service:run-thing.service"));
        assert!(!remembered("transient:run-r0123abcd.service"));
    }

    #[test]
    fn an_error_says_what_a_name_must_be() {
        assert!(
            Error::App("x".to_owned())
                .to_string()
                .contains("two or more elements")
        );
        assert!(
            Error::AppUnit("x".to_owned())
                .to_string()
                .contains("never as a unit of the person's")
        );
        assert_eq!(Kind::Unit.to_string(), "unit");
    }
}
