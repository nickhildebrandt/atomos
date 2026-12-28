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
//! - A **program** the person runs outside a unit of their own -- from a
//!   terminal -- by the path of its executable as the kernel names it,
//!   whatever bytes it holds. Consent alone, as a unit.
//! - An **unlinked** program, whose executable is no file's any more -- one
//!   deleted since it started, or a `memfd` (the kernel names either
//!   `<path> (deleted)`): what it is cannot be named again, so it is asked
//!   each time and never remembered, held "only this time" alone.
//!
//! A subject is written `<kind>:<name>`: `app:org.gnome.Maps`,
//! `service:atomos-forecasts.service`, `unit:backup.service`,
//! `transient:run-u7.service`, `program:/usr/bin/ffmpeg`. A path is written
//! in systemd's escaped form ([`escaped`]): every byte that is not
//! printable ASCII, the space and the backslash as `\xNN`. A localised
//! directory's name in UTF-8 is written `T\xc3\xa9l\xc3\xa9chargements`, so
//! any path the kernel names is a subject. A name that is not one of its
//! kind is no subject: a subject is made only through [`Subject::new`],
//! [`Subject::app`], [`Subject::unit`], [`Subject::executable`] or read,
//! never otherwise, so that none written breaks the line it is written in.
//! A subject read is remembered by its kind alone; one told from a unit the
//! image did not install is never written ([`crate::table`]).

use std::fmt;
use std::str::FromStr;

use atomos_peer::unit;
use atomos_systemd_client::unit::Unit;

/// Bytes of a unit's name at most, as of every systemd unit name
/// (systemd.unit(5)); an app's id is bounded by its units' names, as
/// `atomos_peer::unit::AppId` bounds it.
pub const NAME: usize = 255;

/// Bytes of a program's path at most, before it is escaped.
pub const PATH: usize = 1024;

/// What the kernel ends the path of an executable that is no file's any
/// more with (`proc_pid_exe(5)`).
const DELETED: &[u8] = b" (deleted)";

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
    /// A program the person runs outside a unit of their own, by its
    /// executable's path.
    Program,
    /// A program whose executable is no file's any more, by what the
    /// kernel names it: never remembered.
    Unlinked,
}

/// Who asks: a kind and a name of that kind, and whether what told it
/// names it again ([`Subject::remembered`]).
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
        "{0:?} names no subject: app:, service:, unit:, transient:, program: or unlinked: and a \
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
    /// sandbox and a terminal's program by its path, never as a unit.
    #[error("{0:?} is named as an app's or a terminal's unit, never as a unit of the person's")]
    AppUnit(String),
    /// A program's path that is not absolute and plain, or not written in
    /// its one escaped form.
    #[error(
        "{0:?} is no program's path: absolute, without `.`, `..` or empty parts, 1024 bytes at \
         most, every byte that is not printable ASCII, the space and the backslash written as \
         `\\xNN`, and no other"
    )]
    Program(String),
    /// An unlinked program's name that is not a path the kernel ends in
    /// ` (deleted)`, written in its one escaped form.
    #[error(
        "{0:?} is no unlinked program's name: a path ending in ` (deleted)`, escaped as a \
         program's path is"
    )]
    Unlinked(String),
}

impl Kind {
    /// Every kind, in the order subjects sort.
    pub const ALL: [Self; 6] = [
        Self::App,
        Self::Service,
        Self::Unit,
        Self::Transient,
        Self::Program,
        Self::Unlinked,
    ];

    /// The word it is written with, before the name.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::App => "app",
            Self::Service => "service",
            Self::Unit => "unit",
            Self::Transient => "transient",
            Self::Program => "program",
            Self::Unlinked => "unlinked",
        }
    }
}

impl Subject {
    /// The subject of kind `kind` named `name`.
    ///
    /// # Errors
    ///
    /// [`Error`] for a name that is not one of its kind: an app's id that
    /// is no D-Bus name, a unit's that is no service unit's or is an app's,
    /// a program's path that is not absolute and plain or not written in
    /// its one escaped form.
    pub fn new(kind: Kind, name: &str) -> Result<Self, Error> {
        let refusal: Option<fn(String) -> Error> = match kind {
            Kind::App if name.parse::<unit::AppId>().is_err() => Some(Error::App),
            Kind::Unit | Kind::Transient if is_an_app_s(name) => Some(Error::AppUnit),
            Kind::Service | Kind::Unit | Kind::Transient if !is_service(name) => Some(Error::Unit),
            Kind::Program if !is_program(name) => Some(Error::Program),
            Kind::Unlinked if !is_unlinked(name) => Some(Error::Unlinked),
            _ => None,
        };
        match refusal {
            Some(refused) => Err(refused(name.to_owned())),
            None => Ok(Self {
                kind,
                name: name.to_owned(),
                remembered: !matches!(kind, Kind::Transient | Kind::Unlinked),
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
        let id = unit::app_named(&unit.id).ok_or_else(|| Error::NoAppUnit(unit.id.clone()))?;
        let app = Self::new(Kind::App, &id)?;
        Ok(Self {
            remembered: unit.installed(),
            ..app
        })
    }

    /// The program whose executable the kernel names `path`
    /// (`/proc/<pid>/exe`): an unlinked program where the path ends in
    /// ` (deleted)`, else a program, its path escaped ([`escaped`]).
    ///
    /// # Errors
    ///
    /// [`Error::Program`] or [`Error::Unlinked`] for a path that is not
    /// absolute and plain.
    pub fn executable(path: &[u8]) -> Result<Self, Error> {
        let kind = if path.ends_with(DELETED) {
            Kind::Unlinked
        } else {
            Kind::Program
        };
        Self::new(kind, &escaped(path))
    }

    /// Its kind.
    #[must_use]
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// Its name: the app's id, the unit's name, the program's path in its
    /// escaped form.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether only the person's consent grants it anything: a unit of the
    /// person's, transient or not, a program the person runs, linked or
    /// not. None is told by
    /// anything the person's own processes cannot change, so nothing the
    /// project grants by identity reaches it.
    #[must_use]
    pub fn consent_only(&self) -> bool {
        matches!(
            self.kind,
            Kind::Unit | Kind::Transient | Kind::Program | Kind::Unlinked
        )
    }

    /// Whether the person may be asked for it: a service of the image has
    /// no person to ask, and has what the project grants it or nothing.
    #[must_use]
    pub fn asks_the_person(&self) -> bool {
        self.kind != Kind::Service
    }

    /// Whether an answer for it may be kept beyond its instance: not for a
    /// transient unit, whose name the next call may give another, nor for
    /// an unlinked program, which nothing names again, nor for an app told
    /// by a unit the image did not install ([`Subject::app`]) -- each is
    /// asked "only this time" alone, and no answer kept for good reaches
    /// it.
    #[must_use]
    pub fn remembered(&self) -> bool {
        self.remembered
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
/// ([`unit::app_named`], systemd's convention: the image's own unit of an
/// app, an instance or a scope of one) or as a terminal's shell's
/// ([`unit::is_terminal`]). The reader's own grammar, never a second.
fn is_an_app_s(name: &str) -> bool {
    unit::is_terminal(name) || unit::app_named(name).is_some()
}

/// `path` in systemd's escaped form (systemd.unit(5), "string escaping"):
/// every byte that is not printable ASCII, and the space and the backslash,
/// which the format's fields and the escape itself take, as `\x` and two
/// lowercase hexadecimal digits; every other byte as itself. Each path has
/// one escaped form, and each escaped form one path.
#[must_use]
pub fn escaped(path: &[u8]) -> String {
    let mut text = String::with_capacity(path.len());
    for &byte in path {
        if plain(byte) {
            text.push(char::from(byte));
        } else {
            text.push_str("\\x");
            text.push_str(&atomos_hexadecimal::encode([byte]));
        }
    }
    text
}

/// The path `text` is the escaped form of; `None` where it is no escaped
/// form, or not the one form of its path.
fn unescaped(text: &str) -> Option<Vec<u8>> {
    let mut path = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&byte, after)) = rest.split_first() {
        if byte == b'\\' {
            let digits = after.strip_prefix(b"x")?.get(..2)?;
            let decoded = atomos_hexadecimal::decode::<Vec<u8>>(digits).ok()?;
            path.extend_from_slice(&decoded);
            rest = &after[3..];
        } else {
            path.push(byte);
            rest = after;
        }
    }
    (escaped(&path) == text).then_some(path)
}

/// Whether `byte` is written as itself in the escaped form: printable
/// ASCII but the space and the backslash.
fn plain(byte: u8) -> bool {
    byte.is_ascii_graphic() && byte != b'\\'
}

/// Whether `path` is absolute and plain as the kernel names an executable:
/// its parts neither empty nor `.` or `..`, no NUL in it, [`PATH`] bytes at
/// most.
fn is_absolute(path: &[u8]) -> bool {
    path.len() <= PATH
        && !path.contains(&0)
        && path.strip_prefix(b"/").is_some_and(|rest| {
            rest.split(|byte| *byte == b'/')
                .all(|part| !part.is_empty() && part != b"." && part != b"..")
        })
}

/// Whether `name` is a program's path in its one escaped form, absolute and
/// plain, and not an unlinked program's.
fn is_program(name: &str) -> bool {
    unescaped(name).is_some_and(|path| is_absolute(&path) && !path.ends_with(DELETED))
}

/// Whether `name` is an unlinked program's: a path in its one escaped form
/// that ends in ` (deleted)`, absolute and plain before it.
fn is_unlinked(name: &str) -> bool {
    unescaped(name).is_some_and(|path| path.strip_suffix(DELETED).is_some_and(is_absolute))
}

#[cfg(test)]
mod tests {
    use std::str::FromStr as _;

    use atomos_peer::unit;
    use atomos_systemd_client::unit::{ActiveState, LoadState, Unit};

    use super::{Error, Kind, Subject, escaped};

    #[test]
    fn each_kind_reads_back_from_its_text() {
        for (text, kind) in [
            ("app:org.gnome.Maps", Kind::App),
            ("service:atomos-forecasts.service", Kind::Service),
            ("unit:backup@daily.service", Kind::Unit),
            ("transient:run-u7.service", Kind::Transient),
            ("program:/usr/bin/ffmpeg", Kind::Program),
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

    #[test]
    fn a_text_without_a_known_kind_names_no_subject() {
        for text in ["org.gnome.Maps", "flatpak:org.gnome.Maps", ":x"] {
            assert_eq!(Subject::from_str(text), Err(Error::Kind(text.to_owned())));
        }
    }

    #[test]
    fn a_subject_is_made_only_with_a_name_of_its_kind() {
        assert_eq!(
            Subject::new(Kind::Program, "/a camera allowed\nprogram:/b"),
            Err(Error::Program("/a camera allowed\nprogram:/b".to_owned()))
        );
        assert_eq!(
            Subject::new(Kind::App, "x"),
            Err(Error::App("x".to_owned()))
        );
        assert!(Subject::new(Kind::Service, "a.service").is_ok());
    }

    /// Verifies: R22.35. Technique: partition. Oracle: specification --
    /// decision 0239: an app's id is a D-Bus well-known name, as
    /// `atomos_peer::unit::AppId`, the one grammar of an app's ID, takes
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
            unit::app_unit("org.gnome.Maps"),
            unit::app_unit("org.gnome.Sound-Recorder"),
            "app-org.gnome.Maps@1.service".to_owned(),
            "app-atomos-org.gnome.Maps@1.service".to_owned(),
            "app-gnome-org.gnome.Maps.service".to_owned(),
            "app-backup.service".to_owned(),
            "app-atomos-console-shell-0123456789abcdef0123456789abcdef.service".to_owned(),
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

    #[test]
    fn a_program_is_named_by_a_plain_absolute_path() {
        for bad in [
            b"usr/bin/ffmpeg".as_slice(),
            b"/usr/bin/",
            b"/usr//bin/ffmpeg",
            b"/usr/./bin/ffmpeg",
            b"/usr/../bin/ffmpeg",
            b"/usr/bin/a\0b",
            b"/",
            b"",
        ] {
            assert_eq!(
                Subject::executable(bad),
                Err(Error::Program(escaped(bad))),
                "{bad:?}"
            );
        }
        let longest = format!("/{}", "p".repeat(1023));
        assert!(Subject::executable(longest.as_bytes()).is_ok());
        assert!(Subject::executable(format!("{longest}p").as_bytes()).is_err());
        let wide = [b"/".as_slice(), &[0xe9; 1023]].concat();
        assert_eq!(
            Subject::executable(&wide).map(|program| program.name().len()),
            Ok(1 + 4 * 1023)
        );
    }

    #[test]
    fn any_path_the_kernel_names_is_a_program_in_its_escaped_form() {
        let path = "/home/ana/T\u{e9}l\u{e9}chargements/my rec\\x".as_bytes();
        let program = Subject::executable(path).unwrap();
        assert_eq!(program.kind(), Kind::Program);
        assert_eq!(
            program.to_string(),
            "program:/home/ana/T\\xc3\\xa9l\\xc3\\xa9chargements/my\\x20rec\\x5cx"
        );
        assert_eq!(Subject::from_str(&program.to_string()), Ok(program));
        assert!(Subject::from_str("program:/usr/bin/ffmpeg").is_ok());
    }

    #[test]
    fn a_path_has_one_escaped_form_and_no_other_reads() {
        for bad in [
            "/usr/bin/my program",
            "/usr/bin/\\x41",
            "/usr/bin/\\xC3\\xA9",
            "/usr/bin/a\\x4",
            "/usr/bin/a\\q",
            "/usr/bin/a\\",
            "/usr/bin/a\\x00b",
            "/usr/bin/a\\x2f",
        ] {
            assert_eq!(
                Subject::new(Kind::Program, bad),
                Err(Error::Program(bad.to_owned())),
                "{bad}"
            );
        }
        assert!(Subject::new(Kind::Program, "/usr/bin/a\\x5c").is_ok());
    }

    #[test]
    fn a_deleted_or_memfd_executable_is_unlinked_and_never_remembered() {
        for (path, written) in [
            (
                b"/usr/bin/rec (deleted)".as_slice(),
                "unlinked:/usr/bin/rec\\x20(deleted)",
            ),
            (
                b"/memfd:payload (deleted)",
                "unlinked:/memfd:payload\\x20(deleted)",
            ),
        ] {
            let unlinked = Subject::executable(path).unwrap();
            assert_eq!(unlinked.kind(), Kind::Unlinked);
            assert_eq!(unlinked.to_string(), written);
            assert_eq!(Subject::from_str(written), Ok(unlinked.clone()));
            assert!(!unlinked.remembered());
            assert!(unlinked.consent_only());
            assert!(unlinked.asks_the_person());
        }
        assert_eq!(
            Subject::executable(b"relative (deleted)"),
            Err(Error::Unlinked("relative\\x20(deleted)".to_owned()))
        );
        assert_eq!(
            Subject::new(Kind::Unlinked, "/usr/bin/rec"),
            Err(Error::Unlinked("/usr/bin/rec".to_owned()))
        );
        assert_eq!(
            Subject::new(Kind::Program, "/usr/bin/rec\\x20(deleted)"),
            Err(Error::Program("/usr/bin/rec\\x20(deleted)".to_owned()))
        );
    }

    /// A subject of each kind, in [`Kind::ALL`]'s order.
    fn one_of_each() -> Vec<Subject> {
        [
            "app:org.gnome.Maps",
            "service:a.service",
            "unit:a.service",
            "transient:a.service",
            "program:/a",
            "unlinked:/a\\x20(deleted)",
        ]
        .into_iter()
        .map(|text| Subject::from_str(text).unwrap())
        .collect()
    }

    #[test]
    fn only_the_person_s_units_and_programs_are_granted_by_consent_alone() {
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
            assert_ne!(app, Subject::from_str("app:org.example.Maps").unwrap());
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
        assert!(remembered("program:/usr/bin/run-parts"));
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
            Error::Program("x".to_owned())
                .to_string()
                .contains("absolute")
        );
        assert_eq!(Kind::Unit.to_string(), "unit");
    }
}
