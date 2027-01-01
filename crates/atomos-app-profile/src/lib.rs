// SPDX-License-Identifier: Apache-2.0

//! The one app profile (Q-591, the owner, 2026-12-20: "the sandbox and the
//! broker read one profile per app"): an app's ID and its rights in three
//! typed sections -- on the bus ([`BusSection`]), in its confinement
//! ([`ConfinementSection`]) and on the network ([`NetworkSection`]) --
//! every right with its [`Reason`] (rulebook R22.14), written once at build
//! from the app's one description (decision 0323) and read on the machine
//! by the one reader, [`read`], which the build calls on every profile it
//! lays and the sandbox, the bus's launcher and the firewall call by
//! [`load`]: one code path at the two moments a profile is read (research
//! `dbus-broker.md` §3).
//!
//! **Where it is.** Read-only in the image, by the app's ID, at
//! [`place`]: `/usr/share/atomos/app-profiles/<app ID>.yaml`, laid with the
//! app's unit. The ID is the app's desktop file ID without `.desktop`, its
//! name on the bus and the name of its unit ([`AppId`], decision 0239):
//! one ID, which the profile's `app` must be, or the profile is refused.
//!
//! **The format** ([`AppProfile::text`] writes it, [`read`] reads it): its
//! first line names it alone, `# atomos-app-profile` ([`HEADER`], Q-535);
//! then a YAML table read by atomos's one YAML reader (decision 0126) with
//! the keys `app`, `bus`, `confinement` and `network`, each written, and no
//! other. A key nobody knows is refused at its line (decision 0082).
//!
//! **One owner a section, one reader for all.** A section whose keys are
//! still to come holds none: a key in it is refused at its line, naming the
//! roadmap row that brings the section's keys. The bus section is the
//! broker's policy by unit's (M22.37), the confinement section the
//! sandbox's (M22.3) and the network section the apps' network by
//! declaration's (M22.157); each block adds its fields to its own section's
//! type and nothing else, and writes them into [`AppProfile::text`].
//!
//! **Every right is exercised by a test** (desktop-quality SE-13, R22.14).
//! A right a section holds is declared in the app's description in the
//! build with its [`Reason`] and with the full name of the test that
//! exercises it, written as `ci/coverage-machines.tsv` names a test
//! (`<crate>/<test target>::<test>`, the test's modules before its name
//! where it is in one); the block that adds a section's first right makes
//! the build refuse a right whose test is not among the tests the CI runs.
//! The test's name is the build's to hold; the profile on the machine
//! carries the right and its reason alone.
//!
//! ```
//! use atomos_app_profile::{AppProfile, place, read};
//!
//! let clocks = "de.ts13.atomos.Clocks".parse()?;
//! let written = AppProfile::new(clocks).text();
//! assert_eq!(
//!     written,
//!     "# atomos-app-profile\napp: de.ts13.atomos.Clocks\nbus: {}\nconfinement: {}\nnetwork: {}\n"
//! );
//! let asked = "de.ts13.atomos.Clocks".parse()?;
//! assert_eq!(place(&asked), "/usr/share/atomos/app-profiles/de.ts13.atomos.Clocks.yaml");
//! let profile = read(&written, &asked)?;
//! assert_eq!(profile, AppProfile::new(asked));
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```

#![forbid(unsafe_code)]

mod reason;
mod sections;

use std::fmt::{self, Write as _};
use std::io;
use std::path::Path;

use atomos_app_id::AppId;
use atomos_text_location::Location;
use atomos_yaml::Spanned;
use serde::Deserialize;

pub use reason::{Reason, Unreasoned};
pub use sections::{BusSection, ConfinementSection, NetworkSection};

/// The first line of every app profile, which names its format alone -- no
/// number of a form, as none is written before 1.0 (Q-535): a YAML comment,
/// so that what follows it is one YAML table.
pub const HEADER: &str = "# atomos-app-profile";

/// The directory every app profile of an image is in, read-only: the
/// distribution's data of atomos's own (the Filesystem Hierarchy Standard
/// 3.0, §4.11: architecture-independent data).
pub const DIRECTORY: &str = "/usr/share/atomos/app-profiles";

/// The place of the profile of the app `app`: `<app ID>.yaml` in
/// [`DIRECTORY`] -- the one place a profile is laid at and read from.
#[must_use]
pub fn place(app: &AppId) -> String {
    format!("{DIRECTORY}/{app}.yaml")
}

/// An app's profile: its ID and its three sections, each at the closed end
/// until its block fills it ([`AppProfile::new`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppProfile {
    /// The app it is of: its desktop file ID, its name on the bus and its
    /// unit's.
    pub app: AppId,
    /// What it may do on the bus.
    pub bus: BusSection,
    /// What holds it in its confinement.
    pub confinement: ConfinementSection,
    /// What it may reach of the network.
    pub network: NetworkSection,
}

impl AppProfile {
    /// The profile of `app` with every section at the closed end: nothing
    /// owned, called or seen on the bus, nothing granted in its confinement,
    /// no network.
    #[must_use]
    pub fn new(app: AppId) -> Self {
        Self {
            app,
            bus: BusSection::default(),
            confinement: ConfinementSection::default(),
            network: NetworkSection::default(),
        }
    }

    /// Its file's place ([`place`]).
    #[must_use]
    pub fn place(&self) -> String {
        place(&self.app)
    }

    /// Its file, as the build lays it: [`HEADER`], then each key on a line
    /// of its own, in the order [`read`] documents them -- the ID as a plain
    /// scalar, which an [`AppId`]'s characters always read back as, and each
    /// empty section as `{}`.
    #[must_use]
    pub fn text(&self) -> String {
        let mut text = String::new();
        let _ = writeln!(text, "{HEADER}");
        let _ = writeln!(text, "app: {}", self.app);
        for section in ["bus", "confinement", "network"] {
            let _ = writeln!(text, "{section}: {{}}");
        }
        text
    }
}

/// An app profile's file, as [`read`] takes it before the ID is judged.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Document {
    app: Spanned<String>,
    bus: BusSection,
    confinement: ConfinementSection,
    network: NetworkSection,
}

atomos_error::error! {
    /// An app profile refused, and where: the file's place, the line and the
    /// column, and why -- as every refusal of a text names its place.
    #[error("{place}: {at}: {why}")]
    #[derive(Debug, Clone, PartialEq)]
    pub struct Error {
        /// The file's place ([`place`] of the app it was read for).
        pub place: String,
        /// Where in it.
        pub at: Location,
        /// Why.
        pub why: Kind,
    }
}

/// Why an app profile was refused.
#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    /// The first line is not [`HEADER`]: no app profile, or one of another
    /// format.
    Unnamed,
    /// Not YAML as atomos reads it, or not an app profile's table: a key
    /// nobody knows, a key missing, a section of another shape, a key of a
    /// section whose keys are still to come -- as the YAML reader says it;
    /// boxed, as the reader's account is the largest by far.
    Malformed(Box<atomos_yaml::Kind>),
    /// Its `app` is no app's ID.
    NoAppId(atomos_app_id::NoAppId),
    /// It is another app's profile than the one it was read for.
    OtherApp {
        /// The app the profile says it is of.
        written: AppId,
        /// The app it was read for.
        asked: AppId,
    },
}

impl fmt::Display for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unnamed => write!(
                formatter,
                "the first line of an app profile is `{HEADER}` alone, which names its format"
            ),
            Self::Malformed(kind) => kind.fmt(formatter),
            Self::NoAppId(why) => why.fmt(formatter),
            Self::OtherApp { written, asked } => write!(
                formatter,
                "the profile is of the app {written}, and was read for the app {asked}: a \
                 profile is its own app's alone, the app its desktop entry, its name on the bus \
                 and its unit name"
            ),
        }
    }
}

/// The profile `text` says, read for the app `asked`: the one reader of an
/// app profile, which the build calls on every profile it lays and the
/// sandbox, the bus's launcher and the firewall call by [`load`].
///
/// The first line is [`HEADER`] alone. Then one YAML table, each of its
/// keys written once: `app`, the app's ID, which must be `asked`; `bus`,
/// `confinement` and `network`, each a table of its section, empty where
/// its keys are still to come. In any order; a section written as nothing
/// is empty.
///
/// # Errors
///
/// [`Error`], naming [`place`] of `asked` and the line and column: a first
/// line other than [`HEADER`], a text that is not an app profile's table, a
/// key nobody knows or one of a section whose keys are still to come, an
/// `app` that is no app's ID, or another app's.
pub fn read(text: &str, asked: &AppId) -> Result<AppProfile, Error> {
    let refused = |at, why| Error {
        place: place(asked),
        at,
        why,
    };
    if text.split('\n').next() != Some(HEADER) {
        return Err(refused(Location::new(1, 1, 0), Kind::Unnamed));
    }
    let document: Document = match atomos_yaml::read(text) {
        Ok(document) => document,
        Err(why) => {
            return Err(refused(
                why.location(),
                Kind::Malformed(Box::new(why.kind().clone())),
            ));
        }
    };
    let at = document.app.defined;
    let written: AppId = match document.app.value.parse() {
        Ok(written) => written,
        Err(why) => return Err(refused(at, Kind::NoAppId(why))),
    };
    if written != *asked {
        let asked = asked.clone();
        return Err(refused(at, Kind::OtherApp { written, asked }));
    }
    Ok(AppProfile {
        app: written,
        bus: document.bus,
        confinement: document.confinement,
        network: document.network,
    })
}

atomos_error::error! {
    /// No profile had for an app from an image: none laid at its place, one
    /// that cannot be read, or one the reader refuses.
    #[derive(Debug)]
    pub enum Unloaded {
        /// No file at the app's place: an app the image does not carry, or one
        /// it lays no profile for -- which nothing runs, as an app runs by its
        /// own profile alone.
        #[error(
            "{place}: no profile of the app {app} is laid there: an app runs by its own profile \
             alone, which the image lays for every app it carries"
        )]
        Absent {
            /// The place looked at ([`place`] of the app).
            place: String,
            /// The app it was looked for.
            app: AppId,
        },
        /// A file there that cannot be read as text.
        #[error("{place}: the app profile cannot be read")]
        Unreadable {
            /// The place ([`place`] of the app).
            place: String,
            /// What the system said.
            #[source]
            why: io::Error,
        },
        /// A file there that the reader refuses ([`read`]).
        #[error(transparent)]
        Refused(Error),
    }
}

/// The profile of the app `asked` as the image under `root` holds it at
/// its [`place`], read by [`read`]: how a reader on the machine has an
/// app's profile, `root` being `/` there, so that each says a profile
/// missing alike.
///
/// # Errors
///
/// [`Unloaded`]: no file at the place, one that cannot be read as text, or
/// one [`read`] refuses.
pub fn load(root: &Path, asked: &AppId) -> Result<AppProfile, Unloaded> {
    let laid = place(asked);
    let text = match std::fs::read_to_string(root.join(laid.trim_start_matches('/'))) {
        Ok(text) => text,
        Err(why) if why.kind() == io::ErrorKind::NotFound => {
            return Err(Unloaded::Absent {
                place: laid,
                app: asked.clone(),
            });
        }
        Err(why) => return Err(Unloaded::Unreadable { place: laid, why }),
    };
    read(&text, asked).map_err(Unloaded::Refused)
}
