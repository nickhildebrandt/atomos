// SPDX-License-Identifier: Apache-2.0

//! What the build tells the service, in the file it writes beside it: a line
//! for each setting, its name, a space, its value, as
//! [`atomos_setting_lines`] reads and writes every such file (decision
//! 0367) -- never a secret. A key
//! the chosen service needs (Google's) comes as the credential the keyring
//! gives the unit, [`crate::CREDENTIAL`].
//!
//! ```text
//! service beacondb
//! url https://api.beacondb.net/v1/geolocate
//! caller atomos-portal.service watch
//! caller atomos-shell.service uses
//! ```
//!
//! - `service`: whom positions are looked up with, as the project's
//!   `location.lookup` chose it -- always written: no project chooses that
//!   nobody is asked where the machine is, the person in front alone
//!   allows an application the position (decision 0274, D-20261222-2231;
//!   decision 0201's amendment of 2026-12-28).
//! - `url`: where that service answers, written with `service`.
//! - `caller`: a unit of a logged-in person's own service manager, in its
//!   `session.slice` (rulebook R22.46), whose processes may call the
//!   service, and the methods they may call, each once: `watch` and `uses`
//!   -- the portal's unit `watch`, for the applications it asks for, and
//!   the shell's `uses`, for its indicator; each unit on a line of its
//!   own. A connection from any other process is refused as it is accepted
//!   (R22.35, [`crate::program`]), and a method its unit may not call is
//!   answered `org.varlink.service.PermissionDenied`. Where none is
//!   written, nobody may call.
//!
//! Nothing of where the project says the machine stands -- its site's or
//! its room's position, or the site's timezone -- is a setting: those are
//! the project's data for managing its machines, never a source of the
//! position an application is given (decision 0201's amendment of
//! 2026-12-22). A file that writes one is refused as any unknown line is
//! ([`atomos_setting_lines::Error::Unknown`]).

use std::fmt;
use std::str::FromStr;

/// Where the build writes it.
pub const FILE: &str = "/etc/atomos/location";

/// The service positions are looked up with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Service {
    /// beaconDB, which asks for no key.
    BeaconDb,
    /// Google's Geolocation API, with the project's own key.
    Google,
}

atomos_error::error! {
    /// A word that names no service.
    #[error("{0:?} is no service: beacondb or google")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct UnknownService(pub String);
}

impl Service {
    /// The word the project and the file write.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::BeaconDb => "beacondb",
            Self::Google => "google",
        }
    }

    /// Whether it is asked with a key.
    #[must_use]
    pub fn keyed(self) -> bool {
        matches!(self, Self::Google)
    }
}

impl FromStr for Service {
    type Err = UnknownService;

    fn from_str(word: &str) -> Result<Self, UnknownService> {
        [Self::BeaconDb, Self::Google]
            .into_iter()
            .find(|service| service.word() == word)
            .ok_or_else(|| UnknownService(word.to_owned()))
    }
}

impl fmt::Display for Service {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// A method of `de.ts13.atomos.Location` a caller may be let call.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Method {
    /// `Watch`: sessions, for the applications a person granted it.
    Watch,
    /// `Uses`: who uses the position.
    Uses,
}

impl Method {
    /// The word the file writes.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Watch => "watch",
            Self::Uses => "uses",
        }
    }
}

/// A unit whose processes may call, and what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// The unit, of a person's service manager.
    pub unit: String,
    /// What it may call, each once, in their order.
    pub methods: Vec<Method>,
}

/// Whom positions are looked up with, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Lookup {
    /// The service.
    pub service: Service,
    /// Its `geolocate` address, `https://` and no query.
    pub url: String,
}

/// Everything the service is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// Whom it looks positions up with.
    pub lookup: Lookup,
    /// The units of a person's service manager that may call, each once.
    pub callers: Vec<Caller>,
}

atomos_error::error! {
    /// A file that does not read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A file that is no file of settings, or says a setting twice or one
        /// it does not have: `service`, `url` or `caller`.
        #[error(transparent)]
        Lines(#[from] atomos_setting_lines::Error),
        /// A caller written twice.
        #[error("line {line}: {unit} is a caller already")]
        Twice {
            /// The line of the second, from 1.
            line: usize,
            /// The unit.
            unit: String,
        },
        /// A service that is none.
        #[error("line {line}")]
        Service {
            /// The line, from 1.
            line: usize,
            /// Why.
            #[source]
            source: UnknownService,
        },
        /// An address that is no `https://` address without a query, of
        /// printable ASCII alone.
        #[error("line {line}: {found:?} is no https address without a query")]
        Url {
            /// The line, from 1.
            line: usize,
            /// What it says.
            found: String,
        },
        /// A caller that is no unit's name.
        #[error("line {line}: {found:?} is no service unit's name")]
        Caller {
            /// The line, from 1.
            line: usize,
            /// What it says.
            found: String,
        },
        /// A caller's methods that are not one or both of `watch` and `uses`,
        /// each once.
        #[error("line {line}: {found:?} is no list of what a caller may call: watch, uses, each once")]
        Methods {
            /// The line, from 1.
            line: usize,
            /// What it says.
            found: String,
        },
        /// No service or no address: a file names both, as no project
        /// chooses that nobody is asked where the machine is.
        #[error(
            "service and url are both written: no project chooses that nobody is asked where the \
             machine is (decision 0274, D-20261222-2231)"
        )]
        Unlooked,
    }
}

atomos_error::error! {
    /// What the writer refuses: settings [`Settings::read`] would refuse, or
    /// read as other settings.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unwritable {
        /// A value no line holds.
        #[error(transparent)]
        Line(#[from] atomos_setting_lines::Unwritable),
        /// Settings the service would refuse as it reads them.
        #[error("the location service would refuse these settings")]
        Refused(#[source] Error),
        /// A caller's methods out of the order the service reads them in.
        #[error("a caller's methods are written in their order, watch before uses")]
        Unordered,
    }
}

impl Settings {
    /// Read the file.
    ///
    /// # Errors
    ///
    /// [`Error`] for a file that is no file of these settings, a value that
    /// is none of its setting's, or where `service` or `url` is not
    /// written.
    pub fn read(input: &[u8]) -> Result<Self, Error> {
        let mut lines = atomos_setting_lines::read(input)?;
        let service = lines
            .optional("service")?
            .map(|setting| {
                setting.value.parse().map_err(|source| Error::Service {
                    line: setting.line,
                    source,
                })
            })
            .transpose()?;
        let url = lines
            .optional("url")?
            .map(|setting| {
                let value = setting.value;
                if !value.starts_with("https://")
                    || value.contains(['?', '#'])
                    || !value.bytes().all(|byte| byte.is_ascii_graphic())
                    || value.len() <= "https://".len()
                {
                    return Err(Error::Url {
                        line: setting.line,
                        found: value.to_owned(),
                    });
                }
                Ok(value.to_owned())
            })
            .transpose()?;
        let mut callers: Vec<Caller> = Vec::new();
        for setting in lines.each("caller") {
            let line = setting.line;
            let (unit, methods) = setting.value.split_once(' ').unwrap_or((setting.value, ""));
            if !is_unit(unit) {
                return Err(Error::Caller {
                    line,
                    found: unit.to_owned(),
                });
            }
            let methods = methods_of(methods).ok_or_else(|| Error::Methods {
                line,
                found: methods.to_owned(),
            })?;
            if callers.iter().any(|caller| caller.unit == unit) {
                return Err(Error::Twice {
                    line,
                    unit: unit.to_owned(),
                });
            }
            callers.push(Caller {
                unit: unit.to_owned(),
                methods,
            });
        }
        lines.end()?;
        let (Some(service), Some(url)) = (service, url) else {
            return Err(Error::Unlooked);
        };
        let lookup = Lookup { service, url };
        Ok(Self { lookup, callers })
    }

    /// What [`Settings::read`] reads back as these settings: written by the
    /// one writer of the form and held to the service's own reader, so that
    /// nothing it refuses or reads otherwise is written.
    ///
    /// # Errors
    ///
    /// [`Unwritable::Line`] for a value no line holds,
    /// [`Unwritable::Refused`] for one the service refuses -- an address
    /// that is no `https://` one, a unit that is none, no method or one
    /// twice, a caller twice -- and [`Unwritable::Unordered`] for a
    /// caller's methods out of their order, which it reads in theirs.
    pub fn written(&self) -> Result<String, Unwritable> {
        let mut writer = atomos_setting_lines::Writer::default();
        writer
            .setting("service", self.lookup.service.word())?
            .setting("url", &self.lookup.url)?;
        for caller in &self.callers {
            let methods: Vec<&str> = caller.methods.iter().map(|method| method.word()).collect();
            writer.setting("caller", &format!("{} {}", caller.unit, methods.join(" ")))?;
        }
        let text = writer.finish();
        if Self::read(text.as_bytes()).map_err(Unwritable::Refused)? != *self {
            return Err(Unwritable::Unordered);
        }
        Ok(text)
    }

    /// What the program says it was told, once, as it starts.
    #[must_use]
    pub fn said(&self) -> String {
        let lookup = format!(
            "looks positions up with {} at {}",
            self.lookup.service, self.lookup.url
        );
        let callers = if self.callers.is_empty() {
            "nobody may call".to_owned()
        } else {
            let each: Vec<String> = self
                .callers
                .iter()
                .map(|caller| {
                    let methods: Vec<&str> =
                        caller.methods.iter().map(|method| method.word()).collect();
                    format!("{} may call {}", caller.unit, methods.join(" and "))
                })
                .collect();
            each.join(", ")
        };
        format!("{lookup}; {callers}")
    }
}

/// The methods `words` names, one or both of `watch` and `uses` apart by a
/// space, each once, in their order; none where they are not.
fn methods_of(words: &str) -> Option<Vec<Method>> {
    let mut methods = Vec::new();
    for word in words.split(' ') {
        let method = [Method::Watch, Method::Uses]
            .into_iter()
            .find(|method| method.word() == word)?;
        if methods.contains(&method) {
            return None;
        }
        methods.push(method);
    }
    methods.sort_unstable();
    Some(methods)
}

/// Whether `name` is a service unit's name as systemd takes one: at most
/// 255 bytes of letters, digits and `:-_.\@`, ending in `.service` after
/// at least one of them.
fn is_unit(name: &str) -> bool {
    name.len() <= 255
        && name.strip_suffix(".service").is_some_and(|stem| {
            !stem.is_empty()
                && stem
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b":-_.\\@".contains(&byte))
        })
}

#[cfg(test)]
mod tests {
    use atomos_error::said;
    use atomos_setting_lines::Error as Lines;

    use super::{Caller, Error, Lookup, Method, Service, Settings, UnknownService, Unwritable};

    /// The lookup every file names, written after the lines a test reads.
    const LOOKED: &str = "service beacondb\nurl https://api.beacondb.net/v1/geolocate\n";

    fn everything() -> Settings {
        Settings {
            lookup: Lookup {
                service: Service::Google,
                url: "https://geolocation.example.net/v1/geolocate".to_owned(),
            },
            callers: vec![
                Caller {
                    unit: "atomos-portal.service".to_owned(),
                    methods: vec![Method::Watch],
                },
                Caller {
                    unit: "atomos-shell@1.service".to_owned(),
                    methods: vec![Method::Watch, Method::Uses],
                },
            ],
        }
    }

    fn read(text: &str) -> Result<Settings, Error> {
        Settings::read(text.as_bytes())
    }

    /// Verifies: REQ-SETTINGLINES-7. Technique: partition. Oracle:
    /// specification -- every setting, and none, is written as the file
    /// the service reads back as the same settings; a value no line holds is
    /// refused.
    #[test]
    fn every_setting_written_reads_back_as_itself() {
        let settings = everything();
        let written = settings.written().expect("written");
        assert_eq!(
            written,
            "service google\nurl https://geolocation.example.net/v1/geolocate\n\
             caller atomos-portal.service watch\ncaller atomos-shell@1.service watch uses\n"
        );
        assert_eq!(read(&written), Ok(settings));
        // The header every file atomos writes carries says nothing.
        assert_eq!(
            read(&format!("# Written by atomos.\n\n{written}")),
            Ok(everything())
        );
        let least = Settings {
            lookup: Lookup {
                service: Service::BeaconDb,
                url: "https://api.beacondb.net/v1/geolocate".to_owned(),
            },
            callers: Vec::new(),
        };
        assert_eq!(least.written(), Ok(LOOKED.to_owned()));
        assert_eq!(read(LOOKED), Ok(least));
        let mut unwritable = everything();
        unwritable.callers[0].unit = "a\n.service".to_owned();
        assert!(matches!(unwritable.written(), Err(Unwritable::Line(_))));
    }

    /// Verifies: REQ-SETTINGLINES-7. Technique: partition. Oracle:
    /// specification -- an address, a unit, a caller's methods and a caller
    /// the service refuses are each refused by the writer with the
    /// service's own refusal, and methods out of their order, which it
    /// would read in theirs, are refused too.
    #[test]
    fn the_writer_refuses_what_the_service_refuses_or_reads_otherwise() {
        let mut plain = everything();
        plain.lookup = Lookup {
            service: Service::BeaconDb,
            url: "http://api.beacondb.net".to_owned(),
        };
        assert_eq!(
            plain.written(),
            Err(Unwritable::Refused(Error::Url {
                line: 2,
                found: "http://api.beacondb.net".to_owned()
            }))
        );
        assert_eq!(
            said(&plain.written().expect_err("refused")),
            "the location service would refuse these settings: line 2: \"http://api.beacondb.net\" \
             is no https address without a query"
        );
        let mut unit = everything();
        unit.callers[0].unit = "portal".to_owned();
        assert!(matches!(
            unit.written(),
            Err(Unwritable::Refused(Error::Caller { line: 3, .. }))
        ));
        let mut twice = everything();
        twice.callers[1].unit = "atomos-portal.service".to_owned();
        assert!(matches!(
            twice.written(),
            Err(Unwritable::Refused(Error::Twice { line: 4, .. }))
        ));
        let mut doubled = everything();
        doubled.callers[0].methods = vec![Method::Watch, Method::Watch];
        assert!(matches!(
            doubled.written(),
            Err(Unwritable::Refused(Error::Methods { line: 3, .. }))
        ));
        let mut unordered = everything();
        unordered.callers[1].methods = vec![Method::Uses, Method::Watch];
        assert_eq!(unordered.written(), Err(Unwritable::Unordered));
        assert_eq!(
            Unwritable::Unordered.to_string(),
            "a caller's methods are written in their order, watch before uses"
        );
        let mut none = everything();
        none.callers[0].methods = Vec::new();
        assert!(matches!(none.written(), Err(Unwritable::Line(_))));
    }

    #[test]
    fn the_settings_are_said_as_they_were_read() {
        assert_eq!(
            everything().said(),
            "looks positions up with google at https://geolocation.example.net/v1/geolocate; \
             atomos-portal.service may call watch, atomos-shell@1.service may call watch and \
             uses"
        );
        let nobody = Settings {
            callers: Vec::new(),
            ..everything()
        };
        assert_eq!(
            nobody.said(),
            "looks positions up with google at https://geolocation.example.net/v1/geolocate; \
             nobody may call"
        );
    }

    /// Verifies: REQ-PERM-286. Technique: partition over the lookup's two
    /// lines, both, either and neither. Oracle: decision 0201's amendment
    /// of 2026-12-28 -- no project chooses that nobody is asked.
    ///
    /// A file names whom positions are looked up with, always: one without
    /// -- the callers alone, as a project that chose `none` had it -- is
    /// refused, saying why.
    #[test]
    fn a_file_without_a_lookup_is_refused() {
        for text in [
            "",
            "caller atomos-portal.service watch\ncaller atomos-shell.service uses\n",
            "service beacondb\n",
            "url https://a.example\n",
        ] {
            assert_eq!(read(text), Err(Error::Unlooked), "{text:?}");
        }
        assert_eq!(
            Error::Unlooked.to_string(),
            "service and url are both written: no project chooses that nobody is asked where \
             the machine is (decision 0274, D-20261222-2231)"
        );
        assert!(read(&format!("caller a.service watch\n{LOOKED}")).is_ok());
    }

    #[test]
    fn each_service_is_its_word_and_only_google_takes_a_key() {
        for service in [Service::BeaconDb, Service::Google] {
            assert_eq!(service.word().parse::<Service>(), Ok(service));
            assert_eq!(service.to_string(), service.word());
        }
        assert!(Service::Google.keyed());
        assert!(!Service::BeaconDb.keyed());
        assert_eq!(
            UnknownService("mls".to_owned()).to_string(),
            "\"mls\" is no service: beacondb or google"
        );
    }

    #[test]
    fn a_caller_is_a_service_unit_s_name_written_once() {
        let refused = |text: &str| read(text).expect_err("refused");
        assert_eq!(
            refused("caller a.service uses\ncaller a.service watch\n"),
            Error::Twice {
                line: 2,
                unit: "a.service".to_owned()
            }
        );
        assert_eq!(
            said(&refused("caller a.service uses\ncaller a.service watch\n")),
            "line 2: a.service is a caller already"
        );
        for caller in [
            ".service",
            "portal",
            "portal.socket",
            "a/b.service",
            "../x.service",
            &format!("{}.service", "a".repeat(248)),
        ] {
            assert_eq!(
                refused(&format!("caller {caller} watch\n")),
                Error::Caller {
                    line: 1,
                    found: caller.to_owned()
                },
                "{caller}"
            );
        }
        // No unit at all is no value of the form.
        assert_eq!(
            refused("caller  watch\n"),
            Error::Lines(Lines::Padded { line: 1 })
        );
        // A space ends the unit's name: what follows is no method.
        assert_eq!(
            refused("caller a.service b.service watch\n"),
            Error::Methods {
                line: 1,
                found: "b.service watch".to_owned()
            }
        );
        // The longest name systemd takes, and every byte it allows.
        let longest = format!("{}.service", "a".repeat(247));
        for caller in [longest.as_str(), "x-y_z.a:b\\x2d@1.service"] {
            assert_eq!(
                read(&format!("caller {caller} uses\n{LOOKED}")).map(|read| read.callers),
                Ok(vec![Caller {
                    unit: caller.to_owned(),
                    methods: vec![Method::Uses]
                }])
            );
        }
        // What it may call: one or both, each once, read in their order.
        assert_eq!(
            read(&format!("caller a.service uses watch\n{LOOKED}")).map(|read| read.callers),
            Ok(vec![Caller {
                unit: "a.service".to_owned(),
                methods: vec![Method::Watch, Method::Uses]
            }])
        );
        for methods in ["", "watch watch", "where", "watch  uses", "Uses"] {
            assert_eq!(
                refused(&format!("caller a.service {methods}\n").replace(" \n", "\n")),
                Error::Methods {
                    line: 1,
                    found: methods.to_owned()
                },
                "{methods:?}"
            );
        }
        assert_eq!(
            said(&refused("caller a.service x\n")),
            "line 1: \"x\" is no list of what a caller may call: watch, uses, each once"
        );
        assert_eq!(
            said(&refused("caller x watch\n")),
            "line 1: \"x\" is no service unit's name"
        );
    }

    #[test]
    fn a_file_that_does_not_read_is_refused_at_its_line() {
        let refused = |text: &str| read(text).expect_err("refused");
        assert_eq!(
            said(&refused("service mls\nurl https://x.example\n")),
            "line 1: \"mls\" is no service: beacondb or google"
        );
        for setting in ["service", "url"] {
            let value = if setting == "url" {
                "https://a.example"
            } else {
                "google"
            };
            assert_eq!(
                refused(&format!("{setting} {value}\n{setting} {value}\n")),
                Error::Lines(Lines::Repeated {
                    line: 2,
                    name: setting
                })
            );
        }
        for url in [
            "http://a.example",
            "https://",
            "https://a.example/?key=1",
            "https://a.example/#x",
            "https://a b",
            "https://a\u{e9}",
        ] {
            assert!(
                matches!(refused(&format!("url {url}\n")), Error::Url { line: 1, .. }),
                "{url}"
            );
        }
        // A control character is no character of any line.
        for url in ["https://a\r", "https://a\tb"] {
            assert_eq!(
                refused(&format!("url {url}\n")),
                Error::Lines(Lines::Control { line: 1 })
            );
        }
        assert_eq!(
            refused("colour blue\n"),
            Error::Lines(Lines::Unknown {
                line: 1,
                name: "colour".to_owned()
            })
        );
        assert_eq!(refused("service beacondb\n"), Error::Unlooked);
        assert_eq!(refused("url https://a.example\n"), Error::Unlooked);
        assert_eq!(
            said(&refused("colour blue\n")),
            "line 1 says \"colour\", which is no setting read here"
        );
        assert_eq!(
            refused("url x\n").to_string(),
            "line 1: \"x\" is no https address without a query"
        );
    }

    #[test]
    fn where_the_project_places_the_machine_is_no_setting() {
        // The site's or room's position, and the site's timezone's, as the
        // settings once carried them: refused as any other unknown line,
        // so that no build can hand the service a place it did not measure
        // (decision 0201's amendment).
        for (line, name) in [
            ("site 52.52 13.405 100", "site"),
            ("zone 52.5 13.3667 500000", "zone"),
        ] {
            let text =
                format!("service beacondb\nurl https://api.beacondb.net/v1/geolocate\n{line}\n");
            assert_eq!(
                read(&text),
                Err(Error::Lines(Lines::Unknown {
                    line: 3,
                    name: name.to_owned()
                })),
                "{line}"
            );
        }
    }
}
