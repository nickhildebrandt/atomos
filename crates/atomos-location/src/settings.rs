// SPDX-License-Identifier: Apache-2.0

//! What the build tells the service, in the file it writes beside it: a line
//! for each setting, its name, a space, its value -- never a secret. A key
//! the chosen service needs (Google's) comes as the credential the keyring
//! gives the unit, [`crate::CREDENTIAL`].
//!
//! ```text
//! service beacondb
//! url https://api.beacondb.net/v1/geolocate
//! caller atomos-portal.service watch
//! caller atomos-shell.service uses
//! site 52.52 13.405 100
//! zone 52.5 13.3667 500000
//! ```
//!
//! - `service`: whom positions are looked up with, as the project's
//!   `location.lookup` chose it; absent where it chose `none`, and then
//!   nothing is ever looked up.
//! - `url`: where that service answers, beside `service` alone.
//! - `caller`: a unit of a logged-in person's own service manager, in its
//!   `session.slice` (rulebook R22.46), whose processes may call the
//!   service, and the methods they may call, each once: `watch` and `uses`
//!   -- the portal's unit `watch`, for the applications it asks for, and
//!   the shell's `uses`, for its indicator; each unit on a line of its
//!   own. A connection from any other process is refused as it is accepted
//!   (R22.35, [`crate::program`]), and a method its unit may not call is
//!   answered `org.varlink.service.PermissionDenied`. Where none is
//!   written, nobody may call.
//! - `site`: the position of the machine's room or site, where the project
//!   writes one -- latitude, longitude and radius in metres.
//! - `zone`: the position of the site's timezone, as tzdata places it,
//!   where it places it at all.

use std::fmt;
use std::str::FromStr;

use crate::position::{self, Position};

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

/// A word that names no service.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is no service: beacondb or google")]
pub struct UnknownService(pub String);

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

/// A method of `org.atomos.Location` a caller may be let call.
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
#[derive(Debug, Clone, PartialEq)]
pub struct Settings {
    /// Whom it looks positions up with, if anybody.
    pub lookup: Option<Lookup>,
    /// The units of a person's service manager that may call, each once.
    pub callers: Vec<Caller>,
    /// The position of the machine's room or site, if written.
    pub site: Option<Position>,
    /// The position of the site's timezone, if tzdata gives one.
    pub zone: Option<Position>,
}

/// A file that does not read.
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum Error {
    /// A line that is no setting this file has.
    #[error("line {line}: {found:?} is no setting: service, url, caller, site or zone")]
    Unknown {
        /// The line, from 1.
        line: usize,
        /// The line.
        found: String,
    },
    /// A setting written twice.
    #[error("line {line}: {setting} is written twice")]
    Twice {
        /// The line of the second, from 1.
        line: usize,
        /// The setting.
        setting: &'static str,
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
    /// A position that is not three numbers.
    #[error("line {line}: a position is a latitude, a longitude and a radius in metres")]
    Numbers {
        /// The line, from 1.
        line: usize,
    },
    /// A position that is no place.
    #[error("line {line}")]
    Position {
        /// The line, from 1.
        line: usize,
        /// Why.
        #[source]
        source: position::Error,
    },
    /// A service without its address, or an address without a service.
    #[error("service and url are written together or not at all")]
    Unpaired,
}

impl Settings {
    /// Read the file.
    ///
    /// # Errors
    ///
    /// [`Error`] at the first line that is not a setting, or where `service`
    /// and `url` are not written together.
    pub fn read(text: &str) -> Result<Self, Error> {
        let (mut service, mut url, mut site, mut zone) = (None, None, None, None);
        let mut callers: Vec<Caller> = Vec::new();
        for (index, written) in text.lines().enumerate() {
            let line = index + 1;
            let (setting, value) = written.split_once(' ').unwrap_or((written, ""));
            let twice = |setting| Error::Twice { line, setting };
            match setting {
                "service" => {
                    let read = value
                        .parse()
                        .map_err(|source| Error::Service { line, source })?;
                    if service.replace(read).is_some() {
                        return Err(twice("service"));
                    }
                }
                "url" => {
                    if !value.starts_with("https://")
                        || value.contains(['?', '#'])
                        || !value.bytes().all(|byte| byte.is_ascii_graphic())
                        || value.len() <= "https://".len()
                    {
                        return Err(Error::Url {
                            line,
                            found: value.to_owned(),
                        });
                    }
                    if url.replace(value.to_owned()).is_some() {
                        return Err(twice("url"));
                    }
                }
                "caller" => {
                    let (unit, methods) = value.split_once(' ').unwrap_or((value, ""));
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
                        return Err(twice("caller"));
                    }
                    callers.push(Caller {
                        unit: unit.to_owned(),
                        methods,
                    });
                }
                "site" => {
                    if site.replace(position_of(line, value)?).is_some() {
                        return Err(twice("site"));
                    }
                }
                "zone" => {
                    if zone.replace(position_of(line, value)?).is_some() {
                        return Err(twice("zone"));
                    }
                }
                _ => {
                    return Err(Error::Unknown {
                        line,
                        found: written.to_owned(),
                    });
                }
            }
        }
        let lookup = match (service, url) {
            (Some(service), Some(url)) => Some(Lookup { service, url }),
            (None, None) => None,
            _ => return Err(Error::Unpaired),
        };
        Ok(Self {
            lookup,
            callers,
            site,
            zone,
        })
    }

    /// What [`Settings::read`] reads back as these settings.
    #[must_use]
    pub fn written(&self) -> String {
        let lookup = self.lookup.iter().flat_map(|lookup| {
            [
                format!("service {}\n", lookup.service),
                format!("url {}\n", lookup.url),
            ]
        });
        let positions = [("site", &self.site), ("zone", &self.zone)]
            .into_iter()
            .filter_map(|(setting, position)| {
                position.map(|position| {
                    format!(
                        "{setting} {} {} {}\n",
                        position.latitude(),
                        position.longitude(),
                        position.radius()
                    )
                })
            });
        let callers = self.callers.iter().map(|caller| {
            let methods: Vec<&str> = caller.methods.iter().map(|method| method.word()).collect();
            format!("caller {} {}\n", caller.unit, methods.join(" "))
        });
        lookup.chain(callers).chain(positions).collect()
    }

    /// What the program says it was told, once, as it starts.
    #[must_use]
    pub fn said(&self) -> String {
        let lookup = self.lookup.as_ref().map_or_else(
            || "looks nothing up".to_owned(),
            |lookup| {
                format!(
                    "looks positions up with {} at {}",
                    lookup.service, lookup.url
                )
            },
        );
        let known = |position: Option<&Position>| {
            position.map_or_else(|| "none".to_owned(), ToString::to_string)
        };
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
        format!(
            "{lookup}; {callers}; the site's position: {}; the timezone's: {}",
            known(self.site.as_ref()),
            known(self.zone.as_ref())
        )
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

/// Three numbers on `line` as a position.
fn position_of(line: usize, value: &str) -> Result<Position, Error> {
    let numbers: Vec<f64> = value
        .split(' ')
        .map(str::parse)
        .collect::<Result<_, _>>()
        .map_err(|_| Error::Numbers { line })?;
    let [latitude, longitude, radius] = numbers[..] else {
        return Err(Error::Numbers { line });
    };
    Position::new(latitude, longitude, radius).map_err(|source| Error::Position { line, source })
}

#[cfg(test)]
mod tests {
    use atomos_journal::said;

    use super::{Caller, Error, Lookup, Method, Service, Settings, UnknownService};
    use crate::position::{self, Position};

    fn everything() -> Settings {
        Settings {
            lookup: Some(Lookup {
                service: Service::Google,
                url: "https://geolocation.example.net/v1/geolocate".to_owned(),
            }),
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
            site: Some(Position::new(52.52, 13.405, 100.0).expect("a site")),
            zone: Some(Position::new(52.5, 13.3667, 500_000.0).expect("a zone")),
        }
    }

    #[test]
    fn every_setting_written_reads_back_as_itself() {
        let settings = everything();
        assert_eq!(
            settings.written(),
            "service google\nurl https://geolocation.example.net/v1/geolocate\n\
             caller atomos-portal.service watch\ncaller atomos-shell@1.service watch uses\n\
             site 52.52 13.405 100\nzone 52.5 13.3667 500000\n"
        );
        assert_eq!(Settings::read(&settings.written()), Ok(settings));
        let nothing = Settings {
            lookup: None,
            callers: Vec::new(),
            site: None,
            zone: None,
        };
        assert_eq!(nothing.written(), "");
        assert_eq!(Settings::read(""), Ok(nothing));
    }

    #[test]
    fn the_settings_are_said_as_they_were_read() {
        assert_eq!(
            everything().said(),
            "looks positions up with google at https://geolocation.example.net/v1/geolocate; \
             atomos-portal.service may call watch, atomos-shell@1.service may call watch and \
             uses; the site's position: 52.52000, 13.40500 within 100 m; \
             the timezone's: 52.50000, 13.36670 within 500000 m"
        );
        let nothing = Settings {
            lookup: None,
            callers: Vec::new(),
            site: None,
            zone: None,
        };
        assert_eq!(
            nothing.said(),
            "looks nothing up; nobody may call; the site's position: none; the timezone's: none"
        );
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
        let refused = |text: &str| Settings::read(text).expect_err("refused");
        assert_eq!(
            refused("caller a.service uses\ncaller a.service watch\n"),
            Error::Twice {
                line: 2,
                setting: "caller"
            }
        );
        for caller in [
            "",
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
                Settings::read(&format!("caller {caller} uses\n")).map(|read| read.callers),
                Ok(vec![Caller {
                    unit: caller.to_owned(),
                    methods: vec![Method::Uses]
                }])
            );
        }
        // What it may call: one or both, each once, read in their order.
        assert_eq!(
            Settings::read("caller a.service uses watch\n").map(|read| read.callers),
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
        let refused = |text: &str| Settings::read(text).expect_err("refused");
        assert_eq!(
            said(&refused("service mls\nurl https://x.example\n")),
            "line 1: \"mls\" is no service: beacondb or google"
        );
        assert_eq!(
            refused("service google\nservice google\n"),
            Error::Twice {
                line: 2,
                setting: "service"
            }
        );
        assert_eq!(
            refused("url https://a.example\nurl https://a.example\n"),
            Error::Twice {
                line: 2,
                setting: "url"
            }
        );
        assert_eq!(
            refused("site 1 2 3\nsite 1 2 3\n"),
            Error::Twice {
                line: 2,
                setting: "site"
            }
        );
        assert_eq!(
            refused("zone 1 2 3\nzone 1 2 3\n"),
            Error::Twice {
                line: 2,
                setting: "zone"
            }
        );
        for url in [
            "http://a.example",
            "https://",
            "https://a.example/?key=1",
            "https://a.example/#x",
            "https://a b",
            "https://a\r",
            "https://a\tb",
        ] {
            assert!(
                matches!(refused(&format!("url {url}")), Error::Url { line: 1, .. }),
                "{url}"
            );
        }
        assert_eq!(refused("site 1 2\n"), Error::Numbers { line: 1 });
        assert_eq!(refused("site 1 2 x\n"), Error::Numbers { line: 1 });
        assert_eq!(
            refused("zone 1 200 3\n"),
            Error::Position {
                line: 1,
                source: position::Error::Longitude(200.0)
            }
        );
        assert_eq!(
            refused("colour blue\n"),
            Error::Unknown {
                line: 1,
                found: "colour blue".to_owned()
            }
        );
        assert_eq!(refused("service beacondb\n"), Error::Unpaired);
        assert_eq!(refused("url https://a.example\n"), Error::Unpaired);
        assert_eq!(
            said(&refused("site 1 2\n")),
            "line 1: a position is a latitude, a longitude and a radius in metres"
        );
        assert_eq!(
            said(&refused("site 1 2 0\n")),
            "line 1: the radius 0 m is not a distance on the Earth"
        );
        assert_eq!(
            refused("x\n").to_string(),
            "line 1: \"x\" is no setting: service, url, caller, site or zone"
        );
        assert_eq!(
            refused("url x\n").to_string(),
            "line 1: \"x\" is no https address without a query"
        );
        assert_eq!(
            Error::Unpaired.to_string(),
            "service and url are written together or not at all"
        );
        assert_eq!(
            Error::Twice {
                line: 2,
                setting: "zone"
            }
            .to_string(),
            "line 2: zone is written twice"
        );
    }
}
