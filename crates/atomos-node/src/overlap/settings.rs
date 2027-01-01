// SPDX-License-Identifier: Apache-2.0

//! What the build tells the observer of overlaps, in a file of its own,
//! [`FILE`]: the machine's ways out whose address a DHCP lease hands them,
//! and every prefix each tunnel of the project carries
//! (`atomos_config::schema::Config::carried`). Written by the build with
//! [`Settings::written`] and read by the program with [`Settings::read`] --
//! one format, both sides.
//!
//! ```text
//! # Written by atomos: ...
//! way uplink
//! carried ber-ham 192.168.39.0/24
//! carried ber-ham 192.168.40.0/24
//! ```
//!
//! A way out is named as its interface is on the machine: the network's
//! name, which the networks module gives the interface it is on. A tunnel
//! is named by its interface, and each prefix it carries is its network's,
//! as the build writes it. A line that is empty or begins with `#` is no
//! setting: the build's header. A line ends at its line feed alone, as
//! [`Settings::written`] ends it, and holds no control character, so that
//! no value reads back other than it was written.

use std::fmt::Write as _;

use atomos_ip_address::Prefix;

use crate::isolation::settings::interface_name;

/// Where the settings are.
pub const FILE: &str = "/etc/atomos/overlap";

/// A prefix a tunnel carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Carried<'a> {
    /// The tunnel's interface.
    pub tunnel: &'a str,
    /// The prefix, its network's.
    pub prefix: Prefix,
}

/// What the observer is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The ways out whose address a lease hands them, each once, in the
    /// order the build wrote them.
    pub ways: Vec<String>,
    /// Each tunnel's interface and a prefix it carries, each pair once, in
    /// the order the build wrote them.
    pub carried: Vec<(String, Prefix)>,
}

atomos_error::error! {
    /// Why a settings file is not one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// A line that holds a control character, which no setting has.
        #[error("line {line}: a control character, which no setting has")]
        Control {
            /// Its number, from one.
            line: usize,
        },
        /// A key the observer is never told.
        #[error("line {line}: {key:?} is no setting of the observer's")]
        Unknown {
            /// Its number, from one.
            line: usize,
            /// The key.
            key: String,
        },
        /// A way out or a tunnel whose name is no interface's.
        #[error("line {line}: {name:?} is no interface's name")]
        Unnamed {
            /// Its number, from one.
            line: usize,
            /// What was said.
            name: String,
        },
        /// A prefix that is none, or not its network's.
        #[error("line {line}: {prefix:?} is no network's prefix")]
        Unprefixed {
            /// Its number, from one.
            line: usize,
            /// What was said.
            prefix: String,
        },
        /// A line with words after its last.
        #[error("line {line}: {word:?} follows the line's last word")]
        Trailing {
            /// Its number, from one.
            line: usize,
            /// The first word too many.
            word: String,
        },
        /// A way out, or a tunnel's prefix, said twice.
        #[error("line {line}: {what} is said twice")]
        Twice {
            /// Its number, from one.
            line: usize,
            /// The way out, or the tunnel and its prefix.
            what: String,
        },
        /// No way out, or nothing carried: the build writes the file only where
        /// there are both.
        #[error("no way out and no prefix carried are both named")]
        Empty,
    }
}

impl Settings {
    /// The settings `text` says.
    ///
    /// # Errors
    ///
    /// [`Malformed`], at the first line that is not one, or where no way
    /// out or nothing carried is named.
    pub fn read(text: &str) -> Result<Self, Malformed> {
        let mut settings = Self {
            ways: Vec::new(),
            carried: Vec::new(),
        };
        // Lines end at a line feed alone, as `written` ends them: `lines`
        // would take a carriage return before it for part of the end.
        for (number, line) in text.split_terminator('\n').enumerate() {
            settings.read_line(number + 1, line)?;
        }
        if settings.ways.is_empty() || settings.carried.is_empty() {
            return Err(Malformed::Empty);
        }
        Ok(settings)
    }

    /// The line `line`, of number `number`, added to the settings.
    fn read_line(&mut self, number: usize, line: &str) -> Result<(), Malformed> {
        if line.chars().any(char::is_control) {
            return Err(Malformed::Control { line: number });
        }
        // What atomos writes above the settings, and room between them.
        if line.is_empty() || line.starts_with('#') {
            return Ok(());
        }
        let mut words = line.split(' ');
        let key = words.next().unwrap_or_default();
        let name = |word: Option<&str>| {
            let word = word.unwrap_or_default();
            if interface_name(word) {
                Ok(word.to_owned())
            } else {
                Err(Malformed::Unnamed {
                    line: number,
                    name: word.to_owned(),
                })
            }
        };
        match key {
            "way" => {
                let way = name(words.next())?;
                if self.ways.contains(&way) {
                    return Err(Malformed::Twice {
                        line: number,
                        what: way,
                    });
                }
                self.ways.push(way);
            }
            "carried" => {
                let tunnel = name(words.next())?;
                let said = words.next().unwrap_or_default();
                let prefix = said
                    .parse::<Prefix>()
                    .ok()
                    .filter(|prefix| *prefix == prefix.network())
                    .ok_or_else(|| Malformed::Unprefixed {
                        line: number,
                        prefix: said.to_owned(),
                    })?;
                if self.carried.contains(&(tunnel.clone(), prefix)) {
                    return Err(Malformed::Twice {
                        line: number,
                        what: format!("{tunnel} {prefix}"),
                    });
                }
                self.carried.push((tunnel, prefix));
            }
            _ => {
                return Err(Malformed::Unknown {
                    line: number,
                    key: key.to_owned(),
                });
            }
        }
        match words.next() {
            Some(word) => Err(Malformed::Trailing {
                line: number,
                word: word.to_owned(),
            }),
            None => Ok(()),
        }
    }

    /// Every prefix carried, with its tunnel.
    pub fn carried(&self) -> impl Iterator<Item = Carried<'_>> {
        self.carried.iter().map(|(tunnel, prefix)| Carried {
            tunnel,
            prefix: *prefix,
        })
    }

    /// The settings as their file holds them: a line for each way out,
    /// then one for each prefix carried.
    #[must_use]
    pub fn written(&self) -> String {
        let mut text = String::new();
        for way in &self.ways {
            let _ = writeln!(text, "way {way}");
        }
        for (tunnel, prefix) in &self.carried {
            let _ = writeln!(text, "carried {tunnel} {prefix}");
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use atomos_ip_address::Prefix;
    use proptest::prelude::{any, prop, proptest};

    use super::{Malformed, Settings};

    fn prefix(text: &str) -> Prefix {
        text.parse().expect("a prefix")
    }

    fn linked() -> Settings {
        Settings {
            ways: vec!["uplink".to_owned(), "lte".to_owned()],
            carried: vec![
                ("ber-ham".to_owned(), prefix("192.168.39.0/24")),
                ("ber-ham".to_owned(), prefix("192.168.40.0/24")),
                ("vpn".to_owned(), prefix("10.8.0.0/24")),
            ],
        }
    }

    /// Verifies: the observer reads what the build writes (one format, both
    /// sides), with the build's header above it. Technique: scenario.
    /// Oracle: the settings written.
    #[test]
    fn settings_written_are_read_back_as_they_were() {
        let settings = linked();
        assert_eq!(
            settings.written(),
            "way uplink\nway lte\ncarried ber-ham 192.168.39.0/24\n\
             carried ber-ham 192.168.40.0/24\ncarried vpn 10.8.0.0/24\n"
        );
        assert_eq!(Settings::read(&settings.written()), Ok(settings.clone()));
        let headed = format!(
            "# Written by atomos: the ways out and what the tunnels carry.\n\n{}",
            settings.written()
        );
        assert_eq!(Settings::read(&headed), Ok(settings));
    }

    /// Verifies: a file that is not one is refused at its line, naming
    /// why. Technique: partition over every refusal. Oracle: [`Malformed`]'s
    /// variants, one each.
    #[test]
    fn a_line_that_is_no_setting_is_refused_at_its_line_saying_why() {
        let carried = "carried ber-ham 192.168.39.0/24\n";
        for (text, refused) in [
            (
                format!("way uplink\r\n{carried}"),
                Malformed::Control { line: 1 },
            ),
            (
                format!("# header\nways uplink\n{carried}"),
                Malformed::Unknown {
                    line: 2,
                    key: "ways".to_owned(),
                },
            ),
            (
                format!("way up/link\n{carried}"),
                Malformed::Unnamed {
                    line: 1,
                    name: "up/link".to_owned(),
                },
            ),
            (
                "way uplink\ncarried 192.168.39.0/24\n".to_owned(),
                Malformed::Unnamed {
                    line: 2,
                    name: "192.168.39.0/24".to_owned(),
                },
            ),
            (
                "way uplink\ncarried ber-ham 192.168.39.1/24\n".to_owned(),
                Malformed::Unprefixed {
                    line: 2,
                    prefix: "192.168.39.1/24".to_owned(),
                },
            ),
            (
                "way uplink\ncarried ber-ham\n".to_owned(),
                Malformed::Unprefixed {
                    line: 2,
                    prefix: String::new(),
                },
            ),
            (
                format!("way uplink now\n{carried}"),
                Malformed::Trailing {
                    line: 1,
                    word: "now".to_owned(),
                },
            ),
            (
                format!("way uplink\nway uplink\n{carried}"),
                Malformed::Twice {
                    line: 2,
                    what: "uplink".to_owned(),
                },
            ),
            (
                format!("way uplink\n{carried}{carried}"),
                Malformed::Twice {
                    line: 3,
                    what: "ber-ham 192.168.39.0/24".to_owned(),
                },
            ),
            (carried.to_owned(), Malformed::Empty),
            ("way uplink\n".to_owned(), Malformed::Empty),
            (String::new(), Malformed::Empty),
        ] {
            assert_eq!(Settings::read(&text), Err(refused), "{text:?}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: whatever the build writes reads back as itself, and
        /// any text is read or refused, never more. Technique: property
        /// over settings and over any text. Oracle: the round trip.
        #[test]
        fn any_settings_read_back_and_any_text_is_read_or_refused(
            ways in prop::collection::btree_set("[a-z][a-z0-9-]{0,14}", 1..4),
            carried in prop::collection::btree_set(
                ("[a-z][a-z0-9-]{0,14}", any::<u32>(), 8_u8..=32),
                1..6,
            ),
            text in any::<String>(),
        ) {
            let settings = Settings {
                ways: ways.into_iter().collect(),
                carried: carried
                    .into_iter()
                    .map(|(tunnel, address, length)| {
                        let address = std::net::Ipv4Addr::from(address).into();
                        let prefix = Prefix::new(address, length).expect("a length of IPv4");
                        (tunnel, prefix.network())
                    })
                    .fold(Vec::new(), |mut kept, pair| {
                        if !kept.contains(&pair) {
                            kept.push(pair);
                        }
                        kept
                    }),
            };
            assert_eq!(Settings::read(&settings.written()), Ok(settings));
            if let Ok(read) = Settings::read(&text) {
                assert_eq!(Settings::read(&read.written()), Ok(read));
            }
        }
    }
}
