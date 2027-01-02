// SPDX-License-Identifier: Apache-2.0

//! What the build tells the observer of isolation, in a file of its own,
//! [`FILE`]: each network this machine is a client of whose provider keeps
//! its clients apart (Q-492), and the provider's own addresses there.
//! Written by the build with [`Settings::written`] and read by the program
//! with [`Settings::read`] -- one format, both sides.
//!
//! ```text
//! # Written by atomos: ...
//! network lan 192.168.10.1 answers 52:54:00:00:10:01
//! network office 10.20.0.1 10.20.0.2
//! ```
//!
//! After `answers`, the hardware addresses the provider answers with there,
//! where the project names its socket by one (Q-119): the observer judges
//! every neighbour by them alone. A network without them is judged by the
//! hardware address the kernel holds for the provider's own address.
//!
//! A network is named as its interface is on the machine: the network's
//! name, which the networks module gives the interface it is on, read by
//! the one reader of a network card's name ([`InterfaceName::read`]). A line
//! that is empty or begins with `#` is no setting: the build's header, as
//! every file it writes into `/etc` carries one. A line ends at its line
//! feed alone, as [`Settings::written`] ends it, and holds no control
//! character, so that no value reads back other than it was written.

use std::fmt::Write as _;
use std::net::IpAddr;

use atomos_interface_name::InterfaceName;

use super::evidence::HardwareAddress;

/// Where the settings are.
pub const FILE: &str = "/etc/atomos/isolation";

/// One network kept apart by its provider, as this machine is on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kept {
    /// Its name: the name of the interface it is on here.
    pub network: InterfaceName,
    /// The provider's own addresses on it: what this machine's neighbour
    /// table holds the provider's hardware address under. At least one,
    /// each once.
    pub providers: Vec<IpAddr>,
    /// The hardware addresses the provider answers with on it, where the
    /// project names its socket by one: each once, and none where the
    /// project names none.
    pub answers: Vec<HardwareAddress>,
}

/// What the observer is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The networks, each once, in the order the build wrote them.
    pub networks: Vec<Kept>,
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
        /// A network with no provider's address after its name.
        #[error("line {line}: a network without its provider's address")]
        Unprovided {
            /// Its number, from one.
            line: usize,
        },
        /// A network whose name is no interface's, as the one reader of a
        /// network card's name refuses it.
        #[error("line {line}: {network:?} is no interface's name: {refused}")]
        Unnamed {
            /// Its number, from one.
            line: usize,
            /// What was said.
            network: String,
            /// Why it is none.
            refused: atomos_interface_name::Error,
        },
        /// A provider's address that is no IP address.
        #[error("line {line}: {address:?} is no IP address")]
        Unaddressed {
            /// Its number, from one.
            line: usize,
            /// What was said.
            address: String,
        },
        /// A word after `answers` that is no hardware address, or `answers`
        /// with none after it.
        #[error("line {line}: {address:?} is no hardware address")]
        Unanswered {
            /// Its number, from one.
            line: usize,
            /// What was said.
            address: String,
        },
        /// A network said twice, or a provider's address twice on one line.
        #[error("line {line}: {what} is said twice")]
        Twice {
            /// Its number, from one.
            line: usize,
            /// The network, or the address.
            what: String,
        },
        /// No network at all: the build writes the file only where there is
        /// one.
        #[error("no network is named")]
        Empty,
    }
}

impl Settings {
    /// The settings `text` says.
    ///
    /// # Errors
    ///
    /// [`Malformed`], at the first line that is not one, or where no
    /// network is named.
    pub fn read(text: &str) -> Result<Self, Malformed> {
        let mut networks: Vec<Kept> = Vec::new();
        // Lines end at a line feed alone, as `written` ends them: `lines`
        // would take a carriage return before it for part of the end.
        for (number, line) in text.split_terminator('\n').enumerate() {
            let line_number = number + 1;
            if line.chars().any(char::is_control) {
                return Err(Malformed::Control { line: line_number });
            }
            // What atomos writes above the settings, and room between them.
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut words = line.split(' ');
            match words.next() {
                Some("network") => {}
                other => {
                    return Err(Malformed::Unknown {
                        line: line_number,
                        key: other.unwrap_or_default().to_owned(),
                    });
                }
            }
            let named = words.next().unwrap_or_default();
            let network =
                InterfaceName::read(named.as_bytes()).map_err(|refused| Malformed::Unnamed {
                    line: line_number,
                    network: named.to_owned(),
                    refused,
                })?;
            if networks.iter().any(|kept| kept.network == network) {
                return Err(Malformed::Twice {
                    line: line_number,
                    what: network.to_string(),
                });
            }
            let mut providers: Vec<IpAddr> = Vec::new();
            let mut answering = false;
            let mut answers: Vec<HardwareAddress> = Vec::new();
            for word in words {
                if !answering && word == "answers" {
                    answering = true;
                    continue;
                }
                let twice = if answering {
                    let hardware =
                        HardwareAddress::read(word).ok_or_else(|| Malformed::Unanswered {
                            line: line_number,
                            address: word.to_owned(),
                        })?;
                    let twice = answers.contains(&hardware);
                    answers.push(hardware);
                    twice
                } else {
                    let address: IpAddr = word.parse().map_err(|_| Malformed::Unaddressed {
                        line: line_number,
                        address: word.to_owned(),
                    })?;
                    let twice = providers.contains(&address);
                    providers.push(address);
                    twice
                };
                if twice {
                    return Err(Malformed::Twice {
                        line: line_number,
                        what: word.to_owned(),
                    });
                }
            }
            if providers.is_empty() {
                return Err(Malformed::Unprovided { line: line_number });
            }
            if answering && answers.is_empty() {
                return Err(Malformed::Unanswered {
                    line: line_number,
                    address: String::new(),
                });
            }
            networks.push(Kept {
                network,
                providers,
                answers,
            });
        }
        if networks.is_empty() {
            return Err(Malformed::Empty);
        }
        Ok(Self { networks })
    }

    /// The settings as their file holds them: a line for each network.
    #[must_use]
    pub fn written(&self) -> String {
        let mut text = String::new();
        for kept in &self.networks {
            let _ = write!(text, "network {}", kept.network);
            for address in &kept.providers {
                let _ = write!(text, " {address}");
            }
            if !kept.answers.is_empty() {
                text.push_str(" answers");
                for hardware in &kept.answers {
                    let _ = write!(text, " {hardware}");
                }
            }
            text.push('\n');
        }
        text
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use atomos_interface_name::InterfaceName;
    use proptest::prelude::{any, prop, proptest};

    use super::{Kept, Malformed, Settings};
    use crate::isolation::evidence::HardwareAddress;

    fn lan() -> Kept {
        Kept {
            network: InterfaceName::new("lan"),
            answers: Vec::new(),
            providers: vec![IpAddr::V4(Ipv4Addr::new(192, 168, 10, 1))],
        }
    }

    /// Verifies: the observer reads what the build writes (one format, both
    /// sides). Technique: scenario, with the build's header and an address
    /// of either family. Oracle: the settings written.
    #[test]
    fn settings_written_are_read_back_as_they_were() {
        let settings = Settings {
            networks: vec![
                lan(),
                Kept {
                    network: InterfaceName::new("office"),
                    answers: vec![
                        HardwareAddress(vec![0x52, 0x54, 0, 0, 0x20, 1]),
                        HardwareAddress(vec![0x52, 0x54, 0, 0, 0x20, 2]),
                    ],
                    providers: vec![
                        IpAddr::V4(Ipv4Addr::new(10, 20, 0, 1)),
                        IpAddr::V6(Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1)),
                    ],
                },
            ],
        };
        assert_eq!(
            settings.written(),
            "network lan 192.168.10.1\n\
             network office 10.20.0.1 fd00::1 answers 52:54:00:00:20:01 52:54:00:00:20:02\n"
        );
        assert_eq!(Settings::read(&settings.written()), Ok(settings.clone()));
        let headed = format!(
            "# Written by atomos: the networks kept apart.\n\n{}",
            settings.written()
        );
        assert_eq!(Settings::read(&headed), Ok(settings));
    }

    /// Verifies: a file that is not one is refused at its line, naming
    /// why. Technique: partition over every refusal. Oracle: [`Malformed`]'s
    /// variants, one each; a network's name in the test after it.
    #[test]
    fn a_line_that_is_no_setting_is_refused_at_its_line_saying_why() {
        for (text, refused) in [
            (
                "network lan 192.168.10.1\r\n",
                Malformed::Control { line: 1 },
            ),
            (
                "# header\nnetworks lan 192.168.10.1\n",
                Malformed::Unknown {
                    line: 2,
                    key: "networks".to_owned(),
                },
            ),
            (
                " lan\n",
                Malformed::Unknown {
                    line: 1,
                    key: String::new(),
                },
            ),
            ("network lan\n", Malformed::Unprovided { line: 1 }),
            (
                "network lan 192.168.10.300\n",
                Malformed::Unaddressed {
                    line: 1,
                    address: "192.168.10.300".to_owned(),
                },
            ),
            (
                "network lan 192.168.10.1  \n",
                Malformed::Unaddressed {
                    line: 1,
                    address: String::new(),
                },
            ),
            (
                "network lan 10.0.0.1\nnetwork lan 10.0.0.2\n",
                Malformed::Twice {
                    line: 2,
                    what: "lan".to_owned(),
                },
            ),
            (
                "network lan 10.0.0.1 10.0.0.1\n",
                Malformed::Twice {
                    line: 1,
                    what: "10.0.0.1".to_owned(),
                },
            ),
            (
                "network lan 10.0.0.1 answers\n",
                Malformed::Unanswered {
                    line: 1,
                    address: String::new(),
                },
            ),
            (
                "network lan 10.0.0.1 answers 10.0.0.2\n",
                Malformed::Unanswered {
                    line: 1,
                    address: "10.0.0.2".to_owned(),
                },
            ),
            (
                "network lan 10.0.0.1 answers 52:54:00:00:10:01 52:54:00:00:10:01\n",
                Malformed::Twice {
                    line: 1,
                    what: "52:54:00:00:10:01".to_owned(),
                },
            ),
            (
                "network lan answers 52:54:00:00:10:01\n",
                Malformed::Unprovided { line: 1 },
            ),
            ("# only a header\n", Malformed::Empty),
            ("", Malformed::Empty),
        ] {
            assert_eq!(Settings::read(text), Err(refused), "{text:?}");
        }
    }

    /// Verifies: a network's name is refused at its line as the one reader
    /// of a card's name refuses it. Technique: partition -- none, a byte
    /// no name has, a number. Oracle: `atomos_interface_name::Error`'s
    /// variants, one each.
    #[test]
    fn a_network_s_name_no_card_has_is_refused_at_its_line() {
        for (text, refused) in [
            (
                "network\n",
                Malformed::Unnamed {
                    line: 1,
                    network: String::new(),
                    refused: atomos_interface_name::Error::Empty,
                },
            ),
            (
                "network a/b 10.0.0.1\n",
                Malformed::Unnamed {
                    line: 1,
                    network: "a/b".to_owned(),
                    refused: atomos_interface_name::Error::Byte {
                        byte: b'/',
                        offset: 1,
                    },
                },
            ),
            (
                "network 10 10.0.0.1\n",
                Malformed::Unnamed {
                    line: 1,
                    network: "10".to_owned(),
                    refused: atomos_interface_name::Error::Number,
                },
            ),
        ] {
            assert_eq!(Settings::read(text), Err(refused), "{text:?}");
        }
    }

    /// Verifies: a refusal of a network's name says the line, the name and
    /// why the one reader of a card's name refuses it. Technique: error
    /// guessing (a name the kernel takes but a tool reads as an index).
    /// Oracle: CONTRIBUTING section 6, an error names its subject and its
    /// cause.
    #[test]
    fn a_network_s_name_refused_is_said_with_why() {
        let refused = Settings::read("network 1234 10.0.0.1\n").expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(
            said.starts_with("line 1: \"1234\" is no interface's name: a number is"),
            "{said}"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: any settings the build can write read back as they
        /// were. Technique: property over generated networks. Oracle: the
        /// round trip.
        #[test]
        fn any_settings_written_read_back(
            names in prop::collection::btree_set("[a-z][a-z0-9-]{0,14}", 1..5),
            last in prop::collection::vec(any::<u8>(), 1..4),
            answering in prop::collection::vec(any::<u8>(), 0..3),
        ) {
            // `all` and `default` are words, not names.
            proptest::prop_assume!(
                names.iter().all(|name| InterfaceName::read(name.as_bytes()).is_ok())
            );
            let networks: Vec<Kept> = names
                .into_iter()
                .map(|network| Kept {
                    network: InterfaceName::read(network.as_bytes()).expect("a name, as assumed"),
                    answers: answering
                        .iter()
                        .copied()
                        .collect::<std::collections::BTreeSet<u8>>()
                        .into_iter()
                        .map(|octet| HardwareAddress(vec![2, 0, 0, 0, 0, octet]))
                        .collect(),
                    providers: last
                        .iter()
                        .copied()
                        .collect::<std::collections::BTreeSet<u8>>()
                        .into_iter()
                        .map(|octet| IpAddr::V4(Ipv4Addr::new(10, 0, 0, octet)))
                        .collect(),
                })
                .collect();
            let settings = Settings { networks };
            assert_eq!(Settings::read(&settings.written()), Ok(settings));
        }

        /// Verifies: no input makes the reader panic, and whatever it
        /// reads it writes back to what reads the same. Technique: property
        /// over any text. Oracle: the round trip of what was read.
        #[test]
        fn any_text_is_read_or_refused_and_what_is_read_writes_back_alike(text in ".{0,200}") {
            if let Ok(settings) = Settings::read(&text) {
                assert_eq!(Settings::read(&settings.written()), Ok(settings));
            }
        }
    }
}
