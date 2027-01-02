// SPDX-License-Identifier: Apache-2.0

//! What the build tells the service, in the file it writes beside it: a line
//! for each setting, its name, a space, its value, as
//! [`atomos_setting_lines`] reads and writes every such file (decision
//! 0367) -- written by the build with [`Settings::written`] and read by the
//! program with [`read`], one type both sides, the writer writing nothing
//! the program would read as other settings. Names only and never a
//! secret -- the password or key comes as the credential the keyring gives
//! the unit (decision 0033).

use std::time::Duration;

use atomos_interface_name::InterfaceName;

/// Where the build writes it: the interface's, which the build names too.
pub const FILE: &str = atomos_dyndns_interface::SETTINGS;

/// How the record is kept, and where.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Keeping {
    /// The `nic/update` request, as this account.
    Dyndns2 {
        /// The update URL.
        server: String,
        /// The account.
        username: String,
    },
    /// A signed DNS UPDATE to the zone's primary server.
    Rfc2136 {
        /// The server, as the block writes it.
        server: String,
        /// The name of the key the server shares.
        key_name: String,
    },
}

/// Where the address comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// The public network's interface, its name read once.
    Interface(InterfaceName),
    /// An HTTPS service, asked every so often.
    Asked {
        /// What to ask.
        url: String,
        /// How often.
        every: Duration,
    },
}

impl Source {
    /// What it is called where the program says where an address came from:
    /// the interface, or the URL.
    #[must_use]
    pub fn named(&self) -> &str {
        match self {
            Self::Interface(name) => name.as_str(),
            Self::Asked { url, .. } => url,
        }
    }

    /// What the program says when it learns `address` from here: once each
    /// time it changes, and what the machine's claims ask its journal for.
    #[must_use]
    pub fn learned(&self, address: impl std::fmt::Display) -> String {
        format!("the address is {address}, as {} says", self.named())
    }
}

/// Everything the service is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The name kept.
    pub domain: String,
    /// How, and where.
    pub keeping: Keeping,
    /// Where the address comes from.
    pub source: Source,
}

impl Settings {
    /// What the program says it does, once, as it starts: every setting as
    /// it read it -- what the machine's claims are asked against, as `sshd
    /// -T` is for SSH's. A URL is said as atomos says every address a
    /// person wrote ([`atomos_uri::Written`]): without a user, a password,
    /// a query or a fragment, which may be a secret the journal keeps.
    #[must_use]
    pub fn said(&self) -> String {
        let (protocol, server, account) = match &self.keeping {
            Keeping::Dyndns2 { server, username } => (
                "dyndns2",
                atomos_uri::Written::read(server.as_str()).to_string(),
                format!("as {username}"),
            ),
            Keeping::Rfc2136 { server, key_name } => (
                "rfc2136",
                server.clone(),
                format!("with the key {key_name}"),
            ),
        };
        let source = match &self.source {
            Source::Interface(name) => {
                format!("{name}'s own, as the kernel announces each change")
            }
            Source::Asked { url, every } => format!(
                "what {} answers, asked every {} seconds",
                atomos_uri::Written::read(url.as_str()),
                every.as_secs()
            ),
        };
        format!(
            "keeps {} by {protocol} at {server} {account}; the address is {source}",
            self.domain
        )
    }
}

atomos_error::error! {
    /// What is wrong with the file: the line, or the setting that is missing.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A file that is no file of settings, or says too much or too little.
        #[error("{FILE}")]
        Lines(#[from] atomos_setting_lines::Error),
        /// A protocol there is none of.
        #[error("{FILE}, line {line}: {protocol:?} is no protocol")]
        Protocol {
            /// The line, counted from one.
            line: usize,
            /// What it says.
            protocol: String,
        },
        /// `every` that is not a number.
        #[error("{FILE}, line {line}: every is a number of seconds")]
        Every {
            /// The line, counted from one.
            line: usize,
        },
        /// An interface that is no interface's name.
        #[error("{FILE}, line {line}: the interface {name:?}: {refused}")]
        Interface {
            /// The line, counted from one.
            line: usize,
            /// The name, as the line says it.
            name: String,
            /// Why the name is none.
            refused: atomos_interface_name::Error,
        },
    }
}

/// The file, read.
///
/// # Errors
///
/// [`Error`]: the line that is wrong, or the setting that is missing.
pub fn read(input: &[u8]) -> Result<Settings, Error> {
    let mut lines = atomos_setting_lines::read(input)?;
    let protocol = lines.one("protocol")?;
    let server = lines.one("server")?.value.to_owned();
    let keeping = match protocol.value {
        "dyndns2" => Keeping::Dyndns2 {
            server,
            username: lines.one("username")?.value.to_owned(),
        },
        "rfc2136" => Keeping::Rfc2136 {
            server,
            key_name: lines.one("key_name")?.value.to_owned(),
        },
        other => {
            return Err(Error::Protocol {
                line: protocol.line,
                protocol: other.to_owned(),
            });
        }
    };
    let source =
        if let Some(url) = lines.optional("address_from")? {
            let every = lines.one("every")?;
            let seconds = every
                .value
                .parse()
                .map_err(|_| Error::Every { line: every.line })?;
            Source::Asked {
                url: url.value.to_owned(),
                every: Duration::from_secs(seconds),
            }
        } else {
            let interface = lines.one("interface")?;
            Source::Interface(InterfaceName::read(interface.value.as_bytes()).map_err(
                |refused| Error::Interface {
                    line: interface.line,
                    name: interface.value.to_owned(),
                    refused,
                },
            )?)
        };
    let domain = lines.one("domain")?.value.to_owned();
    lines.end()?;
    Ok(Settings {
        domain,
        keeping,
        source,
    })
}

atomos_error::error! {
    /// What the writer refuses: settings [`read`] would read as other settings.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unwritable {
        /// A value no line holds.
        #[error(transparent)]
        Line(#[from] atomos_setting_lines::Unwritable),
        /// An interval of a fraction of a second, which `every` cannot say: it
        /// is a whole number of seconds.
        #[error("every {every:?} is no whole number of seconds")]
        Every {
            /// The interval.
            every: Duration,
        },
    }
}

impl Settings {
    /// The file [`read`] reads back as these settings: the protocol, the
    /// server, the account or the key's name, the domain, and where the
    /// address comes from. Every value a line holds reads back as itself
    /// but an interval, which reads as whole seconds: one of a fraction is
    /// refused rather than written as another.
    ///
    /// # Errors
    ///
    /// [`Unwritable::Line`] for a value no line holds,
    /// [`Unwritable::Every`] for an interval of a fraction of a second.
    pub fn written(&self) -> Result<String, Unwritable> {
        let mut writer = atomos_setting_lines::Writer::default();
        let (protocol, server, account) = match &self.keeping {
            Keeping::Dyndns2 { server, username } => ("dyndns2", server, ("username", username)),
            Keeping::Rfc2136 { server, key_name } => ("rfc2136", server, ("key_name", key_name)),
        };
        writer
            .setting("protocol", protocol)?
            .setting("server", server)?
            .setting(account.0, account.1)?
            .setting("domain", &self.domain)?;
        match &self.source {
            Source::Asked { url, every } => {
                if every.subsec_nanos() != 0 {
                    return Err(Unwritable::Every { every: *every });
                }
                writer
                    .setting("address_from", url)?
                    .setting("every", &every.as_secs().to_string())?;
            }
            Source::Interface(name) => {
                writer.setting("interface", name.as_str())?;
            }
        }
        Ok(writer.finish())
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_interface_name::InterfaceName;

    use super::{Error, Keeping, Settings, Source, Unwritable, read};

    fn behind_nat() -> Settings {
        Settings {
            domain: "office.example.com".to_owned(),
            keeping: Keeping::Dyndns2 {
                server: "https://d.example/nic/update".to_owned(),
                username: "office".to_owned(),
            },
            source: Source::Asked {
                url: "https://checkip.example.net".to_owned(),
                every: Duration::from_secs(300),
            },
        }
    }

    /// Verifies: REQ-SETTINGLINES-7. Technique: partition. Oracle:
    /// specification -- each protocol and each source, written by the
    /// build's writer, is the file the service reads back as the same
    /// settings, and says what it read.
    #[test]
    fn what_the_build_writes_is_what_the_service_reads() {
        let interface = Settings {
            domain: "office.example.com".to_owned(),
            keeping: Keeping::Rfc2136 {
                server: "ns1.example.net:5353".to_owned(),
                key_name: "office-update.example.net".to_owned(),
            },
            source: Source::Interface(InterfaceName::new("uplink")),
        };
        let written = interface.written().expect("written");
        assert_eq!(
            written,
            "protocol rfc2136\nserver ns1.example.net:5353\nkey_name office-update.example.net\n\
             domain office.example.com\ninterface uplink\n"
        );
        assert_eq!(
            read(format!("# Written by atomos.\n{written}").as_bytes()),
            Ok(interface.clone())
        );
        assert_eq!(
            interface.said(),
            "keeps office.example.com by rfc2136 at ns1.example.net:5353 with the key \
             office-update.example.net; the address is uplink's own, as the kernel announces \
             each change"
        );
        let asked = behind_nat();
        let written = asked.written().expect("written");
        assert_eq!(
            written,
            "protocol dyndns2\nserver https://d.example/nic/update\nusername office\n\
             domain office.example.com\naddress_from https://checkip.example.net\nevery 300\n"
        );
        assert_eq!(read(written.as_bytes()), Ok(asked.clone()));
        assert_eq!(
            asked.said(),
            "keeps office.example.com by dyndns2 at https://d.example/nic/update as office; \
             the address is what https://checkip.example.net answers, asked every 300 seconds"
        );
        // A token in a URL's query is sent, never said: the journal keeps
        // what the program says.
        let tokened = Settings {
            keeping: Keeping::Dyndns2 {
                server: "https://d.example/nic/update?key=S3CRETKEY".to_owned(),
                username: "office".to_owned(),
            },
            source: Source::Asked {
                url: "https://checkip.example.net/?token=S3CRETTOKEN".to_owned(),
                every: Duration::from_secs(300),
            },
            ..behind_nat()
        };
        assert_eq!(
            tokened.said(),
            "keeps office.example.com by dyndns2 at https://d.example/nic/update, with a query \
             (not shown) as office; the address is what https://checkip.example.net/, with a \
             query (not shown) answers, asked every 300 seconds"
        );
        // An `@` in a query is a valid address, which the program says
        // without advice on how to write it: that is a refusal's to give.
        let mailed = Settings {
            source: Source::Asked {
                url: "https://checkip.example.net/?email=ops@example.org".to_owned(),
                every: Duration::from_secs(300),
            },
            ..behind_nat()
        };
        assert_eq!(
            mailed.said(),
            "keeps office.example.com by dyndns2 at https://d.example/nic/update as office; \
             the address is what an address holding `@` where no user stands (not shown), with \
             a query (not shown) answers, asked every 300 seconds"
        );
    }

    /// Verifies: REQ-SETTINGLINES-3, REQ-SETTINGLINES-5, REQ-SETTINGLINES-6.
    /// Technique: partition. Oracle: specification --
    /// a protocol there is none of, a setting missing, said twice or not
    /// read for the protocol and source, a number that is none, and a
    /// value no line holds are each refused by what they are.
    #[test]
    fn a_file_that_says_too_little_or_too_much_is_refused_by_name() {
        let refused = |text: &str| {
            read(text.as_bytes())
                .map_err(|error| atomos_error::said(&error))
                .expect_err("refused")
        };
        assert_eq!(
            refused("protocol nsupdate\nserver a\n"),
            format!("{}, line 1: \"nsupdate\" is no protocol", super::FILE)
        );
        assert_eq!(
            refused("protocol dyndns2\nserver a\n"),
            format!("{}: username is not said", super::FILE)
        );
        assert_eq!(
            refused("protocol x\nprotocol y\n"),
            format!("{}: line 2 says protocol again", super::FILE)
        );
        assert_eq!(
            refused("protocol\n"),
            format!(
                "{}: line 1 is not a name of lower-case letters, digits and `_`, a space and a \
                 value",
                super::FILE
            )
        );
        let written = behind_nat().written().expect("written");
        assert_eq!(
            read(written.replace("every 300", "every often").as_bytes()),
            Err(Error::Every { line: 6 })
        );
        // A way the program was not told to take: an interface beside the
        // address asked for.
        assert_eq!(
            refused(&format!("{written}interface uplink\n")),
            format!(
                "{}: line 7 says \"interface\", which is no setting read here",
                super::FILE
            )
        );
        assert_eq!(
            Error::Every { line: 6 }.to_string(),
            format!("{}, line 6: every is a number of seconds", super::FILE)
        );
        // An interface no card can be named, refused at its line by the one
        // reader of a card's name, saying why.
        let interface = "protocol dyndns2\nserver s\nusername u\ndomain d\ninterface wan/0\n";
        assert_eq!(
            read(interface.as_bytes()),
            Err(Error::Interface {
                line: 5,
                name: "wan/0".to_owned(),
                refused: atomos_interface_name::Error::Byte {
                    byte: b'/',
                    offset: 3
                }
            })
        );
        assert_eq!(
            refused(interface),
            format!(
                "{}, line 5: the interface \"wan/0\": `/` at offset 3 is in no interface's name: \
                 the kernel names a \
                 directory of each interface after it, and a slash divides a path",
                super::FILE
            )
        );
        let mut unwritable = behind_nat();
        unwritable.domain = "office.example.com\n".to_owned();
        assert!(matches!(unwritable.written(), Err(Unwritable::Line(_))));
    }

    /// Verifies: REQ-SETTINGLINES-7. Technique: boundary. Oracle:
    /// specification -- an interval of whole seconds is written, one a
    /// nanosecond past them, which the service would read as the whole
    /// seconds, is refused.
    #[test]
    fn an_interval_of_a_fraction_of_a_second_is_never_written() {
        let mut fraction = behind_nat();
        fraction.source = Source::Asked {
            url: "https://checkip.example.net".to_owned(),
            every: Duration::new(300, 1),
        };
        assert_eq!(
            fraction.written(),
            Err(Unwritable::Every {
                every: Duration::new(300, 1)
            })
        );
        assert_eq!(
            Unwritable::Every {
                every: Duration::new(1, 500_000_000)
            }
            .to_string(),
            "every 1.5s is no whole number of seconds"
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-SETTINGLINES-7. Technique: property. Oracle:
        /// relation -- any settings of either protocol and either source,
        /// every value a line holds, written by the build's writer, read
        /// back as themselves.
        #[test]
        fn any_settings_written_read_back_as_themselves(
            rfc2136 in proptest::bool::ANY,
            asked in proptest::option::of(0_u64..=86_400),
            values in proptest::array::uniform4("[^\\p{Cc} ]([^\\p{Cc}]{0,16}[^\\p{Cc} ])?"),
            card in "[!-$&-.0-9;-~]{1,15}",
        ) {
            // The interface a name the reader takes, as only such a name
            // is an interface's setting: printable ASCII but the bytes no
            // name has, a word or a number now and then refused.
            let card = InterfaceName::read(card.as_bytes()).ok();
            proptest::prop_assume!(card.is_some());
            let [domain, server, account, source] = values;
            let settings = Settings {
                domain,
                keeping: if rfc2136 {
                    Keeping::Rfc2136 { server, key_name: account }
                } else {
                    Keeping::Dyndns2 { server, username: account }
                },
                source: match asked {
                    Some(seconds) => Source::Asked {
                        url: source,
                        every: Duration::from_secs(seconds),
                    },
                    None => Source::Interface(card.expect("a name, as assumed")),
                },
            };
            let written = settings.written().expect("written");
            proptest::prop_assert_eq!(read(written.as_bytes()), Ok(settings));
        }

        /// Verifies: REQ-SETTINGLINES-7. Technique:
        /// property. Oracle: relation -- for any settings of either
        /// protocol and either source, any text in each value, control
        /// characters, spaces and nothing at all among them, and any
        /// interval to the nanosecond, what the writer writes the service
        /// reads back as the same settings, and what it refuses is a file
        /// the service refuses, or reads as other settings, where the values
        /// are laid out by hand as the form says.
        #[test]
        fn the_writer_writes_exactly_what_the_service_reads_back(
            rfc2136 in proptest::bool::ANY,
            asked in proptest::option::of((0_u64..=600, proptest::sample::select(vec![0_u32, 1, 500_000_000]))),
            values in proptest::array::uniform4("[a-z \\t\\r\\n\\u{85}\\u{e9}]{0,4}"),
            card in "[!-$&-.0-9;-~]{1,15}",
        ) {
            // The interface a name the reader takes, as only such a name
            // is an interface's setting: printable ASCII but the bytes no
            // name has, a word or a number now and then refused.
            let card = InterfaceName::read(card.as_bytes()).ok();
            proptest::prop_assume!(card.is_some());
            let [domain, server, account, source] = values;
            let settings = Settings {
                domain,
                keeping: if rfc2136 {
                    Keeping::Rfc2136 { server, key_name: account }
                } else {
                    Keeping::Dyndns2 { server, username: account }
                },
                source: match asked {
                    Some((seconds, nanoseconds)) => Source::Asked {
                        url: source,
                        every: Duration::new(seconds, nanoseconds),
                    },
                    None => Source::Interface(card.expect("a name, as assumed")),
                },
            };
            let (protocol, server, account) = match &settings.keeping {
                Keeping::Dyndns2 { server, username } => ("dyndns2", server, format!("username {username}")),
                Keeping::Rfc2136 { server, key_name } => ("rfc2136", server, format!("key_name {key_name}")),
            };
            let source = match &settings.source {
                // Whole seconds, all the form says of an interval.
                Source::Asked { url, every } => {
                    format!("address_from {url}\nevery {}\n", every.as_secs())
                }
                Source::Interface(name) => format!("interface {name}\n"),
            };
            let by_hand = format!(
                "protocol {protocol}\nserver {server}\n{account}\ndomain {}\n{source}",
                settings.domain
            );
            if let Ok(written) = settings.written() {
                proptest::prop_assert_eq!(read(written.as_bytes()), Ok(settings));
            } else {
                proptest::prop_assert_ne!(read(by_hand.as_bytes()), Ok(settings));
            }
        }
    }
}
