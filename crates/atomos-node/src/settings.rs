// SPDX-License-Identifier: Apache-2.0

//! What the build tells the shipper, in a file of its own, [`FILE`]: where
//! the project's telemetry is received, the file that holds the one
//! authority the receiver is checked against -- the project's root, or the
//! receiver's own authority, as the project names it, where it is outside the
//! project's domain -- the coding its requests are sent in, where the
//! machine's journal is, and the providers of metrics it reads -- each by
//! its interface, its socket in
//! `/run/systemd/report/` ([`atomos_metrics::socket`]), named by the
//! configuration that installs it, never found by looking through the
//! directory. Written by the build with [`Settings::written`] and read by
//! the program with [`Settings::read`] -- one format, both sides, and both of
//! the agent's units -- and the writer writing nothing the reader refuses.
//!
//! ```text
//! # Written by atomos: ...
//! to https://telemetry.example.org:4318
//! root /usr/local/share/ca-certificates/atomos-instance.crt
//! coding zstd
//! journal /var/log/journal
//! sources de.ts13.atomos.Brake de.ts13.atomos.FeedsSets
//! ```
//!
//! A receiver outside the project's domain is named by its authority's
//! file under the key `authority` instead of `root`: it is no server of
//! atomos's, and asked as every such server is (decision 0066 as amended
//! by D-20261227-1555-8).
//!
//! Each a line of [`atomos_setting_lines`]' form (decision 0367): a line
//! that is empty or begins with `#` is no setting -- the build's header,
//! as every file it writes into `/etc` carries one; a line ends at its line
//! feed alone and holds no control character, a carriage return a
//! character of its line refused there, as the build refuses such an
//! address at its line of the configuration. Names only, never a secret:
//! the certificate the machine shows the receiver, and its key, are a
//! credential the keyring gives the unit ([`CREDENTIAL`]).

use atomos_http::coding::Coding;

/// Where the settings of the journal's shipper are.
pub const FILE: &str = "/etc/atomos/telemetry";

/// Where the settings of the security events' shipper are: the same
/// settings, of the project's security receiver (`telemetry.security`).
pub const SECURITY_FILE: &str = "/etc/atomos/telemetry-security";

/// The name of the credential the keyring gives the shipper's unit: the
/// machine's certificate for the receiver, the chain above it, and its key,
/// in PEM.
pub const CREDENTIAL: &str = "telemetry-client";

/// The days before a machine's certificate ends from which a build issues
/// it again, and the shipper warns that it is near its end: a month, so
/// that a machine built at least monthly -- as a security update builds
/// it -- never ships under a certificate that ended.
pub const RENEWED_WITHIN: i64 = 30;

/// The path OTLP/HTTP's logs are sent to, after the receiver's address
/// (the OTLP specification's default for logs).
pub const LOGS: &str = "/v1/logs";

/// The path OTLP/HTTP's metrics are sent to, after the receiver's address
/// (the OTLP specification's default for metrics).
pub const METRICS: &str = "/v1/metrics";

/// Where journald keeps a journal that outlives a boot.
pub const PERSISTENT: &str = "/var/log/journal";

/// Where it keeps one in memory.
pub const VOLATILE: &str = "/run/log/journal";

/// What the shipper is told.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The receiver's address: `https://`, a host, a port where it is not
    /// 443, and a path where the receiver is under one.
    pub to: String,
    /// The file that holds the one authority whose certificate the
    /// receiver is taken by, in PEM, and by no authority the machine's
    /// store holds besides (decision 0122, item 7): the project's root,
    /// where the receiver is the project's own service under its domain,
    /// certified by the project's CA (§12f); the file the build puts the
    /// project's `telemetry.authority` in, where it is
    /// outside the domain and the project names its authority. An absolute
    /// path.
    pub root: String,
    /// Whether `root` is the authority of a receiver outside the project's
    /// domain -- a server that is not atomos's, asked as every such server
    /// is, with the post-quantum exchange of the middle level as well --
    /// rather than the project's root, whose receiver is asked as atomos's
    /// machines ask each other: the key `authority` rather than `root`.
    pub outside: bool,
    /// The coding every request is sent in, at the level atomos-http's
    /// table sends it: Zstandard, where the receiver is the project's own
    /// service under its domain -- its stores, `VictoriaLogs` and
    /// `VictoriaMetrics`, decode `zstd` in the releases the project runs
    /// (`VictoriaLogs` v1.40.0 and `VictoriaMetrics` v1.158.0, whose OTLP
    /// paths take `zstd`, `gzip`, `deflate` and `snappy` by
    /// `protoparserutil.ReadUncompressedData`, and vmauth hands a body and
    /// its `Content-Encoding` on as they came; the telemetry module's build
    /// refuses where a store's release does not),
    /// and it is 2 to 29 % smaller than gzip -6 in an eighth to two thirds
    /// of its processor time (measurement 0455); gzip, the one coding the
    /// OTLP specification asks every receiver to take, where the receiver
    /// is outside the domain and may be any receiver of OTLP's; `identity`,
    /// sent as it is, which the build never writes. As each is written; a
    /// file that names none is refused, as the build always writes one.
    pub coding: Coding,
    /// The directory journald keeps the journal in, [`PERSISTENT`] or
    /// [`VOLATILE`], the machine's ID's directory under it.
    pub journal: String,
    /// The providers whose metrics are read and shipped, in order: each by
    /// its interface, its socket in `/run/systemd/report/`. None where the
    /// machine runs no provider, and the line is not written.
    pub sources: Vec<String>,
}

atomos_error::error! {
    /// Why a settings file is not one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// A file that is no file of settings, or says a setting twice, or
        /// leaves one out, or says one the shipper is never told.
        #[error(transparent)]
        Lines(#[from] atomos_setting_lines::Error),
        /// A receiver's address that is no `https://` address: another scheme,
        /// no host, or white space in it.
        #[error("{to:?} is no https:// address")]
        Unaddressed {
            /// What was said.
            to: String,
        },
        /// A root's file that is named by no absolute path.
        #[error("{root:?} is no absolute path")]
        Unrooted {
            /// What was said.
            root: String,
        },
        /// A provider that is no interface's name, or one named twice.
        #[error("{interface:?} is no interface's name, or is named twice")]
        Unsourced {
            /// What was said.
            interface: String,
        },
        /// A coding requests are not sent in: none of `zstd`, `gzip` and
        /// `identity`, as they are written.
        #[error("{coding:?} is none of zstd, gzip and identity")]
        Uncoded {
            /// What was said.
            coding: String,
        },
        /// A journal's directory that is neither of journald's.
        #[error("{journal:?} is neither {PERSISTENT} nor {VOLATILE}")]
        Elsewhere {
            /// What was said.
            journal: String,
        },
    }
}

atomos_error::error! {
    /// What the writer refuses: settings [`Settings::read`] would refuse.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unwritable {
        /// A value no line holds.
        #[error(transparent)]
        Line(#[from] atomos_setting_lines::Unwritable),
        /// Settings the shipper would refuse as it reads them.
        #[error("the shipper would refuse these settings")]
        Refused(#[source] Malformed),
    }
}

impl Settings {
    /// The settings `input` says.
    ///
    /// # Errors
    ///
    /// [`Malformed`], at the first line that is not one, or naming what is
    /// missing or not as it must be.
    pub fn read(input: &[u8]) -> Result<Self, Malformed> {
        let mut lines = atomos_setting_lines::read(input)?;
        let to = lines.one("to")?.value.to_owned();
        // One authority the receiver is taken by: the project's root, or
        // the outside one the project names (decision 0122) -- never both.
        let (root, outside) = match (lines.optional("root")?, lines.optional("authority")?) {
            (Some(root), None) => (root.value.to_owned(), false),
            (None, Some(authority)) => (authority.value.to_owned(), true),
            (None, None) => {
                return Err(atomos_setting_lines::Error::Missing { name: "root" }.into());
            }
            (Some(root), Some(authority)) => {
                return Err(atomos_setting_lines::Error::Repeated {
                    line: root.line.max(authority.line),
                    name: "authority",
                }
                .into());
            }
        };
        let journal = lines.one("journal")?.value.to_owned();
        let coding = lines
            .optional("coding")?
            .map(|setting| setting.value.to_owned());
        let sources = lines
            .optional("sources")?
            .map(|setting| setting.value.to_owned());
        lines.end()?;
        if !to.starts_with("https://")
            || to.len() == "https://".len()
            || to.chars().any(char::is_whitespace)
        {
            return Err(Malformed::Unaddressed { to });
        }
        if !root.starts_with('/') {
            return Err(Malformed::Unrooted { root });
        }
        if journal != PERSISTENT && journal != VOLATILE {
            return Err(Malformed::Elsewhere { journal });
        }
        let said = coding.ok_or(Malformed::Lines(atomos_setting_lines::Error::Missing {
            name: "coding",
        }))?;
        let coding = Coding::ALL
            .into_iter()
            .find(|coding| coding.word() == said)
            .ok_or(Malformed::Uncoded { coding: said })?;
        let mut interfaces: Vec<String> = Vec::new();
        if let Some(sources) = sources {
            for interface in sources.split(' ') {
                if !atomos_metrics::name::is_interface(interface)
                    || interfaces.iter().any(|named| named == interface)
                {
                    return Err(Malformed::Unsourced {
                        interface: interface.to_owned(),
                    });
                }
                interfaces.push(interface.to_owned());
            }
        }
        Ok(Self {
            to,
            root,
            outside,
            coding,
            journal,
            sources: interfaces,
        })
    }

    /// The settings as their file holds them: written by the one writer of
    /// the form and held to the shipper's own reader, so that nothing it
    /// refuses is written.
    ///
    /// # Errors
    ///
    /// [`Unwritable::Line`] for a value no line holds,
    /// [`Unwritable::Refused`] for one the shipper refuses -- an address,
    /// a root or a journal that is none of its kind.
    pub fn written(&self) -> Result<String, Unwritable> {
        let mut writer = atomos_setting_lines::Writer::default();
        writer
            .setting("to", &self.to)?
            .setting(if self.outside { "authority" } else { "root" }, &self.root)?
            .setting("coding", self.coding.word())?
            .setting("journal", &self.journal)?;
        if !self.sources.is_empty() {
            writer.setting("sources", &self.sources.join(" "))?;
        }
        let text = writer.finish();
        Self::read(text.as_bytes()).map_err(Unwritable::Refused)?;
        Ok(text)
    }

    /// Where OTLP/HTTP's logs are sent: the receiver's address, its path
    /// with [`LOGS`] after it.
    #[must_use]
    pub fn logs(&self) -> String {
        format!("{}{LOGS}", self.to.trim_end_matches('/'))
    }

    /// Where OTLP/HTTP's metrics are sent: the receiver's address, its
    /// path with [`METRICS`] after it.
    #[must_use]
    pub fn metrics(&self) -> String {
        format!("{}{METRICS}", self.to.trim_end_matches('/'))
    }
}

#[cfg(test)]
mod tests {
    use atomos_setting_lines::Error as Lines;

    use super::{Coding, Malformed, PERSISTENT, Settings, Unwritable, VOLATILE};

    /// Where a machine of a project keeps the project's root (the `trust`
    /// module), as the build names it.
    const ROOT: &str = "/usr/local/share/ca-certificates/atomos-instance.crt";

    /// Verifies: REQ-SETTINGLINES-7. Technique: partition. Oracle:
    /// specification -- both journals' settings, as the build writes them,
    /// read back as written, whatever order the file says them in.
    #[test]
    fn settings_written_are_read_back_as_they_were() {
        for (journal, coding) in [(PERSISTENT, Coding::Zstd), (VOLATILE, Coding::Gzip)] {
            let settings = Settings {
                to: "https://telemetry.example.org:4318/insert/opentelemetry/".to_owned(),
                root: ROOT.to_owned(),
                outside: false,
                coding,
                journal: journal.to_owned(),
                sources: vec![
                    "de.ts13.atomos.Brake".to_owned(),
                    "io.systemd.Manager".to_owned(),
                ],
            };
            let written = settings.written().expect("written");
            assert_eq!(Settings::read(written.as_bytes()), Ok(settings.clone()));
            assert!(
                written.contains(&format!("\ncoding {}\n", coding.word())),
                "{written}"
            );
            assert_eq!(
                settings.logs(),
                "https://telemetry.example.org:4318/insert/opentelemetry/v1/logs"
            );
            assert_eq!(
                settings.metrics(),
                "https://telemetry.example.org:4318/insert/opentelemetry/v1/metrics"
            );
            // No provider: no line, and none read.
            let unsourced = Settings {
                sources: Vec::new(),
                ..settings
            };
            let written = unsourced.written().expect("written");
            assert!(!written.contains("sources"));
            assert_eq!(Settings::read(written.as_bytes()), Ok(unsourced.clone()));
            // A receiver outside the domain: its authority, so named.
            let outside = Settings {
                root: "/etc/atomos/telemetry-authority.pem".to_owned(),
                outside: true,
                ..unsourced
            };
            let written = outside.written().expect("written");
            assert!(written.contains("\nauthority /etc/atomos/telemetry-authority.pem\n"));
            assert_eq!(Settings::read(written.as_bytes()), Ok(outside));
        }
        let read = Settings::read(
            b"# Written by atomos: where atomos-node ships the journal to.\n\n\
             journal /run/log/journal\nto https://receiver\nroot /etc/root.pem\ncoding gzip\n",
        );
        assert_eq!(
            read.map(|settings| (settings.logs(), settings.coding)),
            Ok(("https://receiver/v1/logs".to_owned(), Coding::Gzip))
        );
    }

    /// Verifies: REQ-SETTINGLINES-1, REQ-SETTINGLINES-6. Technique:
    /// partition. Oracle: specification -- an address that ends in carriage
    /// returns is refused at its line rather than read otherwise, and is
    /// never written.
    #[test]
    fn what_the_fuzzer_found_is_refused_at_its_line_rather_than_read_otherwise() {
        // read_shipper_state's three crashes (2026-12-20): an address that
        // ends in carriage returns, which `lines` read with one fewer than
        // `written` wrote back -- refused now at the address's line, as the
        // build refuses such an address at its line of the configuration.
        for text in [
            &b"to https://t.exa\x13\x0c\0\x13\x0c\x1b\x01904\r\r\r\r\r\r\r\r\r\
                  \r\r\r\r\r\r\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\njournal /var/log/jou\
                  rnal\n"[..],
            b"to https://t.exampla,pvy<6202\r\r\r\r\r\r\r\r\r\r\n\n\n\n\n#\n\n\
                  \n\n\n\n\n\n\njournal /var/log/journal\n",
            b"to https://w-awfyakb,utz@F90/\r\r\r\r\r\r\r\r\r\r\r\r\r\r\r\r\r\
                  \njournal /var/log/journal\n",
        ] {
            assert_eq!(
                Settings::read(text),
                Err(Malformed::Lines(Lines::Control { line: 1 })),
                "{text:?}"
            );
        }
        // A carriage return within an address is never written.
        let unwritable = Settings {
            to: "https://t.example\r\r".to_owned(),
            root: ROOT.to_owned(),
            outside: false,
            coding: Coding::Zstd,
            journal: PERSISTENT.to_owned(),
            sources: Vec::new(),
        };
        assert!(matches!(unwritable.written(), Err(Unwritable::Line(_))));
    }

    /// Verifies: REQ-SETTINGLINES-7. Technique: partition. Oracle:
    /// specification -- an address, a root and a journal the shipper
    /// refuses are each refused by the writer with the shipper's own
    /// refusal.
    #[test]
    fn the_writer_refuses_what_the_shipper_refuses() {
        let settings = |to: &str, root: &str, journal: &str| Settings {
            to: to.to_owned(),
            root: root.to_owned(),
            outside: false,
            coding: Coding::Zstd,
            journal: journal.to_owned(),
            sources: Vec::new(),
        };
        for (unwritable, refused) in [
            (
                settings("http://receiver", ROOT, PERSISTENT),
                Malformed::Unaddressed {
                    to: "http://receiver".to_owned(),
                },
            ),
            (
                settings("https://receiver", "root.pem", VOLATILE),
                Malformed::Unrooted {
                    root: "root.pem".to_owned(),
                },
            ),
            (
                settings("https://receiver", ROOT, "/var/log"),
                Malformed::Elsewhere {
                    journal: "/var/log".to_owned(),
                },
            ),
        ] {
            assert_eq!(unwritable.written(), Err(Unwritable::Refused(refused)));
        }
        assert_eq!(
            atomos_error::said(
                &settings("http://receiver", ROOT, PERSISTENT)
                    .written()
                    .expect_err("refused")
            ),
            "the shipper would refuse these settings: \"http://receiver\" is no https:// address"
        );
    }

    /// Verifies: REQ-SETTINGLINES-3, REQ-SETTINGLINES-5. Technique:
    /// partition. Oracle: specification -- a setting missing, said twice or
    /// unknown, and an address, a root or a journal that is none of its
    /// kind, each refused with what is wrong.
    #[test]
    fn settings_that_are_not_are_refused_with_what_is_wrong() {
        for (text, refused, said) in [
            (
                "to https://a\nfrom b\nroot /r\njournal /var/log/journal\n",
                Malformed::Lines(Lines::Unknown {
                    line: 2,
                    name: "from".to_owned(),
                }),
                "line 2 says \"from\", which is no setting read here",
            ),
            (
                "to https://a\nto https://b\n",
                Malformed::Lines(Lines::Repeated {
                    line: 2,
                    name: "to",
                }),
                "line 2 says to again",
            ),
            (
                "journal /var/log/journal\n",
                Malformed::Lines(Lines::Missing { name: "to" }),
                "to is not said",
            ),
            (
                "to https://a\njournal /var/log/journal\n",
                Malformed::Lines(Lines::Missing { name: "root" }),
                "root is not said",
            ),
            (
                "to https://a\nroot /r\n",
                Malformed::Lines(Lines::Missing { name: "journal" }),
                "journal is not said",
            ),
            (
                "to https://a\nroot r.pem\njournal /var/log/journal\n",
                Malformed::Unrooted {
                    root: "r.pem".to_owned(),
                },
                "\"r.pem\" is no absolute path",
            ),
            (
                "to http://a\nroot /r\njournal /var/log/journal\n",
                Malformed::Unaddressed {
                    to: "http://a".to_owned(),
                },
                "\"http://a\" is no https:// address",
            ),
            (
                "to https://\nroot /r\njournal /var/log/journal\n",
                Malformed::Unaddressed {
                    to: "https://".to_owned(),
                },
                "\"https://\" is no https:// address",
            ),
            (
                "to https://a b\nroot /r\njournal /var/log/journal\n",
                Malformed::Unaddressed {
                    to: "https://a b".to_owned(),
                },
                "\"https://a b\" is no https:// address",
            ),
            (
                "to https://a\u{a0}\nroot /r\njournal /var/log/journal\n",
                Malformed::Unaddressed {
                    to: "https://a\u{a0}".to_owned(),
                },
                "\"https://a\\u{a0}\" is no https:// address",
            ),
            (
                "to https://a\nroot /r\njournal /var/log\n",
                Malformed::Elsewhere {
                    journal: "/var/log".to_owned(),
                },
                "\"/var/log\" is neither /var/log/journal nor /run/log/journal",
            ),
        ] {
            assert_eq!(
                Settings::read(text.as_bytes()),
                Err(refused.clone()),
                "{text:?}"
            );
            assert_eq!(atomos_error::said(&refused), said);
        }
    }

    #[test]
    fn a_receiver_named_by_its_root_and_by_an_outside_authority_at_once_is_refused() {
        // One authority a receiver is taken by: the project's root, or the
        // outside one the project names (decision 0122) -- never both.
        let refused = Malformed::Lines(atomos_setting_lines::Error::Repeated {
            line: 3,
            name: "authority",
        });
        for text in [
            "to https://a\nroot /r\nauthority /a\njournal /var/log/journal\n",
            "to https://a\nauthority /a\nroot /r\njournal /var/log/journal\n",
        ] {
            assert_eq!(Settings::read(text.as_bytes()), Err(refused.clone()));
        }
        assert_eq!(atomos_error::said(&refused), "line 3 says authority again");
        // Neither: the root is missing.
        assert_eq!(
            Settings::read(b"to https://a\njournal /var/log/journal\n"),
            Err(Malformed::Lines(atomos_setting_lines::Error::Missing {
                name: "root"
            }))
        );
    }

    /// Verifies: a file that names no coding is refused, as every file the
    /// build writes names one -- none is taken to mean Zstandard. Technique:
    /// partition, the one line left out.
    #[test]
    fn a_file_that_names_no_coding_is_refused() {
        let refused = Malformed::Lines(Lines::Missing { name: "coding" });
        assert_eq!(
            Settings::read(b"to https://a\nroot /r\njournal /var/log/journal\n"),
            Err(refused.clone())
        );
        assert_eq!(atomos_error::said(&refused), "coding is not said");
    }

    /// Verifies: REQ-SETTINGLINES-7. Technique: partition. Oracle:
    /// specification -- a provider that is no interface's name, or one
    /// named twice, is refused as the shipper's own; no value, or one that
    /// ends with a space, is refused by the form at its line.
    #[test]
    fn a_provider_that_is_no_interface_s_name_is_refused() {
        // Partition of an interface's name (Varlink): two dotted parts or
        // more of letters, digits and hyphens; anything else, a path, or a
        // name said twice, refused at the setting.
        let text = |source: &str| {
            format!(
                "to https://a\nroot /r\ncoding zstd\njournal /var/log/journal\nsources {source}\n"
            )
        };
        for source in [
            "io.a io.a",
            "io",
            "io..a",
            "io.a/../b",
            "io.-a",
            "io.a  io.b",
        ] {
            let refused = Settings::read(text(source).as_bytes());
            let Err(Malformed::Unsourced { interface: named }) = &refused else {
                panic!("{source:?}: {refused:?}");
            };
            assert_eq!(
                atomos_error::said(&Malformed::Unsourced {
                    interface: named.clone()
                }),
                format!("{named:?} is no interface's name, or is named twice")
            );
        }
        assert_eq!(
            Settings::read(text("").as_bytes()),
            Err(Malformed::Lines(Lines::Unpaired { line: 5 }))
        );
        assert_eq!(
            Settings::read(text("io.a ").as_bytes()),
            Err(Malformed::Lines(Lines::Padded { line: 5 }))
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-SETTINGLINES-7. Technique: property. Oracle:
        /// relation -- any receiver's address, any root's path and either
        /// journal, written as the build writes them, read back as
        /// themselves.
        #[test]
        fn any_settings_written_read_back_as_themselves(
            host in "[a-z0-9][-a-z0-9.:/@%]{0,40}",
            root in "/[^\\p{Cc} ]{0,40}",
            persistent in proptest::bool::ANY,
            outside in proptest::bool::ANY,
        ) {
            let settings = Settings {
                to: format!("https://{host}"),
                root,
                outside,
                coding: Coding::Zstd,
                journal: if persistent { PERSISTENT } else { VOLATILE }.to_owned(),
                sources: Vec::new(),
            };
            let written = settings.written().expect("written");
            proptest::prop_assert_eq!(Settings::read(written.as_bytes()), Ok(settings));
        }

        /// Verifies: REQ-SETTINGLINES-7. Technique:
        /// property. Oracle: relation -- for any address, root and journal,
        /// of the shipper's kinds or not, control characters and white space
        /// among them, what the writer writes the shipper reads back as the
        /// same settings, and what it refuses is a file the shipper refuses
        /// where the values are laid out by hand as the form says.
        #[test]
        fn the_writer_writes_exactly_what_the_shipper_reads_back(
            to in "(https?://)?[a-z. \\t\\r\\n\\u{a0}]{0,6}",
            root in "/?[a-z \\t\\r\\n]{0,6}",
            journal in proptest::sample::select(vec![
                PERSISTENT, VOLATILE, "/var/log", "", "/run/log/journal ",
            ]),
        ) {
            let settings = Settings {
                to,
                root,
                outside: false,
                coding: Coding::Zstd,
                journal: journal.to_owned(),
                sources: Vec::new(),
            };
            let by_hand = format!(
                "to {}\nroot {}\ncoding zstd\njournal {}\n",
                settings.to, settings.root, settings.journal
            );
            if let Ok(written) = settings.written() {
                proptest::prop_assert_eq!(Settings::read(written.as_bytes()), Ok(settings));
            } else {
                proptest::prop_assert_ne!(Settings::read(by_hand.as_bytes()), Ok(settings));
            }
        }
    }

    /// Verifies: the coding requests are sent in is read as it is written,
    /// `zstd`, `gzip` or `identity`, and any other refused. Technique:
    /// partition, each coding, one atomos does not send, a name in another
    /// case. Oracle: the settings' documented form.
    #[test]
    fn a_coding_is_read_as_it_is_written_and_any_other_is_refused() {
        let read = |coding: &str| {
            Settings::read(
                format!("to https://a\nroot /r\ncoding {coding}\njournal /var/log/journal\n")
                    .as_bytes(),
            )
            .map(|settings| settings.coding)
        };
        assert_eq!(read("zstd"), Ok(Coding::Zstd));
        assert_eq!(read("gzip"), Ok(Coding::Gzip));
        assert_eq!(read("identity"), Ok(Coding::Identity));
        for refused in ["br", "GZIP"] {
            let malformed = read(refused).expect_err("refused");
            assert_eq!(
                malformed,
                Malformed::Uncoded {
                    coding: refused.to_owned()
                }
            );
            assert_eq!(
                malformed.to_string(),
                format!("{refused:?} is none of zstd, gzip and identity")
            );
        }
    }
}
