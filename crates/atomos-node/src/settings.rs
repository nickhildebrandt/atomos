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
//! the agent's units.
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
//! A line that is empty or begins with `#` is no setting: the build's
//! header, as every file it writes into `/etc` carries one. A line ends at
//! its line feed alone, as [`Settings::written`] ends it, and holds no
//! control character: a carriage return is a character of the line, not
//! part of its end, so that no value reads back other than it was written
//! -- and a line that holds one is refused there, as the build refuses
//! such an address at its line of the configuration. Names only,
//! never a secret: the certificate the machine shows the
//! receiver, and its key, are a credential the keyring gives the unit
//! ([`CREDENTIAL`]).

use std::fmt::Write as _;

use atomos_http::coding::Coding;

/// Where the settings are.
pub const FILE: &str = "/etc/atomos/telemetry";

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

/// Why a settings file is not one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// A line that is no key and value.
    #[error("line {line}: not a key and a value")]
    Unpaired {
        /// Its number, from one.
        line: usize,
    },
    /// A key the shipper is never told.
    #[error("line {line}: {key:?} is no setting of the shipper's")]
    Unknown {
        /// Its number, from one.
        line: usize,
        /// The key.
        key: String,
    },
    /// A key said twice.
    #[error("line {line}: {key} is said twice")]
    Twice {
        /// Its number, from one.
        line: usize,
        /// The key.
        key: String,
    },
    /// A line that holds a control character: a carriage return, a tab,
    /// or any other, which no setting has.
    #[error("line {line}: a control character, which no setting has")]
    Control {
        /// Its number, from one.
        line: usize,
    },
    /// A setting left out.
    #[error("{key} is not said")]
    Missing {
        /// The key.
        key: &'static str,
    },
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

impl Settings {
    /// The settings `text` says.
    ///
    /// # Errors
    ///
    /// [`Malformed`], at the first line that is not one, or naming what is
    /// missing or not as it must be.
    pub fn read(text: &str) -> Result<Self, Malformed> {
        let (mut to, mut root, mut coding, mut journal, mut sources) =
            (None, None, None, None, None);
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
            let (key, value) = line
                .split_once(' ')
                .ok_or(Malformed::Unpaired { line: line_number })?;
            let place = match key {
                "to" => &mut to,
                "root" => &mut root,
                "coding" => &mut coding,
                "journal" => &mut journal,
                "sources" => &mut sources,
                other => {
                    return Err(Malformed::Unknown {
                        line: line_number,
                        key: other.to_owned(),
                    });
                }
            };
            if place.replace(value.to_owned()).is_some() {
                return Err(Malformed::Twice {
                    line: line_number,
                    key: key.to_owned(),
                });
            }
        }
        let to = to.ok_or(Malformed::Missing { key: "to" })?;
        let root = root.ok_or(Malformed::Missing { key: "root" })?;
        let journal = journal.ok_or(Malformed::Missing { key: "journal" })?;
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
        let said = coding.ok_or(Malformed::Missing { key: "coding" })?;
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
            coding,
            journal,
            sources: interfaces,
        })
    }

    /// The settings as their file holds them.
    #[must_use]
    pub fn written(&self) -> String {
        let mut text = String::new();
        let _ = writeln!(text, "to {}", self.to);
        let _ = writeln!(text, "root {}", self.root);
        let _ = writeln!(text, "coding {}", self.coding);
        let _ = writeln!(text, "journal {}", self.journal);
        if !self.sources.is_empty() {
            let _ = writeln!(text, "sources {}", self.sources.join(" "));
        }
        text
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
    use super::{Coding, Malformed, PERSISTENT, Settings, VOLATILE};

    /// Where a machine of a project keeps the project's root (the `trust`
    /// module), as the build names it.
    const ROOT: &str = "/usr/local/share/ca-certificates/atomos-instance.crt";

    #[test]
    fn settings_written_are_read_back_as_they_were() {
        for (journal, coding) in [(PERSISTENT, Coding::Zstd), (VOLATILE, Coding::Gzip)] {
            let settings = Settings {
                to: "https://telemetry.example.org:4318/insert/opentelemetry/".to_owned(),
                root: ROOT.to_owned(),
                coding,
                journal: journal.to_owned(),
                sources: vec![
                    "de.ts13.atomos.Brake".to_owned(),
                    "io.systemd.Manager".to_owned(),
                ],
            };
            assert_eq!(Settings::read(&settings.written()), Ok(settings.clone()));
            assert!(
                settings
                    .written()
                    .contains(&format!("\ncoding {}\n", coding.word())),
                "{}",
                settings.written()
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
            assert!(!unsourced.written().contains("sources"));
            assert_eq!(Settings::read(&unsourced.written()), Ok(unsourced));
        }
        let read = Settings::read(
            "# Written by atomos: where atomos-node ships the journal to.\n\n\
             journal /run/log/journal\nto https://receiver\nroot /etc/root.pem\ncoding gzip\n",
        );
        assert_eq!(
            read.map(|settings| (settings.logs(), settings.coding)),
            Ok(("https://receiver/v1/logs".to_owned(), Coding::Gzip))
        );
    }

    #[test]
    fn what_the_fuzzer_found_is_refused_at_its_line_rather_than_read_otherwise() {
        // read_shipper_state's three crashes (2026-12-20): an address that
        // ends in carriage returns, which `lines` read with one fewer than
        // `written` wrote back -- refused now at the address's line, as the
        // build refuses such an address at its line of the configuration.
        for (text, line) in [
            (
                &b"to https://t.exa\x13\x0c\0\x13\x0c\x1b\x01904\r\r\r\r\r\r\r\r\r\
                  \r\r\r\r\r\r\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n\njournal /var/log/jou\
                  rnal\n"[..],
                1,
            ),
            (
                b"to https://t.exampla,pvy<6202\r\r\r\r\r\r\r\r\r\r\n\n\n\n\n#\n\n\
                  \n\n\n\n\n\n\njournal /var/log/journal\n",
                1,
            ),
            (
                b"to https://w-awfyakb,utz@F90/\r\r\r\r\r\r\r\r\r\r\r\r\r\r\r\r\r\
                  \njournal /var/log/journal\n",
                1,
            ),
        ] {
            let text = String::from_utf8_lossy(text);
            assert_eq!(
                Settings::read(&text),
                Err(Malformed::Control { line }),
                "{text:?}"
            );
        }
        // And what is read is written back as it was: a carriage return
        // written within an address is refused as it is read again, never
        // read as one fewer.
        let written = Settings {
            to: "https://t.example\r\r".to_owned(),
            root: ROOT.to_owned(),
            coding: Coding::Zstd,
            journal: PERSISTENT.to_owned(),
            sources: Vec::new(),
        }
        .written();
        assert_eq!(
            Settings::read(&written),
            Err(Malformed::Control { line: 1 })
        );
    }

    #[test]
    fn settings_that_are_not_are_refused_with_what_is_wrong() {
        for (text, refused, said) in [
            (
                "to",
                Malformed::Unpaired { line: 1 },
                "line 1: not a key and a value",
            ),
            (
                "to https://a\nfrom b",
                Malformed::Unknown {
                    line: 2,
                    key: "from".to_owned(),
                },
                "line 2: \"from\" is no setting of the shipper's",
            ),
            (
                "to https://a\nto https://b",
                Malformed::Twice {
                    line: 2,
                    key: "to".to_owned(),
                },
                "line 2: to is said twice",
            ),
            (
                "journal /var/log/journal",
                Malformed::Missing { key: "to" },
                "to is not said",
            ),
            (
                "to https://a\njournal /var/log/journal",
                Malformed::Missing { key: "root" },
                "root is not said",
            ),
            (
                "to https://a\nroot /r",
                Malformed::Missing { key: "journal" },
                "journal is not said",
            ),
            (
                "to https://a\nroot r.pem\njournal /var/log/journal",
                Malformed::Unrooted {
                    root: "r.pem".to_owned(),
                },
                "\"r.pem\" is no absolute path",
            ),
            (
                "to http://a\nroot /r\njournal /var/log/journal",
                Malformed::Unaddressed {
                    to: "http://a".to_owned(),
                },
                "\"http://a\" is no https:// address",
            ),
            (
                "to https://\nroot /r\njournal /var/log/journal",
                Malformed::Unaddressed {
                    to: "https://".to_owned(),
                },
                "\"https://\" is no https:// address",
            ),
            (
                "to https://a b\nroot /r\njournal /var/log/journal",
                Malformed::Unaddressed {
                    to: "https://a b".to_owned(),
                },
                "\"https://a b\" is no https:// address",
            ),
            (
                "to https://a\u{a0}\nroot /r\njournal /var/log/journal",
                Malformed::Unaddressed {
                    to: "https://a\u{a0}".to_owned(),
                },
                "\"https://a\\u{a0}\" is no https:// address",
            ),
            (
                "to https://a\r\njournal /var/log/journal",
                Malformed::Control { line: 1 },
                "line 1: a control character, which no setting has",
            ),
            (
                "# Written by atomos\u{85}\nto https://a\njournal /var/log/journal",
                Malformed::Control { line: 1 },
                "line 1: a control character, which no setting has",
            ),
            (
                "to https://a\njournal\t/var/log/journal",
                Malformed::Control { line: 2 },
                "line 2: a control character, which no setting has",
            ),
            (
                "to https://a\nroot /r\njournal /var/log",
                Malformed::Elsewhere {
                    journal: "/var/log".to_owned(),
                },
                "\"/var/log\" is neither /var/log/journal nor /run/log/journal",
            ),
        ] {
            assert_eq!(Settings::read(text), Err(refused.clone()), "{text:?}");
            assert_eq!(atomos_error::said(&refused), said);
        }
    }

    /// Verifies: a file that names no coding is refused, as every file the
    /// build writes names one -- none is taken to mean Zstandard. Technique:
    /// partition, the one line left out.
    #[test]
    fn a_file_that_names_no_coding_is_refused() {
        let refused = Malformed::Missing { key: "coding" };
        assert_eq!(
            Settings::read("to https://a\nroot /r\njournal /var/log/journal"),
            Err(refused.clone())
        );
        assert_eq!(atomos_error::said(&refused), "coding is not said");
    }

    #[test]
    fn a_provider_that_is_no_interface_s_name_is_refused() {
        // Partition of an interface's name (Varlink): two dotted parts or
        // more of letters, digits and hyphens; anything else, a path, or a
        // name said twice, refused at the setting.
        for source in [
            "io.a io.a",
            "io",
            "io..a",
            "io.a/../b",
            "io.-a",
            "",
            "io.a ",
        ] {
            let text = format!(
                "to https://a\nroot /r\ncoding zstd\njournal /var/log/journal\nsources {source}"
            );
            let refused = Settings::read(&text);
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
    }

    /// Verifies: the coding requests are sent in is read as it is written,
    /// `zstd`, `gzip` or `identity`, and any other refused. Technique:
    /// partition, each coding, one atomos does not send, a name in another
    /// case. Oracle: the settings' documented form.
    #[test]
    fn a_coding_is_read_as_it_is_written_and_any_other_is_refused() {
        let read = |coding: &str| {
            Settings::read(&format!(
                "to https://a\nroot /r\ncoding {coding}\njournal /var/log/journal"
            ))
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
