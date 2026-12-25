// SPDX-License-Identifier: Apache-2.0

//! What the build tells the shipper, in a file of its own, [`FILE`]: where
//! the project's telemetry is received, the file that holds the one
//! authority the receiver is checked against -- the project's root, or the
//! receiver's own authority, as the project names it, where it is outside the
//! project's domain -- and where the machine's journal is. Written by the build with
//! [`Settings::written`] and read by the program with [`Settings::read`] --
//! one format, both sides.
//!
//! ```text
//! # Written by atomos: ...
//! to https://telemetry.example.org:4318
//! root /usr/local/share/ca-certificates/atomos-instance.crt
//! journal /var/log/journal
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
    /// The directory journald keeps the journal in, [`PERSISTENT`] or
    /// [`VOLATILE`], the machine's ID's directory under it.
    pub journal: String,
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
        let (mut to, mut root, mut journal) = (None, None, None);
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
                "journal" => &mut journal,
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
        Ok(Self { to, root, journal })
    }

    /// The settings as their file holds them.
    #[must_use]
    pub fn written(&self) -> String {
        let mut text = String::new();
        let _ = writeln!(text, "to {}", self.to);
        let _ = writeln!(text, "root {}", self.root);
        let _ = writeln!(text, "journal {}", self.journal);
        text
    }

    /// Where OTLP/HTTP's logs are sent: the receiver's address, its path
    /// with [`LOGS`] after it.
    #[must_use]
    pub fn logs(&self) -> String {
        format!("{}{LOGS}", self.to.trim_end_matches('/'))
    }
}

#[cfg(test)]
mod tests {
    use super::{Malformed, PERSISTENT, Settings, VOLATILE};

    /// Where a machine of a project keeps the project's root (the `trust`
    /// module), as the build names it.
    const ROOT: &str = "/usr/local/share/ca-certificates/atomos-instance.crt";

    #[test]
    fn settings_written_are_read_back_as_they_were() {
        for journal in [PERSISTENT, VOLATILE] {
            let settings = Settings {
                to: "https://telemetry.example.org:4318/insert/opentelemetry/".to_owned(),
                root: ROOT.to_owned(),
                journal: journal.to_owned(),
            };
            assert_eq!(Settings::read(&settings.written()), Ok(settings.clone()));
            assert_eq!(
                settings.logs(),
                "https://telemetry.example.org:4318/insert/opentelemetry/v1/logs"
            );
        }
        let read = Settings::read(
            "# Written by atomos: where atomos-node ships the journal to.\n\n\
             journal /run/log/journal\nto https://receiver\nroot /etc/root.pem\n",
        );
        assert_eq!(
            read.map(|settings| settings.logs()),
            Ok("https://receiver/v1/logs".to_owned())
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
            journal: PERSISTENT.to_owned(),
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
}
