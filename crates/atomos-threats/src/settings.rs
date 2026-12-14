// SPDX-License-Identifier: Apache-2.0

//! What the build tells the fetcher, in the file it writes beside it: a line
//! `feed <word>` for each feed the machine fetches, in the order the
//! resolver asks them; a line `upstream <address>` for each resolver the
//! machine asks; and a line `passed <name>` for each name it never refuses
//! -- what a feed of addresses may never list ([`crate::kept::covering`]).
//! Lines beginning with `#` are the header every file atomos writes
//! carries. The key a keyed feed is fetched with is no setting: the keyring
//! gives it the unit as its credential [`CREDENTIAL`].

use std::fmt;
use std::net::IpAddr;

use crate::feed::{self, Feed};
use crate::name::{self, Name};

/// Where the build writes it.
pub const FILE: &str = "/etc/atomos/threats";

/// The credential abuse.ch's key reaches the fetcher as, in the directory
/// systemd names in `$CREDENTIALS_DIRECTORY`.
pub const CREDENTIAL: &str = "feeds_key";

/// What the settings say.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// The feeds, in the order their zones are asked.
    pub feeds: Vec<Feed>,
    /// The resolvers the machine asks upstream.
    pub upstream: Vec<IpAddr>,
    /// The names it never refuses.
    pub passed: Vec<Name>,
}

impl Settings {
    /// Whether a feed of them is fetched with abuse.ch's key.
    #[must_use]
    pub fn keyed(&self) -> bool {
        self.feeds.iter().any(|feed| feed.keyed())
    }
}

impl fmt::Display for Settings {
    /// The file the build writes, without its header.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for feed in &self.feeds {
            writeln!(formatter, "feed {}", feed.word())?;
        }
        for address in &self.upstream {
            writeln!(formatter, "upstream {address}")?;
        }
        for passed in &self.passed {
            writeln!(formatter, "passed {passed}")?;
        }
        Ok(())
    }
}

/// Why the settings do not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A line that is no setting this file has.
    #[error("line {line} of the threat feeds' settings, {text:?}, is {why}")]
    Line {
        /// Its number, from one.
        line: usize,
        /// What it says.
        text: String,
        /// What about it.
        why: &'static str,
    },
    /// A word that names no feed.
    #[error("line {line} of the threat feeds' settings")]
    Feed {
        /// Its number, from one.
        line: usize,
        /// Which word.
        #[source]
        source: feed::Unknown,
    },
    /// A name that no feed could list.
    #[error("line {line} of the threat feeds' settings")]
    Name {
        /// Its number, from one.
        line: usize,
        /// Why.
        #[source]
        source: name::Error,
    },
    /// No feed at all.
    #[error("the threat feeds' settings name no feed")]
    Empty,
}

/// The settings `text` says.
///
/// # Errors
///
/// [`Error`] for a line that is no setting, a feed, a resolver or a name
/// said twice, or no feed.
pub fn read(text: &str) -> Result<Settings, Error> {
    let mut settings = Settings {
        feeds: Vec::new(),
        upstream: Vec::new(),
        passed: Vec::new(),
    };
    for (index, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let refused = |why| Error::Line {
            line: index + 1,
            text: line.to_owned(),
            why,
        };
        let (setting, value) = line
            .split_once(' ')
            .ok_or_else(|| refused("no setting: `feed`, `upstream` or `passed`, and its value"))?;
        let twice = match setting {
            "feed" => {
                let feed: Feed = value.parse().map_err(|source| Error::Feed {
                    line: index + 1,
                    source,
                })?;
                let twice = settings.feeds.contains(&feed);
                settings.feeds.push(feed);
                twice
            }
            "upstream" => {
                let address: IpAddr = value
                    .parse()
                    .map_err(|_| refused("no address of a resolver"))?;
                let twice = settings.upstream.contains(&address);
                settings.upstream.push(address);
                twice
            }
            "passed" => {
                let passed = name::read(value).map_err(|source| Error::Name {
                    line: index + 1,
                    source,
                })?;
                let twice = settings.passed.contains(&passed);
                settings.passed.push(passed);
                twice
            }
            _ => {
                return Err(refused(
                    "no setting: `feed`, `upstream` or `passed`, and its value",
                ));
            }
        };
        if twice {
            return Err(refused("said before"));
        }
    }
    if settings.feeds.is_empty() {
        return Err(Error::Empty);
    }
    Ok(settings)
}

#[cfg(test)]
mod tests {
    use super::{Error, Settings, read};
    use crate::feed::Feed;

    #[test]
    fn the_settings_the_build_writes_read_back() {
        let settings = Settings {
            feeds: vec![Feed::Feodo, Feed::Urlhaus],
            upstream: vec!["9.9.9.9".parse().expect("an address")],
            passed: vec![crate::name::read("deb.debian.org").expect("a name")],
        };
        assert_eq!(
            settings.to_string(),
            "feed feodo\nfeed urlhaus\nupstream 9.9.9.9\npassed deb.debian.org\n"
        );
        assert_eq!(
            read(&format!("# Written by atomos.\n\n{settings}")),
            Ok(settings.clone())
        );
        assert!(settings.keyed());
        assert!(
            !Settings {
                feeds: vec![Feed::Feodo],
                upstream: Vec::new(),
                passed: Vec::new(),
            }
            .keyed()
        );
    }

    #[test]
    fn a_line_that_is_no_setting_is_refused_where_it_is() {
        let refused = |text: &str| read(text).expect_err("refused").to_string();
        assert_eq!(
            refused("feed feodo\ncolour blue\n"),
            "line 2 of the threat feeds' settings, \"colour blue\", is no setting: `feed`, \
             `upstream` or `passed`, and its value"
        );
        assert!(refused("feed\n").contains("no setting"));
        assert!(refused("feed feodo\nfeed feodo\n").contains("said before"));
        assert!(
            refused("feed feodo\nupstream 1.1.1.1\nupstream 1.1.1.1\n").contains("said before")
        );
        assert!(
            refused("feed feodo\npassed a.example\npassed A.example\n").contains("said before")
        );
        assert!(refused("feed feodo\nupstream one\n").contains("no address of a resolver"));
        assert_eq!(read("# nothing\n"), Err(Error::Empty));
        assert_eq!(read("upstream 1.1.1.1\n"), Err(Error::Empty));
        for (text, cause) in [
            ("feed adblock\n", "adblock"),
            ("feed feodo\npassed com\n", "com"),
        ] {
            let error = read(text).expect_err("refused");
            assert!(
                error.to_string().starts_with("line "),
                "{}",
                atomos_journal::said(&error)
            );
            assert!(
                std::error::Error::source(&error)
                    .is_some_and(|source| source.to_string().contains(cause)),
                "{}",
                atomos_journal::said(&error)
            );
        }
    }
}
