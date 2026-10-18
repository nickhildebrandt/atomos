// SPDX-License-Identifier: Apache-2.0

//! What the build tells the service, in the file it writes beside it: a line
//! for each setting, its name, a space, its value. Names only and never a
//! secret -- the password or key comes as the credential the keyring gives the
//! unit (decision 0033).

use std::time::Duration;

/// Where the build writes it.
pub const FILE: &str = "/etc/atomos/dyndns";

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
    /// The public network's interface.
    Interface(String),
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
            Self::Interface(name) => name,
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
    /// -T` is for SSH's.
    #[must_use]
    pub fn said(&self) -> String {
        let (protocol, server, account) = match &self.keeping {
            Keeping::Dyndns2 { server, username } => ("dyndns2", server, format!("as {username}")),
            Keeping::Rfc2136 { server, key_name } => {
                ("rfc2136", server, format!("with the key {key_name}"))
            }
        };
        let source = match &self.source {
            Source::Interface(name) => {
                format!("{name}'s own, as the kernel announces each change")
            }
            Source::Asked { url, every } => format!(
                "what {url} answers, asked every {} seconds",
                every.as_secs()
            ),
        };
        format!(
            "keeps {} by {protocol} at {server} {account}; the address is {source}",
            self.domain
        )
    }
}

/// The file's text, read.
///
/// # Errors
///
/// The line that is wrong, or the setting that is missing.
pub fn read(text: &str) -> Result<Settings, String> {
    let mut values = std::collections::BTreeMap::new();
    for (number, line) in text.lines().enumerate() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, value) = line
            .split_once(' ')
            .ok_or_else(|| format!("{FILE}, line {}: a name and a value", number + 1))?;
        if values.insert(name, value).is_some() {
            return Err(format!("{FILE}, line {}: {name} again", number + 1));
        }
    }
    let take = |name: &str| {
        values
            .get(name)
            .map(|value| (*value).to_owned())
            .ok_or_else(|| format!("{FILE} says nothing of {name}"))
    };
    let keeping = match take("protocol")?.as_str() {
        "dyndns2" => Keeping::Dyndns2 {
            server: take("server")?,
            username: take("username")?,
        },
        "rfc2136" => Keeping::Rfc2136 {
            server: take("server")?,
            key_name: take("key_name")?,
        },
        other => return Err(format!("{FILE}: {other:?} is no protocol")),
    };
    let source = if let Ok(url) = take("address_from") {
        let every = take("every")?
            .parse()
            .map_err(|_| format!("{FILE}: every is a number of seconds"))?;
        Source::Asked {
            url,
            every: Duration::from_secs(every),
        }
    } else {
        Source::Interface(take("interface")?)
    };
    Ok(Settings {
        domain: take("domain")?,
        keeping,
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::{Keeping, Source, read};
    use std::time::Duration;

    #[test]
    fn what_the_build_writes_is_what_the_service_reads() {
        let read = read(
            "# Written by atomos.\nprotocol rfc2136\nserver ns1.example.net:5353\n\
             key_name office-update.example.net\ndomain office.example.com\ninterface uplink\n",
        )
        .expect("read");
        assert_eq!(
            read.keeping,
            Keeping::Rfc2136 {
                server: "ns1.example.net:5353".to_owned(),
                key_name: "office-update.example.net".to_owned()
            }
        );
        assert_eq!(read.source, Source::Interface("uplink".to_owned()));
        assert_eq!(
            read.said(),
            "keeps office.example.com by rfc2136 at ns1.example.net:5353 with the key \
             office-update.example.net; the address is uplink's own, as the kernel announces \
             each change"
        );
        let asked = super::read(
            "protocol dyndns2\nserver https://d.example/nic/update\nusername office\n\
             domain office.example.com\naddress_from https://checkip.example.net\nevery 300\n",
        )
        .expect("read");
        assert_eq!(
            asked.source,
            Source::Asked {
                url: "https://checkip.example.net".to_owned(),
                every: Duration::from_secs(300)
            }
        );
        assert_eq!(
            asked.said(),
            "keeps office.example.com by dyndns2 at https://d.example/nic/update as office; \
             the address is what https://checkip.example.net answers, asked every 300 seconds"
        );
    }

    #[test]
    fn a_file_that_says_too_little_or_too_much_is_refused_by_name() {
        assert!(
            read("protocol dyndns2\n")
                .expect_err("no server")
                .contains("server")
        );
        assert!(
            read("protocol x\nprotocol y\n")
                .expect_err("twice")
                .contains("again")
        );
        assert!(read("protocol\n").expect_err("no value").contains("line 1"));
    }
}
