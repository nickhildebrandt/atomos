// SPDX-License-Identifier: Apache-2.0

//! A response policy zone (RPZ), as Unbound reads one from a file
//! (draft-vixie-dnsop-dns-rpz): an ordinary zone whose names say what to
//! answer for a question. A name below the zone's origin is a trigger --
//! the name asked, or an address an answer names under `rpz-ip` -- and its
//! `CNAME` the action: `.` answers that the name does not exist, and
//! `rpz-passthru.` answers as if no zone had matched, ending the search
//! through the zones after it.
//!
//! Any other record of a name is local data, answered as it is: the
//! versions' zone ([`VERSIONS`]) says each feed's kept version as a TXT
//! record.
//!
//! The text is a function of what the zone holds alone: its serial is taken
//! from its entries' digest, so that a version that lists what the last one
//! listed is the same file, byte for byte, and nothing is reloaded for it.

use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::Path;

use crate::name::Name;

/// The domain every zone atomos writes is under: the project's namespace for
/// what it names itself (roadmap M0.49), never a name anybody can register.
pub const ATOMOS: &str = atomos_namespace::DOMAIN;

/// The domain the feeds' zones are under: `<feed>.threats.atomos.ts13.de`.
pub const THREATS: &str = atomos_namespace::domain!("threats");

/// The zone the fetcher says each feed's kept version in, a TXT record a
/// feed (`<feed>.versions.threats.atomos.ts13.de`), which any client of the
/// machine may ask: what `atomos dns why` shows.
pub const VERSIONS: &str = atomos_namespace::domain!("versions", "threats");

/// How long a resolver may keep the zone's own records: they are read from
/// a file, and asked of nobody.
const TTL: u32 = 300;

/// What a zone does with what it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// Answers that the name does not exist (`CNAME .`): a block.
    Blocked,
    /// Answers as if no zone matched, and asks no zone after this one
    /// (`CNAME rpz-passthru.`): an allowance.
    Passed,
}

impl Action {
    /// What its records point at.
    #[must_use]
    pub fn target(self) -> &'static str {
        match self {
            Self::Blocked => ".",
            Self::Passed => "rpz-passthru.",
        }
    }
}

/// What a record of a zone matches.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Trigger {
    /// A question for exactly this name.
    Name(Name),
    /// A question for this name or any below it.
    Below(Name),
    /// An answer that names this address.
    Address(IpAddr),
    /// An answer that names an address of this IPv4 network.
    Network(crate::networks::Network),
}

/// A zone's text: its origin `origin`, a comment line for each of `about`,
/// and a record of `action` for each trigger.
#[must_use]
pub fn written(origin: &str, about: &[String], action: Action, triggers: &[Trigger]) -> String {
    let mut body = String::new();
    for trigger in triggers {
        let target = action.target();
        match trigger {
            Trigger::Name(name) => {
                let _ = writeln!(body, "{name} CNAME {target}");
            }
            Trigger::Below(name) => {
                let _ = writeln!(body, "{name} CNAME {target}\n*.{name} CNAME {target}");
            }
            Trigger::Address(address) => {
                let _ = writeln!(body, "{}.rpz-ip CNAME {target}", reversed(*address));
            }
            Trigger::Network(network) => {
                let [a, b, c, d] = network.first().octets();
                let _ = writeln!(
                    body,
                    "{}.{d}.{c}.{b}.{a}.rpz-ip CNAME {target}",
                    network.length()
                );
            }
        }
    }
    framed(origin, about, &body)
}

/// A zone of local data: its origin `origin`, a comment line for each of
/// `about`, and a TXT record for each name and its text -- text of
/// printable ASCII without quotes or backslashes, which atomos alone writes.
#[must_use]
pub fn stated(origin: &str, about: &[String], records: &[(Name, String)]) -> String {
    let mut body = String::new();
    for (name, text) in records {
        let _ = writeln!(body, "{name} TXT \"{text}\"");
    }
    framed(origin, about, &body)
}

/// A zone of atomos's own around a provider's, which it reads unchanged
/// from `published`: a comment line for each of `about`, the provider's
/// zone included -- its SOA the zone's -- and the feed's `canary` refused
/// beside what it lists. The resolver gives the zone its origin.
#[must_use]
pub fn including(about: &[String], published: &Path, canary: &Name) -> String {
    let mut out = String::new();
    for line in about {
        let _ = writeln!(out, "; {line}");
    }
    let _ = writeln!(
        out,
        "$INCLUDE {}\n{canary} CNAME {}",
        published.display(),
        Action::Blocked.target()
    );
    out
}

/// A zone's text around `body`: its origin, its comments, its SOA -- the
/// serial `body`'s digest -- and its NS.
fn framed(origin: &str, about: &[String], body: &str) -> String {
    let digest = atomos_cryptography::digest::content(body.as_bytes());
    // A serial of one at the least: RFC 1982's arithmetic has no use for
    // nought, and nothing that reads the zone tells the two apart otherwise.
    let serial = u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]]).max(1);
    let mut out = format!("$ORIGIN {origin}.\n$TTL {TTL}\n");
    for line in about {
        let _ = writeln!(out, "; {line}");
    }
    let _ = writeln!(
        out,
        "@ SOA localhost. nobody.invalid. {serial} 3600 600 86400 {TTL}\n\
         @ NS localhost."
    );
    out.push_str(body);
    out
}

/// An address as an `rpz-ip` trigger names it: its prefix length, then its
/// parts in reverse -- an IPv4 address's octets, an IPv6 address's groups,
/// the longest run of two or more groups of nought written `zz`.
#[must_use]
pub fn reversed(address: IpAddr) -> String {
    match address {
        IpAddr::V4(address) => {
            let [a, b, c, d] = address.octets();
            format!("32.{d}.{c}.{b}.{a}")
        }
        IpAddr::V6(address) => {
            let groups = address.segments();
            // The longest run of noughts, the first of equals, if two long.
            let (mut best, mut run) = ((0, 0), (0, 0));
            for (index, group) in groups.iter().enumerate() {
                if *group == 0 {
                    run = if run.1 == 0 {
                        (index, 1)
                    } else {
                        (run.0, run.1 + 1)
                    };
                    if run.1 > best.1 {
                        best = run;
                    }
                } else {
                    run = (0, 0);
                }
            }
            let mut parts: Vec<String> = Vec::new();
            let mut index = 0;
            while index < groups.len() {
                if best.1 >= 2 && index == best.0 {
                    parts.push("zz".to_owned());
                    index += best.1;
                } else {
                    parts.push(format!("{:x}", groups[index]));
                    index += 1;
                }
            }
            parts.reverse();
            format!("128.{}", parts.join("."))
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::{Action, Trigger, including, reversed, stated, written};
    use crate::name;

    fn address(text: &str) -> IpAddr {
        text.parse().expect("an address")
    }

    #[test]
    fn a_zone_says_its_origin_its_records_and_a_serial_of_its_entries() {
        let triggers = [
            Trigger::Name(name::read("evil.example.com").expect("a name")),
            Trigger::Address(address("45.33.32.156")),
        ];
        let about = ["abuse.ch Feodo Tracker".to_owned()];
        let text = written(
            "feodo.threats.atomos.ts13.de",
            &about,
            Action::Blocked,
            &triggers,
        );
        let (head, body) = text.split_once("@ NS localhost.\n").expect("its head");
        assert!(
            head.starts_with(
                "$ORIGIN feodo.threats.atomos.ts13.de.\n$TTL 300\n; abuse.ch Feodo Tracker\n\
                 @ SOA localhost. nobody.invalid. "
            ),
            "{text}"
        );
        assert_eq!(
            body,
            "evil.example.com CNAME .\n32.156.32.33.45.rpz-ip CNAME .\n"
        );
        // The same entries, the same file; others, another serial.
        assert_eq!(
            written(
                "feodo.threats.atomos.ts13.de",
                &about,
                Action::Blocked,
                &triggers
            ),
            text
        );
        let other = written(
            "feodo.threats.atomos.ts13.de",
            &about,
            Action::Blocked,
            &triggers[..1],
        );
        let serial = |text: &str| {
            text.lines()
                .find(|line| line.starts_with("@ SOA"))
                .and_then(|line| line.split(' ').nth(4))
                .map(str::to_owned)
        };
        assert_ne!(serial(&other), serial(&text));
        assert!(written("x.example", &[], Action::Blocked, &[]).ends_with("@ NS localhost.\n"));
    }

    #[test]
    fn an_allowance_passes_a_name_and_everything_below_it() {
        let text = written(
            "passthru.atomos.ts13.de",
            &[],
            Action::Passed,
            &[Trigger::Below(name::read("debian.org").expect("a name"))],
        );
        assert!(
            text.ends_with("debian.org CNAME rpz-passthru.\n*.debian.org CNAME rpz-passthru.\n"),
            "{text}"
        );
    }

    #[test]
    fn a_provider_s_zone_is_included_unchanged_with_the_canary_after_it() {
        let canary = crate::feed::Feed::Urlhaus.canary();
        assert_eq!(
            including(
                &["abuse.ch URLhaus".to_owned()],
                std::path::Path::new("/var/lib/atomos-feeds/urlhaus.published"),
                &canary
            ),
            "; abuse.ch URLhaus\n\
             $INCLUDE /var/lib/atomos-feeds/urlhaus.published\n\
             canary.urlhaus.threats.atomos.ts13.de CNAME .\n"
        );
    }

    #[test]
    fn a_zone_of_local_data_says_a_text_a_name() {
        let text = stated(
            super::VERSIONS,
            &[],
            &[(
                crate::feed::Feed::Feodo.version(),
                "since=5 entries=1".to_owned(),
            )],
        );
        assert!(
            text.ends_with(
                "@ NS localhost.\nfeodo.versions.threats.atomos.ts13.de TXT \"since=5 entries=1\"\n"
            ),
            "{text}"
        );
    }

    #[test]
    fn a_network_is_written_reversed_after_its_prefix_length() {
        let network = crate::networks::Network::new([58, 246, 0, 0].into(), 15).expect("a network");
        let zone = written(
            "feed.test",
            &[],
            Action::Blocked,
            &[Trigger::Network(network)],
        );
        assert!(
            zone.ends_with("@ NS localhost.\n15.0.0.246.58.rpz-ip CNAME .\n"),
            "{zone}"
        );
    }

    #[test]
    fn an_address_is_written_reversed_after_its_prefix_length() {
        assert_eq!(reversed(address("192.0.2.1")), "32.1.2.0.192");
        assert_eq!(reversed(address("2001:db8::1")), "128.1.zz.db8.2001");
        assert_eq!(
            reversed(address("2001:db8:0:1:1:1:1:1")),
            "128.1.1.1.1.1.0.db8.2001"
        );
        assert_eq!(
            reversed(address("2001:0:0:1:0:0:0:1")),
            "128.1.zz.1.0.0.2001"
        );
        assert_eq!(reversed(address("::1")), "128.1.zz");
        assert_eq!(reversed(address("1::")), "128.zz.1");
    }
}
