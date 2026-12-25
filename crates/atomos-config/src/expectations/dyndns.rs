// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the `dyndns` block (Q-135): the program keeps
//! the instance's domain as the block says -- by the protocol, at the server,
//! as the account or with the key, the address from where the block says --
//! and holds the secret the keyring gave it.
//!
//! What the program read, it says once as it starts, every setting on one
//! line, as `sshd -T` says what SSH's are: each claim asks that line for its
//! own setting, so a claim that fails names the field that was not read as
//! written. That the record is kept -- the provider's answer, which only the
//! world can give -- is asked of the provider, which the prober stands for in
//! a test, with the secret the test's copy of the vault holds (Q-144, Q-170):
//! the domain there at the machine's public address.
//!
//! That the service runs, and under its ceiling, is the hardening's claim
//! (`hardening:confined/atomos-dyndns.service`).

use super::{
    BROKEN_DROP_IN, Breaker, Check, DropIn, Expectation, Level, Origin, Section, Why, covered,
    quoted,
};
use crate::error::Location;
use crate::schema::Config;
use crate::schema::dyndns::{CREDENTIAL, Dyndns, Protocol, SETTINGS, UNIT};

/// Where the breaker has the program learn the address from instead: an
/// address of the documentation's (RFC 5737), which no provider would keep a
/// name at, on the loopback, which every machine has.
const ELSEWHERE: &str = "192.0.2.200";

/// Where the breaker keeps the settings it changed, to put them back.
const KEPT_ASIDE: &str = "/run/atomos-dyndns.settings";

/// The program's journal, this boot's: its lines by the name it says them
/// under, never by its unit, which journald reads from the sender's `/proc`
/// as it takes the line -- a line the program said just before it ended
/// has none (decision 0256 §1, stated openly there).
fn journal() -> Vec<String> {
    [
        "journalctl",
        "--boot",
        &identified(),
        "--output=cat",
        "--no-pager",
    ]
    .map(str::to_owned)
    .to_vec()
}

/// The program's own lines, as journalctl matches them: the name it says
/// them under, which comes with each line.
fn identified() -> String {
    format!("SYSLOG_IDENTIFIER={}", atomos_programs::DYNDNS.name)
}

/// The field a block keeps its record with, the kind as its name (Q-337):
/// what a claim of how and where it is kept is declared at.
pub(crate) fn field_of(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Dyndns2 => "dyndns.dyndns2",
        Protocol::Rfc2136 => "dyndns.rfc2136",
    }
}

/// What the program says it read, a setting at a time, and the secret it was
/// given.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let (Some(dyndns), Some(domain)) = (&config.dyndns, &config.domain) else {
        return Vec::new();
    };
    let protocol = dyndns.protocol.value;
    let field = field_of(protocol);
    let mut out = vec![
        said(
            "protocol",
            (field, crate::schema::at(&dyndns.protocol)),
            format!("keeps {} by {} at ", domain.value, protocol.word()),
        ),
        said(
            "server",
            (field, crate::schema::at(&dyndns.server)),
            format!(" at {} ", dyndns.server.value),
        ),
    ];
    let (account, secret) = account(dyndns);
    out.extend(account);
    if let Some(service) = dyndns.tls_1_2_with(config) {
        out.push(said(
            "tls_1_2",
            (field, crate::schema::at(&dyndns.server)),
            format!(
                "; TLS 1.2 is spoken with {} alone, as the project acknowledges",
                service.host
            ),
        ));
    }
    if let Some(from) = &dyndns.address_from {
        out.push(said(
            "address_from",
            ("dyndns.address_from", crate::schema::at(from)),
            format!("; the address is what {} answers, ", from.value),
        ));
        out.push(said(
            "every",
            ("dyndns.address_from", crate::schema::at(from)),
            format!(", asked every {} seconds", crate::schema::dyndns::EVERY),
        ));
    } else if let Some((network, public)) = config
        .exposed_network()
        .and_then(|network| Some((network, network.marked_exposed()?)))
    {
        let name = &network.name.value;
        out.push(said(
            "interface",
            ("networks.internet", crate::schema::at(public)),
            format!("; the address is {name}'s own, as the kernel announces each change"),
        ));
        out.push(learned(name, public));
    }
    out.extend(secret.map(given));
    out.push(kept(
        &domain.value,
        (field, crate::schema::at(&dyndns.server)),
    ));
    out
}

/// The record the provider keeps is the machine's address: asked of the
/// provider. Broken by having the program learn another address -- one on
/// the loopback, which it then keeps, netlink let through for it where the
/// address was asked of `address_from` -- and waiting until it says it kept
/// it, so that what is asked next is the record broken rather than the
/// moment before; mended by the settings and the unit it had and a start
/// anew, which keeps the address it learns then.
fn kept(domain: &str, (field, at): (&'static str, Location)) -> Expectation {
    let said = super::reading::says_line(
        &format!(
            "--boot {} --output=cat --after-cursor=\"$cursor\"",
            identified()
        ),
        &quoted(&format!("atomos-dyndns: {domain} is {ELSEWHERE}")),
        super::reading::LATE,
    );
    let drop_in = DropIn::new(UNIT, BROKEN_DROP_IN);
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "ip address add {ELSEWHERE}/32 dev lo && cp {SETTINGS} {KEPT_ASIDE} && \
                 {{ grep -v -e '^interface ' -e '^address_from ' -e '^every ' {KEPT_ASIDE}; \
                 echo 'interface lo'; }} > {SETTINGS} && {laid} && cursor=$({cursor}) && \
                 systemctl restart {UNIT} && {said}",
                laid = drop_in.laid(&[(Section::Service, "RestrictAddressFamilies=AF_NETLINK\n")]),
                cursor = super::reading::cursor(),
            ),
            mends: format!(
                "cat {KEPT_ASIDE} > {SETTINGS} && rm {KEPT_ASIDE} && {} && ip address del \
                 {ELSEWHERE}/32 dev lo && systemctl restart {UNIT}",
                drop_in.taken()
            ),
        },
        id: "dyndns:kept".to_owned(),
        level: Level::Four,
        origin: Origin::at(field, at),
        check: Check::Kept {
            domain: domain.to_owned(),
        },
    }
}

/// One setting, as the program says it read it.
fn said(id: &str, (field, at): (&str, Location), needle: String) -> Expectation {
    Expectation {
        breaker: Breaker::Unbreakable(
            Why::Said,
            "what the program said in this boot's journal when it started, which the journal \
             keeps until the machine starts again",
        ),
        id: format!("dyndns:reads/{id}"),
        level: Level::Three,
        origin: Origin::at(field, at),
        check: Check::CommandOutputContains {
            argv: journal(),
            needle,
        },
    }
}

/// The account or the key's name, as the program says it read it, and where
/// the secret is written.
fn account(dyndns: &Dyndns) -> (Option<Expectation>, Option<(&'static str, Location)>) {
    match dyndns.protocol.value {
        Protocol::Dyndns2 => (
            dyndns.username.as_ref().map(|username| {
                said(
                    "username",
                    ("dyndns.username", crate::schema::at(username)),
                    format!(" as {}; ", username.value),
                )
            }),
            dyndns
                .password
                .as_ref()
                .map(|password| ("dyndns.password", crate::schema::at(password))),
        ),
        Protocol::Rfc2136 => (
            dyndns.key_name.as_ref().map(|key_name| {
                said(
                    "key_name",
                    ("dyndns.key_name", crate::schema::at(key_name)),
                    format!(" with the key {}; ", key_name.value),
                )
            }),
            dyndns
                .key
                .as_ref()
                .map(|key| ("dyndns.key", crate::schema::at(key))),
        ),
    }
}

/// What the program learned on the exposed network `name` is the address the
/// interface has: what the kernel answers, a PPPoE session's included, and
/// not a guess.
fn learned(
    name: &str,
    internet: &atomos_yaml::Spanned<crate::schema::networks::Internet>,
) -> Expectation {
    Expectation {
        // No address on the network at all -- its connection down -- and up
        // again, which gives it the one it had: a session's address taken
        // from under it would leave the session half there.
        breaker: Breaker::Commands {
            breaks: format!("nmcli connection down {}", quoted(name)),
            mends: format!("nmcli connection up {}", quoted(name)),
        },
        id: format!("dyndns:learns/{name}"),
        level: Level::Three,
        origin: Origin::placed("networks.internet", internet),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "a=$(ip -4 -o address show dev {name} scope global | \
                     awk '{{print $4}}' | cut -d/ -f1 | head -n 1) && test -n \"$a\" && {}",
                    super::reading::says_line(
                        &journal()[1..].join(" "),
                        &format!("\"atomos-dyndns: the address is $a, as {name} says\""),
                        super::reading::LATE
                    )
                ),
            ],
        },
    }
}

/// Given by the keyring as the unit started, into the unit's own credential
/// directory: whether it is the provider's is the provider's to say.
fn given((field, at): (&str, Location)) -> Expectation {
    Expectation {
        breaker: covered(&format!("/run/credentials/{UNIT}")),
        id: "dyndns:given".to_owned(),
        level: Level::Three,
        origin: Origin::at(field, at),
        check: Check::CommandSucceeds {
            argv: vec![
                "test".to_owned(),
                "-s".to_owned(),
                format!("/run/credentials/{UNIT}/{CREDENTIAL}"),
            ],
        },
    }
}

#[cfg(test)]
mod tests {
    use super::derive;

    #[test]
    fn an_address_from_nowhere_is_claimed_neither_asked_nor_learned() {
        // The file's checks refuse a dyndns block with neither an exposed
        // network nor somewhere to ask: the machine read loses its network
        // after them.
        let mut config = crate::recommended::on(
            "domain: office.example.com\nnetworks:\n  - name: uplink\n    internet: exposed\n",
            "networks:\n  - network: uplink\nvault:\n  unlock: passphrase\ndyndns:\n  dyndns2: \
             https://dyndns.example.net/nic/update\n  username: office\n  password: \
             vault:dyndns\n",
        )
        .expect("a machine");
        config.networks.clear();
        let ids: Vec<String> = derive(&config).into_iter().map(|claim| claim.id).collect();
        assert!(ids.iter().any(|id| id == "dyndns:reads/server"), "{ids:?}");
        assert!(
            ids.iter().all(|id| !id.ends_with("/address_from")
                && !id.ends_with("/interface")
                && !id.starts_with("dyndns:learns/")),
            "{ids:?}"
        );
    }
}
