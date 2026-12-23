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

use atomos_test_world::claim::Argv;

use super::{Breaker, Check, Expectation, Level, Origin, Why, covered, quoted};
use crate::schema::Config;
use crate::schema::dyndns::{CREDENTIAL, Dyndns, Protocol, SETTINGS, UNIT};

/// Where the breaker has the program learn the address from instead: an
/// address of the documentation's (RFC 5737), which no provider would keep a
/// name at, on the loopback, which every machine has.
const ELSEWHERE: &str = "192.0.2.200";

/// Where the breaker keeps the settings it changed, to put them back.
const KEPT_ASIDE: &str = "/run/atomos-dyndns.settings";

/// The program's journal, this boot's.
fn journal() -> Argv {
    Argv::from([
        "journalctl",
        "--boot",
        &format!("--unit={UNIT}"),
        "--output=cat",
        "--no-pager",
    ])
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
            (field, dyndns.protocol.defined.line()),
            format!("keeps {} by {} at ", domain.value, protocol.word()),
        ),
        said(
            "server",
            (field, dyndns.server.defined.line()),
            format!(" at {} ", dyndns.server.value),
        ),
    ];
    let (account, secret) = account(dyndns);
    out.extend(account);
    if let Some(from) = &dyndns.address_from {
        out.push(said(
            "address_from",
            ("dyndns.address_from", from.defined.line()),
            format!("; the address is what {} answers, ", from.value),
        ));
        out.push(said(
            "every",
            ("dyndns.address_from", from.defined.line()),
            format!(", asked every {} seconds", crate::schema::dyndns::EVERY),
        ));
    } else if let Some((network, public)) = config
        .exposed_network()
        .and_then(|network| Some((network, network.marked_exposed()?)))
    {
        let name = &network.name.value;
        out.push(said(
            "interface",
            ("networks.internet", public.defined.line()),
            format!("; the address is {name}'s own, as the kernel announces each change"),
        ));
        out.push(learned(name, public.defined.line()));
    }
    out.extend(secret.map(given));
    out.push(kept(&domain.value, (field, dyndns.server.defined.line())));
    let Some(why) = unbuilt(config) else {
        return out;
    };
    out.into_iter()
        .map(|mut claim| {
            claim.check = Check::unbuilt(why.to_owned(), claim.check);
            claim
        })
        .collect()
}

/// Why the program does not keep the domain yet, where it cannot: it is
/// given its secret from the vault, and a vault a TPM opens is not opened at
/// boot -- so the build writes nothing of it.
pub(super) fn unbuilt(config: &Config) -> Option<&'static str> {
    config
        .vault
        .as_ref()
        .is_some_and(|vault| !vault.value.unlock.value.opens_at_boot())
        .then_some(
            "atomos-dyndns is given its secret from the vault, which a TPM opens, and the \
             installer that seals it to the machine is not built",
        )
}

/// The record the provider keeps is the machine's address: asked of the
/// provider. Broken by having the program learn another address -- one on
/// the loopback, which it then keeps, netlink let through for it where the
/// address was asked of `address_from` -- and waiting until it says it kept
/// it, so that what is asked next is the record broken rather than the
/// moment before; mended by the settings and the unit it had and a start
/// anew, which keeps the address it learns then.
fn kept(domain: &str, (field, line): (&'static str, u64)) -> Expectation {
    let said = super::reading::says_line(
        &format!("--boot --unit={UNIT} --output=cat --after-cursor=\"$cursor\""),
        &quoted(&format!("atomos-dyndns: {domain} is {ELSEWHERE}")),
        super::reading::LATE,
    );
    let dropped = format!("/run/systemd/system/{UNIT}.d/99-atomos-broken.conf");
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "ip address add {ELSEWHERE}/32 dev lo && cp {SETTINGS} {KEPT_ASIDE} && \
                 {{ grep -v -e '^interface ' -e '^address_from ' -e '^every ' {KEPT_ASIDE}; \
                 echo 'interface lo'; }} > {SETTINGS} && mkdir -p /run/systemd/system/{UNIT}.d \
                 && printf '[Service]\\nRestrictAddressFamilies=AF_NETLINK\\n' > {dropped} && \
                 systemctl daemon-reload && cursor=$({cursor}) && systemctl restart {UNIT} && \
                 {said}",
                cursor = super::reading::cursor(),
            ),
            mends: format!(
                "cat {KEPT_ASIDE} > {SETTINGS} && rm {KEPT_ASIDE} {dropped} && systemctl \
                 daemon-reload && ip address del {ELSEWHERE}/32 dev lo && systemctl restart \
                 {UNIT}"
            ),
        },
        id: "dyndns:kept".to_owned(),
        level: Level::Four,
        origin: Origin::declared(field, line),
        check: Check::Kept {
            domain: domain.to_owned(),
        },
    }
}

/// One setting, as the program says it read it.
fn said(id: &str, (field, line): (&str, u64), needle: String) -> Expectation {
    Expectation {
        breaker: Breaker::Unbreakable(
            Why::Said,
            "what the program said in this boot's journal when it started, which the journal \
             keeps until the machine starts again",
        ),
        id: format!("dyndns:reads/{id}"),
        level: Level::Three,
        origin: Origin::declared(field, line),
        check: Check::CommandOutputContains {
            argv: journal(),
            needle,
        },
    }
}

/// The account or the key's name, as the program says it read it, and where
/// the secret is written.
fn account(dyndns: &Dyndns) -> (Option<Expectation>, Option<(&'static str, u64)>) {
    match dyndns.protocol.value {
        Protocol::Dyndns2 => (
            dyndns.username.as_ref().map(|username| {
                said(
                    "username",
                    ("dyndns.username", username.defined.line()),
                    format!(" as {}; ", username.value),
                )
            }),
            dyndns
                .password
                .as_ref()
                .map(|password| ("dyndns.password", password.defined.line())),
        ),
        Protocol::Rfc2136 => (
            dyndns.key_name.as_ref().map(|key_name| {
                said(
                    "key_name",
                    ("dyndns.key_name", key_name.defined.line()),
                    format!(" with the key {}; ", key_name.value),
                )
            }),
            dyndns
                .key
                .as_ref()
                .map(|key| ("dyndns.key", key.defined.line())),
        ),
    }
}

/// What the program learned on the exposed network `name` is the address the
/// interface has: what the kernel answers, a PPPoE session's included, and
/// not a guess.
fn learned(name: &str, line: u64) -> Expectation {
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
        origin: Origin::declared("networks.internet", line),
        check: Check::CommandSucceeds {
            argv: Argv::new(
                "sh".to_owned(),
                vec![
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
            ),
        },
    }
}

/// Given by the keyring as the unit started, into the unit's own credential
/// directory: whether it is the provider's is the provider's to say.
fn given((field, line): (&str, u64)) -> Expectation {
    Expectation {
        breaker: covered(&format!("/run/credentials/{UNIT}")),
        id: "dyndns:given".to_owned(),
        level: Level::Three,
        origin: Origin::declared(field, line),
        check: Check::CommandSucceeds {
            argv: Argv::new(
                "test".to_owned(),
                vec![
                    "-s".to_owned(),
                    format!("/run/credentials/{UNIT}/{CREDENTIAL}"),
                ],
            ),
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
