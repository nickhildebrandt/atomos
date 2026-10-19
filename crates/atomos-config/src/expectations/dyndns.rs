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
//! world can give -- is the prober's to ask (Q-144), and is not claimed until
//! the prober stands for the provider (Q-169, Q-170).
//!
//! That the service runs, and under its ceiling, is the hardening's claim
//! (`hardening:confined/atomos-dyndns.service`).

use super::{Breaker, Check, Expectation, Level, Origin, covered, quoted};
use crate::schema::Config;
use crate::schema::dyndns::{CREDENTIAL, Dyndns, Protocol, UNIT};

/// The program's journal, this boot's.
fn journal() -> Vec<String> {
    [
        "journalctl",
        "--boot",
        &format!("--unit={UNIT}"),
        "--output=cat",
        "--no-pager",
    ]
    .map(str::to_owned)
    .to_vec()
}

/// What the program says it read, a setting at a time, and the secret it was
/// given.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let (Some(dyndns), Some(domain)) = (&config.dyndns, &config.domain) else {
        return Vec::new();
    };
    let protocol = dyndns.protocol.value;
    let mut out = vec![
        said(
            "protocol",
            ("dyndns.protocol", dyndns.protocol.defined.line()),
            format!("keeps {} by {} at ", domain.value, protocol.as_str()),
        ),
        said(
            "server",
            ("dyndns.server", dyndns.server.defined.line()),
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
            (
                "dyndns.every",
                dyndns
                    .every
                    .as_ref()
                    .map_or(from.defined.line(), |every| every.defined.line()),
            ),
            format!(", asked every {} seconds", dyndns.every_seconds()),
        ));
    } else if let Some((network, public)) = config
        .networks
        .iter()
        .find_map(|network| Some((network, network.marked_public()?)))
    {
        let name = &network.name.value;
        out.push(said(
            "interface",
            ("networks.public", public.defined.line()),
            format!("; the address is {name}'s own, as the kernel announces each change"),
        ));
        out.push(learned(name, public.defined.line()));
    }
    out.extend(secret.map(given));
    out
}

/// One setting, as the program says it read it.
fn said(id: &str, (field, line): (&str, u64), needle: String) -> Expectation {
    Expectation {
        breaker: Breaker::Unbreakable(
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

/// What the program learned on the public network `name` is the address the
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
        origin: Origin::declared("networks.public", line),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "a=$(ip -4 -o address show dev {name} scope global | \
                     awk '{{print $4}}' | cut -d/ -f1 | head -n 1) && test -n \"$a\" && \
                     {} | grep -qxF \"atomos-dyndns: the address is $a, as {name} says\"",
                    journal().join(" ")
                ),
            ],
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
            argv: vec![
                "test".to_owned(),
                "-s".to_owned(),
                format!("/run/credentials/{UNIT}/{CREDENTIAL}"),
            ],
        },
    }
}
