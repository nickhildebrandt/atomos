// SPDX-License-Identifier: Apache-2.0

//! The operator's tests against the rest of the file (Q-186): a test asked
//! from outside names networks the file declares, and ones the prober can
//! stand on -- a wire's, and not a `WireGuard` network of its own, which it
//! joins only as a device; and an answer asked to be authenticated of a
//! resolver that checks none. And the files the tests place (roadmap
//! M3.151): one test to a place, none where atomos writes -- a file another
//! block generates or describes, or one `files` copies into the image --
//! and each its owner's, an account the image has. And a step's
//! disturbance, of something the machine has (decision 0277 §3).

use std::borrow::Cow;

use atomos_yaml::Spanned;

use super::Anchor;
use crate::accounts::Kind;
use crate::error::{Contradiction, Error, Location};
use crate::schema::networks::{Addressing, Network, Role};
use crate::schema::operator_tests::{Test, TestFile};
use crate::schema::{Config, at as location};

/// Every check about the tests.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), Error> {
    // Each test of one kind, and each check among a test's steps, which
    // reads as one.
    let checks: Vec<Cow<'_, Test>> = config.tests.iter().flat_map(Test::checks).collect();
    for test in &checks {
        let named = [
            ("tests.from", test.from.as_ref()),
            ("tests.network", test.network.as_ref()),
            ("tests.route", test.route.as_ref()),
            ("tests.ping", test.ping.as_ref()),
            ("tests.ntp", test.ntp.as_ref()),
        ];
        for (field, network) in named {
            if let Some(network) = network {
                on_a_wire(path, config, field, network)?;
            }
        }
        authenticated_where_checked(path, config, test)?;
    }
    files_placed_once(path, &checks)?;
    files_placed_where_atomos_writes_nothing(path, config, &checks)?;
    files_placed_for_accounts_the_image_has(path, config, &checks)?;
    disturbed_where_there_is_something_to_take_away(path, config)
}

/// A step that disturbs what the machine's configuration alone says it has
/// none of -- DHCP of a machine that leases no address, the provider of
/// one that dials none -- would fail on every run with nothing done: it is
/// refused here (decision 0277 §3). What the world the test stands up
/// decides -- whether a wire carries the network, whether another machine
/// of the project runs it, whether the clock races -- is the run's to say:
/// there the step fails and says why.
fn disturbed_where_there_is_something_to_take_away(
    path: &str,
    config: &Config,
) -> Result<(), Error> {
    let consumed = |network: &&Network| network.role.value == Role::Consumer;
    for test in &config.tests {
        for word in test
            .steps
            .iter()
            .flat_map(|steps| &steps.value)
            .filter_map(|step| step.disturb.as_ref())
        {
            let mut networks = config.networks.iter();
            let (has, lacks) = match word.value.as_str() {
                "dhcp" => (
                    networks
                        .filter(consumed)
                        .any(|network| network.address.value == Addressing::Dhcp),
                    "no network it leases its address on, `address: dhcp`",
                ),
                "routes" => (
                    networks
                        .filter(consumed)
                        .any(|network| network.address.value == Addressing::Dhcp)
                        && !config.tunnelled().is_empty(),
                    "no network it leases its address on, `address: dhcp`, or no tunnel whose \
                     prefixes a server's routes could be aimed at, `wireguard`",
                ),
                "dns" => (
                    networks
                        .filter(consumed)
                        .any(|network| network.address.value.fixed().is_none()),
                    "no network it is handed a resolver on, `address: dhcp` or `pppoe`",
                ),
                "provider" => (
                    networks.any(|network| network.pppoe.is_some()),
                    "no provider it dials, `pppoe`",
                ),
                "air" => (
                    networks.any(|network| network.wifi.is_some()),
                    "no WLAN it joins, `wifi`",
                ),
                "uplink" => (
                    networks
                        .filter(consumed)
                        .filter(|network| network.is_way_out() && network.priority.is_some())
                        .nth(1)
                        .is_some(),
                    "no second way out to fail over to, `priority` (Q-272)",
                ),
                _ => continue,
            };
            if !has {
                return Err(Contradiction {
                    path: path.to_owned(),
                    problem: format!(
                        "the test {:?} disturbs {}, and the machine has {lacks}: there is nothing \
                         to take away",
                        test.name.value, word.value
                    ),
                    primary: Anchor {
                        file: None,
                        location: location(word),
                        field: "tests.steps.disturb".to_owned(),
                        note: "nothing to do on this machine".to_owned(),
                    },
                    related: Vec::new(),
                    remedy: "take the step out, or disturb what the machine depends on".to_owned(),
                }
                .at());
            }
        }
    }
    Ok(())
}

/// Every file the machine's tests place, with the test -- or the check
/// among a test's steps -- that places it, of `checks`.
fn placed<'a>(checks: &'a [Cow<'_, Test>]) -> impl Iterator<Item = (&'a Test, &'a TestFile)> {
    checks
        .iter()
        .flat_map(|test| test.files.iter().map(move |file| (&**test, file)))
}

/// Two tests that place one path: the second would find the place the first
/// left -- or, asked while the first holds it, taken.
fn files_placed_once(path: &str, checks: &[Cow<'_, Test>]) -> Result<(), Error> {
    let mut seen: Vec<(&Test, &TestFile)> = Vec::new();
    for (test, file) in placed(checks) {
        // One test's files overlap none of its own: the schema refuses it.
        let Some((first, there)) = seen.iter().find(|(first, there)| {
            first.name.value != test.name.value
                && crate::schema::operator_tests::overlap(&there.to.value, &file.to.value)
        }) else {
            seen.push((test, file));
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "the tests {:?} and {:?} place {} and {}: one place, or one below the other",
                first.name.value, test.name.value, there.to.value, file.to.value
            ),
            primary: Anchor {
                file: None,
                location: location(&file.to),
                field: "tests.files.to".to_owned(),
                note: format!("placed by {:?}", test.name.value),
            },
            related: vec![Anchor {
                file: None,
                location: location(&there.to),
                field: "tests.files.to".to_owned(),
                note: format!("placed by {:?} already", first.name.value),
            }],
            remedy: "each test starts from the machine as it settled, and what one places no \
                     other sees: give each test a place of its own, or ask both things in one \
                     test"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// A file placed where atomos writes: a file another block generates, one a
/// block describes -- which a claim of its own checks -- or one `files`
/// copies into the image, or below a tree it copies. One writer for every
/// file (decision 0010, Q-099): a test's file there would be a second, and
/// what the test asked would be asked of a machine that does not exist.
fn files_placed_where_atomos_writes_nothing(
    path: &str,
    config: &Config,
    checks: &[Cow<'_, Test>],
) -> Result<(), Error> {
    let mut claims = None;
    for (test, file) in placed(checks) {
        let to = file.to.value.as_str();
        let written = if let Some((field, line)) = super::generated_by(config, to) {
            Some((field.to_owned(), line, "generates it".to_owned()))
        } else if let Some(copy) = config.files.iter().find(|copy| {
            copy.to.value == to
                || (copy.is_recursive()
                    && to
                        .strip_prefix(copy.to.value.as_str())
                        .is_some_and(|rest| rest.starts_with('/')))
        }) {
            Some((
                "files.to".to_owned(),
                Some(copy.to.defined.line()),
                format!("copies {} into the image", copy.from.value),
            ))
        } else {
            claims
                .get_or_insert_with(|| crate::expectations::derive(config))
                .iter()
                .find(|claim| {
                    !claim.id.starts_with("tests:")
                        && !claim.origin.field.starts_with("files")
                        && claim.check.file() == Some(to)
                })
                .map(|claim| {
                    (
                        claim.origin.field.clone(),
                        claim.origin.line,
                        format!("says what is in it, which {} checks", claim.id),
                    )
                })
        };
        let Some((field, line, note)) = written else {
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "the test {:?} places {to}, which atomos writes from {field}",
                test.name.value
            ),
            primary: Anchor {
                file: None,
                location: location(&file.to),
                field: "tests.files.to".to_owned(),
                note: format!("placed by {:?}", test.name.value),
            },
            related: line
                .map(|line| Anchor {
                    file: None,
                    location: Location { line, column: 1 },
                    field: field.clone(),
                    note,
                })
                .into_iter()
                .collect(),
            remedy: format!(
                "every file has one writer, and this one's is {field}: say what the test needs \
                 there with {field}, or place the test's file where nothing of atomos's is -- an \
                 application's data below /srv or /var/lib, its own configuration below /etc"
            ),
        }
        .at());
    }
    Ok(())
}

/// A file placed for an owner the image does not have: the daemon would find
/// no account to give it to.
fn files_placed_for_accounts_the_image_has(
    path: &str,
    config: &Config,
    checks: &[Cow<'_, Test>],
) -> Result<(), Error> {
    for (test, file) in placed(checks) {
        let Some(owner) = &file.owner else { continue };
        if super::users::has(config, Kind::User, &owner.value) {
            continue;
        }
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "the test {:?} places {} for {:?}, which neither this configuration nor Debian \
                 creates",
                test.name.value, file.to.value, owner.value
            ),
            primary: Anchor {
                file: None,
                location: location(owner),
                field: "tests.files.owner".to_owned(),
                note: format!("names {:?}", owner.value),
            },
            related: vec![Anchor {
                file: None,
                location: location(&file.to),
                field: "tests.files.to".to_owned(),
                note: "the file placed here".to_owned(),
            }],
            remedy: format!(
                "{}declare the account under `users`, or leave the owner out and the file is \
                 root's",
                super::users::meant(Kind::User, &owner.value)
            ),
        }
        .at());
    }
    Ok(())
}

/// A name asked to be answered authenticated, of the machine's resolver:
/// one that checks no signature -- `dns.dnssec: false` -- marks no answer
/// so, and the test could never hold.
fn authenticated_where_checked(
    path: &str,
    config: &Config,
    test: &crate::schema::operator_tests::Test,
) -> Result<(), Error> {
    let (Some(asked), Some(unchecked)) = (
        test.authenticated.as_ref().filter(|asked| asked.value),
        config
            .dns
            .as_ref()
            .and_then(|dns| dns.value.dnssec.as_ref())
            .filter(|dnssec| !dnssec.value),
    ) else {
        return Ok(());
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem: format!(
            "the test {:?} asks for an answer the resolver authenticated, and this machine's \
             resolver checks no signature",
            test.name.value
        ),
        primary: Anchor {
            file: None,
            location: location(asked),
            field: "tests.authenticated".to_owned(),
            note: "asks for an authenticated answer".to_owned(),
        },
        related: vec![Anchor {
            file: None,
            location: location(unchecked),
            field: "dns.dnssec".to_owned(),
            note: "passes answers on unchecked, and marks none authenticated".to_owned(),
        }],
        remedy:
            "take `authenticated: true` out of the test, or let the resolver check the signatures: \
                 `dns.dnssec` is true by default"
                .to_owned(),
    }
    .at())
}

/// A network a test names: declared, and carried by a wire.
fn on_a_wire(
    path: &str,
    config: &Config,
    field: &str,
    network: &Spanned<String>,
) -> Result<(), Error> {
    let declared = config
        .networks
        .iter()
        .find(|declared| declared.name.value == network.value);
    let (problem, remedy) = match declared {
        Some(declared) if !config.is_tunnel(declared) => return Ok(()),
        Some(_) => (
            format!(
                "a test is asked on {:?}, a WireGuard network of its own, which no wire carries",
                network.value
            ),
            "the prober stands on the machine's wires; a device of the tunnel's is asked as \
             `wireguard:joined`, from the internet"
                .to_owned(),
        ),
        None => (
            format!(
                "a test is asked on a network called {:?}, which is not declared",
                network.value
            ),
            super::declared_networks(config, &network.value),
        ),
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem,
        primary: Anchor {
            file: None,
            location: location(network),
            field: field.to_owned(),
            note: format!("names {:?}", network.value),
        },
        related: Vec::new(),
        remedy,
    }
    .at())
}
