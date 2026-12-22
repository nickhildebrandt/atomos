// SPDX-License-Identifier: Apache-2.0

//! The operator's tests against the rest of the file (Q-186): a test asked
//! from outside names networks the file declares, and ones the prober can
//! stand on -- a wire's, and not a `WireGuard` network of its own, which it
//! joins only as a device; and an answer asked to be authenticated of a
//! resolver that checks none. And the files the tests place (roadmap
//! M3.151): one test to a place, none where atomos writes -- a file another
//! block generates or describes, or one `files` copies into the image --
//! and each its owner's, an account the image has.

use atomos_yaml::Spanned;

use super::Anchor;
use crate::accounts::Kind;
use crate::error::{Contradiction, Error, Location};
use crate::schema::operator_tests::{Test, TestFile};
use crate::schema::{Config, at as location};

/// Every check about the tests.
pub(super) fn validate(path: &str, config: &Config) -> Result<(), Error> {
    for test in &config.tests {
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
    files_placed_once(path, config)?;
    files_placed_where_atomos_writes_nothing(path, config)?;
    files_placed_for_accounts_the_image_has(path, config)
}

/// Every file the machine's tests place, with the test that places it.
fn placed(config: &Config) -> impl Iterator<Item = (&Test, &TestFile)> {
    config
        .tests
        .iter()
        .flat_map(|test| test.files.iter().map(move |file| (test, file)))
}

/// Two tests that place one path: the second would find the place the first
/// left -- or, asked while the first holds it, taken.
fn files_placed_once(path: &str, config: &Config) -> Result<(), Error> {
    let mut seen: Vec<(&Test, &TestFile)> = Vec::new();
    for (test, file) in placed(config) {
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
                location: location(&file.to),
                field: "tests.files.to".to_owned(),
                note: format!("placed by {:?}", test.name.value),
            },
            related: vec![Anchor {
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
fn files_placed_where_atomos_writes_nothing(path: &str, config: &Config) -> Result<(), Error> {
    let mut claims = None;
    for (test, file) in placed(config) {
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
                location: location(&file.to),
                field: "tests.files.to".to_owned(),
                note: format!("placed by {:?}", test.name.value),
            },
            related: line
                .map(|line| Anchor {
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
fn files_placed_for_accounts_the_image_has(path: &str, config: &Config) -> Result<(), Error> {
    for (test, file) in placed(config) {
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
                location: location(owner),
                field: "tests.files.owner".to_owned(),
                note: format!("names {:?}", owner.value),
            },
            related: vec![Anchor {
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
            location: location(asked),
            field: "tests.authenticated".to_owned(),
            note: "asks for an authenticated answer".to_owned(),
        },
        related: vec![Anchor {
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
        None => {
            let known: Vec<&str> = config
                .networks
                .iter()
                .map(|declared| declared.name.value.as_str())
                .collect();
            (
                format!(
                    "a test is asked on a network called {:?}, which is not declared",
                    network.value
                ),
                if known.is_empty() {
                    "no networks are declared at all; add one under `networks`".to_owned()
                } else {
                    format!("the declared networks are: {}", known.join(", "))
                },
            )
        }
    };
    Err(Contradiction {
        path: path.to_owned(),
        problem,
        primary: Anchor {
            location: location(network),
            field: field.to_owned(),
            note: format!("names {:?}", network.value),
        },
        related: Vec::new(),
        remedy,
    }
    .at())
}
