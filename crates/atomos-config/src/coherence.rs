// SPDX-License-Identifier: Apache-2.0

//! Level two: does the file make sense **as a whole**?
//!
//! Level one asks whether each declaration is valid on its own terms. A file
//! can pass that completely and still describe a system that cannot exist —
//! access granted to an account nobody creates, a service answering on a
//! network nobody declared, a pool that is asked to mirror across one disk.
//!
//! Those are the errors worth real effort, because a syntax error announces
//! itself and a contradiction does not. Both halves are valid; only together
//! are they wrong. So the report names **both lines**: pointing at one of them
//! and calling it the error sends the reader to a line that is very likely
//! correct.
//!
//! The checks here are derived by working through the schema field by field and
//! asking what else in the file that field can disagree with. When a field is
//! added, that question is asked again — the list below is not meant to be
//! stable, it is meant to be complete for the schema as it stands.

use std::collections::BTreeMap;

use crate::error::{Anchor, ConfigError, Contradiction, Location};
use crate::schema::{Config, KeySource, Network, Role, networks::parse_cidr};

/// Check the configuration as a whole.
///
/// # Errors
///
/// Returns the first [`ConfigError::Contradiction`] found.
pub(crate) fn validate(path: &str, config: &Config) -> Result<(), ConfigError> {
    networks_are_named_once(path, config)?;
    provider_networks_have_a_fixed_address(path, config)?;
    provider_addresses_are_host_addresses(path, config)?;
    networks_do_not_overlap(path, config)?;
    ssh_reaches_declared_networks(path, config)?;

    // Resolving once and reusing the pairs is not only tidier: it is what
    // keeps the later checks from having to handle an account that cannot be
    // missing, which would be a branch nothing could ever reach.
    let granted = resolve_granted_accounts(path, config)?;
    declared_key_sources_have_keys(path, &granted)?;
    generated_key_sources_have_no_keys(path, &granted)?;
    keys_are_served_by_something(path, config)?;
    Ok(())
}

// --- networks ----------------------------------------------------------

/// Two networks under one name: every later reference means one of them, and
/// which one is an implementation detail nobody should have to know.
fn networks_are_named_once(path: &str, config: &Config) -> Result<(), ConfigError> {
    let mut seen: BTreeMap<&str, Location> = BTreeMap::new();
    for network in &config.networks {
        let name = network.name.value.as_str();
        let here = location(&network.name);
        if let Some(there) = seen.get(name) {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!("two networks are both called {name:?}"),
                primary: Anchor {
                    location: here,
                    field: "networks.name".to_owned(),
                    note: format!("declares {name:?}"),
                },
                related: vec![Anchor {
                    location: *there,
                    field: "networks.name".to_owned(),
                    note: format!("already declared {name:?}"),
                }],
                remedy: "every reference to this name would mean one of the two, and which one \
                         is not something a reader can tell"
                    .to_owned(),
            }
            .at());
        }
        seen.insert(name, here);
    }
    Ok(())
}

/// A provider hands out addresses. It cannot ask for one.
fn provider_networks_have_a_fixed_address(path: &str, config: &Config) -> Result<(), ConfigError> {
    for network in &config.networks {
        if network.role.value != Role::Provider {
            continue;
        }
        let address = &network.address.value;
        if address != "dhcp" && address != "pppoe" {
            continue;
        }
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "network {:?} serves the network and also asks it for an address",
                network.name.value
            ),
            primary: Anchor {
                location: location(&network.role),
                field: "networks.role".to_owned(),
                note: "provider: we are this network, and we run its DHCP server".to_owned(),
            },
            related: vec![Anchor {
                location: location(&network.address),
                field: "networks.address".to_owned(),
                note: format!("{address}: we ask somebody else for an address"),
            }],
            remedy: "give the provider a fixed address with a prefix length, such as \
                     192.168.10.1/24; there is nobody else on this network to ask"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// The network address and the broadcast address are not addresses a host can
/// hold, and a `/31` or `/32` has no room for clients at all.
fn provider_addresses_are_host_addresses(path: &str, config: &Config) -> Result<(), ConfigError> {
    // Providers whose address parses. Level one accepts only `dhcp`, `pppoe`
    // or a CIDR, and the dynamic forms were rejected for a provider just
    // above, so in practice that is all of them -- selecting in the loop
    // header rather than guarding inside it keeps that fact from becoming a
    // branch nothing can reach.
    let providers = config
        .networks
        .iter()
        .filter(|n| n.role.value == Role::Provider)
        .filter_map(|n| parse_cidr(&n.address.value).map(|(o, p)| (n, o, p)));

    for (network, octets, prefix) in providers {
        let problem = if prefix >= 31 {
            Some(format!(
                "a /{prefix} has no room for anyone to be handed an address"
            ))
        } else {
            let address = u32::from_be_bytes(octets);
            let mask = u32::MAX << (32 - u32::from(prefix));
            if address == address & mask {
                Some("this is the network address, which no host holds".to_owned())
            } else if address == (address & mask) | !mask {
                Some("this is the broadcast address, which no host holds".to_owned())
            } else {
                None
            }
        };

        let Some(problem) = problem else { continue };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "network {:?} cannot serve from {}",
                network.name.value, network.address.value
            ),
            primary: Anchor {
                location: location(&network.address),
                field: "networks.address".to_owned(),
                note: problem,
            },
            related: vec![Anchor {
                location: location(&network.role),
                field: "networks.role".to_owned(),
                note: "provider: this address is where clients will look for us".to_owned(),
            }],
            remedy: "give the interface a host address inside the range, conventionally the \
                     first one"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// Overlapping ranges make routing ambiguous, and the ambiguity shows up as
/// traffic going to the wrong place under load rather than as an error.
fn networks_do_not_overlap(path: &str, config: &Config) -> Result<(), ConfigError> {
    let ranges: Vec<(&Network, u32, u32)> = config
        .networks
        .iter()
        .filter_map(|n| {
            let (octets, prefix) = parse_cidr(&n.address.value)?;
            let address = u32::from_be_bytes(octets);
            let mask = u32::MAX << (32 - u32::from(prefix));
            Some((n, address & mask, mask))
        })
        .collect();

    for (index, (network, base, mask)) in ranges.iter().enumerate() {
        for (other, other_base, other_mask) in ranges.iter().take(index) {
            // Two ranges overlap when one contains the other, so they are
            // compared under the *less* specific of the two masks -- the one
            // with fewer bits set. Using the more specific mask would miss a
            // subnet sitting inside a larger one, which is the common case.
            let wider = mask.min(other_mask);
            if base & wider != other_base & wider {
                continue;
            }
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!(
                    "networks {:?} and {:?} cover the same addresses",
                    other.name.value, network.name.value
                ),
                primary: Anchor {
                    location: location(&network.address),
                    field: "networks.address".to_owned(),
                    note: network.address.value.clone(),
                },
                related: vec![Anchor {
                    location: location(&other.address),
                    field: "networks.address".to_owned(),
                    note: other.address.value.clone(),
                }],
                remedy: "an address in the overlap belongs to both networks, so which one \
                         carries it is decided by routing order rather than by this file"
                    .to_owned(),
            }
            .at());
        }
    }
    Ok(())
}

// --- ssh ---------------------------------------------------------------

/// A service cannot answer on a network the file never describes.
fn ssh_reaches_declared_networks(path: &str, config: &Config) -> Result<(), ConfigError> {
    let Some(ssh) = &config.ssh else {
        return Ok(());
    };
    for wanted in &ssh.reachable_from {
        if config.networks.iter().any(|n| n.name.value == wanted.value) {
            continue;
        }
        let known: Vec<&str> = config
            .networks
            .iter()
            .map(|n| n.name.value.as_str())
            .collect();
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "ssh answers on a network called {:?}, which is not declared",
                wanted.value
            ),
            primary: Anchor {
                location: location(wanted),
                field: "ssh.reachable_from".to_owned(),
                note: format!("names {:?}", wanted.value),
            },
            related: Vec::new(),
            remedy: if known.is_empty() {
                "no networks are declared at all; add one under `networks`".to_owned()
            } else {
                format!("the declared networks are: {}", known.join(", "))
            },
        }
        .at());
    }
    Ok(())
}

/// One granted SSH user, paired with the account it refers to.
type Granted<'a> = (&'a crate::schema::SshUser, &'a crate::schema::User);

/// Pair every granted SSH user with its account, rejecting access granted to an
/// account nobody creates.
fn resolve_granted_accounts<'a>(
    path: &str,
    config: &'a Config,
) -> Result<Vec<Granted<'a>>, ConfigError> {
    let Some(ssh) = &config.ssh else {
        return Ok(Vec::new());
    };
    let mut pairs = Vec::with_capacity(ssh.users.len());
    for granted in &ssh.users {
        if let Some(account) = config
            .users
            .iter()
            .find(|u| u.name.value == granted.name.value)
        {
            pairs.push((granted, account));
            continue;
        }
        let known: Vec<&str> = config.users.iter().map(|u| u.name.value.as_str()).collect();
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "ssh grants access to {:?}, which no account creates",
                granted.name.value
            ),
            primary: Anchor {
                location: location(&granted.name),
                field: "ssh.users.name".to_owned(),
                note: format!("grants access to {:?}", granted.name.value),
            },
            related: Vec::new(),
            remedy: if known.is_empty() {
                "no accounts are declared at all; add one under `users`".to_owned()
            } else {
                format!("the declared accounts are: {}", known.join(", "))
            },
        }
        .at());
    }
    Ok(pairs)
}

/// `keys: declared` with nothing declared: the account is allowed in and has
/// nothing to get in with.
fn declared_key_sources_have_keys(path: &str, granted: &[Granted]) -> Result<(), ConfigError> {
    for (granted, account) in granted {
        if granted.keys.value != KeySource::Declared {
            continue;
        }
        if account.ssh_keys.is_empty() {
            return Err(Contradiction {
                path: path.to_owned(),
                problem: format!(
                    "{:?} may log in with declared keys, and declares none",
                    granted.name.value
                ),
                primary: Anchor {
                    location: location(&granted.keys),
                    field: "ssh.users.keys".to_owned(),
                    note: "declared: use the keys written on the account".to_owned(),
                },
                related: vec![Anchor {
                    location: location(&account.name),
                    field: "users.name".to_owned(),
                    note: "this account has no ssh_keys".to_owned(),
                }],
                remedy: "add the public key under the account's ssh_keys, or set \
                         `keys: generate` to have a pair made at build time"
                    .to_owned(),
            }
            .at());
        }
    }
    Ok(())
}

/// `keys: generate` alongside declared keys: the file says the key material
/// comes from two places, and nothing decides between them.
fn generated_key_sources_have_no_keys(path: &str, granted: &[Granted]) -> Result<(), ConfigError> {
    for (granted, account) in granted {
        if granted.keys.value != KeySource::Generate {
            continue;
        }
        let Some(first_key) = account.ssh_keys.first() else {
            continue;
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "{:?} has a key generated and a key declared",
                granted.name.value
            ),
            primary: Anchor {
                location: location(&granted.keys),
                field: "ssh.users.keys".to_owned(),
                note: "generate: a pair is made at build time".to_owned(),
            },
            related: vec![Anchor {
                location: location(first_key),
                field: "users.ssh_keys".to_owned(),
                note: "and a public key is declared here".to_owned(),
            }],
            remedy: "pick one: `declared` uses the key above, `generate` replaces it. Both \
                     together would leave two ways in, only one of which the file describes"
                .to_owned(),
        }
        .at());
    }
    Ok(())
}

/// Keys on an account that nothing serves. Harmless in effect and misleading in
/// intent: the file looks like it grants access and does not.
fn keys_are_served_by_something(path: &str, config: &Config) -> Result<(), ConfigError> {
    for account in &config.users {
        let Some(first_key) = account.ssh_keys.first() else {
            continue;
        };
        let granted = config
            .ssh
            .as_ref()
            .is_some_and(|ssh| ssh.users.iter().any(|u| u.name.value == account.name.value));
        if granted {
            continue;
        }
        let (note, remedy) = if config.ssh.is_none() {
            (
                "and no ssh block exists, so nothing serves them".to_owned(),
                "add an `ssh` block naming this account, or remove the keys: as written, the \
                 file looks like it grants access and does not"
                    .to_owned(),
            )
        } else {
            (
                "and the ssh block does not name this account".to_owned(),
                "add the account to `ssh.users`, or remove the keys".to_owned(),
            )
        };
        return Err(Contradiction {
            path: path.to_owned(),
            problem: format!(
                "{:?} declares SSH keys that nothing serves",
                account.name.value
            ),
            primary: Anchor {
                location: location(first_key),
                field: "users.ssh_keys".to_owned(),
                note: "a key is declared here".to_owned(),
            },
            related: vec![Anchor {
                location: location(&account.name),
                field: "users.name".to_owned(),
                note,
            }],
            remedy,
        }
        .at());
    }
    Ok(())
}

fn location<T>(spanned: &serde_saphyr::Spanned<T>) -> Location {
    Location {
        line: spanned.defined.line(),
        column: spanned.defined.column(),
    }
}
