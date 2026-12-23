// SPDX-License-Identifier: Apache-2.0

//! One name, one thing (research `platform-services.md` §4.3, "Names";
//! rules.md, "Names").
//!
//! - Every entry that keeps data -- a database, a key-value store, a bucket,
//!   a volume -- is named once in the project (§4.3): a workload refers to
//!   each by its bare name, its binding directory takes that name (§6.3),
//!   and a finding about it names it alone as its subject.
//! - A cluster and a workload are each named once among their kind.
//! - A workload's name becomes `<name>.<domain>`, so it is no machine's, no
//!   network's, no network's subdomain and no [`RESERVED`] name, and it
//!   does not begin with `atomos-`, which only what atomos names itself
//!   does -- the plane's own workloads.

use std::collections::BTreeMap;

use atomos_yaml::Spanned;

use super::{Context, Declared, anchor, contradiction, invalid};
use crate::error::Error;
use crate::schema::at;
use crate::schema::services::ATOMOS_OWN;

/// The names a project's workload may not take, each with why: what
/// atomos's plane answers under the domain -- its own workloads take them --
/// and the names a standard gives a meaning to under any domain, so that
/// whoever answers one speaks for the whole domain. One list: the check
/// reads it, and a test holds the schema's page to it.
pub const RESERVED: &[(&str, &str)] = &[
    ("id", "the plane's Identity, its OpenID provider (Q-346)"),
    ("mail", "the plane's mail relay (platform-services §5.7)"),
    (
        "telemetry",
        "the plane's telemetry query API (platform-services §8.5)",
    ),
    (
        "wpad",
        "Web Proxy Auto-Discovery: a client fetches its proxy's script from wpad.<domain>, so \
         whoever answers it sees the client's traffic",
    ),
    (
        "isatap",
        "the ISATAP router's name (RFC 5214), which a host looks up to route its IPv6",
    ),
    (
        "autodiscover",
        "where mail clients send a person's mail credentials to learn their server (MS-OXDSCLI)",
    ),
    (
        "autoconfig",
        "where mail clients learn their server's settings (Mozilla's autoconfiguration)",
    ),
    (
        "mta-sts",
        "the host of the domain's MTA-STS policy (RFC 8461), which decides how its mail is \
         delivered",
    ),
    (
        "openpgpkey",
        "the host of the OpenPGP keys of the domain's mail addresses (the Web Key Directory)",
    ),
];

/// Why `name` is reserved, where it is.
#[must_use]
pub fn reserved(name: &str) -> Option<&'static str> {
    RESERVED
        .iter()
        .find(|(reserved, _)| *reserved == name)
        .map(|(_, why)| *why)
}

/// One name of a namespace, with what it names and where.
struct Named<'a> {
    /// The name.
    name: &'a Spanned<String>,
    /// Its field, as the file writes it.
    field: &'static str,
    /// Its file.
    file: &'a str,
    /// Whose it is.
    trust: super::Trust,
}

/// Refuse the second of two names in one namespace, naming both lines.
fn each_once(names: &[Named<'_>], namespace: &str) -> Result<(), Error> {
    let mut seen: BTreeMap<&str, &Named<'_>> = BTreeMap::new();
    for named in names {
        if let Some(first) = seen.get(named.name.value.as_str()) {
            return Err(contradiction(
                named.file,
                format!("{:?} names two {namespace}", named.name.value),
                (at(named.name), named.field, "the second"),
                vec![anchor(at(first.name), first.field, "the first")],
                &format!(
                    "rename one of them: {namespace} are told apart by name alone, wherever \
                     one is referred to"
                ),
            ));
        }
        seen.insert(&named.name.value, named);
    }
    Ok(())
}

/// The names each of `declared` gives by `each`, with their files.
fn gathered<'a>(
    declared: &[Declared<'a>],
    each: impl Fn(&Declared<'a>) -> Vec<(&'a Spanned<String>, &'static str)>,
) -> Vec<Named<'a>> {
    declared
        .iter()
        .flat_map(|one| {
            each(one).into_iter().map(|(name, field)| Named {
                name,
                field,
                file: one.file,
                trust: one.trust,
            })
        })
        .collect()
}

/// Every name `declared` give, apart where it must be.
///
/// # Errors
///
/// [`Error::Contradiction`] at the second of two names in one namespace;
/// [`Error::Invalid`] at a workload's name that is a machine's, a
/// network's, a subdomain, reserved, or begins with `atomos-`.
pub fn apart(context: &Context<'_>, declared: &[Declared<'_>]) -> Result<(), Error> {
    let shared = gathered(declared, |one| {
        let databases = one
            .database_clusters
            .iter()
            .flat_map(|cluster| cluster.databases.value.iter())
            .map(|database| (&database.name, "database_clusters.databases.name"));
        let stores = one
            .key_value_stores
            .iter()
            .map(|store| (&store.name, "key_value_stores.name"));
        let buckets = one
            .buckets
            .iter()
            .map(|bucket| (&bucket.name, "buckets.name"));
        let volumes = one
            .volumes
            .iter()
            .map(|volume| (&volume.name, "volumes.name"));
        databases
            .chain(stores)
            .chain(buckets)
            .chain(volumes)
            .collect()
    });
    each_once(&shared, "entries that keep data")?;
    let clusters = gathered(declared, |one| {
        one.database_clusters
            .iter()
            .map(|cluster| (&cluster.name, "database_clusters.name"))
            .collect()
    });
    each_once(&clusters, "database clusters")?;
    let workloads = gathered(declared, |one| {
        one.workloads
            .iter()
            .map(|workload| (&workload.name, "workloads.name"))
            .collect()
    });
    each_once(&workloads, "workloads")?;
    for named in &workloads {
        a_name_of_its_own(context, named)?;
    }
    for named in &shared {
        no_binding_s_name(named)?;
    }
    Ok(())
}

/// A workload's name, which becomes `<name>.<domain>`: no other thing's
/// there.
fn a_name_of_its_own(context: &Context<'_>, named: &Named<'_>) -> Result<(), Error> {
    let (file, name) = (named.file, named.name);
    let text = name.value.as_str();
    // The plane's own take atomos's prefix and the names its services
    // answer: what is reserved is reserved for them.
    let own = named.trust == super::Trust::Plane;
    let taken = if context.machines.contains(&text) {
        Some("a machine's name, which is <name>.<domain> already".to_owned())
    } else if context.networks.contains(&text) {
        Some("a network's name, which its resolver holds as <name>.<domain>".to_owned())
    } else if context.subdomains.contains(&text) {
        Some("a network's subdomain, a zone of its own under the domain".to_owned())
    } else if own {
        None
    } else if text.starts_with(ATOMOS_OWN) {
        Some(format!(
            "a name beginning {ATOMOS_OWN:?}, which only what atomos names itself takes: the \
             plane's own workloads"
        ))
    } else {
        reserved(text).map(|why| format!("a reserved name: {why}"))
    };
    let Some(taken) = taken else {
        return Ok(());
    };
    Err(invalid(
        file,
        at(name),
        "workloads.name",
        (
            "a workload's name that is another thing's",
            "a name of its own: no machine's, network's, subdomain or reserved name",
        ),
        format!("{text:?}, {taken}"),
        "rename the workload: its name becomes <name>.<domain>, and a name under the domain is \
         one thing's",
    ))
}

/// The directories below `/bindings/` a reference is projected at by a
/// fixed name (research `platform-services.md` §6): an entry that keeps
/// data, projected at its own name where it is a store or a bucket, takes
/// none of them, nor the prefix of a use's.
pub const BINDINGS: &[&str] = &["database", "identity", "login"];

/// The prefix of a use's binding, `/bindings/uses-<workload>`.
pub const USES_PREFIX: &str = "uses-";

/// An entry's name that is no fixed binding's: its own directory below
/// `/bindings/` is never another reference's.
fn no_binding_s_name(named: &Named<'_>) -> Result<(), Error> {
    let text = named.name.value.as_str();
    if !BINDINGS.contains(&text) && !text.starts_with(USES_PREFIX) {
        return Ok(());
    }
    Err(invalid(
        named.file,
        at(named.name),
        named.field,
        (
            "the name of another reference's binding",
            "a name of its own below /bindings/",
        ),
        format!("{text:?}"),
        &format!(
            "rename it: /bindings/{text} is where a workload finds {}, and a store's or a \
             bucket's binding is at its own name",
            if text.starts_with(USES_PREFIX) {
                "a workload it uses"
            } else {
                "its database, its identity or its login"
            }
        ),
    ))
}
