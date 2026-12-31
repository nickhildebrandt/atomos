// SPDX-License-Identifier: Apache-2.0

//! Who may do what on the model's socket (research atomos-network-manager,
//! section 4.7, item 4): a table of the build's, by account, stated as
//! `atomos-peer`'s one admission rule ([`Scopes::rules`], decision 0216 as
//! amended on 2026-12-23) -- each account's uid, root's, then anyone's --
//! and judged by the uid the kernel says the peer had when it connected
//! (`SO_PEERCRED`), never by its process: a process's number is reused,
//! and a unit found from one is a guess (the `zbus_polkit` advisory). The
//! rule that admits a caller is its row ([`Scopes::row`]).
//!
//! - **The socket itself** is mode 0660 in a group every agent's unit names
//!   (`atomos-network-manager-clients`): the kernel checks that at
//!   `connect()`, before this table is read.
//! - **An account of [`ACCOUNTS`]** reads the kinds of its row, tells the
//!   facts of its row about the networks the plan gives that kind of fact,
//!   asks for elements of the sets of its row, and the firewall's writer
//!   acknowledges.
//! - **Root** reads everything, and alone asks for the whole model
//!   (`Snapshot`): it is the administrator. It writes nothing: what an
//!   administrator reaches on this socket only reads (A-10). It, and whoever
//!   reads the enforcement, asks what the firewall does with a packet
//!   (`ExplainPacket`).
//! - **Anyone else** in the group -- a readiness unit, a user of the
//!   moment -- asks only whether a network is configured.
//!
//! Each uid holds at most [`SUBSCRIPTIONS`] subscriptions and
//! [`PER_ACCOUNT`] connections, and the socket at most [`CONNECTIONS`]
//! connections of everyone's and [`PER_ACCOUNT`] more for root and each
//! account of the table, each sent at most [`QUEUE`] bytes ahead of what it
//! read: the reconciler's memory stays bounded whatever a peer does.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroU32;

use atomos_network_plan::{Addressing, Plan};
use atomos_peer::Rule;

use crate::control::{ElementRequest, Fact};
use crate::model::Kind;

/// The streams -- subscriptions and readiness -- one uid holds at most.
pub const SUBSCRIPTIONS: usize = 4;

/// The connections the socket holds at most of everyone's together, past
/// which only root and the accounts of the table are held, in a reserve of
/// their own ([`PER_ACCOUNT`]).
pub const CONNECTIONS: NonZeroU32 = match NonZeroU32::new(64) {
    Some(connections) => connections,
    None => panic!("a socket holds a connection"),
};

/// The connections each uid holds at most; and the room past
/// [`CONNECTIONS`] kept for root and each account of the table, so that no
/// caller keeps the firewall's writer or an agent out.
pub const PER_ACCOUNT: NonZeroU32 = match NonZeroU32::new(8) {
    Some(connections) => connections,
    None => panic!("a uid holds a connection"),
};

/// The bytes a connection is sent ahead of what it read at most: a
/// subscriber further behind is cut off with `ResyncRequired`.
pub const QUEUE: usize = 1024 * 1024;

/// What a peer may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    /// The kinds it reads: subscribes to, and has explained.
    pub reads: &'static [Kind],
    /// The kinds of facts it tells.
    pub tells: &'static [Kind],
    /// The sets it asks for elements of.
    pub sets: &'static [&'static str],
    /// Whether it acknowledges the enforcement it holds: the firewall's
    /// writer.
    pub acknowledges: bool,
    /// Whether it is the administrator: root.
    pub administers: bool,
}

/// What anyone in the socket's group may do: ask whether a network is
/// configured, and nothing else.
pub const ANYONE: Scope = Scope {
    reads: &[],
    tells: &[],
    sets: &[],
    acknowledges: false,
    administers: false,
};

/// What root may do: read everything, and nothing else.
pub const ROOT: Scope = Scope {
    reads: &Kind::ALL,
    administers: true,
    ..ANYONE
};

/// The accounts of the agents, and what each may do (research section
/// 4.7's table; a row whose account the image does not have grants
/// nothing). The engines are not here: their identity is the connection
/// the reconciler itself opened (roadmap M21.6).
pub const ACCOUNTS: &[(&str, Scope)] = &[
    // The front of NetworkManager's D-Bus interface (M21.15): the whole
    // model; its requests come with the desktop's profiles (M21.31).
    (
        "atomos-network-manager-front",
        Scope {
            reads: &Kind::ALL,
            ..ANYONE
        },
    ),
    // The firewall's writer (M21.19): the enforcement it writes, the
    // barriers it acknowledges, and what the machine learnt -- the leases,
    // the routes they named and what the learnt tables hold -- which the
    // ruleset of a way out's place is written against.
    (
        "atomos-firewall",
        Scope {
            reads: &[Kind::Enforcement, Kind::Lease, Kind::LearntRoute],
            acknowledges: true,
            ..ANYONE
        },
    ),
    // Kea's one lease reader (M21.21): the leases of the networks the
    // machine serves.
    (
        "atomos-kea-leases",
        Scope {
            tells: &[Kind::ServedLease],
            ..ANYONE
        },
    ),
    // The IDS's responder (M5.58): the destinations it blocks and the
    // clients it quarantines, its two sets of the ruleset's.
    (
        "atomos-respond",
        Scope {
            sets: &["respond.destinations", "respond.quarantined"],
            ..ANYONE
        },
    ),
    // The clients' teller and the lease names (M21.21): the served leases.
    (
        "atomos-ingress-clients",
        Scope {
            reads: &[Kind::ServedLease],
            ..ANYONE
        },
    ),
    (
        "atomos-lease-names",
        Scope {
            reads: &[Kind::ServedLease],
            ..ANYONE
        },
    ),
    // dyndns and the time adapter (M21.22): the networks, the ways out
    // among them, and their leases.
    (
        "atomos-dyndns",
        Scope {
            reads: &[Kind::Network, Kind::Lease],
            ..ANYONE
        },
    ),
    (
        "atomos-time-adapter",
        Scope {
            reads: &[Kind::Network],
            ..ANYONE
        },
    ),
    // The node agent's telemetry (M7.19): the whole model.
    (
        "atomos-node",
        Scope {
            reads: &Kind::ALL,
            ..ANYONE
        },
    ),
];

/// The sets the model's enforcement fills: every set a row of `accounts`
/// asks for elements of. What such a set holds is the model's elements of
/// it, and nothing else; every other set of the ruleset is filled by
/// another (a threat feed's loader, k3s's unit) or by the ruleset itself.
#[must_use]
pub fn enforced_sets(accounts: &[(&'static str, Scope)]) -> BTreeSet<&'static str> {
    accounts
        .iter()
        .flat_map(|(_, scope)| scope.sets.iter().copied())
        .collect()
}

impl Scope {
    /// Whether it may ask what the firewall does with a packet
    /// (`ExplainPacket`): the administrator, and whoever reads the
    /// enforcement whose elements decide it.
    #[must_use]
    pub fn explains_packets(&self) -> bool {
        self.administers || self.reads(Kind::Enforcement)
    }

    /// Whether it reads `kind`.
    #[must_use]
    pub fn reads(&self, kind: Kind) -> bool {
        self.reads.contains(&kind)
    }

    /// Why it may not tell `fact`, where it may not: a kind of fact not
    /// its own, or a network the plan gives no such fact -- a served lease
    /// is of a network the machine is the authority of, a lease of one it
    /// learns.
    #[must_use]
    pub fn refusal_of_fact(&self, fact: &Fact, plan: &Plan) -> Option<String> {
        if !self.tells.contains(&fact.kind()) {
            return Some(format!(
                "the caller does not tell facts of the kind {}",
                fact.kind().word()
            ));
        }
        let addressing = match fact.kind() {
            Kind::Lease => Addressing::Learnt,
            _ => Addressing::Fixed,
        };
        let network = fact.subject();
        if plan
            .networks
            .iter()
            .any(|planned| planned.name == *network && planned.addressing == addressing)
        {
            return None;
        }
        Some(format!(
            "the plan has no network {network} that a fact of the kind {} is about",
            fact.kind().word()
        ))
    }

    /// Why it may not ask for `element`, where it may not.
    #[must_use]
    pub fn refusal_of_element(&self, element: &ElementRequest) -> Option<String> {
        (!self.sets.contains(&element.set.as_str())).then(|| {
            format!(
                "the caller does not ask for elements of the set {}",
                element.set
            )
        })
    }
}

/// The uid of `account` in `passwd`, the text of `/etc/passwd`: that of
/// the first entry of passwd(5) whose name is the account's.
#[must_use]
pub fn uid_of(passwd: &str, account: &str) -> Option<u32> {
    atomos_accounts::passwd::entries(passwd)
        .find(|entry| entry.name == account)
        .map(|entry| entry.uid)
}

/// The table, by uid.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Scopes {
    by_uid: BTreeMap<u32, (&'static str, Scope)>,
    shared: Vec<(u32, Vec<&'static str>)>,
}

impl Scopes {
    /// The rows of `accounts` whose accounts `passwd` -- the text of
    /// `/etc/passwd` -- has, by their uids. An account the image does not
    /// have is no row; root's uid is never a row's. Accounts that share a
    /// uid are no rows either: a connection says its uid alone, never which
    /// of them called, so neither is granted its scope ([`Scopes::shared`]).
    #[must_use]
    pub fn of(passwd: &str, accounts: &[(&'static str, Scope)]) -> Self {
        let mut rows: BTreeMap<u32, Vec<(&'static str, Scope)>> = BTreeMap::new();
        for (account, scope) in accounts {
            if let Some(uid) = uid_of(passwd, account).filter(|uid| *uid != 0) {
                rows.entry(uid).or_default().push((*account, *scope));
            }
        }
        let (alone, shared): (BTreeMap<_, _>, BTreeMap<_, _>) =
            rows.into_iter().partition(|(_, rows)| rows.len() == 1);
        Self {
            by_uid: alone
                .into_iter()
                .flat_map(|(uid, rows)| rows.into_iter().map(move |row| (uid, row)))
                .collect(),
            shared: shared
                .into_iter()
                .map(|(uid, rows)| (uid, rows.into_iter().map(|(account, _)| account).collect()))
                .collect(),
        }
    }

    /// The uids two or more accounts of the table share, each with its
    /// accounts, in the table's order: an image built wrong, granted
    /// nothing, and said in the journal.
    #[must_use]
    pub fn shared(&self) -> &[(u32, Vec<&'static str>)] {
        &self.shared
    }

    /// Whether the image has `account`.
    #[must_use]
    pub fn holds(&self, account: &str) -> bool {
        self.by_uid.values().any(|(name, _)| *name == account)
    }

    /// Who may ask, as `atomos-peer`'s one admission rule says it: each
    /// account of the table by its uid, in the order of the uids, then
    /// root, then anyone in the socket's group -- each a rule of the user
    /// alone, which reads nothing of the process. The rule that admits a
    /// caller is its row ([`Scopes::row`]).
    #[must_use]
    pub fn rules(&self) -> Vec<Rule<'static>> {
        self.by_uid
            .keys()
            .map(|uid| Rule::User(*uid))
            .chain([Rule::User(0), Rule::AnyUser])
            .collect()
    }

    /// How many of the callers [`Scopes::rules`] admits are listed: root and
    /// each account of the table.
    #[must_use]
    pub fn listed(&self) -> u32 {
        u32::try_from(self.by_uid.len()).map_or(u32::MAX, |rows| rows.saturating_add(1))
    }

    /// Who the caller of user `uid` that [`Scopes::rules`]' rule at `rule`
    /// admitted is, what it may do, and whether it is listed -- root or an
    /// account of the table, whose connections are counted apart: an
    /// account's row, root's, or anyone's.
    #[must_use]
    pub fn row(&self, rule: usize, uid: u32) -> (String, Scope, bool) {
        match self.by_uid.values().nth(rule) {
            Some((account, scope)) => ((*account).to_owned(), *scope, true),
            None if rule == self.by_uid.len() => ("root".to_owned(), ROOT, true),
            None => (format!("uid {uid}"), ANYONE, false),
        }
    }
}
