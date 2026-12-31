// SPDX-License-Identifier: Apache-2.0

//! What the project adds to the actions' own implicit authorisations: the
//! classification of the image's actions -- those that make their subject
//! root, which only an administrator holds, and the ordinary ones -- the
//! administrative groups, and the rules decided elsewhere, each with its
//! reason.
//!
//! **Becoming root is for the project's administrators alone** (the
//! owner, 2026-12-23 08:18; the coordinator's 2026-12-22 22:31 from
//! Q-364, Q-392 and decision 0096): an action that grants root
//! ([`ROOT_GRANTING`]) is authorised only for an administrator whose right
//! makes root on the machine (decision 0297 point 4) -- or where a rule
//! below names it. No group of the image's grants it. Which right makes
//! root is the catalogue's (decision 0456; the coordinator's
//! D-20261229-2236 and D-20261229-2312 of 2026-12-29): `full` on every
//! machine, and `administer` on the machines of its scope that are not
//! infrastructure, decided by one function of the administrators' rights,
//! `may_become_root`, not built yet (the record names its block): until
//! 01-administerright lands, the table (`table.rs`) admits the holders of
//! `full` alone. The right to act for persons gives no root, and no right
//! to elevate is given to anyone who is no administrator. `auth_admin`
//! means an administrator authenticates as themselves, never another
//! person over their shoulder.
//!
//! **Every action a person who is no administrator could be granted is
//! classified** (the coordinator's 2026-12-24 01:35 ruling on the
//! review): root-granting ([`ROOT_GRANTING`]) or ordinary ([`ORDINARY`],
//! and the image's own rows beside it), each with its reason. An action
//! on no row that such a person reaches `yes` or `auth_self` for, by its
//! defaults or by a rule, or through an action that implies it and that
//! they reach so (`org.freedesktop.policykit.imply`, one step, as the
//! decision takes it; impliedaction, 2026-12-24), fails the build by name
//! (`table::compile`): a new package's action stops the build until
//! someone classifies it.
//!
//! **An administrative group** ([`ADMINISTRATIVE`]) is never the image's
//! `/etc/group`'s to fill: a package's rule that names one is met by the
//! signed list's administrators alone (Q-364).
//!
//! **The rules** are declarative, the forms the rules Debian's packages
//! ship use (trusteddialog section 5.2): an action, the subject's account,
//! group or standing, and details the mechanism passes, each matched
//! exactly. There is no rule engine and no JavaScript.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::action::{Implicit, Standing};

/// An action that grants root to whoever is authorised for it, or every
/// action whose identifier begins so, and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootGranting {
    /// The action, or the beginning of the actions' identifiers.
    pub action: &'static str,
    /// Whether `action` is a beginning: a mechanism whose every action
    /// reaches root.
    pub prefix: bool,
    /// What makes it root's.
    pub reason: &'static str,
}

impl RootGranting {
    /// Whether it names `action`.
    #[must_use]
    pub fn names(&self, action: &str) -> bool {
        if self.prefix {
            action.starts_with(self.action)
        } else {
            action == self.action
        }
    }
}

/// The actions that grant root: each runs code as root, writes what root
/// runs or trusts, or makes an account that becomes root. An action of a
/// package the image lacks matches nothing and costs nothing.
pub const ROOT_GRANTING: [RootGranting; 19] = [
    RootGranting {
        action: "org.freedesktop.systemd1.manage-units",
        prefix: false,
        reason: "a transient unit runs any command as root: run0's way to root",
    },
    RootGranting {
        action: "org.freedesktop.systemd1.manage-unit-files",
        prefix: false,
        reason: "a unit file enabled runs as whatever user it names, root included",
    },
    RootGranting {
        action: "org.freedesktop.systemd1.set-environment",
        prefix: false,
        reason: "the manager's environment reaches every service it starts as root",
    },
    RootGranting {
        action: "org.freedesktop.machine1.host-shell",
        prefix: false,
        reason: "a shell on the host as any user, root included",
    },
    RootGranting {
        action: "org.freedesktop.machine1.shell",
        prefix: false,
        reason: "a shell in a machine as any user, root included",
    },
    RootGranting {
        action: "org.freedesktop.machine1.manage-images",
        prefix: false,
        reason: "a machine's image written, whose units and files the host runs and mounts",
    },
    RootGranting {
        action: "org.freedesktop.policykit.exec",
        prefix: false,
        reason: "pkexec runs any program as root",
    },
    RootGranting {
        action: "org.freedesktop.portable1.attach-images",
        prefix: false,
        reason: "a portable service image attached runs its units as root",
    },
    RootGranting {
        action: "org.freedesktop.home1.create-home",
        prefix: false,
        reason: "a home made with its account in any group, an administrators' included",
    },
    RootGranting {
        action: "org.freedesktop.udisks2.modify-device-system",
        prefix: false,
        reason: "a system device written: the root file system's own blocks",
    },
    RootGranting {
        action: "org.freedesktop.udisks2.open-device-system",
        prefix: false,
        reason: "a system device opened for writing: the root file system's own blocks",
    },
    RootGranting {
        action: "org.freedesktop.udisks2.modify-system-configuration",
        prefix: false,
        reason: "fstab and crypttab written: a mount with set-user-id programs",
    },
    RootGranting {
        action: "org.freedesktop.accounts.user-administration",
        prefix: false,
        reason: "another account's password set, or an account made an administrator",
    },
    RootGranting {
        action: "org.libvirt.unix.manage",
        prefix: false,
        reason: "libvirt's full control: a guest's disk is any host file, and its \
         hooks run as root",
    },
    RootGranting {
        action: "org.libvirt.api.",
        prefix: true,
        reason: "libvirt's every operation, the same full control by its parts",
    },
    RootGranting {
        action: "io.systemd.mount-file-system.",
        prefix: true,
        reason: "an image mounted by mountfsd: its file system's set-user-id \
         programs and its kernel parser reached by its author",
    },
    RootGranting {
        action: "org.freedesktop.packagekit.",
        prefix: true,
        reason: "a package installed, removed or its sources changed: maintainers' \
         scripts as root, from a source of the requester's choosing",
    },
    RootGranting {
        action: "org.freedesktop.import1.",
        prefix: true,
        reason: "an image pulled into the machines' store, which machined and \
         portabled then run",
    },
    RootGranting {
        action: "org.freedesktop.realmd.",
        prefix: true,
        reason: "the machine joined to a domain, whose administrators then log in \
         and administer it",
    },
];

/// Whether `action` grants root.
#[must_use]
pub fn grants_root(action: &str) -> bool {
    ROOT_GRANTING.iter().any(|granting| granting.names(action))
}

/// An action a person who is no administrator may be granted, and why
/// nothing of root's is reached by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ordinary<'a> {
    /// The action.
    pub action: &'a str,
    /// Why it is no root's.
    pub reason: &'a str,
}

/// The ordinary actions atomos knows; an image's own rows stand beside them
/// (`table::Sources::ordinary`).
pub const ORDINARY: [Ordinary<'static>; 3] = [
    Ordinary {
        action: "org.freedesktop.login1.chvt",
        reason: "another console shown: each session is guarded by its own lock \
                 and login",
    },
    Ordinary {
        action: "org.freedesktop.login1.power-off",
        reason: "the machine switched off, as its power button does for the \
                 person at it",
    },
    Ordinary {
        action: "org.freedesktop.login1.set-wall-message",
        reason: "a line of text added to the message of a shutdown the same \
                 person may already start: login1.power-off and login1.reboot \
                 imply it (the coordinator, 2026-12-24 19:20)",
    },
];

/// The groups that name administrators wherever Debian's packages key on
/// them: never the image's `/etc/group`'s to fill, only the signed list's
/// (Q-364).
pub const ADMINISTRATIVE: [&str; 3] = ["adm", "sudo", "wheel"];

/// The account of the login daemon, which starts a person's session
/// (decision 0270, M22.16).
pub const LOGIN_DAEMON: &str = "atomos-login";

/// The beginning of a person's session unit, `atomos-desktop@<account>`.
pub const DESKTOP: &str = "atomos-desktop@";

/// The beginning of a person's store unit, `atomos-credentials-store@<uid>`
/// (decision 0316 point 1).
pub const STORE: &str = "atomos-credentials-store@";

/// Whom a rule is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Whom {
    /// A subject of this account, named as the image's accounts name it.
    Account(&'static str),
    /// A subject standing so: the active session's, for one.
    Standing(Standing),
}

/// A detail a decided rule asks the mechanism to have passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Detail {
    /// The key, this value exactly.
    Is(&'static str, &'static str),
    /// The key, the session unit of one of the image's persons:
    /// `atomos-desktop@<account>.service`, each declared person's alone --
    /// never root's, nor a service account's.
    PersonsSession(&'static str),
    /// The key, the store unit of one of the image's persons:
    /// `atomos-credentials-store@<uid>.service`, each declared person's
    /// alone -- never root's, nor a service account's.
    PersonsStore(&'static str),
}

/// A detail a rule asks the mechanism to have passed, as the table holds
/// it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Condition {
    /// The detail's key.
    pub key: String,
    /// The values it may have, each exactly.
    pub values: BTreeSet<String>,
}

impl Condition {
    /// Whether `value` meets it.
    #[must_use]
    pub fn met_by(&self, value: &str) -> bool {
        self.values.contains(value)
    }
}

/// A rule decided elsewhere, as written here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decided {
    /// The action.
    pub action: &'static str,
    /// Whom.
    pub whom: Whom,
    /// The details it asks.
    pub details: &'static [Detail],
    /// What the subject is answered.
    pub implicit: Implicit,
    /// The decision that made it, and why.
    pub reason: &'static str,
}

/// The rules decided elsewhere.
pub const DECIDED: [Decided; 4] = [
    Decided {
        action: "org.freedesktop.login1.chvt",
        whom: Whom::Standing(Standing::Active),
        details: &[],
        implicit: Implicit::Yes,
        reason: "the graphics device's console switch (lane graphicsdevice; M4.124): the person \
                 at the active session switches the console with \
                 Control+Alt+F<n>, through logind's SwitchTo",
    },
    Decided {
        action: "org.freedesktop.login1.chvt",
        whom: Whom::Account(LOGIN_DAEMON),
        details: &[],
        implicit: Implicit::Yes,
        reason: "the graphics device's console switch (lane graphicsdevice; M4.124): the login \
                 daemon brings a session to the screen",
    },
    Decided {
        action: "org.freedesktop.systemd1.manage-units",
        whom: Whom::Account(LOGIN_DAEMON),
        details: &[Detail::PersonsSession("unit"), Detail::Is("verb", "start")],
        implicit: Implicit::Yes,
        reason: "the greeter's hand-over: the login daemon starts a person's session unit, \
                 atomos-desktop@<account>.service, and nothing else -- never root's (Q-364: \
                 root's login is closed)",
    },
    Decided {
        action: "org.freedesktop.systemd1.manage-units",
        whom: Whom::Account(LOGIN_DAEMON),
        details: &[Detail::PersonsStore("unit"), Detail::Is("verb", "start")],
        implicit: Implicit::Yes,
        reason: "the store key's hand-over (decision 0316 point 4; the coordinator, 2026-12-29): \
                 the login daemon starts a person's store unit, \
                 atomos-credentials-store@<uid>.service, before it hands the store its key, \
                 and nothing else -- never root's",
    },
];

/// A rule as the table holds it: its accounts resolved to their ids.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// The action, or the beginning of the actions' identifiers.
    pub action: String,
    /// Whether `action` is a beginning.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub prefix: bool,
    /// The subject's user, where the rule is for an account.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// A group the subject is in, where the rule is for a group's members.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
    /// Whether the rule is for the signed list's administrators alone: a
    /// package's rule that names an administrative group.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub administrators: bool,
    /// The least standing the subject has, where the rule asks one: an
    /// inactive local session or better, or the active one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub standing: Option<Standing>,
    /// The details it asks.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<Condition>,
    /// What the subject is answered.
    pub implicit: Implicit,
    /// Why: the decision that made it, or the package's file it was
    /// translated from.
    pub reason: String,
    /// Whether a package ships it, rather than a decision.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub packaged: bool,
}

impl Rule {
    /// Whether it names `action`.
    #[must_use]
    pub fn names(&self, action: &str) -> bool {
        if self.prefix {
            action.starts_with(&self.action)
        } else {
            action == self.action
        }
    }

    /// Whether it is for `subject`, an administrator or not, checked for
    /// `action` with `details`.
    #[must_use]
    pub fn applies<I>(
        &self,
        action: &str,
        subject: &crate::decide::Subject<I>,
        administrator: bool,
        details: &crate::subject::Details,
    ) -> bool {
        self.names(action)
            && self.uid.is_none_or(|own| own == subject.uid)
            && self.gid.is_none_or(|own| subject.groups.contains(&own))
            && (administrator || !self.administrators)
            && self.standing.is_none_or(|least| subject.standing >= least)
            && self.details.iter().all(|condition| {
                details
                    .get(&condition.key)
                    .is_some_and(|value| condition.met_by(value))
            })
    }
}
