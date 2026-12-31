// SPDX-License-Identifier: Apache-2.0

//! What the project adds to the actions' own implicit authorisations: the
//! classification of the image's actions -- those that make their subject
//! root, or reach another person's data or the machine's configuration,
//! and the ordinary ones -- the administrative groups, and the rules
//! decided elsewhere, each with its reason.
//!
//! **Nobody becomes root through the authority from a list**
//! (D-20261231-0133, amending the coordinator's R3-2 of 2026-12-30): an
//! action that grants root ([`ROOT_GRANTING`]) is authorised only where a
//! rule below names it, and refused to everybody else but root itself.
//! The administrator's one way to root is the certificate check at the
//! screen (44-rootatscreen), refused until it stands; no group of the
//! image's grants it, no list of the project's, and no other right: there
//! is no sixth right to elevate (0297, question 6, settled no). Until
//! then an `auth_admin*` challenge is refused too, and no other person
//! authenticates over the subject's shoulder.
//! Which right makes root once that check stands is the catalogue's
//! (decision 0456; the coordinator's D-20261229-2236 and D-20261229-2312
//! of 2026-12-29): `full` on every machine, and `administer` on the
//! machines of its scope that are not infrastructure, decided by one
//! function of the administrators' rights, `may_become_root`, not built
//! yet (the record names its block, 01-administerright). The right to act
//! for persons gives no root.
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
//! someone classifies it -- by the coordinator's measure of 2026-12-27,
//! what gives root, another person's data or the machine's configuration
//! is an administrator's ([`ROOT_GRANTING`]).
//!
//! **An administrative group** ([`ADMINISTRATIVE`]) is never the image's
//! `/etc/group`'s to fill: a package's rule that names one grants nobody
//! (Q-364; D-20261231-0133).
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

/// The actions that are an administrator's alone: those that grant root --
/// each runs code as root, writes what root runs or trusts, or makes an
/// account that becomes root -- and, by the coordinator's measure of
/// 2026-12-27, those that reach another person's data or the machine's
/// configuration. An action of a package the image lacks matches nothing
/// and costs nothing.
pub const ROOT_GRANTING: [RootGranting; 29] = [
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
    RootGranting {
        action: "org.freedesktop.login1.power-off-multiple-sessions",
        prefix: false,
        reason: "the machine switched off while other people are logged in: their sessions \
         and their unsaved work end with it (the coordinator's measure, 2026-12-27: another \
         person's data)",
    },
    RootGranting {
        action: "org.freedesktop.login1.reboot-multiple-sessions",
        prefix: false,
        reason: "the machine started again while other people are logged in: their sessions \
         and their unsaved work end with it (the coordinator's measure, 2026-12-27)",
    },
    RootGranting {
        action: "org.freedesktop.login1.suspend-multiple-sessions",
        prefix: false,
        reason: "the machine put to sleep under other people's sessions, whatever they run \
         (the coordinator's measure, 2026-12-27)",
    },
    RootGranting {
        action: "org.freedesktop.login1.hibernate-multiple-sessions",
        prefix: false,
        reason: "the machine hibernated under other people's sessions, whatever they run \
         (the coordinator's measure, 2026-12-27)",
    },
    RootGranting {
        action: "org.freedesktop.login1.set-self-linger",
        prefix: false,
        reason: "a person's services kept running past their session, in the machine's list \
         of lingering users -- a service manager of their own, which no person has \
         (D-20261223-0802): the machine's configuration",
    },
    RootGranting {
        action: "org.freedesktop.login1.set-reboot-",
        prefix: true,
        reason: "the machine's next boot chosen -- a boot loader's entry or its menu, the \
         firmware's setup, the kernel's reboot parameter: the machine's configuration",
    },
    RootGranting {
        action: "org.freedesktop.NetworkManager.",
        prefix: true,
        reason: "the machine's network -- its connections, radios, shared networks and \
         checks: the machine's configuration; NetworkManager answers root alone on every \
         atomos machine (`auth-polkit=root-only`), so it asks nobody else's anyway",
    },
    RootGranting {
        action: "org.freedesktop.udisks2.",
        prefix: true,
        reason: "every disk and medium as udisks reaches them, as root and unconfined: one \
         action checks, repairs and relabels alike (decision 0203), so nothing of udisks is \
         a person's until Files' host-access profile (M22.23)",
    },
    RootGranting {
        action: "org.freedesktop.color-manager.",
        prefix: true,
        reason: "the colour profiles of every person's screens and printers, which colord \
         keeps for the whole machine: the machine's configuration; nothing of atomos asks it",
    },
    RootGranting {
        action: "org.freedesktop.UPower.enable-charging-limit",
        prefix: false,
        reason: "the battery's charging limit, the machine's for every person: the machine's \
         configuration",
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
pub const ORDINARY: [Ordinary<'static>; 17] = [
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
    Ordinary {
        action: "org.freedesktop.hostname1.get-product-uuid",
        reason: "the machine's product UUID read, an identifier of its hardware -- no root, \
                 no other person's data, nothing of its configuration changed (the \
                 coordinator's measure, 2026-12-27); systemd-networkd's rules grant it to \
                 networkd's account alone, for its DHCP identifier",
    },
    Ordinary {
        action: "org.freedesktop.login1.hibernate",
        reason: "the machine's memory written to its swap and the machine switched off, as \
                 its key does for the person at it -- an active local session's alone, by \
                 logind's defaults (the coordinator, 2026-12-27)",
    },
    Ordinary {
        action: "org.freedesktop.login1.suspend",
        reason: "the machine put to sleep, as its key or its lid does for the person at it \
                 -- an active local session's alone, by logind's defaults (the coordinator, \
                 2026-12-27)",
    },
    Ordinary {
        action: "org.freedesktop.login1.reboot",
        reason: "the machine started again, as its power button and its key do for the \
                 person at it -- an active local session's alone, by logind's defaults (the \
                 coordinator, 2026-12-27)",
    },
    Ordinary {
        action: "org.freedesktop.login1.inhibit-block-idle",
        reason: "an inhibitor the active local session's own programs hold (DECIDED; the \
                 coordinator, 2026-12-27): the screen kept from blanking while a film plays -- the session manager's, for \
                 an app of the session",
    },
    Ordinary {
        action: "org.freedesktop.login1.inhibit-block-shutdown",
        reason: "an inhibitor the active local session's own programs hold (DECIDED; the \
                 coordinator, 2026-12-27): the machine kept from switching off while unsaved work is open -- the \
                 session manager's, for an app of the session",
    },
    Ordinary {
        action: "org.freedesktop.login1.inhibit-block-sleep",
        reason: "an inhibitor the active local session's own programs hold (DECIDED; the \
                 coordinator, 2026-12-27): the machine kept from sleeping while a copy runs -- the session manager's, \
                 for an app of the session",
    },
    Ordinary {
        action: "org.freedesktop.login1.inhibit-delay-shutdown",
        reason: "an inhibitor the active local session's own programs hold (DECIDED; the \
                 coordinator, 2026-12-27): the shutdown held a moment so that the session's state is kept first",
    },
    Ordinary {
        action: "org.freedesktop.login1.inhibit-delay-sleep",
        reason: "an inhibitor the active local session's own programs hold (DECIDED; the \
                 coordinator, 2026-12-27): sleep held a moment so that the compositor locks the screen first",
    },
    Ordinary {
        action: "org.freedesktop.login1.inhibit-handle-hibernate-key",
        reason: "an inhibitor the active local session's own programs hold (DECIDED; the \
                 coordinator, 2026-12-27): the hibernate key taken from logind by the session's own services, which act \
                 on it themselves",
    },
    Ordinary {
        action: "org.freedesktop.login1.inhibit-handle-lid-switch",
        reason: "an inhibitor the active local session's own programs hold (DECIDED; the \
                 coordinator, 2026-12-27): the lid taken from logind by the session's own services, which act on it \
                 themselves",
    },
    Ordinary {
        action: "org.freedesktop.login1.inhibit-handle-power-key",
        reason: "an inhibitor the active local session's own programs hold (DECIDED; the \
                 coordinator, 2026-12-27): the power key taken from logind by the session's own services, which act on \
                 it themselves",
    },
    Ordinary {
        action: "org.freedesktop.login1.inhibit-handle-reboot-key",
        reason: "an inhibitor the active local session's own programs hold (DECIDED; the \
                 coordinator, 2026-12-27): the reboot key taken from logind by the session's own services, which act on \
                 it themselves",
    },
    Ordinary {
        action: "org.freedesktop.login1.inhibit-handle-suspend-key",
        reason: "an inhibitor the active local session's own programs hold (DECIDED; the \
                 coordinator, 2026-12-27): the suspend key taken from logind by the session's own services, which act on \
                 it themselves",
    },
];

/// The groups that name administrators wherever Debian's packages key on
/// them: never the image's `/etc/group`'s to fill, and a rule keyed on one
/// grants nobody (Q-364; D-20261231-0133).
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

/// The rules decided elsewhere, in the order they are asked: the first
/// that applies answers.
pub const DECIDED: [Decided; 34] = [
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
        action: "org.freedesktop.login1.chvt",
        whom: Whom::Standing(Standing::Any),
        details: &[],
        implicit: Implicit::No,
        reason: "the graphics device's console switch (decision 0293, rule 2): refused to \
                 everyone else -- a process of a session behind the active one at its seat, \
                 of a remote session, or of none (an app, a login over SSH) -- whom logind's \
                 own defaults (`allow_inactive` yes, `allow_any` auth_admin_keep, as systemd \
                 v263 ships them: src/login/org.freedesktop.login1.policy:405-413) would let \
                 switch or ask; the two rules above come first",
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
    standing(
        "org.freedesktop.login1.inhibit-block-idle",
        Standing::Active,
        Implicit::Yes,
        SESSION_INHIBITS,
    ),
    standing(
        "org.freedesktop.login1.inhibit-block-idle",
        Standing::Any,
        Implicit::AuthAdminKeep,
        INHIBITS_ELSEWHERE,
    ),
    standing(
        "org.freedesktop.login1.inhibit-block-shutdown",
        Standing::Active,
        Implicit::Yes,
        SESSION_INHIBITS,
    ),
    standing(
        "org.freedesktop.login1.inhibit-block-shutdown",
        Standing::Any,
        Implicit::AuthAdminKeep,
        INHIBITS_ELSEWHERE,
    ),
    standing(
        "org.freedesktop.login1.inhibit-block-sleep",
        Standing::Active,
        Implicit::Yes,
        SESSION_INHIBITS,
    ),
    standing(
        "org.freedesktop.login1.inhibit-block-sleep",
        Standing::Any,
        Implicit::AuthAdminKeep,
        INHIBITS_ELSEWHERE,
    ),
    standing(
        "org.freedesktop.login1.inhibit-delay-shutdown",
        Standing::Active,
        Implicit::Yes,
        SESSION_INHIBITS,
    ),
    standing(
        "org.freedesktop.login1.inhibit-delay-shutdown",
        Standing::Any,
        Implicit::AuthAdminKeep,
        INHIBITS_ELSEWHERE,
    ),
    standing(
        "org.freedesktop.login1.inhibit-delay-sleep",
        Standing::Active,
        Implicit::Yes,
        SESSION_INHIBITS,
    ),
    standing(
        "org.freedesktop.login1.inhibit-delay-sleep",
        Standing::Any,
        Implicit::AuthAdminKeep,
        INHIBITS_ELSEWHERE,
    ),
    standing(
        "org.freedesktop.login1.inhibit-handle-hibernate-key",
        Standing::Active,
        Implicit::Yes,
        SESSION_TAKES_KEYS,
    ),
    standing(
        "org.freedesktop.login1.inhibit-handle-hibernate-key",
        Standing::Any,
        Implicit::No,
        KEYS_ELSEWHERE,
    ),
    standing(
        "org.freedesktop.login1.inhibit-handle-lid-switch",
        Standing::Active,
        Implicit::Yes,
        SESSION_TAKES_KEYS,
    ),
    standing(
        "org.freedesktop.login1.inhibit-handle-lid-switch",
        Standing::Any,
        Implicit::No,
        KEYS_ELSEWHERE,
    ),
    standing(
        "org.freedesktop.login1.inhibit-handle-power-key",
        Standing::Active,
        Implicit::Yes,
        SESSION_TAKES_KEYS,
    ),
    standing(
        "org.freedesktop.login1.inhibit-handle-power-key",
        Standing::Any,
        Implicit::No,
        KEYS_ELSEWHERE,
    ),
    standing(
        "org.freedesktop.login1.inhibit-handle-reboot-key",
        Standing::Active,
        Implicit::Yes,
        SESSION_TAKES_KEYS,
    ),
    standing(
        "org.freedesktop.login1.inhibit-handle-reboot-key",
        Standing::Any,
        Implicit::No,
        KEYS_ELSEWHERE,
    ),
    standing(
        "org.freedesktop.login1.inhibit-handle-suspend-key",
        Standing::Active,
        Implicit::Yes,
        SESSION_TAKES_KEYS,
    ),
    standing(
        "org.freedesktop.login1.inhibit-handle-suspend-key",
        Standing::Any,
        Implicit::No,
        KEYS_ELSEWHERE,
    ),
    standing(
        "org.freedesktop.login1.power-off-multiple-sessions",
        Standing::Any,
        Implicit::AuthAdminKeep,
        BY_PROOF,
    ),
    standing(
        "org.freedesktop.login1.reboot-multiple-sessions",
        Standing::Any,
        Implicit::AuthAdminKeep,
        BY_PROOF,
    ),
    standing(
        "org.freedesktop.login1.suspend-multiple-sessions",
        Standing::Any,
        Implicit::AuthAdminKeep,
        BY_PROOF,
    ),
    standing(
        "org.freedesktop.login1.hibernate-multiple-sessions",
        Standing::Any,
        Implicit::AuthAdminKeep,
        BY_PROOF,
    ),
    standing(
        "org.freedesktop.login1.set-self-linger",
        Standing::Any,
        Implicit::AuthAdminKeep,
        BY_PROOF,
    ),
    standing(
        "org.freedesktop.login1.set-reboot-parameter",
        Standing::Any,
        Implicit::AuthAdminKeep,
        BY_PROOF,
    ),
    standing(
        "org.freedesktop.login1.set-reboot-to-boot-loader-entry",
        Standing::Any,
        Implicit::AuthAdminKeep,
        BY_PROOF,
    ),
    standing(
        "org.freedesktop.login1.set-reboot-to-boot-loader-menu",
        Standing::Any,
        Implicit::AuthAdminKeep,
        BY_PROOF,
    ),
    standing(
        "org.freedesktop.login1.set-reboot-to-firmware-setup",
        Standing::Any,
        Implicit::AuthAdminKeep,
        BY_PROOF,
    ),
];

/// A rule for whoever stands at least `least`, asking no details.
const fn standing(
    action: &'static str,
    least: Standing,
    implicit: Implicit,
    reason: &'static str,
) -> Decided {
    Decided {
        action,
        whom: Whom::Standing(least),
        details: &[],
        implicit,
        reason,
    }
}

/// Why the active local session's programs hold the inhibitors of sleep,
/// shutdown and idle.
const SESSION_INHIBITS: &str = "the session's own inhibitors (the coordinator, 2026-12-27): the \
     active local session's programs hold them as logind's defaults let them -- the session \
     manager's block of shutdown, sleep and idle for an app of the session, the compositor's \
     delay of sleep so that the screen is locked first";

/// Why nobody else holds them but an administrator.
const INHIBITS_ELSEWHERE: &str = "an inhibitor from anyone else -- a session behind the active \
     one, a remote one, or none -- an administrator's, by proof (the coordinator, 2026-12-27), \
     where logind's defaults let an inactive session, and for some anyone, hold it";

/// Why the session's own services take the hardware keys and the lid.
const SESSION_TAKES_KEYS: &str = "a hardware key or the lid taken from logind by the active \
     local session's own services (the coordinator, 2026-12-27): they stand in the session, \
     and an app stands in none (decision 0293), so the principal is told by its standing";

/// Why nobody else takes them.
const KEYS_ELSEWHERE: &str = "a hardware key or the lid taken by anyone else: never (the \
     coordinator, 2026-12-27), where logind's defaults let an inactive session";

/// Why the actions refused to persons are an administrator's by proof.
const BY_PROOF: &str = "refused to persons, an administrator's by proof (the coordinator, \
     2026-12-27): it reaches other people's sessions or the machine's configuration \
     (`ROOT_GRANTING`), where logind's defaults would let the active session have it";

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

    /// Whether it is for `subject`, checked for `action` with `details`.
    #[must_use]
    pub fn applies<I>(
        &self,
        action: &str,
        subject: &crate::decide::Subject<I>,
        details: &crate::subject::Details,
    ) -> bool {
        self.names(action)
            && self.uid.is_none_or(|own| own == subject.uid)
            && self.gid.is_none_or(|own| subject.groups.contains(&own))
            && self.standing.is_none_or(|least| subject.standing >= least)
            && self.details.iter().all(|condition| {
                details
                    .get(&condition.key)
                    .is_some_and(|value| condition.met_by(value))
            })
    }
}

#[cfg(test)]
mod tests {
    use super::{BY_PROOF, DECIDED, Whom, standing};
    use crate::action::{Implicit, Standing};

    /// Requirement: a rule by standing, as [`DECIDED`] writes most of
    /// logind's, is for whoever stands at least so and asks no details.
    /// Technique: one rule built at run time, compared with the table's.
    /// Oracle: the table's own entry.
    #[test]
    fn a_rule_by_standing_asks_no_details() {
        let rule = standing(
            "org.freedesktop.login1.set-self-linger",
            Standing::Any,
            Implicit::AuthAdminKeep,
            BY_PROOF,
        );
        assert_eq!(rule.whom, Whom::Standing(Standing::Any));
        assert_eq!(rule.details, []);
        assert!(DECIDED.contains(&rule), "{rule:?}");
    }
}
