// SPDX-License-Identifier: Apache-2.0

//! Follows `dbus`: `bus/system.conf.in`, `bus/session.conf.in`; each bus's defaults read and
//! rewritten as typed values, no line translated.
//!
//! The bus's policy: who may own which name, and who may send and receive
//! which message (roadmap M22.37, its second part; research
//! `dbus-broker.md` §4.3) -- `dbus-daemon`'s configuration language, the
//! subset the images' packages write, read by one reader ([`document`]),
//! compiled by one compiler ([`compile`]) into one typed form per bus
//! ([`Policy`]) of its kind ([`Scope`]), which the launcher hands the
//! broker over the controller in its wire form ([`policy_value`]) and the
//! broker judges every message by.
//!
//! A library both sides share, not a protocol between two running
//! programs: the bus reads what it compiles, and the image's build and the
//! modules compile what they ship and write. So it holds nothing of the
//! bus's running -- no socket, no wait, no process (§5d rule 4).
//!
//! **One compiler at two moments, and a third.** The image build compiles
//! the image's files and refuses an image whose files do not compile,
//! naming the file, the line and why; a module that writes a file reads it
//! where its plan is made, so that `atomos validate` refuses what the build
//! would; and the launcher compiles the machine's files when it starts and
//! when it is asked to again (`ReloadConfig`, `SIGHUP`).
//!
//! ## The semantics: `dbus-daemon`'s
//!
//! As dbus-daemon(1) says them ("CONFIGURATION FILE", `<policy>`):
//!
//! - **Contexts.** A rule stands in a `<policy>` of the default context, of
//!   a group or of a user. A connection is held to the default context's
//!   rules, then to those of each of its groups -- `SO_PEERGROUPS`, as its
//!   credentials say them (decision 0228), in ascending order, as the kernel
//!   keeps them -- then to its user's; within each, in the order the files
//!   and their lines give them.
//! - **The last matching rule decides.** A rule matches what each of its
//!   attributes matches; the last rule of the connection's that matches
//!   allows or denies. Where none matches, the act is denied.
//! - **Own.** `own` matches the name, `*` every name, and `own_prefix` the
//!   name and every name below it by its dots (`a.b` matches `a.b` and
//!   `a.b.c`, never `a.bc`).
//! - **Send**, judged against the sender's rules for each connection the
//!   message goes to: `send_destination` matches where that connection owns
//!   the name or waits for it in its queue, `send_destination_prefix` where
//!   it owns or waits for a name under the prefix, `*` every message; a
//!   message to the bus itself is to `org.freedesktop.DBus`. The other
//!   attributes match the header's field by its value, and `*` any.
//! - **Receive**, judged against the rules of each connection a message is
//!   delivered to: `receive_sender` matches where the sender owns or waits
//!   for the name -- the bus's own messages are `org.freedesktop.DBus`'s --
//!   and the rest as for send. A broadcast is judged for each recipient
//!   apart, so that a match rule never widens what a connection receives.
//! - **An interface is optional in a message**: an `allow` naming an
//!   interface does not match a message without one, a `deny` does, as
//!   `dbus-daemon` judges them.
//! - **Replies.** A reply a call waits for is let through, and one none
//!   waits for is dropped, by the bus's own bookkeeping of replies
//!   (`atomos_bus::replies`), as `dbus-daemon`'s defaults let through "exactly
//!   one reply to each previously-sent method call": no rule judges a
//!   reply, and a rule about replies is refused.
//!
//! ## Each bus's defaults
//!
//! What each bus holds before any file, [`Policy::of`], the base of every
//! compiled policy: the defaults of `dbus-daemon`'s own `system.conf` and
//! `session.conf`, its default contexts, which no package ships to atomos.
//!
//! | | the system bus | a person's session bus |
//! |---|---|---|
//! | own a name | denied (`<deny own="*"/>`) | allowed |
//! | send a method call | denied (`<deny send_type="method_call"/>`) | allowed |
//! | send a signal | allowed | allowed |
//! | send to the bus itself | allowed | allowed |
//! | send to the bus of `org.freedesktop.systemd1.Activator` | the superuser's alone | allowed |
//! | receive | allowed | allowed |
//!
//! `org.freedesktop.systemd1.Activator` is systemd's interface, by which
//! systemd -- the superuser -- tells the bus that an activation it asked
//! for failed: `system.conf` denies sending it to the bus
//! (`<deny send_destination="org.freedesktop.DBus"
//! send_interface="org.freedesktop.systemd1.Activator"/>`) and allows it the
//! superuser alone, and so does the system bus here, though the bus hears
//! no such report before its activation (M22.39). Where `system.conf` lets
//! the superuser alone call the bus's `Monitoring` and `Debug.Stats`
//! interfaces, and nobody its `UpdateActivationEnvironment`, the bus judges
//! those privileges itself -- who may monitor it by the coordinator's P2
//! (`atomos_bus::broker::Monitoring`), the activation environment with the
//! bus's activation (M22.39), an interface it does not have by
//! `UnknownInterface` -- so that one judge says each.
//!
//! ## Refused, each with its file, its line and why
//!
//! - `at_console`: who sits at a seat is no principal the bus can verify;
//!   a seat's rights are its session's and polkit's.
//! - `context="mandatory"`: there is no layer above the image's policy.
//! - `eavesdrop`: watching messages to others is `BecomeMonitor`'s, P2.
//! - `send_requested_reply` and `receive_requested_reply`: the bus tracks
//!   replies itself.
//! - `user` and `group` on a rule: who may connect is the socket's and the
//!   launcher's judgement of each connection (decision 0228).
//! - `send_broadcast`, `min_fds`, `max_fds`, and every element and
//!   attribute of the bus's own configuration (`<listen>`, `<servicedir>`,
//!   `<apparmor>`, ...): none is a policy atomos's images need; the bus's
//!   own configuration is atomos's.
//! - An `<include>`'s `if_selinux_enabled` and `selinux_root_relative`:
//!   atomos's images run no `SELinux`.
//! - A prefix of one element and a unique name in a rule, which
//!   `dbus-daemon` takes: no bus name has one element, and a unique name is
//!   the bus's to give, which no file can know.
//!
//! A `<limit>` is read and set aside, said where the policy is compiled
//! ([`Compiled::set_aside`]): a connection's budget is the bus's kind's,
//! the same for every connection (decision 0240). So is a `<policy>` of a
//! user or a group the machine does not have, as `dbus-daemon` sets it
//! aside: it applies to nobody.
//!
//! ```
//! use atomos_bus_policy::{Accounts, Groups, Policy, Principal, Scope, compile_text};
//!
//! // A service's file, as its package writes it: its user alone owns its
//! // name on the system bus.
//! let accounts = Accounts::of(
//!     "service:x:101:101::/:/usr/sbin/nologin\n",
//!     "service:x:101:\n",
//! );
//! let compiled = compile_text(
//!     Policy::of(Scope::System),
//!     "/usr/share/dbus-1/system.d/de.ts13.atomos.Example.conf",
//!     r#"<busconfig>
//!   <policy user="service">
//!     <allow own="de.ts13.atomos.Example"/>
//!   </policy>
//! </busconfig>"#,
//!     &accounts,
//! )?;
//! let services = Groups::of([101]);
//! let people = Groups::of([1000]);
//! let service = Principal { uid: 101, groups: &services };
//! let person = Principal { uid: 1000, groups: &people };
//! assert!(compiled.policy.own(service, "de.ts13.atomos.Example").allows());
//! assert!(!compiled.policy.own(person, "de.ts13.atomos.Example").allows());
//! # Ok::<(), atomos_bus_policy::Error>(())
//! ```

#![forbid(unsafe_code)]

mod compiler;
pub mod document;
mod wire;

use std::collections::BTreeMap;
use std::fmt;

use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::{BusName, ErrorName, InterfaceName, MemberName, ObjectPath};

pub use compiler::{
    Accounts, Aside, Compiled, DIRECTORIES, Error, SetAside, Sources, Tree, compile, compile_text,
};
pub use wire::{policy_value, read_policy};

/// Which bus a broker serves, and so which defaults its policy starts from
/// ([`Policy::of`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Scope {
    /// The machine's system bus.
    System,
    /// A person's session bus.
    Session,
}

impl Scope {
    /// The word the launcher is told it by: `system` or `session`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Session => "session",
        }
    }

    /// The scope `word` names.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        [Self::System, Self::Session]
            .into_iter()
            .find(|scope| scope.word() == word)
    }
}

/// Whether a rule allows or denies what it matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Verdict {
    /// `<allow>`.
    Allow,
    /// `<deny>`.
    Deny,
}

impl Verdict {
    /// The element it is written as: `allow` or `deny`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }
}

/// Which names an `own` rule, or a message's destination or sender, is
/// about.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Names {
    /// Every name: `*`, or none given.
    Any,
    /// The one name.
    Exact(BusName),
    /// The name and every name below it by its dots: `own_prefix`,
    /// `send_destination_prefix`.
    Prefix(BusName),
}

impl Names {
    /// Whether `name` is among them.
    #[must_use]
    pub fn contain(&self, name: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(exact) => **exact == *name,
            Self::Prefix(prefix) => name
                .strip_prefix(&**prefix)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('.')),
        }
    }

    /// Whether any of `names` -- what a connection owns or waits for -- is
    /// among them; every party is, where they are [`Names::Any`].
    fn meet(&self, names: &[&str]) -> bool {
        matches!(self, Self::Any) || names.iter().any(|name| self.contain(name))
    }
}

/// What a send or a receive rule asks of a message: each field it names,
/// the rest any.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Criteria {
    /// The connection at the other end, by a name it owns or waits for:
    /// `send_destination` (or its prefix), `receive_sender`.
    pub party: Names,
    /// The interface.
    pub interface: Option<InterfaceName>,
    /// The method or the signal.
    pub member: Option<MemberName>,
    /// The error's name.
    pub error: Option<ErrorName>,
    /// The object.
    pub path: Option<ObjectPath>,
    /// The kind of message.
    pub kind: Option<Kind>,
}

impl Criteria {
    /// Criteria that every message meets.
    #[must_use]
    pub const fn any() -> Self {
        Self {
            party: Names::Any,
            interface: None,
            member: None,
            error: None,
            path: None,
            kind: None,
        }
    }

    /// Whether `message`, whose other end owns or waits for `party`, meets
    /// them, in a rule that says `verdict`.
    fn met(&self, verdict: Verdict, message: &Message, party: &[&str]) -> bool {
        let interface = self
            .interface
            .as_ref()
            .is_none_or(|wanted| match message.interface() {
                Some(interface) => interface == wanted,
                // An interface is optional in a message: an allow naming
                // one does not match it, a deny does (dbus-daemon(1)).
                None => verdict == Verdict::Deny,
            });
        interface
            && self.kind.is_none_or(|kind| kind == message.kind())
            && field(self.member.as_ref(), message.member())
            && field(self.error.as_ref(), message.error_name())
            && field(self.path.as_ref(), message.path())
            && self.party.meet(party)
    }
}

/// Whether a header's field is what a rule wants of it, where it wants
/// one: a message without the field meets no rule that names it.
fn field<T: PartialEq>(wanted: Option<&T>, given: Option<&T>) -> bool {
    wanted.is_none_or(|wanted| given == Some(wanted))
}

/// What a rule judges.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Permission {
    /// Owning a name, or waiting for it: `own`, `own_prefix`.
    Own(Names),
    /// Sending a message: the `send_*` attributes.
    Send(Criteria),
    /// Receiving a message: the `receive_*` attributes.
    Receive(Criteria),
}

impl Permission {
    /// The word for what it judges: `own`, `send` or `receive`.
    #[must_use]
    pub const fn word(&self) -> &'static str {
        match self {
            Self::Own(_) => "own",
            Self::Send(_) => "send",
            Self::Receive(_) => "receive",
        }
    }
}

/// Where a rule comes from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Origin {
    /// The bus's defaults ([`Policy::of`]).
    Base,
    /// A file of the image's, at a line.
    Written {
        /// The file, as the machine names it.
        file: String,
        /// The line its element begins at.
        line: u64,
    },
}

impl fmt::Display for Origin {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Base => formatter.write_str("the bus's defaults"),
            Self::Written { file, line } => write!(formatter, "{file}, line {line}"),
        }
    }
}

/// One rule: what it judges, whether it allows or denies it, and where it
/// was written.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Rule {
    /// Whether it allows or denies.
    pub verdict: Verdict,
    /// What it judges.
    pub permission: Permission,
    /// Where it comes from.
    pub origin: Origin,
}

impl Rule {
    /// The rule `verdict` of `permission`, from the bus's defaults.
    #[must_use]
    pub const fn base(verdict: Verdict, permission: Permission) -> Self {
        Self {
            verdict,
            permission,
            origin: Origin::Base,
        }
    }
}

/// A rule as its file writes it: `<allow own="org.example"/>`.
impl fmt::Display for Rule {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "<{}", self.verdict.word())?;
        let (prefix, criteria, party) = match &self.permission {
            Permission::Own(names) => {
                return match names {
                    Names::Any => write!(formatter, " own=\"*\"/>"),
                    Names::Exact(name) => write!(formatter, " own=\"{name}\"/>"),
                    Names::Prefix(name) => write!(formatter, " own_prefix=\"{name}\"/>"),
                };
            }
            Permission::Send(criteria) => ("send", criteria, "destination"),
            Permission::Receive(criteria) => ("receive", criteria, "sender"),
        };
        match &criteria.party {
            Names::Any => {}
            Names::Exact(name) => write!(formatter, " {prefix}_{party}=\"{name}\"")?,
            Names::Prefix(name) => write!(formatter, " {prefix}_{party}_prefix=\"{name}\"")?,
        }
        // A member is written with an interface, `*` where the rule names
        // none, as dbus-daemon reads a member only beside an interface or
        // a path.
        let interface = criteria
            .interface
            .as_deref()
            .or_else(|| (criteria.member.is_some() && criteria.path.is_none()).then_some("*"));
        let fields: [(&str, Option<&str>); 5] = [
            ("interface", interface),
            ("member", criteria.member.as_deref()),
            ("error", criteria.error.as_deref()),
            ("path", criteria.path.as_deref()),
            ("type", criteria.kind.map(Kind::word)),
        ];
        let mut any = !matches!(criteria.party, Names::Any);
        for (name, value) in fields {
            if let Some(value) = value {
                write!(formatter, " {prefix}_{name}=\"{value}\"")?;
                any = true;
            }
        }
        if !any {
            // A rule of every message says so, as a file would.
            write!(formatter, " {prefix}_type=\"*\"")?;
        }
        formatter.write_str("/>")
    }
}

/// Who a connection is, as the policy holds it to its rules: its user and
/// its groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Principal<'a> {
    /// Its user (`SO_PEERCRED`).
    pub uid: u32,
    /// Its groups (`SO_PEERGROUPS`).
    pub groups: &'a Groups,
}

/// A connection's groups, ascending and each once: put in order where they
/// are read, once a connection, so that no decision orders them again --
/// a group's context applies before a higher group's, as `dbus-daemon`
/// applies the kernel's ascending list.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Groups(Vec<u32>);

impl Groups {
    /// The groups `gids` names, in order, each once.
    #[must_use]
    pub fn of(gids: impl IntoIterator<Item = u32>) -> Self {
        let mut gids: Vec<u32> = gids.into_iter().collect();
        gids.sort_unstable();
        gids.dedup();
        Self(gids)
    }

    /// The groups, ascending.
    #[must_use]
    pub fn as_slice(&self) -> &[u32] {
        &self.0
    }
}

impl fmt::Display for Principal<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "the user {}", self.uid)?;
        if !self.groups.0.is_empty() {
            let groups: Vec<String> = self.groups.0.iter().map(u32::to_string).collect();
            write!(formatter, " in the groups {}", groups.join(", "))?;
        }
        Ok(())
    }
}

/// What the policy says of one act, and by which rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Decision<'a> {
    /// The rule that decided: the last that matched; `None` where none
    /// matched, and the act is denied.
    pub rule: Option<&'a Rule>,
}

impl Decision<'_> {
    /// Whether the act is allowed.
    #[must_use]
    pub fn allows(&self) -> bool {
        self.rule.is_some_and(|rule| rule.verdict == Verdict::Allow)
    }
}

/// Why an act is denied, for its refusal's text: the rule's place, or that
/// none allows it.
impl fmt::Display for Decision<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.rule {
            Some(rule) => write!(formatter, "{rule} at {}", rule.origin),
            None => formatter.write_str("no rule allows it"),
        }
    }
}

/// One bus's policy, compiled: its rules by context, each context's in
/// order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Policy {
    /// The default context's.
    pub default: Vec<Rule>,
    /// Each group's, by its id.
    pub groups: BTreeMap<u32, Vec<Rule>>,
    /// Each user's, by their id.
    pub users: BTreeMap<u32, Vec<Rule>>,
}

impl Policy {
    /// The defaults of the bus `scope` names, before any file: its kind's
    /// default context (the module's table).
    #[must_use]
    pub fn of(scope: Scope) -> Self {
        let bus = || Names::Exact(BusName::message_bus());
        let default = match scope {
            Scope::System => vec![
                Rule::base(Verdict::Deny, Permission::Own(Names::Any)),
                Rule::base(
                    Verdict::Deny,
                    Permission::Send(Criteria {
                        kind: Some(Kind::MethodCall),
                        ..Criteria::any()
                    }),
                ),
                Rule::base(
                    Verdict::Allow,
                    Permission::Send(Criteria {
                        kind: Some(Kind::Signal),
                        ..Criteria::any()
                    }),
                ),
                Rule::base(
                    Verdict::Allow,
                    Permission::Send(Criteria {
                        party: bus(),
                        ..Criteria::any()
                    }),
                ),
                Rule::base(Verdict::Allow, Permission::Receive(Criteria::any())),
                Rule::base(Verdict::Deny, Permission::Send(activator())),
            ],
            Scope::Session => vec![
                Rule::base(Verdict::Allow, Permission::Own(Names::Any)),
                Rule::base(Verdict::Allow, Permission::Send(Criteria::any())),
                Rule::base(Verdict::Allow, Permission::Receive(Criteria::any())),
            ],
        };
        let users = match scope {
            Scope::System => BTreeMap::from([(
                0,
                vec![Rule::base(Verdict::Allow, Permission::Send(activator()))],
            )]),
            Scope::Session => BTreeMap::new(),
        };
        Self {
            default,
            groups: BTreeMap::new(),
            users,
        }
    }

    /// Every rule `who` is held to, the last first: the order a decision
    /// reads them in, since the last that matches decides.
    fn last_first<'a>(&'a self, who: Principal<'_>) -> impl Iterator<Item = &'a Rule> {
        let user = self.users.get(&who.uid).into_iter().flatten().rev();
        let groups = who
            .groups
            .0
            .iter()
            .rev()
            .filter_map(|gid| self.groups.get(gid))
            .flat_map(|rules| rules.iter().rev());
        user.chain(groups).chain(self.default.iter().rev())
    }

    /// Whether `who` may own `name`, or wait for it.
    #[must_use]
    pub fn own(&self, who: Principal<'_>, name: &str) -> Decision<'_> {
        Decision {
            rule: self.last_first(who).find(|rule| match &rule.permission {
                Permission::Own(names) => names.contain(name),
                Permission::Send(_) | Permission::Receive(_) => false,
            }),
        }
    }

    /// Whether `who` may send `message` to a connection that owns or waits
    /// for `to` -- `[org.freedesktop.DBus]` for the bus itself.
    #[must_use]
    pub fn send(&self, who: Principal<'_>, message: &Message, to: &[&str]) -> Decision<'_> {
        Decision {
            rule: self.last_first(who).find(|rule| match &rule.permission {
                Permission::Send(criteria) => criteria.met(rule.verdict, message, to),
                Permission::Own(_) | Permission::Receive(_) => false,
            }),
        }
    }

    /// Whether `who` may receive `message` from a connection that owns or
    /// waits for `from` -- `[org.freedesktop.DBus]` for the bus itself.
    #[must_use]
    pub fn receive(&self, who: Principal<'_>, message: &Message, from: &[&str]) -> Decision<'_> {
        Decision {
            rule: self.last_first(who).find(|rule| match &rule.permission {
                Permission::Receive(criteria) => criteria.met(rule.verdict, message, from),
                Permission::Own(_) | Permission::Send(_) => false,
            }),
        }
    }

    /// The rules of the context `holder`, to be added to.
    pub(crate) fn context(&mut self, holder: Holder) -> &mut Vec<Rule> {
        match holder {
            Holder::Default => &mut self.default,
            Holder::Group(gid) => self.groups.entry(gid).or_default(),
            Holder::User(uid) => self.users.entry(uid).or_default(),
        }
    }
}

/// systemd's interface by which it says to the bus that an activation
/// failed, which `system.conf` lets the superuser alone send to the bus.
const ACTIVATOR: &str = "org.freedesktop.systemd1.Activator";

/// What is sent to the bus of [`ACTIVATOR`]: were its name ever no
/// interface's, every interface the bus has -- a deny of it fails closed.
fn activator() -> Criteria {
    Criteria {
        party: Names::Exact(BusName::message_bus()),
        interface: InterfaceName::read(ACTIVATOR).ok(),
        ..Criteria::any()
    }
}

/// Whose rules a `<policy>` holds, resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Holder {
    /// Every connection's: `context="default"`.
    Default,
    /// A group's: `group=`.
    Group(u32),
    /// A user's: `user=`.
    User(u32),
}

/// The policy written whole, a context to a line: what the golden file of
/// a compiled policy holds, and what a person reads to see what a bus
/// allows.
impl fmt::Display for Policy {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let contexts = std::iter::once((Holder::Default, &self.default))
            .chain(
                self.groups
                    .iter()
                    .map(|(gid, rules)| (Holder::Group(*gid), rules)),
            )
            .chain(
                self.users
                    .iter()
                    .map(|(uid, rules)| (Holder::User(*uid), rules)),
            );
        for (holder, rules) in contexts {
            match holder {
                Holder::Default => writeln!(formatter, "<policy context=\"default\">")?,
                Holder::Group(gid) => writeln!(formatter, "<policy group=\"{gid}\">")?,
                Holder::User(uid) => writeln!(formatter, "<policy user=\"{uid}\">")?,
            }
            for rule in rules {
                writeln!(formatter, "  {rule} <!-- {} -->", rule.origin)?;
            }
            writeln!(formatter, "</policy>")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests;
