// SPDX-License-Identifier: Apache-2.0

//! The policy's own tests: its semantics by decision tables, its reader's
//! refusals, its compiler's files and includes, its wire form, and the
//! properties that hold of any policy.

#![cfg(test)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io;

use atomos_dbus::message::{Kind, Message};
use atomos_dbus::names::{BusName, ErrorName, InterfaceName, MemberName, ObjectPath};
use atomos_dbus::specified::BUS;
use atomos_namespace::{ReverseDomainName, Standard, name};
use proptest::prelude::*;

use super::Scope;
use super::compiler::{Aside, compile_text};
use super::document::{self, Holder as Written, Part, Refusal, Why};
use super::{
    Accounts, Compiled, Criteria, Error, Groups, Names, Origin, Permission, Policy, Principal,
    Rule, SetAside, Sources, Verdict, compile,
};

/// The interfaces the tests' messages and rules name: of no service's.
const I: ReverseDomainName = name!("Test", "I");

/// [`I`]'s sibling, which a rule of `I` does not name.
const J: ReverseDomainName = name!("Test", "J");

/// The error the tests' messages and rules name.
const E: ReverseDomainName = name!("Test", "E");

/// The error a rule denies sending, in the decision table of the send rules.
const FAILED: ReverseDomainName = name!("Test", "Failed");

/// The accounts of the tests' machine: a service's user and a group.
fn accounts() -> Accounts {
    Accounts::of(
        "root:x:0:0::/root:/bin/sh\nservice:x:101:101::/:/usr/sbin/nologin\n",
        "root:x:0:\nnetdev:x:108:person\n",
    )
}

/// A policy with a rule of every context and every kind.
fn every_kind() -> Policy {
    compile_text(
        Policy::of(Scope::System),
        "/usr/share/dbus-1/system.d/every.conf",
        r#"<busconfig>
  <policy user="service">
    <allow own="org.example.Service"/>
    <allow own_prefix="org.example.Service.Part"/>
  </policy>
  <policy group="netdev">
    <allow send_destination_prefix="org.example" send_interface="org.example.Service1"
           send_member="Do" send_path="/org/example" send_type="method_call"/>
  </policy>
  <policy context="default">
    <deny receive_sender="org.example.Service" receive_type="signal"
          receive_interface="org.example.Service1" receive_member="Changed"/>
    <deny send_error="org.example.Error.Failed" send_type="error"/>
    <allow receive_error="org.example.Error.Failed" receive_path="/a"/>
  </policy>
</busconfig>
"#,
        &accounts(),
    )
    .expect("compiled")
    .policy
}

/// Any name of a few: so that generated rules and messages meet.
fn names() -> impl Strategy<Value = BusName> {
    prop::sample::select(vec!["a.b", "a.b.c", "a.bc", "x.y"])
        .prop_map(|name| BusName::read(name).expect("a name"))
}

/// Any criteria of a send rule, or of a receive rule where `prefixes`
/// is false: dbus-daemon knows no `receive_sender_prefix`.
#[expect(
    clippy::disallowed_methods,
    reason = "the test plays a rule's error name as a policy file writes it (decision 0319)"
)]
fn criteria(prefixes: bool) -> impl Strategy<Value = Criteria> {
    (
        prop_oneof![
            Just(Names::Any),
            names().prop_map(Names::Exact),
            names().prop_map(move |name| if prefixes {
                Names::Prefix(name)
            } else {
                Names::Exact(name)
            }),
        ],
        prop::option::of(prop::sample::select(vec![I.word(), J.word()])),
        prop::option::of(prop::sample::select(vec!["M", "N"])),
        prop::option::of(prop::sample::select(vec![E.word()])),
        prop::option::of(prop::sample::select(vec!["/", "/a"])),
        prop::option::of(prop::sample::select(vec![
            Kind::MethodCall,
            Kind::Signal,
            Kind::MethodReturn,
            Kind::Error,
        ])),
    )
        .prop_map(|(party, interface, member, error, path, kind)| Criteria {
            party,
            // As a file can write them: an error with no interface or
            // member (dbus-daemon refuses that combination).
            interface: interface
                .filter(|_| error.is_none())
                .map(|name| InterfaceName::read(name).expect("a name")),
            member: member
                .filter(|_| error.is_none())
                .map(|name| MemberName::read(name).expect("a name")),
            error: error.map(|name| ErrorName::read(name).expect("a name")),
            path: path.map(|path| ObjectPath::read(path).expect("a path")),
            kind,
        })
}

/// Any rule, written at a line of a file.
fn rules() -> impl Strategy<Value = Rule> {
    (
        prop::bool::ANY,
        prop_oneof![
            prop_oneof![
                Just(Names::Any),
                names().prop_map(Names::Exact),
                names().prop_map(Names::Prefix),
            ]
            .prop_map(Permission::Own),
            criteria(true).prop_map(Permission::Send),
            criteria(false).prop_map(Permission::Receive),
        ],
        1_u64..200,
    )
        .prop_map(|(allows, permission, line)| Rule {
            verdict: if allows {
                Verdict::Allow
            } else {
                Verdict::Deny
            },
            permission,
            origin: Origin::Written {
                file: "/etc/dbus-1/system.d/x.conf".to_owned(),
                line,
            },
        })
}

/// Any policy: rules of any context, kind and field.
fn policies() -> impl Strategy<Value = Policy> {
    (
        prop::collection::vec(rules(), 0..6),
        prop::collection::btree_map(0_u32..3, prop::collection::vec(rules(), 1..4), 0..3),
        prop::collection::btree_map(0_u32..3, prop::collection::vec(rules(), 1..4), 0..3),
    )
        .prop_map(|(default, groups, users)| Policy {
            default,
            groups,
            users,
        })
}

/// Any message of the kinds and fields the generated rules name.
fn messages() -> impl Strategy<Value = Message> {
    (
        prop::sample::select(vec![Kind::MethodCall, Kind::Signal, Kind::Error]),
        prop::option::of(prop::sample::select(vec![I, J])),
        prop::sample::select(vec!["M", "N"]),
        prop::sample::select(vec!["/", "/a"]),
    )
        .prop_map(|(kind, interface, member, path)| {
            let made = match kind {
                Kind::Signal => Message::signal(path, interface.unwrap_or(I), member),
                Kind::Error => Message::error_to(":1.1", std::num::NonZeroU32::MIN, E, "e"),
                Kind::MethodCall | Kind::MethodReturn => Message::method_call(path, member)
                    .and_then(|call| match interface {
                        Some(interface) => call.with_interface(interface),
                        None => Ok(call),
                    }),
            };
            made.expect("a message")
        })
}

/// What `dbus-daemon(1)` says, read the plain way: every rule of the
/// principal's, the default context's, each of its groups' in ascending
/// order and its user's, in order, the last that matches deciding -- the
/// model the policy's own evaluation, which reads them last first, is held
/// to.
fn modelled(policy: &Policy, who: Principal<'_>, judges: impl Fn(&Rule) -> bool) -> bool {
    let mut groups = who.groups.as_slice().to_vec();
    groups.sort_unstable();
    groups.dedup();
    let mut allowed = false;
    let rules = policy
        .default
        .iter()
        .chain(
            groups
                .iter()
                .filter_map(|gid| policy.groups.get(gid))
                .flatten(),
        )
        .chain(policy.users.get(&who.uid).into_iter().flatten());
    for rule in rules {
        if judges(rule) {
            allowed = rule.verdict == Verdict::Allow;
        }
    }
    allowed
}

/// A call of `member` on `interface`, where one is given.
fn call(interface: Option<ReverseDomainName>, member: &str) -> Message {
    Message::method_call("/a", member)
        .and_then(|call| match interface {
            Some(interface) => call.with_interface(interface),
            None => Ok(call),
        })
        .expect("a call")
}

/// A principal of `uid` in `groups`.
const fn principal(uid: u32, groups: &Groups) -> Principal<'_> {
    Principal { uid, groups }
}

/// The groups `gids` names.
fn groups_of(gids: &[u32]) -> Groups {
    Groups::of(gids.iter().copied())
}

/// `text` compiled after the system bus's defaults.
fn system(text: &str) -> Policy {
    compile_text(Policy::of(Scope::System), "/f.conf", text, &accounts())
        .expect("compiled")
        .policy
}

/// Verifies: REQ-PERM-111, REQ-PERM-274. Technique: decision table, act by bus. Oracle: system.conf and session.conf of dbus 1.16, and dbus-daemon(1)'s "the system bus has a default-deny policy for sending method calls and owning bus names, and a default-allow policy for receiving messages, sending signals".
/// Each bus's defaults are `dbus-daemon`'s system.conf's and session.conf's
/// default contexts (the module's table).
#[test]
fn each_bus_s_defaults_are_dbus_daemon_s_for_its_kind() {
    let in_their_group = groups_of(&[1000]);
    let anybody = principal(1000, &in_their_group);
    let signal = Message::signal("/a", I, "M").expect("a signal");
    let to_the_bus = call(Some(BUS), "ListNames");
    for (scope, own, method_call) in [(Scope::System, false, false), (Scope::Session, true, true)] {
        let policy = Policy::of(scope);
        assert_eq!(policy.own(anybody, "a.b").allows(), own, "{scope:?} own");
        assert_eq!(
            policy.send(anybody, &call(Some(I), "M"), &["a.b"]).allows(),
            method_call,
            "{scope:?} call"
        );
        assert!(
            policy.send(anybody, &signal, &["a.b"]).allows(),
            "{scope:?} signal"
        );
        assert!(
            policy
                .send(anybody, &to_the_bus, &["org.freedesktop.DBus"])
                .allows(),
            "{scope:?} the bus"
        );
        for message in [&signal, &call(None, "M")] {
            assert!(
                policy.receive(anybody, message, &["a.b"]).allows(),
                "{scope:?} receive"
            );
        }
        assert!(policy.groups.is_empty());
    }
    // systemd's report that an activation failed, said to the bus: the
    // superuser's alone on the system bus, as system.conf's last rule and
    // its `<policy user="root">` say; anybody's on a session bus.
    let failed = Message::signal("/org/freedesktop/systemd1", ACTIVATOR, "ActivationFailure")
        .and_then(|signal| signal.with_destination("org.freedesktop.DBus"))
        .expect("a signal");
    let asked = call(Some(ACTIVATOR), "ActivationFailure");
    let roots = groups_of(&[0]);
    let root = principal(0, &roots);
    let system = Policy::of(Scope::System);
    let session = Policy::of(Scope::Session);
    for message in [&failed, &asked] {
        let judged = |policy: &Policy, who| {
            policy
                .send(who, message, &["org.freedesktop.DBus"])
                .allows()
        };
        assert!(!judged(&system, anybody), "{message:?}");
        assert!(judged(&system, root), "{message:?}");
        assert!(judged(&session, anybody), "{message:?}");
    }
    assert_eq!(
        system
            .send(anybody, &failed, &["org.freedesktop.DBus"])
            .to_string(),
        "<deny send_destination=\"org.freedesktop.DBus\" \
         send_interface=\"org.freedesktop.systemd1.Activator\"/> at the bus's defaults"
    );
    // Its other interfaces stay open: the bus judges their privileges itself.
    assert!(
        system
            .send(anybody, &to_the_bus, &["org.freedesktop.DBus"])
            .allows()
    );
    assert_eq!(system.users.keys().collect::<Vec<_>>(), [&0]);
    assert!(session.users.is_empty());
}

/// systemd's interface of activation reports, as system.conf names it.
const ACTIVATOR: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.systemd1.Activator");

/// Verifies: REQ-PERM-110. Technique: decision table, rule kind by context by principal. Oracle: dbus-daemon(1), `<policy>` and `own_prefix`.
/// `own` rules decide by `dbus-daemon`'s order of contexts, the last matching
/// rule winning, and `own_prefix` by whole dotted elements.
#[test]
fn own_rules_decide_by_context_and_the_last_that_matches() {
    let policy = system(
        r#"<busconfig>
  <policy context="default">
    <allow own_prefix="a.b"/>
    <deny own="a.b.secret"/>
  </policy>
  <policy group="108"><allow own="a.b.secret"/></policy>
  <policy user="1001"><deny own="a.b.secret"/></policy>
  <policy user="service"><allow own="*"/></policy>
</busconfig>"#,
    );
    let table: [(u32, &[u32], &str, bool); 9] = [
        (1000, &[], "a.b", true),
        (1000, &[], "a.b.c.d", true),
        (1000, &[], "a.bc", false),
        (1000, &[], "x.y", false),
        (1000, &[], "a.b.secret", false),
        (1000, &[108], "a.b.secret", true),
        (1001, &[108], "a.b.secret", false),
        (101, &[], "x.y", true),
        (101, &[], "a.b.secret", true),
    ];
    for (uid, gids, name, allowed) in table {
        let groups = groups_of(gids);
        let who = principal(uid, &groups);
        assert_eq!(policy.own(who, name).allows(), allowed, "{who} {name}");
    }
}

/// Verifies: REQ-PERM-110. Technique: metamorphic, the groups given in another order. Oracle: dbus-daemon(1), "policies applied to groups are applied in order" -- the kernel's ascending list of a connection's groups.
/// A connection's groups apply in ascending order, however they were given:
/// the higher group's context is read after the lower's, and so decides.
#[test]
fn a_connection_s_groups_apply_in_ascending_order_however_they_were_given() {
    let policy = system(
        r#"<busconfig>
  <policy group="50"><allow own="a.b"/></policy>
  <policy group="108"><deny own="a.b"/></policy>
</busconfig>"#,
    );
    for gids in [[50, 108], [108, 50]] {
        let groups = groups_of(&gids);
        assert_eq!(groups.as_slice(), [50, 108]);
        let who = principal(1000, &groups);
        let decided = policy.own(who, "a.b");
        assert!(!decided.allows(), "{gids:?}");
        assert_eq!(
            decided.to_string(),
            "<deny own=\"a.b\"/> at /f.conf, line 3"
        );
    }
}

/// Verifies: REQ-PERM-274. Technique: decision table, attribute by message. Oracle: dbus-daemon(1), "`send_destination` and `receive_sender` rules mean that messages may not be sent to or received from the *owner* of the given name", `send_destination_prefix`.
/// `send_destination` matches a connection by every name it owns or waits for,
/// its prefix by whole elements, `*` every message; a header field by its
/// value.
#[test]
fn send_rules_match_the_recipient_by_its_names_and_the_header_by_its_fields() {
    let policy = system(
        r#"<busconfig><policy context="default">
  <allow send_destination="a.b"/>
  <allow send_destination_prefix="x.y" send_interface="*" send_member="M"/>
  <allow send_path="/open" send_type="method_call"/>
  <deny send_destination="*" send_error="de.ts13.atomos.Test.Failed"/>
</policy></busconfig>"#,
    );
    let none = Groups::default();
    let who = principal(1000, &none);
    let at = |path: &str| {
        Message::method_call(path, "N")
            .and_then(|call| call.with_interface(I))
            .expect("a call")
    };
    let table: [(Message, &[&str], bool); 9] = [
        (call(Some(I), "M"), &["a.b"], true),
        // A connection that owns two names, one of them allowed.
        (call(Some(I), "M"), &["c.d", "a.b"], true),
        (call(Some(I), "M"), &["c.d"], false),
        (call(Some(I), "M"), &["x.y.z"], true),
        (call(Some(I), "N"), &["x.y.z"], false),
        (call(Some(I), "M"), &["x.yz"], false),
        (at("/open"), &[], true),
        (at("/shut"), &[], false),
        (
            Message::error_to(":1.1", std::num::NonZeroU32::MIN, FAILED, "no").expect("an error"),
            &["a.b"],
            false,
        ),
    ];
    for (message, to, allowed) in table {
        assert_eq!(
            policy.send(who, &message, to).allows(),
            allowed,
            "{message:?} to {to:?}"
        );
    }
}

/// Verifies: REQ-PERM-274. Technique: decision table, verdict by the message's interface. Oracle: dbus-daemon(1), "Be careful with `send_interface`/ `receive_interface`, because the interface field in messages is optional".
/// An interface is optional in a message, so an allow that names one does not
/// match a message without it, and a deny does.
#[test]
fn a_message_without_an_interface_meets_a_deny_naming_one_and_no_allow() {
    let allowing = system(
        r#"<busconfig><policy context="default">
  <allow send_destination="a.b" send_interface="de.ts13.atomos.Test.I"/>
</policy></busconfig>"#,
    );
    let denying = compile_text(
        Policy::of(Scope::Session),
        "/f.conf",
        r#"<busconfig><policy context="default">
  <deny send_destination="a.b" send_interface="de.ts13.atomos.Test.I"/>
  <deny receive_sender="a.b" receive_interface="de.ts13.atomos.Test.I"/>
</policy></busconfig>"#,
        &accounts(),
    )
    .expect("compiled")
    .policy;
    let none = Groups::default();
    let who = principal(1000, &none);
    assert!(allowing.send(who, &call(Some(I), "M"), &["a.b"]).allows());
    assert!(!allowing.send(who, &call(None, "M"), &["a.b"]).allows());
    assert!(!denying.send(who, &call(Some(I), "M"), &["a.b"]).allows());
    assert!(!denying.send(who, &call(None, "M"), &["a.b"]).allows());
    assert!(denying.send(who, &call(Some(J), "M"), &["a.b"]).allows());
    assert!(!denying.receive(who, &call(None, "M"), &["a.b"]).allows());
    assert!(denying.receive(who, &call(Some(J), "M"), &["a.b"]).allows());
}

/// Verifies: REQ-PERM-274. Technique: partition. Oracle: the rule's file and line as written.
/// A decision names the rule that made it, and a denial nothing allows says so
/// (the refusal's text, roadmap M22.37).
#[test]
fn a_decision_names_its_rule_and_its_place() {
    let policy = system(
        "<busconfig>\n<policy context=\"default\">\n<deny own=\"a.b\"/>\n</policy>\n</busconfig>",
    );
    let none = Groups::default();
    let who = principal(1000, &none);
    assert_eq!(
        policy.own(who, "a.b").to_string(),
        "<deny own=\"a.b\"/> at /f.conf, line 3"
    );
    assert_eq!(
        Policy::default().own(who, "a.b").to_string(),
        "no rule allows it"
    );
    assert!(!Policy::default().own(who, "a.b").allows());
    assert_eq!(who.to_string(), "the user 1000");
    assert_eq!(
        principal(0, &groups_of(&[4, 0, 4])).to_string(),
        "the user 0 in the groups 0, 4"
    );
}

/// The refusal `text` meets, as the compiler says it.
fn refusal(text: &str) -> String {
    match compile_text(Policy::default(), "/f.conf", text, &accounts()) {
        Ok(compiled) => format!("compiled: {compiled:?}"),
        Err(error) => atomos_error::said(&error),
    }
}

/// Verifies: REQ-PERM-115. Technique: partition, one fixture per refusal, and a golden file of every refusal whole. Oracle: the approved golden copy, `tests/golden/policy/refused-forms.txt`; dbus-daemon(1)'s "CONFIGURATION FILE" and its refusals ("Element <x> not allowed inside <y>", "<policy> element must have exactly one of (`context`|`user`|`group`|`at_console`) attributes", "Invalid combination of attributes"); the module's list of refusals.
/// Every form the compiler does not take is refused at its element's line with
/// its reason, and so is everything `dbus-daemon` itself refuses (§5d rule 17).
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one table, a row a refusal, read whole"
)]
fn every_refused_form_is_refused_at_its_line_with_why() {
    let table: [(&str, &str); 38] = [
        (
            "<busconfig>\n  <policy at_console=\"true\"/>\n</busconfig>",
            "line 2, column 3: at_console is refused",
        ),
        (
            "<busconfig>\n  <policy context=\"mandatory\"/>\n</busconfig>",
            "line 2, column 3: context=\"mandatory\" is refused",
        ),
        (
            "<busconfig><policy context=\"default\">\n<allow eavesdrop=\"true\"/></policy></busconfig>",
            "line 2, column 1: eavesdrop is refused",
        ),
        (
            "<busconfig><policy context=\"default\"><allow send_requested_reply=\"true\"/></policy></busconfig>",
            "send_requested_reply is refused",
        ),
        (
            "<busconfig><policy context=\"default\"><allow receive_requested_reply=\"false\"/></policy></busconfig>",
            "receive_requested_reply is refused",
        ),
        (
            "<busconfig><policy context=\"default\"><allow user=\"*\"/></policy></busconfig>",
            "a rule's user is refused",
        ),
        (
            "<busconfig><policy context=\"default\"><deny group=\"x\"/></policy></busconfig>",
            "a rule's group is refused",
        ),
        (
            "<busconfig><policy context=\"default\"><allow send_broadcast=\"true\"/></policy></busconfig>",
            "send_broadcast is refused",
        ),
        (
            "<busconfig><policy context=\"default\"><allow min_fds=\"1\"/></policy></busconfig>",
            "min_fds is refused",
        ),
        (
            "<busconfig><policy context=\"default\"><allow max_fds=\"0\"/></policy></busconfig>",
            "max_fds is refused",
        ),
        (
            "<busconfig><listen>unix:path=/x</listen></busconfig>",
            "<listen> is refused: the bus's own configuration is atomos's",
        ),
        (
            "<busconfig><include if_selinux_enabled=\"yes\">x</include></busconfig>",
            "if_selinux_enabled is refused",
        ),
        (
            "<busconfig><include selinux_root_relative=\"yes\">x</include></busconfig>",
            "selinux_root_relative is refused",
        ),
        (
            "<config/>",
            "line 1, column 1: its root element is <config>, not <busconfig>",
        ),
        (
            "<busconfig><frobnicate/></busconfig>",
            "the element <frobnicate> is not allowed inside <busconfig>",
        ),
        (
            "<busconfig><policy context=\"default\"><limit/></policy></busconfig>",
            "the element <limit> is not allowed inside <policy>",
        ),
        (
            "<busconfig><policy/></busconfig>",
            "a <policy> has exactly one of the attributes",
        ),
        (
            "<busconfig><policy context=\"default\" user=\"0\"/></busconfig>",
            "a <policy> has exactly one of the attributes",
        ),
        (
            "<busconfig><policy context=\"other\"/></busconfig>",
            "the context \"other\" is none",
        ),
        (
            "<busconfig><policy user=\" \"/></busconfig>",
            "a <policy>'s user names nobody",
        ),
        (
            "<busconfig><policy context=\"default\"><allow/></policy></busconfig>",
            "an <allow> has at least one attribute",
        ),
        (
            "<busconfig><policy context=\"default\"><deny own=\"a.b\" send_destination=\"a.b\"/></policy></busconfig>",
            "an <deny> cannot give both own and send_destination",
        ),
        (
            "<busconfig><policy context=\"default\"><deny send_destination=\"a.b\" send_destination_prefix=\"a.b\"/></policy></busconfig>",
            "cannot give both send_destination and send_destination_prefix",
        ),
        (
            "<busconfig><policy context=\"default\"><allow send_error=\"*\" send_interface=\"a.I\"/></policy></busconfig>",
            "cannot give both send_interface and send_error",
        ),
        (
            "<busconfig><policy context=\"default\"><allow receive_member=\"M\" receive_error=\"a.E\" receive_path=\"/\"/></policy></busconfig>",
            "cannot give both receive_member and receive_error",
        ),
        (
            "<busconfig><policy context=\"default\"><allow send_member=\"*\"/></policy></busconfig>",
            "gives send_member without an interface or a path",
        ),
        (
            "<busconfig><policy context=\"default\"><deny receive_member=\"M\" receive_sender=\"a.b\"/></policy></busconfig>",
            "gives receive_member without an interface or a path",
        ),
        (
            "<busconfig><policy context=\"default\"><allow send_interface=\"a.I\" receive_sender=\"a.b\"/></policy></busconfig>",
            "cannot give both send_* and receive_sender",
        ),
        (
            "<busconfig><policy context=\"default\"><allow receive_sender=\"a.b\" send_type=\"signal\"/></policy></busconfig>",
            "cannot give both receive_* and send_type",
        ),
        (
            "<busconfig><policy context=\"default\"><allow own=\"a.b\" own_prefix=\"a.c\"/></policy></busconfig>",
            "cannot give both own and own_prefix",
        ),
        (
            "<busconfig><policy context=\"default\"><allow frobnicate=\"x\"/></policy></busconfig>",
            "the attribute frobnicate is not one of <allow>'s",
        ),
        (
            "<busconfig><policy context=\"default\"><allow own_prefix=\"a\"/></policy></busconfig>",
            "the own_prefix is no name a message can carry",
        ),
        (
            "<busconfig><policy context=\"default\"><allow send_interface=\"not an interface\"/></policy></busconfig>",
            "the send_interface is no name a message can carry",
        ),
        (
            "<busconfig><policy context=\"default\"><allow own=\":1.5\"/></policy></busconfig>",
            "is a connection's unique name, which no file can know",
        ),
        (
            "<busconfig><policy context=\"default\"><allow send_type=\"call\"/></policy></busconfig>",
            "the send_type is no kind of message",
        ),
        (
            "<busconfig><include ignore_missing=\"maybe\">x</include></busconfig>",
            "the ignore_missing is neither",
        ),
        (
            "<busconfig><includedir/></busconfig>",
            "the element <includedir> names nothing",
        ),
        ("<busconfig>text</busconfig>", "<busconfig> holds no text"),
    ];
    let mut written = String::new();
    for (text, said) in table {
        let refused = refusal(text);
        assert!(
            refused.starts_with("/f.conf, line ") && refused.contains(said),
            "{text}: {refused}"
        );
        written.push_str(&refusal_entry(text, &refused));
    }
    held_to_golden("refused-forms", &written);
}

/// Verifies: REQ-PERM-115. Technique: partition over a name's three
/// refusals -- empty, too long, malformed -- each in a value a reader
/// could take for a secret. Oracle: specification (composequiet,
/// coretech-r68 S-A1) -- a refusal says the attribute and what of the
/// grammar its value breaks, never the value, nor any cause under it.
#[test]
fn a_refused_name_is_said_without_its_value_at_every_layer() {
    let long = format!("a.{}", "s".repeat(300));
    for (attribute, value, said) in [
        ("send_interface", "secret-token", "it is no interface name"),
        ("own", "", "an empty bus name is none"),
        (
            "send_member",
            long.as_str(),
            "member name of 302 bytes is longer",
        ),
    ] {
        let refused = refusal(&format!(
            "<busconfig><policy context=\"default\"><allow {attribute}=\"{value}\"/></policy></busconfig>"
        ));
        assert!(refused.contains(said), "{refused}");
        assert!(value.is_empty() || !refused.contains(value), "{refused}");
    }
}

/// One refusal as the golden files of refusals hold it: the file's text,
/// its line ends written `\n`, then the refusal whole.
fn refusal_entry(text: &str, refused: &str) -> String {
    format!("{}\n  {refused}\n\n", text.replace('\n', "\\n"))
}

/// `written`, the refusals of `case` whole, held to their golden file,
/// `tests/golden/policy/<case>.txt`, by the one compare-or-bless
/// (`atomos_testkit::golden::held`, CONTRIBUTING.md §5d rule 32).
fn held_to_golden(case: &str, written: &str) {
    atomos_testkit::golden::held(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/golden/policy")
            .join(format!("{case}.txt")),
        written,
    );
}

/// Verifies: REQ-PERM-115. Technique: partition, boundary, and a golden file of every refusal whole. Oracle: the approved golden copy, `tests/golden/policy/malformed.txt`; XML 1.0 and the format's DTD, `busconfig.dtd`.
/// What is malformed beyond the format's own elements is refused too, each at
/// its place: XML the reader refuses, an element or an attribute in a
/// namespace, text and children where none belong, a `<limit>` of no name, an
/// `<include>` of an unknown attribute.
#[test]
fn what_is_malformed_otherwise_is_refused_at_its_place() {
    let table: [(&str, &str); 12] = [
        ("<busconfig>", "it is no XML document atomos reads"),
        (
            "<!DOCTYPE busconfig [<!ENTITY a \"b\">]><busconfig/>",
            "it is no XML document atomos reads",
        ),
        (
            "<busconfig xmlns:o=\"urn:o\"><o:policy/></busconfig>",
            "the element <policy> is not allowed inside <busconfig>",
        ),
        (
            "<busconfig xmlns:o=\"urn:o\"><policy o:context=\"default\"/></busconfig>",
            "the attribute context is not one of <policy>'s",
        ),
        (
            "<busconfig xmlns:o=\"urn:o\"><policy context=\"default\"><o:allow/></policy></busconfig>",
            "the element <allow> is not allowed inside <policy>",
        ),
        (
            "<busconfig xmlns:o=\"urn:o\"><policy context=\"default\"><allow o:own=\"a.b\"/></policy></busconfig>",
            "the attribute own is not one of <allow>'s",
        ),
        (
            "<busconfig><policy context=\"default\">x</policy></busconfig>",
            "<policy> holds no text",
        ),
        (
            "<busconfig><policy context=\"default\"><allow own=\"a.b\">x</allow></policy></busconfig>",
            "<allow> holds no text",
        ),
        (
            "<busconfig><limit>5</limit></busconfig>",
            "the element <limit> names nothing",
        ),
        (
            "<busconfig><limit name=\"a\" other=\"b\">5</limit></busconfig>",
            "the attribute other is not one of <limit>'s",
        ),
        (
            "<busconfig><include other=\"b\">x</include></busconfig>",
            "the attribute other is not one of <include>'s",
        ),
        (
            "<busconfig><includedir other=\"b\">x</includedir></busconfig>",
            "the attribute other is not one of <includedir>'s",
        ),
    ];
    let mut written = String::new();
    for (text, said) in table {
        let refused = refusal(text);
        assert!(refused.contains(said), "{text}: {refused}");
        written.push_str(&refusal_entry(text, &refused));
    }
    let child = "<busconfig><include>x<a/></include></busconfig>";
    let refused = refusal(child);
    assert!(refused.contains("the element <a> is not allowed inside <include>"));
    written.push_str(&refusal_entry(child, &refused));
    held_to_golden("malformed", &written);
}

/// Verifies: REQ-PERM-115. Technique: partition, a file of each form. Oracle: dbus-daemon(1)'s "CONFIGURATION FILE".
/// A file of the forms the images' packages write is read whole: a document
/// type by its public identifier, comments, every kind of rule and part.
#[test]
fn a_file_of_every_form_the_packages_write_is_read_whole() {
    let read = document::read(
        br#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-BUS Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <!-- the service's -->
  <policy user="root">
    <allow own="org.example.Service"/>
  </policy>
  <policy group="netdev">
    <allow send_destination="org.example.Service" send_type="*" send_path="*" send_member="*"/>
  </policy>
  <include ignore_missing="yes">local.conf</include>
  <include ignore_missing="no">other.conf</include>
  <includedir>more.d</includedir>
  <limit name="max_replies_per_connection">1024</limit>
</busconfig>
"#,
    )
    .expect("read");
    let [
        Part::Policy {
            holder: Written::User(user),
            rules: owned,
            ..
        },
        Part::Policy {
            holder: Written::Group(group),
            rules: sent,
            ..
        },
        Part::Include {
            path: local,
            missing_passed: true,
            ..
        },
        Part::Include {
            path: other,
            missing_passed: false,
            ..
        },
        Part::Directory { path: more, .. },
        Part::Limit { name, at },
    ] = read.parts.as_slice()
    else {
        panic!("{read:?}")
    };
    assert_eq!((user.as_str(), group.as_str()), ("root", "netdev"));
    assert_eq!(
        owned[0].permission,
        Permission::Own(Names::Exact(
            BusName::read("org.example.Service").expect("a name")
        ))
    );
    assert_eq!(owned[0].at.line(), 7);
    assert_eq!(
        sent[0].permission,
        Permission::Send(Criteria {
            party: Names::Exact(BusName::read("org.example.Service").expect("a name")),
            ..Criteria::any()
        }),
        "* is any"
    );
    assert_eq!(
        (local.as_str(), other.as_str(), more.as_str()),
        ("local.conf", "other.conf", "more.d")
    );
    assert_eq!(
        (name.as_str(), at.line()),
        ("max_replies_per_connection", 15)
    );
    assert!(matches!(
        document::read(b"<busconfig><policy context=\"default\"><allow own=\"*\"/></policy></busconfig>")
            .expect("read")
            .parts
            .as_slice(),
        [Part::Policy { holder: Written::Default, rules, .. }] if rules[0].permission == Permission::Own(Names::Any)
    ));
}

/// Files of a machine held in memory: what a test's compiler reads.
#[derive(Debug, Default)]
struct Files(BTreeMap<String, Vec<u8>>);

impl Files {
    /// `files` by their absolute paths.
    fn of(files: &[(&str, &str)]) -> Self {
        Self(
            files
                .iter()
                .map(|(path, text)| ((*path).to_owned(), text.as_bytes().to_vec()))
                .collect(),
        )
    }
}

impl Sources for Files {
    fn file(&self, path: &str) -> Result<Option<Vec<u8>>, io::Error> {
        if path.ends_with("unreadable.conf") {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        Ok(self.0.get(path).cloned())
    }

    fn directory(&self, path: &str) -> Result<Vec<String>, io::Error> {
        if path.ends_with("unreadable.d") {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        let prefix = format!("{}/", path.trim_end_matches('/'));
        Ok(self
            .0
            .keys()
            .filter_map(|key| key.strip_prefix(&prefix))
            .filter(|name| !name.contains('/'))
            .map(ToOwned::to_owned)
            .collect())
    }
}

/// A file of one rule, `<allow own="NAME"/>`, in the default context.
fn owning(name: &str) -> String {
    format!("<busconfig><policy context=\"default\"><allow own=\"{name}\"/></policy></busconfig>")
}

/// The names the compiled default context's own rules allow, in order.
fn owned(compiled: &Compiled) -> Vec<String> {
    compiled
        .policy
        .default
        .iter()
        .filter_map(|rule| match (&rule.permission, &rule.origin) {
            (Permission::Own(Names::Exact(name)), Origin::Written { .. }) => Some(name.to_string()),
            _ => None,
        })
        .collect()
}

/// Verifies: REQ-PERM-115. Technique: partition, a file in each place. Oracle: system.conf's and session.conf's `<includedir>` and `<include>` lines.
/// A bus's files are read in `dbus-daemon`'s order -- the directory under
/// `/usr/share`, then under `/etc`, each by its names, then the local file --
/// and only `.conf` files of them.
#[test]
fn a_bus_s_files_are_read_in_dbus_daemon_s_order() {
    let files = Files::of(&[
        ("/usr/share/dbus-1/system.d/b.conf", &owning("a.b2")),
        ("/usr/share/dbus-1/system.d/a.conf", &owning("a.b1")),
        (
            "/usr/share/dbus-1/system.d/a.conf.dpkg-old",
            &owning("x.old"),
        ),
        ("/etc/dbus-1/system.d/a.conf", &owning("a.c1")),
        ("/etc/dbus-1/system-local.conf", &owning("a.d1")),
        ("/usr/share/dbus-1/session.d/a.conf", &owning("x.session")),
    ]);
    let compiled = compile(Scope::System, &files, &accounts()).expect("compiled");
    assert_eq!(owned(&compiled), ["a.b1", "a.b2", "a.c1", "a.d1"]);
    let session = compile(Scope::Session, &files, &accounts()).expect("compiled");
    assert_eq!(owned(&session), ["x.session"]);
    assert_eq!(
        compiled.policy.default.first(),
        Policy::of(Scope::System).default.first(),
        "the defaults first"
    );
}

/// Verifies: REQ-PERM-115. Technique: partition, state of the included file. Oracle: dbus-daemon(1), `<include>` and `<includedir>`; the brief's "resolved within the policy directories, never outside them".
/// An include is read where it stands, relative to its file or absolute, and
/// only within the policy's directories; one that is not there is refused
/// unless `ignore_missing`; a file that includes itself is refused, however far
/// round.
#[test]
fn includes_are_read_where_they_stand_and_only_within_the_policy_s_directories() {
    let compiled = compile(
        Scope::System,
        &Files::of(&[
            (
                "/usr/share/dbus-1/system.d/a.conf",
                "<busconfig><include>../parts/x.conf</include><includedir>/etc/dbus-1/more.d</includedir>\
                 <include ignore_missing=\"yes\">absent.conf</include><policy context=\"default\"><allow own=\"a.last\"/></policy></busconfig>",
            ),
            ("/usr/share/dbus-1/parts/x.conf", &owning("a.included")),
            ("/etc/dbus-1/more.d/b.conf", &owning("a.directory")),
            ("/etc/dbus-1/more.d/c.txt", &owning("x.passed")),
        ]),
        &accounts(),
    )
    .expect("compiled");
    assert_eq!(owned(&compiled), ["a.included", "a.directory", "a.last"]);
    let refused = |files: &[(&str, &str)]| {
        atomos_error::said(
            &compile(Scope::System, &Files::of(files), &accounts()).expect_err("refused"),
        )
    };
    let a = "/usr/share/dbus-1/system.d/a.conf";
    for (text, said) in [
        (
            "<busconfig>\n<include>../../../../etc/shadow</include></busconfig>",
            "/usr/share/dbus-1/system.d/a.conf, line 2: it includes ../../../../etc/shadow, which is outside",
        ),
        (
            "<busconfig>\n<includedir>/etc</includedir></busconfig>",
            "it includes /etc, which is outside",
        ),
        (
            "<busconfig>\n<include>/usr/share/dbus-1/</include></busconfig>",
            "it includes /usr/share/dbus-1/, which is outside",
        ),
        (
            "<busconfig>\n<include>gone.conf</include></busconfig>",
            "line 2: it includes /usr/share/dbus-1/system.d/gone.conf, which is not there",
        ),
        (
            "<busconfig>\n<include>a.conf</include></busconfig>",
            "line 2: it includes /usr/share/dbus-1/system.d/a.conf, which is being read already",
        ),
        (
            "<busconfig>\n<includedir>.</includedir></busconfig>",
            "it includes /usr/share/dbus-1/system.d/a.conf, which is being read already",
        ),
        (
            "<busconfig>\n<include>unreadable.conf</include></busconfig>",
            "/usr/share/dbus-1/system.d/unreadable.conf cannot be read",
        ),
        (
            "<busconfig>\n<includedir>unreadable.d</includedir></busconfig>",
            "/usr/share/dbus-1/system.d/unreadable.d cannot be read",
        ),
    ] {
        let said_now = refused(&[(a, text)]);
        assert!(said_now.contains(said), "{text}: {said_now}");
    }
    // Round two files: a includes b, b includes a.
    let round = refused(&[
        (a, "<busconfig><include>b.inc</include></busconfig>"),
        (
            "/usr/share/dbus-1/system.d/b.inc",
            "<busconfig>\n\n<include>a.conf</include></busconfig>",
        ),
    ]);
    assert!(round.contains("b.inc, line 3: it includes /usr/share/dbus-1/system.d/a.conf, which is being read already"), "{round}");
    // A chain deeper than any file needs.
    let mut deep = vec![(
        "/usr/share/dbus-1/system.d/a.conf".to_owned(),
        "<busconfig><include>/etc/dbus-1/d0.inc</include></busconfig>".to_owned(),
    )];
    for depth in 0..20 {
        deep.push((
            format!("/etc/dbus-1/d{depth}.inc"),
            format!(
                "<busconfig><include>d{}.inc</include></busconfig>",
                depth + 1
            ),
        ));
    }
    let deep: Vec<(&str, &str)> = deep
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    assert!(refused(&deep).contains("which is being read already, or too deep"));
}

/// Verifies: REQ-PERM-115. Technique: boundary, a chain of directories deeper than any file needs. Oracle: the compiler's bound of 16 files read at once.
/// Directories that include one another deeper than 16 files are refused at
/// the `<includedir>` that goes too deep.
#[test]
fn a_chain_of_directories_too_deep_is_refused_where_it_goes_too_deep() {
    let mut deep = vec![(
        "/usr/share/dbus-1/system.d/a.conf".to_owned(),
        "<busconfig><includedir>/etc/dbus-1/d0.d</includedir></busconfig>".to_owned(),
    )];
    for depth in 0..20 {
        deep.push((
            format!("/etc/dbus-1/d{depth}.d/x.conf"),
            format!(
                "<busconfig><includedir>/etc/dbus-1/d{}.d</includedir></busconfig>",
                depth + 1
            ),
        ));
    }
    let deep: Vec<(&str, &str)> = deep
        .iter()
        .map(|(path, text)| (path.as_str(), text.as_str()))
        .collect();
    let said = atomos_error::said(
        &compile(Scope::System, &Files::of(&deep), &accounts()).expect_err("refused"),
    );
    assert!(
        said.contains("/etc/dbus-1/d14.d/x.conf, line 1: it includes /etc/dbus-1/d15.d, which is being read already, or too deep"),
        "{said}"
    );
}

/// Verifies: REQ-PERM-110. Technique: boundary, an empty context. Oracle: dbus-daemon(1)'s "CONFIGURATION FILE" (a context's rules apply in order; none decides nothing).
/// A `<policy>` of no rule compiles and leaves the policy as it was: an empty
/// context decides nothing, and none is kept.
#[test]
fn a_policy_element_of_no_rule_adds_nothing() {
    let compiled = compile_text(
        Policy::default(),
        "/f.conf",
        "<busconfig><policy context=\"default\"/><policy user=\"0\"></policy></busconfig>",
        &accounts(),
    )
    .expect("compiled");
    assert_eq!(compiled.policy, Policy::default());
}

/// Verifies: REQ-PERM-115. Technique: partition, fault injection of the source. Oracle: the error's text.
/// A file that the reader refuses, or that cannot be read, names itself, as
/// does a directory that cannot be read.
#[test]
fn a_file_refused_or_unreadable_is_named() {
    let said = |files: Files| {
        atomos_error::said(&compile(Scope::System, &files, &accounts()).expect_err("refused"))
    };
    assert_eq!(
        said(Files::of(&[(
            "/etc/dbus-1/system.d/x.conf",
            "<busconfig>\n  <policy at_console=\"true\"/>\n</busconfig>"
        )])),
        "/etc/dbus-1/system.d/x.conf, line 2, column 3: at_console is refused: who sits at a seat \
         is no principal the bus can verify; a seat's rights are its session's and polkit's"
    );
    assert_eq!(
        said(Files::of(&[("/etc/dbus-1/system.d/unreadable.conf", "")])),
        "/etc/dbus-1/system.d/unreadable.conf cannot be read: permission denied"
    );
    let unreadable_directory = Files::of(&[(
        "/usr/share/dbus-1/system.d/b.conf",
        "<busconfig><includedir>/etc/dbus-1/unreadable.d</includedir></busconfig>",
    )]);
    assert!(said(unreadable_directory).starts_with("/etc/dbus-1/unreadable.d cannot be read"));
}

/// Verifies: REQ-PERM-115. Technique: partition, account known by name, by number, unknown. Oracle: dbus-daemon(1), `user="username or userid"`.
/// A `<policy>` of a user or a group is the account's id, named or numbered;
/// one the machine does not have is set aside and said, and so is a `<limit>`
/// (the module's rules; dbus-daemon sets an unknown user's policy aside).
#[test]
fn accounts_are_resolved_and_what_is_set_aside_is_said() {
    let compiled = compile_text(
        Policy::default(),
        "/f.conf",
        "<busconfig>\n<policy user=\"service\"><allow own=\"a.b\"/></policy>\n\
         <policy user=\"4242\"><allow own=\"a.c\"/></policy>\n\
         <policy group=\"netdev\"><allow own=\"a.d\"/></policy>\n\
         <policy user=\"nobody-here\"><allow own=\"a.e\"/></policy>\n\
         <policy group=\"nobody-here\"><allow own=\"a.f\"/></policy>\n\
         <limit name=\"max_match_rules_per_connection\">2048</limit>\n</busconfig>",
        &accounts(),
    )
    .expect("compiled");
    assert_eq!(
        compiled.policy.users.keys().copied().collect::<Vec<_>>(),
        [101, 4242]
    );
    assert_eq!(
        compiled.policy.groups.keys().copied().collect::<Vec<_>>(),
        [108]
    );
    let said: Vec<String> = compiled.set_aside.iter().map(ToString::to_string).collect();
    assert_eq!(
        said,
        [
            "/f.conf, line 5: the policy of the user nobody-here is set aside: the machine has no \
             such user",
            "/f.conf, line 6: the policy of the group nobody-here is set aside: the machine has no \
             such group",
            "/f.conf, line 7: the limit max_match_rules_per_connection is set aside: a \
             connection's budget is its bus's kind's (decision 0240)",
        ]
    );
    assert_eq!(
        compiled.set_aside[2],
        SetAside {
            file: "/f.conf".to_owned(),
            line: 7,
            what: Aside::Limit("max_match_rules_per_connection".to_owned()),
        }
    );
    // The machine's own accounts, read from its files; none where it has
    // none, and a refusal where they cannot be read.
    let machine = Files::of(&[
        ("/etc/passwd", "root:x:0:0::/root:/bin/sh\nbroken line\n"),
        ("/etc/group", "netdev:x:108:\n"),
    ]);
    let read = Accounts::read(&machine).expect("read");
    assert_eq!(
        (read.users.get("root"), read.groups.get("netdev")),
        (Some(&0), Some(&108))
    );
    assert_eq!(
        Accounts::read(&Files::default()).expect("read"),
        Accounts::default()
    );
    let error = Accounts::read(&Files::of(&[("/etc/passwd", "")]))
        .map(|_| ())
        .and_then(|()| {
            struct Refusing;
            impl Sources for Refusing {
                fn file(&self, _: &str) -> Result<Option<Vec<u8>>, io::Error> {
                    Err(io::Error::from(io::ErrorKind::PermissionDenied))
                }
                fn directory(&self, _: &str) -> Result<Vec<String>, io::Error> {
                    Ok(Vec::new())
                }
            }
            Accounts::read(&Refusing).map(|_| ())
        })
        .expect_err("refused");
    assert!(matches!(error, Error::Unreadable { ref file, .. } if file == "/etc/passwd"));
}

/// Verifies: REQ-PERM-115. Technique: partition, on a test's directory. Oracle: the files written there.
/// The machine's files are read under its root, a directory that is not there
/// being none.
#[test]
fn a_tree_reads_the_files_under_its_root() {
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path();
    std::fs::create_dir_all(root.join("etc/dbus-1/system.d")).expect("made");
    std::fs::write(root.join("etc/dbus-1/system.d/a.conf"), owning("a.tree")).expect("written");
    let tree = super::Tree {
        root: root.to_owned(),
    };
    let compiled = compile(Scope::System, &tree, &accounts()).expect("compiled");
    assert_eq!(owned(&compiled), ["a.tree"]);
    assert_eq!(
        tree.directory("/nowhere").expect("none"),
        Vec::<String>::new()
    );
    assert_eq!(tree.file("/nowhere").expect("none"), None);
    // A file where a directory is meant, and a directory where a file is.
    assert!(tree.directory("/etc/dbus-1/system.d/a.conf").is_err());
    assert!(tree.file("/etc/dbus-1/system.d").is_err());
}

/// Verifies: REQ-PERM-115. Technique: partition, every kind of rule. Oracle: dbus-daemon(1)'s attribute names.
/// A policy is written whole, a context to a line, each rule as its file would
/// write it with its place (what a person reads, and the golden file of a
/// compiled policy holds).
#[test]
fn a_policy_is_written_as_its_files_would_write_it() {
    assert_eq!(
        every_kind().to_string(),
        "<policy context=\"default\">\n  \
         <deny own=\"*\"/> <!-- the bus's defaults -->\n  \
         <deny send_type=\"method_call\"/> <!-- the bus's defaults -->\n  \
         <allow send_type=\"signal\"/> <!-- the bus's defaults -->\n  \
         <allow send_destination=\"org.freedesktop.DBus\"/> <!-- the bus's defaults -->\n  \
         <allow receive_type=\"*\"/> <!-- the bus's defaults -->\n  \
         <deny send_destination=\"org.freedesktop.DBus\" send_interface=\"org.freedesktop.systemd1.Activator\"/> <!-- the bus's defaults -->\n  \
         <deny receive_sender=\"org.example.Service\" receive_interface=\"org.example.Service1\" receive_member=\"Changed\" receive_type=\"signal\"/> <!-- /usr/share/dbus-1/system.d/every.conf, line 11 -->\n  \
         <deny send_error=\"org.example.Error.Failed\" send_type=\"error\"/> <!-- /usr/share/dbus-1/system.d/every.conf, line 13 -->\n  \
         <allow receive_error=\"org.example.Error.Failed\" receive_path=\"/a\"/> <!-- /usr/share/dbus-1/system.d/every.conf, line 14 -->\n\
         </policy>\n\
         <policy group=\"108\">\n  \
         <allow send_destination_prefix=\"org.example\" send_interface=\"org.example.Service1\" send_member=\"Do\" send_path=\"/org/example\" send_type=\"method_call\"/> <!-- /usr/share/dbus-1/system.d/every.conf, line 7 -->\n\
         </policy>\n\
         <policy user=\"0\">\n  \
         <allow send_destination=\"org.freedesktop.DBus\" send_interface=\"org.freedesktop.systemd1.Activator\"/> <!-- the bus's defaults -->\n\
         </policy>\n\
         <policy user=\"101\">\n  \
         <allow own=\"org.example.Service\"/> <!-- /usr/share/dbus-1/system.d/every.conf, line 3 -->\n  \
         <allow own_prefix=\"org.example.Service.Part\"/> <!-- /usr/share/dbus-1/system.d/every.conf, line 4 -->\n\
         </policy>\n"
    );
}

/// Verifies: REQ-PERM-115. Technique: round trip; partition of the refused forms. Oracle: the policy written.
/// What the bus is handed is what was compiled: any policy is read back from
/// its wire form as written, and a form no compiler makes is refused (roadmap
/// M22.37, the controller).
#[test]
fn a_policy_s_wire_form_refuses_what_no_compiler_makes() {
    use atomos_dbus::signature::Type;
    use atomos_dbus::value::{Array, Value};

    let good = super::policy_value(&every_kind()).expect("written");
    assert_eq!(super::read_policy(&good), Some(every_kind()));
    let entry = |fields: Vec<(u8, &str)>| {
        Array::dictionary(
            Type::Byte,
            Type::String,
            fields
                .into_iter()
                .map(|(code, text)| (Value::Byte(code), Value::from(text)))
                .collect(),
        )
        .map(Value::from)
        .expect("a dictionary")
    };
    let rule = |context: u8, id: u32, permission: u8, fields: Value| {
        Value::Struct(vec![
            Value::Byte(context),
            Value::Uint32(id),
            Value::Boolean(true),
            Value::Byte(permission),
            fields,
            "".into(),
            Value::Uint64(0),
        ])
    };
    let element = || match &good {
        Value::Array(array) => array.items()[0].type_of(),
        _ => panic!("an array"),
    };
    let policy_of =
        |rules: Vec<Value>| Value::from(Array::new(element(), rules).expect("an array"));
    for wrong in [
        Value::Uint32(1),
        policy_of(vec![rule(0, 1, 0, entry(vec![]))]),
        policy_of(vec![rule(3, 0, 0, entry(vec![]))]),
        policy_of(vec![rule(0, 0, 3, entry(vec![]))]),
        policy_of(vec![rule(0, 0, 0, entry(vec![(2, "a.I")]))]),
        policy_of(vec![rule(0, 0, 0, entry(vec![(0, "a.b"), (1, "a.b")]))]),
        policy_of(vec![rule(0, 0, 0, entry(vec![(0, "not a name")]))]),
        policy_of(vec![rule(0, 0, 0, entry(vec![(1, "not a name")]))]),
        policy_of(vec![rule(0, 0, 1, entry(vec![(7, "x")]))]),
        policy_of(vec![rule(0, 0, 1, entry(vec![(6, "call")]))]),
        policy_of(vec![rule(0, 0, 1, entry(vec![(2, "no interface")]))]),
        policy_of(vec![rule(0, 0, 1, entry(vec![(3, "no.member")]))]),
        policy_of(vec![rule(0, 0, 1, entry(vec![(4, "noerror")]))]),
        policy_of(vec![rule(0, 0, 1, entry(vec![(5, "no path")]))]),
        policy_of(vec![rule(0, 0, 2, entry(vec![(1, "a.b")]))]),
    ] {
        assert_eq!(super::read_policy(&wrong), None, "{wrong:?}");
    }
    let fields_of_another_shape = Value::Struct(vec![Value::Byte(0); 7]);
    let other = Value::from(
        Array::new(
            fields_of_another_shape.type_of(),
            vec![fields_of_another_shape],
        )
        .expect("an array"),
    );
    assert_eq!(super::read_policy(&other), None);
    let strings = rule(
        0,
        0,
        0,
        Array::string_dictionary([("a".to_owned(), "b".to_owned())]).into(),
    );
    let of_strings = Array::new(strings.type_of(), vec![strings]).expect("an array");
    assert_eq!(super::read_policy(&of_strings.into()), None);
    let listed = rule(
        0,
        0,
        0,
        Array::new(Type::String, vec!["x".into()])
            .expect("an array")
            .into(),
    );
    let of_lists = Array::new(listed.type_of(), vec![listed]).expect("an array");
    assert_eq!(super::read_policy(&of_lists.into()), None);
}

/// The decisions `policy` makes for `who` of `message` -- sent to and
/// received from a connection holding `party` -- and of owning each name.
fn decisions(policy: &Policy, who: Principal<'_>, message: &Message, party: &[&str]) -> Vec<bool> {
    let mut decided = vec![
        policy.send(who, message, party).allows(),
        policy.receive(who, message, party).allows(),
    ];
    decided.extend(
        ["a.b", "a.b.c", "a.bc", "x.y"]
            .into_iter()
            .map(|name| policy.own(who, name).allows()),
    );
    decided
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-PERM-115. Technique: property, round trip. Oracle: the policy written.
    /// Any policy is read back from its wire form as it was written: what
    /// the launcher hands the broker is what it compiled (roadmap M22.37).
    #[test]
    fn any_policy_is_read_back_from_its_wire_form_as_written(policy in policies()) {
        let written = super::policy_value(&policy).expect("written");
        prop_assert_eq!(super::read_policy(&written), Some(policy));
    }

    /// Verifies: REQ-PERM-110, REQ-PERM-274. Technique: property, differential against the model. Oracle: dbus-daemon(1), "The last rule that matches the message determines whether it may be sent".
    /// Any policy decides as dbus-daemon(1) says, read the plain way: the
    /// last rule of the principal's that matches, in the order of contexts.
    #[test]
    fn any_policy_decides_as_the_last_matching_rule_in_dbus_daemon_s_order(
        policy in policies(),
        message in messages(),
        uid in 0_u32..3,
        groups in prop::collection::vec(0_u32..3, 0..3),
        party in prop::collection::vec(prop::sample::select(vec!["a.b", "a.b.c", "a.bc", "x.y"]), 0..3),
    ) {
        let groups = groups_of(&groups);
        let who = principal(uid, &groups);
        let met = |criteria: &Criteria, verdict: Verdict| criteria.met(verdict, &message, &party);
        prop_assert_eq!(
            policy.send(who, &message, &party).allows(),
            modelled(&policy, who, |rule| matches!(&rule.permission, Permission::Send(criteria) if met(criteria, rule.verdict)))
        );
        prop_assert_eq!(
            policy.receive(who, &message, &party).allows(),
            modelled(&policy, who, |rule| matches!(&rule.permission, Permission::Receive(criteria) if met(criteria, rule.verdict)))
        );
        for name in ["a.b", "a.b.c", "a.bc", "x.y"] {
            prop_assert_eq!(
                policy.own(who, name).allows(),
                modelled(&policy, who, |rule| matches!(&rule.permission, Permission::Own(names) if names.contain(name)))
            );
        }
    }

    /// Verifies: REQ-PERM-111, REQ-PERM-274. Technique: property, any generated policy and message. Oracle: the system bus's default deny (dbus-daemon(1)).
    /// On the system bus, nothing is allowed that no rule allows: a
    /// decision that allows names an allowing rule that matches.
    #[test]
    fn on_the_system_bus_nothing_is_allowed_that_no_rule_allows(
        policy in policies(),
        message in messages(),
        uid in 0_u32..3,
        party in prop::collection::vec(prop::sample::select(vec!["a.b", "x.y"]), 0..2),
    ) {
        let mut system = Policy::of(Scope::System);
        system.default.extend(policy.default);
        system.groups = policy.groups;
        system.users = policy.users;
        let none = Groups::default();
        let who = principal(uid, &none);
        // The principal's own rules: the default context's and its user's.
        let own: Vec<&Rule> = system
            .default
            .iter()
            .chain(system.users.get(&uid).into_iter().flatten())
            .collect();
        for (sends, decision) in [
            (true, system.send(who, &message, &party)),
            (false, system.receive(who, &message, &party)),
        ] {
            if !decision.allows() {
                continue;
            }
            let rule = decision.rule.expect("an allow names its rule");
            // One of the principal's, of the act judged, whose criteria the
            // message meets: never an allow from nowhere.
            prop_assert!(own.iter().any(|mine| std::ptr::eq(*mine, rule)), "{rule} is none of its");
            let criteria = match (&rule.permission, sends) {
                (Permission::Send(criteria), true) | (Permission::Receive(criteria), false) => criteria,
                (other, _) => return Err(TestCaseError::fail(format!("{} decides a {}", other.word(), if sends { "send" } else { "receive" }))),
            };
            prop_assert!(criteria.met(Verdict::Allow, &message, &party), "{rule} does not match");
        }
    }

    /// Verifies: REQ-PERM-115. Technique: metamorphic. Oracle: dbus-daemon(1), "Multiple policies with the same user/group/context are applied in the order they appear".
    /// One file split into two read in order decides as the one; and rules
    /// of different principals reordered change nothing.
    #[test]
    fn a_file_split_in_two_or_its_principals_reordered_decides_the_same(
        policy in policies(),
        message in messages(),
        uid in 0_u32..3,
        groups in prop::collection::vec(0_u32..3, 0..3),
        cut in 0_usize..8,
    ) {
        let text = |policy: &Policy| {
            let mut written = String::from("<busconfig>\n");
            let contexts = std::iter::once(("context=\"default\"".to_owned(), &policy.default))
                .chain(policy.groups.iter().map(|(gid, rules)| (format!("group=\"{gid}\""), rules)))
                .chain(policy.users.iter().map(|(uid, rules)| (format!("user=\"{uid}\""), rules)));
            for (holder, rules) in contexts {
                for rule in rules {
                    writeln!(written, "<policy {holder}>{rule}</policy>").expect("written");
                }
            }
            written.push_str("</busconfig>\n");
            written
        };
        let whole = text(&policy);
        let lines: Vec<&str> = whole.lines().collect();
        let inner = &lines[1..lines.len() - 1];
        let cut = cut.min(inner.len());
        let first = format!("<busconfig>\n{}\n</busconfig>\n", inner[..cut].join("\n"));
        let second = format!("<busconfig>\n{}\n</busconfig>\n", inner[cut..].join("\n"));
        let one = compile(Scope::Session, &Files::of(&[("/usr/share/dbus-1/session.d/a.conf", &whole)]), &accounts()).expect("compiled");
        let two = compile(
            Scope::Session,
            &Files::of(&[("/usr/share/dbus-1/session.d/a.conf", &first), ("/usr/share/dbus-1/session.d/b.conf", &second)]),
            &accounts(),
        )
        .expect("compiled");
        // The principals' blocks written users first, then groups, then
        // the default context; within one principal the order is kept:
        // only blocks of different principals move.
        let mut kept = String::from("<busconfig>\n");
        for wanted in ["user=", "group=", "context="] {
            for line in inner.iter().filter(|line| line.contains(wanted)) {
                kept.push_str(line);
                kept.push('\n');
            }
        }
        kept.push_str("</busconfig>\n");
        let moved = compile(Scope::Session, &Files::of(&[("/usr/share/dbus-1/session.d/a.conf", &kept)]), &accounts()).expect("compiled");
        let groups = groups_of(&groups);
        let who = principal(uid, &groups);
        let party = ["a.b", "x.y"];
        let decided = decisions(&one.policy, who, &message, &party);
        prop_assert_eq!(&decisions(&two.policy, who, &message, &party), &decided);
        prop_assert_eq!(&decisions(&moved.policy, who, &message, &party), &decided);
    }
}

/// Verifies: REQ-PERM-115. Technique: partition, one of each kind not met above. Oracle: the text.
/// Every refusal of the reader says its cause.
#[test]
fn every_refusal_says_why() {
    assert_eq!(
        Why::Refused(Refusal::Configuration("servicedir")).to_string(),
        "<servicedir> is refused: the bus's own configuration is atomos's, never a package's"
    );
    assert_eq!(Verdict::Deny.word(), "deny");
    assert_eq!(Permission::Own(Names::Any).word(), "own");
    assert_eq!(Permission::Send(Criteria::any()).word(), "send");
    assert_eq!(Permission::Receive(Criteria::any()).word(), "receive");
    assert_eq!(
        Rule::base(Verdict::Allow, Permission::Send(Criteria::any())).to_string(),
        "<allow send_type=\"*\"/>"
    );
    assert_eq!(Origin::Base.to_string(), "the bus's defaults");
    // A member with no interface or path is written with `*` for the
    // interface, which dbus-daemon reads as none.
    let memberless = Criteria {
        member: Some(MemberName::read("M").expect("a member")),
        ..Criteria::any()
    };
    assert_eq!(
        Rule::base(Verdict::Deny, Permission::Receive(memberless)).to_string(),
        "<deny receive_interface=\"*\" receive_member=\"M\"/>"
    );
}
