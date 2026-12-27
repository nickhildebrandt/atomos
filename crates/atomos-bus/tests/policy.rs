// SPDX-License-Identifier: Apache-2.0

//! The bus's policy held on the bus (roadmap M22.37, its second part):
//! `RequestName` held to the `own` rules, every call and signal to its
//! sender's `send` rules and to its recipient's `receive` rules, a
//! broadcast to each recipient's apart -- the breakers of what the bus did
//! before, when any connection could own any name (QA's finding, decision
//! 0240) and every message was routed unjudged.

mod common;

use std::fmt::Write as _;

use atomos_bus::broker::{Credentials, Limits};
use atomos_bus_policy::{Accounts, Groups, Policy, Principal, Scope, compile_text};
use atomos_dbus::message::{Kind, Message};
use atomos_dbus::specified::{BUS, PEER};
use atomos_dbus::value::Value;
use atomos_namespace::{ReverseDomainName, name};
use proptest::prelude::{Strategy, any, prop, prop_assert_eq, proptest};
use proptest::sample::select;

use common::driven::{Driven, bus_call, call_to, error, member, number, signal};

/// The interfaces the generated messages and rules name: of no service's.
const I: ReverseDomainName = name!("Test", "I");

/// [`I`]'s sibling, which a rule of `I` does not name.
const J: ReverseDomainName = name!("Test", "J");

/// The error a reply to an activatable name nobody owns is.
const FAILED: ReverseDomainName = name!("Test", "Failed");

/// The name only the superuser may own on the system bus here.
const SYSTEM_NAME: &str = "org.freedesktop.NetworkManager";

/// The file the tests' policy stands as.
const FILE: &str = "/usr/share/dbus-1/system.d/test.conf";

/// A bus of `scope`'s defaults with `text` compiled after them.
fn judging(scope: Scope, text: &str) -> Driven {
    let compiled =
        compile_text(Policy::of(scope), FILE, text, &Accounts::default()).expect("compiled");
    Driven::new(compiled.policy, Limits::default())
}

/// `RequestName` of `name` with `flags`.
fn request(name: &str, flags: u32) -> Vec<Value> {
    vec![name.into(), Value::Uint32(flags)]
}

/// The text of `message`'s first value.
fn first_text(message: &Message) -> String {
    message.body().expect("a body")[0]
        .string()
        .expect("a text")
        .to_owned()
}

/// Verifies: REQ-PERM-110, REQ-PERM-111. Technique: decision table, principal by name. Oracle: dbus-daemon(1), `own`.
/// The system bus refuses every name its policy does not give, the superuser's
/// too (decision 0240; system.conf's `<deny own="*"/>`), and says the rule.
#[test]
fn the_system_bus_refuses_every_name_its_policy_does_not_give() {
    let mut bus = judging(
        Scope::System,
        &format!(
            "<busconfig><policy user=\"0\"><allow own=\"{SYSTEM_NAME}\"/></policy></busconfig>"
        ),
    );
    let root = bus.join(0);
    let person = bus.join(1000);
    // Its user's name, granted.
    assert_eq!(
        number(&bus.ask(root, "RequestName", request(SYSTEM_NAME, 0))),
        1
    );
    // Another user's, refused -- not even a place in its queue -- by the
    // bus's defaults, which the refusal names.
    let refused = bus.ask(person, "RequestName", request(SYSTEM_NAME, 0));
    assert_eq!(error(&refused), "org.freedesktop.DBus.Error.AccessDenied");
    assert_eq!(
        first_text(&refused),
        "the connection :1.2 of the user 1000 in the groups 1000 may not own the name \
         org.freedesktop.NetworkManager: the bus's policy denies it, by <deny own=\"*\"/> at the \
         bus's defaults"
    );
    assert_eq!(bus.usage(person).names, 0);
    // A name nobody is given, refused to everybody, the superuser too.
    for peer in [root, person] {
        let refused = bus.ask(peer, "RequestName", request("org.example.Squatter", 0));
        assert_eq!(error(&refused), "org.freedesktop.DBus.Error.AccessDenied");
    }
    let owner = bus.ask(person, "GetNameOwner", vec![SYSTEM_NAME.into()]);
    assert_eq!(first_text(&owner), ":1.1");
}

/// Verifies: REQ-PERM-110, REQ-PERM-111. Technique: decision table. Oracle: dbus-daemon(1), the order of contexts.
/// A session bus permits every name, but for one its files keep to a user, as
/// `dbus-daemon` reads a deny in the default context and an allow in the
/// user's.
#[test]
fn a_session_bus_permits_every_name_but_one_its_files_keep_to_a_user() {
    let mut bus = judging(
        Scope::Session,
        &format!(
            "<busconfig>\n<policy context=\"default\">\n<deny own=\"{SYSTEM_NAME}\"/>\n</policy>\n\
             <policy user=\"0\">\n<allow own=\"{SYSTEM_NAME}\"/>\n</policy>\n</busconfig>\n"
        ),
    );
    let person = bus.join(1000);
    assert_eq!(
        number(&bus.ask(person, "RequestName", request("org.example.App", 0))),
        1
    );
    let refused = bus.ask(person, "RequestName", request(SYSTEM_NAME, 4));
    assert_eq!(error(&refused), "org.freedesktop.DBus.Error.AccessDenied");
    assert!(
        first_text(&refused).ends_with(&format!(
            "by <deny own=\"{SYSTEM_NAME}\"/> at {FILE}, line 3"
        )),
        "{}",
        first_text(&refused)
    );
    // Releasing is never refused.
    assert_eq!(
        number(&bus.ask(person, "ReleaseName", vec!["org.example.App".into()])),
        1
    );
}

/// Verifies: REQ-PERM-274. Technique: breaker -- before, every message was routed. Oracle: dbus-daemon(1), `send_destination` and the system bus's default deny.
/// A call the sender's policy denies is refused `AccessDenied` naming the
/// connection, its principal and the rule, and reaches nobody; one it allows
/// reaches its callee (roadmap M22.37).
#[test]
fn a_call_the_policy_denies_is_refused_and_reaches_nobody() {
    let mut bus = judging(
        Scope::System,
        r#"<busconfig>
  <policy user="0"><allow own="org.example.Service"/></policy>
  <policy context="default">
    <allow send_destination="org.example.Service"/>
    <deny send_destination="org.example.Service" send_interface="de.ts13.atomos.Test"
          send_member="Reboot"/>
  </policy>
</busconfig>
"#,
    );
    let service = bus.join(0);
    let caller = bus.join(1000);
    assert_eq!(
        number(&bus.ask(service, "RequestName", request("org.example.Service", 0))),
        1
    );
    bus.take(service);
    // Allowed: it arrives.
    bus.send(caller, call_to("org.example.Service", "Status", Vec::new()))
        .expect("sent");
    let arrived = bus.take(service);
    assert_eq!(arrived.len(), 1);
    assert_eq!(member(&arrived[0]), "Status");
    // Denied by its rule: refused, and nothing arrives.
    bus.send(caller, call_to("org.example.Service", "Reboot", Vec::new()))
        .expect("sent");
    let refused = bus.take(caller);
    assert_eq!(refused.len(), 1);
    assert_eq!(
        error(&refused[0]),
        "org.freedesktop.DBus.Error.AccessDenied"
    );
    assert_eq!(
        first_text(&refused[0]),
        format!(
            "the connection :1.2 of the user 1000 in the groups 1000 may not send the \
             method_call de.ts13.atomos.Test.Reboot to :1.1 (org.example.Service): the bus's policy \
             denies it, by <deny send_destination=\"org.example.Service\" \
             send_interface=\"de.ts13.atomos.Test\" send_member=\"Reboot\"/> at {FILE}, line 5"
        )
    );
    assert!(bus.take(service).is_empty(), "nothing arrived");
    // A call to the caller's own unique name, which no file opens: the
    // system bus's default deny.
    bus.send(service, call_to(":1.2", "Back", Vec::new()))
        .expect("sent");
    let refused = bus.take(service);
    assert_eq!(
        error(&refused[0]),
        "org.freedesktop.DBus.Error.AccessDenied"
    );
    assert!(
        first_text(&refused[0])
            .ends_with("by <deny send_type=\"method_call\"/> at the bus's defaults"),
        "{}",
        first_text(&refused[0])
    );
    assert!(bus.take(caller).is_empty());
}

/// Verifies: REQ-PERM-274. Technique: breaker. Oracle: dbus-daemon(1), receive rules checked for each recipient.
/// A signal a recipient's `receive_sender` rule denies does not reach it,
/// though its match rule asks for it; every other recipient is sent it
/// (research §4.2: a match rule never widens what a connection receives).
#[test]
fn a_signal_a_recipient_s_policy_denies_does_not_arrive_though_its_match_rule_asks() {
    let mut bus = judging(
        Scope::System,
        r#"<busconfig>
  <policy user="0"><allow own="fi.w1.wpa_supplicant1"/></policy>
  <policy context="default">
    <deny receive_sender="fi.w1.wpa_supplicant1" receive_type="signal"/>
  </policy>
  <policy user="0">
    <allow receive_sender="fi.w1.wpa_supplicant1" receive_type="signal"/>
  </policy>
</busconfig>
"#,
    );
    let supplicant = bus.join(0);
    let manager = bus.join(0);
    let person = bus.join(1000);
    assert_eq!(
        number(&bus.ask(
            supplicant,
            "RequestName",
            request("fi.w1.wpa_supplicant1", 0)
        )),
        1
    );
    for peer in [manager, person] {
        let added = bus.ask(
            peer,
            "AddMatch",
            vec!["type='signal',member='Scanned'".into()],
        );
        assert_eq!(added.kind(), Kind::MethodReturn);
    }
    bus.take(supplicant);
    bus.send(supplicant, signal("Scanned", Vec::new()))
        .expect("sent");
    let heard = bus.take(manager);
    assert_eq!(heard.len(), 1, "the allowed recipient is sent it");
    assert_eq!(member(&heard[0]), "Scanned");
    assert!(bus.take(person).is_empty(), "the denied recipient is not");
    assert!(
        bus.take(supplicant).is_empty(),
        "a broadcast's sender is not told of whom it did not reach"
    );
    // To one connection: to the denied one, refused and its sender told so,
    // as dbus-daemon tells it (the differential tests); to the allowed
    // one, sent.
    let to = |peer: atomos_bus::broker::PeerId| {
        signal("Scanned", Vec::new())
            .with_destination(&peer.unique_name())
            .expect("a signal to one")
    };
    bus.send(supplicant, to(person)).expect("sent");
    assert!(
        bus.take(person).is_empty(),
        "the denied recipient is not sent it"
    );
    let refused = bus.take(supplicant);
    assert_eq!(refused.len(), 1);
    assert_eq!(
        error(&refused[0]),
        "org.freedesktop.DBus.Error.AccessDenied"
    );
    bus.send(supplicant, to(manager)).expect("sent");
    assert_eq!(
        bus.take(manager).len(),
        1,
        "the allowed recipient is sent it"
    );
    assert!(bus.take(supplicant).is_empty());
}

/// Verifies: REQ-PERM-110, REQ-PERM-274. Technique: decision table, principal in the group or not. Oracle: dbus-daemon(1), the order of contexts.
/// A connection's groups are its principal too: a group's rule decides after
/// the default context's and before the user's (dbus-daemon(1)).
#[test]
fn a_group_s_rule_holds_for_its_members_alone() {
    let mut bus = judging(
        Scope::System,
        r#"<busconfig>
  <policy user="0"><allow own="org.example.Radio"/></policy>
  <policy group="108"><allow send_destination="org.example.Radio"/></policy>
</busconfig>
"#,
    );
    let radio = bus.join(0);
    assert_eq!(
        number(&bus.ask(radio, "RequestName", request("org.example.Radio", 0))),
        1
    );
    bus.take(radio);
    let member_of = bus.open_as(Credentials {
        uid: 1000,
        gids: Groups::of([1000, 108]),
        pid: None,
        pidfd: None,
    });
    let member_of = bus.hello(member_of);
    let outsider = bus.join(1001);
    bus.send(member_of, call_to("org.example.Radio", "Scan", Vec::new()))
        .expect("sent");
    assert_eq!(bus.take(radio).len(), 1, "a member's call arrives");
    bus.send(outsider, call_to("org.example.Radio", "Scan", Vec::new()))
        .expect("sent");
    assert!(bus.take(radio).is_empty(), "an outsider's does not");
    assert_eq!(
        error(&bus.take(outsider)[0]),
        "org.freedesktop.DBus.Error.AccessDenied"
    );
}

/// Verifies: REQ-PERM-274. Technique: partition, a requested reply from a connection no rule lets send. Oracle: dbus-daemon(1), `<policy>`.
/// A reply the call waits for passes whatever the policy says of the replier,
/// as the system bus's defaults let "exactly one reply to each previously-sent
/// method call" through (dbus-daemon(1)).
#[test]
fn a_reply_a_call_waits_for_passes_whatever_the_policy_says_of_its_sender() {
    let mut bus = judging(
        Scope::System,
        r#"<busconfig>
  <policy user="0"><allow own="org.example.Service"/></policy>
  <policy context="default">
    <allow send_destination="org.example.Service"/>
    <deny send_type="method_return"/>
    <deny send_type="error"/>
  </policy>
</busconfig>
"#,
    );
    let service = bus.join(0);
    let caller = bus.join(1000);
    bus.ask(service, "RequestName", request("org.example.Service", 0));
    bus.take(service);
    let serial = bus
        .send(caller, call_to("org.example.Service", "Status", Vec::new()))
        .expect("sent");
    let call = bus.take(service).pop().expect("the call");
    let reply = Message::method_return(&call).expect("a reply");
    bus.send(service, reply).expect("sent");
    let answered = bus.take(caller);
    assert_eq!(answered.len(), 1);
    assert_eq!(answered[0].reply_serial(), Some(serial));
}

/// Verifies: REQ-PERM-274. Technique: partition, a call to the bus allowed and one a file denies. Oracle: system.conf's `<allow send_destination="org.freedesktop.DBus"/>`.
/// A call to the bus itself is judged too, and the bus's own interfaces are
/// open on both buses (the module's table).
#[test]
fn a_call_to_the_bus_is_judged_by_the_policy_too() {
    let mut bus = judging(
        Scope::System,
        r#"<busconfig>
  <policy user="1000">
    <deny send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.DBus"
          send_member="ListNames"/>
  </policy>
  <policy user="1001">
    <deny send_destination="org.freedesktop.DBus" send_interface="org.freedesktop.DBus.Peer"/>
  </policy>
</busconfig>
"#,
    );
    let root = bus.join(0);
    let person = bus.join(1000);
    assert_eq!(
        bus.ask(root, "ListNames", Vec::new()).kind(),
        Kind::MethodReturn
    );
    assert_eq!(
        error(&bus.ask(person, "ListNames", Vec::new())),
        "org.freedesktop.DBus.Error.AccessDenied"
    );
    assert_eq!(
        bus.ask(person, "GetId", Vec::new()).kind(),
        Kind::MethodReturn
    );
    // A call without a destination is the bus's to answer, judged as one
    // to it.
    let ping = Message::method_call("/", "Ping")
        .and_then(|call| call.with_interface(PEER))
        .expect("a call");
    bus.send(person, ping).expect("sent");
    assert_eq!(bus.take(person)[0].kind(), Kind::MethodReturn);
    // And refused where its rules deny it so.
    let other = bus.join(1001);
    let ping = Message::method_call("/", "Ping")
        .and_then(|call| call.with_interface(PEER))
        .expect("a call");
    bus.send(other, ping).expect("sent");
    let refused = bus.take(other);
    assert_eq!(refused.len(), 1);
    assert_eq!(
        error(&refused[0]),
        "org.freedesktop.DBus.Error.AccessDenied"
    );
}

/// The activatable name the tests of a start ask for.
const STARTED: &str = "org.example.Started";

/// A session bus that may start [`STARTED`], of the session bus's defaults
/// with `text` compiled after them.
fn starting(text: &str) -> Driven {
    let compiled = compile_text(
        Policy::of(Scope::Session),
        "/usr/share/dbus-1/session.d/test.conf",
        text,
        &Accounts::default(),
    )
    .expect("compiled");
    let mut bus = Driven::new(compiled.policy, Limits::default());
    let mut options = bus.broker.options().clone();
    options.activatable = [STARTED.to_owned()].into();
    bus.broker.configure(options);
    bus
}

/// Verifies: REQ-PERM-281. Technique: decision-table, a call and a signal to an activatable name nobody owns from a sender its rules deny, and the same from one they allow. Oracle: dbus-daemon's `bus_activation_activate_service` (bus/activation.c), which asks `bus_context_check_security_policy` before it starts anything.
/// A sender the policy denies starts nothing: its call and its signal are
/// refused `AccessDenied` naming the name to be started, and no start is
/// asked of the launcher -- while the same call from a sender the
/// policy allows asks the name's start, and reaches its owner once it comes.
#[test]
fn a_sender_the_policy_denies_starts_nothing_and_one_it_allows_starts_the_name() {
    let mut bus = starting(&format!(
        r#"<busconfig>
  <policy user="1000"><deny send_destination="{STARTED}"/></policy>
</busconfig>
"#
    ));
    let denied = bus.join(1000);
    let allowed = bus.join(1001);
    bus.send(denied, call_to(STARTED, "Open", Vec::new()))
        .expect("sent");
    bus.send(
        denied,
        signal("Said", Vec::new())
            .with_destination(STARTED)
            .expect("a destination"),
    )
    .expect("sent");
    // Each refused as a message to a connection it may not send to is:
    // `AccessDenied`, naming the name to be started and the rule.
    let refused = bus.take(denied);
    assert_eq!(refused.len(), 2, "{refused:?}");
    for (answer, what) in refused.iter().zip([
        "method_call de.ts13.atomos.Test.Open",
        "signal de.ts13.atomos.Test.Said",
    ]) {
        assert_eq!(error(answer), "org.freedesktop.DBus.Error.AccessDenied");
        assert!(
            first_text(answer).contains(&format!(
                "may not send the {what} to {STARTED}, to be started: the bus's policy denies \
                 it, by <deny send_destination=\"{STARTED}\"/> at \
                 /usr/share/dbus-1/session.d/test.conf, line 2"
            )),
            "{}",
            first_text(answer)
        );
    }
    assert_eq!(
        bus.broker.activations_asked(),
        Vec::<String>::new(),
        "no start asked for a denied sender"
    );
    // Its allowed twin: the same call starts the name, and waits for it.
    let serial = bus
        .send(allowed, call_to(STARTED, "Open", Vec::new()))
        .expect("sent");
    assert!(bus.take(allowed).is_empty(), "it waits for the start");
    assert_eq!(bus.broker.activations_asked(), [STARTED]);
    let service = bus.join(1002);
    bus.send(service, bus_call("RequestName", request(STARTED, 0)))
        .expect("sent");
    let arrived: Vec<(String, Option<std::num::NonZeroU32>)> = bus
        .take(service)
        .iter()
        .filter(|message| message.kind() == Kind::MethodCall)
        .map(|message| (member(message), message.serial()))
        .collect();
    assert_eq!(
        arrived,
        [("Open".to_owned(), Some(serial))],
        "the allowed call alone"
    );
}

/// Verifies: REQ-PERM-281. Technique: partition, the two kinds of reply sent to an activatable name nobody owns. Oracle: decision 0228's reply rules (every reply no call waits for dropped), with `dbus-broker`'s `driver_dispatch_internal` (src/bus/driver.c), which hands a return or an error to `peer_queue_reply` alone and never to an activation, and `dbus-daemon`'s `bus_context_check_security_policy` (bus/bus.c), which judges it before any start as a reply not requested.
/// A return or an error sent to an activatable name nobody owns starts
/// nothing and goes to nobody, unanswered: no call waits for a reply to a
/// name nobody owns, nor does its owner get it once one comes.
#[test]
fn a_reply_to_an_activatable_name_nobody_owns_starts_nothing() {
    let mut bus = starting("<busconfig></busconfig>\n");
    let asker = bus.join(1000);
    let replier = bus.join(1001);
    bus.send(asker, call_to(&replier.unique_name(), "Ask", Vec::new()))
        .expect("sent");
    let call = bus.take(replier).pop().expect("the call");
    let returned = Message::method_return(&call)
        .and_then(|reply| reply.with_destination(STARTED))
        .expect("a return");
    let failed = Message::error(&call, FAILED, "it failed")
        .and_then(|reply| reply.with_destination(STARTED))
        .expect("an error");
    bus.send(replier, returned).expect("sent");
    bus.send(replier, failed).expect("sent");
    assert_eq!(
        bus.broker.activations_asked(),
        Vec::<String>::new(),
        "a reply starts nothing"
    );
    assert!(
        bus.take(replier).is_empty(),
        "a reply is answered by nothing"
    );
    assert!(bus.take(asker).is_empty(), "nor is it the caller's");
    // Started by a call, the name's owner gets the call alone.
    bus.send(asker, call_to(STARTED, "Open", Vec::new()))
        .expect("sent");
    assert_eq!(bus.broker.activations_asked(), [STARTED]);
    let service = bus.join(1002);
    bus.send(service, bus_call("RequestName", request(STARTED, 0)))
        .expect("sent");
    let arrived: Vec<(Kind, String)> = bus
        .take(service)
        .iter()
        .filter(|message| message.sender().map(ToString::to_string).as_deref() != Some(BUS.word()))
        .map(|message| (message.kind(), member(message)))
        .collect();
    assert_eq!(arrived, [(Kind::MethodCall, "Open".to_owned())]);
}

/// One rule of a generated file: `send` or `receive`, over the names,
/// interfaces, members and kinds the generated messages carry, written as
/// a package writes one.
fn rule() -> impl Strategy<Value = String> {
    (
        any::<bool>(),
        any::<bool>(),
        select(vec!["", "a.b", "x.y", "*"]),
        select(vec!["", I.word(), J.word()]),
        select(vec!["", "M", "N"]),
        select(vec!["", "method_call", "signal"]),
    )
        .prop_map(|(allows, sends, party, interface, member, kind)| {
            let (prefix, party_attribute) = if sends {
                ("send", "destination")
            } else {
                ("receive", "sender")
            };
            let mut attributes = Vec::new();
            if !party.is_empty() {
                attributes.push(format!("{prefix}_{party_attribute}=\"{party}\""));
            }
            // A member is written beside an interface, as dbus-daemon
            // takes it.
            match (interface, member) {
                ("", "") => {}
                ("", member) => attributes.push(format!(
                    "{prefix}_interface=\"*\" {prefix}_member=\"{member}\""
                )),
                (interface, "") => attributes.push(format!("{prefix}_interface=\"{interface}\"")),
                (interface, member) => attributes.push(format!(
                    "{prefix}_interface=\"{interface}\" {prefix}_member=\"{member}\""
                )),
            }
            if !kind.is_empty() || attributes.is_empty() {
                let kind = if kind.is_empty() { "*" } else { kind };
                attributes.push(format!("{prefix}_type=\"{kind}\""));
            }
            let verdict = if allows { "allow" } else { "deny" };
            format!("<{verdict} {}/>", attributes.join(" "))
        })
}

/// A file of the system bus: the two services' names given to their
/// users, then generated rules for the default context, a group and the
/// three users.
fn policy_file() -> impl Strategy<Value = String> {
    prop::collection::vec(
        (
            select(vec![
                "context=\"default\"",
                "group=\"50\"",
                "user=\"1000\"",
                "user=\"1001\"",
                "user=\"1002\"",
            ]),
            prop::collection::vec(rule(), 1..4),
        ),
        0..6,
    )
    .prop_map(|policies| {
        let mut text = String::from(
            "<busconfig>\n<policy user=\"1000\"><allow own=\"a.b\"/></policy>\n\
             <policy user=\"1001\"><allow own=\"x.y\"/></policy>\n",
        );
        for (holder, rules) in policies {
            writeln!(text, "<policy {holder}>{}</policy>", rules.concat()).expect("written");
        }
        text.push_str("</busconfig>\n");
        text
    })
}

/// A generated message: its sender (a party's index), where it goes (`0`
/// to all, `1` to `a.b`, `2` to `x.y`, `3 + i` to party `i`'s unique
/// name), whether it is a call, its interface and its member.
type Sent = (usize, usize, bool, Option<ReverseDomainName>, &'static str);

/// Any [`Sent`].
fn sent() -> impl Strategy<Value = Sent> {
    (
        0_usize..3,
        0_usize..6,
        any::<bool>(),
        prop::option::of(select(vec![I, J])),
        select(vec!["M", "N"]),
    )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PERM-274. Technique: property, any generated system bus policy and messages, the bus driven against the policy's own decisions. Oracle: the policy's decisions (`Policy::send`, `Policy::receive`), each by the rule dbus-daemon(1) says decides.
    /// On a system bus nothing is delivered that the policy does not allow
    /// its sender to send and its recipient to receive -- by a well-known
    /// name, by a unique name, or to all whose match rule asks for it --
    /// and everything the policy allows is.
    #[test]
    fn nothing_is_delivered_that_the_policy_does_not_allow(
        text in policy_file(),
        messages in prop::collection::vec(sent(), 1..12),
    ) {
        let compiled = compile_text(Policy::of(Scope::System), FILE, &text, &Accounts::default())
            .expect("compiled");
        let policy = compiled.policy.clone();
        let mut bus = Driven::new(compiled.policy, Limits::default());
        let mut peers = Vec::new();
        for (uid, gids) in [(1000, Groups::of([1000, 50])), (1001, Groups::of([1001])), (1002, Groups::of([1002]))] {
            let peer = bus.open_as(Credentials { uid, gids, pid: Some(4000 + uid), pidfd: None });
            // Its `Hello` said: what it is told back is the policy's to
            // let through (a file may deny the bus's own `NameAcquired`).
            bus.send(peer, bus_call("Hello", Vec::new())).expect("Hello");
            bus.take(peer);
            peers.push(peer);
        }
        // The names and rules each party is let take: a file may deny
        // even a call to the bus.
        let mut held: [Vec<&str>; 3] = [Vec::new(), Vec::new(), Vec::new()];
        for (index, name) in [(0, "a.b"), (1, "x.y")] {
            let answer = bus.ask(peers[index], "RequestName", request(name, 0));
            if answer.kind() == Kind::MethodReturn {
                prop_assert_eq!(number(&answer), 1);
                held[index].push(name);
            }
        }
        let mut watching = [false; 3];
        for (index, peer) in peers.iter().enumerate() {
            watching[index] =
                bus.ask(*peer, "AddMatch", vec!["type='signal'".into()]).kind() == Kind::MethodReturn;
            bus.take(*peer);
        }
        let gids = [Groups::of([1000, 50]), Groups::of([1001]), Groups::of([1002])];
        let principal = |index: usize| Principal { uid: 1000 + u32::try_from(index).expect("a party"), groups: &gids[index] };
        for (tag, (from, to, call, interface, member)) in messages.into_iter().enumerate() {
            let tag = u32::try_from(tag).expect("a few");
            let recipients: Vec<usize> = match to {
                0 if !call => (0..3).filter(|party| watching[*party]).collect(),
                0 => continue,
                1 if held[0].is_empty() => Vec::new(),
                1 => vec![0],
                2 if held[1].is_empty() => Vec::new(),
                2 => vec![1],
                party => vec![party - 3],
            };
            let destination = match to {
                0 => None,
                1 => Some("a.b".to_owned()),
                2 => Some("x.y".to_owned()),
                party => Some(peers[party - 3].unique_name()),
            };
            // Made twice, as a message is sent once: one to send, one the
            // policy is asked of.
            let made = || {
                let mut message = if call {
                    Message::method_call("/a", member).expect("a call")
                } else {
                    Message::signal("/a", interface.unwrap_or(I), member).expect("a signal")
                };
                if call && let Some(interface) = interface {
                    message = message.with_interface(interface).expect("an interface");
                }
                if let Some(destination) = &destination {
                    message = message.with_destination(destination).expect("a destination");
                }
                message.with_body(vec![Value::Uint32(tag)]).expect("a body")
            };
            let message = made();
            bus.send(peers[from], made()).expect("sent");
            for recipient in 0..3 {
                let arrived = bus.take(peers[recipient]).iter().any(|got| {
                    matches!(got.kind(), Kind::MethodCall | Kind::Signal)
                        && got.body().ok().and_then(|body| body.first().and_then(Value::uint32)) == Some(tag)
                });
                let allowed = recipients.contains(&recipient)
                    && policy.send(principal(from), &message, &held[recipient]).allows()
                    && policy.receive(principal(recipient), &message, &held[from]).allows();
                prop_assert_eq!(
                    arrived,
                    allowed,
                    "message {} from {} to {:?}, at {}, under\n{}",
                    tag, from, destination, recipient, text
                );
            }
        }
    }
}
