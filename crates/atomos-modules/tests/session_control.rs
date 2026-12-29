// SPDX-License-Identifier: Apache-2.0

//! What the system bus lets reach logind's control of a session (decision
//! 0365, amended 2026-12-28; roadmap M22.109): the policy file the `bus`
//! module writes into every image, read after logind's own by both readers
//! of a system bus's policy -- Debian's `dbus-daemon`, which the images run
//! today, and atomos's broker, which replaces it (07-busimages1) and
//! compiles the same file -- each with a logind of the test's own that
//! answers every call it is sent.
//!
//! The partition: the session's object a call names (the caller's own,
//! `self`; another session's, by its path; `auto`), logind addressed by
//! its well-known name and by its unique one, the method's interface named
//! or not, and logind's methods of a session's control. The oracle:
//! REQ-LOGIN-170 -- `TakeControl` reaches logind on the caller's own
//! session alone -- over systemd 257's own policy file, which lets
//! everybody send each of these methods.

mod common;

use atomos_config::expectations::bus::SESSION_CONTROL_POLICY;
use atomos_dbus::connection::{Connection, Error};
use atomos_dbus::message::{Kind, Message};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_peer::session::OWN_SESSION;
use atomos_testkit::dbus_daemon::DbusDaemon;
use atomos_testkit::timeout::Timeout;

use common::sandboxes::Recording;

/// How long a call's answer is waited for.
const PATIENCE: std::time::Duration = Timeout::Answer.duration();

/// logind's name on the system bus.
const LOGIND_NAME: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.login1");

/// [`LOGIND_NAME`]'s text.
const LOGIND: &str = LOGIND_NAME.word();

/// The interface of logind's sessions.
const SESSION: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.login1.Session");

/// The bus's refusal by its policy.
const ACCESS_DENIED: &str = "org.freedesktop.DBus.Error.AccessDenied";

/// What systemd 257's `org.freedesktop.login1.conf` says of the methods of
/// a session's control, in its default context -- everybody may send each
/// -- by the method and the line of its file: as every example image's
/// compiled policy holds them, which
/// [`systemd_s_rules_of_a_session_s_control_are_the_ones_every_image_compiles`]
/// asks of `tests/golden/bus-policy/`, the copies `bus_policies` holds each
/// image's compiled policy to.
const LOGIND_S_RULES: [(&str, u32); 4] = [
    ("TakeControl", 329),
    ("ReleaseControl", 333),
    ("SetType", 337),
    ("TakeDevice", 345),
];

/// The file logind's own policy is read from on every image.
const LOGIND_S_FILE: &str = "/usr/share/dbus-1/system.d/org.freedesktop.login1.conf";

/// [`LOGIND_S_RULES`]' rules, each as written: an `allow` of the method.
fn logind_s_rule(member: &str) -> String {
    format!(
        "<allow send_destination=\"{LOGIND}\" send_interface=\"{}\" send_member=\"{member}\"/>",
        SESSION.word()
    )
}

/// [`LOGIND_S_RULES`] as logind's file says them: its default context.
fn logind_s_own() -> String {
    let rules: String = LOGIND_S_RULES
        .iter()
        .map(|(member, _)| logind_s_rule(member))
        .collect();
    format!("<policy context=\"default\">{rules}</policy>")
}

/// Another session's object, by its path: session `c1`'s, the first a
/// service's PAM session is given.
const ANOTHER_SESSION: &str = "/org/freedesktop/login1/session/_63_31";

/// The person's graphical session to a caller in none.
const AUTO: &str = "/org/freedesktop/login1/session/auto";

/// The session-control policy file as the `bus` module writes it into an
/// image: built, and read back.
fn written_control_policy() -> String {
    let image = common::build("", &Recording::default());
    String::from_utf8(
        image
            .read(SESSION_CONTROL_POLICY)
            .unwrap_or_else(|| panic!("{SESSION_CONTROL_POLICY} is not there"))
            .to_vec(),
    )
    .expect("text")
}

/// What `text`, a policy file, holds within its `<busconfig>`.
fn busconfig_inside(text: &str) -> &str {
    text.split_once("<busconfig>")
        .and_then(|(_, rest)| rest.rsplit_once("</busconfig>"))
        .map_or_else(|| panic!("no <busconfig> in {text}"), |(inside, _)| inside)
}

/// logind, the test's own, on a thread: owns logind's name on the bus
/// `connection` is connected to, and answers every call it is sent, until
/// the bus ends. Its unique name.
fn logind(mut connection: Connection) -> String {
    // `DO_NOT_QUEUE`, 4: the name its primary owner's, 1, or the test fails.
    assert_eq!(
        connection
            .request_name(LOGIND_NAME, 4, PATIENCE)
            .expect("logind's name"),
        1
    );
    let unique = connection.unique_name().to_string();
    std::thread::spawn(move || {
        while let Ok(received) = connection.receive(PATIENCE) {
            if let Some(call) = received.filter(|message| message.kind() == Kind::MethodCall) {
                let answer = Message::method_return(&call).expect("an answer");
                connection.send(&answer, PATIENCE).expect("answered");
            }
        }
    });
    unique
}

/// Whether `member` of a session, called by `caller` on `path`, reaches
/// logind: `Ok`, or the name of the bus's refusal.
fn logind_reached(caller: &mut Connection, member: &str, path: &str) -> Result<(), String> {
    reaches_as(caller, (LOGIND, Some(SESSION)), member, path)
}

/// [`logind_reached`], the call addressed to `destination` and of `interface`,
/// where it names one.
fn reaches_as(
    caller: &mut Connection,
    (destination, interface): (&str, Option<ReverseDomainName>),
    member: &str,
    path: &str,
) -> Result<(), String> {
    let call = Message::method_call(path, member)
        .and_then(|call| call.with_destination(destination))
        .expect("a call");
    let call = match interface {
        Some(interface) => call.with_interface(interface).expect("a call"),
        None => call,
    };
    match caller.call(&call, PATIENCE) {
        Ok(_) => Ok(()),
        Err(Error::Refused { name, .. }) => Err(name),
        Err(other) => panic!("the call failed: {}", atomos_error::said(&other)),
    }
}

/// What a person's process, `person`, is let send of a session's control
/// on its bus, `bus` naming it, to logind, whose unique name is `unique`:
/// `TakeControl` on its own session alone -- by logind's name or its
/// unique one, and never without the method's interface -- and the other
/// methods, which logind answers the session's controller alone, wherever
/// logind is asked.
fn control_held_on(mut person: Connection, unique: &str, bus: &str) {
    for destination in [LOGIND, unique] {
        assert_eq!(
            reaches_as(
                &mut person,
                (destination, Some(SESSION)),
                "TakeControl",
                OWN_SESSION
            ),
            Ok(()),
            "{bus}: TakeControl of {destination}"
        );
        for path in [ANOTHER_SESSION, AUTO] {
            assert_eq!(
                reaches_as(
                    &mut person,
                    (destination, Some(SESSION)),
                    "TakeControl",
                    path
                ),
                Err(ACCESS_DENIED.to_owned()),
                "{bus}: TakeControl of {destination} on {path}"
            );
        }
        // A call names no interface where the method's name is enough;
        // logind's own file lets none through without it.
        for path in [OWN_SESSION, ANOTHER_SESSION] {
            assert_eq!(
                reaches_as(&mut person, (destination, None), "TakeControl", path),
                Err(ACCESS_DENIED.to_owned()),
                "{bus}: TakeControl of {destination} on {path}, of no interface"
            );
        }
    }
    for member in ["ReleaseControl", "SetType", "TakeDevice"] {
        assert_eq!(
            logind_reached(&mut person, member, ANOTHER_SESSION),
            Ok(()),
            "{bus}: {member}"
        );
    }
}

/// Verifies: REQ-LOGIN-170. Technique: partition. Oracle: specification.
#[test]
fn a_session_s_control_reaches_logind_on_the_caller_s_own_session_alone_on_dbus_daemon() {
    let written = written_control_policy();
    let own = atomos_testkit::peers::own_uid();
    let policy = format!(
        "<busconfig><policy user=\"{own}\"><allow own=\"{LOGIND}\"/></policy>{}{}</busconfig>",
        logind_s_own(),
        busconfig_inside(&written)
    );
    let bus = DbusDaemon::system("session-control", Some(&policy));
    let unique = logind(bus.connect());
    control_held_on(bus.connect(), &unique, "dbus-daemon");
}

/// Verifies: REQ-LOGIN-170. Technique: partition. Oracle: specification.
#[test]
fn a_session_s_control_reaches_logind_on_the_caller_s_own_session_alone_on_the_broker() {
    let written = written_control_policy();
    let bus = atomos_testkit::bus::Bus::configured(
        "session-control",
        atomos_testkit::bus::Configuration::system()
            .owning(LOGIND)
            .policy(&format!("<busconfig>{}</busconfig>", logind_s_own()))
            .policy(&written),
    );
    let unique = logind(bus.connect());
    control_held_on(bus.connect(), &unique, "the broker");
}

/// Verifies: REQ-LOGIN-170. Technique: equivalence of the excerpt to the
/// images' compiled policy. Oracle: the approved copies of every example
/// image's compiled policy, `tests/golden/bus-policy/`.
#[test]
fn systemd_s_rules_of_a_session_s_control_are_the_ones_every_image_compiles() {
    // The two tests above run logind's own rules as [`LOGIND_S_RULES`]
    // copies them; every image's compiled system bus holds each at its
    // line, and no rule of `TakeControl` but it and the module's two -- so
    // that a systemd whose file says otherwise fails here once its images'
    // copies are approved again, and the breaker, each image's policy with
    // the module's file left out, is `bus_policies`'.
    let directory =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/golden/bus-policy");
    let mut images = 0;
    for file in std::fs::read_dir(&directory).expect("the images' policies") {
        let path = file.expect("an entry").path();
        let compiled = std::fs::read_to_string(&path).expect("an image's policy");
        for (member, line) in LOGIND_S_RULES {
            let rule = format!(
                "  {} <!-- {LOGIND_S_FILE}, line {line} -->",
                logind_s_rule(member)
            );
            assert!(
                compiled.lines().any(|held| held == rule),
                "{}: {rule}",
                path.display()
            );
        }
        let control: Vec<&str> = compiled
            .lines()
            .filter(|held| held.contains("send_member=\"TakeControl\""))
            .collect();
        assert_eq!(
            control.len(),
            3,
            "{}: the rules of TakeControl are logind's and the module's two: {control:?}",
            path.display()
        );
        assert!(
            control[1..]
                .iter()
                .all(|rule| rule.contains(&format!("<!-- {SESSION_CONTROL_POLICY}, line "))),
            "{}: the module's rules come after logind's: {control:?}",
            path.display()
        );
        images += 1;
    }
    assert!(images > 0, "no image's policy in {}", directory.display());
}
