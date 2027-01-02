// SPDX-License-Identifier: GPL-3.0-or-later

//! The daemon's interfaces as calls and what they send: the
//! specification's, GLib's and the shell's, each method answered, each
//! signal to whom it goes, every call that is not one answered with the
//! bus's error in the description's words, each object at its own path,
//! and the shell's interface answered to the shell alone.

mod common;

use std::num::NonZeroU32;

use atomos_dbus::message::{Flags, Kind, Message};
use atomos_dbus::served;
use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};
use atomos_journal::Recording;
use atomos_namespace::ReverseDomainName;
use atomos_notifications::caller::{Caller, Error};
use atomos_notifications::record;
use atomos_notifications::service::{self, Answer, CAPABILITIES, Objects, Unanswered, Unmade};
use atomos_notifications::store::Store;
use atomos_notifications_interface::freedesktop::{
    NAME as FREEDESKTOP, PATH as FREEDESKTOP_PATH, Urgency,
};
use atomos_notifications_interface::gtk::{NAME as GTK, PATH as GTK_PATH};
use atomos_notifications_interface::shell::{NAME as INTERFACE, PATH, SHELL};

use common::{TOKEN, carried};

/// `member` of `interface` at `path` with `body`, as the daemon receives it
/// from `sender`.
fn incoming(
    path: &str,
    interface: ReverseDomainName,
    member: &str,
    sender: &str,
    body: Vec<Value>,
) -> Message {
    let message = unsent(path, interface, member, sender, body);
    Message::read(&message.encode(NonZeroU32::MIN).expect("encoded")).expect("read back")
}

/// `member` of `interface` at `path` with `body`, from `sender`, as no bus
/// handed it: without a serial, so that no answer can be made of it.
fn unsent(
    path: &str,
    interface: ReverseDomainName,
    member: &str,
    sender: &str,
    body: Vec<Value>,
) -> Message {
    Message::method_call(path, member)
        .and_then(|message| message.with_interface(interface))
        .and_then(|message| message.with_sender(sender))
        .and_then(|message| message.with_body(body))
        .expect("a call")
}

/// The connection that owns the shell's name in these tests.
const SHELL_OWNER: &str = ":1.9";

/// `message` answered, its sender a process of the person's outside every
/// app's unit, as the tests' callers are unless one says otherwise.
fn answered(store: &mut Store, message: &Message) -> Answer {
    answered_as(store, message, Ok(Caller::Host))
}

/// The daemon's three objects, described.
fn objects() -> Objects {
    Objects::new().unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// `message` answered with the shell's name owned by `shell`, its sender
/// told as `caller`, or as nobody and why.
fn answered_by(
    store: &mut Store,
    message: &Message,
    shell: Option<&str>,
    caller: Result<Caller, Error>,
) -> Answer {
    service::answer(
        &objects(),
        store,
        message,
        shell,
        || caller,
        1_000,
        "0.1.0 (test)",
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// `message` answered, its sender told as `caller`, or as nobody and why.
fn answered_as(store: &mut Store, message: &Message, caller: Result<Caller, Error>) -> Answer {
    answered_by(store, message, Some(SHELL_OWNER), caller)
}

/// A message as a line: its kind, member or error, destination and body.
fn line(message: &Message) -> String {
    let what = message
        .member()
        .map(ToString::to_string)
        .or_else(|| message.error_name().map(ToString::to_string))
        .unwrap_or_default();
    let to = message.destination().map_or_default(ToString::to_string);
    format!(
        "{} {what} >{to} {:?}",
        message.kind().word(),
        message.body().expect("a body")
    )
}

fn lines(answer: &Answer) -> Vec<String> {
    answer.messages.iter().map(line).collect()
}

fn strings(items: &[&str]) -> Value {
    Array::new(
        Type::String,
        items.iter().map(|item| Value::from(*item)).collect(),
    )
    .expect("strings")
    .into()
}

fn dictionary(entries: Vec<(&str, Value)>) -> Value {
    Array::dictionary(
        Type::String,
        Type::Variant,
        entries
            .into_iter()
            .map(|(key, value)| (Value::from(key), Value::Variant(Box::new(value))))
            .collect(),
    )
    .expect("a dictionary")
    .into()
}

fn notify_call(
    sender: &str,
    replaces: u32,
    actions: &[&str],
    hints: Vec<(&str, Value)>,
) -> Message {
    incoming(
        FREEDESKTOP_PATH,
        FREEDESKTOP,
        "Notify",
        sender,
        notify_arguments(replaces, actions, hints),
    )
}

/// The arguments of a `Notify` of the mail application's.
fn notify_arguments(replaces: u32, actions: &[&str], hints: Vec<(&str, Value)>) -> Vec<Value> {
    vec![
        "Mail".into(),
        replaces.into(),
        "".into(),
        "New mail".into(),
        "<b>From</b> <a href='x'>Ada</a>".into(),
        strings(actions),
        dictionary(hints),
        Value::Int32(-1),
    ]
}

#[test]
fn the_server_says_what_it_is_and_what_it_can_show() {
    let mut store = Store::default();
    let information = answered(
        &mut store,
        &incoming(
            FREEDESKTOP_PATH,
            FREEDESKTOP,
            "GetServerInformation",
            ":1.5",
            Vec::new(),
        ),
    );
    assert_eq!(
        lines(&information),
        [
            r#"method_return  >:1.5 [String("atomos"), String("atomos"), String("0.1.0 (test)"), String("1.2")]"#
        ]
    );
    assert!(!information.changed);
    let capabilities = answered(
        &mut store,
        &incoming(
            FREEDESKTOP_PATH,
            FREEDESKTOP,
            "GetCapabilities",
            ":1.5",
            Vec::new(),
        ),
    );
    let body = capabilities.messages[0].body().expect("a body");
    let words: Vec<&str> = body[0]
        .array()
        .expect("an array")
        .items()
        .iter()
        .filter_map(Value::string)
        .collect();
    assert_eq!(words, CAPABILITIES);
}

#[test]
fn a_notification_is_numbered_shown_and_closed_to_its_sender_alone() {
    let mut store = Store::default();
    let first = answered(
        &mut store,
        &notify_call(
            ":1.5",
            0,
            &["default", "Open", "reply", "Reply"],
            vec![
                ("urgency", Value::Byte(2)),
                ("desktop-entry", "org.example.Mail.desktop".into()),
                ("image-path", "mail-unread".into()),
                ("resident", true.into()),
            ],
        ),
    );
    assert!(first.changed);
    let said = lines(&first);
    assert_eq!(said[0], "method_return  >:1.5 [Uint32(1)]");
    assert!(said[1].starts_with("signal Added >:1.9 [Struct([Uint32(1), String(\"org.example.Mail\"), String(\"Mail\"), String(\"New mail\"), String(\"<b>From</b> Ada\"), String(\"mail-unread\"), Byte(2), Int64(1000), Boolean(true), "), "{}", said[1]);
    assert!(said[1].ends_with("Boolean(true)]"), "{}", said[1]);
    assert_eq!(
        said[2],
        "signal StateChanged >:1.9 [Boolean(false), Uint32(1)]"
    );
    let kept = store.get(1).expect("kept");
    assert_eq!(
        (kept.urgency, kept.resident, kept.default_action.as_deref()),
        (Urgency::Critical, true, Some("default"))
    );
    assert_eq!(kept.actions, [("reply".to_owned(), "Reply".to_owned())]);
    // Replaced by the same application: the same number; by another, a
    // new one.
    let again = answered(
        &mut store,
        &notify_call(
            ":1.5",
            1,
            &[],
            vec![("desktop-entry", "org.example.Mail".into())],
        ),
    );
    assert_eq!(lines(&again)[0], "method_return  >:1.5 [Uint32(1)]");
    let other = answered(&mut store, &notify_call(":1.5", 1, &[], Vec::new()));
    assert_eq!(lines(&other)[0], "method_return  >:1.5 [Uint32(2)]");
    // Another sender cannot close it; its own can, and hears why alone.
    let stranger = answered(
        &mut store,
        &incoming(
            FREEDESKTOP_PATH,
            FREEDESKTOP,
            "CloseNotification",
            ":1.6",
            vec![1_u32.into()],
        ),
    );
    assert_eq!(lines(&stranger), ["method_return  >:1.6 []"]);
    assert!(!stranger.changed);
    let own = answered(
        &mut store,
        &incoming(
            FREEDESKTOP_PATH,
            FREEDESKTOP,
            "CloseNotification",
            ":1.5",
            vec![1_u32.into()],
        ),
    );
    assert_eq!(
        lines(&own),
        [
            "method_return  >:1.5 []",
            "signal NotificationClosed >:1.5 [Uint32(1), Uint32(3)]",
            "signal Removed >:1.9 [Uint32(1)]",
            "signal StateChanged >:1.9 [Boolean(false), Uint32(1)]",
        ]
    );
}

/// `member` of the shell's interface, called by the shell at `:1.9`.
fn shell(store: &mut Store, member: &str, body: Vec<Value>) -> Answer {
    answered(store, &incoming(PATH, INTERFACE, member, ":1.9", body))
}

/// A notification of the clock application's, by GLib's interface, named
/// `alarm`, with `fields` after its title and body.
fn added(store: &mut Store, title: &str, fields: Vec<(&str, Value)>) -> Answer {
    let mut all = vec![("title", Value::from(title)), ("body", "Wake up".into())];
    all.extend(fields);
    answered(
        store,
        &incoming(
            GTK_PATH,
            GTK,
            "AddNotification",
            ":1.7",
            vec![
                "de.ts13.atomos.Clocks".into(),
                "alarm".into(),
                dictionary(all),
            ],
        ),
    )
}

/// GLib's buttons: each a label, an action and maybe a target.
fn buttons(each: Vec<(&str, Option<&str>, Option<Value>)>) -> Value {
    let dictionaries = each
        .into_iter()
        .map(|(label, action, target)| {
            let mut entries = vec![("label", Value::from(label))];
            entries.extend(action.map(|action| ("action", Value::from(action))));
            entries.extend(target.map(|target| ("target", target)));
            dictionary(entries)
        })
        .collect();
    let element = Type::Array(Box::new(Type::DictEntry(
        Box::new(Type::String),
        Box::new(Type::Variant),
    )));
    Array::new(element, dictionaries).expect("buttons").into()
}

/// An icon as `GIcon` serializes it: its kind and its value.
fn icon(kind: &str, value: Value) -> Value {
    Value::Struct(vec![kind.into(), Value::Variant(Box::new(value))])
}

#[test]
fn the_shell_lists_and_hears_the_count_of_the_unread() {
    let mut store = Store::default();
    let urgency = vec![("urgency", "not a byte".into())];
    let _ = answered(&mut store, &notify_call(":1.5", 0, &[], urgency));
    let _ = answered(&mut store, &notify_call(":1.5", 0, &[], Vec::new()));
    let listed = shell(&mut store, "List", Vec::new());
    let body = listed.messages[0].body().expect("a body");
    assert_eq!(body[0].array().expect("an array").items().len(), 2);
    // An urgency that is no byte is the normal one.
    assert_eq!(store.get(1).expect("kept").urgency, Urgency::Normal);
    let state = shell(&mut store, "State", Vec::new());
    assert_eq!(
        lines(&state),
        ["method_return  >:1.9 [Boolean(false), Uint32(2)]"]
    );
    let quiet = shell(&mut store, "SetDoNotDisturb", vec![true.into()]);
    assert_eq!(
        lines(&quiet)[1],
        "signal StateChanged >:1.9 [Boolean(true), Uint32(2)]"
    );
    let read = shell(&mut store, "MarkRead", Vec::new());
    assert_eq!(
        lines(&read)[1],
        "signal StateChanged >:1.9 [Boolean(true), Uint32(0)]"
    );
}

#[test]
fn what_the_shell_does_with_one_is_told_to_its_sender() {
    let mut store = Store::default();
    let actions = &["default", "Open", "reply", "Reply"];
    let _ = answered(&mut store, &notify_call(":1.5", 0, actions, Vec::new()));
    let _ = answered(&mut store, &notify_call(":1.5", 0, &[], Vec::new()));
    let invoked = shell(
        &mut store,
        "Invoke",
        vec![1_u32.into(), "reply".into(), "".into()],
    );
    assert_eq!(
        lines(&invoked)[1..3],
        [
            "signal ActionInvoked >:1.5 [Uint32(1), String(\"reply\")]".to_owned(),
            "signal NotificationClosed >:1.5 [Uint32(1), Uint32(2)]".to_owned(),
        ]
    );
    // Its default action, where it has none: no signal but its closing.
    let opened = shell(
        &mut store,
        "Invoke",
        vec![2_u32.into(), "".into(), "".into()],
    );
    assert_eq!(
        lines(&opened)[1],
        "signal NotificationClosed >:1.5 [Uint32(2), Uint32(2)]"
    );
    // An action it does not have: no signal but its closing.
    let _ = answered(&mut store, &notify_call(":1.5", 0, &[], Vec::new()));
    let unknown = shell(
        &mut store,
        "Invoke",
        vec![3_u32.into(), "forward".into(), "".into()],
    );
    assert_eq!(
        lines(&unknown)[1],
        "signal NotificationClosed >:1.5 [Uint32(3), Uint32(2)]"
    );
    let gone = shell(
        &mut store,
        "Invoke",
        vec![2_u32.into(), "".into(), "".into()],
    );
    assert_eq!(lines(&gone), ["method_return  >:1.9 []"]);
    let transient = vec![("transient", true.into())];
    let _ = answered(&mut store, &notify_call(":1.5", 0, &[], transient));
    let banner = shell(&mut store, "BannerDone", vec![4_u32.into()]);
    assert_eq!(
        lines(&banner)[1],
        "signal NotificationClosed >:1.5 [Uint32(4), Uint32(1)]"
    );
    let _ = answered(&mut store, &notify_call(":1.5", 0, &[], Vec::new()));
    let dismissed = shell(&mut store, "Dismiss", vec![5_u32.into()]);
    assert_eq!(
        lines(&dismissed)[1],
        "signal NotificationClosed >:1.5 [Uint32(5), Uint32(2)]"
    );
}

#[test]
fn the_token_of_the_person_s_act_goes_to_the_sender_alone_right_before_the_action() {
    let mut store = Store::default();
    let actions = &["default", "Open", "reply", "Reply"];
    let _ = answered(&mut store, &notify_call(":1.5", 0, actions, Vec::new()));
    let _ = answered(&mut store, &notify_call(":1.5", 0, actions, Vec::new()));
    let invoked = shell(
        &mut store,
        "Invoke",
        vec![1_u32.into(), "reply".into(), TOKEN.into()],
    );
    assert_eq!(
        lines(&invoked)[..4],
        [
            "method_return  >:1.9 []".to_owned(),
            format!("signal ActivationToken >:1.5 [Uint32(1), String(\"{TOKEN}\")]"),
            "signal ActionInvoked >:1.5 [Uint32(1), String(\"reply\")]".to_owned(),
            "signal NotificationClosed >:1.5 [Uint32(1), Uint32(2)]".to_owned(),
        ]
    );
    // The default action, named by the specification's own key.
    let opened = shell(
        &mut store,
        "Invoke",
        vec![2_u32.into(), "".into(), TOKEN.into()],
    );
    assert_eq!(
        lines(&opened)[1..3],
        [
            format!("signal ActivationToken >:1.5 [Uint32(2), String(\"{TOKEN}\")]"),
            "signal ActionInvoked >:1.5 [Uint32(2), String(\"default\")]".to_owned(),
        ]
    );
}

#[test]
fn the_token_s_signal_is_the_specification_s() {
    let mut store = Store::default();
    let _ = answered(
        &mut store,
        &notify_call(":1.5", 0, &["reply", "Reply"], Vec::new()),
    );
    let invoked = shell(
        &mut store,
        "Invoke",
        vec![1_u32.into(), "reply".into(), TOKEN.into()],
    );
    // Desktop Notifications 1.2: `org.freedesktop.Notifications.
    // ActivationToken (UINT32 id, STRING activation_token)`, on the
    // specification's object.
    let signal = carried(&invoked.messages[1]);
    assert_eq!(signal.kind(), Kind::Signal);
    assert_eq!(
        signal.path().map(ToString::to_string).as_deref(),
        Some(FREEDESKTOP_PATH)
    );
    assert_eq!(
        signal.interface().map(ToString::to_string).as_deref(),
        Some(FREEDESKTOP.word())
    );
    assert_eq!(
        signal.member().map(ToString::to_string).as_deref(),
        Some("ActivationToken")
    );
    assert_eq!(signal.signature().to_string(), "us");
    assert_eq!(
        signal.destination().map(ToString::to_string).as_deref(),
        Some(":1.5")
    );
    assert_eq!(
        signal.body().expect("a body"),
        [Value::Uint32(1), Value::from(TOKEN)]
    );
}

#[test]
fn an_action_without_a_token_or_what_is_no_action_sends_no_token() {
    let mut store = Store::default();
    let actions = &["default", "Open", "reply", "Reply"];
    let _ = answered(&mut store, &notify_call(":1.5", 0, actions, Vec::new()));
    // The shell had no token: the action alone.
    let untokened = shell(
        &mut store,
        "Invoke",
        vec![1_u32.into(), "reply".into(), "".into()],
    );
    assert_eq!(
        lines(&untokened)[..3],
        [
            "method_return  >:1.9 []",
            "signal ActionInvoked >:1.5 [Uint32(1), String(\"reply\")]",
            "signal NotificationClosed >:1.5 [Uint32(1), Uint32(2)]",
        ]
    );
    // Opened without a default action, and an action it does not have:
    // no action is invoked, and the token goes nowhere.
    let _ = answered(&mut store, &notify_call(":1.5", 0, &[], Vec::new()));
    let opened = shell(
        &mut store,
        "Invoke",
        vec![2_u32.into(), "".into(), TOKEN.into()],
    );
    assert_eq!(
        lines(&opened)[..2],
        [
            "method_return  >:1.9 []",
            "signal NotificationClosed >:1.5 [Uint32(2), Uint32(2)]",
        ]
    );
    let _ = answered(&mut store, &notify_call(":1.5", 0, &[], Vec::new()));
    let unknown = shell(
        &mut store,
        "Invoke",
        vec![3_u32.into(), "forward".into(), TOKEN.into()],
    );
    assert_eq!(
        lines(&unknown)[..2],
        [
            "method_return  >:1.9 []",
            "signal NotificationClosed >:1.5 [Uint32(3), Uint32(2)]",
        ]
    );
}

#[test]
fn a_gtk_notification_s_application_is_handed_the_token_in_its_platform_data() {
    let mut store = Store::default();
    let snooze = buttons(vec![("Snooze", Some("app.snooze"), Some("10".into()))]);
    let _ = added(&mut store, "Alarm", vec![("buttons", snooze)]);
    let action = shell(
        &mut store,
        "Invoke",
        vec![1_u32.into(), "app.snooze::10".into(), TOKEN.into()],
    );
    // Under the specification's key and the startup identifier's, as GIO
    // writes both (decision 0238).
    let platform_data = dictionary(vec![
        ("activation-token", TOKEN.into()),
        ("desktop-startup-id", TOKEN.into()),
    ]);
    let activated = carried(&action.messages[1]);
    assert_eq!(
        activated.member().map(ToString::to_string).as_deref(),
        Some("ActivateAction")
    );
    assert_eq!(activated.body().expect("a body")[2], platform_data);
    // Opened without a default action: the application itself, with the
    // same.
    let _ = added(&mut store, "Nothing", Vec::new());
    let opened = shell(
        &mut store,
        "Invoke",
        vec![2_u32.into(), "".into(), TOKEN.into()],
    );
    let activated = carried(&opened.messages[1]);
    assert_eq!(
        activated.member().map(ToString::to_string).as_deref(),
        Some("Activate")
    );
    assert_eq!(activated.body().expect("a body"), [platform_data]);
}

proptest::proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Whatever token the shell hands and whichever of its actions the
    /// person invokes, the sender is told exactly the token, then the
    /// action, and no other connection is told anything of the
    /// specification's.
    #[test]
    fn the_sender_hears_the_token_unchanged_then_the_action(
        token in "[^\\x00]{1,64}",
        which in 0_usize..3,
    ) {
        let mut store = Store::default();
        let actions = &["default", "Open", "reply", "Reply", "archive", "Archive"];
        let _ = answered(&mut store, &notify_call(":1.5", 0, actions, Vec::new()));
        let action = ["", "reply", "archive"][which];
        let invoked = shell(
            &mut store,
            "Invoke",
            vec![1_u32.into(), action.into(), token.as_str().into()],
        );
        // The specification's signals: each its member, to whom, and what.
        let told: Vec<(String, String, Vec<Value>)> = invoked
            .messages
            .iter()
            .map(carried)
            .filter(|message| {
                message
                    .interface()
                    .is_some_and(|interface| *interface == FREEDESKTOP)
            })
            .map(|message| {
                (
                    message.member().map_or_default(ToString::to_string),
                    message.destination().map_or_default(ToString::to_string),
                    message.body().expect("a body").to_vec(),
                )
            })
            .collect();
        let key = if action.is_empty() { "default" } else { action };
        let sender = ":1.5".to_owned();
        proptest::prop_assert_eq!(
            &told[..2],
            [
                (
                    "ActivationToken".to_owned(),
                    sender.clone(),
                    vec![Value::Uint32(1), Value::from(token.as_str())]
                ),
                (
                    "ActionInvoked".to_owned(),
                    sender.clone(),
                    vec![Value::Uint32(1), Value::from(key)]
                ),
            ]
        );
        // The rest, its closing, to the sender alone too.
        proptest::prop_assert!(told.iter().all(|(_, to, _)| *to == sender));
    }
}

#[test]
fn a_gtk_notification_keeps_its_icon_priority_and_actions() {
    let mut store = Store::default();
    let first = added(
        &mut store,
        "Alarm",
        vec![
            (
                "icon",
                icon("themed", strings(&["alarm-symbolic", "alarm"])),
            ),
            ("priority", "urgent".into()),
            ("default-action", "app.show-alarm".into()),
            ("default-action-target", "morning".into()),
            (
                "buttons",
                buttons(vec![
                    ("Snooze", Some("app.snooze"), Some("10".into())),
                    ("Stop", Some("app.stop"), Some(7_u32.into())),
                    ("No action", None, None),
                ]),
            ),
        ],
    );
    assert_eq!(lines(&first)[0], "method_return  >:1.7 []");
    let kept = store.get(1).expect("kept");
    assert_eq!(kept.icon, "alarm-symbolic");
    assert_eq!(kept.urgency, Urgency::Critical);
    assert_eq!(
        kept.default_action.as_deref(),
        Some("app.show-alarm::morning")
    );
    // A target that is no string is not kept: the action alone.
    assert_eq!(
        kept.actions,
        [
            ("app.snooze::10".to_owned(), "Snooze".to_owned()),
            ("app.stop".to_owned(), "Stop".to_owned())
        ]
    );
}

#[test]
fn the_same_name_of_the_same_application_replaces_one_under_its_number() {
    let mut store = Store::default();
    for (fields, expected) in [
        (
            vec![
                ("icon", icon("file", "/x.png".into())),
                ("priority", "low".into()),
            ],
            ("/x.png", Urgency::Low),
        ),
        (
            vec![("icon", icon("bytes", "x".into()))],
            ("", Urgency::Normal),
        ),
        (vec![("icon", "folder".into())], ("folder", Urgency::Normal)),
    ] {
        let _ = added(&mut store, "Alarm", fields);
        assert_eq!(store.notifications().len(), 1);
        let kept = store.get(1).expect("kept");
        assert_eq!((kept.icon.as_str(), kept.urgency), expected);
    }
    let removed = answered(
        &mut store,
        &incoming(
            GTK_PATH,
            GTK,
            "RemoveNotification",
            ":1.7",
            vec!["de.ts13.atomos.Clocks".into(), "alarm".into()],
        ),
    );
    assert_eq!(lines(&removed)[1], "signal Removed >:1.9 [Uint32(1)]");
    let none = answered(
        &mut store,
        &incoming(
            GTK_PATH,
            GTK,
            "RemoveNotification",
            ":1.7",
            vec!["de.ts13.atomos.Clocks".into(), "alarm".into()],
        ),
    );
    assert!(!none.changed);
}

#[test]
fn a_gtk_notification_invoked_activates_its_application() {
    let mut store = Store::default();
    let snooze = buttons(vec![("Snooze", Some("app.snooze"), Some("10".into()))]);
    let _ = added(&mut store, "Alarm", vec![("buttons", snooze)]);
    let action = shell(
        &mut store,
        "Invoke",
        vec![1_u32.into(), "app.snooze::10".into(), "".into()],
    );
    assert_eq!(
        lines(&action)[1],
        "method_call ActivateAction >de.ts13.atomos.Clocks [String(\"snooze\"), \
         Array(Array { element: Variant, items: [Variant(String(\"10\"))] }), \
         Array(Array { element: DictEntry(String, Variant), items: [] })]"
    );
    let sent = &action.messages[1];
    assert!(sent.flags().contains(Flags::NO_REPLY_EXPECTED));
    assert_eq!(
        sent.path().map(ToString::to_string).as_deref(),
        Some("/de/ts13/atomos/Clocks")
    );
    // Its default action named without a target.
    let _ = added(
        &mut store,
        "Default",
        vec![("default-action", "show".into())],
    );
    let shown = shell(
        &mut store,
        "Invoke",
        vec![2_u32.into(), "".into(), "".into()],
    );
    assert!(lines(&shown)[1].starts_with(
        "method_call ActivateAction >de.ts13.atomos.Clocks \
         [String(\"show\"), Array(Array { element: Variant, items: [] })"
    ));
    // None at all: the application itself.
    let _ = added(&mut store, "Nothing", Vec::new());
    let opened = shell(
        &mut store,
        "Invoke",
        vec![3_u32.into(), "".into(), "".into()],
    );
    assert!(lines(&opened)[1].starts_with("method_call Activate >de.ts13.atomos.Clocks"));
    // An application whose identifier makes no bus name: no call.
    let _ = answered(
        &mut store,
        &incoming(
            GTK_PATH,
            GTK,
            "AddNotification",
            ":1.7",
            vec!["not a name".into(), "x".into(), dictionary(Vec::new())],
        ),
    );
    let nowhere = shell(
        &mut store,
        "Invoke",
        vec![4_u32.into(), "".into(), "".into()],
    );
    assert_eq!(lines(&nowhere)[1], "signal Removed >:1.9 [Uint32(4)]");
}

#[test]
fn a_call_that_is_none_or_has_wrong_arguments_is_refused() {
    let mut store = Store::default();
    for (path, interface, member, body) in [
        (PATH, INTERFACE, "Nope", Vec::new()),
        (
            FREEDESKTOP_PATH,
            FREEDESKTOP,
            "Notify",
            vec![Value::from("short")],
        ),
        (
            FREEDESKTOP_PATH,
            FREEDESKTOP,
            "CloseNotification",
            vec![Value::from("one")],
        ),
        (GTK_PATH, GTK, "AddNotification", Vec::new()),
        (GTK_PATH, GTK, "RemoveNotification", Vec::new()),
        (PATH, INTERFACE, "Invoke", Vec::new()),
        // Short of the activation token its signature ends with.
        (PATH, INTERFACE, "Invoke", vec![1_u32.into(), "".into()]),
        (PATH, INTERFACE, "SetDoNotDisturb", Vec::new()),
    ] {
        // The shell's interface called by the shell, the others by an app.
        let sender = if interface == INTERFACE {
            SHELL_OWNER
        } else {
            ":1.5"
        };
        let answer = answered(&mut store, &incoming(path, interface, member, sender, body));
        assert_eq!(answer.messages.len(), 1);
        assert_eq!(answer.messages[0].kind(), Kind::Error, "{member}");
        let expected = if member == "Nope" {
            "UnknownMethod"
        } else {
            "InvalidArgs"
        };
        assert!(
            line(&answer.messages[0]).contains(expected),
            "{}",
            line(&answer.messages[0])
        );
        assert!(!answer.changed, "{member}");
    }
    // A method it does not describe is refused in the description's words,
    // never in the caller's.
    let unknown = answered(
        &mut store,
        &incoming(PATH, INTERFACE, "Nope", ":1.9", Vec::new()),
    );
    assert_eq!(
        lines(&unknown),
        [format!(
            "error org.freedesktop.DBus.Error.UnknownMethod >:1.9 \
             [String(\"the interface {INTERFACE} has no such method\")]"
        )]
    );
    // A call with no interface is of the method of its name the object
    // describes: the shell's `List`, refused to an app; one the object
    // does not describe, refused as no method of the object's.
    let bare = |member: &str| {
        let bare = Message::method_call(PATH, member)
            .and_then(|message| message.with_sender(":1.5"))
            .expect("a call");
        Message::read(&bare.encode(NonZeroU32::MIN).expect("encoded")).expect("read")
    };
    let listed = lines(&answered(&mut store, &bare("List")));
    assert!(listed[0].contains("AccessDenied"), "{listed:?}");
    assert_eq!(
        lines(&answered(&mut store, &bare("Nope"))),
        ["error org.freedesktop.DBus.Error.UnknownMethod >:1.5 \
             [String(\"the object has no such method\")]"]
    );
}

/// Verifies: REQ-BUS-163. Technique: partition -- a path above the
/// objects, one beside them, and an object called by another's interface.
/// Oracle: specification -- the D-Bus Specification's standard errors, and
/// GDBus's answer to `Introspect` of a path nothing is served at.
#[test]
fn each_object_answers_at_its_own_path_and_the_paths_above_list_them() {
    let mut store = Store::default();
    let introspect = |path: &str| {
        incoming(
            path,
            atomos_dbus::specified::INTROSPECTABLE,
            "Introspect",
            ":1.5",
            Vec::new(),
        )
    };
    let listed = answered(&mut store, &introspect("/org"));
    assert_eq!(
        listed.messages[0].body().expect("a body"),
        [Value::from(atomos_dbus::description::document_of_children(
            &["freedesktop", "gtk"]
        ))]
    );
    let above = answered(&mut store, &introspect("/de/ts13/atomos"));
    assert_eq!(
        above.messages[0].body().expect("a body"),
        [Value::from(atomos_dbus::description::document_of_children(
            &["Notifications1"]
        ))]
    );
    // Nothing is served at the root's side, and an object has none of the
    // others' interfaces: the specification's method at the shell's object
    // is no call of the specification's.
    for (path, error) in [
        ("/org/example", "UnknownObject"),
        (PATH, "UnknownInterface"),
    ] {
        let refused = answered(
            &mut store,
            &incoming(path, FREEDESKTOP, "GetCapabilities", ":1.5", Vec::new()),
        );
        assert!(
            lines(&refused)[0].contains(error),
            "{path}: {:?}",
            lines(&refused)
        );
    }
    assert_eq!(store, Store::default());
}

#[test]
fn a_call_that_asks_no_reply_gets_none() {
    let mut store = Store::default();
    let message = notify_call(":1.5", 0, &[], Vec::new()).with_flags(Flags::NO_REPLY_EXPECTED);
    let message = Message::read(&message.encode(NonZeroU32::MIN).expect("encoded")).expect("read");
    let answer = answered(&mut store, &message);
    assert!(
        lines(&answer).iter().all(|line| line.starts_with("signal")),
        "{:?}",
        lines(&answer)
    );
}

/// Verifies: M22.12, every app notifies through the daemon: a call whose
/// answer it cannot make is answered failed where its caller waits for an
/// answer, what it changed announced after that reply, and its cause
/// journalled once, the same defect repeated saying nothing more.
/// Technique: breaker -- a call no answer can be made of, as a call the bus
/// handed with no serial, met again and again, and a cause of another kind,
/// once with what its call changed. Oracle: atomos-dbus's dispatcher, which
/// answers an object that cannot answer `org.freedesktop.DBus.Error.Failed`
/// and serves on; `Answer::messages`, the reply first; the coordinator's
/// ruling of 2027-01-02 (desktopinterfaces-review.md decision 2), no caller
/// filling the journal; desktopinterfaces-interdiff5.md finding 1.
#[test]
fn a_call_whose_answer_cannot_be_made_is_answered_failed_and_its_cause_journalled_once() {
    let mut store = Store::default();
    let capabilities = unsent(
        FREEDESKTOP_PATH,
        FREEDESKTOP,
        "GetCapabilities",
        ":1.5",
        Vec::new(),
    );
    let failed = unmade(&mut store, &capabilities);
    assert!(
        failed.announced.is_empty(),
        "nothing changed, nothing announced"
    );
    let error = failed.error.clone();
    let mut unanswered = Unanswered::default();
    let mut journal = Recording::default();
    let answer = unanswered.settled(&capabilities, Err(failed), &mut journal);
    assert!(answer.messages.is_empty(), "{:?}", lines(&answer));
    assert!(answer.changed, "the record written again");
    assert_eq!(journal.said(), ["notifications-call-not-answered"]);
    // The same defect met answering a call the bus handed: its caller is
    // answered Failed, and one that asks no reply gets none; neither is
    // said again, however often it comes.
    let sent = incoming(
        FREEDESKTOP_PATH,
        FREEDESKTOP,
        "GetCapabilities",
        ":1.5",
        Vec::new(),
    );
    for _ in 0..3 {
        let answer = unanswered.settled(&sent, Err(error.clone().into()), &mut journal);
        let [failed] = answer.messages.as_slice() else {
            panic!("one answer, not {:?}", lines(&answer));
        };
        assert_eq!(failed.kind(), Kind::Error);
        assert_eq!(
            failed.error_name().map(AsRef::as_ref),
            Some("org.freedesktop.DBus.Error.Failed")
        );
        assert_eq!(failed.reply_serial(), Some(NonZeroU32::MIN));
    }
    let quiet = incoming(
        FREEDESKTOP_PATH,
        FREEDESKTOP,
        "GetCapabilities",
        ":1.5",
        Vec::new(),
    )
    .with_flags(Flags::NO_REPLY_EXPECTED);
    assert!(
        unanswered
            .settled(&quiet, Err(error.into()), &mut journal)
            .messages
            .is_empty()
    );
    assert_eq!(journal.said().len(), 1, "one cause, said once");
    // A cause of another kind is said, once too.
    let mistyped = served::Error::Mistyped {
        interface: FREEDESKTOP,
        property: "Capabilities",
        signature: "as",
    };
    for _ in 0..2 {
        let answer = unanswered.settled(&sent, Err(mistyped.clone().into()), &mut journal);
        assert_eq!(answer.messages.len(), 1, "{:?}", lines(&answer));
    }
    assert_eq!(journal.said().len(), 2, "two causes, each said once");
    // What the call changed is announced after its Failed reply, as
    // signals follow a made answer's reply (`Answer::messages`): the reply
    // first.
    let announced = ["Added", "StateChanged"].map(|member| {
        Message::signal(PATH, INTERFACE, member)
            .and_then(|signal| signal.with_destination(SHELL_OWNER))
            .expect("a signal")
    });
    let answer = unanswered.settled(
        &sent,
        Err(Unmade {
            error: mistyped,
            announced: announced.into(),
        }),
        &mut journal,
    );
    let [failed, announcements @ ..] = answer.messages.as_slice() else {
        panic!("a reply and what changed, not {:?}", lines(&answer));
    };
    assert_eq!(failed.kind(), Kind::Error, "{:?}", lines(&answer));
    assert_eq!(
        failed.error_name().map(AsRef::as_ref),
        Some("org.freedesktop.DBus.Error.Failed")
    );
    assert_eq!(
        announcements.iter().map(line).collect::<Vec<_>>(),
        ["signal Added >:1.9 []", "signal StateChanged >:1.9 []"]
    );
    assert!(answer.changed);
    assert_eq!(journal.said().len(), 2, "a cause said before, not again");
    // An answer made is sent as it is, and nothing said.
    let made = unanswered.settled(&sent, Ok(Answer::default()), &mut journal);
    assert!(made.messages.is_empty() && !made.changed);
    assert_eq!(journal.said().len(), 2);
    // The store a failed answer marked changed still answers the call it
    // can answer (the daemon's loop serving on past the failure is
    // main.rs's, which settles every answer and returns its messages).
    assert_eq!(lines(&answered(&mut store, &sent)).len(), 1);
}

/// `call` answered on `store` where its answer cannot be made: why, and
/// what it changed, announced.
fn unmade(store: &mut Store, call: &Message) -> Unmade {
    service::answer(
        &objects(),
        store,
        call,
        Some(SHELL_OWNER),
        || Ok(Caller::Host),
        1_000,
        "0.1.0 (test)",
    )
    .expect_err("no answer is made of a call without its serial")
}

/// Verifies: M22.12, the shell shows what the daemon holds: what a call
/// changed is announced -- to the shell, and to the app a notification
/// closed is the app's -- though the call's own answer could not be made,
/// so that a notification stored is shown and one dismissed goes. Technique:
/// breaker -- a `Notify` and the shell's `Dismiss` of no serial, whose store
/// changes before their answers fail; and a call at a path the daemon does
/// not serve, which changes nothing. Oracle: the same calls answered as the
/// bus hands them: the messages after their replies, and the store they
/// leave (desktopinterfaces-review2.md finding 1).
#[test]
fn what_a_call_changed_is_announced_though_its_answer_cannot_be_made() {
    let mut failing = Store::default();
    let mut made = Store::default();
    let mut unanswered = Unanswered::default();
    let mut journal = Recording::default();
    for (path, interface, member, sender, body) in [
        (
            FREEDESKTOP_PATH,
            FREEDESKTOP,
            "Notify",
            ":1.5",
            notify_arguments(0, &[], Vec::new()),
        ),
        (PATH, INTERFACE, "Dismiss", SHELL_OWNER, vec![1_u32.into()]),
    ] {
        let call = unsent(path, interface, member, sender, body.clone());
        let answer = unanswered.settled(&call, Err(unmade(&mut failing, &call)), &mut journal);
        let answered = answered(&mut made, &incoming(path, interface, member, sender, body));
        assert!(
            !lines(&answered).is_empty(),
            "{member}: {:?}",
            lines(&answered)
        );
        assert_eq!(lines(&answer), lines(&answered)[1..], "{member}");
        assert!(answer.changed, "{member}");
        assert_eq!(failing, made, "{member}");
    }
    assert_eq!(
        journal.said(),
        ["notifications-call-not-answered"],
        "said once"
    );
    // A call at a path no object is at changes nothing: nothing announced.
    let nowhere = unmade(
        &mut failing,
        &unsent("/nowhere", FREEDESKTOP, "Notify", ":1.5", Vec::new()),
    );
    assert!(nowhere.announced.is_empty());
    assert_eq!(failing, made);
}

/// Every method of the shell's interface, with arguments it takes.
fn shell_calls() -> Vec<(&'static str, Vec<Value>)> {
    vec![
        ("List", Vec::new()),
        ("State", Vec::new()),
        ("Invoke", vec![1_u32.into(), "reply".into(), TOKEN.into()]),
        ("Dismiss", vec![1_u32.into()]),
        ("BannerDone", vec![1_u32.into()]),
        ("SetDoNotDisturb", vec![true.into()]),
        ("MarkRead", Vec::new()),
        ("Nope", Vec::new()),
    ]
}

#[test]
fn the_shell_s_interface_refuses_every_other_connection_and_changes_nothing() {
    let mut store = Store::default();
    let actions = &["default", "Open", "reply", "Reply"];
    let _ = answered(&mut store, &notify_call(":1.5", 0, actions, Vec::new()));
    let before = store.clone();
    // An app, the sender of the notification itself, and any connection
    // while nobody owns the shell's name: each method refused them, and
    // one the interface does not describe refused as none, by the
    // description, which is public.
    for (sender, shell) in [
        (":1.5", Some(SHELL_OWNER)),
        (":1.6", Some(SHELL_OWNER)),
        (SHELL_OWNER, None),
    ] {
        for (member, body) in shell_calls() {
            let call = incoming(PATH, INTERFACE, member, sender, body);
            let answer = answered_by(&mut store, &call, shell, Ok(Caller::Host));
            assert!(!answer.changed, "{member}");
            let refusal = if member == "Nope" {
                format!(
                    "UnknownMethod >{sender} [String(\"the interface {INTERFACE} has no such \
                     method\")]"
                )
            } else {
                format!(
                    "AccessDenied >{sender} [String(\"{member} of {INTERFACE} is answered to \
                     the owner of {SHELL} alone\")]"
                )
            };
            assert_eq!(
                lines(&answer),
                [format!("error org.freedesktop.DBus.Error.{refusal}")],
                "{member} from {sender}"
            );
            assert_eq!(store, before, "{member} from {sender}");
        }
    }
    // The shell's own connection is answered, a method that is none
    // refused as one.
    for (member, body) in shell_calls() {
        let answer = shell(&mut store, member, body);
        let expected = if member == "Nope" {
            Kind::Error
        } else {
            Kind::MethodReturn
        };
        assert_eq!(answer.messages[0].kind(), expected, "{member}");
    }
    assert_ne!(store, before);
}

#[test]
fn the_shell_s_signals_go_to_its_owner_alone_and_to_nobody_without_one() {
    let mut store = Store::default();
    let alone = answered_by(
        &mut store,
        &notify_call(":1.5", 0, &[], Vec::new()),
        None,
        Ok(Caller::Host),
    );
    // The reply to the sender, and no signal of the shell's at all.
    assert_eq!(lines(&alone), ["method_return  >:1.5 [Uint32(1)]"]);
    let closed = answered_by(
        &mut store,
        &incoming(
            FREEDESKTOP_PATH,
            FREEDESKTOP,
            "CloseNotification",
            ":1.5",
            vec![1_u32.into()],
        ),
        None,
        Ok(Caller::Host),
    );
    assert_eq!(
        lines(&closed),
        [
            "method_return  >:1.5 []",
            "signal NotificationClosed >:1.5 [Uint32(1), Uint32(3)]",
        ]
    );
    // With an owner, each signal names it as its destination.
    let shown = answered(&mut store, &notify_call(":1.5", 0, &[], Vec::new()));
    let signals: Vec<String> = shown.messages[1..]
        .iter()
        .map(|signal| signal.destination().map_or_default(ToString::to_string))
        .collect();
    assert_eq!(signals, [SHELL_OWNER, SHELL_OWNER]);
}

#[test]
fn a_gtk_notification_is_replaced_or_removed_by_its_own_sender_alone() {
    let mut store = Store::default();
    let _ = added(&mut store, "Alarm", Vec::new());
    // Another connection with the same application's and notification's
    // names: a notification of its own beside it, as Notify adds one.
    let call = |sender: &str, member: &str, body: Vec<Value>| {
        incoming(GTK_PATH, GTK, member, sender, body)
    };
    let names = || -> Vec<Value> { vec!["de.ts13.atomos.Clocks".into(), "alarm".into()] };
    let mut with_title = names();
    with_title.push(dictionary(vec![("title", "Forged".into())]));
    let forged = answered(&mut store, &call(":1.8", "AddNotification", with_title));
    assert!(forged.changed);
    assert_eq!(store.notifications().len(), 2);
    assert_eq!(store.get(1).expect("kept").summary, "Alarm");
    assert_eq!(store.get(2).expect("kept").summary, "Forged");
    // Another's removal removes nothing of the first sender's.
    let _ = answered(&mut store, &call(":1.8", "RemoveNotification", names()));
    let removed = answered(&mut store, &call(":1.6", "RemoveNotification", names()));
    assert_eq!(lines(&removed), ["method_return  >:1.6 []"]);
    assert!(!removed.changed);
    assert_eq!(store.get(1).expect("kept").summary, "Alarm");
    assert!(store.get(2).is_none());
    // Its own sender replaces it under its number.
    let again = added(&mut store, "Alarm again", Vec::new());
    assert!(again.changed);
    assert_eq!(store.notifications().len(), 1);
    assert_eq!(store.get(1).expect("kept").summary, "Alarm again");
}

#[test]
fn a_notification_restored_from_disk_belongs_to_no_sender() {
    let mut before = Store::default();
    let actions = &["default", "Open", "reply", "Reply"];
    let _ = answered(&mut before, &notify_call(":1.5", 0, actions, Vec::new()));
    let _ = added(&mut before, "Alarm", Vec::new());
    let mut store = record::read(&record::written(&before)).expect("read back");
    // The same unique names, which a new bus gives to other processes,
    // close, replace and remove nothing of what was restored.
    let closed = answered(
        &mut store,
        &incoming(
            FREEDESKTOP_PATH,
            FREEDESKTOP,
            "CloseNotification",
            ":1.5",
            vec![1_u32.into()],
        ),
    );
    assert!(!closed.changed);
    let replaced = answered(&mut store, &notify_call(":1.5", 1, &[], Vec::new()));
    assert_eq!(lines(&replaced)[0], "method_return  >:1.5 [Uint32(3)]");
    let removed = answered(
        &mut store,
        &incoming(
            GTK_PATH,
            GTK,
            "RemoveNotification",
            ":1.7",
            vec!["de.ts13.atomos.Clocks".into(), "alarm".into()],
        ),
    );
    assert!(!removed.changed);
    assert_eq!(store.notifications().len(), 3);
    // The person acts on it through the shell, and no sender is told: not
    // of the action, not the token of the press.
    let invoked = shell(
        &mut store,
        "Invoke",
        vec![1_u32.into(), "reply".into(), TOKEN.into()],
    );
    assert_eq!(
        lines(&invoked),
        [
            "method_return  >:1.9 []",
            "signal Removed >:1.9 [Uint32(1)]",
            "signal StateChanged >:1.9 [Boolean(false), Uint32(2)]",
        ]
    );
    let _ = shell(&mut store, "Dismiss", vec![3_u32.into()]);
    // A GLib one's application is still activated by its own name, and
    // handed the token of the press.
    let opened = shell(
        &mut store,
        "Invoke",
        vec![2_u32.into(), "".into(), TOKEN.into()],
    );
    let activated = carried(&opened.messages[1]);
    assert_eq!(
        activated.member().map(ToString::to_string).as_deref(),
        Some("Activate")
    );
    assert_eq!(
        activated.destination().map(ToString::to_string).as_deref(),
        Some("de.ts13.atomos.Clocks")
    );
    assert_eq!(
        activated.body().expect("a body"),
        [dictionary(vec![
            ("activation-token", TOKEN.into()),
            ("desktop-startup-id", TOKEN.into()),
        ])]
    );
    assert_eq!(
        lines(&opened)[2..],
        [
            "signal Removed >:1.9 [Uint32(2)]",
            "signal StateChanged >:1.9 [Boolean(false), Uint32(0)]",
        ]
    );
}

#[test]
fn a_gtk_notification_s_long_names_find_it_again() {
    let mut store = Store::default();
    let (app_id, name) = ("a".repeat(300), "n".repeat(300));
    let call = |member: &str, fields: Option<Value>| {
        let mut body = vec![Value::from(app_id.as_str()), name.as_str().into()];
        body.extend(fields);
        incoming(GTK_PATH, GTK, member, ":1.7", body)
    };
    let title = |title: &str| Some(dictionary(vec![("title", title.into())]));
    let _ = answered(&mut store, &call("AddNotification", title("First")));
    let _ = answered(&mut store, &call("AddNotification", title("Again")));
    assert_eq!(store.notifications().len(), 1);
    assert_eq!(store.get(1).expect("kept").summary, "Again");
    let removed = answered(&mut store, &call("RemoveNotification", None));
    assert!(removed.changed);
    assert_eq!(store.notifications(), []);
}

/// The app `id`, as a unit names it.
fn app(id: &str) -> Caller {
    Caller::App(id.parse().expect("an app's id"))
}

/// Each reason a sender is told as nobody (`atomos_notifications::caller`),
/// of the sender `:1.7`, and what its refusal says of it.
fn nobody() -> [(Error, &'static str); 4] {
    let sender = || ":1.7".to_owned();
    [
        (
            Error::Untold {
                sender: sender(),
                source: atomos_dbus::connection::Error::Closed,
            },
            "the bus did not say who :1.7 is: the bus closed the connection",
        ),
        (
            Error::Unadmitted {
                sender: sender(),
                source: atomos_peer::Refusal::Unserved {
                    rule: 0,
                    user: atomos_peer::Stranger::of(4242),
                },
            },
            ":1.7 may not notify: the caller rule 0 admits runs as another user, not as the \
             person the service serves",
        ),
        (
            Error::Unplaced {
                sender: sender(),
                source: atomos_peer::Refusal::Gone,
            },
            "where :1.7 runs could not be read: the process that connected ended while it was \
             judged",
        ),
        (
            Error::Unrecognised {
                sender: sender(),
                source: atomos_peer::unit::Error::NoApp("app.slice/run-u7.scope".to_owned()),
            },
            ":1.7 runs as no app where apps run: app.slice/run-u7.scope is in the apps' slice \
             or named as an app's unit, and is no app's own unit there",
        ),
    ]
}

/// GLib's `AddNotification` of the application `app_id`, named `alarm`.
fn add_as(app_id: &str) -> Message {
    incoming(
        GTK_PATH,
        GTK,
        "AddNotification",
        ":1.7",
        vec![
            app_id.into(),
            "alarm".into(),
            dictionary(vec![("title", "Ring".into())]),
        ],
    )
}

/// The ids of the apps the notifications held are of.
fn apps(store: &Store) -> Vec<String> {
    store
        .notifications()
        .iter()
        .map(|notification| notification.app_id.clone())
        .collect()
}

/// Verifies: R22.35, R21.2. Technique: partition -- the app the call names
/// its sender's, none, another, and a sender told as nobody, by each of
/// the four reasons. Oracle: specification -- decision 0227 and the
/// brief's rule: a caller whose unit is app X notifies as X alone; a call
/// that names another app or whose sender cannot be told is refused and
/// changes nothing, and the refusal names the reason that held.
#[test]
fn a_caller_whose_unit_is_app_x_cannot_post_as_app_y() {
    let mut store = Store::default();
    let maps = || Ok(app("org.gnome.Maps"));
    for (call, named) in [
        (add_as("org.gnome.Clocks"), "an app's id by GLib's"),
        (
            notify_call(
                ":1.7",
                0,
                &[],
                vec![("desktop-entry", "org.gnome.Clocks.desktop".into())],
            ),
            "the specification's desktop-entry",
        ),
    ] {
        let member = call.member().map_or_default(ToString::to_string);
        let interface = call.interface().map_or_default(ToString::to_string);
        let refused = answered_as(&mut store, &call, maps());
        assert!(!refused.changed, "{named}");
        assert_eq!(
            lines(&refused),
            [format!(
                "error org.freedesktop.DBus.Error.AccessDenied >:1.7 \
                 [String(\"{member} of {interface} may name the app its sender runs as, and no \
                 other\")]"
            )],
            "{named}"
        );
        assert_eq!(apps(&store), Vec::<String>::new(), "{named}");
        // Told as nobody, the same call changes nothing either, and its
        // refusal says which of the reasons held.
        for (why, said) in nobody() {
            let untold = answered_as(&mut store, &call, Err(why));
            assert_eq!(
                lines(&untold),
                [format!(
                    "error org.freedesktop.DBus.Error.AccessDenied >:1.7 \
                     [String(\"{member} of {interface} is taken from a sender the bus and the \
                     kernel tell alone, and {said}\")]"
                )],
                "{named}"
            );
            assert_eq!(apps(&store), Vec::<String>::new(), "{named}");
        }
    }
    // Its own app's id, or none, is that app's.
    assert!(answered_as(&mut store, &add_as("org.gnome.Maps"), maps()).changed);
    assert!(answered_as(&mut store, &notify_call(":1.7", 0, &[], Vec::new()), maps()).changed);
    let own = notify_call(
        ":1.7",
        0,
        &[],
        vec![("desktop-entry", "org.gnome.Maps.desktop".into())],
    );
    assert!(answered_as(&mut store, &own, maps()).changed);
    assert_eq!(apps(&store), ["org.gnome.Maps"; 3]);
}

/// Verifies: R22.35, R21.2. Technique: example. Oracle: specification --
/// decision 0227: every other process of the person's is the host, and
/// within one user the group is a hurdle, not a boundary -- a process
/// outside every app's unit may run as any app, so the app it names is
/// taken (a
/// session's service, the Clocks' alarms, notifies by its application's
/// id, whose actions it serves).
#[test]
fn the_host_notifies_as_the_app_it_names() {
    let mut store = Store::default();
    assert!(
        answered_as(
            &mut store,
            &add_as("de.ts13.atomos.Clocks.Alarms"),
            Ok(Caller::Host)
        )
        .changed
    );
    let hinted = notify_call(
        ":1.7",
        0,
        &[],
        vec![("desktop-entry", "org.gnome.Maps.desktop".into())],
    );
    assert!(answered_as(&mut store, &hinted, Ok(Caller::Host)).changed);
    assert!(
        answered_as(
            &mut store,
            &notify_call(":1.7", 0, &[], Vec::new()),
            Ok(Caller::Host)
        )
        .changed
    );
    assert_eq!(
        apps(&store),
        ["de.ts13.atomos.Clocks.Alarms", "org.gnome.Maps", ""]
    );
}
