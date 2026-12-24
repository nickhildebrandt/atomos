// SPDX-License-Identifier: GPL-3.0-or-later

//! The operations service's notification as this server takes it (the
//! spike of decision 0335, research operations-robustness OPS-4): the
//! very call the service sends for work that waits for the person, as
//! `atomos-operations-interface` records it and the service's own tests
//! hold it to byte for byte (CONTRIBUTING §5d rule 4), shown in the app's
//! name and words, and each of its buttons, invoked from the shell,
//! activating the app's own action with the work's id -- the app, which
//! D-Bus activation starts where it does not run, then hands its folders
//! again to resume or discard the work.

mod common;

use std::num::NonZeroU32;

use atomos_dbus::message::{Flags, Message};
use atomos_dbus::value::Value;
use atomos_notifications::service::{Answer, INTERFACE, PATH};
use atomos_notifications::store::Store;
use atomos_operations_interface::NOTIFICATION;

use common::{SHELL_OWNER, answered};

const FILES: &str = "de.ts13.atomos.Files";
const ID: &str = "00000000000000ab";

/// A message as the server receives it from `sender`.
fn received(message: Message, sender: &str) -> Message {
    let sent = message.with_sender(sender).expect("a sender");
    Message::read(&sent.encode(NonZeroU32::MIN).expect("encoded")).expect("read back")
}

/// The shell's `Invoke` of notification `id`'s action `key`.
fn invoked(store: &mut Store, id: u32, key: &str) -> Answer {
    let call = Message::method_call(PATH, "Invoke")
        .and_then(|call| call.with_interface(INTERFACE))
        .and_then(|call| call.with_body(vec![id.into(), key.into()]))
        .expect("a call");
    answered(store, &received(call, SHELL_OWNER))
}

/// The call an answer sends the app: its member, destination, object and
/// body, and whether it asks no reply.
fn to_the_app(answer: &Answer) -> (String, String, String, Vec<Value>, bool) {
    let call = answer
        .messages
        .iter()
        .find(|message| message.destination().is_some_and(|to| to.as_ref() == FILES))
        .expect("a call to the app");
    (
        call.member().map_or_default(ToString::to_string),
        call.destination().map_or_default(ToString::to_string),
        call.path().map_or_default(ToString::to_string),
        call.body().expect("a body").to_vec(),
        call.flags().contains(Flags::NO_REPLY_EXPECTED),
    )
}

/// The action an `ActivateAction`'s body names, and its target.
fn action(body: &[Value]) -> (String, Option<String>) {
    let name = body[0].string().expect("a name").to_owned();
    let target = body[1]
        .array()
        .expect("targets")
        .items()
        .first()
        .and_then(Value::variant)
        .and_then(Value::string)
        .map(str::to_owned);
    (name, target)
}

/// The recorded call shown in a server of its own, as from the service.
fn shown() -> Store {
    let sent = Message::read(NOTIFICATION).expect("the recorded call");
    let mut store = Store::default();
    let _ = answered(&mut store, &received(sent, ":1.42"));
    store
}

/// Verifies: REQ-OPS-15. Technique: scenario (the spike: the service's
/// recorded call taken by the server, each button invoked). Oracle:
/// specification (`org.freedesktop.Application`'s `ActivateAction` on the
/// app's name and object, with the work's id).
#[test]
fn the_operations_service_s_notification_activates_the_app_s_own_actions_with_the_work() {
    let store = shown();
    let kept = store.get(1).expect("shown");
    assert_eq!(
        (kept.app_id.as_str(), kept.summary.as_str()),
        (FILES, "Copying to Pictures was interrupted")
    );
    // Its buttons as the shell reads them, each its key and label.
    let buttons = [
        (format!("app.resume-operation::{ID}"), "Resume".to_owned()),
        (format!("app.discard-operation::{ID}"), "Discard".to_owned()),
    ];
    assert_eq!(kept.actions, buttons);
    // Each invoked in a server of its own: one invoked is dismissed.
    for ((key, _), expected) in buttons
        .iter()
        .zip(["resume-operation", "discard-operation"])
    {
        let (member, to, path, body, quiet) = to_the_app(&invoked(&mut shown(), 1, key));
        assert_eq!(
            (member.as_str(), to.as_str(), path.as_str(), quiet),
            ("ActivateAction", FILES, "/de/ts13/atomos/Files", true)
        );
        assert_eq!(action(&body), (expected.to_owned(), Some(ID.to_owned())));
    }
    // Clicked as a whole: the app shows its work.
    let (member, _, _, body, _) = to_the_app(&invoked(&mut shown(), 1, ""));
    assert_eq!(member, "ActivateAction");
    assert_eq!(action(&body), ("show-operations".to_owned(), None));
}
