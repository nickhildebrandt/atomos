// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The compositor's messages that more than one of its places says, each
//! made here and only here, side by side (C-WARNINGS-2, CONTRIBUTING §6a:
//! every message of the journal is said at one place): each place hands
//! what it says -- its text, and its priority where the places differ --
//! to the message's function, which gives the entry to say, held
//! ([`Said`]) or to record ([`Entry`]). Beside them the entry of an input
//! device taken, with the two fields the hardware test harness waits on
//! (decision 0263, amendment of 2026-12-26), said through atomos-journal's
//! journal of the process, which speaks journald's native protocol where
//! the compositor's standard error is journald's (decision 0256).
//!
//! A key the compositor reads is never a field of an entry (decision 0352):
//! xkbcommon's `Keysym` implements no field trait, so the lines that would
//! say one do not compile --
//!
//! ```compile_fail
//! use atomos_journal::entry::FieldName;
//! use atomos_journal::field::Field;
//! let key = xkbcommon::xkb::Keysym::from(xkbcommon::xkb::keysyms::KEY_a);
//! let _ = Field::new(FieldName::new("ATOMOS_KEY"), &key);
//! ```
//!
//! -- where the same lines with a technical text in its place compile (the
//! test `a_key_is_no_field_and_its_twin_of_technical_text_is`). A key's
//! number as the kernel counts it is a `u32`, which is a field: the
//! residual risk, held by review.

use atomos_journal::entry::Entry;
use atomos_journal::field::{Field, Technical};
use atomos_journal::message::compositor::{
    COMPOSITOR_BUFFER_REFUSED, COMPOSITOR_CALL_REFUSED, COMPOSITOR_CLIENT_NOT_RESPONDING,
    COMPOSITOR_CLIENT_NOT_SERVED, COMPOSITOR_COMPOSE_TABLE_UNREAD,
    COMPOSITOR_CONNECTION_CLOSED_UNREAD, COMPOSITOR_DRAG_ENDED, COMPOSITOR_DRAWS_IN_SOFTWARE,
    COMPOSITOR_DRAWS_ON_THE_GPU, COMPOSITOR_FIRMWARE_LOGO, COMPOSITOR_HANDOVER_FRAME_NOT_LEFT,
    COMPOSITOR_IMAGE_NOT_DRAWN, COMPOSITOR_INTERFACES_NOT_SERVED, COMPOSITOR_LAYOUTS_NOT_READ,
    COMPOSITOR_LAYOUTS_NOT_WRITTEN, COMPOSITOR_MONITOR_NOT_SHOWN, COMPOSITOR_MONITOR_SHOWN,
    COMPOSITOR_NESTED, COMPOSITOR_OVERVIEW_HELD, COMPOSITOR_PASSAGE_JUDGED,
    COMPOSITOR_QUESTION_REFUSED, COMPOSITOR_QUESTIONS_GIVEN_UP, COMPOSITOR_RENDER_NODE_RELEASED,
    COMPOSITOR_SESSION_AWAY, COMPOSITOR_SESSION_NOT_STARTED, COMPOSITOR_SWITCH_NOT_MADE,
    INPUT_DEVICE_TAKEN, INPUT_NAME, INPUT_NODE,
};
use atomos_journal::{Priority, Said};

/// `compositor-draws-in-software`, said `text` at `priority`: what the
/// compositor draws with, a software rasteriser -- by the screen's session
/// or the compositor without a screen.
#[must_use]
pub fn draws_in_software(priority: Priority, text: String) -> Said {
    (priority, &COMPOSITOR_DRAWS_IN_SOFTWARE, text)
}

/// `compositor-draws-on-the-gpu`, said `text` at `priority`: what the
/// compositor draws with on a GPU -- by the screen's session or the
/// compositor without a screen.
#[must_use]
pub fn draws_on_the_gpu(priority: Priority, text: String) -> Said {
    (priority, &COMPOSITOR_DRAWS_ON_THE_GPU, text)
}

/// `compositor-render-node-released`, said `text`: what became of the
/// render node the compositor held while the session was shown.
#[must_use]
pub fn render_node_released(text: String) -> Said {
    (Priority::Info, &COMPOSITOR_RENDER_NODE_RELEASED, text)
}

/// `compositor-layouts-not-read`, said `text`: the windows' layouts could
/// not be read, and the windows open as new ones -- a warning.
#[must_use]
pub fn layouts_not_read(text: String) -> Said {
    (Priority::Warning, &COMPOSITOR_LAYOUTS_NOT_READ, text)
}

/// `compositor-layouts-not-written`, said `text`: the windows' layouts are
/// kept for this session alone -- a warning.
#[must_use]
pub fn layouts_not_written(text: String) -> Said {
    (Priority::Warning, &COMPOSITOR_LAYOUTS_NOT_WRITTEN, text)
}

/// `compositor-interfaces-not-served`, said `text` at `priority`, to be
/// recorded: the privileged interfaces are not served -- a warning where
/// serving them failed, less where nothing asks for them.
#[must_use]
#[track_caller]
pub fn interfaces_not_served(priority: Priority, text: &str) -> Entry<'_> {
    Entry::new(priority, &COMPOSITOR_INTERFACES_NOT_SERVED, text)
}

/// `compositor-call-refused`, said `text`: a call of the privileged
/// interfaces was refused -- a notice.
#[must_use]
pub fn call_refused(text: String) -> Said {
    (Priority::Notice, &COMPOSITOR_CALL_REFUSED, text)
}

/// `compositor-session-not-started`, said `text`, to be recorded: the
/// person's graphical session could not be started -- an error.
#[must_use]
#[track_caller]
pub fn session_not_started(text: &str) -> Entry<'_> {
    Entry::new(Priority::Error, &COMPOSITOR_SESSION_NOT_STARTED, text)
}

/// `compositor-nested`, said `text`, to be recorded: the compositor is not
/// the session's display server, but nested in it -- information.
#[must_use]
#[track_caller]
pub fn nested(text: &str) -> Entry<'_> {
    Entry::new(Priority::Info, &COMPOSITOR_NESTED, text)
}

/// `compositor-firmware-logo`, said `text`: what the handover frame shows
/// of the firmware's logo -- information.
#[must_use]
pub fn firmware_logo(text: String) -> Said {
    (Priority::Info, &COMPOSITOR_FIRMWARE_LOGO, text)
}

/// `compositor-image-not-drawn`, said `text`: an image of the compositor's
/// own could not be uploaded, and is not drawn -- a warning.
#[must_use]
pub fn image_not_drawn(text: String) -> Said {
    (Priority::Warning, &COMPOSITOR_IMAGE_NOT_DRAWN, text)
}

/// `compositor-passage-judged`, said `text`: how long the passage from the
/// handover frame is judged to take -- information.
#[must_use]
pub fn passage_judged(text: String) -> Said {
    (Priority::Info, &COMPOSITOR_PASSAGE_JUDGED, text)
}

/// `compositor-handover-frame-not-left`, said `text` at `priority`: the
/// handover frame is not left on the screen -- information where something
/// keeps it from leaving, a warning where leaving it failed.
#[must_use]
pub fn handover_frame_not_left(priority: Priority, text: String) -> Said {
    (priority, &COMPOSITOR_HANDOVER_FRAME_NOT_LEFT, text)
}

/// `compositor-monitor-shown`, said `text`: a monitor is shown, introduced
/// as it is -- information.
#[must_use]
pub fn monitor_shown(text: String) -> Said {
    (Priority::Info, &COMPOSITOR_MONITOR_SHOWN, text)
}

/// `compositor-monitor-not-shown`, said `text`: a monitor is not shown --
/// a warning.
#[must_use]
pub fn monitor_not_shown(text: String) -> Said {
    (Priority::Warning, &COMPOSITOR_MONITOR_NOT_SHOWN, text)
}

/// `compositor-session-away`, said `text`: the session is away from the
/// front -- a notice.
#[must_use]
pub fn session_away(text: String) -> Said {
    (Priority::Notice, &COMPOSITOR_SESSION_AWAY, text)
}

/// `compositor-switch-not-made`, said `text` at `priority`: a switch to a
/// virtual terminal was not made -- information where the session has no
/// seat, a warning where the switch failed.
#[must_use]
pub fn switch_not_made(priority: Priority, text: String) -> Said {
    (priority, &COMPOSITOR_SWITCH_NOT_MADE, text)
}

/// `compositor-client-not-served`, said `text`: a client, or several, could
/// not be served -- a warning.
#[must_use]
pub fn client_not_served(text: String) -> Said {
    (Priority::Warning, &COMPOSITOR_CLIENT_NOT_SERVED, text)
}

/// `compositor-buffer-refused`, said `text`: a client's buffer was not
/// shown -- a warning.
#[must_use]
pub fn buffer_refused(text: String) -> Said {
    (Priority::Warning, &COMPOSITOR_BUFFER_REFUSED, text)
}

/// `compositor-connection-closed-unread`, said `text`: a connection was
/// closed before it was read -- a notice.
#[must_use]
pub fn connection_closed_unread(text: String) -> Said {
    (Priority::Notice, &COMPOSITOR_CONNECTION_CLOSED_UNREAD, text)
}

/// `compositor-client-not-responding`, said `text`: a client did not answer
/// a ping in time -- a warning.
#[must_use]
pub fn client_not_responding(text: String) -> Said {
    (Priority::Warning, &COMPOSITOR_CLIENT_NOT_RESPONDING, text)
}

/// `compositor-drag-ended`, said `text`: how a drag ended -- information.
#[must_use]
pub fn drag_ended(text: String) -> Said {
    (Priority::Info, &COMPOSITOR_DRAG_ENDED, text)
}

/// `compositor-questions-given-up`, said `text`: the protected dialog's
/// questions are given up -- a warning.
#[must_use]
pub fn questions_given_up(text: String) -> Said {
    (Priority::Warning, &COMPOSITOR_QUESTIONS_GIVEN_UP, text)
}

/// `compositor-question-refused`, said `text`: a connection of a question
/// was refused -- a warning.
#[must_use]
pub fn question_refused(text: String) -> Said {
    (Priority::Warning, &COMPOSITOR_QUESTION_REFUSED, text)
}

/// `compositor-compose-table-unread`, said `text`: the compose table could
/// not be had, so dead keys and the compose key compose nothing -- a
/// warning.
#[must_use]
pub fn compose_table_unread(text: String) -> Said {
    (Priority::Warning, &COMPOSITOR_COMPOSE_TABLE_UNREAD, text)
}

/// `compositor-overview-held`, said `text` at `priority`: what was given
/// as the overview opened, before a frame read its component's picture,
/// was dropped -- a notice where the keyboard went to another first and a
/// warning otherwise.
#[must_use]
pub fn overview_held(priority: Priority, text: String) -> Said {
    (priority, &COMPOSITOR_OVERVIEW_HELD, text)
}

/// Says that the session took the input device `name`, the kernel's
/// `system_name` (`eventN`): an entry of the catalogue's
/// `input-device-taken`, with the device's name and its event node,
/// `/dev/input/<system_name>`, as its fields (decision 0263, amendment of
/// 2026-12-26). Said each time libinput adds a device, never once for all:
/// a device made anew on a node another had is another device.
#[track_caller]
pub fn taken(name: &str, system_name: &str) {
    taken_to(name, system_name, &mut |entry| {
        atomos_journal::record(entry);
    });
}

/// The entry [`taken`] says, handed to `record`.
#[track_caller]
fn taken_to(name: &str, system_name: &str, record: &mut dyn FnMut(&Entry<'_>)) {
    let node = format!("/dev/input/{system_name}");
    let text = format!("the input device {name} ({system_name}) is the session's");
    record(
        &Entry::new(Priority::Info, &INPUT_DEVICE_TAKEN, &text).with(&[
            Field::new(INPUT_NAME, &Technical(name)),
            Field::new(INPUT_NODE, &Technical(&node)),
        ]),
    );
}

#[cfg(test)]
mod tests {
    use atomos_journal::Priority;

    use super::{monitor_not_shown, monitor_shown, taken, taken_to};

    /// A monitor shown is said as information, one not shown as a warning,
    /// each as its own entry of the catalogue with the text it is given.
    ///
    /// Verifies: CONTRIBUTING §6a. Technique: equivalence classes (each
    /// helper). Oracle: the names as the catalogue's page writes them.
    #[test]
    fn a_monitor_shown_or_not_is_said_at_its_priority_as_its_entry() {
        let (priority, message, text) = monitor_shown("DP-1 is shown".to_owned());
        assert_eq!(
            (priority, message.id, text.as_str()),
            (Priority::Info, "compositor-monitor-shown", "DP-1 is shown")
        );
        let (priority, message, text) = monitor_not_shown("DP-2 is not shown".to_owned());
        assert_eq!(
            (priority, message.id, text.as_str()),
            (
                Priority::Warning,
                "compositor-monitor-not-shown",
                "DP-2 is not shown"
            )
        );
    }

    /// A device taken is said as the catalogue's entry, which the hardware
    /// harness waits for: its identifier, the device's name and its node,
    /// each a field of journald's native protocol.
    ///
    /// Verifies: decision 0263's amendment of 2026-12-26. Technique:
    /// equivalence classes (one device). Oracle: the identifier and the
    /// field names as the catalogue's page writes them
    /// (docs/warnings/journal/README.md).
    #[test]
    fn a_device_taken_is_said_as_the_catalogue_s_entry() {
        taken("atomos session driver touchpad", "event21");
        let mut datagrams = Vec::new();
        taken_to("atomos session driver touchpad", "event21", &mut |entry| {
            datagrams.push(entry.native("atomos-compositor"));
        });
        let datagram = String::from_utf8(datagrams.concat()).expect("text");
        for field in [
            "PRIORITY=6\n",
            "MESSAGE_ID=1918cb869546f1472cfb23c0b4d873c7\n",
            "ATOMOS_INPUT_NAME=atomos session driver touchpad\n",
            "ATOMOS_INPUT_NODE=/dev/input/event21\n",
            "MESSAGE=the input device atomos session driver touchpad (event21) is the session's\n",
        ] {
            assert!(datagram.contains(field), "{field:?} in {datagram:?}");
        }
    }

    #[test]
    fn a_key_is_no_field_and_its_twin_of_technical_text_is() {
        // The compiling twin of the module's `compile_fail` example: the
        // key made, and a text stated technical in its place, so that the
        // example is refused for the key's type alone (stable rustdoc checks
        // no error's code).
        use atomos_journal::entry::FieldName;
        use atomos_journal::field::{Class, Field, Technical};
        let key = xkbcommon::xkb::Keysym::from(xkbcommon::xkb::keysyms::KEY_a);
        let field = Field::new(FieldName::new("ATOMOS_KEY"), &Technical("a"));
        assert_eq!(field.class(), Class::Technical);
        assert_eq!(key.raw(), xkbcommon::xkb::keysyms::KEY_a);
    }
}
