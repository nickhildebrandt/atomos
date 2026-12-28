// SPDX-License-Identifier: GPL-3.0-or-later

//! The messages the program's code says, looked up in the shell's domain
//! (the rulebook, R9.3); the templates' own are gnome-shell's, in
//! `data/ui/`.

use atomos_desktop_kit::label::Label;
use atomos_desktop_kit::translation;
use atomos_desktop_vocabulary::{acts, nouns};
use atomos_gettext::Message;
use atomos_shell_model::quick_settings::Hindrance;

/// The shell's translation domain.
pub const DOMAIN: &str = "atomos-shell";

/// A workspace's accessible name, its number counted from 1: new in the
/// port, where gnome-shell's thumbnails had none.
pub const WORKSPACE: Message = Message::new("Workspace %d");

/// An app that could not be launched, by its name: gnome-shell's own
/// message, translated in its catalogue.
pub const LAUNCH_FAILED: Message = Message::new("Failed to launch “%s”");

/// Why an app could not be launched, said under [`LAUNCH_FAILED`]: its
/// desktop entry is gone -- new in the port, as each of the four, where
/// gnome-shell says the error's own message (`shell_global_notify_error`).
pub const LAUNCH_NO_ENTRY: Message = Message::in_context(
    "Why an app could not be started",
    "The app is no longer installed",
);

/// Why: its entry is not one the desktop starts (not D-Bus activatable).
pub const LAUNCH_NOT_ACTIVATABLE: Message = Message::in_context(
    "Why an app could not be started",
    "The app cannot be started by the desktop",
);

/// Why: the session's bus, which apps are started over, was not reached.
pub const LAUNCH_NO_BUS: Message = Message::in_context(
    "Why an app could not be started",
    "The session's services cannot be reached",
);

/// Why: the app was asked, and did not come up or refused.
pub const LAUNCH_NOT_STARTED: Message =
    Message::in_context("Why an app could not be started", "The app did not start");

/// Why a launch failed with `error`, said to the person: one sentence for
/// each kind of failure; the details -- the app's name on the bus, the
/// bus's own reason -- are the journal's.
#[must_use]
pub const fn launch_failure(error: &crate::launch::Error) -> Message {
    match error {
        crate::launch::Error::Entry { .. } => LAUNCH_NO_ENTRY,
        crate::launch::Error::Activatable { .. } => LAUNCH_NOT_ACTIVATABLE,
        crate::launch::Error::Bus => LAUNCH_NO_BUS,
        crate::launch::Error::Activate { .. } => LAUNCH_NOT_STARTED,
    }
}

/// The system area's menu button's accessible name, gnome-shell's
/// (`QuickSettings` in `js/ui/panel.js`): told to the toggle a
/// `GtkMenuButton` holds, which its own label does not reach. The desktop's
/// one noun of the menu, which the manual and [`KEPT_AWAKE`] say too.
pub const SYSTEM: Message = nouns::SYSTEM;

/// The dock's accessible name: the desktop's one noun of it, for
/// gnome-shell's "Dash".
pub const DOCK: Message = nouns::DOCK;

/// The close dialog's title, the app that does not answer by its name:
/// gnome-shell's own message (`js/ui/closeDialog.js`), translated in its
/// catalogue.
pub const NOT_RESPONDING: Message = Message::new("“%s” Is Not Responding");

/// The name of a volume slider's icon while the sound is on, which mutes
/// it: gnome-shell's (`StreamSlider._updateVolume`'s `iconLabel`).
pub const MUTE: Message = Message::new("Mute");

/// The name of a volume slider's icon while the sound is muted, which
/// unmutes it: gnome-shell's.
pub const UNMUTE: Message = Message::new("Unmute");

/// Why the shell holds the screen on and the machine awake while the system
/// menu's keep-awake toggle is on (roadmap M12.41): new in the port, what
/// the session lists the shell's inhibition with; `%s` is the menu's one
/// noun, [`SYSTEM`].
pub const KEPT_AWAKE: Message = Message::new("Keep awake turned on in the %s menu");

/// The power menu's Suspend: the desktop's session act.
pub const SUSPEND: Label = Label::command_of(acts::SUSPEND);
/// Restart, asked first (R23.8).
pub const RESTART: Label = Label::command_of(acts::RESTART);
/// Power Off, asked first.
pub const POWER_OFF: Label = Label::command_of(acts::POWER_OFF);
/// Log Out, asked first.
pub const LOG_OUT: Label = Label::command_of(acts::LOG_OUT);

/// Every command's label the program's code sets, for the translations.
pub const LABELS: [Label; 4] = [SUSPEND, RESTART, POWER_OFF, LOG_OUT];

/// Why the power menu shows an action it cannot take: the session manager
/// was refused the question -- logind's refusal, passed on: new in the
/// port, where gnome-shell hides the action (roadmap M22.377).
pub const REFUSED: Message = Message::in_context(
    "Why an action of the power menu cannot be taken",
    "Not allowed on this computer",
);

/// Why the power menu shows an action it cannot take: the session manager
/// did not answer the question: new in the port, likewise.
pub const UNANSWERED: Message = Message::in_context(
    "Why an action of the power menu cannot be taken",
    "The computer did not answer",
);

/// What the power menu says under an action that `hindrance` keeps it
/// from taking.
#[must_use]
pub const fn hindrance(hindrance: Hindrance) -> Message {
    match hindrance {
        Hindrance::Refused => REFUSED,
        Hindrance::Unanswered | Hindrance::Unreached => UNANSWERED,
    }
}

/// Every message the program's code says; the templates' own are in
/// `data/ui/`.
pub const ALL: [Message; 14] = [
    WORKSPACE,
    LAUNCH_FAILED,
    LAUNCH_NO_ENTRY,
    LAUNCH_NOT_ACTIVATABLE,
    LAUNCH_NO_BUS,
    LAUNCH_NOT_STARTED,
    SYSTEM,
    DOCK,
    NOT_RESPONDING,
    MUTE,
    UNMUTE,
    KEPT_AWAKE,
    REFUSED,
    UNANSWERED,
];

/// The port's comments to translators, by message: what a placeholder
/// stands for -- upstream's own where it has one.
const NOTES: [(Message, &str); 4] = [
    (
        WORKSPACE,
        "Translators: A workspace's name; %d is its number, counted from 1.",
    ),
    (
        LAUNCH_FAILED,
        "Translators: Said in the overview when an app could not be started; %s is the app's name.",
    ),
    (NOT_RESPONDING, "Translators: %s is an application name"),
    (
        KEPT_AWAKE,
        "Translators: Why the machine is kept awake, as the session lists it; %s is the system menu's name, \"System\" in the top bar.",
    ),
];

/// Upstream's comment to translators of `message`, or the port's.
#[must_use]
pub fn note(message: &Message) -> Option<&'static str> {
    NOTES
        .iter()
        .find(|(noted, _)| noted == message)
        .map(|(_, note)| *note)
}

/// `message` in the person's language.
#[must_use]
pub fn text(message: &Message) -> String {
    translation::message(DOMAIN, message)
}

#[cfg(test)]
mod tests {
    use atomos_gettext::Message;
    use atomos_shell_model::quick_settings::Hindrance;

    use super::{
        ALL, LAUNCH_NO_BUS, LAUNCH_NO_ENTRY, LAUNCH_NOT_ACTIVATABLE, LAUNCH_NOT_STARTED, REFUSED,
        UNANSWERED, hindrance, launch_failure, note,
    };

    #[test]
    fn every_message_with_a_placeholder_tells_translators_what_it_stands_for() {
        // Requirement: R9.2, a placeholder explained to translators.
        // Technique: every message of the program's, each of which has
        // one; oracle: its note names it, and a message not of the
        // program's has none.
        for message in ALL
            .into_iter()
            .filter(|message| message.identifier.contains('%'))
        {
            let at = message.identifier.find('%').expect("filtered for one");
            let placeholder = &message.identifier[at..at + 2];
            assert!(
                note(&message).is_some_and(|note| note.contains(placeholder)),
                "{message:?}"
            );
        }
        assert_eq!(note(&Message::new("Overview")), None);
    }

    #[test]
    fn each_hindrance_is_said_in_its_own_words() {
        // Requirement: M22.377, an entry greyed with a reason a person
        // understands. Technique: every hindrance (partition). Oracle: the
        // messages listed for the template, one for each.
        assert_eq!(hindrance(Hindrance::Refused), REFUSED);
        assert_eq!(hindrance(Hindrance::Unanswered), UNANSWERED);
        assert_eq!(hindrance(Hindrance::Unreached), UNANSWERED);
        assert!(ALL.contains(&REFUSED) && ALL.contains(&UNANSWERED));
    }

    /// Verifies: M22.763. Technique: partition. Oracle: specification.
    ///
    /// Each kind of launch failure is said under the overview's "Failed to
    /// launch" in its own sentence, each a message of the template.
    #[test]
    fn each_kind_of_launch_failure_is_said_in_its_own_words() {
        use crate::launch::Error;

        let said = [
            Error::Entry {
                id: "a.desktop".to_owned(),
            },
            Error::Activatable {
                id: "a.desktop".to_owned(),
            },
            Error::Bus,
            Error::Activate {
                name: "a".to_owned(),
                source: glib::Error::new(gio::IOErrorEnum::Failed, "refused"),
            },
        ]
        .map(|error| launch_failure(&error));
        assert_eq!(
            said,
            [
                LAUNCH_NO_ENTRY,
                LAUNCH_NOT_ACTIVATABLE,
                LAUNCH_NO_BUS,
                LAUNCH_NOT_STARTED
            ]
        );
        assert!(said.iter().all(|message| ALL.contains(message)));
    }
}
