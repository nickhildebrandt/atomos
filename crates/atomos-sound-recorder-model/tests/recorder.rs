// SPDX-License-Identifier: GPL-3.0-or-later

//! The recorder's states: every command in every state, as the table of
//! the module says, and the commands' action names.

use atomos_sound_recorder_model::recorder::{Command, State};

#[test]
fn each_state_allows_the_commands_of_its_row() {
    let allowed = |state: State| -> Vec<&str> {
        Command::ALL
            .into_iter()
            .filter(|command| state.allows(*command))
            .map(Command::word)
            .collect()
    };
    assert_eq!(allowed(State::Idle), ["start"]);
    assert_eq!(allowed(State::Recording), ["pause", "stop", "cancel"]);
    assert_eq!(allowed(State::Paused), ["resume", "stop", "cancel"]);
    assert_eq!(allowed(State::Finishing), Vec::<&str>::new());
    assert_eq!(State::default(), State::Idle);
}

#[test]
fn each_command_leads_where_the_recorder_goes() {
    assert_eq!(State::Idle.after(Command::Start), Some(State::Recording));
    assert_eq!(State::Recording.after(Command::Pause), Some(State::Paused));
    assert_eq!(State::Paused.after(Command::Resume), Some(State::Recording));
    for from in [State::Recording, State::Paused] {
        assert_eq!(from.after(Command::Stop), Some(State::Finishing));
        assert_eq!(from.after(Command::Cancel), Some(State::Finishing));
    }
    assert_eq!(State::Finishing.after(Command::Start), None);
    assert!(!State::Idle.is_active());
    assert!(
        State::Recording.is_active() && State::Paused.is_active() && State::Finishing.is_active()
    );
}
