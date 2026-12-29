// SPDX-License-Identifier: Apache-2.0

//! What several programs of the desktop say alike, each message said at one
//! place (C-WARNINGS-2, CONTRIBUTING §6a: no message is said apart): the
//! messages of [`message::desktop`](crate::message::desktop) that the
//! apps, the greeter, the polkit agent, the desktop kit and the alarm
//! service each say, every one by its one function here. The alarm service links no
//! desktop kit, so the one crate every sayer links is this one, never the
//! kit.
//!
//! Each function says from the line that calls it (`#[track_caller]`):
//! the entry's `CODE_FILE` and `CODE_LINE` are the caller's, as they were
//! when each program said the message itself. A program with no journal of
//! its own to hand passes the process's, [`Process`](crate::Process).

use std::fmt::Display;

use crate::message::desktop::{
    APP_FILE_ACTION_NOT_OFFERED, APP_FILE_ACTION_NOT_RUN, APP_RESOURCES_NOT_REGISTERED,
    APP_SEARCH_PROVIDER_NOT_SERVED, APP_SETTING_NOT_WRITTEN, APP_TOOLKIT_NOT_STARTED,
    APP_TRANSLATIONS_NOT_BOUND, APP_WORK_PANICKED,
};
use crate::{Journal, Priority, failure};

/// Says to `journal`, critical, that GTK and libadwaita could not start,
/// `text` what they answered: the program ends before it shows anything.
#[track_caller]
pub fn toolkit_not_started(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Critical, &APP_TOOLKIT_NOT_STARTED, text);
}

/// Says to `journal`, as a warning, that the program's messages could not
/// be bound to its translations, `text` why: they stay in English.
#[track_caller]
pub fn translations_not_bound(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Warning, &APP_TRANSLATIONS_NOT_BOUND, text);
}

/// Says to `journal`, at `priority`, that the program's resources could not
/// be registered, `text` what is missing and why: a warning where the
/// program goes on without what they hold, an error where it cannot show
/// itself as it should.
#[track_caller]
pub fn resources_not_registered(journal: &mut dyn Journal, priority: Priority, text: impl Display) {
    journal.say(priority, &APP_RESOURCES_NOT_REGISTERED, text);
}

/// Says to `journal`, as a warning, the error of `outcome`: a setting that
/// could not be written, `what` which, and the error with every cause
/// under it ([`failure`]). A success says nothing.
#[track_caller]
pub fn setting_not_written<T, E: std::error::Error>(
    journal: &mut dyn Journal,
    outcome: Result<T, E>,
    what: impl Display,
) {
    if let Err(error) = outcome {
        journal.say(
            Priority::Warning,
            &APP_SETTING_NOT_WRITTEN,
            failure(what, &error),
        );
    }
}

/// Says to `journal`, as an error, that the program's search provider
/// could not be served, `text` why: the shell's search finds nothing of it.
#[track_caller]
pub fn search_provider_not_served(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Error, &APP_SEARCH_PROVIDER_NOT_SERVED, text);
}

/// Says to `journal`, as a warning, that an action another app declares on
/// a file is not offered, `text` which and why.
#[track_caller]
pub fn file_action_not_offered(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Warning, &APP_FILE_ACTION_NOT_OFFERED, text);
}

/// Says to `journal`, as a warning, that an action another app declares on
/// a file did not run, `text` which and why.
#[track_caller]
pub fn file_action_not_run(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Warning, &APP_FILE_ACTION_NOT_RUN, text);
}

/// Says to `journal`, as an error, that a piece of the program's work on
/// a worker thread panicked, `text` which.
#[track_caller]
pub fn work_panicked(journal: &mut dyn Journal, text: impl Display) {
    journal.say(Priority::Error, &APP_WORK_PANICKED, text);
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::{
        file_action_not_offered, file_action_not_run, resources_not_registered,
        search_provider_not_served, setting_not_written, toolkit_not_started,
        translations_not_bound, work_panicked,
    };
    use crate::message::desktop::{
        APP_FILE_ACTION_NOT_OFFERED, APP_FILE_ACTION_NOT_RUN, APP_RESOURCES_NOT_REGISTERED,
        APP_SEARCH_PROVIDER_NOT_SERVED, APP_SETTING_NOT_WRITTEN, APP_TOOLKIT_NOT_STARTED,
        APP_TRANSLATIONS_NOT_BOUND, APP_WORK_PANICKED,
    };
    use crate::{Priority, Recording};

    /// Verifies: decision 0256 §2 (an entry of the catalogue, said at its
    /// priority); C-WARNINGS-2 (each said at one place). Technique:
    /// equivalence partitioning, one call of each function, a setting's
    /// outcome both ways. Oracle: the catalogue's entries and the priorities
    /// the programs said them at; the line said is the caller's.
    #[test]
    fn each_shared_message_is_said_as_its_entry_at_its_priority() {
        let mut journal = Recording::default();
        let caller = line!() + 1;
        toolkit_not_started(&mut journal, "no display");
        translations_not_bound(&mut journal, "no catalogue");
        resources_not_registered(&mut journal, Priority::Error, "no icons");
        setting_not_written(&mut journal, Ok::<(), io::Error>(()), "the key");
        setting_not_written(
            &mut journal,
            Err::<(), _>(io::Error::other("the key is not writable")),
            "the setting k could not be written",
        );
        search_provider_not_served(&mut journal, "no bus");
        file_action_not_offered(&mut journal, "withheld");
        file_action_not_run(&mut journal, "refused");
        work_panicked(&mut journal, "a solve failed");
        let said: Vec<(&str, Priority, &str)> = journal
            .entries
            .iter()
            .map(|entry| {
                (
                    entry.message.map_or("-", |message| message.id),
                    entry.priority,
                    entry.text.as_str(),
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                (APP_TOOLKIT_NOT_STARTED.id, Priority::Critical, "no display"),
                (
                    APP_TRANSLATIONS_NOT_BOUND.id,
                    Priority::Warning,
                    "no catalogue"
                ),
                (APP_RESOURCES_NOT_REGISTERED.id, Priority::Error, "no icons"),
                (
                    APP_SETTING_NOT_WRITTEN.id,
                    Priority::Warning,
                    "the setting k could not be written: the key is not writable"
                ),
                (APP_SEARCH_PROVIDER_NOT_SERVED.id, Priority::Error, "no bus"),
                (
                    APP_FILE_ACTION_NOT_OFFERED.id,
                    Priority::Warning,
                    "withheld"
                ),
                (APP_FILE_ACTION_NOT_RUN.id, Priority::Warning, "refused"),
                (APP_WORK_PANICKED.id, Priority::Error, "a solve failed"),
            ]
        );
        assert_eq!(journal.entries[0].line, Some(caller));
    }
}
