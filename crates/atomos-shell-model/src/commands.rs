// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The commands of an app's active window as a search provider of the
//! shell (decision 0262 as amended on 2026-12-26; the owner, 2026-12-24
//! 14:34, D-20261224-1434-8: every function of an app is found by search,
//! in the app and from the shell's search, as macOS 26's Spotlight finds
//! and runs the menu items of the app in front): what an app that declares
//! [`COMMANDS`](crate::provided::COMMANDS) answers the shell's
//! `org.gnome.Shell.SearchProvider2` calls with, at the path of
//! [`Kind::Commands`](crate::provided::Kind::Commands), whatever reads its
//! window's commands and whatever carries the calls.
//!
//! - `GetInitialResultSet` and `GetSubsearchResultSet`: the identifiers of
//!   the commands found ([`result_set`], [`subsearch`]), those that can run
//!   alone, ranked as the app's own command search ranks them
//!   ([`atomos_matching::Pattern::fuzzy_ranked`] over their titles);
//! - `GetResultMetas`: each one's title, and as its description its place
//!   and its keys ([`metas`]);
//! - `ActivateResult`: the command named, where the window has it and it
//!   can run ([`chosen`]), run as its key would run it once the overview
//!   has given the window its focus back;
//! - `LaunchSearch`: the app's own command search opened over its window
//!   with the terms typed ([`typed`]).
//!
//! A command's identifier is its detailed action name (`win.view::basic`):
//! what the app's keys are set for, and what it runs. Whoever calls is
//! answered from the window as it is at the call, never from a list kept:
//! a command that cannot run now is in no result set, and naming it runs
//! nothing.
//!
//! ```
//! use atomos_shell_model::commands::{self, Command};
//!
//! let window = [
//!     Command {
//!         identifier: "win.show-hidden".to_owned(),
//!         title: "Show Hidden Files".to_owned(),
//!         place: "View".to_owned(),
//!         keys: "Ctrl+H".to_owned(),
//!         runs: true,
//!     },
//!     Command {
//!         identifier: "win.undo".to_owned(),
//!         title: "Undo".to_owned(),
//!         place: String::new(),
//!         keys: "Ctrl+Z".to_owned(),
//!         runs: false,
//!     },
//! ];
//! let found = commands::result_set(&window, &["hidden".to_owned()]);
//! assert_eq!(found, ["win.show-hidden"]);
//! let described = commands::metas(&window, &found);
//! assert_eq!(described[0].description.as_deref(), Some("View \u{b7} Ctrl+H"));
//! assert_eq!(commands::chosen(&window, "win.undo"), None);
//! ```

use atomos_matching::Pattern;

use crate::provided::{Meta, RESULTS};

/// What parts a description's place and keys: a middle dot between
/// spaces, as GNOME's lists part a row's facts.
const PARTING: &str = " \u{b7} ";

/// One command of an app's active window, as the app reads it at the call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Command {
    /// Its detailed action name, `win.view::basic`: what it runs.
    pub identifier: String,
    /// What it is called, in the person's language, without an access key.
    pub title: String,
    /// Where the window shows it -- the menu's name, or the section of the
    /// shortcuts dialog that lists it -- or nothing.
    pub place: String,
    /// The keys that run it, as the window names them in the person's
    /// language, or nothing.
    pub keys: String,
    /// Whether it can run now: its action is found from the window's focus
    /// and enabled.
    pub runs: bool,
}

/// The identifiers of the commands of `commands` that can run and whose
/// titles every term of `terms` matches, the best first and those that
/// rank alike in the window's order, at most [`RESULTS`]:
/// `GetInitialResultSet`.
#[must_use]
pub fn result_set(commands: &[Command], terms: &[String]) -> Vec<String> {
    ranked(commands.iter().filter(|command| command.runs), terms)
}

/// The result set of `terms` ([`result_set`]) among `previous`, what the
/// shell was answered last: `GetSubsearchResultSet`. The commands among
/// those are searched again, as cheap as a filter, so that the order is the
/// match's and the bound counts only them. `previous` comes from the caller
/// and is read up to [`RESULTS`] identifiers, as many as a result set
/// holds: a longer list is none this app answered, and its rest is passed
/// over (decision 0262, point 7).
#[must_use]
pub fn subsearch(commands: &[Command], previous: &[String], terms: &[String]) -> Vec<String> {
    let previous = previous.get(..RESULTS).unwrap_or(previous);
    ranked(
        commands
            .iter()
            .filter(|command| command.runs && previous.contains(&command.identifier)),
        terms,
    )
}

/// The identifiers of `searched` whose titles every term of `terms`
/// matches, the best first and those that rank alike in their order, at
/// most [`RESULTS`].
fn ranked<'a>(searched: impl Iterator<Item = &'a Command>, terms: &[String]) -> Vec<String> {
    let Some(pattern) = Pattern::new(&typed(terms)) else {
        return Vec::new();
    };
    let searched: Vec<&Command> = searched.collect();
    pattern
        .fuzzy_ranked(searched.iter().map(|command| command.title.as_str()))
        .into_iter()
        .filter_map(|(index, _)| searched.get(index))
        .map(|command| command.identifier.clone())
        .take(RESULTS)
        .collect()
}

/// What the shell shows of each command `identifiers` name, in their
/// order: its title, and as its description its place and its keys, those
/// it has; an identifier of no command of `commands` is passed over, as
/// gnome-shell passes over a result without its description.
/// `GetResultMetas`.
#[must_use]
pub fn metas(commands: &[Command], identifiers: &[String]) -> Vec<Meta> {
    identifiers
        .iter()
        .filter_map(|identifier| {
            commands
                .iter()
                .find(|command| &command.identifier == identifier)
        })
        .map(|command| {
            let parts: Vec<&str> = [command.place.as_str(), command.keys.as_str()]
                .into_iter()
                .filter(|part| !part.is_empty())
                .collect();
            Meta {
                id: command.identifier.clone(),
                name: command.title.clone(),
                description: (!parts.is_empty()).then(|| parts.join(PARTING)),
                icon: None,
            }
        })
        .collect()
}

/// The command `identifier` names, where `commands` hold it and it can run
/// now: what `ActivateResult` runs. None for any other identifier: a
/// command disabled since the shell was answered, or one the window never
/// had, runs nothing.
#[must_use]
pub fn chosen<'a>(commands: &'a [Command], identifier: &str) -> Option<&'a Command> {
    commands
        .iter()
        .find(|command| command.runs && command.identifier == identifier)
}

/// What the person typed, of its `terms`: the text the app's own command
/// search opens with (`LaunchSearch`), and the one the commands are
/// matched by. The terms are the words typed, parted at white space, so
/// one space between each gives the same words.
#[must_use]
pub fn typed(terms: &[String]) -> String {
    terms.join(" ")
}

#[cfg(test)]
mod tests {
    use super::{Command, chosen, metas, result_set, subsearch, typed};
    use crate::provided::{Meta, RESULTS};

    fn command(identifier: &str, title: &str, runs: bool) -> Command {
        Command {
            identifier: identifier.to_owned(),
            title: title.to_owned(),
            place: String::new(),
            keys: String::new(),
            runs,
        }
    }

    fn terms(text: &str) -> Vec<String> {
        text.split_whitespace().map(str::to_owned).collect()
    }

    fn window() -> Vec<Command> {
        vec![
            command("win.preferences", "Show Preferences", true),
            command("win.print", "Print", true),
            command("win.paste", "Paste", false),
            command("win.view::basic", "Basic", true),
            command("win.view::scientific", "Scientific", true),
        ]
    }

    /// Verifies: R7.5, R21.6. Technique: equivalence partition (a better
    /// match, alike ones, one that cannot run, none). Oracle: specification
    /// (the app's own search's order; a disabled command never listed).
    #[test]
    fn the_commands_found_can_run_and_come_best_first_in_the_window_s_order() {
        assert_eq!(
            result_set(&window(), &terms("p")),
            ["win.print", "win.preferences"]
        );
        assert_eq!(
            result_set(&window(), &terms("sci")),
            ["win.view::scientific"]
        );
        // Every term matches, in any order.
        assert_eq!(
            result_set(&window(), &terms("pref show")),
            ["win.preferences"]
        );
        assert_eq!(result_set(&window(), &terms("paste")), [] as [String; 0]);
        assert_eq!(result_set(&window(), &[]), [] as [String; 0]);
        assert_eq!(result_set(&window(), &terms("zzz")), [] as [String; 0]);
    }

    /// Verifies: R21.6. Technique: boundary values (the read count and one
    /// more). Oracle: specification (`RESULTS`, decision 0205's bound).
    #[test]
    fn a_result_set_holds_at_most_what_the_shell_reads() {
        let many: Vec<Command> = (0..=RESULTS)
            .map(|index| command(&format!("win.n::{index}"), &format!("Note {index}"), true))
            .collect();
        let found = result_set(&many, &terms("note"));
        assert_eq!(found.len(), RESULTS);
        assert_eq!(found.first().map(String::as_str), Some("win.n::0"));
    }

    /// Verifies: R21.6. Technique: state transition (a command found, then
    /// disabled, and one enabled since). Oracle: specification
    /// (`GetSubsearchResultSet`: within the last results).
    #[test]
    fn a_narrower_search_keeps_to_the_last_results_that_still_run() {
        let mut now = window();
        now.push(command("win.prepare", "Prepare", false));
        let previous = result_set(&now, &terms("p"));
        assert_eq!(previous, ["win.print", "win.preferences"]);
        // Prepare can run now, but the shell was not answered it; Print
        // cannot any more.
        now[5].runs = true;
        now[1].runs = false;
        assert_eq!(
            result_set(&now, &terms("pre")),
            ["win.prepare", "win.preferences"]
        );
        assert_eq!(
            subsearch(&now, &previous, &terms("pre")),
            ["win.preferences"]
        );
    }

    /// Verifies: R21.6. Technique: boundary values (more than the read
    /// count before, fewer within). Oracle: specification
    /// (`GetSubsearchResultSet` bounds what it finds within the last
    /// results).
    #[test]
    fn a_narrower_search_counts_its_bound_within_the_last_results_alone() {
        // Commands named better for the narrower text than any of the last
        // results, and more of them than a result set holds.
        let mut window: Vec<Command> = (0..RESULTS)
            .map(|index| command(&format!("win.a::{index}"), &format!("ab {index}"), true))
            .collect();
        window.push(command("win.later", "x a", true));
        let previous = vec!["win.later".to_owned()];
        assert_eq!(subsearch(&window, &previous, &terms("a")), previous);
    }

    /// Verifies: R18.2, R21.6. Technique: boundary values (the read count,
    /// and an identifier just past it). Oracle: specification (decision
    /// 0262 point 7: what another process sends is read within its bounds).
    #[test]
    fn a_subsearch_reads_the_last_results_up_to_what_a_result_set_holds() {
        let window = [command("win.find", "Find", true)];
        let mut previous: Vec<String> = (0..RESULTS)
            .map(|index| format!("win.n::{index}"))
            .collect();
        previous.push("win.find".to_owned());
        assert_eq!(
            subsearch(&window, &previous, &terms("find")),
            [] as [String; 0]
        );
        previous.remove(0);
        assert_eq!(subsearch(&window, &previous, &terms("find")), ["win.find"]);
    }

    /// Verifies: R21.6. Technique: equivalence partition (place and keys,
    /// either, neither; an identifier of no command). Oracle:
    /// specification (`GetResultMetas`: the title, the place and keys).
    #[test]
    fn a_command_is_described_by_its_title_its_place_and_its_keys() {
        let mut both = command("win.show-hidden", "Show Hidden Files", true);
        both.place = "View".to_owned();
        both.keys = "Ctrl+H".to_owned();
        let mut place = command("win.sort", "Sort by Name", true);
        place.place = "View".to_owned();
        let mut keys = command("win.close", "Close", false);
        keys.keys = "Ctrl+W".to_owned();
        let neither = command("win.about", "About Files", true);
        let window = [both, place, keys, neither];
        let asked: Vec<String> = [
            "win.about",
            "win.gone",
            "win.close",
            "win.sort",
            "win.show-hidden",
        ]
        .map(str::to_owned)
        .to_vec();
        let described = |id: &str, name: &str, description: Option<&str>| Meta {
            id: id.to_owned(),
            name: name.to_owned(),
            description: description.map(str::to_owned),
            icon: None,
        };
        assert_eq!(
            metas(&window, &asked),
            [
                described("win.about", "About Files", None),
                described("win.close", "Close", Some("Ctrl+W")),
                described("win.sort", "Sort by Name", Some("View")),
                described(
                    "win.show-hidden",
                    "Show Hidden Files",
                    Some("View \u{b7} Ctrl+H")
                ),
            ]
        );
    }

    /// Verifies: R21.6. Technique: equivalence partition (a command that
    /// runs, one that does not, none). Oracle: specification
    /// (`ActivateResult` runs a command that can run, and nothing else).
    #[test]
    fn only_a_command_that_can_run_is_chosen() {
        let window = window();
        assert_eq!(
            chosen(&window, "win.view::basic").map(|command| command.title.as_str()),
            Some("Basic")
        );
        assert_eq!(chosen(&window, "win.paste"), None);
        assert_eq!(chosen(&window, "win.view"), None);
        assert_eq!(chosen(&window, ""), None);
    }

    /// Verifies: R21.6. Technique: scenario. Oracle: specification
    /// (`LaunchSearch` opens the app's search with the words typed).
    #[test]
    fn the_app_s_search_opens_with_the_words_typed() {
        assert_eq!(typed(&terms("  show   hidden ")), "show hidden");
        assert_eq!(typed(&[]), "");
    }
}
