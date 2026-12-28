// SPDX-License-Identifier: Apache-2.0

//! What the daemon says of a source's part in the clock (decision 0207):
//! the time service asked over its interface by the interface's one client
//! ([`atomos_time_interface::client`]) -- not by a claim's script through
//! `awk`, which the image does not carry (archreview-r26 R26-6).

use std::path::Path;
use std::time::Duration;

use atomos_error::said;
use atomos_time_interface::client::Client;
use atomos_time_interface::{State, Synchronisation};

use crate::answer::Answer;

/// How long the time service is given to answer: its start, where the call
/// started it (its socket's activation), and a round of its own -- as
/// `atomos-time status` gives it.
const ANSWERED_WITHIN: Duration = Duration::from_secs(10);

/// The answer to `time-source-answers <name>`, or `None` where the claim is
/// of another kind.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    let ("time-source-answers", [name]) = (kind, fields) else {
        return None;
    };
    Some(asked(name, Path::new(atomos_time_interface::SOCKET)))
}

/// Whether the time service at `socket` lists `name` answering.
fn asked(name: &str, socket: &Path) -> Answer {
    let status = Client::connect(socket).and_then(|mut client| client.status(ANSWERED_WITHIN));
    answered(
        name,
        status.map_err(|error| {
            format!(
                "no status of the time service at {}: {}",
                socket.display(),
                said(&error)
            )
        }),
    )
}

/// Whether the synchronisation `status` lists `name` answering: the status
/// said where it does not, which says why.
fn answered(name: &str, status: Result<Synchronisation, String>) -> Answer {
    let status = match status {
        Ok(status) => status,
        Err(why) => return Answer::Failed(why),
    };
    let listed = status.sources.iter().find(|source| source.name == name);
    match listed.map(|source| source.state) {
        Some(state @ (State::Agreeing | State::Outvoted | State::Unsynchronised)) => {
            Answer::Ok(crate::answer::value(state.word()))
        }
        Some(State::Unreached) | None => Answer::Failed(format!(
            "{name} is not answering, as the time service says: {}",
            status.written().trim_end().replace('\n', "; ")
        )),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_time_interface::{Source, State, Synchronisation};

    use super::{about, answered, asked};
    use crate::answer::Answer;

    /// A synchronisation as the time service says it, with `name` its one
    /// source, in `state`.
    fn with(name: &str, state: State) -> Synchronisation {
        Synchronisation {
            sources: vec![Source {
                name: name.to_owned(),
                operator: None,
                state,
                offset: None,
                uncertainty: None,
                reason: (state == State::Unreached).then(|| "no answer".to_owned()),
            }],
            ..Synchronisation::default()
        }
    }

    #[test]
    fn a_source_answers_where_the_status_lists_it_by_its_whole_name_in_an_answering_state() {
        // Technique: equivalence partitioning of the interface's states, and
        // boundary values of the name. Oracle: decision 0207's interface,
        // atomos_time_interface's `State`.
        for state in [State::Agreeing, State::Outvoted, State::Unsynchronised] {
            let listed = with("gw.home.arpa", state);
            assert_eq!(
                answered("gw.home.arpa", Ok(listed)).word(),
                "ok",
                "{state:?}"
            );
        }
        let Answer::Failed(why) =
            answered("gw.home.arpa", Ok(with("gw.home.arpa", State::Unreached)))
        else {
            panic!("an unreached source fails");
        };
        assert!(why.starts_with("gw.home.arpa is not answering"), "{why}");
        assert!(
            why.contains("source gw.home.arpa - unreached - - no answer"),
            "{why}"
        );
        // Another source's line is not its, nor one whose name differs where
        // a pattern's dot would match anything.
        for other in ["gw2.home.arpa", "gwXhome.arpa"] {
            let listed = with(other, State::Agreeing);
            assert_eq!(
                answered("gw.home.arpa", Ok(listed)).word(),
                "failed",
                "{other}"
            );
        }
    }

    #[test]
    fn no_time_service_to_ask_fails_with_why() {
        let Answer::Failed(why) = answered("x", Err("gone".to_owned())) else {
            panic!("no status fails");
        };
        assert_eq!(why, "gone");
        assert!(about("file-equals", &["a", "b"]).is_none());
        // Asked at a socket nobody listens on.
        let at = tempfile::tempdir().expect("a directory");
        let socket = at.path().join("de.ts13.atomos.Time");
        let Answer::Failed(why) = asked("atomos-nowhere.invalid", &socket) else {
            panic!("no time service fails");
        };
        assert!(
            why.starts_with(&format!(
                "no status of the time service at {}: ",
                socket.display()
            )),
            "{why}"
        );
        assert!(Path::new(atomos_time_interface::SOCKET).is_absolute());
    }
}
