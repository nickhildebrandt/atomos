// SPDX-License-Identifier: Apache-2.0

//! Which sink and which source are the session's defaults: the one the
//! person chose where it is there, else the best there is, as WirePlumber's
//! `default-nodes` scripts choose it (0.5.21, `find-selected-default-node`
//! and `find-best-default-node`).
//!
//! The person's choice is the `default` metadata object's
//! `default.configured.audio.sink` and `.source` -- what the Settings and
//! PipeWire's PulseAudio server write, `{"name": "<node.name>"}` -- and the
//! policy writes what is in effect beside it, `default.audio.sink` and
//! `.source`, for every program to follow. Where nothing was chosen, or the
//! chosen node is gone, the default is the node of the highest
//! `priority.session` whose route has not been told unplugged; of two alike,
//! the one the daemon made first. A node whose route is unplugged is still
//! the default where it is the only one, as a machine with one card and no
//! headphones in keeps its speakers.

/// One node a default may be, as the policy holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Candidate<'a> {
    /// Its global.
    pub id: u32,
    /// Its `node.name`.
    pub name: &'a str,
    /// Its `priority.session`.
    pub priority: i32,
    /// Whether its route is known to have nothing plugged into it.
    pub unplugged: bool,
}

/// The default among `candidates` -- every node of one media class --
/// where the person chose `configured`: its global.
#[must_use]
pub fn chosen(candidates: &[Candidate<'_>], configured: Option<&str>) -> Option<u32> {
    if let Some(configured) = configured
        && let Some(candidate) = candidates
            .iter()
            .find(|candidate| candidate.name == configured)
    {
        return Some(candidate.id);
    }
    candidates
        .iter()
        .max_by(|one, other| {
            (!one.unplugged, one.priority, std::cmp::Reverse(one.id)).cmp(&(
                !other.unplugged,
                other.priority,
                std::cmp::Reverse(other.id),
            ))
        })
        .map(|candidate| candidate.id)
}

/// The name a `default` metadata value of type `Spa:String:JSON` holds,
/// `{"name": "<node.name>"}`, as PipeWire's PulseAudio server and
/// WirePlumber write it; none for any other value.
#[must_use]
pub fn name_of(value: &str) -> Option<String> {
    atomos_json::from_str::<atomos_json::Value>(value)
        .ok()?
        .get("name")?
        .as_str()
        .map(str::to_owned)
}

/// The `default` metadata value that names the node `name`.
#[must_use]
pub fn value_of(name: &str) -> String {
    atomos_json::json!({ "name": name }).to_string()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Candidate, chosen, name_of, value_of};

    fn node(id: u32, name: &'static str, priority: i32, unplugged: bool) -> Candidate<'static> {
        Candidate {
            id,
            name,
            priority,
            unplugged,
        }
    }

    /// Verifies: REQ-MEDIAPOLICY-4. Technique: decision table, the chosen node
    /// there and gone. Oracle: specification.
    #[test]
    fn the_person_s_choice_is_the_default_while_it_is_there() {
        let nodes = [
            node(40, "speakers", 1009, false),
            node(41, "usb", 1109, false),
        ];
        assert_eq!(chosen(&nodes, Some("speakers")), Some(40));
        assert_eq!(
            chosen(&nodes, Some("gone")),
            Some(41),
            "the best, the choice gone"
        );
        assert_eq!(chosen(&nodes, None), Some(41));
    }

    /// Verifies: REQ-MEDIAPOLICY-4. Technique: decision table, a route told
    /// unplugged. Oracle: specification.
    #[test]
    fn a_node_with_nothing_plugged_in_yields_to_one_that_has() {
        let nodes = [
            node(40, "headphones", 2000, true),
            node(41, "speakers", 1009, false),
        ];
        assert_eq!(chosen(&nodes, None), Some(41));
        assert_eq!(
            chosen(&nodes[..1], None),
            Some(40),
            "the only node stays the default"
        );
    }

    /// Verifies: REQ-MEDIAPOLICY-4. Technique: boundary, two nodes of one
    /// priority, and no node. Oracle: specification.
    #[test]
    fn of_two_alike_the_older_is_the_default() {
        let nodes = [node(52, "b", 1000, false), node(48, "a", 1000, false)];
        assert_eq!(chosen(&nodes, None), Some(48));
        assert_eq!(chosen(&[], Some("a")), None);
    }

    /// Verifies: REQ-MEDIAPOLICY-4. Technique: syntax, the value's JSON and
    /// forms it refuses. Oracle: specification, the form PipeWire's PulseAudio
    /// server writes.
    #[test]
    fn a_default_s_value_is_read_and_written_as_pulseaudio_s_server_writes_it() {
        assert_eq!(
            name_of(r#"{ "name": "alsa_output.x" }"#).as_deref(),
            Some("alsa_output.x")
        );
        assert_eq!(name_of(&value_of("a \"b\"")).as_deref(), Some("a \"b\""));
        assert_eq!(name_of("42"), None);
        assert_eq!(name_of(r#"{"name": 1}"#), None);
        assert_eq!(name_of("{"), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-MEDIAPOLICY-4. Technique: property, any nodes and any
        /// choice. Oracle: invariant, the default a candidate none beats.
        /// The default is always one of the candidates, the chosen one
        /// where it is among them, else none better than it.
        #[test]
        fn the_default_is_a_candidate_and_none_beats_it(
            nodes in proptest::collection::btree_map(0..50_u32, (-5..5_i32, any::<bool>()), 0..12),
            configured in proptest::option::of(0..50_u32),
        ) {
            let names: Vec<String> = nodes.keys().map(|id| format!("n{id}")).collect();
            let candidates: Vec<Candidate<'_>> = nodes
                .iter()
                .zip(&names)
                .map(|((&id, &(priority, unplugged)), name)| Candidate { id, name, priority, unplugged })
                .collect();
            let wanted = configured.map(|id| format!("n{id}"));
            let default = chosen(&candidates, wanted.as_deref());
            prop_assert_eq!(default.is_some(), !candidates.is_empty());
            if let Some(id) = default {
                let winner = candidates.iter().find(|c| c.id == id).expect("a candidate");
                match candidates.iter().find(|c| Some(c.name) == wanted.as_deref()) {
                    Some(chosen) => prop_assert_eq!(chosen.id, id),
                    None => for other in &candidates {
                        prop_assert!((!other.unplugged, other.priority)
                            <= (!winner.unplugged, winner.priority));
                    },
                }
            }
        }
    }
}
