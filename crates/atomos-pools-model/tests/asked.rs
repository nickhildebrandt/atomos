// SPDX-License-Identifier: Apache-2.0

//! What a unit asks the program, read from its words: the claim's question
//! of the GUID kept -- a verb of its own -- and an act, the creation among
//! them, whatever the pool is named (Q-370; the review of 2026-12-23, 8).

use atomos_pools_model::acts::Act;
use atomos_pools_model::{Asked, Pool, Unasked};

/// `words` owned.
fn arguments(words: &[&str]) -> Vec<String> {
    words.iter().map(|word| (*word).to_owned()).collect()
}

/// Verifies: REQ-ZFS-9. Technique: equivalence partitioning of the
/// question's words and of the creation's, and error guessing of each
/// malformed one. Oracle: specification (the crate's page).
#[test]
fn what_is_asked_is_the_guid_kept_or_an_act() {
    assert_eq!(
        Asked::of(&arguments(&["recorded", "data", "internal"])),
        Ok(Asked {
            pool: "data".to_owned(),
            external: false
        })
    );
    assert_eq!(
        Asked::of(&arguments(&["recorded", "data", "external"])),
        Ok(Asked {
            pool: "data".to_owned(),
            external: true
        })
    );
    assert_eq!(
        Act::of(&arguments(&["create", "data", "2", "1", "internal"])),
        Some(Act::Create {
            pool: Pool {
                name: "data".to_owned(),
                disks: 2,
                survives: 1,
                external: false,
            },
            properties: Vec::new(),
            planned: Vec::new(),
        })
    );
    // A pool named as a member is carried, or as the question's verb, is a
    // pool like any: its acts are never read as the recorded question
    // (review 2026-12-23, 8), nor the question as an act.
    for named_so in ["internal", "external", "recorded", "create"] {
        for act in ["trim", "scrub", "health"] {
            let words = arguments(&[act, named_so]);
            assert!(Asked::of(&words).is_err(), "{act} {named_so}");
            assert!(Act::of(&words).is_some(), "{act} {named_so}");
        }
        let question = arguments(&["recorded", named_so, "internal"]);
        assert_eq!(
            Asked::of(&question),
            Ok(Asked {
                pool: named_so.to_owned(),
                external: false
            })
        );
        assert_eq!(Act::of(&question), None, "{named_so}");
    }
    let long = "l".repeat(33);
    for refused in [
        vec![],
        vec!["data"],
        vec!["data", "internal"],
        vec!["recorded", "", "internal"],
        vec!["recorded", "da:ta", "internal"],
        vec!["recorded", &long, "internal"],
        vec!["recorded", "data", "usb"],
        vec!["told", "data", "internal"],
        vec!["data", "2", "1", "internal"],
        vec!["data", "2", "1", "internal", "17"],
        vec!["create", "data", "2", "1", "internal"],
    ] {
        let asked = arguments(&refused);
        assert_eq!(
            Asked::of(&asked),
            Err(Unasked(asked.clone())),
            "{refused:?}"
        );
    }
}
