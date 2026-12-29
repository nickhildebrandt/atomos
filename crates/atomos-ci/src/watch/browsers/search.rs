// SPDX-License-Identifier: Apache-2.0

//! chromestatus.com's search of its features (`/api/v0/features?q=<term>`):
//! the entries it lists, each by its id and its name. An answer that lists
//! fewer entries than it counts is cut short, and refused: an entry left
//! out of it would be an entry the watch never sees.

use serde::Deserialize;

use super::{Unreadable, answer};

/// How many entries the watch asks a search for at once: more than any
/// term it searches lists (`post-quantum` listed 3 on 2026-12-29, `TLS`
/// 51).
pub const LISTED: usize = 500;

/// An entry a search lists.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Listed {
    /// Its id.
    pub id: u64,
    /// Its name, as the search says it on the day read.
    pub name: String,
}

/// A search's answer, the fields read.
#[derive(Deserialize)]
struct Answer {
    total_count: usize,
    features: Vec<Feature>,
}

#[derive(Deserialize)]
struct Feature {
    id: u64,
    name: String,
}

/// The entries chromestatus's answer `bytes` to a search lists, in its
/// order.
///
/// # Errors
///
/// [`Unreadable`]: no answer of chromestatus's, no search's, or one that
/// lists fewer entries than it counts.
pub fn read(bytes: &[u8]) -> Result<Vec<Listed>, Unreadable> {
    let answer: Answer = answer(bytes, true)?;
    if answer.features.len() < answer.total_count {
        return Err(Unreadable::Cut {
            listed: answer.features.len(),
            counted: answer.total_count,
        });
    }
    Ok(answer
        .features
        .into_iter()
        .map(|feature| Listed {
            id: feature.id,
            name: feature.name,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    //! Searches as chromestatus answered them on 2026-12-29, each entry
    //! reduced to its id and name: `ML-DSA`, one entry; `post-quantum`,
    //! three. The oracle is the search's page for each term.

    use super::{Listed, read};

    const ML_DSA: &str =
        include_str!("../../../tests/fixtures/watch/chromestatus-search-ML-DSA.json");
    const POST_QUANTUM: &str =
        include_str!("../../../tests/fixtures/watch/chromestatus-search-post-quantum.json");

    /// Verifies: REQ-DEP-281.
    /// Technique: partition over recorded answers -- a search of one entry and
    /// of three, one of none; partition -- one that counts more than it lists,
    /// refused; one of no search.
    #[test]
    fn a_search_lists_its_entries_and_one_cut_short_is_refused() {
        assert_eq!(
            read(ML_DSA.as_bytes()),
            Ok(vec![Listed {
                id: 5_198_951_632_470_016,
                name: "Algorithm Updates in WebCrypto".to_owned(),
            }])
        );
        let ids: Vec<u64> = read(POST_QUANTUM.as_bytes())
            .expect("read")
            .iter()
            .map(|listed| listed.id)
            .collect();
        assert_eq!(
            ids,
            [
                5_198_951_632_470_016,
                5_257_822_742_249_472,
                5_749_214_348_836_864
            ]
        );
        assert_eq!(
            read(b")]}'\n{\"total_count\": 0, \"features\": []}"),
            Ok(Vec::new())
        );
        assert_eq!(
            read(
                ML_DSA
                    .replace("\"total_count\": 1", "\"total_count\": 2")
                    .as_bytes()
            )
            .map_err(|error| error.to_string()),
            Err("it lists 1 of the 2 entries it counts".to_owned())
        );
        assert!(read(b")]}'\n{\"features\": []}").is_err());
    }
}
