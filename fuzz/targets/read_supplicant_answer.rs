// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-WIFI-6. Technique: fuzz. Oracle: invariant (what is read
//! holds every bound its reader states).
//!
//! What `wpa_supplicant` answers a request with over a card's control
//! socket (§7: every parser boundary; roadmap M21.12; decision 0243, point
//! 1 as amended 2027-01-02): one datagram read by each reader of
//! `atomos_network_manager::supplicant::answer` -- a reply, an added
//! network's number, `STATUS`, a BSS's record and its elements,
//! `GET_CAPABILITY`'s words and its `supported` or `not supported`. A
//! BSS's elements are what anyone in radio range writes, relayed in
//! hexadecimal.
//!
//! What reads holds every bound the readers state: an answer within
//! 4,096 bytes, elements within the 2,045 bytes such an answer holds,
//! words within their length and count.
//!
//! Checksums: none.

use atomos_network_manager::supplicant::answer::{self, LONGEST_ANSWER, LONGEST_WORD, MOST_WORDS};

/// The most elements an answer holds: `ie=`, two digits a byte and the
/// newline within [`LONGEST_ANSWER`].
const MOST_ELEMENTS: usize = (LONGEST_ANSWER - 4) / 2;

/// One run: the datagram read by every reader of an answer.
fn exercise(data: &[u8]) {
    let within = data.len() <= LONGEST_ANSWER;
    if answer::read_reply(data).is_ok() || answer::read_network(data).is_ok() {
        assert!(within);
    }
    if let Ok(status) = answer::read_status(data) {
        assert!(within);
        assert!(
            status
                .key_management
                .as_ref()
                .is_none_or(|word| word.len() <= LONGEST_WORD)
        );
    }
    if let Ok(Some(bss)) = answer::read_bss(data) {
        assert!(within);
        assert_eq!(bss.privacy(), bss.capabilities & 0x10 != 0);
    }
    if let Ok(Some(elements)) = answer::read_elements(data) {
        assert!(elements.len() <= MOST_ELEMENTS);
    }
    if answer::read_supported(data).is_ok() {
        assert!(within);
    }
    if let Ok(words) = answer::read_capability(data) {
        assert!(words.len() <= MOST_WORDS);
        assert!(words.iter().all(|word| word.len() <= LONGEST_WORD));
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
