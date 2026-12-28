// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share: a page's entry made, and a
//! file's bytes searched for a marker.

use atomos_web_model::address::{Address, Origin};
use atomos_web_model::session::{Entry, PageState};

/// The page `https://<host>/`, titled `title`.
pub(crate) fn entry(host: &str, title: &str) -> Entry {
    Entry {
        address: Address::new(
            &format!("https://{host}/"),
            Some(Origin::new("https", host, 443).expect("an origin")),
        )
        .expect("an address"),
        title: Some(title.to_owned()),
        state: PageState::default(),
    }
}

/// Whether `bytes` hold `marker` anywhere.
pub(crate) fn holds(bytes: &[u8], marker: &str) -> bool {
    bytes
        .windows(marker.len())
        .any(|window| window == marker.as_bytes())
}
