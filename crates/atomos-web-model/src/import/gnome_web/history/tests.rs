// SPDX-License-Identifier: Apache-2.0

//! The bytes a history's visits are given, bounded.

use super::{read, taken};
use crate::import::gnome_web::Error;

const HISTORY: &[u8] = include_bytes!("../../../../tests/fixtures/gnome-web/ephy-history.db");

#[test]
fn visits_naming_more_addresses_and_titles_than_are_taken_are_refused() {
    let whole = read(HISTORY).unwrap();
    let named: usize = whole
        .visits
        .iter()
        .map(|visit| visit.address.len() + visit.title.as_ref().map_or(0, String::len))
        .sum();
    assert_eq!(taken(HISTORY, named).unwrap(), whole);
    assert!(matches!(taken(HISTORY, named - 1), Err(Error::TooMuch)));
    assert_eq!(
        Error::TooMuch.to_string(),
        "the history's visits name more than 1073741824 bytes of addresses and titles"
    );
}
