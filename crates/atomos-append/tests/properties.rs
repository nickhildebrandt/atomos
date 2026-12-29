// SPDX-License-Identifier: Apache-2.0

//! What holds for every file of records, not just the chosen ones:
//! payloads framed and read back are the same payloads, at the places
//! they were written; any cut of them reads as the records before the cut
//! and a torn tail where it falls; and any bytes at all are read as whole
//! records that frame back to exactly the bytes before the torn tail, or
//! refused -- never misread, never a panic.

use atomos_append::{framed, read};
use proptest::prelude::*;

/// The bytes of `payloads`, framed one after another, and where each
/// record begins.
fn written(payloads: &[Vec<u8>]) -> (Vec<u8>, Vec<usize>) {
    let mut bytes = Vec::new();
    let mut places = Vec::new();
    for payload in payloads {
        places.push(bytes.len());
        bytes.extend(framed(payload).expect("a payload within the bound"));
    }
    (bytes, places)
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    #[test]
    fn payloads_framed_read_back_whole_where_they_were_written(
        payloads in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..64), 0..16),
    ) {
        let (bytes, places) = written(&payloads);
        let read = read(&bytes).expect("records framed");
        prop_assert_eq!(read.torn, None);
        let payloads_read: Vec<&[u8]> = read.records.iter().map(|record| record.payload).collect();
        let payloads_written: Vec<&[u8]> = payloads.iter().map(Vec::as_slice).collect();
        prop_assert_eq!(payloads_read, payloads_written);
        let places_read: Vec<usize> = read.records.iter().map(|record| record.at).collect();
        prop_assert_eq!(places_read, places);
    }

    #[test]
    fn a_cut_anywhere_keeps_the_records_before_it_and_tears_the_one_it_falls_in(
        payloads in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..64), 1..8),
        cut in any::<prop::sample::Index>(),
    ) {
        let (bytes, places) = written(&payloads);
        let end = cut.index(bytes.len() + 1);
        let read = read(&bytes[..end]).expect("a cut is a crash's");
        let whole = places.iter().filter(|&&at| at < end).count();
        let torn_at = places.get(whole.saturating_sub(1)).copied();
        if places.contains(&end) || end == bytes.len() {
            prop_assert_eq!(read.torn, None);
            prop_assert_eq!(read.records.len(), whole);
        } else {
            prop_assert_eq!(read.torn, torn_at);
            prop_assert_eq!(read.records.len(), whole - 1);
        }
    }

    #[test]
    fn any_bytes_are_whole_records_and_a_torn_tail_or_refused(
        bytes in proptest::collection::vec(any::<u8>(), 0..256),
    ) {
        if let Ok(read) = read(&bytes) {
            let end = read.torn.unwrap_or(bytes.len());
            let again: Vec<u8> = read
                .records
                .iter()
                .flat_map(|record| framed(record.payload).expect("a payload read is framed again"))
                .collect();
            prop_assert_eq!(again.as_slice(), &bytes[..end]);
        }
    }
}
