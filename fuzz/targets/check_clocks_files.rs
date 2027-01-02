// SPDX-License-Identifier: GPL-3.0-or-later

//! The Clocks' files of a person's state as atomos-clocks-interface reads
//! them (roadmap M22.537; decision 0138): the Clocks' `stopwatches` and
//! the alarm service's `alarms`, under `$XDG_STATE_HOME/atomos-clocks/`,
//! which any process of the person's may write. The input is read as each
//! file raw, under the files' one admission: it reads or is refused whole,
//! never a panic. What reads, written and read again, is the same records
//! -- a value of a type the records never hold is left out, as it is
//! written --, and a file whose records hold only the model's values is
//! written as the very bytes it was read from, the deterministic form
//! having one writing of each item -- a file of alarms where its map holds
//! its two lists alone: a key more is passed over, and not written again.
//!
//! Verifies: R18.2. Technique: fuzz. Oracle: invariant, relation.
//!
//! Checksums: none.

use atomos_clocks_interface::files;
use atomos_clocks_model::record::{Record, Value};

/// `records` as they are written: each value of a type the records never
/// hold left out.
fn written(records: &[Record]) -> Vec<Record> {
    records
        .iter()
        .map(|record| {
            record
                .iter()
                .filter(|(_, value)| !matches!(value, Value::Other(_)))
                .cloned()
                .collect()
        })
        .collect()
}

/// Whether `records` hold only the model's values.
fn plain(records: &[Record]) -> bool {
    written(records) == records
}

/// Whether `data`, a file of alarms, is a map of its two lists alone: a
/// key more is passed over, and not written again.
fn two_lists(data: &[u8]) -> bool {
    atomos_cbor::read(data, &files::ADMISSION)
        .is_ok_and(|read| read.value.as_map().is_some_and(|map| map.len() == 2))
}

/// One run: the input as each file.
fn exercise(data: &[u8]) {
    if let Ok(read) = files::stopwatches(data) {
        let bytes = files::stopwatches_written(&read);
        assert_eq!(
            files::stopwatches(&bytes).ok(),
            Some(written(&read)),
            "stopwatches written read back the same"
        );
        if plain(&read) {
            assert_eq!(bytes, data, "stopwatches are written as they were read");
        }
    }
    if let Ok((alarms, timers)) = files::alarms(data) {
        let bytes = files::alarms_written(&alarms, &timers);
        assert_eq!(
            files::alarms(&bytes).ok(),
            Some((written(&alarms), written(&timers))),
            "alarms and timers written read back the same"
        );
        if plain(&alarms) && plain(&timers) && two_lists(data) {
            assert_eq!(
                bytes, data,
                "alarms and timers are written as they were read"
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
