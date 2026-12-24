// SPDX-License-Identifier: Apache-2.0

//! A call to `de.ts13.atomos.Forecasts` as `atomos-forecasts` reads it (§7:
//! every parser boundary; decision 0206): a Varlink message at most 4 KiB,
//! `Forecast` or `Held` with a position on the Earth and nothing else.
//!
//! What reads is a cell whose centre is its own cell's, written with two
//! decimals at most -- the one place MET is ever asked for.
//!
//! Checksums: none.

use atomos_forecasts::cell::Cell;
use atomos_forecasts::interface::{Request, read};

/// One run: read the input as one call.
fn exercise(data: &[u8]) {
    let Ok(request) = read(data) else {
        return;
    };
    let (Request::Forecast(cell) | Request::Held(cell)) = request;
    assert_eq!(
        Cell::centred_at(cell.latitude(), cell.longitude()),
        Some(cell)
    );
    let query = cell.query();
    for (_, value) in query.split('&').filter_map(|pair| pair.split_once('=')) {
        assert!(
            value
                .split_once('.')
                .is_none_or(|(_, decimals)| decimals.len() <= 2),
            "{query}"
        );
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
