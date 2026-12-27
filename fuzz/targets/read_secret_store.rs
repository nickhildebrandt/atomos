// SPDX-License-Identifier: Apache-2.0

//! The person's secret store, as `atomos-secret-service` reads it once its
//! seal opened (§7: every parser boundary; decision 0242): collections,
//! items, aliases and the confined apps' secrets, each held to its bound,
//! read or refused, never a panic.
//!
//! The format has one writing of every store: what reads is written again
//! as the very bytes it was read from, as long as the store says it is,
//! and within every bound the reader holds.
//!
//! Checksums: the store's seal, AES-256-GCM-SIV's tag under the person's
//! key, opened before the store is read; the reader behind it called
//! directly, `read`.

use atomos_secret_service::store::{MOST_APPS, MOST_COLLECTIONS, MOST_ITEMS, Store};

/// One run: read the input as a store's bytes.
fn exercise(data: &[u8]) {
    let Ok(store) = Store::read(data) else {
        return;
    };
    assert!(store.collections.len() <= MOST_COLLECTIONS);
    assert!(store.items() <= MOST_ITEMS);
    assert!(store.apps.len() <= MOST_APPS);
    assert!(
        store
            .aliases
            .values()
            .all(|id| store.collections.contains_key(id))
    );
    assert_eq!(store.length(), data.len());
    assert_eq!(store.bytes().expose_secret().as_slice(), data);
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
