// SPDX-License-Identifier: Apache-2.0

//! The store held to any key, any payload and any damage (M0.17): what it
//! reads back is what was put, or a miss -- whatever a crash, a full disk or
//! somebody else left in its directory. A key that is not a name never
//! reaches the filesystem.

use std::path::{Path, PathBuf};

use atomos_cache::{Error, Store};
use proptest::collection::vec;
use proptest::prelude::*;

/// A directory of its own for one case, removed when the case ends.
fn place() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("atomos-cache-properties-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the case's own")
}

/// Where the store keeps `key`: its first two characters a directory, the
/// rest the file.
fn kept(root: &Path, key: &str) -> PathBuf {
    root.join(&key[..2]).join(&key[2..])
}

proptest! {
    // Fewer than the tier's count: each case makes a store of its own on
    // disk and writes, damages and reads its entries there, where other
    // properties stay in memory.
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// What is put under a key is what is got back, byte for byte, and a key
    /// never put is a miss.
    #[test]
    fn what_is_put_is_got_back(
        key in "[0-9a-f]{4,64}",
        other in "[0-9a-f]{4,64}",
        payload in vec(any::<u8>(), 0..4096),
    ) {
        let root = place();
        let store = Store::open(root.path()).expect("a store");
        store.put(&key, &payload).expect("written");
        prop_assert_eq!(store.get(&key).expect("read"), Some(payload));
        if other != key {
            prop_assert_eq!(store.get(&other).expect("read"), None);
        }
    }

    /// A key that is not at least four hexadecimal characters is refused,
    /// read or written, and nothing is made for it.
    #[test]
    fn any_key_that_is_not_a_name_is_refused(key in "\\PC{0,12}") {
        prop_assume!(!(key.len() >= 4 && key.chars().all(|c| c.is_ascii_hexdigit())));
        let root = place();
        let store = Store::open(root.path()).expect("a store");
        let read = store.get(&key);
        prop_assert!(matches!(read, Err(Error::BadKey { .. })), "{read:?}");
        let written = store.put(&key, b"payload");
        prop_assert!(matches!(written, Err(Error::BadKey { .. })), "{written:?}");
    }

    /// An entry cut short anywhere -- a crash before its bytes all reached
    /// the disk -- or whose header was changed is a miss, never a payload
    /// read wrong; and the store goes on, a put over it read back whole.
    #[test]
    fn an_entry_cut_short_or_marked_otherwise_is_a_miss(
        key in "[0-9a-f]{4,64}",
        payload in vec(any::<u8>(), 1..2048),
        cut in any::<usize>(),
        at in 0usize..8,
        byte in any::<u8>(),
    ) {
        let root = place();
        let store = Store::open(root.path()).expect("a store");
        store.put(&key, &payload).expect("written");
        let file = kept(root.path(), &key);
        let whole = std::fs::read(&file).expect("the entry");

        std::fs::write(&file, &whole[..cut % whole.len()]).expect("cut short");
        prop_assert_eq!(store.get(&key).expect("read"), None);

        let mut marked = whole.clone();
        prop_assume!(marked[at] != byte);
        marked[at] = byte;
        std::fs::write(&file, &marked).expect("marked otherwise");
        prop_assert_eq!(store.get(&key).expect("read"), None);

        store.put(&key, &payload).expect("written again");
        prop_assert_eq!(store.get(&key).expect("read"), Some(payload));
    }
}
