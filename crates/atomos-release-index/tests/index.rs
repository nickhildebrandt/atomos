// SPDX-License-Identifier: Apache-2.0

//! The release index signed through its typed requests and read back by a
//! reader's checks (decision 0300; roadmap M24.7). Each test names its
//! requirement, its technique and its oracle; the oracles are TUF 1.0.37's
//! client workflow (§5.4, §5.5) and its attacks (§1.5.2) as the crate's
//! documentation restricts them, never the current output.

use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atomos_cryptography::digest::{self, Pinned};
use atomos_cryptography::signature::SigningKey;
use atomos_ledger::key::{Composite, Distrusted, Verifier};
use atomos_ledger::store::{Created, Directory, Store as _};
use atomos_release_index::Word;
use atomos_release_index::index::{Component, Entry, Pack};
use atomos_release_index::layout;
use atomos_release_index::sign::{
    Declined, INDEX_LIFETIME, Kept, SignIndex, SignTimestamp, TIMESTAMP_LIFETIME,
};
use atomos_release_index::timestamp;
use atomos_release_index::trust;
use atomos_release_index::verify::{self, Seen, TIMESTAMP_LARGEST, Unverified};
use atomos_secret::Key;
use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

/// The moment the tests sign at: 2026-12-24 06:00 UTC.
const NOW: u64 = 1_798_092_000;

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

/// The release key `seed` makes, named as a tree trusts it ([`trust::KEY`]).
fn signer(seed: u8) -> Composite {
    Composite::new(trust::KEY, &Key::new(Box::new([seed; 32]))).expect("a key")
}

fn trusting(signer: &Composite) -> Vec<Verifier> {
    vec![Verifier::of(signer).expect("a verifier")]
}

fn word(text: &str) -> Word {
    Word::new(text).expect("a word")
}

fn recipes(released: &[u64]) -> BTreeMap<Word, Entry> {
    released
        .iter()
        .enumerate()
        .map(|(number, released)| {
            (
                word(&format!("recipe{number}")),
                Entry {
                    version: word("1.0"),
                    released: *released,
                    kept_under: [3; 32],
                    sha256: [4; 32],
                },
            )
        })
        .collect()
}

fn request(released: &[u64]) -> SignIndex {
    SignIndex {
        recipes: recipes(released),
        packs: BTreeMap::new(),
    }
}

/// The line the tests sign and follow.
fn base() -> Word {
    word("base")
}

/// What a signer keeps of the line it never signed.
fn kept() -> Kept {
    Kept::new(base())
}

/// The newest index of the line, read through `stamp` at `now`.
fn newest(
    stamp: &str,
    index: &str,
    trusted: &[Verifier],
    now: u64,
    seen: Seen,
) -> Result<(atomos_release_index::index::Index, Seen), Unverified> {
    verify::newest(&base(), (stamp, index), trusted, at(now), seen)
}

/// Requirement: the release signer signs an index and its timestamp, and a
/// reader takes the newest index through the timestamp (M24.7).
/// Technique: state-based, one signing of each. Oracle: TUF §5.4-5.5 --
/// what was signed is what is read, with the signer's own version and
/// expiry, and the kept state holds both notes.
#[test]
fn a_signed_index_is_taken_through_its_timestamp() {
    let mut signer = signer(1);
    let trusted = trusting(&signer);
    let mut kept = kept();
    let index = request(&[1_796_135_136, 1_797_362_165])
        .signed(&mut kept, &mut signer, at(NOW))
        .expect("signed");
    let stamp = SignTimestamp
        .signed(&mut kept, &mut signer, at(NOW))
        .expect("signed");
    assert_eq!(
        (kept.line().as_str(), kept.index(), kept.timestamp()),
        ("base", Some(index.as_str()), Some(stamp.as_str()))
    );
    let (read, seen) = newest(&stamp, &index, &trusted, NOW + 60, Seen::default()).expect("newest");
    assert_eq!((read.line().as_str(), read.version()), ("base", 1));
    assert_eq!(read.expires(), NOW + INDEX_LIFETIME);
    assert_eq!(read.recipes(), &recipes(&[1_796_135_136, 1_797_362_165]));
    assert_eq!(
        seen,
        Seen {
            timestamp: 1,
            index: 1
        }
    );
    let timestamp = verify::timestamp(&stamp, &trusted).expect("a timestamp");
    assert_eq!(timestamp.expires, NOW + TIMESTAMP_LIFETIME);
    assert!(timestamp.index.names(&index));
    assert!(verify::pinned(&index, &trusted, &timestamp::pin(&index)).is_ok());
}

/// Verifies: REQ-RELEASE-122. Technique: partition. Oracle: specification.
///
/// An own atomos is the same tree with its maker's release key file, and
/// its programs trust that key alone (decision 0429, the owner's
/// D-20261225-0931-2): two trees -- atomos's and a maker's, each with its
/// key file -- each take the index their own key signed and refuse the
/// other's as signed by no key they trust.
#[test]
fn a_tree_takes_the_index_its_own_key_file_names_and_refuses_another_tree_s() {
    let file = |seed: u8| {
        let public = SigningKey::from_seed(&Key::new(Box::new([seed; 32])))
            .expect("a key")
            .public();
        format!(
            "The release key's public half.\n{}",
            public.to_pem().expect("written")
        )
    };
    let trusting_file = |seed: u8| -> Vec<Verifier> {
        trust::read(&file(seed))
            .expect("a key file")
            .into_iter()
            .collect()
    };
    let (atomos, own) = (trusting_file(1), trusting_file(2));
    let index = |seed: u8| {
        request(&[1_796_135_136])
            .signed(&mut kept(), &mut signer(seed), at(NOW))
            .expect("signed")
    };
    let (of_atomos, of_own) = (index(1), index(2));
    for (trusted, taken, refused) in [(&atomos, &of_atomos, &of_own), (&own, &of_own, &of_atomos)] {
        assert_eq!(
            verify::index(taken, trusted).expect("taken").line(),
            &base()
        );
        assert!(matches!(
            verify::index(refused, trusted),
            Err(Unverified::Distrusted {
                what: "index",
                cause: Distrusted::Untrusted
            })
        ));
    }
}

proptest! {
    // Each case signs two indexes with ML-DSA-87 and P-384: a quarter of
    // a tier's cases covers sets of one to eleven releases.
    #![proptest_config(atomos_testkit::properties::with_cases(64))]

    /// Requirement: the image's `SOURCE_DATE_EPOCH` is the index's date (Q-277
    /// as amended by decision 0300), the newest release it holds, and an index
    /// signed again for its expiry alone keeps it. Technique: property, and
    /// metamorphic (the same recipes signed again later under the next version
    /// give the same date). Oracle: the maximum of the releases.
    #[test]
    fn the_epoch_is_the_index_s_date_the_newest_release_it_holds(
        released in proptest::collection::vec(0..NOW, 1..12),
        later in 1..INDEX_LIFETIME,
    ) {
        let mut signer = signer(2);
        let trusted = trusting(&signer);
        let mut kept = kept();
        let first = request(&released)
            .signed(&mut kept, &mut signer, at(NOW))
            .expect("signed");
        let again = request(&released)
            .signed(&mut kept, &mut signer, at(NOW + later))
            .expect("signed again");
        let first = verify::index(&first, &trusted).expect("an index");
        let again = verify::index(&again, &trusted).expect("an index");
        let newest = released.iter().copied().max().expect("one at least");
        prop_assert_eq!(first.date(), newest);
        prop_assert_eq!(again.date(), first.date());
        prop_assert_eq!(again.version(), first.version() + 1);
        prop_assert!(again.expires() > first.expires());
    }
}

/// An index of one release and its timestamp, both signed at [`NOW`] by
/// the signer of seed 3; that signer, the keys that verify them, and what
/// the signer kept.
fn signed_at_now() -> (Composite, Vec<Verifier>, Kept, String, String) {
    let mut signer = signer(3);
    let trusted = trusting(&signer);
    let mut kept = kept();
    let index = request(&[NOW - 10])
        .signed(&mut kept, &mut signer, at(NOW))
        .expect("signed");
    let stamp = SignTimestamp
        .signed(&mut kept, &mut signer, at(NOW))
        .expect("signed");
    (signer, trusted, kept, index, stamp)
}

proptest! {
    // Each case signs an index and a timestamp and verifies two composite
    // signatures: half a tier's cases cover the sixty days around both
    // expiries.
    #![proptest_config(atomos_testkit::properties::with_cases(128))]

    /// Requirement: an expired index is refused as the newest, and so is an
    /// expired timestamp; a pinned index is taken whatever its expiry, since
    /// an expired index never stops a build. Technique: property over the
    /// reader's clock, boundary value at the expiry's second. Oracle: TUF
    /// §5.4.4 and §5.5.6 -- expired from the expiry on.
    #[test]
    fn an_index_or_timestamp_is_refused_from_its_expiry_on_and_a_pin_never(
        after in 0..2 * INDEX_LIFETIME,
    ) {
        let (_, trusted, _, index, stamp) = signed_at_now();
        let pin = timestamp::pin(&index);
        let taken = newest(&stamp, &index, &trusted, NOW + after, Seen::default());
        if after < TIMESTAMP_LIFETIME {
            prop_assert!(taken.is_ok(), "{taken:?}");
        } else {
            prop_assert_eq!(
                taken.expect_err("expired"),
                Unverified::Expired {
                    what: "timestamp",
                    expires: NOW + TIMESTAMP_LIFETIME,
                    now: NOW + after,
                }
            );
        }
        let alone = verify::index(&index, &trusted)
            .and_then(|read| verify::unexpired(read, at(NOW + after)));
        prop_assert_eq!(alone.is_ok(), after < INDEX_LIFETIME);
        prop_assert!(verify::pinned(&index, &trusted, &pin).is_ok());
    }
}

/// Requirement: as the property above, at the expiries' seconds: a
/// timestamp refused from its expiry on, and an index refused by its own
/// expiry where its timestamp outlives it. Technique: boundary value at
/// the expiry's second. Oracle: TUF §5.4.4 and §5.5.6 -- expired from the
/// expiry on.
#[test]
fn an_expired_index_or_timestamp_is_refused_and_a_pinned_index_is_not() {
    let (mut signer, trusted, mut kept, index, stamp) = signed_at_now();
    let pin = timestamp::pin(&index);
    // The second the timestamp expires, and the one before.
    assert!(
        newest(
            &stamp,
            &index,
            &trusted,
            NOW + TIMESTAMP_LIFETIME - 1,
            Seen::default()
        )
        .is_ok()
    );
    assert!(matches!(
        newest(
            &stamp,
            &index,
            &trusted,
            NOW + TIMESTAMP_LIFETIME,
            Seen::default()
        ),
        Err(Unverified::Expired {
            what: "timestamp",
            ..
        })
    ));
    // A timestamp signed late in the index's month outlives it: the index
    // is refused by its own expiry.
    let late = SignTimestamp
        .signed(&mut kept, &mut signer, at(NOW + INDEX_LIFETIME - 60))
        .expect("signed");
    assert!(matches!(
        newest(
            &late,
            &index,
            &trusted,
            NOW + INDEX_LIFETIME,
            Seen::default()
        ),
        Err(Unverified::Expired { what: "index", .. })
    ));
    // A pinned index long expired.
    assert!(verify::pinned(&index, &trusted, &pin).is_ok());
    assert_eq!(
        verify::pinned(&index, &trusted, &Pinned::read([0; 64])).expect_err("another pin"),
        Unverified::Unpinned
    );
}

/// Requirement: no source hands a reader an older note than it has seen,
/// or another index beside a timestamp. Technique: error guessing after
/// TUF's attacks -- rollback, mix-and-match -- with boundary values at the
/// versions seen. Oracle: TUF §1.5.2 and §5.4-5.5.
#[test]
fn rollback_and_mix_and_match_are_refused() {
    let mut signer = signer(4);
    let trusted = trusting(&signer);
    let mut kept = kept();
    let first = request(&[NOW - 50])
        .signed(&mut kept, &mut signer, at(NOW))
        .expect("signed");
    let second = request(&[NOW - 50, NOW - 40])
        .signed(&mut kept, &mut signer, at(NOW))
        .expect("signed");
    let stamp = SignTimestamp
        .signed(&mut kept, &mut signer, at(NOW))
        .expect("signed");
    let newest = |stamp: &str, index: &str, seen| newest(stamp, index, &trusted, NOW + 1, seen);
    assert_eq!(
        newest(&stamp, &first, Seen::default()).expect_err("mixed"),
        Unverified::Unnamed {
            named: 2,
            size: second.len() as u64
        }
    );
    assert_eq!(
        newest(
            &stamp,
            &second,
            Seen {
                timestamp: 2,
                index: 0
            }
        )
        .expect_err("rolled back"),
        Unverified::Rollback {
            what: "timestamp",
            version: 1,
            seen: 2
        }
    );
    assert_eq!(
        newest(
            &stamp,
            &second,
            Seen {
                timestamp: 1,
                index: 3
            }
        )
        .expect_err("rolled back"),
        Unverified::Rollback {
            what: "index",
            version: 2,
            seen: 3
        }
    );
    assert!(
        newest(
            &stamp,
            &second,
            Seen {
                timestamp: 1,
                index: 2
            }
        )
        .is_ok()
    );
}

/// Requirement: a reader of a line takes no other line's notes, no note of
/// another kind or key, no changed note, and reads no timestamp past its
/// bound. Technique: error guessing after TUF's attacks -- wrong software,
/// a note under the other namespace, an untrusted key, a changed byte,
/// endless data. Oracle: TUF §1.5.2, the namespaces of RFC 10073 section
/// 3.2, and the bound of hostupdate §4.3.
#[test]
fn another_line_kind_or_key_and_endless_data_are_refused() {
    let mut signer = signer(9);
    let trusted = trusting(&signer);
    let mut kept = kept();
    let second = request(&[NOW - 50])
        .signed(&mut kept, &mut signer, at(NOW))
        .expect("signed");
    let stamp = SignTimestamp
        .signed(&mut kept, &mut signer, at(NOW))
        .expect("signed");
    let newest = |stamp: &str, index: &str, seen| newest(stamp, index, &trusted, NOW + 1, seen);
    // The same key's notes of another line, which a reader of this line
    // never takes.
    let mut elsewhere = Kept::new(word("other"));
    let theirs = request(&[NOW - 50])
        .signed(&mut elsewhere, &mut signer, at(NOW))
        .expect("signed");
    let their_stamp = SignTimestamp
        .signed(&mut elsewhere, &mut signer, at(NOW))
        .expect("signed");
    assert_eq!(
        newest(&their_stamp, &theirs, Seen::default()).expect_err("another line"),
        Unverified::Line {
            what: "timestamp",
            found: "other".to_owned(),
            line: "base".to_owned()
        }
    );
    // The index as a timestamp, and the timestamp as an index: a note of
    // one kind is no note of the other.
    assert!(matches!(
        newest(&second, &second, Seen::default()),
        Err(Unverified::Distrusted {
            what: "timestamp",
            ..
        })
    ));
    assert!(matches!(
        verify::index(&stamp, &trusted),
        Err(Unverified::Distrusted { what: "index", .. })
    ));
    // Another key's notes, and one changed byte.
    let other = trusting(&self::signer(5));
    assert!(matches!(
        verify::index(&second, &other),
        Err(Unverified::Distrusted { what: "index", .. })
    ));
    let changed = second.replacen("version 1", "version 3", 1);
    assert!(matches!(
        verify::index(&changed, &trusted),
        Err(Unverified::Distrusted { what: "index", .. })
    ));
    assert!(matches!(
        verify::index("no note", &trusted),
        Err(Unverified::Note { what: "index", .. })
    ));
    // A timestamp past its bound is not read.
    let endless = format!("{stamp}{}", " ".repeat(TIMESTAMP_LARGEST));
    assert_eq!(
        newest(&endless, &second, Seen::default()).expect_err("too large"),
        Unverified::Large {
            what: "timestamp",
            bytes: endless.len(),
            largest: TIMESTAMP_LARGEST
        }
    );
}

/// Requirement: the signer checks every condition of the index itself from
/// its own kept state (decision 0300 point 8): no release from its future,
/// no date behind the last index's, a timestamp only over its newest index
/// while it lasts, each version one above its last, and a kept state only
/// of its own key and line. Technique: decision table, one condition false
/// per row. Oracle: the conditions of the crate's `sign` module.
#[test]
fn the_signer_declines_each_request_whose_condition_does_not_hold() {
    let mut signer = signer(6);
    let own = trusting(&signer);
    let mut kept = kept();
    assert!(matches!(
        SignTimestamp.signed(&mut kept, &mut signer, at(NOW)),
        Err(Declined::Unindexed { line }) if line == "base"
    ));
    assert!(matches!(
        request(&[NOW + 1]).signed(&mut kept, &mut signer, at(NOW)),
        Err(Declined::Future { released, now: NOW, .. }) if released == NOW + 1
    ));
    assert!(matches!(
        request(&[]).signed(&mut kept, &mut signer, at(NOW)),
        Err(Declined::Empty)
    ));
    assert_eq!(kept.index(), None, "nothing declined is kept");
    let first = request(&[NOW - 5])
        .signed(&mut kept, &mut signer, at(NOW))
        .expect("signed");
    assert!(matches!(
        request(&[NOW - 6]).signed(&mut kept, &mut signer, at(NOW)),
        Err(Declined::Earlier { date, last }) if date == NOW - 6 && last == NOW - 5
    ));
    assert_eq!(kept.index(), Some(first.as_str()));
    let second = request(&[NOW])
        .signed(&mut kept, &mut signer, at(NOW))
        .expect("signed");
    let stamp = SignTimestamp
        .signed(&mut kept, &mut signer, at(NOW))
        .expect("signed");
    // The timestamp names the newest index, never one a request holds back.
    let named = verify::timestamp(&stamp, &own).expect("a timestamp");
    assert!(named.index.names(&second) && named.index.version == 2);
    let next = SignTimestamp
        .signed(&mut kept, &mut signer, at(NOW + 3600))
        .expect("signed");
    assert_eq!(
        verify::timestamp(&next, &own).expect("a timestamp").version,
        2
    );
    assert!(matches!(
        SignTimestamp.signed(&mut kept, &mut signer, at(NOW + INDEX_LIFETIME)),
        Err(Declined::Expired { expires, .. }) if expires == NOW + INDEX_LIFETIME
    ));
    // Restored from the store: the signer's own notes of the line alone.
    let restored = Kept::restored(base(), kept.index(), kept.timestamp(), &own).expect("restored");
    assert_eq!(restored, kept);
    assert_eq!(
        Kept::restored(base(), None, None, &own).expect("new"),
        self::kept()
    );
    let mut stranger = self::signer(7);
    let mut theirs = self::kept();
    let foreign = request(&[NOW - 5])
        .signed(&mut theirs, &mut stranger, at(NOW))
        .expect("signed");
    assert!(matches!(
        Kept::restored(base(), Some(&foreign), None, &own),
        Err(Declined::Unverified {
            what: "kept index",
            ..
        })
    ));
    assert!(matches!(
        Kept::restored(base(), Some(&first), Some(&foreign), &own),
        Err(Declined::Unverified {
            what: "kept timestamp",
            ..
        })
    ));
    assert!(matches!(
        Kept::restored(word("other"), Some(&first), None, &own),
        Err(Declined::Line { kept, line }) if kept == "base" && line == "other"
    ));
    assert!(matches!(
        Kept::restored(base(), Some(&first), Some(&next), &own),
        Err(Declined::Inconsistent)
    ));
    assert!(matches!(
        Kept::restored(base(), None, Some(&next), &own),
        Err(Declined::Inconsistent)
    ));
    let mut other_line = Kept::new(word("other"));
    let theirs_index = request(&[NOW])
        .signed(&mut other_line, &mut signer, at(NOW))
        .expect("signed");
    let theirs_stamp = SignTimestamp
        .signed(&mut other_line, &mut signer, at(NOW))
        .expect("signed");
    assert!(matches!(
        Kept::restored(base(), Some(&second), Some(&theirs_stamp), &own),
        Err(Declined::Line { kept, .. }) if kept == "other"
    ));
    assert!(theirs_index.contains("line other"));
    assert!(
        atomos_error::said(&Declined::Earlier { date: 1, last: 2 }).contains(
            "pin it in its recipe and commit that to atomos, so that atomos's own programs, built \
             from that commit, date the index forward"
        )
    );
}

/// Requirement: a reader takes from a note only what the release key
/// signed in that note's form, and takes the newest index only where the
/// timestamp names its version and line as well as its bytes -- whatever
/// a key's holder signed by other means than the signer's requests.
/// Technique: error guessing, notes signed directly under each namespace
/// with one field wrong. Oracle: TUF §5.5.2-5.5.3 (the snapshot's version
/// is the one the timestamp lists) and the formats of `index` and
/// `timestamp`.
#[test]
fn a_note_signed_outside_the_requests_is_held_to_the_same_checks() {
    use atomos_cryptography::signature::Namespace;
    use atomos_ledger::key::signed;
    use atomos_release_index::index::Index;
    use atomos_release_index::timestamp::{Named, Timestamp};

    let mut signer = signer(8);
    let trusted = trusting(&signer);
    let stamp_of = |index: &str, line: &str, version: u64| {
        let timestamp = Timestamp {
            line: word(line),
            version: 1,
            expires: NOW + 3600,
            index: Named {
                version,
                ..Named::of(4, index)
            },
        };
        signed(
            timestamp.text(),
            Namespace::ReleaseTimestamp,
            &mut self::signer(8),
        )
        .expect("signed")
    };
    let of_line = |line: &str| {
        let index = Index::new(
            word(line),
            4,
            NOW + 3600,
            recipes(&[NOW - 9]),
            BTreeMap::new(),
        )
        .expect("an index");
        signed(index.text(), Namespace::ReleaseIndex, &mut self::signer(8)).expect("signed")
    };
    let index = of_line("base");
    let taken = |stamp: &str, index: &str| newest(stamp, index, &trusted, NOW, Seen::default());
    assert!(taken(&stamp_of(&index, "base", 4), &index).is_ok());
    assert_eq!(
        taken(&stamp_of(&index, "base", 5), &index).expect_err("another version"),
        Unverified::Unnamed {
            named: 5,
            size: index.len() as u64
        }
    );
    // A timestamp of this line naming another line's index.
    let elsewhere = of_line("other");
    assert_eq!(
        taken(&stamp_of(&elsewhere, "base", 4), &elsewhere).expect_err("another line"),
        Unverified::Line {
            what: "index",
            found: "other".to_owned(),
            line: "base".to_owned()
        }
    );
    // Signed under its namespace, and not its form.
    let not_an_index = signed(
        "an index\n".to_owned(),
        Namespace::ReleaseIndex,
        &mut signer,
    )
    .expect("signed");
    assert!(matches!(
        verify::index(&not_an_index, &trusted),
        Err(Unverified::Index(_))
    ));
    let not_a_timestamp = signed(
        "a timestamp\n".to_owned(),
        Namespace::ReleaseTimestamp,
        &mut signer,
    )
    .expect("signed");
    assert!(matches!(
        verify::timestamp(&not_a_timestamp, &trusted),
        Err(Unverified::Timestamp(_))
    ));
    // Each refusal says which note and why.
    let said = atomos_error::said(
        &newest(
            &stamp_of(&index, "base", 4),
            &index,
            &trusted,
            NOW + 7200,
            Seen::default(),
        )
        .expect_err("expired"),
    );
    assert!(said.contains("the timestamp expired at"), "{said}");
}

/// Two packs of a release: each a table of contents of `length` bytes and
/// what follows it, by the SHA-256 of that table.
fn packs_of() -> Vec<(Component, Pack, Vec<u8>)> {
    [
        ("atomos", "generic", 40_usize, 7_u8),
        ("kernel", "zfs", 25, 9),
    ]
    .into_iter()
    .map(|(name, variant, length, fill)| {
        let mut bytes = vec![fill; length];
        bytes.extend_from_slice(b"the runs");
        (
            Component {
                name: word(name),
                variant: word(variant),
            },
            Pack {
                version: word("1.0"),
                contents: digest::content(&bytes[..length]),
                length: length as u64,
            },
            bytes,
        )
    })
    .collect()
}

/// The pack reader's word on a pack of [`packs_of`] -- the stand-in of
/// `atomos_image::squashfs::pack::unpack`, which this crate does not link:
/// whole where what follows its table is the runs it was made with.
fn whole(bytes: &[u8], named: &[u8; 32]) -> Result<(), std::io::Error> {
    if bytes.ends_with(b"the runs") {
        Ok(())
    } else {
        Err(std::io::Error::other(format!(
            "the runs of {} are not whole",
            atomos_hexadecimal::encode(named)
        )))
    }
}

/// An index of one release and `packs`, signed at [`NOW`] by the signer of
/// seed 4, and the keys that verify it.
fn signed_with_packs(packs: &[(Component, Pack, Vec<u8>)]) -> (String, Vec<Verifier>) {
    let mut signer = signer(4);
    let trusted = trusting(&signer);
    let mut kept = kept();
    let note = SignIndex {
        recipes: recipes(&[NOW - 10]),
        packs: packs
            .iter()
            .map(|(component, pack, _)| (component.clone(), pack.clone()))
            .collect(),
    }
    .signed(&mut kept, &mut signer, at(NOW))
    .expect("signed");
    (note, trusted)
}

/// Requirement: the signed index names the release's packs, changing
/// nothing of its date, expiry or signing (decision 0306, M2.23), and a
/// reader refuses it past its expiry and below the version it has seen.
/// Technique: state transition -- signed, read, expired, rolled back.
/// Oracle: TUF §5.4-5.5 as the crate restricts them; the date the recipes'.
#[test]
fn an_index_with_packs_is_signed_and_refused_past_its_expiry_and_below_the_version_seen() {
    let packs = packs_of();
    let mut signer = signer(5);
    let trusted = trusting(&signer);
    let mut kept = kept();
    let request = |kept: &mut Kept, signer: &mut Composite, now: u64| {
        SignIndex {
            recipes: recipes(&[NOW - 10]),
            packs: packs
                .iter()
                .map(|(component, pack, _)| (component.clone(), pack.clone()))
                .collect(),
        }
        .signed(kept, signer, at(now))
        .expect("signed")
    };
    let first = request(&mut kept, &mut signer, NOW);
    let read = verify::index(&first, &trusted).expect("an index");
    assert_eq!(read.packs().len(), 2);
    assert_eq!(read.date(), NOW - 10);
    assert_eq!(read.expires(), NOW + INDEX_LIFETIME);
    let stamp = SignTimestamp
        .signed(&mut kept, &mut signer, at(NOW))
        .expect("stamped");
    assert!(newest(&stamp, &first, &trusted, NOW + 60, Seen::default()).is_ok());
    // Past its expiry, by its own clock.
    assert!(matches!(
        verify::index(&first, &trusted)
            .and_then(|read| verify::unexpired(read, at(NOW + INDEX_LIFETIME))),
        Err(Unverified::Expired { what: "index", .. })
    ));
    // Below the version the reader has seen: the line's next index taken,
    // then the first offered again.
    let second = request(&mut kept, &mut signer, NOW + 60);
    let stamp = SignTimestamp
        .signed(&mut kept, &mut signer, at(NOW + 60))
        .expect("stamped");
    let (_, seen) = newest(&stamp, &second, &trusted, NOW + 120, Seen::default()).expect("newest");
    assert_eq!(seen.index, 2);
    let old_stamp = timestamp::Timestamp {
        line: base(),
        version: 3,
        expires: NOW + 3600,
        index: timestamp::Named::of(1, &first),
    };
    let old_stamp = atomos_ledger::key::signed(
        old_stamp.text(),
        atomos_cryptography::signature::Namespace::ReleaseTimestamp,
        &mut signer,
    )
    .expect("signed");
    assert_eq!(
        newest(&old_stamp, &first, &trusted, NOW + 120, seen).expect_err("rolled back"),
        Unverified::Rollback {
            what: "index",
            version: 1,
            seen: 2
        }
    );
}

/// Requirement: a release is published as `index/<line>/<version>` and
/// `packs/<sha256>` through the write-once store, every pack before its
/// index, and published again it is no change (decision 0306, M9.28).
/// Technique: round trip through a directory store. Oracle: the store's
/// bytes under the layout's keys.
#[test]
fn a_release_is_published_as_its_index_and_its_packs_under_their_digests() {
    let packs = packs_of();
    let (note, trusted) = signed_with_packs(&packs);
    let directory = tempfile::tempdir().expect("a directory");
    let store = Directory::open(directory.path()).expect("a store");
    let given: BTreeMap<[u8; 32], &[u8]> = packs
        .iter()
        .map(|(_, pack, bytes)| (pack.contents, bytes.as_slice()))
        .collect();
    let index = layout::publish(&store, &note, &trusted, &given, whole).expect("published");
    assert_eq!(index.version(), 1);
    assert_eq!(
        store.read("index/base/1").expect("read"),
        Some(note.clone().into_bytes())
    );
    for (_, pack, bytes) in &packs {
        assert_eq!(
            store.read(&layout::pack_key(&pack.contents)).expect("read"),
            Some(bytes.clone())
        );
    }
    assert_eq!(store.list("packs").expect("listed").len(), 2);
    // Again: the same bytes found, no change.
    assert!(layout::publish(&store, &note, &trusted, &given, whole).is_ok());
    // Other bytes under a pack's key are kept, and the release refused.
    let other = tempfile::tempdir().expect("a directory");
    let taken = Directory::open(other.path()).expect("a store");
    let key = layout::pack_key(&packs[0].1.contents);
    assert_eq!(
        taken.create(&key, b"other").expect("created"),
        Created::Written
    );
    let refused = layout::publish(&taken, &note, &trusted, &given, whole).expect_err("collided");
    assert!(
        matches!(&refused, layout::Unpublished::Collided { key: at } if *at == key),
        "{refused:?}"
    );
    assert_eq!(taken.read("index/base/1").expect("read"), None);
}

/// Requirement: only a signed index is published, with exactly the packs
/// it names, each beginning with the table it names. Technique: error
/// guessing, a breaker per check. Oracle: the refusal's kind and what it
/// names; nothing written.
#[test]
fn a_release_is_published_only_signed_and_with_exactly_the_packs_it_names() {
    let packs = packs_of();
    let (note, trusted) = signed_with_packs(&packs);
    let directory = tempfile::tempdir().expect("a directory");
    let store = Directory::open(directory.path()).expect("a store");
    let given = |skip: usize, extra: Option<&'static [u8]>| {
        let mut given: BTreeMap<[u8; 32], &[u8]> = packs
            .iter()
            .enumerate()
            .filter(|(at, _)| *at != skip)
            .map(|(_, (_, pack, bytes))| (pack.contents, bytes.as_slice()))
            .collect();
        if let Some(extra) = extra {
            given.insert([0xee; 32], extra);
        }
        given
    };
    let refused = |given: &BTreeMap<[u8; 32], &[u8]>| {
        atomos_error::said(
            &layout::publish(&store, &note, &trusted, given, whole).expect_err("refused"),
        )
    };
    assert!(
        refused(&given(1, None)).contains("names the pack of kernel, variant zfs, and none"),
        "{}",
        refused(&given(1, None))
    );
    assert!(refused(&given(9, Some(b"x"))).contains(&"ee".repeat(32)));
    let mut unlike = given(9, None);
    unlike.insert(packs[0].1.contents, b"short");
    assert!(refused(&unlike).contains("does not begin with the table the index names"));
    let mut altered = packs[1].2.clone();
    altered[0] ^= 1;
    let mut changed = given(9, None);
    changed.insert(packs[1].1.contents, &altered);
    assert!(refused(&changed).contains("does not begin with the table"));
    // Its table the one named, its runs not: nothing of the release is
    // written, so the key is not taken by broken bytes.
    let mut cut = packs[1].2.clone();
    cut.pop();
    let mut broken = given(9, None);
    broken.insert(packs[1].1.contents, &cut);
    let named = atomos_hexadecimal::encode(packs[1].1.contents);
    assert_eq!(
        refused(&broken),
        format!("the pack given under {named} is not whole: the runs of {named} are not whole")
    );
    let distrusted = trusting(&signer(7));
    assert!(matches!(
        layout::publish(&store, &note, &distrusted, &given(9, None), whole),
        Err(layout::Unpublished::Unverified(
            Unverified::Distrusted { .. }
        ))
    ));
    assert_eq!(store.list("packs").expect("listed"), Vec::<String>::new());
    assert_eq!(store.list("index").expect("listed"), Vec::<String>::new());
    // A store open to read alone writes nothing, and says which key.
    let reading = Directory::read_only(directory.path()).expect("a store");
    let refused =
        layout::publish(&reading, &note, &trusted, &given(9, None), whole).expect_err("read only");
    assert!(
        matches!(&refused, layout::Unpublished::Store { key, .. } if key.starts_with("packs/")),
        "{refused:?}"
    );
}
