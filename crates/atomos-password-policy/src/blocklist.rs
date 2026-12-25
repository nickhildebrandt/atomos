// SPDX-License-Identifier: Apache-2.0

//! The list of compromised passwords: every password of the lists it is
//! built from, in its normal form, as a fingerprint -- local and offline,
//! nothing asked of a network -- shipped with every release of atomos
//! ([`Blocklist::shipped`]) and so updated with every image.
//!
//! A password's fingerprint is the first 48 bits of the SHA-256 of its
//! normal form's UTF-8. The list keeps the passwords a policy can take at
//! all -- at least [`FLOOR`] characters, at most [`LONGEST`], no control
//! character -- and no other: a shorter one is refused before the list is
//! asked. A password not on the list is found on it by chance with a
//! probability of the list's size over 2^48: about 1 in 560 million for
//! the half a million the shipped list holds.
//!
//! The file, every number little-endian:
//!
//! | Bytes | What |
//! | --- | --- |
//! | 8 | [`MAGIC`] |
//! | 4 | the number of fingerprints, `n` |
//! | 4 x 65,536 | where each bucket starts: a fingerprint's first 16 bits are its bucket |
//! | 4 x `n` | each fingerprint's last 32 bits, bucket by bucket, ascending within each |
//!
//! [`Blocklist::read`] holds a file to that shape whole before it is
//! searched: its length, every bucket within the fingerprints and after the
//! one before it, every fingerprint above the one before it in its bucket.
//! A search is then a binary search of one bucket, a few dozen bytes.

use std::sync::OnceLock;

use crate::normalisation::{length, normalised};
use crate::policy::{FLOOR, LONGEST};

/// The file's first bytes.
pub const MAGIC: &[u8; 8] = b"APWLIST\n";

/// How many buckets there are: one for each value of a fingerprint's first
/// 16 bits.
pub const BUCKETS: usize = 1 << 16;

/// Where the buckets' starts begin.
const STARTS: usize = MAGIC.len() + 4;

/// Where the fingerprints begin.
const FINGERPRINTS: usize = STARTS + 4 * BUCKETS;

/// The list every release ships, built from the lists
/// `data/blocklist-sources.tsv` names (decision 0270).
const SHIPPED: &[u8] = include_bytes!("../data/blocklist");

/// A list, read and held to its shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blocklist<'bytes> {
    /// The whole file.
    bytes: &'bytes [u8],
    /// How many fingerprints it holds.
    count: usize,
}

/// Why a file is no list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unreadable {
    /// It does not begin with [`MAGIC`], or ends before its count.
    #[error("the file is no list of compromised passwords: it does not begin as one")]
    NotAList,
    /// Its length is not what its count makes it.
    #[error("the list says it holds {count} passwords and is {length} bytes long, not {expected}")]
    Length {
        /// The count it says.
        count: usize,
        /// Its length.
        length: usize,
        /// The length the count makes.
        expected: usize,
    },
    /// A bucket starts before the one before it, or after the last
    /// fingerprint.
    #[error("bucket {bucket} of the list starts out of order")]
    Bucket {
        /// The bucket.
        bucket: usize,
    },
    /// A fingerprint is not above the one before it in its bucket.
    #[error("fingerprint {index} of the list is out of order")]
    Order {
        /// Its place.
        index: usize,
    },
}

/// The little-endian number of 4 bytes at `at`; `at` is within `bytes`,
/// which [`Blocklist::read`] made sure of.
fn number(bytes: &[u8], at: usize) -> u32 {
    let mut word = [0; 4];
    word.copy_from_slice(&bytes[at..at + 4]);
    u32::from_le_bytes(word)
}

/// The fingerprint of `normal`, a password in its normal form: its
/// bucket, and its last 32 bits.
fn fingerprint(normal: &str) -> (usize, u32) {
    let digest = atomos_cryptography::digest::sha256(normal.as_bytes());
    let bucket = usize::from(u16::from_be_bytes([digest[0], digest[1]]));
    (
        bucket,
        u32::from_be_bytes([digest[2], digest[3], digest[4], digest[5]]),
    )
}

impl<'bytes> Blocklist<'bytes> {
    /// The list `bytes` hold, held to its shape.
    ///
    /// # Errors
    ///
    /// [`Unreadable`] for a file of another shape.
    pub fn read(bytes: &'bytes [u8]) -> Result<Self, Unreadable> {
        if bytes.len() < FINGERPRINTS || !bytes.starts_with(MAGIC) {
            return Err(Unreadable::NotAList);
        }
        let count = number(bytes, MAGIC.len()) as usize;
        let expected = count
            .checked_mul(4)
            .and_then(|size| size.checked_add(FINGERPRINTS));
        if expected != Some(bytes.len()) {
            return Err(Unreadable::Length {
                count,
                length: bytes.len(),
                expected: expected.unwrap_or(usize::MAX),
            });
        }
        let list = Self { bytes, count };
        let mut before = 0;
        for bucket in 0..BUCKETS {
            let (start, end) = (list.start(bucket), list.end(bucket));
            if start != before || end < start || end > count {
                return Err(Unreadable::Bucket { bucket });
            }
            for index in start + 1..end {
                if list.at(index) <= list.at(index - 1) {
                    return Err(Unreadable::Order { index });
                }
            }
            before = end;
        }
        Ok(list)
    }

    /// The list every release of atomos ships, read once.
    ///
    /// # Errors
    ///
    /// [`Unreadable`], where the release was built with a list of another
    /// shape -- which its own tests refuse.
    pub fn shipped() -> Result<Blocklist<'static>, Unreadable> {
        static READ: OnceLock<Result<Blocklist<'static>, Unreadable>> = OnceLock::new();
        *READ.get_or_init(|| Blocklist::read(SHIPPED))
    }

    /// Where `bucket` starts among the fingerprints.
    fn start(&self, bucket: usize) -> usize {
        number(self.bytes, STARTS + 4 * bucket) as usize
    }

    /// Where `bucket` ends: where the next starts, or after the last.
    fn end(&self, bucket: usize) -> usize {
        if bucket + 1 == BUCKETS {
            self.count
        } else {
            self.start(bucket + 1)
        }
    }

    /// The last 32 bits of fingerprint `index`.
    fn at(&self, index: usize) -> u32 {
        number(self.bytes, FINGERPRINTS + 4 * index)
    }

    /// How many passwords the list holds.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Whether the list holds none.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Whether `normal`, a password in its normal form, is on the list.
    #[must_use]
    pub fn contains(&self, normal: &str) -> bool {
        let (bucket, rest) = fingerprint(normal);
        let (mut low, mut high) = (self.start(bucket), self.end(bucket));
        while low < high {
            let middle = low + (high - low) / 2;
            match self.at(middle).cmp(&rest) {
                std::cmp::Ordering::Less => low = middle + 1,
                std::cmp::Ordering::Greater => high = middle,
                std::cmp::Ordering::Equal => return true,
            }
        }
        false
    }
}

/// The list of `passwords`, as a file [`Blocklist::read`] reads: each in
/// its normal form, those a policy can take at all -- [`FLOOR`] to
/// [`LONGEST`] characters, no control character -- each once.
#[must_use]
pub fn build<'password>(passwords: impl IntoIterator<Item = &'password str>) -> Vec<u8> {
    let mut fingerprints: Vec<(usize, u32)> = passwords
        .into_iter()
        .map(normalised)
        .filter(|normal| {
            let normal = normal.expose_secret();
            let length = length(normal);
            length >= usize::from(FLOOR)
                && length <= LONGEST
                && !normal.chars().any(char::is_control)
        })
        .map(|normal| fingerprint(normal.expose_secret()))
        .collect();
    fingerprints.sort_unstable();
    fingerprints.dedup();
    let mut starts = vec![0_u32; BUCKETS];
    for &(bucket, _) in &fingerprints {
        if bucket + 1 < BUCKETS {
            starts[bucket + 1] += 1;
        }
    }
    for bucket in 1..BUCKETS {
        starts[bucket] += starts[bucket - 1];
    }
    let mut file = Vec::with_capacity(FINGERPRINTS + 4 * fingerprints.len());
    file.extend_from_slice(MAGIC);
    // A list of more than four thousand million passwords is no list a
    // release ships: its count is held to 32 bits by the lists it is built
    // from, far below.
    let count = u32::try_from(fingerprints.len()).unwrap_or(u32::MAX);
    file.extend_from_slice(&count.to_le_bytes());
    for start in starts {
        file.extend_from_slice(&start.to_le_bytes());
    }
    for (_, rest) in fingerprints {
        file.extend_from_slice(&rest.to_le_bytes());
    }
    file
}

#[cfg(test)]
mod tests {
    use super::{BUCKETS, Blocklist, FINGERPRINTS, MAGIC, STARTS, Unreadable, build, fingerprint};

    /// Verifies: REQ-LOGIN-11. Technique: partition. Oracle: specification.
    #[test]
    fn a_list_built_holds_its_passwords_in_any_form_and_nothing_short() {
        let bytes = build([
            "correct horse battery staple",
            "Correct Horse Battery Staple",
            "correct horse battery staple",
            "short",
            "with a\ncontrol character",
        ]);
        let list = Blocklist::read(&bytes).expect("a list");
        assert_eq!(list.len(), 2);
        assert!(!list.is_empty());
        assert!(list.contains("correct horse battery staple"));
        assert!(list.contains("Correct Horse Battery Staple"));
        assert!(!list.contains("correct horse battery stapler"));
        assert!(!list.contains("short"));
        let empty = build([]);
        let none = Blocklist::read(&empty).expect("a list");
        assert!(none.is_empty());
        assert!(!none.contains("correct horse battery staple"));
        assert_eq!(empty.len(), FINGERPRINTS);
    }

    /// Verifies: REQ-LOGIN-10, REQ-LOGIN-11. Technique: partition, boundary.
    /// Oracle: relation (a list built and read back finds what it was built from).
    #[test]
    fn two_passwords_of_one_bucket_are_kept_in_order_and_both_found() {
        // Passwords whose fingerprints share a bucket, found by trying.
        let mut by_bucket = std::collections::HashMap::new();
        let pair = (0_u32..1 << 24)
            .map(|number| format!("password number {number}"))
            .find_map(|password| {
                let (bucket, _) = fingerprint(&password);
                by_bucket
                    .insert(bucket, password.clone())
                    .map(|other| (other, password))
            })
            .expect("a pair");
        let bytes = build([pair.0.as_str(), pair.1.as_str()]);
        let list = Blocklist::read(&bytes).expect("a list");
        assert!(list.contains(&pair.0) && list.contains(&pair.1));
        // The last bucket's end is the count.
        let in_the_last = build(
            (0_u32..1 << 24)
                .map(|number| format!("password number {number}"))
                .find(|password| fingerprint(password).0 == BUCKETS - 1)
                .as_deref(),
        );
        let list = Blocklist::read(&in_the_last).expect("a list");
        assert_eq!(list.len(), 1);
    }

    /// Verifies: REQ-LOGIN-10, REQ-LOGIN-11. Technique: syntax, fault-injection.
    /// Oracle: specification.
    #[test]
    fn a_file_of_another_shape_is_refused_for_what_is_wrong() {
        assert_eq!(Blocklist::read(b"APWLIST\n"), Err(Unreadable::NotAList));
        let mut bytes = build(["correct horse battery staple", "another long password"]);
        let mut wrong = bytes.clone();
        wrong[0] = b'X';
        assert_eq!(Blocklist::read(&wrong), Err(Unreadable::NotAList));
        // One byte too many, and a count that overflows.
        let mut longer = bytes.clone();
        longer.push(0);
        assert_eq!(
            Blocklist::read(&longer),
            Err(Unreadable::Length {
                count: 2,
                length: FINGERPRINTS + 9,
                expected: FINGERPRINTS + 8
            })
        );
        let mut huge = bytes.clone();
        huge[MAGIC.len()..STARTS].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            Blocklist::read(&huge),
            Err(Unreadable::Length { count, .. }) if count == u32::MAX as usize
        ));
        // A bucket that starts out of order.
        let mut buckets = bytes.clone();
        buckets[STARTS + 4..STARTS + 8].copy_from_slice(&3_u32.to_le_bytes());
        assert!(matches!(
            Blocklist::read(&buckets),
            Err(Unreadable::Bucket { .. })
        ));
        let mut first = bytes.clone();
        first[STARTS..STARTS + 4].copy_from_slice(&1_u32.to_le_bytes());
        assert_eq!(
            Blocklist::read(&first),
            Err(Unreadable::Bucket { bucket: 0 })
        );
        // A password given twice is listed once.
        let pair = build(["aaaaaaaa", "aaaaaaaa"]);
        assert_eq!(Blocklist::read(&pair).map(|list| list.len()), Ok(1));
        // Two equal fingerprints in one bucket: not in strictly rising order.
        bytes.truncate(FINGERPRINTS);
        bytes[MAGIC.len()..STARTS].copy_from_slice(&2_u32.to_le_bytes());
        bytes.extend_from_slice(&5_u32.to_le_bytes());
        bytes.extend_from_slice(&5_u32.to_le_bytes());
        for at in (STARTS..FINGERPRINTS).step_by(4) {
            bytes[at..at + 4].copy_from_slice(&0_u32.to_le_bytes());
        }
        // Every bucket but the last starts at 0 and is empty; the last
        // holds both, equal: out of order.
        assert_eq!(Blocklist::read(&bytes), Err(Unreadable::Order { index: 1 }));
        assert_eq!(
            Unreadable::Order { index: 1 }.to_string(),
            "fingerprint 1 of the list is out of order"
        );
    }

    /// Verifies: REQ-LOGIN-8, REQ-LOGIN-10. Technique: scenario. Oracle: invariant.
    #[test]
    fn the_shipped_list_reads() {
        let list = Blocklist::shipped().expect("the shipped list reads");
        assert!(!list.is_empty());
    }
}
