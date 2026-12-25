// SPDX-License-Identifier: Apache-2.0

//! The lists of compromised passwords: every password of the lists they
//! are built from that a policy can take, in its normal form, as a
//! fingerprint -- local and offline, nothing asked of a network -- shipped
//! with every release of atomos, and changed when a source is adopted or a
//! newer version of one is (decision 0270, roadmap M6.28 and M6.30).
//!
//! Three lists, one format and one reader:
//!
//! - [`Blocklist::common`], the most frequent half million (Mark Burnett's
//!   and the NCSC's lists): the list every machine's login daemon
//!   carries;
//! - [`Blocklist::extensive`], the passwords of 8 characters and more among
//!   the ten million most frequent of a thousand million leaked credentials
//!   (Pwdb), with the common list's: Identity's, where a project's persons
//!   set their passwords;
//! - [`Blocklist::extensive_standard`], the extensive list's passwords of
//!   at least [`STANDARD_MINIMUM`] characters, all a policy of the standard
//!   can ever be given (NIST SP 800-63B-4, appendix A: the list "only needs
//!   to include entries that meet that requirement"): the `atomos` tool's,
//!   for the passphrase of an administrator's key, which the standard holds
//!   whatever a project writes.
//!
//! Each is a function of its own over a file of its own, so that a program
//! carries only the list it asks for: the linker leaves out a list nothing
//! calls.
//!
//! The reader asks nothing of the login daemon or of a policy, so that the
//! password manager uses it as it is -- a password
//! [`normalised`], then
//! [`Blocklist::contains`] -- to refuse to store a password on a
//! list for a person's own new entry (the owner, 2026-12-24). What it does
//! with an imported password, which refused would lose a person's access,
//! is its study's to settle, not this crate's.
//!
//! A password's fingerprint is the first 48 bits of the SHA-256 of its
//! normal form's UTF-8. A password not on a list of `n` is found on it by
//! chance with a probability of `n` over 2^48: about 1 in 560 million for
//! the common list, 1 in 40 million for the extensive one. A password on a
//! list is always found.
//!
//! The fingerprints are kept sorted and written by their gaps in a
//! Golomb-Rice code -- the fewest bits a sorted set of random numbers is
//! written in, but for about one and a half a fingerprint -- in buckets by
//! their first bits, so that a search decodes one bucket of 128 to 256.
//!
//! The file, every number little-endian:
//!
//! | Bytes | What |
//! | --- | --- |
//! | 8 | [`MAGIC`] |
//! | 32 | the SHA-256 of every byte after it |
//! | 2 | the fewest characters of a password on the list |
//! | 1 | `b`: the buckets are 2^`b`, by a fingerprint's first `b` bits |
//! | 1 | `r`: the Rice code's parameter |
//! | 4 | `n`: the number of fingerprints |
//! | 8 | the number of bits of the codes |
//! | 8 x 2^`b` | the bit each bucket's codes start at |
//! | the bits, to whole bytes | each bucket's fingerprints' last 48 - `b` bits, ascending: the first, then each gap less one, each as `q` one bits, a zero and the number's last `r` bits, `q` the rest; most significant bit first |
//!
//! [`Blocklist::read`] holds a file to that shape whole before it is
//! searched: its SHA-256, its parameters and length, every bucket after
//! the one before it, and every bucket's codes decoded to fingerprints
//! within it, ending where the next starts, `n` in all, and the bits after
//! the last code zero. A file changed anywhere is refused before a password
//! is looked up in it.

use std::sync::OnceLock;

use crate::normalisation::{length, normalised};
use crate::policy::{FLOOR, LONGEST, STANDARD_MINIMUM};

/// The file's first bytes.
pub const MAGIC: &[u8; 8] = b"APWRICE\n";

/// How many bits of SHA-256 a fingerprint is.
pub const FINGERPRINT_BITS: u32 = 48;

/// The most bits that may choose a bucket: 16 million buckets, of 256
/// fingerprints each for a list of four thousand million, the most a
/// list's count can say.
pub const MOST_BUCKET_BITS: u8 = 24;

/// The fewest fingerprints a bucket holds on average, as [`build`] chooses
/// the buckets -- the most is twice as many: a search decodes about half of
/// one.
pub const BUCKET_FILL: usize = 128;

/// Where the SHA-256 begins.
const DIGEST: usize = MAGIC.len();

/// Where the parameters begin.
const PARAMETERS: usize = DIGEST + 32;

/// Where the buckets' starts begin.
const STARTS: usize = PARAMETERS + 16;

/// The list every machine's login daemon carries.
static COMMON: &[u8] = include_bytes!("../data/common");

/// Identity's list.
static EXTENSIVE: &[u8] = include_bytes!("../data/extensive");

/// The `atomos` tool's list.
static EXTENSIVE_STANDARD: &[u8] = include_bytes!("../data/extensive-standard");

/// A list, read and held to its shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Blocklist<'bytes> {
    /// The buckets' starts, 8 bytes each.
    starts: &'bytes [u8],
    /// The codes.
    codes: &'bytes [u8],
    /// How many fingerprints it holds.
    count: usize,
    /// The fewest characters of a password on it.
    shortest: u16,
    /// How many bits of a fingerprint choose its bucket.
    bucket_bits: u8,
    /// The Rice code's parameter.
    rice: u8,
    /// The number of bits of the codes.
    bits: u64,
}

/// Why a file is no list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unreadable {
    /// It does not begin with [`MAGIC`], or ends within its header.
    #[error("the file is no list of compromised passwords: it does not begin as one")]
    NotAList,
    /// Its bytes are not those its SHA-256 was taken of.
    #[error("the list of compromised passwords is changed: its SHA-256 is not the one it holds")]
    Changed,
    /// A parameter outside what a list can have.
    #[error(
        "the list of compromised passwords says it holds passwords of {shortest} characters and \
         more in 2^{bucket_bits} buckets coded with parameter {rice}, which no list does"
    )]
    Parameters {
        /// The fewest characters it says.
        shortest: u16,
        /// The bits of its buckets.
        bucket_bits: u8,
        /// Its Rice parameter.
        rice: u8,
    },
    /// Its length is not what its header makes it.
    #[error("the list is {length} bytes long, and its header makes it {expected}")]
    Length {
        /// Its length.
        length: usize,
        /// The length its header makes.
        expected: usize,
    },
    /// A bucket starts elsewhere than the one before it ends, or ends
    /// before it starts or after the codes.
    #[error("bucket {bucket} of the list starts or ends out of order")]
    Bucket {
        /// The bucket.
        bucket: usize,
    },
    /// A bucket's codes do not decode to fingerprints within it.
    #[error("bucket {bucket} of the list does not decode")]
    Code {
        /// The bucket.
        bucket: usize,
    },
    /// The bits after the last code, to the end of their byte, are not
    /// zero.
    #[error("the list's last byte holds bits after its last code")]
    Padding,
    /// The buckets hold another number of fingerprints than the header.
    #[error("the list says it holds {count} passwords, and its buckets hold {held}")]
    Count {
        /// The number it says.
        count: usize,
        /// The number its buckets hold.
        held: usize,
    },
}

/// Why no list is built: the fewest characters asked of its passwords
/// is one no list holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "a list of compromised passwords holds those of {FLOOR} to {STANDARD_MINIMUM} characters and \
     more, not of {shortest}: no policy takes a password shorter than {FLOOR}, and a policy of \
     more than {STANDARD_MINIMUM} is judged by the list of {STANDARD_MINIMUM}"
)]
pub struct ShortestOutOfRange {
    /// The fewest characters asked for.
    pub shortest: u16,
}

/// The little-endian number of `N` bytes at `at`; `at` is within `bytes`,
/// which the caller made sure of.
fn number<const N: usize>(bytes: &[u8], at: usize) -> u64 {
    let mut word = [0; 8];
    word[..N].copy_from_slice(&bytes[at..at + N]);
    u64::from_le_bytes(word)
}

/// The 64 bits of `codes` from bit `at` on, most significant first, zero
/// past their end; the first `64 - at % 8` of them are `codes`' own.
fn window(codes: &[u8], at: u64) -> u64 {
    let byte = usize::try_from(at / 8).unwrap_or(usize::MAX);
    let mut word = [0; 8];
    if let Some(rest) = codes.get(byte..) {
        let taken = rest.len().min(8);
        word[..taken].copy_from_slice(&rest[..taken]);
    }
    u64::from_be_bytes(word) << (at % 8)
}

/// The fingerprint of `normal`, a password in its normal form: the first
/// [`FINGERPRINT_BITS`] bits of its SHA-256.
fn fingerprint(normal: &str) -> u64 {
    let digest = atomos_cryptography::digest::content(normal.as_bytes());
    let mut word = [0; 8];
    word[2..].copy_from_slice(&digest[..6]);
    u64::from_be_bytes(word)
}

/// Whether `normal`, a password in its normal form, is one a list of
/// passwords of `shortest` characters and more can hold: up to
/// [`LONGEST`], no control character.
fn holdable(normal: &str, shortest: u16) -> bool {
    (usize::from(shortest)..=LONGEST).contains(&length(normal))
        && !normal.chars().any(char::is_control)
}

/// The fingerprints of one bucket, decoded from its codes: each the
/// fingerprint's last bits, ascending, until the bucket ends or a code
/// does not decode.
struct Bucket<'codes> {
    /// The codes of every bucket.
    codes: &'codes [u8],
    /// The next bit to decode.
    at: u64,
    /// The bit the bucket ends at.
    end: u64,
    /// The Rice parameter.
    rice: u8,
    /// One more than the greatest fingerprint a bucket holds.
    width: u64,
    /// The fingerprint decoded last.
    last: Option<u64>,
}

impl Iterator for Bucket<'_> {
    type Item = Result<u64, ()>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.at >= self.end {
            return None;
        }
        let decoded = self.decode();
        if decoded.is_err() {
            // Nothing after a code that does not decode is decoded.
            self.at = self.end;
        }
        Some(decoded)
    }
}

impl Bucket<'_> {
    /// The next fingerprint: a run of one bits ended by a zero, the
    /// quotient, then the remainder's [`Bucket::rice`] bits.
    fn decode(&mut self) -> Result<u64, ()> {
        let mut quotient = 0_u64;
        loop {
            let within = 64 - self.at % 8;
            let ones = u64::from(window(self.codes, self.at).leading_ones())
                .min(within)
                .min(self.end - self.at);
            quotient += ones;
            self.at += ones;
            if self.at == self.end {
                return Err(());
            }
            if ones < within {
                // The zero that ends the run.
                self.at += 1;
                break;
            }
        }
        if self.end - self.at < u64::from(self.rice) {
            return Err(());
        }
        let remainder = if self.rice == 0 {
            0
        } else {
            window(self.codes, self.at) >> (64 - u32::from(self.rice))
        };
        self.at += u64::from(self.rice);
        let gap = (u128::from(quotient) << self.rice) | u128::from(remainder);
        let value = self.last.map_or(gap, |last| u128::from(last) + 1 + gap);
        let value = u64::try_from(value)
            .ok()
            .filter(|&value| value < self.width)
            .ok_or(())?;
        self.last = Some(value);
        Ok(value)
    }
}

impl<'bytes> Blocklist<'bytes> {
    /// The list `bytes` hold, held to its shape.
    ///
    /// # Errors
    ///
    /// [`Unreadable`] for a file of another shape, or changed.
    pub fn read(bytes: &'bytes [u8]) -> Result<Self, Unreadable> {
        if bytes.len() < STARTS || !bytes.starts_with(MAGIC) {
            return Err(Unreadable::NotAList);
        }
        if atomos_cryptography::digest::content(&bytes[PARAMETERS..])[..]
            != bytes[DIGEST..PARAMETERS]
        {
            return Err(Unreadable::Changed);
        }
        let shortest = u16::from_le_bytes([bytes[PARAMETERS], bytes[PARAMETERS + 1]]);
        let (bucket_bits, rice) = (bytes[PARAMETERS + 2], bytes[PARAMETERS + 3]);
        if !(FLOOR..=STANDARD_MINIMUM).contains(&shortest)
            || bucket_bits > MOST_BUCKET_BITS
            || u32::from(rice) >= FINGERPRINT_BITS - u32::from(bucket_bits)
        {
            return Err(Unreadable::Parameters {
                shortest,
                bucket_bits,
                rice,
            });
        }
        let count = usize::try_from(number::<4>(bytes, PARAMETERS + 4)).unwrap_or(usize::MAX);
        let bits = number::<8>(bytes, PARAMETERS + 8);
        let index = 8_usize << bucket_bits;
        let expected = usize::try_from(bits.div_ceil(8))
            .ok()
            .and_then(|codes| codes.checked_add(STARTS + index));
        if expected != Some(bytes.len()) {
            return Err(Unreadable::Length {
                length: bytes.len(),
                expected: expected.unwrap_or(usize::MAX),
            });
        }
        let list = Self {
            starts: &bytes[STARTS..STARTS + index],
            codes: &bytes[STARTS + index..],
            count,
            shortest,
            bucket_bits,
            rice,
            bits,
        };
        let mut before = 0;
        let mut held = 0;
        for bucket in 0..1_usize << bucket_bits {
            let (start, end) = (list.start(bucket), list.end(bucket));
            if start != before || end < start || end > bits {
                return Err(Unreadable::Bucket { bucket });
            }
            for decoded in list.bucket(bucket) {
                decoded.map_err(|()| Unreadable::Code { bucket })?;
                held += 1;
            }
            before = end;
        }
        if held != count {
            return Err(Unreadable::Count { count, held });
        }
        if window(list.codes, bits) != 0 {
            return Err(Unreadable::Padding);
        }
        Ok(list)
    }

    /// The list every machine's login daemon carries: the most frequent
    /// half million passwords (Mark Burnett's and the NCSC's lists), of
    /// [`FLOOR`] characters and more.
    ///
    /// # Errors
    ///
    /// [`Unreadable`], where the release was built with a list of another
    /// shape -- which its own tests refuse.
    pub fn common() -> Result<Blocklist<'static>, Unreadable> {
        static READ: OnceLock<Result<Blocklist<'static>, Unreadable>> = OnceLock::new();
        *READ.get_or_init(|| Blocklist::read(COMMON))
    }

    /// Identity's list: the passwords of [`FLOOR`] characters and more among
    /// the ten million most frequent of Pwdb's thousand million credentials,
    /// with the common list's.
    ///
    /// # Errors
    ///
    /// [`Unreadable`], as for [`Blocklist::common`].
    pub fn extensive() -> Result<Blocklist<'static>, Unreadable> {
        static READ: OnceLock<Result<Blocklist<'static>, Unreadable>> = OnceLock::new();
        *READ.get_or_init(|| Blocklist::read(EXTENSIVE))
    }

    /// The `atomos` tool's list: the extensive list's passwords of
    /// [`STANDARD_MINIMUM`] characters and more, all a policy of the
    /// standard can be given.
    ///
    /// # Errors
    ///
    /// [`Unreadable`], as for [`Blocklist::common`].
    pub fn extensive_standard() -> Result<Blocklist<'static>, Unreadable> {
        static READ: OnceLock<Result<Blocklist<'static>, Unreadable>> = OnceLock::new();
        *READ.get_or_init(|| Blocklist::read(EXTENSIVE_STANDARD))
    }

    /// Where `bucket`'s codes start.
    fn start(&self, bucket: usize) -> u64 {
        number::<8>(self.starts, 8 * bucket)
    }

    /// Where `bucket`'s codes end: where the next starts, or at the end.
    fn end(&self, bucket: usize) -> u64 {
        if bucket + 1 == 1 << self.bucket_bits {
            self.bits
        } else {
            self.start(bucket + 1)
        }
    }

    /// The fingerprints of `bucket`, decoded.
    fn bucket(&self, bucket: usize) -> Bucket<'bytes> {
        Bucket {
            codes: self.codes,
            at: self.start(bucket),
            end: self.end(bucket),
            rice: self.rice,
            width: 1 << (FINGERPRINT_BITS - u32::from(self.bucket_bits)),
            last: None,
        }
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

    /// The fewest characters of a password on the list: it judges no
    /// shorter one.
    #[must_use]
    pub const fn shortest(&self) -> u16 {
        self.shortest
    }

    /// Whether `normal`, a password in its normal form, is on the list.
    /// One the list cannot hold -- shorter than [`Blocklist::shortest`],
    /// longer than [`LONGEST`], with a control character -- is not.
    #[must_use]
    pub fn contains(&self, normal: &str) -> bool {
        if !holdable(normal, self.shortest) {
            return false;
        }
        let print = fingerprint(normal);
        let low = FINGERPRINT_BITS - u32::from(self.bucket_bits);
        let bucket = usize::try_from(print >> low).unwrap_or(usize::MAX);
        let rest = print & ((1 << low) - 1);
        self.bucket(bucket)
            .map_while(Result::ok)
            .find(|&value| value >= rest)
            == Some(rest)
    }
}

/// A sequence of bits, written most significant first.
#[derive(Default)]
struct Bits {
    /// The bytes written, the last perhaps in part.
    bytes: Vec<u8>,
    /// How many bits are written.
    length: u64,
}

impl Bits {
    /// The lowest `count` bits of `value`, the most significant first.
    fn push(&mut self, value: u64, count: u8) {
        for bit in (0..count).rev() {
            self.push_bit((value >> bit) & 1 == 1);
        }
    }

    /// One bit.
    fn push_bit(&mut self, one: bool) {
        if self.length.is_multiple_of(8) {
            self.bytes.push(0);
        }
        if one && let Some(last) = self.bytes.last_mut() {
            *last |= 0x80 >> (self.length % 8);
        }
        self.length += 1;
    }
}

/// How many bits `gaps` take coded with parameter `rice`.
fn coded_length(gaps: &[u64], rice: u8) -> u64 {
    gaps.iter()
        .map(|gap| (gap >> rice) + 1 + u64::from(rice))
        .sum()
}

/// The list of `passwords`, as a file [`Blocklist::read`] reads: each in
/// its normal form, those of `shortest` to [`LONGEST`] characters without
/// a control character, each once. The same passwords make the same bytes,
/// in any order.
///
/// # Errors
///
/// [`ShortestOutOfRange`] for a `shortest` below [`FLOOR`] or above
/// [`STANDARD_MINIMUM`]: no list [`Blocklist::read`] takes.
pub fn build<'password>(
    passwords: impl IntoIterator<Item = &'password str>,
    shortest: u16,
) -> Result<Vec<u8>, ShortestOutOfRange> {
    if !(FLOOR..=STANDARD_MINIMUM).contains(&shortest) {
        return Err(ShortestOutOfRange { shortest });
    }
    let mut prints: Vec<u64> = passwords
        .into_iter()
        .map(normalised)
        .filter(|normal| holdable(normal.expose_secret(), shortest))
        .map(|normal| fingerprint(normal.expose_secret()))
        .collect();
    prints.sort_unstable();
    prints.dedup();
    // About BUCKET_FILL a bucket, a power of two.
    let bucket_bits = u8::try_from((prints.len() / BUCKET_FILL).max(1).ilog2())
        .unwrap_or(MOST_BUCKET_BITS)
        .min(MOST_BUCKET_BITS);
    let low = FINGERPRINT_BITS - u32::from(bucket_bits);
    // Each bucket's gaps: its first fingerprint's last bits, then each
    // fingerprint's distance from the one before, less one.
    let mut gaps = vec![Vec::new(); 1 << bucket_bits];
    let mut last: Option<(usize, u64)> = None;
    for &print in &prints {
        let bucket = usize::try_from(print >> low).unwrap_or(usize::MAX);
        let rest = print & ((1 << low) - 1);
        let gap = match last {
            Some((before, value)) if before == bucket => rest - value - 1,
            _ => rest,
        };
        gaps[bucket].push(gap);
        last = Some((bucket, rest));
    }
    let every: Vec<u64> = gaps.iter().flatten().copied().collect();
    // The parameter that codes them in the fewest bits, the smallest of
    // equals.
    let rice = (0..u8::try_from(low).unwrap_or(u8::MAX))
        .min_by_key(|&rice| coded_length(&every, rice))
        .unwrap_or(0);
    let mut codes = Bits::default();
    let mut body = Vec::new();
    body.extend_from_slice(&shortest.to_le_bytes());
    body.extend_from_slice(&[bucket_bits, rice]);
    // A list of more than four thousand million passwords is no list a
    // release ships: its count is held to 32 bits by the lists it is built
    // from, far below.
    let count = u32::try_from(prints.len()).unwrap_or(u32::MAX);
    body.extend_from_slice(&count.to_le_bytes());
    let mut starts = Vec::with_capacity(8 * gaps.len());
    for bucket in &gaps {
        starts.extend_from_slice(&codes.length.to_le_bytes());
        for &gap in bucket {
            for _ in 0..gap >> rice {
                codes.push_bit(true);
            }
            codes.push_bit(false);
            codes.push(gap, rice);
        }
    }
    body.extend_from_slice(&codes.length.to_le_bytes());
    body.extend_from_slice(&starts);
    body.extend_from_slice(&codes.bytes);
    let mut file = Vec::with_capacity(PARAMETERS + body.len());
    file.extend_from_slice(MAGIC);
    file.extend_from_slice(&atomos_cryptography::digest::content(&body));
    file.extend_from_slice(&body);
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::{
        Bits, Blocklist, DIGEST, FINGERPRINT_BITS, MAGIC, PARAMETERS, STARTS, ShortestOutOfRange,
        Unreadable, build, fingerprint, window,
    };
    use crate::policy::{FLOOR, STANDARD_MINIMUM};

    /// `file` with its SHA-256 taken again: a change a test makes to reach
    /// what the SHA-256 alone would refuse first.
    fn sealed(mut file: Vec<u8>) -> Vec<u8> {
        let digest = atomos_cryptography::digest::content(&file[PARAMETERS..]);
        file[DIGEST..PARAMETERS].copy_from_slice(&digest);
        file
    }

    /// A list of one bucket with parameter `rice`, its codes `codes`
    /// written by hand, saying it holds `count`.
    fn by_hand(rice: u8, count: u32, codes: &[bool]) -> Vec<u8> {
        let mut file = build([], FLOOR).expect("a list");
        file[PARAMETERS + 3] = rice;
        file[PARAMETERS + 4..PARAMETERS + 8].copy_from_slice(&count.to_le_bytes());
        let mut bits = Bits::default();
        for &bit in codes {
            bits.push_bit(bit);
        }
        file[PARAMETERS + 8..STARTS].copy_from_slice(&bits.length.to_le_bytes());
        file.extend_from_slice(&bits.bytes);
        sealed(file)
    }

    /// Passwords numbered from `from`, `count` of them.
    fn numbered(from: u32, count: u32) -> Vec<String> {
        (from..from + count)
            .map(|number| format!("password number {number}"))
            .collect()
    }

    /// Verifies: REQ-LOGIN-11. Technique: partition. Oracle: specification.
    #[test]
    fn a_list_built_holds_its_passwords_in_any_form_and_nothing_short() {
        let bytes = build(
            [
                "correct horse battery staple",
                "Correct Horse Battery Staple",
                "correct horse battery staple",
                "short",
                "with a\ncontrol character",
            ],
            FLOOR,
        )
        .expect("a list");
        let list = Blocklist::read(&bytes).expect("a list");
        assert_eq!(list.len(), 2);
        assert!(!list.is_empty());
        assert_eq!(list.shortest(), FLOOR);
        assert!(list.contains("correct horse battery staple"));
        assert!(list.contains("Correct Horse Battery Staple"));
        assert!(!list.contains("correct horse battery stapler"));
        assert!(!list.contains("short"));
        let empty = build([], FLOOR).expect("a list");
        let none = Blocklist::read(&empty).expect("a list");
        assert!(none.is_empty());
        assert!(!none.contains("correct horse battery staple"));
        // One bucket and no codes: the header and one start.
        assert_eq!(empty.len(), STARTS + 8);
    }

    /// Verifies: REQ-LOGIN-10, REQ-LOGIN-11. Technique: partition, boundary.
    /// Oracle: relation (a list built and read back finds what it was built from).
    #[test]
    fn a_list_of_the_standard_holds_only_what_the_standard_can_be_given() {
        let bytes = build(
            [
                "correct horse battery staple",
                "fourteen chars",
                "fifteen chars!!",
            ],
            STANDARD_MINIMUM,
        )
        .expect("a list");
        let list = Blocklist::read(&bytes).expect("a list");
        assert_eq!(list.shortest(), STANDARD_MINIMUM);
        assert_eq!(list.len(), 2);
        assert!(list.contains("fifteen chars!!"));
        // Shorter than the list holds: not on it, whatever its fingerprint.
        assert!(!list.contains("fourteen chars"));
    }

    #[test]
    fn a_list_is_built_only_of_a_shortest_a_list_can_hold() {
        // Boundary values of FLOOR to STANDARD_MINIMUM: each end built and
        // read back as it was asked, one past each refused for it.
        for shortest in [FLOOR, STANDARD_MINIMUM] {
            let bytes = build(["a password of twenty"], shortest).expect("a list");
            assert_eq!(
                Blocklist::read(&bytes).map(|list| list.shortest()),
                Ok(shortest)
            );
        }
        for shortest in [0, FLOOR - 1, STANDARD_MINIMUM + 1, u16::MAX] {
            assert_eq!(
                build(["a password of twenty"], shortest),
                Err(ShortestOutOfRange { shortest })
            );
        }
        assert_eq!(
            ShortestOutOfRange { shortest: 20 }.to_string(),
            "a list of compromised passwords holds those of 8 to 15 characters and more, not of \
             20: no policy takes a password shorter than 8, and a policy of more than 15 is \
             judged by the list of 15"
        );
    }

    #[test]
    fn many_passwords_fill_many_buckets_and_each_is_found() {
        let passwords = numbered(0, 3000);
        let bytes = build(passwords.iter().map(String::as_str), FLOOR).expect("a list");
        let list = Blocklist::read(&bytes).expect("a list");
        assert_eq!(list.len(), 3000);
        // 3000 / 128 is 23: 16 buckets.
        assert_eq!(list.bucket_bits, 4);
        assert!(passwords.iter().all(|password| list.contains(password)));
        assert!(
            numbered(3000, 3000)
                .iter()
                .all(|password| !list.contains(password))
        );
        // Built again, in another order: the same bytes.
        assert_eq!(
            build(passwords.iter().rev().map(String::as_str), FLOOR).expect("a list"),
            bytes
        );
    }

    #[test]
    fn a_window_reads_past_the_end_as_zeros() {
        assert_eq!(window(&[0xff], 0), 0xff00_0000_0000_0000);
        assert_eq!(window(&[0xff], 4), 0xf000_0000_0000_0000);
        assert_eq!(window(&[0xff], 800), 0);
        assert_eq!(fingerprint("any password at all") >> FINGERPRINT_BITS, 0);
    }

    #[test]
    fn a_long_run_of_ones_is_decoded_across_windows() {
        // Parameter 0: 3 ones and a zero, the first 3; then 70 ones and a
        // zero, a gap of 70 after it -- a run past the first window.
        let mut codes = vec![true; 3];
        codes.push(false);
        codes.extend([true; 70]);
        codes.push(false);
        let file = by_hand(0, 2, &codes);
        let list = Blocklist::read(&file).expect("a list");
        assert_eq!(list.len(), 2);
        assert_eq!(list.bucket(0).collect::<Vec<_>>(), [Ok(3), Ok(74)]);
    }

    /// Verifies: REQ-LOGIN-10, REQ-LOGIN-11. Technique: syntax, fault-injection.
    /// Oracle: specification.
    #[test]
    fn a_file_of_another_shape_is_refused_for_what_is_wrong() {
        assert_eq!(Blocklist::read(MAGIC), Err(Unreadable::NotAList));
        let bytes = build(numbered(0, 600).iter().map(String::as_str), FLOOR).expect("a list");
        let mut wrong = bytes.clone();
        wrong[0] = b'X';
        assert_eq!(Blocklist::read(&wrong), Err(Unreadable::NotAList));
        // Any byte after the SHA-256 changed: refused by it.
        let mut changed = bytes.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert_eq!(Blocklist::read(&changed), Err(Unreadable::Changed));
        assert_eq!(
            Unreadable::Changed.to_string(),
            "the list of compromised passwords is changed: its SHA-256 is not the one it holds"
        );
        // Parameters no list has, each: a shortest below and above, too
        // many buckets, a Rice parameter of a fingerprint's whole last bits
        // (46 of its 4 buckets').
        assert_eq!(Blocklist::read(&bytes).map(|list| list.bucket_bits), Ok(2));
        for (at, value) in [
            (PARAMETERS, 7),
            (PARAMETERS, 16),
            (PARAMETERS + 2, 25),
            (PARAMETERS + 3, 46),
        ] {
            let mut parameters = bytes.clone();
            parameters[at] = value;
            assert!(matches!(
                Blocklist::read(&sealed(parameters)),
                Err(Unreadable::Parameters { .. })
            ));
        }
        assert_eq!(
            Unreadable::Parameters {
                shortest: 7,
                bucket_bits: 2,
                rice: 3
            }
            .to_string(),
            "the list of compromised passwords says it holds passwords of 7 characters and more \
             in 2^2 buckets coded with parameter 3, which no list does"
        );
        // One byte too many, and a number of bits beyond any length.
        let mut longer = bytes.clone();
        longer.push(0);
        assert!(matches!(
            Blocklist::read(&sealed(longer)),
            Err(Unreadable::Length { length, expected }) if length == expected + 1
        ));
        let mut huge = bytes.clone();
        huge[PARAMETERS + 8..STARTS].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(matches!(
            Blocklist::read(&sealed(huge)),
            Err(Unreadable::Length { length, .. }) if length == bytes.len()
        ));
        // Buckets out of order: the first not at the codes' start; the
        // second before the first, and after the codes.
        let mut first = bytes.clone();
        first[STARTS] = 1;
        assert_eq!(
            Blocklist::read(&sealed(first)),
            Err(Unreadable::Bucket { bucket: 0 })
        );
        // The third bucket starting at bit 1: the second ends before it
        // starts.
        let mut ends_first = bytes.clone();
        ends_first[STARTS + 16..STARTS + 24].copy_from_slice(&1_u64.to_le_bytes());
        assert_eq!(
            Blocklist::read(&sealed(ends_first)),
            Err(Unreadable::Bucket { bucket: 1 })
        );
        let mut after = bytes.clone();
        after[STARTS + 8..STARTS + 16].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(
            Blocklist::read(&sealed(after)),
            Err(Unreadable::Bucket { bucket: 0 })
        );
        assert_eq!(
            Unreadable::Bucket { bucket: 0 }.to_string(),
            "bucket 0 of the list starts or ends out of order"
        );
        // Another count than the buckets hold.
        let mut count = bytes;
        count[PARAMETERS + 4..PARAMETERS + 8].copy_from_slice(&601_u32.to_le_bytes());
        assert_eq!(
            Blocklist::read(&sealed(count)),
            Err(Unreadable::Count {
                count: 601,
                held: 600
            })
        );
        assert_eq!(
            Unreadable::Count {
                count: 601,
                held: 600
            }
            .to_string(),
            "the list says it holds 601 passwords, and its buckets hold 600"
        );
    }

    /// Verifies: REQ-LOGIN-8, REQ-LOGIN-10. Technique: scenario. Oracle: invariant.
    #[test]
    fn codes_that_do_not_decode_are_refused_for_their_bucket() {
        // A bit after the last code: one code of one bit, 0, and the
        // byte's last bit set.
        let mut padded = by_hand(0, 1, &[false]);
        assert!(Blocklist::read(&padded).is_ok());
        let end = padded.len() - 1;
        padded[end] |= 1;
        assert_eq!(Blocklist::read(&sealed(padded)), Err(Unreadable::Padding));
        assert_eq!(
            Unreadable::Padding.to_string(),
            "the list's last byte holds bits after its last code"
        );
        // Ones to the end: no zero ends the run.
        assert_eq!(
            Blocklist::read(&by_hand(0, 1, &[true, true])),
            Err(Unreadable::Code { bucket: 0 })
        );
        // A zero, then fewer bits than the remainder's.
        assert_eq!(
            Blocklist::read(&by_hand(3, 1, &[false, true])),
            Err(Unreadable::Code { bucket: 0 })
        );
        // The greatest fingerprint a bucket holds, then the next: beyond it.
        let mut codes = vec![true, false];
        codes.extend([true; 47]);
        codes.push(false);
        codes.extend([false; 47]);
        assert_eq!(
            Blocklist::read(&by_hand(47, 2, &codes)),
            Err(Unreadable::Code { bucket: 0 })
        );
        assert_eq!(
            Unreadable::Code { bucket: 0 }.to_string(),
            "bucket 0 of the list does not decode"
        );
        // A list that holds the greatest alone reads, and finds no other.
        let mut greatest = vec![true, false];
        greatest.extend([true; 47]);
        let file = by_hand(47, 1, &greatest);
        let list = Blocklist::read(&file).expect("a list");
        assert_eq!(list.bucket(0).collect::<Vec<_>>(), [Ok((1 << 48) - 1)]);
    }

    #[test]
    fn the_shipped_lists_read() {
        for (list, shortest) in [
            (Blocklist::common(), FLOOR),
            (Blocklist::extensive(), FLOOR),
            (Blocklist::extensive_standard(), STANDARD_MINIMUM),
        ] {
            let list = list.expect("a shipped list reads");
            assert!(!list.is_empty());
            assert_eq!(list.shortest(), shortest);
        }
    }
}
