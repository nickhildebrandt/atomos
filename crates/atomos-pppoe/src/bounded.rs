// SPDX-License-Identifier: Apache-2.0

//! Bytes held to the length a field of the protocol can carry: PAP's
//! Peer-ID and Password after their length bytes, CHAP's Value after its
//! size and its Name in the room a packet leaves, a configuration option's
//! value inside its Length. A field is a [`Bounded`], made only where its
//! length is known to fit -- by [`Bounded::new`], which checks it, by
//! [`Bounded::fixed`], which the compiler checks, and by the readers, whose
//! length fields bound what they read -- so that every writer that takes
//! one is total: no length that does not fit reaches a length byte.
//!
//! ```
//! use atomos_pppoe::ppp::pap;
//!
//! let account = pap::Field::new(&b"atomos"[..]).expect("six bytes fit");
//! assert_eq!(account.length_byte(), 6);
//! assert!(pap::Field::new(&[0; 256][..]).is_err());
//! assert_eq!(pap::Field::fixed(b"me").bytes(), b"me");
//! ```
//!
//! Fixed bytes that do not fit are refused by the compiler, and so is a
//! field narrowed to bounds that may not hold its bytes:
//!
//! ```compile_fail
//! let _ = atomos_pppoe::ppp::pap::Field::fixed(&[0; 256]);
//! ```
//!
//! ```compile_fail
//! use atomos_pppoe::ppp::{chap, pap};
//!
//! let name = chap::Name::fixed(b"BNG");
//! let _: pap::Field<&[u8]> = name.widened();
//! ```

use std::num::NonZeroU8;

/// The bytes `B`, from `LEAST` to `MOST` of them, both inclusive.
///
/// Its bytes are printed as `B` prints them: a field that holds a password
/// is printed as the password's storage prints it -- withheld, where that is
/// a secret's -- and a field that borrows a password's bytes is printed by
/// a `Debug` of its holder's that withholds them, as [`crate::ppp::pap::Request`]'s
/// does. The length of `B`'s bytes is taken on trust to stay what it was
/// when the field was made, as `BTreeMap` takes a key's `Ord`: storage whose
/// bytes change under a shared reference is a logic error, which no field
/// atomos makes has.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Bounded<B, const LEAST: usize, const MOST: usize>(B);

atomos_error::error! {
    /// Bytes of a length a field cannot carry.
    #[error("{length} bytes, where the field carries {least} to {most}")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Error {
        /// How many there were.
        pub length: usize,
        /// The fewest the field carries.
        pub least: usize,
        /// The most the field carries.
        pub most: usize,
    }
}

impl<B: AsRef<[u8]>, const LEAST: usize, const MOST: usize> Bounded<B, LEAST, MOST> {
    /// `bytes`, where there are from `LEAST` to `MOST` of them.
    ///
    /// # Errors
    ///
    /// [`Error`], for fewer or more; `bytes` are dropped with it.
    pub fn new(bytes: B) -> Result<Self, Error> {
        let length = bytes.as_ref().len();
        if (LEAST..=MOST).contains(&length) {
            Ok(Self(bytes))
        } else {
            Err(Error {
                length,
                least: LEAST,
                most: MOST,
            })
        }
    }

    /// The bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.0.as_ref()
    }

    /// The bytes' storage: for what takes the storage itself, as the CHAP
    /// response takes a password's secret.
    #[must_use]
    pub const fn get_ref(&self) -> &B {
        &self.0
    }

    /// How many bytes there are, as the length byte of a field of at most
    /// 255 says it: the compiler refuses this for a wider field.
    #[must_use]
    pub fn length_byte(&self) -> u8 {
        const {
            assert!(MOST <= 255, "a length byte says 255 at the most");
        }
        #[expect(
            clippy::cast_possible_truncation,
            reason = "at most MOST, which is at most 255"
        )]
        let length = self.bytes().len() as u8;
        length
    }

    /// The same bytes, borrowed: within the same bounds.
    #[must_use]
    pub fn borrowed(&self) -> Bounded<&[u8], LEAST, MOST> {
        Bounded(self.0.as_ref())
    }

    /// The same bytes, as a field whose bounds hold these: the compiler
    /// refuses bounds that are narrower.
    #[must_use]
    pub fn widened<const WIDER_LEAST: usize, const WIDER_MOST: usize>(
        self,
    ) -> Bounded<B, WIDER_LEAST, WIDER_MOST> {
        const {
            assert!(
                WIDER_LEAST <= LEAST && MOST <= WIDER_MOST,
                "a field is widened, never narrowed"
            );
        }
        Bounded(self.0)
    }
}

impl<'a, const LEAST: usize, const MOST: usize> Bounded<&'a [u8], LEAST, MOST> {
    /// The `N` bytes of `bytes`: the compiler refuses an `N` out of the
    /// bounds.
    #[must_use]
    pub const fn fixed<const N: usize>(bytes: &'a [u8; N]) -> Self {
        const {
            assert!(
                LEAST <= N && N <= MOST,
                "a field's bytes are within its bounds"
            );
        }
        Self(bytes.as_slice())
    }

    /// The bytes, for as long as they are borrowed.
    #[must_use]
    pub const fn slice(self) -> &'a [u8] {
        self.0
    }

    /// The same bytes, owned: within the same bounds.
    #[must_use]
    pub fn to_vec(self) -> Bounded<Vec<u8>, LEAST, MOST> {
        Bounded(self.0.to_vec())
    }

    /// The field a length byte `said` begins, which counts `COUNTED`
    /// bytes besides it -- an option's type and length -- and what follows
    /// it: `bytes` begin with what is counted. `None` where `said` counts
    /// fewer than `COUNTED`, or more than there are. A length byte says
    /// 255 at the most, so the field is 255 less `COUNTED` at the most,
    /// which the compiler holds the bounds to.
    pub(crate) fn counted<const COUNTED: usize>(
        said: u8,
        bytes: &'a [u8],
    ) -> Option<(Self, &'a [u8])> {
        const {
            assert!(
                LEAST == 0 && 255 - COUNTED <= MOST,
                "a field a length byte says holds every length it says"
            );
        }
        let said = usize::from(said);
        let field = bytes.get(COUNTED..said)?;
        Some((Self(field), &bytes[said..]))
    }

    /// The field a size byte `said` that is not nought begins, and what
    /// follows it in `bytes`: `None` where `said` is more than there are.
    /// The bounds hold every size it says, which the compiler checks.
    pub(crate) fn sized(said: NonZeroU8, bytes: &'a [u8]) -> Option<(Self, &'a [u8])> {
        const {
            assert!(
                LEAST <= 1 && 255 <= MOST,
                "a field a size byte says holds every size it says"
            );
        }
        let (field, rest) = bytes.split_at_checked(usize::from(said.get()))?;
        Some((Self(field), rest))
    }
}
