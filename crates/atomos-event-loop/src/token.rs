// SPDX-License-Identifier: Apache-2.0
//
// From calloop 0.14.5's `token` and the token types of its `sys` and
// `loop_logic` by Elinor Berger and the calloop contributors, under the MIT
// licence (ATTRIBUTION.md); the number laid out on 64 bits on every target,
// and the exhaustion an error rather than a panic, are atomos's own.

//! The numbers an event comes back with: which source, which time the place
//! it holds was given out, and which of its descriptors and timers.

use crate::Error;

/// One descriptor or timer of a source in the loop: the number its events
/// come back with. A source made of others tells their events apart by it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Token {
    /// The source's place in the loop.
    slot: u32,
    /// How many sources held the place before this one, wrapping.
    generation: u16,
    /// Which of the source's descriptors and timers, numbered from nought
    /// at each registration.
    part: u16,
}

impl Token {
    /// The token of a place's first part.
    pub(crate) const fn first(slot: u32, generation: u16) -> Self {
        Self {
            slot,
            generation,
            part: 0,
        }
    }

    /// The registration the token is one part of.
    pub(crate) const fn registration(self) -> RegistrationToken {
        RegistrationToken {
            slot: self.slot,
            generation: self.generation,
        }
    }

    /// The number epoll hands back with the token's events: the place, the
    /// generation and the part, high to low.
    pub(crate) fn data(self) -> u64 {
        (u64::from(self.slot) << 32) | (u64::from(self.generation) << 16) | u64::from(self.part)
    }

    /// The token of a number [`data`](Self::data) made; every number is
    /// one.
    pub(crate) const fn of(data: u64) -> Self {
        let [s0, s1, s2, s3, g0, g1, p0, p1] = data.to_be_bytes();
        Self {
            slot: u32::from_be_bytes([s0, s1, s2, s3]),
            generation: u16::from_be_bytes([g0, g1]),
            part: u16::from_be_bytes([p0, p1]),
        }
    }
}

/// A source in the loop, as [`LoopHandle::insert_source`] returns it: what
/// [`LoopHandle::remove`] is told. Once its source has left the loop it
/// names no source ever again, whatever the loop holds later.
///
/// [`LoopHandle::insert_source`]: crate::LoopHandle::insert_source
/// [`LoopHandle::remove`]: crate::LoopHandle::remove
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RegistrationToken {
    slot: u32,
    generation: u16,
}

impl RegistrationToken {
    /// The source's place in the loop.
    pub(crate) const fn slot(self) -> u32 {
        self.slot
    }

    /// How many sources held the place before.
    pub(crate) const fn generation(self) -> u16 {
        self.generation
    }
}

/// Where a source takes the tokens of its descriptors and timers from, one
/// for each, as it registers them.
#[derive(Debug)]
pub struct TokenFactory {
    next: Option<Token>,
}

impl TokenFactory {
    /// The tokens of one registration of `registration`, from part nought.
    pub(crate) const fn new(registration: RegistrationToken) -> Self {
        Self {
            next: Some(Token::first(registration.slot, registration.generation)),
        }
    }

    /// The next token.
    ///
    /// # Errors
    ///
    /// [`Error::Exhausted`] past the 65,536th of one registration.
    pub fn token(&mut self) -> Result<Token, Error> {
        let token = self.next.ok_or(Error::Exhausted {
            what: "part of a source",
        })?;
        self.next = token
            .part
            .checked_add(1)
            .map(|part| Token { part, ..token });
        Ok(token)
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert_eq, proptest};

    use super::{RegistrationToken, Token, TokenFactory};
    use crate::Error;

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_token_is_the_number_it_comes_back_with(slot: u32, generation: u16, part: u16) {
            let token = Token { slot, generation, part };
            prop_assert_eq!(Token::of(token.data()), token);
            prop_assert_eq!(Token::of(token.data()).data(), token.data());
        }
    }

    #[test]
    fn the_fields_are_laid_out_high_to_low() {
        let token = Token {
            slot: 1,
            generation: 2,
            part: 3,
        };
        assert_eq!(token.data(), 0x0000_0001_0002_0003);
        assert_eq!(
            token.registration(),
            RegistrationToken {
                slot: 1,
                generation: 2
            }
        );
    }

    #[test]
    fn a_registration_numbers_its_parts_until_they_run_out() {
        let registration = RegistrationToken {
            slot: 4,
            generation: 5,
        };
        assert_eq!((registration.slot(), registration.generation()), (4, 5));
        let mut tokens = TokenFactory::new(registration);
        for part in 0..=u16::MAX {
            let token = tokens.token().expect("a token");
            assert_eq!(token.part, part);
            assert_eq!(token.registration(), registration);
        }
        assert!(matches!(
            tokens.token(),
            Err(Error::Exhausted {
                what: "part of a source"
            })
        ));
    }
}
