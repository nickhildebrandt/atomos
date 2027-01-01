// SPDX-License-Identifier: Apache-2.0

//! How a `PPPoE` session proves to the access concentrator who it is: the
//! methods it admits, one definition for every reader and writer of them --
//! the configuration's `networks[].pppoe.authentication`, the plan, the
//! NetworkManager profile the build writes and atomos's own client.
//!
//! The policy is the owner's and is held by the type, never by a caller:
//!
//! - **CHAP with MD5 (RFC 1994) is the standard** (A-7, the owner
//!   2026-12-18): the most secure method a provider's concentrator speaks,
//!   where the password never crosses the line.
//! - **PAP (RFC 1334) is admitted beside it only where the configuration
//!   acknowledges** [`PAP_ACKNOWLEDGEMENT`] (A-7; Q-547's answer, the
//!   coordinator 2026-12-22): it sends the password in the clear to
//!   whoever answers the line's discovery first, which nothing on the line
//!   authenticates.
//! - **MS-CHAPv1 and EAP are never admitted** (M4.29, the cryptography
//!   standard of 2026-12-13), and **MS-CHAPv2 is not either** until a
//!   provider that needs it is named (Q-547's answer): its response rests on
//!   DES keys of 56 bits, which one key search breaks whatever the password.
//!
//! So there are two sets, and no value of this type admits another method.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// The methods a `PPPoE` session admits (A-7, M4.29, Q-547's answer).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Authentication {
    /// CHAP with MD5 alone: the standard, never written.
    #[default]
    Chap,
    /// CHAP with MD5, and PAP where the access concentrator insists on it:
    /// written `pap`, and admitted only with [`PAP_ACKNOWLEDGEMENT`]
    /// acknowledged.
    ChapAndPap,
}

/// The warning a configuration acknowledges to admit PAP (A-7, Q-547's
/// answer): its identifier in the catalogue of findings (decision 0154),
/// which the configuration raises for a line that writes `pap` and atomos's
/// own client names where a concentrator insists on PAP it was not given.
pub const PAP_ACKNOWLEDGEMENT: &str = "pppoe-password-in-the-clear";

/// What a method no set admits is refused with, by the word a provider's
/// documentation writes it in: refused, never translated (decision 0082),
/// as no set stands in for it.
const NEVER_ADMITTED: &str = "is never admitted: MS-CHAPv1's response falls to single DES keys, \
     and EAP-MD5 authenticates nobody to the machine and hands an eavesdropper what an offline \
     dictionary attack needs (M4.29, the cryptography standard of 2026-12-13)";

/// What MS-CHAPv2 is refused with (Q-547's answer).
const NOT_ADMITTED: &str = "is not admitted: MS-CHAPv2's response rests on DES keys of 56 bits, \
     which one key search breaks whatever the password, and no provider atomos knows of requires \
     it (Q-547's answer, 2026-12-22)";

/// What every refusal of a method ends with: what the configuration writes
/// instead.
const INSTEAD: &str = "leave `authentication` out to prove the session by CHAP, or write `pap` \
     where the provider takes nothing else, with `pppoe-password-in-the-clear` acknowledged";

impl Authentication {
    /// The word it is written as.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Chap => "chap",
            Self::ChapAndPap => "pap",
        }
    }

    /// Whether it admits PAP, the password in the clear.
    #[must_use]
    pub fn admits_pap(self) -> bool {
        self == Self::ChapAndPap
    }

    /// The set a word writes.
    ///
    /// # Errors
    ///
    /// What the word is refused with: a method no set admits, named by
    /// the decision that refuses it, or a word that names no method.
    pub fn from_word(word: &str) -> Result<Self, Refused> {
        match word {
            "chap" => Ok(Self::Chap),
            "pap" => Ok(Self::ChapAndPap),
            "ms_chap_v2" => Err(Refused::NotAdmitted(word.to_owned())),
            "ms_chap" | "ms_chap_v1" | "eap" | "eap_md5" => {
                Err(Refused::NeverAdmitted(word.to_owned()))
            }
            _ => Err(Refused::Unknown),
        }
    }
}

impl fmt::Display for Authentication {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

atomos_error::error! {
    /// Why a word is no set of methods.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refused {
        /// MS-CHAPv2 (Q-547's answer).
        #[error("`{0}` {NOT_ADMITTED}: {INSTEAD}")]
        NotAdmitted(String),
        /// MS-CHAPv1 or EAP (M4.29).
        #[error("`{0}` {NEVER_ADMITTED}: {INSTEAD}")]
        NeverAdmitted(String),
        /// A word that names no method: not repeated, as it may be anything a
        /// person typed (decision 0126).
        #[error("the word names no method: {INSTEAD}")]
        Unknown,
    }
}

impl Serialize for Authentication {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.word())
    }
}

impl<'de> Deserialize<'de> for Authentication {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let word = String::deserialize(deserializer)?;
        // Every refusal in its own words, the unknown word's included: a
        // reader's list of variants would offer `chap`, which the
        // configuration refuses as the standard written (decision 0082).
        Self::from_word(&word).map_err(serde::de::Error::custom)
    }
}
