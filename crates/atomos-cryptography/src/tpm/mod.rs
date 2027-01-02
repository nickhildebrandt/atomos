// SPDX-License-Identifier: Apache-2.0

//! The TPM 2.0, reached through Debian's TPM Software Stack (`libtss2-esys`,
//! by atomos's own generated binding, `atomos-tss2`, decision 0422): the
//! one place atomos's own code talks to a TPM (decision 0074; decision 0065
//! as amended 2026-12-23) -- but the hardware harness, which still frames
//! its commands by hand (`crates/atomos-hardware-harness/src/tpm`, a dated
//! row of `ci/temporary-code.tsv`) until 11-harnesstpm moves it here
//! (roadmap M3.309, its "Left:"). Built only with the feature `tpm`, so
//! that a program that never reaches a TPM neither links the stack nor
//! needs its headers to be built. A program reaches the machine's TPM
//! through the kernel's device and no other: the emulator a test asks on
//! the loopback ([`Device`]'s `Emulator`, the binding's `swtpm` interface)
//! is built with the tests' feature `tpm-emulator` alone, which C-CRYPTO-3
//! holds every build root but the tests' to leave off (roadmap M4.302).
//!
//! What is here is the mechanism, and nothing of what atomos means by it: a
//! context on the kernel's resource manager ([`Tpm::open`]), a persistent
//! object's public area read ([`Tpm::persistent`]), a key made under a
//! parent from a template ([`Tpm::create`]), a key pair loaded and described
//! ([`Tpm::loaded`]), a primary of the owner hierarchy made again from its
//! template ([`Tpm::primary`]), a digest signed by either under a policy the
//! session is walked through step by step ([`Tpm::sign`]), a secret sealed
//! to a policy and opened under it ([`Tpm::seal`], [`Tpm::unseal`]), a
//! policy's digest as the TPM itself works it out in a trial session
//! ([`Tpm::trial`]), and an NV index read, defined, written, counted and
//! taken away, each held to its Name ([`Tpm::nv_found`]); the endorsement
//! key made from a template or read where it is kept
//! ([`Tpm::endorsement_public`], [`Tpm::public_area`]), an NV index read
//! whole, held to the Name read of it first -- a maker's certificate
//! ([`Tpm::nv_contents`]) --, a credential opened
//! ([`Tpm::activate_credential`]), an object certified and PCRs quoted by an
//! attestation key ([`Tpm::certify`], [`Tpm::quote`]). Which parent, which
//! attributes, which policy and which moment are `atomos-tpm`'s.
//!
//! No type of the binding leaves this module: what goes in and comes out is
//! bytes as the TPM 2.0 specification marshals them (TPM 2.0 Part 2), the
//! module's own small types, and an [`Error`] that names the TPM's answer.
//!
//! **Sessions.** Every command that needs an authorization runs in a session
//! salted by the storage parent's public key and bound to it -- its secret
//! never sent in the clear, and the TPM's and this process's alone where
//! the parent's public area the TPM answers is its own, which nothing here
//! can hold to an identity yet -- with the parameter a command and its
//! answer can encrypt encrypted by AES-128 in CFB mode, the one symmetric
//! mode every PC Client TPM offers. A policy session is salted the same
//! way. A PCR's value is read in the clear: `TPM2_PCR_Read` has no
//! parameter a session encrypts.

mod attestation;
mod context;
mod nv;
mod object;
mod policy;
mod sealed;

use atomos_tss2::response;

pub use attestation::{Attestation, Endorsement, EndorsementRole};
pub use context::{Clock, Device, RANDOM, Tpm};
pub use nv::{COUNT_SIZE, Lockout, NvFound, NvWriter};
pub use object::{KeyPair, Kind, ObjectPublic, Primary, Template};
pub use policy::{Authorization, SigningKey, Step, Trial};
pub use sealed::{LARGEST_AUTHORIZATION, LARGEST_SECRET, Sealing};

/// The bits of `TPMA_OBJECT` (TPM 2.0 Part 2, §8.3), by their names there.
pub mod attribute {
    /// `fixedTPM`: the object cannot be duplicated out of this TPM.
    pub const FIXED_TPM: u32 = 1 << 1;
    /// `fixedParent`: the object's parent cannot change.
    pub const FIXED_PARENT: u32 = 1 << 4;
    /// `sensitiveDataOrigin`: the TPM made the object's secret.
    pub const SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
    /// `userWithAuth`: the USER role may be authorised by the object's
    /// authorization value, besides its policy.
    pub const USER_WITH_AUTH: u32 = 1 << 6;
    /// `adminWithPolicy`: the ADMIN role only by the object's policy.
    pub const ADMIN_WITH_POLICY: u32 = 1 << 7;
    /// `noDA`: the object is not subject to dictionary-attack protection.
    pub const NO_DA: u32 = 1 << 10;
    /// `restricted`: the key operates only on what the TPM made or checked.
    pub const RESTRICTED: u32 = 1 << 16;
    /// `decrypt`: the key decrypts.
    pub const DECRYPT: u32 = 1 << 17;
    /// `sign`: the key signs.
    pub const SIGN: u32 = 1 << 18;
}

atomos_error::error! {
    /// What the TPM, or the stack in front of it, answered where a command did
    /// not do its work.
    #[derive(Debug, PartialEq, Eq)]
    pub enum Error {
        /// No TPM could be reached on the device named.
        #[error("no TPM could be reached on {device} ({why})")]
        Unreached {
            /// The device, as [`Device`] says it.
            device: String,
            /// What the stack said.
            why: String,
        },
        /// A policy the command's session was walked through does not hold
        /// for the TPM's state: a PCR holds another value than the one bound,
        /// or the signature of an approved policy is not the key's
        /// (`TPM_RC_POLICY_FAIL`, `TPM_RC_VALUE`, `TPM_RC_SIGNATURE`).
        #[error("the TPM refused the policy, {0}: the moment it is bound to is not this one")]
        PolicyRefused(String),
        /// The authorization value given is not the object's
        /// (`TPM_RC_AUTH_FAIL`, `TPM_RC_BAD_AUTH`): a failure the TPM counts
        /// against its dictionary-attack protection, unless the object is
        /// `noDA`.
        #[error("the TPM refused {0}: the authorization value is not the object's")]
        Unauthorised(&'static str),
        /// The TPM's dictionary-attack protection refuses every authorization
        /// of an object that is not `noDA` until enough time has passed, or its
        /// lockout authorization resets it (`TPM_RC_LOCKOUT`).
        #[error(
            "the TPM refused {0}: it is in dictionary-attack lockout, and tries no authorization \
         value of an object until its recovery time has passed"
        )]
        LockedOut(&'static str),
        /// The object is not this TPM's: its private part fails the integrity
        /// check under the parent it is loaded under (`TPM_RC_INTEGRITY`,
        /// TPM 2.0 Part 1, §22.6: checked before anything is decrypted) -- the
        /// parent's seed is another TPM's, or this TPM's from before it was
        /// cleared. The TPM's own answer about the object, never about the
        /// TPM's state.
        #[error(
            "the TPM refused {0}: the object is not this TPM's -- another TPM made it, or this one \
         before it was cleared"
        )]
        Foreign(&'static str),
        /// A PCR was measured while the policy session was open, which fails
        /// the session whatever the PCR (`TPM_RC_PCR_CHANGED`), each of the
        /// times the command authorised by it was asked, each time in a new
        /// session: the command, by its name in TPM 2.0 Part 3, and how many
        /// times.
        #[error(
            "a PCR was measured during each of {1} attempts at {0}, each in a session of its own; \
         the TPM was too busy to ask"
        )]
        PcrsChanged(&'static str, usize),
        /// Nothing is at a persistent handle, or an NV index's, the command
        /// named.
        #[error("nothing is kept at the TPM's handle {0:#010x}")]
        Empty(u32),
        /// The NV index at a handle the command named is another than the one
        /// named: its Name, which its attributes and its policy make, is not
        /// the one the caller holds it to.
        #[error(
            "the NV index at {handle:#010x} is named {}, not {}: it was defined by another, or of \
         other attributes or another policy, and nothing is asked of it",
            atomos_hexadecimal::encode(found),
            atomos_hexadecimal::encode(expected)
        )]
        Renamed {
            /// The handle.
            handle: u32,
            /// The Name the TPM gives the index there.
            found: Vec<u8>,
            /// The Name the caller holds it to.
            expected: Vec<u8>,
        },
        /// The key a primary's template made is named otherwise than the
        /// caller holds it to: the template, or the hierarchy's seed, is not the
        /// one the name was made under. Nothing was asked of the key.
        #[error(
            "the template made a key named {}, not {}: nothing was asked of it",
            atomos_hexadecimal::encode(found),
            atomos_hexadecimal::encode(expected)
        )]
        OtherPrimary {
            /// The name of the key the template made.
            found: Vec<u8>,
            /// The name the caller holds it to.
            expected: Vec<u8>,
        },
        /// The TPM could not do the command for now -- it limits its rate of NV
        /// writes (`TPM_RC_NV_RATE`), its NV memory is not available
        /// (`TPM_RC_NV_UNAVAILABLE`), it tests itself, asks to be asked again
        /// or yielded -- and may later.
        #[error("the TPM could not do {command} for now: {answer}")]
        Busy {
            /// The command, by its name in TPM 2.0 Part 3.
            command: &'static str,
            /// The TPM's answer.
            answer: String,
        },
        /// The TPM refused the command for another reason, in its words.
        #[error("the TPM refused {command}: {answer}")]
        Refused {
            /// The command, by its name in TPM 2.0 Part 3; or the TPM stack's
            /// call that failed without one sent, by its name in the TCG ESAPI.
            command: &'static str,
            /// The TPM's or the stack's answer.
            answer: String,
        },
        /// Bytes the caller handed in are no marshalled structure of the kind
        /// named.
        #[error("the bytes given as {0} are not one")]
        Unmarshalled(&'static str),
        /// A value the caller handed in is outside what the TPM takes.
        #[error("{0}")]
        Unfit(String),
    }
}

/// The binding's error said as the command's, in the stack's words.
fn refused(command: &'static str, error: &atomos_tss2::Error) -> Error {
    Error::Refused {
        command,
        answer: atomos_error::said(error),
    }
}

/// [`refused`] for `TPM2_Load`: where the TPM's answer is that the private
/// part fails its integrity check under the parent (`TPM_RC_INTEGRITY` of
/// any parameter), [`Error::Foreign`].
fn refused_to_load(error: &atomos_tss2::Error) -> Error {
    match error.response() {
        Some(response::INTEGRITY) => Error::Foreign("TPM2_Load"),
        _ => refused("TPM2_Load", error),
    }
}

/// [`refused`] for a command of a policy's walk, or one authorised by it:
/// where the TPM's answer is that the policy does not hold -- a PCR at
/// another value, a signature not the key's, a digest that is not the
/// object's policy -- [`Error::PolicyRefused`].
fn refused_in_policy(command: &'static str, error: &atomos_tss2::Error) -> Error {
    match error.response() {
        Some(response::POLICY_FAIL | response::VALUE | response::SIGNATURE) => {
            Error::PolicyRefused(format!("{command}: {}", atomos_error::said(error)))
        }
        Some(response::PCR_CHANGED) => Error::PcrsChanged(command, 1),
        Some(response::AUTH_FAIL | response::BAD_AUTH) => Error::Unauthorised(command),
        Some(response::LOCKOUT) => Error::LockedOut(command),
        _ => refused(command, error),
    }
}

#[cfg(test)]
mod tests {
    use super::{Error, refused_in_policy, refused_to_load};

    /// The binding's error for a TPM's response code (TPM 2.0 Part 2, §6.6).
    fn answered(code: u32) -> atomos_tss2::Error {
        atomos_tss2::Error::Failed(atomos_foreign_failure(code))
    }

    /// The failure `Esys_*` reports for `code`.
    fn atomos_foreign_failure(code: u32) -> atomos_foreign::Failure {
        atomos_foreign::Failure::new("Esys_PolicyAuthorize", code, "tpm:said")
    }

    /// Verifies: REQ-TPM-6. Technique: partition. Oracle: specification.
    #[test]
    fn a_policy_s_refusal_is_told_from_a_measured_pcr_and_from_any_other_answer() {
        // TPM_RC_POLICY_FAIL, TPM_RC_VALUE of parameter 1, TPM_RC_SIGNATURE.
        for code in [0x09d, 0x1c4, 0x09b] {
            assert!(
                matches!(
                    refused_in_policy("TPM2_PolicyAuthorize", &answered(code)),
                    Error::PolicyRefused(said) if said.starts_with("TPM2_PolicyAuthorize: ")
                ),
                "{code:#x} is the policy's refusal"
            );
        }
        // TPM_RC_PCR_CHANGED.
        assert_eq!(
            refused_in_policy("TPM2_NV_Write", &answered(0x128)),
            Error::PcrsChanged("TPM2_NV_Write", 1)
        );
        // TPM_RC_AUTH_FAIL of session 1 and TPM_RC_BAD_AUTH of session 1:
        // a wrong authorization value; TPM_RC_LOCKOUT.
        for code in [0x98e, 0x9a2] {
            assert_eq!(
                refused_in_policy("TPM2_Unseal", &answered(code)),
                Error::Unauthorised("TPM2_Unseal"),
                "{code:#x}"
            );
        }
        assert_eq!(
            refused_in_policy("TPM2_Unseal", &answered(0x921)),
            Error::LockedOut("TPM2_Unseal")
        );
        // TPM_RC_HANDLE of handle 1, and an error of the binding's own.
        // (TPM_RC_INTEGRITY is no policy's answer: the command's refusal.)
        for error in [
            answered(0x08b),
            atomos_tss2::Error::Transport {
                call: "Esys_Sign",
                fault: atomos_tss2::transport::Fault::Answer(
                    atomos_tss2::transport::Malformed::Closed,
                ),
            },
        ] {
            assert!(
                matches!(
                    refused_in_policy("TPM2_Sign", &error),
                    Error::Refused { command: "TPM2_Sign", answer } if !answer.is_empty()
                ),
                "another answer is the command's refusal"
            );
        }
    }

    /// Verifies: REQ-SECRETS-82. Technique: partition. Oracle: specification.
    ///
    /// `TPM_RC_INTEGRITY` -- bare, or of the private part, parameter 1 --
    /// is the TPM's answer that the object is not its own; every other
    /// answer to `TPM2_Load` -- a busy TPM, one in lockout, a handle with
    /// nothing at it, a size the TPM refuses, the binding's own error -- is
    /// the command's refusal, never that.
    #[test]
    fn only_an_integrity_failure_says_an_object_is_another_tpm_s() {
        for code in [0x09f, 0x1df, 0x2df] {
            assert_eq!(
                refused_to_load(&answered(code)),
                Error::Foreign("TPM2_Load"),
                "{code:#x}"
            );
        }
        // TPM_RC_RETRY, TPM_RC_LOCKOUT, TPM_RC_HANDLE of handle 1,
        // TPM_RC_SIZE of parameter 1, TPM_RC_BINDING of parameter 2.
        for error in [
            answered(0x922),
            answered(0x921),
            answered(0x08b),
            answered(0x1d5),
            answered(0x2e5),
            atomos_tss2::Error::Transport {
                call: "Esys_Sign",
                fault: atomos_tss2::transport::Fault::Answer(
                    atomos_tss2::transport::Malformed::Closed,
                ),
            },
        ] {
            assert!(
                matches!(
                    refused_to_load(&error),
                    Error::Refused { command: "TPM2_Load", answer } if !answer.is_empty()
                ),
                "another answer is the command's refusal"
            );
        }
    }
}
