// SPDX-License-Identifier: Apache-2.0

//! What `atomos-init`, the first program of a machine, shares with the
//! programs that run after it (CONTRIBUTING §5d rule 4): held once, so that
//! none of them links PID 1's library and none writes these a second way.
//!
//! - [`policy`]: where PID 1 hands systemd the image's signed PCR policy
//!   (decision 0065), which the device signer reads its key and signature
//!   from.
//! - [`sealed_key`]: the form of a credential sealed to the TPM as atomos
//!   seals it -- the PCRs it binds by value and the one its signed policy
//!   is for, which `atomos-tpm` seals by -- and the check PID 1 holds the
//!   ESP's credentials to before anything opens them.
//!
//! What PID 1 does with them -- the copies it hands on, the verdicts it
//! leaves, the ESPs it writes a seal onto -- stays its own: nothing here
//! writes, mounts, reads or hands on, and nothing here links a
//! cryptography library, since PID 1 links this crate (decision 0074).
//! The layers' memory of decision 0152 is not PID 1's: the layers'
//! generator lays it, by `atomos-layer-memory`.
//!
//! ```
//! use atomos_init_interface::policy;
//!
//! // PID 1 hands systemd the image's signed PCR policy under `/run`, its
//! // signature and its key side by side.
//! assert_eq!(policy::TO, "run/systemd");
//! assert_eq!(policy::FILES, [policy::SIGNATURE, policy::KEY]);
//! ```

#![forbid(unsafe_code)]

pub mod partition;
pub mod policy;
pub mod sealed_key;
