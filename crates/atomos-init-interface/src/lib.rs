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
//! reads a file, writes, mounts or hands on, and nothing here links a
//! cryptography library, since PID 1 links this crate (decision 0074). The
//! layers' memory, and what an image's other slices keep of it, are
//! `atomos-layer-memory`'s, which PID 1 links as the build does.
//!
//! ```
//! use atomos_init_interface::{policy, sealed_key};
//!
//! // Where systemd reads the image's PCR public key, and where the ESP
//! // keeps the SSH host key sealed to the TPM.
//! assert_eq!(policy::KEY, "tpm2-pcr-public-key.pem");
//! assert_eq!(sealed_key::HOST_KEY.sealed, "EFI/ATOMOS/ssh/host.tpm");
//! ```

#![forbid(unsafe_code)]

pub mod policy;
pub mod sealed_key;
