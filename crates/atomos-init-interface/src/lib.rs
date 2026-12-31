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
//! - [`layers`]: where the base's floor and the workload's bounds of
//!   decision 0152 are laid and the drop-ins they are filled into, what an
//!   image's other slices keep of the memory and what the machine holds of
//!   its own, which the node agent reserves the kubelet's share by; the
//!   arithmetic itself is `atomos-layer-memory`'s.
//!
//! What PID 1 does with them -- the copies it hands on, the verdicts it
//! leaves, the drop-ins it writes, the ESPs it writes a seal onto -- stays
//! its own: nothing here writes, mounts or hands on -- the one thing read
//! is an image's tree, by [`layers::kept`] and [`layers::own`] -- and
//! nothing here links a cryptography library, since PID 1 links this
//! crate (decision 0074).
//!
//! ```
//! use atomos_init_interface::layers;
//!
//! // The workload's bounds are laid for this boot alone, beside the text
//! // the image carries for them.
//! assert!(layers::WORKLOAD_MEMORY.starts_with("run/systemd/system/"));
//! assert!(layers::WORKLOAD_MEMORY_TEXT.starts_with("usr/lib/atomos/"));
//! ```

#![forbid(unsafe_code)]

pub mod layers;
pub mod partition;
pub mod policy;
pub mod sealed_key;
