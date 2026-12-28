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
//! - [`layers`]: decision 0152's arithmetic of the base's floor and the
//!   workload's bounds on a machine of a given memory, which PID 1 laid
//!   until a generator of its own, `atomos-layers-generator`, lays them at
//!   every start, and the node agent reserves the kubelet's share by, and
//!   what an image's other slices keep of the memory: held here, beside what
//!   PID 1 shares, as the generator's library is no other crate's.
//!
//! What PID 1 does with them -- the copies it hands on, the verdicts it
//! leaves, the ESPs it writes a seal onto -- stays its own, as the drop-ins
//! the generator lays stay the generator's: nothing here writes, mounts or
//! hands on -- the one thing read is an image's tree, by [`layers::kept`]
//! -- and nothing here links a cryptography library, since PID 1 links this
//! crate (decision 0074).
//!
//! ```
//! use atomos_init_interface::layers;
//!
//! // A machine of 16 GiB whose image's other slices keep nothing, and
//! // which holds nothing of its own beyond them: the base's floor is its
//! // most, a gibibyte; the room kept a gibibyte too, more than a twentieth
//! // of the memory; the workload's swap an eighth; and the workload is
//! // stopped at what they leave.
//! let laid = layers::of(16 << 30, 0, 0);
//! assert_eq!(laid.floor, layers::FLOOR_MOST);
//! assert_eq!(laid.swap, 2 << 30);
//! assert_eq!(laid.most, 12 << 30);
//! assert!(laid.high < laid.most);
//! ```

#![forbid(unsafe_code)]

pub mod layers;
pub mod policy;
pub mod sealed_key;
