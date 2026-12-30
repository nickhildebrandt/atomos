// SPDX-License-Identifier: Apache-2.0

//! What the signer's keys sign, built by the signer itself from the typed
//! fields of a request -- never bytes a caller hands it to sign.
//!
//! **The anchor key's.** Every message begins with its purpose's domain
//! prefix, a text and a nought: `atomos journal boot start v1\0`. So a
//! signature of one is never one of another purpose's, nor a TPM's
//! attestation, whose structure (`TPMS_ATTEST`) begins with
//! `TPM_GENERATED_VALUE`, `0xff544347`, and the prefix with the letter `a`.
//! The fields follow in a fixed layout: the boot's ID (16 bytes), the
//! anchor count (8, big-endian), and the epoch key's public half, its
//! length (2, big-endian) first. Whoever verifies a journal's anchor builds
//! the same bytes from the same fields ([`boot_start`]).
//!
//! The brake log's checkpoint key's message is the ledger's note of a
//! checkpoint, built where the key is (`atomos_tpm::checkpoint::message`).

use crate::protocol::{BootStart, LARGEST_EPOCH_KEY, Unread};

/// The domain prefix of a boot's start, with its nought.
pub const BOOT_START: &[u8] = b"atomos journal boot start v1\0";

/// The message the anchor key signs for `start`.
///
/// # Errors
///
/// [`Unread::Long`] where the epoch key is longer than the protocol
/// carries ([`LARGEST_EPOCH_KEY`]): such a start was not read from one.
pub fn boot_start(start: &BootStart) -> Result<Vec<u8>, Unread> {
    let length = u16::try_from(start.epoch_key.len())
        .ok()
        .filter(|_| start.epoch_key.len() <= LARGEST_EPOCH_KEY)
        .ok_or(Unread::Long {
            length: start.epoch_key.len(),
            largest: LARGEST_EPOCH_KEY,
        })?;
    let mut message = Vec::with_capacity(BOOT_START.len() + 16 + 8 + 2 + start.epoch_key.len());
    message.extend_from_slice(BOOT_START);
    message.extend_from_slice(&start.boot);
    message.extend_from_slice(&start.count.to_be_bytes());
    message.extend_from_slice(&length.to_be_bytes());
    message.extend_from_slice(&start.epoch_key);
    Ok(message)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{BOOT_START, boot_start};
    use crate::protocol::{BootStart, LARGEST_EPOCH_KEY};

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-TPM-8. Technique: property. Oracle: invariant.
        /// Every message is the prefix and the typed fields in their
        /// layout, and nothing else: no field reaches the prefix, and the
        /// fields read back from where the layout puts them.
        #[test]
        fn a_message_is_the_prefix_and_the_typed_fields_alone(
            boot in any::<[u8; 16]>(),
            count in any::<u64>(),
            epoch_key in proptest::collection::vec(any::<u8>(), 0..=LARGEST_EPOCH_KEY),
        ) {
            let message = boot_start(&BootStart { boot, count, epoch_key: epoch_key.clone() })
                .expect("a message");
            let rest = message.strip_prefix(BOOT_START).expect("the prefix first");
            prop_assert_eq!(&rest[..16], &boot);
            prop_assert_eq!(&rest[16..24], &count.to_be_bytes());
            prop_assert_eq!(usize::from(u16::from_be_bytes([rest[24], rest[25]])), epoch_key.len());
            prop_assert_eq!(&rest[26..], epoch_key.as_slice());
        }
    }

    /// Verifies: REQ-TPM-8. Technique: boundary. Oracle: specification.
    #[test]
    fn an_epoch_key_longer_than_the_protocol_carries_makes_no_message() {
        let start = BootStart {
            boot: [0; 16],
            count: 1,
            epoch_key: vec![0; LARGEST_EPOCH_KEY + 1],
        };
        assert!(matches!(
            boot_start(&start),
            Err(crate::protocol::Unread::Long { length, largest: LARGEST_EPOCH_KEY })
                if length == LARGEST_EPOCH_KEY + 1
        ));
    }

    /// Verifies: REQ-TPM-8. Technique: partition. Oracle: specification.
    #[test]
    fn the_prefix_is_printable_text_and_a_nought_never_a_tpm_s_attestation() {
        // TPM_GENERATED_VALUE, the first four bytes of every TPMS_ATTEST,
        // begins with 0xff, which no printable text does.
        assert_eq!(0xff54_4347u32.to_be_bytes()[0], 0xff);
        assert_eq!(BOOT_START.last(), Some(&0));
        assert!(
            BOOT_START[..BOOT_START.len() - 1]
                .iter()
                .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
        );
    }
}
