// SPDX-License-Identifier: Apache-2.0

//! What a test hands a machine through QEMU's firmware configuration
//! (`atomos_qemu::machine::Handed`): the prober's claims, networks, world
//! and the rest -- each packed by Zstandard where the test writes it
//! (`atomos_test_image::handed::written`, on the host), and unpacked where
//! the machine reads it ([`unpacked`]): the name of the packed file and the
//! bound of what it unpacks to are this crate's, so that both sides read
//! them from one place -- a leaf apart from `atomos-test-world`, whose
//! line formats the CI's driver reads, so that the driver links no
//! decoder for them.
//!
//! **Why packed.** Linux reads a file of the firmware configuration a page
//! a `read` (kernfs), and for each read selects the file again and skips
//! what was read before a byte at a time, each byte a port read the
//! hypervisor answers (`drivers/firmware/qemu_fw_cfg.c`,
//! `fw_cfg_read_blob`): a file of `k` pages costs `4096 k (k - 1) / 2`
//! reads. Under a build VM's nested KVM each costs about 9 microseconds:
//! the flagship's prober read its 124,008 bytes of claims in 17 s and its
//! 194,880 bytes in 42 s, before it answered anything -- and the machine it
//! probes is started only after (breakwaits, 2026-12-26). Packed, the same
//! claims are a sixth of the pages, and a thirty-sixth of the reads.
//!
//! **Bounded.** What is read is the hypervisor's, and a file unpacks to at
//! most [`MOST`] bytes, its decoder's window at most [`WINDOW`]: past
//! either, cut short, not a Zstandard frame or not UTF-8, it is said by its
//! name ([`Unhanded`]), never read as less.
//!
//! **By the one decoder of the workspace** (`atomos-archive-decoder`, the
//! owner of the compressions' reading, ci/owners.tsv), and through it by
//! Debian's libzstd (decision 0039): in the test daemon too, which it adds
//! to no image, as OpenSSL's `libssl3t64`, which systemd depends on,
//! depends on `libzstd1` -- and a test image is not made of one whose
//! build's record does not keep it (`atomos_test_image::LINKS`). The
//! decoder's bzip2 is a feature nobody here asks for: the test daemon links
//! no libbz2.
//!
//! ```
//! use atomos_test_handed::{Unhanded, packed_name, unpacked};
//!
//! assert_eq!(packed_name("claims"), "claims.zst");
//! assert!(matches!(
//!     unpacked("claims", b"no Zstandard frame"),
//!     Err(Unhanded::Unpackable { .. })
//! ));
//! ```

#![forbid(unsafe_code)]

use atomos_archive_decoder::{Bounds, Zstd};

/// The most a handed file unpacks to, in bytes: ten times the largest
/// foreseen, the prober's claims of a router with a full catalogue of
/// attacks, some 400 kB.
pub const MOST: usize = 4 << 20;

/// The largest window a handed file's decoder may take, in bytes: the one
/// libzstd gives a stream packed at the level the host packs at, 19, its
/// size not said beforehand -- a window of 2^23 bytes
/// (`ZSTD_defaultCParameters`, libzstd 1.5).
pub const WINDOW: u64 = 8 << 20;

/// The name of the file a handed text is packed into, beside the text
/// itself: what QEMU is told to hand.
#[must_use]
pub fn packed_name(name: &str) -> String {
    format!("{name}.zst")
}

/// A handed file a machine could not read as the text it was handed.
#[derive(Debug, thiserror::Error)]
pub enum Unhanded {
    /// It unpacks to more than [`MOST`].
    #[error("{name} was handed unpacking to more than {MOST} bytes")]
    Overlong {
        /// The name it was handed under.
        name: String,
    },
    /// It is cut short, no Zstandard frame, or one that asks for a window
    /// past [`WINDOW`].
    #[error("{name} was handed as no whole Zstandard frame")]
    Unpackable {
        /// The name it was handed under.
        name: String,
        /// What the decoder said.
        #[source]
        why: atomos_archive_decoder::Error,
    },
    /// It unpacks to bytes that are no UTF-8.
    #[error("{name} was handed unpacking to no text")]
    NoText {
        /// The name it was handed under.
        name: String,
        /// Where the text ends.
        #[source]
        why: std::string::FromUtf8Error,
    },
}

/// The text the file `name` was handed as, from the `bytes` the machine
/// read of it.
///
/// # Errors
///
/// [`Unhanded`]: bytes that unpack to more than [`MOST`], that are cut
/// short, no Zstandard frame or one whose window is past [`WINDOW`], or
/// that unpack to no UTF-8.
pub fn unpacked(name: &str, bytes: &[u8]) -> Result<String, Unhanded> {
    let bounds = Bounds {
        expanded_bytes: MOST as u64,
        memory_bytes: WINDOW,
    };
    let unpacked =
        atomos_archive_decoder::decode(Zstd, bytes, bounds).map_err(|why| match why {
            atomos_archive_decoder::Error::Expanded { .. } => Unhanded::Overlong {
                name: name.to_owned(),
            },
            why => Unhanded::Unpackable {
                name: name.to_owned(),
                why,
            },
        })?;
    String::from_utf8(unpacked).map_err(|why| Unhanded::NoText {
        name: name.to_owned(),
        why,
    })
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::io::Write as _;

    use atomos_archive_encoder::{Encoder, Encoding};

    use super::{MOST, Unhanded, unpacked};

    /// `bytes` packed as the host packs a handed file: Zstandard at 19, its
    /// size not said beforehand -- or at `level`.
    fn packed_at(level: i32, bytes: &[u8]) -> Vec<u8> {
        let mut encoder = Encoder::new(Encoding::Zstd(level), Vec::new()).expect("an encoder");
        encoder.write_all(bytes).expect("packed");
        encoder.finish().expect("ended")
    }

    fn packed(bytes: &[u8]) -> Vec<u8> {
        packed_at(19, bytes)
    }

    #[test]
    fn a_text_packed_as_the_host_packs_it_is_read_back_as_it_was() {
        // Requirement: what the machine reads is the text the test wrote,
        // byte for byte. Technique: equivalence partitions -- empty, one
        // line, the size of the flagship's claims, and the bound itself.
        // Oracle: the round trip through the workspace's one encoder.
        let claims = (0..3000).fold(String::new(), |mut claims, line| {
            writeln!(
                claims,
                "a:claim/{line}\t4\ta:-\tcommand-succeeds\tsh -c true"
            )
            .expect("written");
            claims
        });
        for (name, text) in [
            ("unasked", String::new()),
            ("wires", "uplink\tcard0\tuntagged\n".to_owned()),
            ("claims", claims),
            ("world", "a".repeat(MOST)),
        ] {
            assert_eq!(
                unpacked(name, &packed(text.as_bytes())).expect("read back"),
                text,
                "{name}"
            );
        }
    }

    #[test]
    fn what_is_not_a_whole_packed_text_within_its_bounds_is_said_by_its_name() {
        // Requirement: a file past its bound, cut short, not packed, asking
        // for a window past the bound or not text is refused by its name,
        // never read as fewer claims. Technique: one fault each of the
        // five. Oracle: the error's kind and its words.
        let text = (0..2000).fold(String::new(), |mut text, line| {
            writeln!(text, "line {line}").expect("written");
            text
        });
        let whole = packed(text.as_bytes());

        let cut = &whole[..whole.len() / 2];
        let Err(Unhanded::Unpackable { name, .. }) = unpacked("claims", cut) else {
            panic!("half a frame was read");
        };
        assert_eq!(name, "claims");

        let Err(why) = unpacked("networks", text.as_bytes()) else {
            panic!("a text handed unpacked was read");
        };
        assert!(matches!(why, Unhanded::Unpackable { .. }));
        assert_eq!(
            why.to_string(),
            "networks was handed as no whole Zstandard frame"
        );

        let bomb = packed(&vec![b'a'; MOST + 1]);
        let Err(why) = unpacked("world", &bomb) else {
            panic!("a file past the bound was read");
        };
        assert!(matches!(&why, Unhanded::Overlong { name } if name == "world"));
        assert_eq!(
            why.to_string(),
            format!("world was handed unpacking to more than {MOST} bytes")
        );

        // Zstandard's highest level asks for a window of 2^27 bytes.
        let wide = packed_at(22, text.as_bytes());
        let Err(Unhanded::Unpackable { name, why }) = unpacked("clock", &wide) else {
            panic!("a frame past the window was read");
        };
        assert_eq!(name, "clock");
        assert!(
            matches!(why, atomos_archive_decoder::Error::Memory { .. }),
            "{why:?}"
        );

        let Err(why) = unpacked("zone", &packed(b"caf\xe9\n")) else {
            panic!("no UTF-8 was read as text");
        };
        assert!(matches!(why, Unhanded::NoText { .. }));
        assert_eq!(why.to_string(), "zone was handed unpacking to no text");
    }
}
