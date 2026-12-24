// SPDX-License-Identifier: Apache-2.0

//! The image a test boots: the image that ships with the test fitting
//! declared once ([`fitting`]) and its layer ([`layer`]) -- for `atomos
//! test` and the acceptance tests alike, never in an image that ships.
//!
//! ## A test image is made from the image that ships
//!
//! No build makes a test image (Q-184, Q-185). What a test boots is made
//! from the UKI a build wrote, whichever machine wrote it ([`tested`]): its
//! sections as they are, but for a command line with a console on the
//! serial line, and an archive after the image's own with the daemon that
//! answers its claims, which `atomos-init` lays over the root. The root a
//! test boots is the one that ships, byte for byte, in its slot. The
//! engine lays the UKI out, the one way it lays out every image
//! ([`atomos_engine::deliver::laid_out`]); what differs is this crate's
//! [`fitting::TestFitting`], and nothing else.
//!
//! ## Why it is a crate of its own
//!
//! Both sides of §5 use it, as they use `atomos-qemu`: `atomos test`, the
//! product, makes its test images with it, and the acceptance tests and the
//! daemon's tests boot and read the same images. Neither the engine --
//! whose delivery is every image's, and a test image is no build's -- nor
//! the command line, which no other crate may link, is a place both reach
//! (§5d rule 28).

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod fitting;
pub mod layer;

use atomos_engine::deliver;
use atomos_image::initramfs::Initramfs;
use atomos_image::uki::{self, Payload, Section};

use crate::fitting::TestFitting;

/// What can go wrong making a test image.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The image it is made from could not be read, or the test image laid
    /// out.
    #[error("the image it is made from")]
    Image(#[from] deliver::Error),

    /// The test's layer could not be written.
    #[error("the test's layer")]
    Initramfs(#[from] atomos_image::initramfs::Error),

    /// The authority a test image trusts the world's clock by could not be
    /// made.
    #[error("a test's parts")]
    World(#[from] atomos_engine::world::Error),

    /// The test's own device on a network of the machine's could not be
    /// made (Q-251).
    #[error("the test's own WireGuard device")]
    Device(#[from] atomos_engine::material::Error),
}

/// The image a test boots, made from the image that ships (Q-184): its
/// stub, its kernel, its root filesystem and everything else it carries,
/// as they are -- but for the command line, the test fitting's
/// ([`TestFitting::command_line`]), and the test's layer in an archive
/// after the image's own ([`layer::entries`]), the test's line among it where
/// the image's archive has its own ([`deliver::COMMAND_LINE`]). Both
/// profiles are every image's, atomos Setup's line made from the test's
/// as a build makes it from the image's. What the test asks it is what the
/// image carries; the daemon is `testd`, which needs the C library, the GCC
/// runtime the C library itself depends on, and OpenSSL's libraries, which
/// systemd depends on -- and so starts in every image (its
/// `tests/linked.rs`).
///
/// Unsigned, and without a PCR policy: a test image is no machine's, and
/// the signature of the one it was made from covers bytes it no longer has.
/// A test that boots the TPM path gives it one of its own
/// ([`deliver::with_policy`], decision 0065).
///
/// # Errors
///
/// [`Error::Image`] for a file that is not a UKI this project made,
/// [`Error::World`] and [`Error::Device`] where OpenSSL could not make the
/// world's authority or a device's key, and [`Error::Initramfs`], which the
/// fixed paths of a test's layer never meet.
pub fn tested(shipped: &[u8], fitting: &TestFitting<'_>) -> Result<Vec<u8>, Error> {
    let text = |section: Section| -> Result<&str, Error> {
        let bytes = deliver::section_of(shipped, section)?;
        std::str::from_utf8(bytes).map_err(|_| {
            Error::Image(deliver::Error::Uki(uki::Error::Unreadable(format!(
                "its {} section is not text",
                section.word()
            ))))
        })
    };
    let line = fitting.command_line(text(Section::Cmdline)?);
    let said = deliver::Testable {
        claims: text(Section::Claims)?,
        networks: text(Section::Networks)?,
        world: text(Section::World)?,
        breakers: text(Section::Breakers)?,
    };
    let mut layer = Initramfs::new();
    for entry in layer::entries(fitting, said, &line)? {
        layer.add(&entry.path, entry.mode, entry.content)?;
    }
    let mut initrd = deliver::section_of(shipped, Section::Initrd)?.to_vec();
    layer.write(&mut initrd)?;
    // Every measured section as the image it is made from carries it, in
    // the order a build lays them out in, but for the command line, which
    // is the test's.
    let measured = deliver::SECTIONS
        .into_iter()
        .map(|section| {
            Ok(Payload {
                section,
                data: if section == Section::Cmdline {
                    line.as_bytes()
                } else {
                    deliver::section_of(shipped, section)?
                },
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    // Without a policy, laid out on the stub it was read from: it fails
    // only as reading the image would have.
    deliver::laid_out(
        &uki::stub_of(shipped).map_err(deliver::Error::from)?,
        &measured,
        (
            (deliver::section_of(shipped, Section::Linux)?, &initrd),
            &deliver::setup_line(line.as_bytes()),
        ),
        None,
    )
    .map_err(Error::from)
}
