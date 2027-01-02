// SPDX-License-Identifier: Apache-2.0

//! The version an installer stick brings, written into the free slot of the
//! installed machine it is started on (Q-471, decision 0098): the second of
//! the two ways a version reaches a machine, beside a push -- one writer,
//! the source and the reading of the machine alone differ. atomos Setup,
//! started from the stick, hands it the trigger -- a person's yes, or an
//! administrator's order written on the stick -- and [`brought`] does the
//! rest: the installed machine read from its disk ([`crate::installed`]),
//! the stick's version asked of the stick ([`crate::medium`]), and the
//! writer's steps run unchanged and in order ([`crate::written::written`]):
//! the free slot alone, the manifest's signatures held to the installed
//! image's administrators before a line of it is read, the project, the
//! machine, the day, the system and the minimum its TPM holds, every part
//! held to the manifest, the verity partition and the UKI written, and the
//! boot entry last, with its boots counted -- so that a version that does
//! not start falls back to the one marked good.
//!
//! What the confined `take` unit has on a machine that runs, had here:
//!
//! | On a machine that runs | Here |
//! | --- | --- |
//! | the publication lock, one push at a time ([`crate::machine::PUBLICATION`]) | none: the stick is the one source, and nothing else runs on the machine while Setup does; the ESP's own lock ([`crate::esp::Esp::locked`]) is taken by the brake as ever |
//! | the hardware record the hardware unit left | the hardware read now, on the machine itself ([`atomos_hardware::inventory::Inventory::of`]) |
//! | the brake's anchor, kept by the clock unit before the pass | kept by the same function before the pass ([`crate::kept::Kept::anchor_kept`]) |
//! | the boot's identifier and the TPM's clock the clock unit sensed | not sensed: the brake judges by the boot's clock and the wall clock, and says so |
//! | the restart reason left for the unit that starts the machine again | none: Setup starts the machine again once this returns |

use std::path::Path;

use crate::medium::Medium;
use crate::written;

pub use self::brought::{Opened, brought};

mod brought;

/// What the version is written from and into.
#[derive(Debug, Clone, Copy)]
pub struct Stick<'a> {
    /// The installed machine's disk, by the kernel's name: `nvme0n1`.
    pub disk: &'a str,
    /// The version the stick carries for the machine.
    pub medium: &'a Medium,
    /// A directory of the caller's own, in memory, where the installed
    /// machine's ESP and the image in the slot it marks good are mounted
    /// while the version is written.
    pub at: &'a Path,
    /// The machine's TPM.
    pub tpm: atomos_cryptography::tpm::Device,
}

atomos_error::error! {
    /// Why the stick's version was not written.
    #[derive(Debug)]
    pub enum Error {
        /// The installed machine was not read.
        #[error("reading the installed machine")]
        Installed(#[from] crate::installed::Error),
        /// A directory a mount goes onto could not be made.
        #[error("making {}", path.display())]
        Made {
            /// Which.
            path: std::path::PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// The image in the slot marked good was not made a verified device.
        #[error(transparent)]
        Mapped(#[from] atomos_init::verity::device::Unmade),
        /// A mount the kernel refused.
        #[error("mounting {} at {}", mounted.display(), target.display())]
        Mounted {
            /// What was mounted.
            mounted: std::path::PathBuf,
            /// Where.
            target: std::path::PathBuf,
            /// What the kernel said.
            #[source]
            source: atomos_syscall_process::Errno,
        },
        /// The writer did not write it.
        #[error(transparent)]
        Written(#[from] written::Error),
        /// What was opened of the installed machine did not let go.
        #[error("what was opened of the installed machine did not let go: {left}")]
        Unclosed {
            /// What is left, each said.
            left: String,
        },
        /// The version was written, and what was opened of the installed
        /// machine to write it did not let go.
        #[error(
            "{version} is written into the free slot and starts at the next start, and what was \
             opened of the installed machine did not let go: {left} -- start the machine again \
             before writing anything else to it"
        )]
        Closed {
            /// The version written.
            version: String,
            /// What is left, each said.
            left: String,
        },
    }
}

/// Why the brake's clocks are not sensed under atomos Setup.
pub const UNSENSED: &str = "atomos Setup reads neither the boot's identifier nor the TPM's clock \
                            for the velocity brake: it judges by the boot's clock and the wall \
                            clock";

/// What a person is told where the stick's version was not written, `error`
/// as the writer or the reading said it -- the version expired said as the
/// stick's, with how to write it again, `rewrite`: `atomos installer write
/// <stick> --settings ...`.
#[must_use]
pub fn said(error: &Error, rewrite: &str) -> String {
    if let Error::Written(written::Error::Refused(crate::judged::Refusal::Expired {
        expires,
        ..
    })) = error
    {
        return format!(
            "this stick's version expired on {expires}; write the stick again with `{rewrite}`, \
             and nothing has been written"
        );
    }
    atomos_error::said(error)
}
