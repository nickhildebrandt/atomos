// SPDX-License-Identifier: Apache-2.0

//! The settings file: **which machine** this image is running on.
//!
//! Two descriptions, and the separation is the whole concept (master prompt
//! section 10):
//!
//! | File | Answers | Applies to |
//! | --- | --- | --- |
//! | The image's YAML | What is this system? | Every machine alike |
//! | This file | Which machine does it run on? | Exactly this one |
//!
//! The image is built; this comes into being when a machine is installed, lives
//! on its disk, and **survives every update**: an update replaces the UKI, not
//! the machine's bindings.
//!
//! ## Why it is a crate of its own
//!
//! Three sides read it and they do not know each other: the installer writes
//! it, `atomos build` reads it for a machine whose wiring is known in advance
//! (the PXE case of `Q-034`), and the target reads it at every boot. A format
//! read in several places belongs in exactly one, or two parsers drift and the
//! difference is a machine that does not come up (§5, `Q-054`).
//!
//! It depends on nothing of this project. Whoever may read the settings may not
//! inherit half the build through them.
//!
//! ## What is in it, and what can never be
//!
//! The name, the wiring, the disks, how the vault is opened, and the checksum of
//! the storage layout it was installed against. **No secret, ever** — and that
//! is structural rather than a rule to keep: there is no field here that could
//! hold one. A passphrase, a key, a `PPPoE` password: all of them are the vault's
//! (master prompt section 20, `Q-047`).
//!
//! ```text
//! settings: 1
//! hostname: gw01
//!
//! networks:
//!   - name: wan
//!     port: a4:bb:6d:00:1f:01
//!     tagged: false
//!   - name: private
//!     port: a4:bb:6d:00:1f:02
//!     tagged: false
//!   - name: guests
//!     port: a4:bb:6d:00:1f:02
//!     tagged: true
//!
//! storage:
//!   - pool: data
//!     disks: [S3Z8NB0KA12345, S3Z8NB0KA67890]
//!     adopt: false
//!
//! vault:
//!   unlock: passphrase
//!
//! layout: 0e5c1d2b9a7f4e63
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod check;
mod text;

pub use check::Error;

/// A settings file refused, and where in it.
#[derive(Debug, thiserror::Error)]
#[error("{}{error}", position.map(|(line, column)| format!("{line}:{column}: ")).unwrap_or_default())]
pub struct Refused {
    /// The line and column of what the refusal is about, when it is about one
    /// place. A file that does not parse says its own place in the error.
    pub position: Option<(u64, u64)>,
    /// What is wrong.
    pub error: Error,
}

impl Refused {
    /// The refusal, at the place in the file the thing it names was written.
    pub(crate) fn at(error: Error, places: &text::Places) -> Self {
        let position = match &error {
            Error::Unreadable { .. } => None,
            Error::Later { .. } => places.version,
            Error::Unusable { field, value, .. } => match *field {
                "hostname" => places.hostname,
                "vault.unlock" => places.unlock,
                "networks.port" => places.ports.get(value).copied(),
                _ => places.networks.get(value).copied(),
            },
            Error::Twice { what, name } if what.contains("pool") => places.pools.get(name).copied(),
            Error::Twice { name, .. } => places.networks.get(name).copied(),
            Error::NoNativeNetwork { port, .. } => places.ports.get(port).copied(),
            Error::TwoNativeNetworks { second, .. } => places.networks.get(second).copied(),
            Error::DiskTwice { disk, .. } => places.disks.get(disk).copied(),
            Error::NoDisks { pool } => places.pools.get(pool).copied(),
        };
        Self { position, error }
    }
}

/// The version this crate writes, and the only one it reads.
///
/// A file from a later atomos is refused by number rather than
/// half-understood: a binding read wrongly is a machine that comes up on the
/// wrong socket.
pub const VERSION: u32 = 1;

/// Everything a machine knows about itself that its image cannot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Settings {
    /// What this machine is called.
    ///
    /// Here rather than in the image, because a name is the property of a
    /// machine and not of a system: two machines built from one configuration
    /// are two machines. The installer always asks for one.
    pub hostname: String,
    /// Which socket each logical network is on, and whether it is tagged there.
    pub networks: Vec<Wiring>,
    /// Which disks each pool is made of.
    pub storage: Vec<Pool>,
    /// How the vault is opened on this machine.
    pub vault: Unlocking,
    /// The checksum of the storage layout this machine was installed against,
    /// or none before there is any storage.
    ///
    /// Opaque here on purpose: what goes into it is the storage block's
    /// business (master prompt section 9), and this file only has to say what it
    /// was so that an update can refuse to change it silently.
    pub layout: Option<String>,
}

/// One logical network, and the socket it is on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wiring {
    /// The network, by the name the image gave it.
    pub name: String,
    /// The port, by the hardware address of the interface on it.
    ///
    /// A MAC rather than a kernel name: `enp3s0` is a name the kernel invents
    /// from a bus position, and a machine that gets a second card renames the
    /// first. The installer writes a `.link` file matching this address, and
    /// `systemd-udevd` gives the socket the network's name before anything else
    /// looks.
    pub port: String,
    /// Whether this network arrives on that port with its VLAN tag.
    ///
    /// Exactly one network per port arrives **untagged** — that is the port
    /// rule, and it is required rather than conventional (§11c) — and any
    /// number arrive tagged on top of it.
    pub tagged: bool,
}

/// One pool, and the disks it is made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pool {
    /// The pool, by the name the image gave it.
    pub pool: String,
    /// The disks, by serial number.
    ///
    /// A serial rather than `/dev/sda`: the path is where the kernel happened
    /// to find it this boot, and a machine whose pool depends on the order two
    /// controllers answered in is a machine that eventually does not start.
    pub disks: Vec<String>,
    /// Whether this pool is being **taken over** rather than created.
    ///
    /// Adoption is not creation: the installer has to recognise a pool it did
    /// not make and leave every byte in it alone, which is a different set of
    /// refusals from "make a pool here".
    pub adopt: bool,
}

/// How the vault is opened on this machine.
///
/// The choice is made when the image is built; what is bound here is which of
/// the two this machine uses. Neither carries anything secret: a passphrase is
/// typed and a sealed key is the TPM's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Unlocking {
    /// Which way.
    pub by: Key,
}

/// The two ways a vault is opened (master prompt section 20, `Q-014`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Key {
    /// Somebody types it on the console.
    Passphrase,
    /// The TPM releases it, sealed to the boot measurements.
    Tpm,
}

impl Key {
    /// The word this is written as.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Passphrase => "passphrase",
            Self::Tpm => "tpm",
        }
    }
}

impl Settings {
    /// Read a settings file, and refuse one that contradicts itself.
    ///
    /// Reading and checking are one step on purpose: a file that parses and
    /// then says two networks arrive untagged on one socket is not settings
    /// somebody can act on, and the moment to say so is now rather than at the
    /// next boot.
    ///
    /// # Errors
    ///
    /// [`Refused`]: the [`Error`], naming the field and what is wrong with it,
    /// and the line and column of what it is about (§6).
    pub fn read(written: &str) -> Result<Self, Refused> {
        let (settings, places) = text::read(written)?;
        check::everything(&settings).map_err(|error| Refused::at(error, &places))?;
        Ok(settings)
    }

    /// The settings as they are written down.
    ///
    /// Deterministic: the same settings are the same bytes, whatever order they
    /// were assembled in (§13). Two machines that were bound the same way have
    /// identical files, which is what makes a difference worth looking at.
    #[must_use]
    pub fn written(&self) -> String {
        text::write(self)
    }

    /// Which port a network is on, and whether it is tagged there.
    #[must_use]
    pub fn wiring_of(&self, network: &str) -> Option<&Wiring> {
        self.networks.iter().find(|wiring| wiring.name == network)
    }

    /// The untagged network on a port, which is the name that port answers to.
    ///
    /// What a tagged network's `parent` is: the port carries exactly one
    /// untagged network, `systemd-udevd` renames the socket to it, and every
    /// tagged network on the same port sits on top of that name.
    #[must_use]
    pub fn port_is_called(&self, port: &str) -> Option<&str> {
        self.networks
            .iter()
            .find(|wiring| wiring.port == port && !wiring.tagged)
            .map(|wiring| wiring.name.as_str())
    }

    /// Which disks a pool is made of.
    #[must_use]
    pub fn disks_of(&self, pool: &str) -> Option<&[String]> {
        self.storage
            .iter()
            .find(|entry| entry.pool == pool)
            .map(|entry| entry.disks.as_slice())
    }
}
