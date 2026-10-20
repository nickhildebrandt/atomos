// SPDX-License-Identifier: Apache-2.0

//! How the vault opens (Q-123).
//!
//! Whoever builds the image decides it, and the image says it (Q-014): a
//! passphrase somebody types at every boot, a key the installer sealed to this
//! machine's TPM, or -- for a virtual machine alone -- the passphrase the
//! hypervisor hands it as a credential. No default: which one is a decision
//! about who can open this machine's secrets, so a configuration that
//! references one says it, and the check step names the three until it does.

use serde::Deserialize;
use serde_saphyr::Spanned;

/// The subvolume of a machine's first pool its runtime vault is kept in
/// (Q-128): the keyring's alone, made where the pool is made. A name with a
/// hyphen, which no subvolume a configuration declares can have.
pub const RUNTIME_SUBVOLUME: &str = "atomos-keyring";

/// The directory, root's alone, the runtime vault's subvolume is mounted in.
pub const RUNTIME_DIRECTORY: &str = "/var/lib/atomos-keyring";

/// Where the runtime vault's subvolume is mounted.
pub const RUNTIME_MOUNT: &str = "/var/lib/atomos-keyring/vault";

/// Where the image carries the vault: the file beside the configuration, as
/// it was written, every entry sealed.
pub const CARRIED: &str = "/usr/lib/atomos/vault";

/// Where the image carries the keyring that opens the vault and holds it.
pub const PROGRAM: &str = "/usr/lib/atomos/atomos-keyring";

/// Where systemd asks the keyring for a unit's credential: what a unit's
/// `LoadCredential=` names (Q-128, decision 0033).
pub const GIVE: &str = "/run/atomos-keyring/give";

/// Where an empty file says the runtime vault holds an entry: what a unit's
/// condition asks before it makes something the vault keeps.
pub const KEPT: &str = "/run/atomos-keyring/kept";

/// The tables of who is given and who keeps what, a file for each part of
/// the image that asks.
pub const CREDENTIAL_TABLES: &str = "/etc/atomos/credentials.d";

/// The internal CA's root in the vault (Q-201): its certificate and key, as
/// `atomos vault ca` makes them.
pub const CA_ROOT: &str = "ca_root";

/// What the keyring gives a unit in the root's name, issued from it at every
/// boot rather than kept: the root's certificate, and the servers'
/// intermediate's certificate and key.
pub const CA_ROOT_CERTIFICATE: &str = "ca_root_certificate";
/// The servers' intermediate's certificate.
pub const CA_SERVERS_CERTIFICATE: &str = "ca_servers_certificate";
/// The servers' intermediate's key.
pub const CA_SERVERS_KEY: &str = "ca_servers_key";

/// The `vault` block.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vault {
    /// How it opens.
    pub unlock: Spanned<Unlock>,
}

/// The ways a vault opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unlock {
    /// Typed at the console, at every boot.
    Passphrase,
    /// Released by the TPM, which the installer sealed it to, bound to the
    /// boot's measurements. An installation's alone: nothing seals one for a
    /// machine no installer prepares.
    Tpm,
    /// The passphrase, handed over by the hypervisor as the credential
    /// `atomos.vault` (Q-120). A virtual machine's alone, and never a fallback
    /// after another way failed.
    Hypervisor,
}

impl Unlock {
    /// The word for it, as the configuration writes it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Passphrase => "passphrase",
            Self::Tpm => "tpm",
            Self::Hypervisor => "hypervisor",
        }
    }

    /// Whether an image opens its vault this way at boot yet. A TPM opens
    /// what the installer sealed to it, and the installer is not built.
    #[must_use]
    pub fn opens_at_boot(self) -> bool {
        !matches!(self, Self::Tpm)
    }

    /// What it means for the machine, as a summary says it: who or what opens
    /// it, and what it costs.
    #[must_use]
    pub fn described(self) -> &'static str {
        match self {
            Self::Passphrase => "opened with its passphrase, typed at the console at every boot",
            Self::Tpm => {
                "opened by the TPM, sealed by the installer to this machine's boot measurements"
            }
            Self::Hypervisor => {
                "opened by the hypervisor, from its credential atomos.vault, which holds the \
                 passphrase -- whoever controls the hypervisor can open it; deriving the key \
                 takes about 1 GiB of memory for about a second at every boot, so a virtual \
                 machine of less than about 1.5 GiB cannot open it"
            }
        }
    }
}
