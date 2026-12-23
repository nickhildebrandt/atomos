// SPDX-License-Identifier: Apache-2.0

//! How the vault opens (Q-123).
//!
//! The image says it (Q-014): a key the installer sealed to this machine's
//! TPM -- the one regular way since Q-405 -- a passphrase somebody types at
//! every boot, or, for a virtual machine alone, the passphrase the
//! hypervisor hands it as a credential. A machine that needs a vault says
//! how it opens: no way is the default while the TPM's opens nothing at boot
//! (M8.4).

use atomos_yaml::Spanned;
use serde::Deserialize;

use crate::schema::registry::{Absence, Block, Described, Field, Kind, Shape, Shaped, Value, Word};

/// The dataset of a machine's state pool its runtime vault is kept in
/// (Q-128): the keyring's alone, made where the pool is made. A name atomos
/// keeps for its own, which no dataset a configuration declares can have.
/// On an encrypted pool, encrypted with the machine's early key (Q-399),
/// never with one the vault derives: the keyring that opens the vault keeps
/// the runtime vault in it, and gives the pool its keys.
pub const RUNTIME_DATASET: &str = "atomos-keyring";

/// The early unit (Q-399): `atomos-keyring early`, which opens the early
/// key the state pool keeps sealed the way the vault opens -- before the
/// local filesystems are mounted -- and gives it to
/// [`super::storage::EARLY_KEY_UNIT`], and the passphrase a person typed to
/// the keyring. Root's, as the keyring is.
pub const EARLY_UNIT: &str = "atomos-early-unlock.service";

/// The early unit's runtime directory: root's alone.
pub const EARLY_DIRECTORY: &str = "/run/atomos-early";

/// Where the early unit gives the early key, and the passphrase: what the
/// unit that loads the key names in its `LoadCredential=`.
pub const EARLY_GIVE: &str = "/run/atomos-early/give";

/// Where the early unit has the early key as the pool keeps it, sealed,
/// read from the pool's property before the unit's program starts.
pub const EARLY_SEALED: &str = "/run/atomos-early/sealed";

/// The directory, root's alone, the runtime vault's dataset is mounted in.
pub const RUNTIME_DIRECTORY: &str = "/var/lib/atomos-keyring";

/// Where the runtime vault's dataset is mounted.
pub const RUNTIME_MOUNT: &str = "/var/lib/atomos-keyring/vault";

/// Where the image carries the vault: the file beside the configuration, as
/// it was written, every entry sealed.
pub const CARRIED: &str = "/usr/lib/atomos/vault";

/// Where the image carries the keyring that opens the vault and holds it.
pub const PROGRAM: &str = "/usr/lib/atomos/atomos-keyring";

/// The keyring's unit, which runs [`PROGRAM`] (Q-115): what a unit that
/// asks it for a secret is ordered after.
pub const KEYRING_UNIT: &str = "atomos-keyring.service";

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
/// the build makes them where the vault lacks them (M3.5).
pub const CA_ROOT: &str = "ca_root";

/// The entry the key `machine`'s receiver answers with is kept under
/// (decision 0098): a P-384 key its project makes once, as the build makes
/// a tunnel's keys (Q-132) and the backup's (Q-454), its public half a file
/// beside the project's keys that `atomos publish` takes the machine by and
/// by nothing else.
#[must_use]
pub fn receiver_entry(machine: &str) -> String {
    format!("receiver_{machine}")
}

/// The entry of the project's vault the authority of the router pair `pair`
/// is (decision 0128): a root of its own, which the members' certificates
/// for their DHCP failover are issued from, and which no other machine's
/// certificate chains to -- Kea takes any certificate of its trust anchor's
/// and checks no name. Made by the build, carried in both members' vaults.
#[must_use]
pub fn pair_authority_entry(pair: &str) -> String {
    format!("{}{pair}", atomos_vault::authority::PAIR_ENTRY)
}

/// The file beside the project's keys the certificate of the pair `pair`'s
/// authority is kept in ([`pair_authority_entry`]).
#[must_use]
pub fn pair_authority_file(pair: &str) -> String {
    format!("pair-{pair}.crt")
}

/// The file beside the project's keys the public half of `machine`'s
/// receiver's key is kept in ([`receiver_entry`]), a public key in PEM.
#[must_use]
pub fn receiver_public_file(machine: &str) -> String {
    format!("receiver-{machine}.pem")
}

/// The `vault` block: how the machine's vault opens (Q-123). Required
/// wherever something needs a vault, and without a default: the one regular
/// way, the TPM (Q-405), opens nothing at boot until the installer seals a
/// vault to it (M8.4), and a default that opened nothing would leave a
/// machine whose host key, clock and pools silently fall back.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vault {
    /// How it opens.
    pub unlock: Spanned<Unlock>,
}

impl Described for Vault {
    const BLOCK: &'static Block = {
        let (unlock,) = match None::<&Self> {
            Some(Self { unlock }) => (Some(unlock),),
            None => (None,),
        };
        &Block {
            name: "Vault",
            help: "The `vault` block: how the machine's vault opens (Q-123). Required wherever \
                something needs a vault, and without a default: the one regular way, the TPM \
                (Q-405), opens nothing at boot until the installer seals a vault to it (M8.4), and \
                a default that opened nothing would leave a machine whose host key, clock and \
                pools silently fall back.",
            closed: true,
            fields: &[Field::of(
                unlock,
                "unlock",
                Kind::Choice,
                Absence::Refused(
                    "choice-not-written: the block's one field: `vault` written says how it opens",
                ),
                "How it opens.",
            )],
        }
    };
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

impl Shaped for Unlock {
    const SHAPE: Shape = {
        let (Some(Self::Passphrase | Self::Tpm | Self::Hypervisor) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: Self::Passphrase.word(),
                help: "Typed at the console, at every boot.",
            },
            Word {
                word: Self::Tpm.word(),
                help: "Released by the TPM, which the installer sealed it to, bound to the boot's \
                    measurements. An installation's alone: nothing seals one for a machine no \
                    installer prepares.",
            },
            Word {
                word: Self::Hypervisor.word(),
                help: "The passphrase, handed over by the hypervisor as the credential \
                    `atomos.vault` (Q-120). A virtual machine's alone, and never a fallback after \
                    another way failed.",
            },
        ]))
    };
}

impl Unlock {
    /// The word for it, as the configuration writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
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
    pub fn said(self) -> &'static str {
        match self {
            Self::Passphrase => "opened with its passphrase, typed at the console at every boot",
            Self::Tpm => {
                "opened by the TPM, sealed by the installer to this machine's boot measurements"
            }
            Self::Hypervisor => {
                "opened by the hypervisor, from its credential atomos.vault, which holds the \
                 passphrase -- whoever controls the hypervisor can open it; deriving the key \
                 takes 128 MiB of memory at every boot, as a vault made today is made"
            }
        }
    }
}
