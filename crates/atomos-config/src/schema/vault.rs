// SPDX-License-Identifier: Apache-2.0

//! How the vault opens (Q-123).
//!
//! The image says it (Q-014): the TPM, sealed to this machine's boot
//! measurements -- the one regular way since Q-405, decision 0258 -- a
//! passphrase somebody types at every boot, or, for a virtual machine alone,
//! the passphrase the hypervisor hands it as a credential. A machine that
//! needs a vault says how it opens: no way is the default.
//!
//! The TPM's way, as the running machine keeps it (decision 0258): the
//! vault's passphrase sealed as a systemd credential on the ESP
//! ([`SEALED`]), handed on by `atomos-init` once its headers hold
//! ([`HANDED`]), opened before `sysinit.target` ([`OPEN_UNIT`]) into
//! [`OPENED`], which the keyring reads and removes; and sealed again by
//! the machine itself ([`SEAL_UNIT`]) where it opened from the seal atomos
//! Setup staged at installation. The passphrase is never asked for on a
//! machine the TPM opens (Q-484): a seal that no longer opens is recovered
//! through atomos Setup (M8.24).

use atomos_yaml::Spanned;
use serde::Deserialize;

use crate::schema::registry::{Absence, Block, Described, Field, Kind, Shape, Shaped, Value, Word};

/// The dataset of a machine's state pool its device vault is kept in
/// (Q-128): the keyring's alone, made where the pool is made. A name atomos
/// keeps for its own, which no dataset a configuration declares can have.
/// On an encrypted pool, encrypted with the machine's early key (Q-399),
/// never with one the vault derives: the keyring that opens the vault keeps
/// the device vault in it, and gives the pool its keys.
pub const DEVICE_VAULT_DATASET: &str = "atomos-keyring";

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

/// The directory, root's alone, the device vault's dataset is mounted in.
pub const KEYRING_DIRECTORY: &str = "/var/lib/atomos-keyring";

/// Where the device vault's dataset is mounted.
pub const DEVICE_VAULT_MOUNT: &str = "/var/lib/atomos-keyring/vault";

/// Where the image carries the vault: the file beside the configuration, as
/// it was written, every entry sealed.
pub const CARRIED: &str = "/usr/lib/atomos/vault";

/// Where the image carries the keyring that opens the vault and holds it.
pub const PROGRAM: &str = atomos_programs::KEYRING.path;

/// The keyring's unit, which runs [`PROGRAM`] (Q-115): what a unit that
/// asks it for a secret is ordered after.
pub const KEYRING_UNIT: &str = "atomos-keyring.service";

/// Where systemd asks the keyring for a unit's credential: what a unit's
/// `LoadCredential=` names (Q-128, decision 0033).
pub const GIVE: &str = "/run/atomos-keyring/give";

/// Where an empty file says the device vault holds an entry: what a unit's
/// condition asks before it makes something the vault keeps.
pub const KEPT: &str = "/run/atomos-keyring/kept";

/// The tables of who is given and who keeps what, a file for each part of
/// the image that asks.
pub const CREDENTIAL_TABLES: &str = "/etc/atomos/credentials.d";

/// The project's CA root (Q-485): its certificate and key, as the build
/// makes them where the vault lacks them (M3.5) -- kept in the project's
/// vault as its compartment `signing/ca_root`, never as an entry, and so in
/// no machine's vault: the name it is rotated by, which is its
/// compartment's after `signing/` -- one name for both.
pub const CA_ROOT: &str = atomos_vault::compartment::Signing::CaRoot.word();

/// The entry the issuing intermediate of `machine` is kept under (Q-485,
/// roadmap M4.59): issued by the project's CA root at a build, carried in
/// that machine's vault alone, where its keyring issues its servers'
/// certificates from it -- its clock's NTS keys (Q-263).
#[must_use]
pub fn issuing_entry(machine: impl std::fmt::Display) -> String {
    atomos_pki::authority::issuing_entry(&machine.to_string())
}

/// The file beside the project's keys the certificate of `machine`'s
/// issuing intermediate is kept in ([`issuing_entry`]): what a build reads
/// to issue it again in its last days.
#[must_use]
pub fn issuing_file(machine: impl std::fmt::Display) -> String {
    format!("ca-issuing-{machine}.crt")
}

/// The entry the key `machine`'s receiver answers with is kept under
/// (decision 0098): a P-384 key its project makes once, as the build makes
/// a tunnel's keys (Q-132) and the backup's (Q-454), its public half a file
/// beside the project's keys that `atomos publish` takes the machine by and
/// by nothing else.
#[must_use]
pub fn receiver_entry(machine: impl std::fmt::Display) -> String {
    format!("receiver_{machine}")
}

/// The entry of the project's vault the authority of the router pair `pair`
/// is (decision 0128): a root of its own, which the members' certificates
/// for their DHCP failover are issued from, and which no other machine's
/// certificate chains to -- Kea takes any certificate of its trust anchor's
/// and checks no name. Made by the build, carried in both members' vaults.
#[must_use]
pub fn pair_authority_entry(pair: &str) -> String {
    format!("{}{pair}", atomos_pki::authority::PAIR_ENTRY)
}

/// The file beside the project's keys the certificate of the pair `pair`'s
/// authority is kept in ([`pair_authority_entry`]).
#[must_use]
pub fn pair_authority_file(pair: &str) -> String {
    format!("pair-{pair}.crt")
}

/// The entry of the project's vault the cluster of the site `site` is kept
/// in (roadmap M5.1, decision 0148): the token its members join with, the
/// five authorities k3s signs its own certificates with, and the key the
/// service accounts' tokens are signed with -- the cluster's own, never the
/// internal CA's. Made by the build, carried in every member's vault.
#[must_use]
pub fn cluster_entry(site: &str) -> String {
    atomos_pki::authority::cluster_entry(site)
}

/// The file beside the project's keys the certificate of the cluster of
/// `site`'s servers' authority is kept in ([`cluster_entry`]): what a
/// client of its API server trusts.
#[must_use]
pub fn cluster_file(site: &str) -> String {
    format!("k3s-{site}-ca.crt")
}

/// The file beside the project's keys the public half of `machine`'s
/// receiver's key is kept in ([`receiver_entry`]), a public key in PEM.
#[must_use]
pub fn receiver_public_file(machine: &str) -> String {
    format!("receiver-{machine}.pem")
}

/// The directory of the ESP the vault's sealed passphrase is kept in,
/// beside the machine ID, below where the running machine mounts the ESP:
/// one of its own, the one place on the ESP the unit that seals may write.
pub const SEALED_DIRECTORY: &str = "/efi/EFI/atomos/vault";

/// Where the vault's passphrase is kept sealed to the TPM (decision 0258):
/// a systemd credential named [`CREDENTIAL`], in base64, sealed to the
/// image's signed PCR policy for PCR 11 and to PCR 7 and PCR 12 by their
/// values -- or, as atomos Setup stages it at installation, to PCR 7 alone
/// beside the signed policy. `atomos_init::sealed_key::VAULT`'s place, as
/// the running machine reaches it.
pub const SEALED: &str = "/efi/EFI/atomos/vault/vault.tpm";

/// Where the unit that seals writes the new seal before it takes
/// [`SEALED`]'s name: FAT renames nothing atomically.
pub const SEALING: &str = "/efi/EFI/atomos/vault/vault.new";

/// The name the passphrase is sealed under, which `systemd-creds` holds an
/// opening to: a credential sealed for another name opens nothing here.
pub const CREDENTIAL: &str = "atomos-vault";

/// Where `atomos-init` hands the sealed passphrase on to be opened: its
/// copy, there only where the credential is sealed as atomos seals it.
pub const HANDED: &str = "/run/atomos-init/vault.tpm";

/// Where `atomos-init` says the credential it handed on is the one Setup
/// staged -- sealed to PCR 7 beside the signed policy, not yet to PCR 12 --
/// which the machine seals again in full once it opened.
pub const STAGED: &str = "/run/atomos-init/vault-staged";

/// Where `atomos-init` leaves why it refused the sealed passphrase, one
/// line.
pub const REFUSED: &str = "/run/atomos-init/vault-refused";

/// Where `atomos-init` leaves that the ESP kept no sealed passphrase.
pub const NONE: &str = "/run/atomos-init/vault-none";

/// The unit that opens [`HANDED`] before `sysinit.target`, the one moment
/// the image's signed PCR policy opens what is sealed to it (decision 0065).
pub const OPEN_UNIT: &str = "atomos-vault-open.service";

/// Its runtime directory, root's alone, kept after it ends for the keyring.
pub const OPENED_DIRECTORY: &str = "/run/atomos-vault";

/// Where [`OPEN_UNIT`] leaves the passphrase it opened: read and removed by
/// the keyring.
pub const OPENED: &str = "/run/atomos-vault/opened";

/// The directory of the keyring's runtime directory it leaves [`TO_SEAL`]
/// in, root's alone: the one place there [`SEAL_UNIT`] may write.
pub const TO_SEAL_DIRECTORY: &str = "/run/atomos-keyring/seal";

/// Where the keyring leaves the passphrase for [`SEAL_UNIT`] where the vault
/// opened by anything but the full seal: removed by that unit whatever came
/// of it.
pub const TO_SEAL: &str = "/run/atomos-keyring/seal/passphrase";

/// The unit that seals the vault's passphrase to the TPM in full.
pub const SEAL_UNIT: &str = "atomos-vault-seal.service";

/// The unit that makes [`SEALED_DIRECTORY`] on an ESP that has none.
pub const DIRECTORY_UNIT: &str = "atomos-vault-directory.service";

/// Where [`SEAL_UNIT`] says it sealed the passphrase in full at this start
/// and replaced the staged seal: what lets [`MARK_UNIT`] mark it.
pub const SEALED_IN_FULL: &str = "/run/atomos-keyring/seal/sealed-in-full";

/// The TPM's mark that the vault's passphrase was sealed in full on this
/// machine (decision 0258, state model 0094): an NV counter of the owner's,
/// beside the minimum's (`0x01A70001`), the last version marked good
/// (`0x01A70002`), the brake's ledger anchor (`0x01A70003`) and the
/// brake's first count (`0x01A70004`), defined and counted once, with the
/// attributes the anchor has. Where it is defined, a seal atomos Setup
/// staged is never opened again.
pub const MARK_INDEX: u32 = 0x01A7_0005;

/// [`MARK_INDEX`]'s attributes, the brake's ledger anchor's
/// (`atomos_image::floor::ATTRIBUTES`): a counter, written and read by its
/// own empty authorization, never locked out by the TPM's dictionary-attack
/// protection; not `TPMA_NV_ORDERLY`, which a TPM keeps in RAM and may lose
/// at a shutdown it was not told of.
pub const MARK_ATTRIBUTES: u32 = 0x0204_0014;

/// The unit that defines [`MARK_INDEX`] once the passphrase opened from the
/// full seal, or was sealed in full at this start.
pub const MARK_UNIT: &str = "atomos-vault-mark.service";

/// The `vault` block: how the machine's vault opens (Q-123). Required
/// wherever something needs a vault, and without a default: the way decides
/// who can open the machine's secrets, which the file says where a reader
/// sees it.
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
                something needs a vault, and without a default: the way decides who can open the \
                machine's secrets, which the file says where a reader sees it.",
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
    /// Released by the TPM, bound to the boot's measurements: staged by
    /// atomos Setup at installation and sealed again in full by the machine
    /// at its first start (decision 0258). On every target, a virtual
    /// machine's through its virtual TPM (Q-405).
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

    /// What it means for the machine, as a summary says it: who or what opens
    /// it, and what it costs.
    #[must_use]
    pub fn said(self) -> &'static str {
        match self {
            Self::Passphrase => "opened with its passphrase, typed at the console at every boot",
            Self::Tpm => {
                "opened by the TPM, sealed to this machine's boot measurements -- by atomos \
                 Setup at installation, and by the machine itself again at its first start"
            }
            Self::Hypervisor => {
                "opened by the hypervisor, from its credential atomos.vault, which holds the \
                 passphrase -- whoever controls the hypervisor can open it; deriving the key \
                 takes 128 MiB of memory at every boot, as a vault made today is made"
            }
        }
    }
}
