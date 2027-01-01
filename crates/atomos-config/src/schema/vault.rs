// SPDX-License-Identifier: Apache-2.0

//! How the vault opens (Q-123).
//!
//! The image says it (Q-014): the TPM, sealed to this machine's boot
//! measurements -- the one regular way since Q-405, decision 0258 -- a
//! passphrase somebody types at every boot, or, for a virtual machine alone,
//! the passphrase the hypervisor hands it as a credential. A machine that
//! needs a vault says how it opens: no way is the default.
//!
//! The TPM's way, as the running machine keeps it (decision 0258 as amended
//! 2026-12-23): the vault's unlock key -- 32 bytes, from which the vault's
//! wrapping key and the early key are derived by HKDF, so that a start
//! derives nothing from a passphrase -- sealed once, at installation, by the
//! TPM under the moment of the machine's next start, on every ESP of the
//! boot set ([`SEALED`] on the one it started from), and opened by the
//! keyring itself before `sysinit.target` -- on a machine with a pool by
//! the early unit alone, before any pool is read, which hands the keyring
//! the key ([`EARLY_UNIT`], [`BARRIER_UNIT`]). The machine seals nothing
//! and writes nothing of it. A
//! passphrase is never asked for on a machine the TPM opens (Q-484): a seal
//! that no longer opens is recovered through atomos Setup (M8.24).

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

/// The early unit (Q-399): `atomos-keyring early`, which opens the vault the
/// way it opens -- before the local filesystems are mounted -- derives the
/// early key from the unlock key that opened it, kept nowhere, and gives it
/// to [`super::storage::EARLY_KEY_UNIT`], and gives the keyring the unlock
/// key the vault opened with, so that a start opens the vault once. Where
/// the TPM opens the vault, it opens the seal before any pool is read, and
/// is there for every machine with a pool, its pool encrypted or not
/// (roadmap M4.60). Root's, as the keyring is.
pub const EARLY_UNIT: &str = "atomos-early-unlock.service";

/// The target reached once the keyring runs, which [`EARLY_UNIT`] gave the
/// unlock key to, or gives it now: it requires the keyring running already
/// (`Requisite=`) and is ordered after its start, so where that start ends
/// without a running keyring -- failed, cut short by a unit it needs, its
/// job cancelled, or skipped by a condition -- this target fails, and its
/// failure starts [`EARLY_ENDED_TARGET`]: of those, `BindsTo=` stops the
/// early unit only where the keyring's own start failed. `multi-user.target` wants it; where the TPM opens
/// the vault it wants the early unit, which the keyring waits for and
/// wants no more, so that nothing the keyring pulls in pulls this in
/// again.
pub const EARLY_HANDED_TARGET: &str = "atomos-early-handed.target";

/// The target whose start stops [`EARLY_UNIT`] (`Conflicts=`) and the keys
/// it holds with it: started where [`EARLY_HANDED_TARGET`] fails, the
/// keyring's start ended without a keyring that runs -- so that a key held
/// for a keyring that never comes is held no longer than that start.
pub const EARLY_ENDED_TARGET: &str = "atomos-early-ended.target";

/// The barrier before the pools (roadmap M4.60; decision 0065 as amended
/// 2026-12-29): the unit that measures [`POOLS_PHASE`] into PCR 11 before
/// any pool of a machine whose vault opens at boot is created or imported
/// -- after the early unit, where the TPM opens the vault -- so that the
/// moment the image's signed PCR policy opens the vault's seal in is over
/// before the machine reads storage nobody signed. Where it fails, the
/// machine stops, as at `sysinit`'s barrier.
pub const BARRIER_UNIT: &str = "atomos-pcrphase-pools.service";

/// The barrier's runtime directory, root's alone: made by systemd as
/// [`BARRIER_UNIT`] starts, and kept until the machine stops
/// (`RuntimeDirectoryPreserve=yes`), so that it is there from the moment
/// the seal opens in is over -- once a start, whatever stops the barrier
/// after. Where the TPM opens the vault, the early unit does not start
/// where it is there ([`EARLY_UNIT`] runs once a start): a start of it
/// after that moment would ask a TPM that refuses the seal, and stop the
/// machine. Empty: the barrier writes nothing into it.
pub const POOLS_PHASE_DIRECTORY: &str = "/run/atomos-pools-phase";

/// The phase word [`BARRIER_UNIT`] has systemd's `systemd-pcrextend`
/// measure into PCR 11, as it measures systemd's own: atomos's, since no phase of
/// systemd's stands between the TPM's early units and the pools' import --
/// its first in a booted system, `sysinit`, comes after the local
/// filesystems, which the pools are -- and named apart from systemd's
/// words, which never begin so.
pub const POOLS_PHASE: &str = "atomos-pools";

/// The early unit's runtime directory: root's alone.
pub const EARLY_DIRECTORY: &str = "/run/atomos-early";

/// Where the early unit gives the early key, and the unlock key: what the
/// unit that loads the key names in its `LoadCredential=`.
pub const EARLY_GIVE: &str = "/run/atomos-early/give";

/// The option `atomos-keyring` is told the keyboard layout under, before
/// its other arguments, where it asks a person for the passphrase: the
/// machine's layout by its configuration's code, which the question names
/// (`--keyboard de`). The keyring's own copy is held to this one by its
/// tests.
pub const KEYBOARD_OPTION: &str = "--keyboard";

/// The directory, root's alone, the device vault's dataset is mounted in.
pub const KEYRING_DIRECTORY: &str = "/var/lib/atomos-keyring";

/// Where the device vault's dataset is mounted.
pub const DEVICE_VAULT_MOUNT: &str = "/var/lib/atomos-keyring/vault";

/// Where the image carries the vault: the file beside the configuration, as
/// it was written, every entry sealed.
pub const CARRIED: &str = "/usr/lib/atomos/vault";

/// Where the image carries the keyring that opens the vault and holds it.
pub const PROGRAM: &str = atomos_programs::KEYRING.path;

/// The keyring's command a unit hands it a file to keep with:
/// `atomos-keyring keep <entry> <file>` (decision 0033).
pub const KEEP: &str = "keep";

/// The keyring's unit, which runs [`PROGRAM`] (Q-115): what a unit that
/// asks it for a secret is ordered after.
pub const KEYRING_UNIT: &str = "atomos-keyring.service";

/// Where systemd asks the keyring for a unit's credential: what a unit's
/// `LoadCredential=` names (Q-128, decision 0033). There only while the
/// vault is open: a keyring whose vault did not open makes no such socket,
/// so that a credential a unit starts without is given its default
/// (Q-499, roadmap M7.34).
pub const GIVE: &str = "/run/atomos-keyring/give";

/// The vault's gate (Q-499, roadmap M7.34): a oneshot that, once the
/// keyring is ready, ends well where [`GIVE`] is there -- made where the
/// vault opened at the keyring's start, and never where it did not --, ends
/// with [`MEASURED_STATE_CHANGED`] where the keyring left [`MEASURED`], and
/// fails otherwise; and stays active after, whatever the keyring does
/// since: its verdict is of the boot, not of the keyring as it runs. Every
/// unit that takes a credential from [`GIVE`] and cannot start without it,
/// or hands the keyring something to keep, requires it, is ordered after it
/// and is conditioned on [`GIVE`] -- derived where the unit is written,
/// never named by a module -- so that it does not start without the vault,
/// and everything else runs.
pub const OPENED_UNIT: &str = "atomos-vault-opened.service";

/// Where the keyring leaves an empty file where the vault did not open for
/// the one cause that is the machine's and not the version's (Q-499): its
/// measured Secure Boot state is not the one the TPM's seal was made for.
/// There, [`OPENED_UNIT`] ends with [`MEASURED_STATE_CHANGED`] rather than
/// failing.
pub const MEASURED: &str = "/run/atomos-keyring/measured-state-changed";

/// The exit status [`OPENED_UNIT`] and [`EARLY_UNIT`] end with where the
/// machine's measured state changed (Q-499), declared to systemd as their
/// success (`SuccessExitStatus=`): 69, `EX_UNAVAILABLE` of `sysexits.h` --
/// what they stand for is unavailable, and nothing failed. A unit that
/// needs the vault is not started then by the condition on [`GIVE`] (or
/// [`EARLY_GIVE`]), and a version on trial may be marked good; any other
/// cause fails them, and a version on trial falls back.
pub const MEASURED_STATE_CHANGED: u8 = 69;

/// Where an empty file says the device vault holds an entry: what a unit's
/// condition asks before it makes something the vault keeps. The directory
/// itself is there exactly where the keyring holds the device vault open at
/// this start (D-20261225-0413-3): what every unit that takes from it or
/// hands it something to keep is conditioned on (`ConditionPathIsDirectory=`),
/// so that where it is refused they are not started -- skipped, never failed
/// -- and a version on trial is not taken for the cause. The SSH server is
/// conditioned on the public half the host key agent writes once the keyring
/// gave it the key, instead: that outlives the keyring, which this
/// directory does not, and the server started again with the agent after
/// the keyring ended starts (the coordinator's ruling on speed-r15 D-1 (a),
/// 2026-12-31).
pub const KEPT: &str = "/run/atomos-keyring/kept";

/// The exit status [`KEPT_UNIT`] ends with where the device vault is
/// refused at this start -- lost, not made, not open, or not known --
/// declared to systemd as its success (`SuccessExitStatus=`), as
/// [`MEASURED_STATE_CHANGED`] is the vault's gate's: 69, `EX_UNAVAILABLE`
/// of `sysexits.h`. The refusal is the machine's, never the version's; the
/// keyring says it at the error level, and the units that need the device
/// vault are not started by their condition on [`KEPT`]. Any other cause --
/// the keyring not answering -- fails the gate.
pub const DEVICE_VAULT_REFUSED: u8 = 69;

/// The unit that reads the device vault's entry in its pool's record of
/// what was made (`atomos_pools_model::datasets::things`) and tells the
/// keyring (decision 0033 as amended 2026-12-27; the coordinator's rulings
/// of 2026-12-29): `make` where the entry is planned -- recorded made once
/// the keyring holds it --, `lost` where it says made or is absent, and
/// nothing where the record does not answer. `atomos-pools vault`, root's
/// in the machine's user namespace, where ZFS answers.
pub const RECORD_UNIT: &str = "atomos-device-vault-record.service";

/// The device vault's gate (D-20261225-0413-3): a oneshot that, once
/// [`RECORD_UNIT`] had its turn, asks the keyring whether it keeps the
/// device vault -- ending well where it does, with [`DEVICE_VAULT_REFUSED`]
/// where it is refused, and failing where the keyring does not answer --
/// and stays active after. Every unit that hands the keyring something to
/// keep, or is given an entry of the device vault's, requires it, is
/// ordered after it and is conditioned on [`KEPT`], so that none of them
/// starts where the device vault is refused -- no SSH host key made anew,
/// and the SSH server held -- and everything else runs.
pub const KEPT_UNIT: &str = "atomos-device-vault-kept.service";

/// Where [`RECORD_UNIT`] and [`KEPT_UNIT`] ask the keyring.
pub const DECIDED: &str = "/run/atomos-keyring/device";

/// The directory of [`NETWORKS`] alone, the keyring's but none of its
/// other sockets': made at every start by systemd's tmpfiles as root's, its
/// group the atomos Network Manager's account's
/// (`atomos_config::accounts::NETWORK_MANAGER`), `2750` -- entered by that
/// group alone, and what is made in it that group's -- on a machine whose
/// links that program owns, and shown to the keyring in its own `/run`
/// (decision 0032 as amended 2026-12-31). The group is also the one a
/// client of the Network Manager's model is given: an account of it
/// reaches the socket, and the keyring's look at who asks -- the pidfd's
/// process in the Network Manager's own unit -- refuses every other, so
/// that look is the guard, not the group.
pub const NETWORKS_DIRECTORY: &str = "/run/atomos-keyring-networks";

/// Where the atomos Network Manager asks the keyring for a network's
/// secret, over Varlink (roadmap M21.25, REQ-VAULT-138; decision 0032 as
/// amended 2026-12-31): a socket in [`NETWORKS_DIRECTORY`], `0660`, which
/// the accounts of the Network Manager's group reach, and nothing else of
/// the keyring's; the keyring answers the Network Manager's unit alone, by
/// the pidfd of who asks. The Network Manager's unit's own view of `/run`
/// and its confinement do not grant it yet: that grant comes with the
/// switch (roadmap M21.27, 12-netswitch2).
pub const NETWORKS: &str = "/run/atomos-keyring-networks/networks";

/// The project's CA root (Q-485): its certificate and key, as the build
/// makes them where the vault lacks them (M3.5) -- kept in the project's
/// vault as its compartment `signing/ca_root`, never as an entry, and so in
/// no machine's vault: the name it is rotated by, which is its
/// compartment's after `signing/` -- one name for both.
pub const CA_ROOT: &str = atomos_vault::compartment::Signing::CaRoot.word();

/// The entry the issuing intermediate of `machine` is kept under (Q-485,
/// roadmap M4.59): issued by the project's CA root at a build, carried in
/// that machine's vault alone, where its keyring issues its servers'
/// certificates from it -- its clock's NTS keys (Q-263), and its resolver's
/// DNS over TLS (Q-634) on a machine that carries it for its clock
/// ([`carries_issuing`]).
#[must_use]
pub fn issuing_entry(machine: impl std::fmt::Display) -> String {
    atomos_pki::authority::issuing_entry(&machine.to_string())
}

/// Whether `config`'s machine carries its issuing intermediate
/// ([`issuing_entry`]): where its clock serves NTS under names certified by
/// the project's CA (Q-263) -- the configuration names the entry from the
/// first network it serves time on, and from nothing else. The one answer
/// of who carries one (decision 0392 point 2, as amended 2027-01-01): the
/// configuration's reference to the entry, the refusal of a machine that
/// would serve DNS over TLS and carries none, and the resolver's step that
/// issues its front's certificate from it each ask it, so that none of
/// them can carry one where another does not. The front over TLS
/// ([`super::dns::served_names`]) is the intermediate's second user, never
/// the reason a machine carries one.
#[must_use]
pub fn carries_issuing(config: &super::Config) -> bool {
    super::time::certified_names(config).is_some()
        && config.first_serving(super::networks::Served::Ntp).is_some()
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

/// Where the vault's unlock key is kept sealed to the TPM (decision 0258 as
/// amended 2026-12-23), on the ESP the running machine started from: the
/// sealed data object `atomos_tpm::vault::Sealed` writes, its public area
/// and its private part, and the PCR 7 it was sealed for (Q-499), as atomos
/// Setup puts it on every ESP of the boot set at installation.
pub const SEALED: &str = "/efi/EFI/ATOMOS/vault/vault.tpm";

/// Where the device's own unlock key is kept wrapped under the image's
/// unlock key, beside [`SEALED`]'s place, where a passphrase opens the vault
/// -- typed, or handed over by the hypervisor (D-20261224-0120): the key
/// wrap `atomos_vault::KeyWrap` writes, which atomos Setup puts on every ESP
/// of the boot set last, in place of the seal.
pub const WRAPPED: &str = "/efi/EFI/ATOMOS/vault/unlock";

/// The credential a hypervisor hands the vault's passphrase over as
/// (Q-120, decision 0031), which systemd imports from what the machine was
/// handed at its start (SMBIOS type 11) and hands the keyring alone: the
/// one credential a unit of an atomos image takes from outside the image,
/// by its name (decision 0337), which the build's audit holds
/// (`atomos_engine::audit::no_credential_by_name_but_the_vault`).
pub const IMPORTED: &str = "atomos.vault";

/// The `vault` block: how the machine's vault opens (Q-123). Required
/// wherever something needs a vault, and without a default: the way decides
/// who can open the machine's secrets, which the file says where a reader
/// sees it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vault {
    /// How it opens.
    pub unlock: Spanned<Unlock>,
    /// Refused: no machine has a start PIN
    /// ([`super::removed::VaultPin`], decision 0080).
    #[serde(default)]
    pub pin: super::removed::Removed<super::removed::VaultPin>,
}

impl Vault {
    /// Whether the vault opens at boot, before the units the keyring gives
    /// its entries to start (Q-115, decision 0031). Every way the schema
    /// still reads does: the TPM, sealed to it by atomos Setup -- the one
    /// regular way (Q-405, decision 0258) -- and the passphrase typed at the
    /// console and a virtual machine's hypervisor credential, which Q-405
    /// takes away and which remain in the code until M20.4 removes them
    /// (decision 0258). The match names every way, so that a way added, or
    /// one that opened later, is decided here for the readers that ask it:
    /// a machine's ([`super::Config::vault_opened_at_boot`]) and its file's
    /// before it is assembled. Coherence is not one of them: what needs a
    /// vault accepts any `vault` block, and says it is opened at every boot
    /// (`crate::coherence`); it is decided with the first way that opens
    /// later, which no way does today.
    #[must_use]
    pub fn opens_at_boot(&self) -> bool {
        match self.unlock.value {
            Unlock::Tpm | Unlock::Passphrase | Unlock::Hypervisor => true,
        }
    }
}

impl Described for Vault {
    const BLOCK: &'static Block = {
        let (unlock, pin) = match None::<&Self> {
            Some(Self { unlock, pin }) => (Some(unlock), Some(pin)),
            None => (None, None),
        };
        &Block {
            name: "Vault",
            help: "The `vault` block: how the machine's vault opens (Q-123). Required wherever \
                something needs a vault, and without a default: the way decides who can open the \
                machine's secrets, which the file says where a reader sees it.",
            closed: true,
            fields: &[
                Field::of(
                    unlock,
                    "unlock",
                    Kind::Choice,
                    Absence::Refused(
                        "choice-not-written: the block's one field: `vault` written says how it opens",
                    ),
                    "How it opens.",
                ),
                Field::of(
                    pin,
                    "pin",
                    Kind::Removed,
                    Absence::Nothing(
                        "none: refused wherever it is written, with any value -- no machine has a \
                        start PIN, and no setting makes a start ask for one (the owner's \
                        D-20261230-0009, decision 0080)",
                    ),
                    "A start PIN: removed, and refused where written (`VaultPin`).",
                ),
            ],
        }
    };
}

/// The ways a vault opens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Unlock {
    /// Typed at the console, at every boot.
    Passphrase,
    /// Released by the TPM, bound to the boot's measurements: sealed once by
    /// atomos Setup at installation, for the machine's next start, and
    /// opened by the keyring itself (decision 0258 as amended 2026-12-23).
    /// On every target, a virtual machine's through its virtual TPM
    /// (Q-405).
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
                help: "Released by the TPM, bound to the boot's measurements: sealed once by \
                    atomos Setup at installation, for the machine's next start, and opened by \
                    the keyring itself (decision 0258 as amended 2026-12-23). On every target, a \
                    virtual machine's through its virtual TPM (Q-405).",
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
                "opened by the TPM, sealed to this machine's boot measurements once, by atomos \
                 Setup at installation"
            }
            Self::Hypervisor => {
                "opened by the hypervisor, from its credential atomos.vault, which holds the \
                 passphrase -- whoever controls the hypervisor can open it; deriving the key \
                 takes 128 MiB of memory at every boot, as a vault made today is made"
            }
        }
    }
}
