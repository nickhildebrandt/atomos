// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-keyring, which opens the machine's vault, gives
//! the units systemd starts their credentials, keeps what they make, answers
//! NetworkManager for its networks' secrets, issues the internal CA's
//! intermediate and watches when it and its roots end, and answers the atomos
//! Network Manager's request for a network's secret; and, before all of it,
//! opens the early key the vault's own datasets need first.
//!
//! The keyring keeps its standard error as its journal (decision 0256 §1):
//! its unit hands it to the console as well, where a vault that does not
//! open is to be read. Its entries reach journald by the stream, which
//! carries no field: each is found by its message's name before its text,
//! `[keyring-stopped] ...`. What it hands out or keeps -- a credential, an
//! entry, the early key, a network's secret -- is an audit record, said
//! whole however many a unit asks for (decision 0256 §3).

use super::declaration::messages;

messages! {
    /// The keyring could not open the vault or serve what it holds, and
    /// stopped.
    KEYRING_STOPPED = {
        id: "keyring-stopped",
        message_id: 0x6789_1fcd_152c_4dc8_9d4f_7d90_5a8b_f98a,
        kind: Operational,
        category: Security,
        title: "The keyring stopped, and gives no secret",
        explanation: "The keyring could not serve what it holds, and stopped: the entry \
                      says why -- a socket could not be made, a table of credentials \
                      could not be read, an entry a table names is not in the vault, or \
                      the unit names a way to open the vault the keyring does not know. \
                      A vault that does not open stops nothing \
                      (`keyring-vault-not-opened`); this is the image built wrong or \
                      the machine's runtime broken. Every unit that needs a secret fails \
                      and says why, and nothing the vault holds is handed out. The unit \
                      hands this entry to the console as well.",
        remedy: "Mend what the entry names, and start the machine again.",
        finding: None,
    };

    /// The keyring ended at this start other than by its own word, and is
    /// not started again: said by the unit its own names to start as it
    /// fails (`OnFailure=`), as loudly as a vault that did not open.
    KEYRING_ENDED = {
        id: "keyring-ended",
        message_id: 0x9918_2545_b65e_80e0_4e31_b3ac_5c8e_7dfe,
        kind: Operational,
        category: Security,
        title: "The keyring ended, and gives no secret until the machine starts again",
        explanation: "atomos-keyring.service ended at this start without saying why \
                      itself -- killed by a signal, crashed, or taken by the kernel's \
                      out-of-memory killer, as the entry says -- and is never started \
                      again (decision 0031): the machine runs on (Q-499). The vault's \
                      secrets are given no more, so a unit that takes a secret of it \
                      does not start again, and the certificates the keyring would \
                      renew are not renewed (decision 0327). The SSH host key agent \
                      keeps its host key across its own restarts, so logins over SSH \
                      go on. The runtime catalogue's `unit-failed` names the same \
                      state. The unit hands this entry to the console as well.",
        remedy: "Start the machine again when it suits: the vault opens at its start, and \
                 the keyring renews what it renews from then on.",
        finding: None,
    };

    /// The SSH host key agent holds the host key the vault keeps.
    KEYRING_HOST_KEY_HELD = {
        id: "keyring-host-key-held",
        message_id: 0x4f82_82f3_928c_f04d_5c1f_cf0d_828e_8cb3,
        kind: Operational,
        category: Security,
        title: "The SSH host key agent holds the host key",
        explanation: "The host key the device vault keeps is in the SSH host key agent, \
                      which sshd signs through: taken from the keyring at the agent's \
                      first start of this boot, or from the record its unit keeps in \
                      systemd's file descriptor store across the agent's restarts, as \
                      the entry says. Its public half is the one the first start wrote \
                      beside the name sshd is told.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The SSH host key agent holds no host key.
    KEYRING_HOST_KEY_NOT_HELD = {
        id: "keyring-host-key-not-held",
        message_id: 0x3eed_2175_0b0d_66ad_c7ec_24e9_d0a6_fe0f,
        kind: Operational,
        category: Security,
        title: "The SSH host key agent holds no host key, and SSH takes no login",
        explanation: "The SSH host key agent's start could not put the host key in the \
                      agent, for the cause the entry names: the keyring gave none and \
                      the unit keeps no record of this boot, the record could not be \
                      read, or its public half is not the one the first start wrote \
                      beside the name sshd is told -- a record refused, and no other \
                      key served in its place. The unit fails, and sshd signs nothing \
                      until the agent holds the key.",
        remedy: "Start the machine again: the keyring gives the host key at its start.",
        finding: None,
    };

    /// A record of another boot was handed back, and counts as none.
    KEYRING_HOST_KEY_RECORD_OF_ANOTHER_BOOT = {
        id: "keyring-host-key-record-of-another-boot",
        message_id: 0xa208_0b08_a687_6e91_b9c0_6b0f_aa3d_73ca,
        kind: Operational,
        category: Security,
        title: "The host key's record is of another boot, and counts as none",
        explanation: "systemd handed the SSH host key agent a record of the host key \
                      that another boot of the machine wrote: it counts as none, and the \
                      host key is taken from the keyring as at a first start.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The vault did not open at this start, and the machine runs without
    /// its secrets.
    KEYRING_VAULT_NOT_OPENED = {
        id: "keyring-vault-not-opened",
        message_id: 0x68a4_6ea2_c5e8_48e1_9cd7_0e22_849d_f201,
        kind: Operational,
        category: Security,
        title: "The vault did not open, and the machine runs without its secrets",
        explanation: "The keyring could not open the machine's vault at this start, for \
                      the cause the entry names, and stays up without it (Q-499): what \
                      needs a secret of the vault waits on atomos-vault-opened.service \
                      and does not start, and everything else runs. It says so at every \
                      start until the vault opens. The unit hands this entry to the \
                      console as well.",
        remedy: "Take the way back the entry names for its cause.",
        finding: Some("vault-not-opened"),
    };

    /// The early key did not open at this start.
    KEYRING_EARLY_KEY_NOT_OPENED = {
        id: "keyring-early-key-not-opened",
        message_id: 0xf869_9b9c_c163_46a9_8101_2af5_eba1_29f6,
        kind: Operational,
        category: Security,
        title: "The early key did not open, and the pool's first datasets stay shut",
        explanation: "The early unit could not open the vault, and so derived no early \
                      key, for the cause the entry names: the device vault's and the \
                      journal's datasets stay shut, the device vault kept in memory and \
                      the journal in /run, so this entry is on the console and in the \
                      journal of this start alone.",
        remedy: "Take the way back the entry names for its cause.",
        finding: Some("vault-not-opened"),
    };

    /// The early unit, deriving no early key, opened no unlock key for the
    /// keyring.
    KEYRING_UNLOCK_KEY_NOT_HELD = {
        id: "keyring-unlock-key-not-held",
        message_id: 0xdb67_9dd5_f255_4a60_aebc_a8d5_bc1c_04b2,
        kind: Operational,
        category: Security,
        title: "The early unit opened no unlock key for the keyring",
        explanation: "Where the TPM opens the vault and no dataset is the early key's, \
                      the early unit opens the vault before any pool is read only to \
                      hand the keyring its unlock key (roadmap M4.60); here it could \
                      not, for the cause the entry names. Nothing waits for it but the \
                      keyring, which asks the TPM itself and says what it finds: the \
                      vault's own entry of this start is the one to read.",
        remedy: "Take the way back the keyring's entry of this start names.",
        finding: None,
    };

    /// The vault's gate found the vault open.
    KEYRING_GATE_OPEN = {
        id: "keyring-gate-open",
        message_id: 0x1a6f_5d02_3fc9_444d_83ab_adef_e7b3_144e,
        kind: Operational,
        category: Security,
        title: "The vault is open, and what needs a secret of it starts",
        explanation: "atomos-vault-opened.service found the keyring's socket that gives \
                      secrets, which it makes once the vault opened: what needs a secret \
                      of the vault starts after it.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The vault's gate found the vault shut by the machine's measured state.
    KEYRING_GATE_SHUT_BY_THE_MACHINE = {
        id: "keyring-gate-shut-by-the-machine",
        message_id: 0x573f_7a35_c3a9_4b1b_b4cf_2126_cf9b_1c4b,
        kind: Operational,
        category: Security,
        title: "The vault is shut by the machine's Secure Boot state, and nothing failed",
        explanation: "atomos-vault-opened.service found the keyring's mark that this \
                      machine's measured Secure Boot state is not the one the vault was \
                      sealed in: nothing that needs a secret of it starts, and the gate \
                      ends declaring its success, so that a version on trial is not \
                      held to blame for the machine's state.",
        remedy: "Read the keyring's `keyring-vault-not-opened` entry of this start, \
                 which says how the state changed, and recover the vault through \
                 atomos Setup.",
        finding: None,
    };

    /// The vault's gate found the vault shut.
    KEYRING_GATE_SHUT = {
        id: "keyring-gate-shut",
        message_id: 0xf100_5ae8_bce4_4ee2_891e_c92f_4f4f_81cf,
        kind: Operational,
        category: Security,
        title: "The vault is not open, and what needs a secret of it does not start",
        explanation: "atomos-vault-opened.service found no socket of the keyring's that \
                      gives secrets: the vault did not open at this start, nothing that \
                      needs a secret of it starts, and the gate fails -- a version on \
                      trial falls back to the one before.",
        remedy: "Read the keyring's `keyring-vault-not-opened` entry of this start, \
                 which says why and the way back.",
        finding: None,
    };

    /// The early unit could not open, make or give the early key.
    KEYRING_EARLY_KEY_FAILED = {
        id: "keyring-early-key-failed",
        message_id: 0xfbd9_06c4_bfef_4bd1_bbde_ec81_737a_cd67,
        kind: Operational,
        category: Security,
        title: "The early key was not opened or given",
        explanation: "The early unit opens the key that unlocks the datasets the vault \
                      itself needs first, or makes it on a pool's first start, and gives \
                      it to the unit that loads it. It could not: the entry says why -- \
                      the key the pool keeps could not be read or opened, the vault a new \
                      one is made beside did not open, asking for the passphrase was \
                      given up, the passphrase the TPM keeps was not there, or the socket \
                      it gives on could not be made. The unit fails, and what the early \
                      key opens stays locked.",
        remedy: "Mend what the entry names and start the machine again. A key the \
                 pool keeps that no passphrase opens is damaged: recover the machine \
                 through atomos Setup.",
        finding: None,
    };

    /// What a unit made was handed to the keyring, kept, and taken away
    /// from where the unit left it.
    KEYRING_HANDED_OVER = {
        id: "keyring-handed-over",
        message_id: 0x4bb1_7095_3833_464c_912c_9841_8ed1_cf75,
        kind: Operational,
        category: Security,
        title: "A secret a unit made is kept, and taken from its file",
        explanation: "A unit that makes something the vault keeps -- a host key, a \
                      certificate -- ran `atomos-keyring keep`, which handed the file to \
                      the keyring: the keyring kept it as the entry the entry names, and \
                      the file and its public half beside it were taken away, so that \
                      the secret lies in the device vault alone.",
        remedy: "Nothing.",
        finding: None,
    };

    /// What a unit made was kept, and its file could not be taken away.
    KEYRING_HANDED_OVER_LEFT_BEHIND = {
        id: "keyring-handed-over-left-behind",
        message_id: 0xe67a_1f60_21bb_4b75_a390_136d_a13a_9aaf,
        kind: Operational,
        category: Security,
        title: "A secret a unit made is kept, and its file is still there",
        explanation: "`atomos-keyring keep` handed a file a unit made to the keyring, \
                      which kept it, and the file -- or its public half -- could not be \
                      taken away: the secret lies on the disk beside the device vault, \
                      unsealed, where the unit left it. The entry names the file and \
                      why it stayed. The unit that ran it fails.",
        remedy: "Take the file the entry names away by hand, and mend what kept it \
                 there.",
        finding: None,
    };

    /// What a unit made was not handed to the keyring.
    KEYRING_NOT_HANDED_OVER = {
        id: "keyring-not-handed-over",
        message_id: 0x2b10_f155_f266_4a9f_9e77_6fa3_61c5_04db,
        kind: Operational,
        category: Security,
        title: "A secret a unit made was not handed to the keyring",
        explanation: "`atomos-keyring keep` was to hand a file a unit made to the \
                      keyring, and could not: the file could not be read, the keyring \
                      refused to keep it, or the keyring did not answer. The entry says \
                      which, and why. The file stays where it is, and the unit that ran \
                      it fails: what it made is not kept, and is made again at its next \
                      start.",
        remedy: "Read the entries of atomos-keyring before this one, which say why \
                 the keyring refused or did not answer, and mend that.",
        finding: None,
    };





    /// The TPM opened the vault's passphrase from its seal.
    KEYRING_VAULT_OPENED_BY_TPM = {
        id: "keyring-vault-opened-by-tpm",
        message_id: 0x87d1_68fe_0dc0_42fd_9576_c72c_98b6_da43,
        kind: Operational,
        category: Security,
        title: "The TPM opened the vault's unlock key from its seal",
        explanation: "The early unit opened the vault's unlock key through the TPM, from \
                      the seal on the ESP the entry names, as atomos sealed it at the \
                      installation, before any pool was read: it derives the early key \
                      from it where there is one, and hands it to the keyring's unit, \
                      which opens the vault with it and never opens the seal itself. The \
                      key crosses no file.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The vault was opened with this device's own key.
    KEYRING_DEVICE_KEY = {
        id: "keyring-device-key",
        message_id: 0x9ff9_d69b_4067_400b_964c_d6cd_e8e1_fd79,
        kind: Operational,
        category: Security,
        title: "The vault is opened with this device's own key",
        explanation: "The TPM, or a passphrase through the key's wraps on the boot \
                      set, opened this device's own unlock key, made at random at the \
                      installation, and the vault's master key wrapped under it, and \
                      the vault is open (D-20261224-0120). The entry names the key by \
                      its fingerprint, which the key's escrow says the same and which \
                      tells nothing of the key: it names the installation.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A place of the boot set keeps no seal of the vault that reads.
    KEYRING_SEAL_LACKING = {
        id: "keyring-seal-lacking",
        message_id: 0x5c9a_3cd9_ea01_41c1_a842_0c0e_3fb3_7f92,
        kind: Operational,
        category: Security,
        title: "An ESP of the boot set lacks the vault's seal",
        explanation: "The boot set keeps the vault's seal on each of its ESPs, and the \
                      one the entry names keeps none that reads: the entry says why. \
                      The TPM opened the passphrase from another, so the machine starts \
                      as ever; were that one lost too, the vault would open only \
                      through atomos Setup's recovery (M8.24).",
        remedy: "Read why the entry gives. Where the ESP's disk was replaced or its \
                 file removed, recover the seal through atomos Setup before the other \
                 copy is lost.",
        finding: None,
    };

    /// The TPM refused the vault's seal when it was asked after the moment
    /// its policy opens in.
    KEYRING_SEAL_SHUT = {
        id: "keyring-seal-shut",
        message_id: 0x0b1d_cb79_107f_4049_9213_d7fd_4253_7f25,
        kind: Operational,
        category: Security,
        title: "The vault's seal is shut",
        explanation: "Asked to open the vault's seal as the keyring opens it, each seal \
                      at the places the entry names was refused for its policy: by the \
                      TPM, the moment the image's signed PCR policy opens it in being \
                      over -- on a machine with a pool, before any pool was read \
                      (decision 0065; roadmap M4.60) --, or as made for another Secure \
                      Boot state, which no moment of this one opens. Nothing on the \
                      running machine, root included, opens it until the next start.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The TPM opened the vault's seal when it was asked after the moment
    /// its policy opens in.
    KEYRING_SEAL_OPEN = {
        id: "keyring-seal-open",
        message_id: 0xcc0c_02e9_7f42_462f_8ddf_459b_4a0e_1662,
        kind: Operational,
        category: Security,
        title: "The vault's seal still opens",
        explanation: "Asked to open the vault's seal as the keyring opens it, after the \
                      moment the image's signed PCR policy opens it in should be over, \
                      the TPM opened it from the place the entry names: what it held was \
                      dropped unread, and any process of root's on the machine could \
                      have read it. The phase that ends the moment was not measured \
                      into PCR 11 -- the barrier before the pools, \
                      `atomos-pcrphase-pools.service`, or systemd's \
                      `systemd-pcrphase-sysinit.service` -- or another value of PCR \
                      11 was signed (decision 0065).",
        remedy: "Read how the two barriers ended (`systemctl status \
                 atomos-pcrphase-pools.service systemd-pcrphase-sysinit.service`) and \
                 what systemd measured (`/run/log/systemd/tpm2-measure.log`); treat \
                 the machine as one whose vault may have been read, and report it.",
        finding: None,
    };

    /// The TPM could not be asked whether the vault's seal is shut.
    KEYRING_SEAL_UNASKED = {
        id: "keyring-seal-unasked",
        message_id: 0xb491_0c83_2c22_4fe0_a9da_e47b_489c_c017,
        kind: Operational,
        category: Security,
        title: "Whether the vault's seal is shut was not asked",
        explanation: "`atomos-keyring shut` asks the TPM to open the vault's seal as the \
                      keyring opens it, to know that it no longer opens; here it could \
                      not ask -- no seal that reads, the image's PCR key or signature \
                      unfit, a TPM that does not answer -- or a seal was refused for \
                      another cause than its policy, such as one that is not atomos's, \
                      which says nothing of whether the vault's opens. The entry says \
                      which.",
        remedy: "Read the cause the entry gives; the vault's own entries at this \
                 start say whether it opened.",
        finding: None,
    };

    /// A place of the boot set keeps no wraps of the device's key that read.
    KEYRING_DEVICE_KEY_WRAP_LACKING = {
        id: "keyring-device-key-wrap-lacking",
        message_id: 0xbebe_0c50_f15a_46b4_a8bc_38ca_4b34_0e59,
        kind: Operational,
        category: Security,
        title: "An ESP of the boot set lacks the device key's wraps",
        explanation: "The boot set keeps the wrap of this device's own key under the \
                      passphrase, and the vault's master key wrapped under that key, on \
                      each of its ESPs, and the one the entry names keeps none that \
                      reads: the entry says why. A passphrase reaches the key from \
                      another, so the machine starts as ever; were that one lost too, \
                      the vault would open only through atomos Setup's recovery \
                      (M8.24).",
        remedy: "Read why the entry gives. Where the ESP's disk was replaced or its \
                 file removed, recover the wraps through atomos Setup before the other \
                 copy is lost.",
        finding: None,
    };

    /// The device's key was opened from its wraps at a place of the boot set.
    KEYRING_DEVICE_KEY_FROM_WRAPS = {
        id: "keyring-device-key-from-wraps",
        message_id: 0x548d_742c_f130_4182_b51f_3b07_5e1d_8405,
        kind: Operational,
        category: Security,
        title: "The device's key is opened from its wraps",
        explanation: "A passphrase -- a person's, or the hypervisor's credential -- \
                      opened this device's own key from its wrap at the place of the \
                      boot set the entry names, and the vault's master key from the \
                      wrap beside it (D-20261224-0120).",
        remedy: "Nothing.",
        finding: None,
    };

    /// A passphrase a person typed did not open the vault.
    KEYRING_PASSPHRASE_REFUSED = {
        id: "keyring-passphrase-refused",
        message_id: 0x98f9_c972_89f3_40f3_8d79_4da6_6f4a_f6ed,
        kind: Operational,
        category: Security,
        title: "A passphrase typed does not open the vault",
        explanation: "A person was asked for the vault's passphrase, and the one typed \
                      does not open it; it is asked for again. Each try costs the \
                      derivation's time, which is the delay a guesser meets. Many of \
                      these in a row, at a machine nobody should be at, are somebody \
                      guessing.",
        remedy: "Type the vault's passphrase. Where nobody typed one, find who is at \
                 the machine.",
        finding: None,
    };

    /// The question for the vault's passphrase names no machine.
    KEYRING_MACHINE_UNNAMED = {
        id: "keyring-machine-unnamed",
        message_id: 0xb245_fbb9_4d27_4c02_91bd_6789_f42f_e2e9,
        kind: Operational,
        category: Reliability,
        title: "The question for the passphrase names no machine",
        explanation: "The keyring asks a person for the vault's passphrase by a question \
                      that names the machine by the kernel's node name, and the kernel \
                      gave none: the entry says why. The question names \"this machine\" \
                      instead, and is asked as ever.",
        remedy: "Nothing for the passphrase. A kernel that gives no node name is a fault \
                 of the version: report the entry.",
        finding: None,
    };


    /// The device's key the early unit reached opens no master wrap.
    KEYRING_HANDED_KEY_OPENS_NO_VAULT = {
        id: "keyring-handed-key-opens-no-vault",
        message_id: 0x05f0_963c_1e2b_472b_97fa_3447_0150_0c39,
        kind: Operational,
        category: Security,
        title: "The device's key the early unit reached opens no master wrap",
        explanation: "The early unit reached this device's own key with the passphrase \
                      a person typed, or with the hypervisor's credential, and handed it \
                      to the keyring so that the start derives it once; no master wrap \
                      of the boot set opens with it. The keyring opens it by its own way \
                      instead, as the entry says: the passphrase is asked for again, or \
                      the credential read.",
        remedy: "Nothing where the vault opened after it. Where it recurs, the early \
                 unit opened another vault than the keyring's: read the entries of \
                 atomos-early-unlock.service before this one.",
        finding: None,
    };

    /// What the early unit holds was not asked for in time.
    KEYRING_EARLY_NOT_ASKED_FOR = {
        id: "keyring-early-not-asked-for",
        message_id: 0xf3ee_33d6_61e8_44a7_95b0_5448_5c64_46a4,
        kind: Operational,
        category: Security,
        title: "The early key was not asked for before the keyring took the unlock key, and \
                  is given to nobody",
        explanation: "The early unit gives the early key to the unit that loads it, and the \
                      vault's unlock key to the keyring, each once, and waits for them by \
                      no clock. The keyring starts after the local filesystems, the device \
                      vault's mount among them, which waits for the early key, so once the keyring has taken the unlock key \
                      nobody asks for the early key after: it is wiped and given to \
                      nobody now, and the datasets it opens stay shut until the machine \
                      starts again.",
        remedy: "Read the entries of the unit that loads the early key, and of the pool's \
                 import, which say why it did not ask.",
        finding: None,
    };

    /// The early unit gave what it holds to a unit that asked.
    KEYRING_EARLY_GIVEN = {
        id: "keyring-early-given",
        message_id: 0x5d06_f5ff_d0ab_4987_9180_a354_63a1_6c84,
        kind: Operational,
        category: Security,
        title: "The early key or its passphrase was given to a unit",
        explanation: "An audit record: the early unit gave the unit the entry names \
                      what it asked for -- the early key, the key sealed, or the \
                      passphrase it was opened with -- once, as the unit is the one that \
                      may have it. Said whole however many there are.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The early unit gave nothing to a connection.
    KEYRING_EARLY_REFUSED = {
        id: "keyring-early-refused",
        message_id: 0x2433_573a_ff68_4714_95c5_5178_fc83_aa60,
        kind: Operational,
        category: Security,
        title: "Nothing of the early key was given to who asked",
        explanation: "A process connected to the early unit's socket and was given \
                      nothing: it is not the unit that may have what it asked for, it \
                      asked for something given already, it could not be told apart, or \
                      it left before it took it. The entry says which.",
        remedy: "Where the entry names a process that is no unit of atomos, find what \
                 started it: something on the machine asked for the early key.",
        finding: None,
    };

    /// A unit was given its credential.
    KEYRING_CREDENTIAL_GIVEN = {
        id: "keyring-credential-given",
        message_id: 0x6a24_e9da_e143_4122_9662_7698_aa0e_e164,
        kind: Operational,
        category: Security,
        title: "A unit was given its credential",
        explanation: "An audit record: systemd asked, for the unit the entry names, the \
                      credential its configuration gives it, and the keyring gave it. \
                      Said whole however many a unit asks for.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A credential was not given.
    KEYRING_CREDENTIAL_NOT_GIVEN = {
        id: "keyring-credential-not-given",
        message_id: 0xbcb9_8466_9cff_40b0_b15c_9289_721a_3ee7,
        kind: Operational,
        category: Security,
        title: "A credential was not given",
        explanation: "A process asked the keyring for a credential and was given \
                      nothing: it is not systemd starting a unit, the unit is given no \
                      such credential, the vault holds no such entry, or it could not be \
                      written to it. The entry says which. A unit refused so starts with \
                      its credential empty, and fails where it needs it.",
        remedy: "Where the entry names a unit of the machine, give it the credential \
                 in the configuration, or take it from the unit. Where it names a \
                 process that is no unit, find what started it.",
        finding: None,
    };

    /// What a unit handed over was kept in the device vault.
    KEYRING_ENTRY_KEPT = {
        id: "keyring-entry-kept",
        message_id: 0xe191_5f5a_de9c_4ee8_9fb7_c83c_bfe1_9f83,
        kind: Operational,
        category: Security,
        title: "An entry a unit handed over is kept",
        explanation: "An audit record: the unit the entry names handed the keyring \
                      something it made, as the entry the configuration lets it keep, \
                      and the keyring kept it in the machine's device vault. Said whole \
                      however many there are -- as a warning where it was written and \
                      held, and the flush of the vault's directory to the disk or a \
                      mark was left undone, which the entry says.",
        remedy: "Nothing.",
        finding: None,
    };

    /// What a unit handed over was not kept.
    KEYRING_ENTRY_NOT_KEPT = {
        id: "keyring-entry-not-kept",
        message_id: 0x1aa0_d79e_d0a3_4612_82a8_6fba_d266_188c,
        kind: Operational,
        category: Security,
        title: "Something a unit handed over was not kept",
        explanation: "A process handed the keyring something to keep and it was not \
                      kept: the process is in no unit, its unit may keep no such entry, \
                      it handed nothing over, or the device vault could not keep it. \
                      The entry says which; the process is told the same.",
        remedy: "Where the entry names a unit of the machine, let it keep the entry in \
                 the configuration. Where it names a process that is no unit, find \
                 what started it.",
        finding: None,
    };

    /// The device vault is kept in memory, as the machine has no pool.
    KEYRING_DEVICE_VAULT_IN_MEMORY = {
        id: "keyring-device-vault-in-memory",
        message_id: 0x1614_0508_7870_4f53_9a3c_a332_0079_ad56,
        kind: Operational,
        category: Security,
        title: "The device vault is kept in memory, as the machine has no pool",
        explanation: "The machine keeps what it makes -- its SSH host key among it -- in \
                      a device vault on its first pool, and this machine has no pool: \
                      what it makes is kept in memory and is gone when it stops, so \
                      that its SSH host key changes at every start (Q-114). A machine \
                      that has a pool never keeps it in memory: where the pool is not \
                      open, the device vault is refused \
                      (`keyring-device-vault-not-open`).",
        remedy: "Nothing, where the machine is meant to keep nothing. Where it is to \
                 keep its SSH host key, give it a pool in the configuration.",
        finding: None,
    };

    /// The device vault was made, at the start its pool's record planned it.
    KEYRING_DEVICE_VAULT_MADE = {
        id: "keyring-device-vault-made",
        message_id: 0x18e7_0f2b_102d_4ee7_9e46_c020_23b1_3bb8,
        kind: Operational,
        category: Security,
        title: "The device vault was made, empty, as its pool's record planned it",
        explanation: "The keyring made the device vault in the file the entry names, \
                      empty, because the record of what its pool was given (the user \
                      property atomos:made of the pool's root) holds it planned and not \
                      yet made: the start that created the pool, or a start after one \
                      that ended before the device vault was made. It is made once: \
                      once the record holds it made, a file that is not there is a \
                      loss (`keyring-device-vault-lost`), never made again.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The device vault is lost: its pool's record holds it made, and its
    /// file is not there.
    KEYRING_DEVICE_VAULT_LOST = {
        id: "keyring-device-vault-lost",
        message_id: 0x21b3_e936_0f60_4368_84df_4e55_9a3e_8667,
        kind: Operational,
        category: Security,
        title: "The device vault is lost, and no new one is made",
        explanation: "The keyring keeps what the machine makes itself -- its SSH host \
                      key, its router pair's certificates -- in the device vault, a \
                      file on the first pool made once. The pool is open, and the file \
                      the entry names is not there, though the pool's record says it \
                      was made: what it kept is lost. No new one is made in its place \
                      (D-20261225-0413-3): the SSH server and every unit that takes its \
                      keys from the device vault, or hands it something to keep, is not \
                      started, and everything else runs. The machine is reached at its \
                      console.",
        remedy: "No backup puts it back: a device vault is never sent to the site's \
                 backup hub, and atomos restore never restores one. A new installation \
                 on this TPM is refused as behind while the earlier installation's \
                 anchors stand: installing renews them only under the TPM's owner \
                 authorization, which 06-tpmownerauth (roadmap M4.64) brings and no \
                 installation holds yet. Until then the machine serves no SSH, and its \
                 administrators reach it at its console.",
        finding: None,
    };

    /// The device vault is on its pool and did not open as it was placed.
    KEYRING_DEVICE_VAULT_UNOPENED = {
        id: "keyring-device-vault-unopened",
        message_id: 0xebe2_117c_9d6e_4926_9c05_8a1a_4c61_5561,
        kind: Operational,
        category: Security,
        title: "The device vault is on its pool and did not open",
        explanation: "The keyring opened the device vault once its pool's mount had \
                      ended, and its file, which the entry names, did not open: it was \
                      made by another vault, changed since it was written, unreadable, \
                      or holds a name the vault the image carries holds too. Nothing is \
                      made in its place, and nothing of it is lost: the SSH server and \
                      every unit that takes its keys from the device vault, or hands it \
                      something to keep, is not started, and everything else runs. The \
                      machine is reached at its console.",
        remedy: "Read the cause the entry names. A name in both halves is taken out of \
                 the vault the configuration is built with; a file that cannot be read \
                 is read again once its disk is mended. Then start the machine again.",
        finding: None,
    };

    /// The device vault is not open: its pool is not open where it is kept.
    KEYRING_DEVICE_VAULT_NOT_OPEN = {
        id: "keyring-device-vault-not-open",
        message_id: 0xad04_1c3b_f000_4d61_9796_0516_e71d_4936,
        kind: Operational,
        category: Security,
        title: "The device vault is not open, as its pool is not open",
        explanation: "The machine has a pool, and the directory the device vault is \
                      kept in, which the entry names, is not on it at this start: the \
                      pool was not imported, or the device vault's dataset not mounted. \
                      Nothing the machine keeps there can be read, and no device vault \
                      is kept in memory in its place: the SSH server and every unit \
                      that takes its keys from the device vault, or hands it something \
                      to keep, is not started, and everything else runs. Nothing is \
                      lost by it. The machine is reached at its console.",
        remedy: "Read the entries of the pool's units, which say why it was not \
                 imported or mounted; bring the pool back -- its disks, its import, \
                 the dataset's mount -- and start the machine again.",
        finding: None,
    };

    /// The device vault, planned by its pool's record, could not be made at
    /// this start.
    KEYRING_DEVICE_VAULT_NOT_MADE = {
        id: "keyring-device-vault-not-made",
        message_id: 0xa22b_af08_6322_465f_b181_2986_a6b7_381e,
        kind: Operational,
        category: Security,
        title: "The device vault could not be made at this start",
        explanation: "The record of what the pool was given holds the device vault \
                      planned and not yet made, and the keyring could not make it in \
                      the file the entry names: the entry says why -- the pool refused \
                      the write, or a file was there already, which the keyring never \
                      writes over. The SSH server and every unit that takes its keys \
                      from the device vault, or hands it something to keep, is not \
                      started, and everything else runs. Nothing was ever kept in it; \
                      the record still holds it planned, so the next start makes it. \
                      The machine is reached at its console.",
        remedy: "Mend what the entry names -- a pool full or failing -- and start the \
                 machine again. Where a file was there already, find what wrote it.",
        finding: None,
    };

    /// The device vault is not known at this start: its pool's record was
    /// not told.
    KEYRING_DEVICE_VAULT_NOT_KNOWN = {
        id: "keyring-device-vault-not-known",
        message_id: 0xf1ee_e79b_6013_4485_aaab_d42e_c7c5_688a,
        kind: Operational,
        category: Security,
        title: "The device vault is not known at this start, as its pool's record was not told",
        explanation: "The file the entry names is not there, and the machine's storage gave \
                      no answer about it: atomos-device-vault-record.service, which reads \
                      the device vault's entry in the record of what its pool was given and \
                      tells the keyring, said nothing -- it did not run, ran out of time, \
                      could not read the record or could not reach the keyring. Nothing is \
                      made, and nothing is taken for lost: the SSH server and every unit \
                      that takes its keys from the device vault, or hands it something to \
                      keep, is not started, and everything else runs. The machine is \
                      reached at its console.",
        remedy: "Read the journal of atomos-device-vault-record.service at this start, \
                 which says why, mend that, and start the machine again. Nothing is lost \
                 by this alone: restore nothing over the device vault before it is known.",
        finding: None,
    };

    /// The device vault's file is behind its anchor in the TPM: a copy put
    /// back, refused.
    KEYRING_DEVICE_VAULT_BEHIND = {
        id: "keyring-device-vault-behind",
        message_id: 0xec57_4fe0_995b_403f_af91_3f84_5fbd_3278,
        kind: Operational,
        category: Security,
        title: "The device vault is behind its anchor in the TPM, and refused",
        explanation: "The device vault's file carries the count its anchor in the TPM was \
                      asked to reach when it was written, under the seal over every line, \
                      and the TPM's counter has gone past it: the file is an older copy \
                      put back, the TPM was cleared, or the counter was raised from \
                      another system. Nothing in it is given or kept, and it is never \
                      repaired: the SSH server and every unit that takes its keys from \
                      the device vault, or hands it something to keep, is not started, \
                      and everything else runs. The machine is reached at its console.",
        remedy: "Find out who put the file back or cleared the TPM. The way back is the \
                 machine's recovery under the administrator's key, whose act names the \
                 cause and takes the device vault again. A new installation on this TPM \
                 is refused the same way while the earlier installation's anchors stand: \
                 installing renews them only under the TPM's owner authorization, which \
                 06-tpmownerauth (roadmap M4.64) brings and no installation holds yet. \
                 Until then, the device vault stays refused.",
        finding: None,
    };

    /// The device vault's anchor in the TPM could not be read, begun or
    /// raised.
    KEYRING_DEVICE_VAULT_UNANCHORED = {
        id: "keyring-device-vault-unanchored",
        message_id: 0x9414_4cfb_86f5_4ae9_8186_8302_4c7a_4c00,
        kind: Operational,
        category: Security,
        title: "The device vault's anchor in the TPM could not be read, and the device \
                  vault is refused",
        explanation: "The keyring holds the device vault's file to its anchor in the TPM, \
                      a counter the installation's first start lays, before \
                      anything in it is given or kept. The counter or the record of its \
                      begin is missing -- taken away, or never laid by the installation -- or \
                      another's, or the TPM refused: the entry says which. The SSH server \
                      and every unit that takes its keys from the device vault, or hands \
                      it something to keep, is not started, and everything else runs. \
                      The machine is reached at its console.",
        remedy: "Read the entry, which names the index or the TPM's refusal. A missing \
                 index is what someone holding the TPM's owner right leaves, and no start \
                 lays it again. The way back is the machine's recovery under the \
                 administrator's key, which waits on the recovery's blocks. A new \
                 installation on this TPM is refused the same way while any of the earlier \
                 installation's anchors stands: installing renews them only under the \
                 TPM's owner authorization, which 06-tpmownerauth (roadmap M4.64) brings \
                 and no installation holds yet. Until then, the device vault stays \
                 refused.",
        finding: None,
    };

    /// The device vault behind its anchor was kept anew, by the act the
    /// entry names.
    KEYRING_DEVICE_VAULT_KEPT_ANEW = {
        id: "keyring-device-vault-kept-anew",
        message_id: 0x2fbf_1964_fb19_4327_af9e_cc88_790c_19da,
        kind: Operational,
        category: Security,
        title: "The device vault behind its anchor was taken again by the act named",
        explanation: "The device vault's file was behind its anchor in the TPM, and an act \
                      that names its cause -- the machine recovered under the \
                      administrator's key -- took it again: its file is written anew \
                      under the counter as it stands, and what it held is given and kept \
                      again. The entry names the act and the key.",
        remedy: "Nothing, where the act named is one an administrator took. Otherwise find \
                 out who holds the administrator's key.",
        finding: None,
    };

    /// The device vault's gate found the device vault kept.
    KEYRING_DEVICE_VAULT_GATE_OPEN = {
        id: "keyring-device-vault-gate-open",
        message_id: 0xa9ac_e1b7_0401_48fe_9d91_10c4_5da3_8b5a,
        kind: Operational,
        category: Security,
        title: "The device vault is kept, and what takes from it starts",
        explanation: "atomos-device-vault-kept.service asked the keyring whether it holds \
                      the device vault open at this start, and it does: the SSH server and \
                      what takes its keys from the device vault start after it.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The device vault's gate found the device vault refused.
    KEYRING_DEVICE_VAULT_GATE_SHUT = {
        id: "keyring-device-vault-gate-shut",
        message_id: 0xe3ae_4412_c4d3_4a72_bf33_344d_79a7_5615,
        kind: Operational,
        category: Security,
        title: "The device vault is refused at this start, and nothing failed",
        explanation: "atomos-device-vault-kept.service asked the keyring whether it holds \
                      the device vault open at this start, and the keyring refused it, \
                      saying why as its own entry (keyring-device-vault-lost, -not-open, \
                      -not-made or -not-known). Nothing that takes from the device vault \
                      starts -- the SSH server among it --, and the gate ends declaring its \
                      success, so that a version on trial is not held to blame for the \
                      machine's state. The machine is reached at its console.",
        remedy: "Read the keyring's entry of this start that the entry names, and take \
                 its way back.",
        finding: None,
    };

    /// The device vault's gate had no answer from the keyring.
    KEYRING_DEVICE_VAULT_GATE_UNANSWERED = {
        id: "keyring-device-vault-gate-unanswered",
        message_id: 0x4b94_85bd_2191_4bba_b435_6f4b_512d_77fd,
        kind: Operational,
        category: Security,
        title: "The keyring did not answer the device vault's gate",
        explanation: "atomos-device-vault-kept.service asked the keyring whether it holds \
                      the device vault open, and had no answer at its socket: the gate \
                      fails, and nothing that takes from the device vault starts.",
        remedy: "Read the keyring's entries of this start, which say why it does not \
                 answer.",
        finding: None,
    };

    /// What the device vault kept was written, and something was left undone.
    KEYRING_DEVICE_VAULT_WRITE_UNFINISHED = {
        id: "keyring-device-vault-write-unfinished",
        message_id: 0x4ca5_5007_862d_41ca_b91d_7d9c_b02d_6295,
        kind: Operational,
        category: Security,
        title: "The device vault was written, and something was left undone",
        explanation: "The keyring wrote the device vault's file whole and holds what it \
                      kept -- a vault it made, or a router pair member's certificate \
                      -- and then could not flush the file's directory to the disk, \
                      could not mark an entry, or could not raise its anchor in the TPM \
                      to the count the file carries: the entry says which. A crash \
                      before the directory reaches the disk may undo the write; the \
                      next start says so then, and raises an anchor left behind.",
        remedy: "Read the entries before this one, which say why the pool refused -- \
                 full, or failing -- and mend that.",
        finding: None,
    };

    /// NetworkManager was given a network's secret.
    KEYRING_NETWORK_SECRET_GIVEN = {
        id: "keyring-network-secret-given",
        message_id: 0x1616_83e3_dc39_4cec_b590_4c7c_47a6_a116,
        kind: Operational,
        category: Security,
        title: "NetworkManager was given a network's secret",
        explanation: "An audit record: NetworkManager asked the keyring for a secret of \
                      a network's connection -- a PPPoE session's password, a Wi-Fi \
                      network's passphrase -- and was given it. The entry names the \
                      network and the setting, never the secret. Said whole however \
                      many times it asks.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The atomos Network Manager was given a network's secret.
    KEYRING_NETWORK_SECRET_ANSWERED = {
        id: "keyring-network-secret-answered",
        message_id: 0xd090_28ab_05a2_2d50_8407_b760_f699_3faf,
        kind: Operational,
        category: Security,
        title: "The atomos Network Manager was given a network's secret",
        explanation: "An audit record: the atomos Network Manager asked the keyring for \
                      the secret of a network of the machine's network plan -- a PPPoE \
                      session's password, a Wi-Fi network's passphrase, a WireGuard \
                      link's private key -- and was given it, that network's alone. The \
                      entry names the network and what its secret is, never the secret. \
                      Said whole however many times it asks.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A request for a network's secret was refused.
    KEYRING_NETWORK_SECRET_REFUSED = {
        id: "keyring-network-secret-refused",
        message_id: 0xae07_5a82_18e4_6428_ac89_c01c_449c_9e1d,
        kind: Operational,
        category: Security,
        title: "A request for a network's secret was refused",
        explanation: "A process asked the keyring for a network's secret and was given \
                      none: it is not the atomos Network Manager, the network plan names \
                      no secret for the network, the vault is shut at this start, the \
                      secret's entry is the device vault's while it is not open, or its \
                      call could not be read or answered. The entry says which. The \
                      network stays down until it has its secret.",
        remedy: "Where the entry names a process that is not the atomos Network Manager, \
                 find what started it. Where the vault is shut, read \
                 `keyring-vault-not-opened` for the way back. Where the plan names no \
                 secret or the vault holds no entry, mend the configuration and build \
                 the image again.",
        finding: None,
    };

    /// Messages that came while the keyring waited were let go.
    KEYRING_BUS_MESSAGES_LET_GO = {
        id: "keyring-bus-messages-let-go",
        message_id: 0x834c_1cd4_4bca_4e66_9062_51bc_6c0c_1495,
        kind: Operational,
        category: Reliability,
        title: "Messages of the system bus were let go, and NetworkManager is asked for again",
        explanation: "More messages came on the system bus while the keyring waited for \
                      an answer than it keeps, and the rest were let go; one of them may \
                      have said that NetworkManager went or came, so the keyring asks the \
                      bus again who holds its name. The entry counts them. Something on \
                      the bus sends the keyring more than NetworkManager does.",
        remedy: "Where this is said often, find what floods the keyring on the system \
                 bus.",
        finding: None,
    };

    /// NetworkManager did not take the keyring as its secret agent.
    KEYRING_AGENT_NOT_TAKEN = {
        id: "keyring-agent-not-taken",
        message_id: 0x803b_74c8_41ac_43cb_b235_59a3_4594_ca5e,
        kind: Operational,
        category: Reliability,
        title: "NetworkManager did not take the keyring as its secret agent",
        explanation: "The keyring asked NetworkManager to take it as the agent that \
                      gives its networks' secrets, and NetworkManager refused or did not \
                      answer in time: until it starts again, it asks nobody, and a \
                      connection that needs a secret fails. The keyring asks again when \
                      NetworkManager comes back.",
        remedy: "Read NetworkManager's entries, and restart it \
                 (`systemctl restart NetworkManager`).",
        finding: None,
    };

    /// A PPPoE session was not let dial, as the vault is shut.
    KEYRING_DIAL_HELD = {
        id: "keyring-dial-held",
        message_id: 0xc574_8608_b9af_480c_a936_f214_8af2_475e,
        kind: Operational,
        category: Security,
        title: "A PPPoE session is not dialled, as the vault is not open",
        explanation: "The PPPoE session the entry names has its password in the vault, \
                      which did not open at this start: the keyring does not let it dial, \
                      as its provider would refuse a session without a password and it \
                      would dial again at once, without end. Its profile stays as it was \
                      written, off.",
        remedy: "Open the vault by the way back the keyring's `keyring-vault-not-opened` \
                 entry names; the session dials at the next start.",
        finding: None,
    };

    /// A PPPoE session was let dial, its password being there.
    KEYRING_DIAL_LET = {
        id: "keyring-dial-let",
        message_id: 0x9b6d_ec90_a0d7_496e_8955_07d1_8e10_6e86,
        kind: Operational,
        category: Security,
        title: "A PPPoE session is let dial, its password being there",
        explanation: "A PPPoE session's profile waits, never dialling, until its \
                      password is there: now that NetworkManager took the keyring, which \
                      holds it, the keyring let the session the entry names dial.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A PPPoE session could not be let dial.
    KEYRING_DIAL_NOT_LET = {
        id: "keyring-dial-not-let",
        message_id: 0xb1f9_f5e9_a475_4a51_98cc_bc13_11cc_6f53,
        kind: Operational,
        category: Security,
        title: "A PPPoE session could not be let dial",
        explanation: "A PPPoE session's profile waits, never dialling, until its \
                      password is there, and the keyring, which holds it, could not let \
                      it dial: NetworkManager refused to change the profile or did not \
                      answer. The session the entry names stays down.",
        remedy: "Read NetworkManager's entries, and bring the connection up by hand \
                 (`nmcli connection up` and its name).",
        finding: None,
    };

    /// The keyring's secret agent ended, as its connection to the bus did.
    KEYRING_AGENT_ENDED = {
        id: "keyring-agent-ended",
        message_id: 0x65f0_27ba_720e_418a_9db5_5785_98fc_c13c,
        kind: Operational,
        category: Reliability,
        title: "NetworkManager is no longer answered",
        explanation: "The keyring's connection to the system bus could not be made, or \
                      ended: NetworkManager is given no network's secret any more, and a \
                      connection that needs one fails when it next asks. The keyring \
                      does not ask the bus again; what gives units their credentials and \
                      keeps what they make answers on.",
        remedy: "Read why in the entry, and start the machine again \
                 (`systemctl reboot`), which answers NetworkManager again.",
        finding: None,
    };

    /// The system bus ended the keyring's connection in order.
    KEYRING_AGENT_BUS_ENDED = {
        id: "keyring-agent-bus-ended",
        message_id: 0x93a7_63b5_bf3f_4752_b3d8_73e9_7d9c_e84e,
        kind: Operational,
        category: Reliability,
        title: "The system bus ended its connection to the keyring in order",
        explanation: "The system bus closed the keyring's connection between two whole \
                      messages, as a bus that is stopped does -- at the machine's \
                      shutdown, say: NetworkManager is no longer answered until the \
                      keyring starts anew. No fault.",
        remedy: "Nothing at a shutdown. Where the machine runs on, start it again \
                 (`systemctl reboot`), which answers NetworkManager again.",
        finding: None,
    };

    /// The internal CA's intermediate was issued for this boot.
    KEYRING_INTERMEDIATE_ISSUED = {
        id: "keyring-intermediate-issued",
        message_id: 0xe73a_401d_173e_4baa_8a40_665c_7cdd_2a7b,
        kind: Operational,
        category: Security,
        title: "The internal CA's servers' intermediate is issued",
        explanation: "The keyring issued the internal CA's intermediate for servers, and \
                      the servers' certificates under it, from the root the vault \
                      holds, as it does at every start: the units given them serve with \
                      them.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The internal CA's intermediate could not be issued.
    KEYRING_INTERMEDIATE_NOT_ISSUED = {
        id: "keyring-intermediate-not-issued",
        message_id: 0x6e30_8a97_f657_42ee_9d4f_8ca3_5c75_1621,
        kind: Operational,
        category: Security,
        title: "The internal CA's servers' intermediate could not be issued",
        explanation: "The keyring could not issue the internal CA's intermediate for \
                      servers, or a server's certificate under it, from the root the \
                      vault holds: the entry says why. At a start, the units it is for \
                      are given none, and fail where they need it; later, the one issued \
                      before is given until it ends, which the entry names.",
        remedy: "Mend what the entry names -- a root the vault does not hold is made \
                 by `atomos key rotate ca-root` where the configuration is -- and \
                 build the image again.",
        finding: None,
    };

    /// A router pair member's certificate was issued and could not be kept.
    KEYRING_PAIR_CERTIFICATE_NOT_KEPT = {
        id: "keyring-pair-certificate-not-kept",
        message_id: 0xc7ad_9f52_c837_476d_9e5a_74f6_41c3_c2b1,
        kind: Operational,
        category: Security,
        title: "A router pair member's certificate was issued and could not be kept",
        explanation: "The keyring issued a router pair member's certificate and could \
                      not keep it in the device vault: it is given now, and where a \
                      later one cannot be issued, an older one kept before is given in \
                      its place. The entry says why it was not kept.",
        remedy: "Read the entries before this one, which say why the device vault \
                 could not keep it -- its pool full, or not mounted -- and mend that.",
        finding: None,
    };

    /// A router pair member is given the certificate kept from before.
    KEYRING_PAIR_CERTIFICATE_FROM_BEFORE = {
        id: "keyring-pair-certificate-from-before",
        message_id: 0x4128_7778_e304_4ea0_bf61_f161_2704_2855,
        kind: Operational,
        category: Security,
        title: "A router pair member is given its certificate kept from before",
        explanation: "The keyring could not issue a router pair member's certificate, \
                      and gives it the one kept from when it was last issued: the pair \
                      serves on, and the member's partner refuses that certificate once \
                      it has ended. Another is issued at the keyring's next look. The \
                      entry names the unit and why none could be issued.",
        remedy: "Mend what the entry names -- the pair's authority the vault holds -- \
                 before the certificate kept ends.",
        finding: None,
    };

    /// A router pair member is given no certificate.
    KEYRING_PAIR_CERTIFICATE_NONE = {
        id: "keyring-pair-certificate-none",
        message_id: 0x3a49_5eb6_65f3_4b48_80e5_632f_36ff_9ff1,
        kind: Operational,
        category: Security,
        title: "A router pair member is given no certificate",
        explanation: "The keyring could not issue a router pair member's certificate, \
                      and keeps none from before: the member's partner serves alone -- \
                      the pair's primary without its partner, its standby not at all. \
                      The entry names the unit and why none could be issued.",
        remedy: "Mend what the entry names -- the pair's authority the vault holds -- \
                 and start the machine again.",
        finding: None,
    };

    /// A certificate was issued again before the one there ended.
    KEYRING_ISSUED_AGAIN = {
        id: "keyring-issued-again",
        message_id: 0x6513_5910_107d_4367_bcf5_840b_2794_54e6,
        kind: Operational,
        category: Security,
        title: "A certificate is issued again",
        explanation: "The keyring's watch issued again the internal CA's servers' \
                      intermediate, or a router pair member's certificate: the one \
                      before ends soon, begins only after the machine's clock, or was \
                      the one kept from before. The entry says which. The units given \
                      it are restarted to take the new one.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A unit was restarted to take a certificate issued again.
    KEYRING_UNIT_RESTARTED = {
        id: "keyring-unit-restarted",
        message_id: 0xa346_9865_f584_4716_91f4_6baf_6882_9067,
        kind: Operational,
        category: Security,
        title: "A unit is restarted to take a certificate issued again",
        explanation: "The keyring asked systemd to restart the unit the entry names, \
                      which takes the certificate issued again as it starts; a unit that \
                      does not run takes it when it next starts.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A unit could not be restarted to take a certificate issued again.
    KEYRING_UNIT_NOT_RESTARTED = {
        id: "keyring-unit-not-restarted",
        message_id: 0xa494_3c37_c8c4_4beb_abd9_e200_04aa_d17d,
        kind: Operational,
        category: Security,
        title: "A unit was not restarted to take a certificate issued again",
        explanation: "The keyring issued a certificate again and could not have systemd \
                      restart the unit the entry names: it serves the certificate before \
                      until it is restarted, which the entry says ends when, and the \
                      keyring asks again the next day.",
        remedy: "Restart the unit the entry names by hand \
                 (`systemctl restart` and its name).",
        finding: None,
    };

    /// An authority the machine's certificates are issued from ends soon.
    KEYRING_ROOT_ENDING = {
        id: "keyring-root-ending",
        message_id: 0x9832_9fae_6fe9_4163_a578_d328_d668_1768,
        kind: Operational,
        category: Security,
        title: "An authority of the machine's certificates ends soon",
        explanation: "The project's certificate authority for this machine -- the issuing \
                      intermediate its vault holds -- ends within a month, or a router \
                      pair's authority within two: the entry names which, the day it ends \
                      and how many days are left, and is said every day until another is \
                      there. What is issued from it ends with it, and nothing issued again \
                      outlives it.",
        remedy: "For this machine's authority, build the machine where the project's \
                 vault is -- the build issues another -- and update the machine with that \
                 build before the day the entry names; where the project's CA root ends \
                 with it, `atomos key rotate ca-root` there first. For a router pair's, \
                 `atomos key rotate pair-authority --of` and the entry's name where the \
                 configuration is, then build and update both members with it.",
        finding: None,
    };

    /// An authority the machine's certificates are issued from has ended.
    KEYRING_ROOT_ENDED = {
        id: "keyring-root-ended",
        message_id: 0xd851_74f0_01c8_4fcf_aa57_13fc_2ff3_a68a,
        kind: Operational,
        category: Security,
        title: "An authority of the machine's certificates has ended",
        explanation: "The project's certificate authority for this machine -- the issuing \
                      intermediate its vault holds -- or a router pair's authority ended on \
                      the day the entry names: no device takes what this machine serves \
                      with the certificates it issued, or neither member of the router pair \
                      takes the other's. Said every day until another is there.",
        remedy: "For this machine's authority, build the machine where the project's \
                 vault is -- the build issues another -- and update the machine with that \
                 build; where the project's CA root has ended too, `atomos key rotate \
                 ca-root` there first. For a router pair's, `atomos key rotate \
                 pair-authority --of` and the entry's name where the configuration is, \
                 then build and update both members with it.",
        finding: None,
    };

    /// The keyring said at its start which periods it keeps its certificates
    /// by (Q-266): every start of `atomos-keyring`.
    KEYRING_PERIODS = {
        id: "keyring-periods",
        message_id: 0x7140_dfc3_22fe_44f7_9222_80d7_458c_1fb8,
        kind: Operational,
        category: Security,
        title: "The periods the keyring keeps the internal CA's certificates by",
        explanation: "The keyring said at its start which periods it keeps. \
                      ATOMOS_PERIODS is shipped where they are an image's own, \
                      and short where the keyring's configuration says so: the \
                      long run's, which only the image of a machine under test \
                      on the virtual clock is given. The entry's message says \
                      how long the internal CA's servers' intermediate lasts, \
                      how long before its end another is issued, and how often \
                      the watch looks.",
        remedy: "Nothing, where it says shipped, or short on a machine under \
                 test. Short anywhere else means the machine carries a keyring \
                 configuration no build of its image writes: install the image \
                 as its build made it.",
        finding: None,
    };

    /// The keyring's answering of hand-overs while the vault is shut ended,
    /// for its loop's failure.
    KEYRING_REFUSING_ENDED = {
        id: "keyring-refusing-ended",
        message_id: 0xb47c_239c_d141_47d9_ae3f_fd8f_814d_5cfe,
        kind: Operational,
        category: Reliability,
        title: "Hand-overs to a shut vault are answered no more",
        explanation: "The vault did not open at this start, and the keyring \
                      answers each unit that hands it something to keep with a \
                      refusal that says why. That answering ended: the loop that \
                      waits on the keep socket failed, as the entry says. A unit \
                      that hands something over now waits until its own time \
                      runs out, and fails.",
        remedy: "Mend why the vault did not open (the entries before say it), \
                 and restart atomos-keyring.service -- where the TPM opens the \
                 vault, start the machine again instead: its seal opens once a \
                 start, early in it, and a keyring restarted after that is \
                 handed no key and opens none.",
        finding: None,
    };

    /// The keyring's answering of the start's two units of the device vault
    /// ended, for its loop's failure.
    KEYRING_DECIDING_ENDED = {
        id: "keyring-deciding-ended",
        message_id: 0xaebe_67f0_4b7d_4c69_9b7c_6f1c_821d_907d,
        kind: Operational,
        category: Security,
        title: "The device vault's units are answered no more",
        explanation: "At each start two units speak of the device vault on \
                      the keyring's device socket: the one that tells it what \
                      its pool's record says, and the gate that asks whether \
                      it is kept. That answering ended: the loop that waits on \
                      the socket failed, as the entry says. A unit that asks \
                      now is told nothing; the gate says so, and what takes \
                      from the device vault is not started.",
        remedy: "Start the machine again, as the device vault is asked once a \
                 start; where the answering ends again, the entry says why.",
        finding: None,
    };

    /// The keyring's agent waits for the system bus, whose socket does not
    /// listen yet.
    KEYRING_AGENT_WAITS_FOR_BUS = {
        id: "keyring-agent-waits-for-bus",
        message_id: 0xa9f0_4320_6824_4f29_b95d_4839_a60d_2483,
        kind: Information,
        category: Build,
        title: "The keyring waits for the system bus to answer NetworkManager",
        explanation: "The keyring answers NetworkManager for its networks' secrets on the \
                      system bus, whose socket does not listen yet -- the TPM opened the \
                      vault before the bus's socket was made at boot. It waits for the \
                      socket by its event, and registers with NetworkManager once the bus \
                      is there. Said once, with why it could not connect.",
        remedy: "Nothing; where NetworkManager is never answered, see whether the system \
                 bus started (`systemctl status dbus.socket`).",
        finding: None,
    };

    /// NetworkManager took the keyring as its secret agent.
    KEYRING_AGENT_TAKEN = {
        id: "keyring-agent-taken",
        message_id: 0xac47_fbcc_53c3_4289_8327_c3c3_c1ce_aef0,
        kind: Information,
        category: Build,
        title: "NetworkManager took the keyring as its secret agent",
        explanation: "NetworkManager registered the keyring as the agent it asks for its \
                      networks' secrets -- at the keyring's start, and again each time \
                      NetworkManager came back.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The provider took no PPPoE session with the password given: it is
    /// dialled again only after a wait.
    KEYRING_DIAL_REFUSED = {
        id: "keyring-dial-refused",
        message_id: 0x3bb1_2797_6b0c_4ec1_a585_7492_79a4_d579,
        kind: Operational,
        category: Security,
        title: "The provider took no PPPoE session with its password",
        explanation: "NetworkManager was given the PPPoE session's password, and its \
                      activation ended without coming up: most likely the provider \
                      refused the password. A provider may lock an account that keeps \
                      trying (quirk Q-11), so the keyring lets the session dial again \
                      only after half a minute, doubling with each refusal in a row to \
                      five minutes. The first refusal of a row is said; the keyring's \
                      status shows the count while it lasts.",
        remedy: "Where the password is wrong, set the vault's entry the entry names \
                 (`atomos vault set` and the entry) where the configuration is, and \
                 install the image built with it.",
        finding: None,
    };

    /// A PPPoE session came up after activations that did not.
    KEYRING_DIAL_UP_AGAIN = {
        id: "keyring-dial-up-again",
        message_id: 0xe349_9a18_f44c_4879_b812_91d0_aea1_a3d0,
        kind: Operational,
        category: Security,
        title: "A PPPoE session came up after refusals",
        explanation: "The PPPoE session the entry names came up after activations in a \
                      row that did not: the provider took its password, and the keyring \
                      lets it dial again at once whenever its line is gone.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A PPPoE session's activation was not found: its end is not followed.
    KEYRING_DIAL_UNFOLLOWED = {
        id: "keyring-dial-unfollowed",
        message_id: 0x98a7_a0e2_b879_4ce5_85a6_2218_9bba_52c3,
        kind: Operational,
        category: Security,
        title: "A PPPoE session's activation was not found",
        explanation: "NetworkManager was given the PPPoE session's password, but no \
                      activation of the session was found to follow: whether the \
                      provider takes the password is not known, and a refusal is dialled \
                      again at once, as NetworkManager does by itself.",
        remedy: "Nothing, where it does not repeat. Where it does, read NetworkManager's \
                 entries for the session's activations.",
        finding: None,
    };

    /// A PPPoE session is let dial again, its wait over.
    KEYRING_DIAL_LET_AGAIN = {
        id: "keyring-dial-let-again",
        message_id: 0xde63_3659_56ed_4c88_bf41_98b1_c8f7_cf67,
        kind: Operational,
        category: Security,
        title: "A PPPoE session is let dial again, its wait over",
        explanation: "The wait after the provider took no session with the PPPoE \
                      session's password is over: the keyring let the session the entry \
                      names dial again.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A PPPoE session could not be held back from dialling again by itself.
    KEYRING_DIAL_NOT_HELD = {
        id: "keyring-dial-not-held",
        message_id: 0x8f90_b1c7_5c73_4c8d_94ad_9c58_8242_888a,
        kind: Operational,
        category: Security,
        title: "A PPPoE session could not be held back",
        explanation: "The keyring holds a PPPoE session back from dialling by itself \
                      while its activation decides whether the provider takes its \
                      password, and NetworkManager refused to change its profile or did \
                      not answer: a refusal may be dialled again at once.",
        remedy: "Read NetworkManager's entries. Where the provider refuses the password, \
                 set the vault's entry, so that it is not dialled without end.",
        finding: None,
    };

    /// The expiry watch's timers failed, and are made anew.
    KEYRING_WATCH_TIMERS_FAILED = {
        id: "keyring-watch-timers-failed",
        message_id: 0x5761_45a9_7517_44ee_aec7_daf2_e9c6_b21b,
        kind: Operational,
        category: Security,
        title: "The expiry watch's timers failed, and are made anew",
        explanation: "The expiry watch waits for what comes due on two timers \
                      of the wall clock, woken as the clock is set. One of them could not be set, waited on or read, \
                      as the entry says: both are made anew, once, and the \
                      watch goes on with them.",
        remedy: "Nothing, where no `keyring-watch-ended` follows; where this \
                 is said again and again, the entry says what the kernel \
                 answered.",
        finding: None,
    };

    /// The expiry watch ended: its timers failed and none were made anew
    /// that kept a wait.
    KEYRING_WATCH_ENDED = {
        id: "keyring-watch-ended",
        message_id: 0x7347_3b26_d8e2_46d0_bef6_0c74_ec5a_a012,
        kind: Operational,
        category: Security,
        title: "The expiry watch ended, and looks again only when the keyring starts",
        explanation: "The expiry watch over the authorities the keyring \
                      issues from and the certificates it issued ended: its \
                      timers failed, and those made anew failed too before \
                      they kept a wait, or the kernel made none anew, as the \
                      entry says. An authority about to end is not said, and \
                      a certificate is not issued again, until the keyring \
                      starts again.",
        remedy: "Restart atomos-keyring.service, or the machine; where the \
                 watch ends again, the entry says what the kernel answered.",
        finding: None,
    };
}

/// How the keyring's line saying that it gave the network `name` its
/// secret `setting` begins on its stream, the message's name before its
/// text: what a claim of a test image reads in the keyring's journal, so
/// that the keyring stays [`KEYRING_NETWORK_SECRET_GIVEN`]'s one sayer
/// (C-WARNINGS-2). The comma after the name tells `external` from
/// `external2`, and the colon after the setting ends it.
#[must_use]
pub fn network_secret_given_line(name: &str, setting: &str) -> String {
    format!("[{}] {name}, {setting}: ", KEYRING_NETWORK_SECRET_GIVEN.id)
}

/// How the keyring's line saying that it let the `PPPoE` session `name`
/// dial begins on its stream: the message's name and the network's, so
/// that the keyring stays [`KEYRING_DIAL_LET`]'s one sayer (C-WARNINGS-2).
#[must_use]
pub fn dial_let_line(name: &str) -> String {
    format!("[{}] {name}: ", KEYRING_DIAL_LET.id)
}

#[cfg(test)]
mod tests {
    /// Requirement: a claim finds the keyring's lines on its stream by the
    /// message's name and what each names, the secret's network and
    /// setting, or the session's network, so that the keyring stays their
    /// one sayer (C-WARNINGS-2). Technique: equivalence classes (one line of
    /// each). Oracle: the names as the catalogue's page writes them.
    #[test]
    fn the_keyring_s_lines_are_found_by_the_message_s_name_and_the_network_s() {
        assert_eq!(
            super::network_secret_given_line("external", "pppoe.password"),
            "[keyring-network-secret-given] external, pppoe.password: "
        );
        assert_eq!(
            super::dial_let_line("uplink"),
            "[keyring-dial-let] uplink: "
        );
    }
}
