// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-keyring, which opens the machine's vault, gives
//! the units systemd starts their credentials, keeps what they make, answers
//! NetworkManager for its networks' secrets, issues the internal CA's
//! intermediate and watches when it and its roots end; and, before all of
//! it, opens the early key the vault's own datasets need first.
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
        explanation: "The keyring could not open the machine's vault, or could not serve \
                      what it holds, and stopped: the entry says why -- the vault the \
                      image carries could not be read, the passphrase did not open it or \
                      asking for one was given up, the passphrase the TPM keeps was not \
                      there, a socket could not be made, a table of credentials could not \
                      be read, or an entry a table names is not in the vault. The machine \
                      runs on without its secrets: every unit that needs one fails and \
                      says why, and nothing the vault holds is handed out. The unit hands \
                      this entry to the console as well.",
        remedy: "Mend what the entry names. A vault the TPM no longer opens is \
                 recovered through atomos Setup; a passphrase that was given up is \
                 typed at the next start. Start the machine again once it is mended.",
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

    /// The passphrase Setup sealed to the TPM was left to be sealed again
    /// in full.
    KEYRING_PASSPHRASE_LEFT_TO_SEAL = {
        id: "keyring-passphrase-left-to-seal",
        message_id: 0xa885_7564_c024_48b5_95e6_017b_5e3c_aa92,
        kind: Operational,
        category: Security,
        title: "The vault's passphrase is left to be sealed to the TPM in full",
        explanation: "The vault was opened by the passphrase atomos Setup sealed to the \
                      TPM, and the keyring left it where the unit that seals it again \
                      takes it, so that from the next start on the TPM opens the vault \
                      by a seal of the machine's own.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The passphrase could not be left to be sealed again in full.
    KEYRING_PASSPHRASE_NOT_LEFT_TO_SEAL = {
        id: "keyring-passphrase-not-left-to-seal",
        message_id: 0xed15_46b2_30ec_487a_af9c_ca7b_9870_3577,
        kind: Operational,
        category: Security,
        title: "The vault's passphrase could not be left to be sealed in full",
        explanation: "The vault was opened by the passphrase atomos Setup sealed to the \
                      TPM, and the keyring could not leave it where the unit that seals \
                      it again takes it: the next start opens the vault by what Setup \
                      staged once more. The entry names the place and why.",
        remedy: "Mend what the entry names -- the place is a directory of the \
                 machine's runtime -- and start the machine again.",
        finding: None,
    };

    /// The passphrase the TPM opened could not be read.
    KEYRING_TPM_PASSPHRASE_UNREAD = {
        id: "keyring-tpm-passphrase-unread",
        message_id: 0x9c34_1757_bf7d_4acf_aeb4_d603_e03e_5e79,
        kind: Operational,
        category: Security,
        title: "The passphrase the TPM opened could not be read",
        explanation: "The unit that opens the vault's passphrase with the TPM left it \
                      where the keyring takes it, and the keyring could not read what it \
                      left. Nothing else opens a vault the TPM opens: the keyring stops \
                      after this entry, or the early key stays closed. The entry names \
                      the place and why.",
        remedy: "Read the entries of the unit that opens the passphrase, which say \
                 what it left, and start the machine again.",
        finding: None,
    };

    /// The vault was opened by the seal atomos Setup staged.
    KEYRING_VAULT_OPENED_BY_STAGED_SEAL = {
        id: "keyring-vault-opened-by-staged-seal",
        message_id: 0x8470_925a_8e11_4f82_8dec_6753_0f92_0592,
        kind: Operational,
        category: Security,
        title: "The vault is opened by the passphrase atomos Setup sealed",
        explanation: "The TPM opened the vault's passphrase by the seal atomos Setup \
                      staged when it installed the machine, and the vault is open; the \
                      passphrase is sealed again in full now, by the machine's own seal.",
        remedy: "Nothing, after an installation. Later, it means the machine's own \
                 seal was not kept: read the entries of the unit that seals it.",
        finding: None,
    };

    /// The vault was opened by the passphrase its TPM keeps.
    KEYRING_VAULT_OPENED_BY_TPM = {
        id: "keyring-vault-opened-by-tpm",
        message_id: 0x87d1_68fe_0dc0_42fd_9576_c72c_98b6_da43,
        kind: Operational,
        category: Security,
        title: "The vault is opened by the passphrase its TPM keeps",
        explanation: "The TPM opened the vault's passphrase by the machine's own seal, \
                      and the vault is open.",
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

    /// A passphrase a person typed did not open the early key.
    KEYRING_EARLY_PASSPHRASE_REFUSED = {
        id: "keyring-early-passphrase-refused",
        message_id: 0xa166_7e16_6605_4fa2_abf0_1bb5_21bd_16a6,
        kind: Operational,
        category: Security,
        title: "A passphrase typed does not open the early key",
        explanation: "A person was asked for the passphrase that opens the machine's \
                      early key, and the one typed does not open it; it is asked for \
                      again. Each try costs the derivation's time. Many of these in a \
                      row, at a machine nobody should be at, are somebody guessing.",
        remedy: "Type the vault's passphrase. Where nobody typed one, find who is at \
                 the machine.",
        finding: None,
    };

    /// The passphrase that opened the early key does not open the vault.
    KEYRING_EARLY_PASSPHRASE_OPENS_NO_VAULT = {
        id: "keyring-early-passphrase-opens-no-vault",
        message_id: 0x557b_86ca_dcb5_4169_9358_6221_b9b4_cc5c,
        kind: Operational,
        category: Security,
        title: "The passphrase the early key opened with does not open the vault",
        explanation: "The early unit handed the keyring the passphrase a person typed \
                      for the early key, so that nobody types it twice, and it does not \
                      open the vault: the early key was sealed with a passphrase the \
                      vault no longer has. The vault's passphrase is asked for again.",
        remedy: "Type the vault's passphrase. Seal the early key again with it, by \
                 building the machine's image anew, so that one passphrase opens both.",
        finding: None,
    };

    /// What the early unit holds was not asked for in time.
    KEYRING_EARLY_NOT_ASKED_FOR = {
        id: "keyring-early-not-asked-for",
        message_id: 0xf3ee_33d6_61e8_44a7_95b0_5448_5c64_46a4,
        kind: Operational,
        category: Security,
        title: "The early key was not asked for in time, and is given to nobody",
        explanation: "The early unit gives the early key, the key sealed and the \
                      passphrase each once, to the units that ask for them, and waits for \
                      them a few minutes at most: the entry names what was not asked for \
                      in that time. It is wiped and given to nobody now, and what needed \
                      it waits until the machine starts again.",
        remedy: "Read the entries of the unit that loads the early key, or of the \
                 keyring, which say why they did not ask.",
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
                      however many there are.",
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

    /// The device vault is kept in memory, as its pool is not mounted.
    KEYRING_DEVICE_VAULT_IN_MEMORY = {
        id: "keyring-device-vault-in-memory",
        message_id: 0x1614_0508_7870_4f53_9a3c_a332_0079_ad56,
        kind: Operational,
        category: Security,
        title: "The device vault is kept in memory, as its pool is not mounted",
        explanation: "The machine keeps what it makes -- its SSH host key among it -- in \
                      a device vault on a pool, and the pool is not mounted where the \
                      entry names: what it makes now is kept in memory and is gone when \
                      it stops, so that its SSH host key changes at the next start.",
        remedy: "Read the entries of the pool's units, which say why it was not \
                 mounted, mend that, and start the machine again.",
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
                 by `atomos vault rotate ca_root` where the configuration is -- and \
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

    /// A root of the machine's certificates ends soon.
    KEYRING_ROOT_ENDING = {
        id: "keyring-root-ending",
        message_id: 0x9832_9fae_6fe9_4163_a578_d328_d668_1768,
        kind: Operational,
        category: Security,
        title: "A root of the machine's certificates ends soon",
        explanation: "The internal CA's root, or a router pair's authority, ends within \
                      two months: the entry names it, the day and how many days are \
                      left, and is said every day until another is made. What is issued \
                      from it ends with it, and nothing issued again outlives it.",
        remedy: "Make another as the entry says -- `atomos vault rotate` and the \
                 entry's name where the configuration is -- build the images with it, \
                 and give every device that trusts the old one the new one, before the \
                 day the entry names.",
        finding: None,
    };

    /// A root of the machine's certificates has ended.
    KEYRING_ROOT_ENDED = {
        id: "keyring-root-ended",
        message_id: 0xd851_74f0_01c8_4fcf_aa57_13fc_2ff3_a68a,
        kind: Operational,
        category: Security,
        title: "A root of the machine's certificates has ended",
        explanation: "The internal CA's root, or a router pair's authority, ended on the \
                      day the entry names: no device trusts what is served with the \
                      internal CA's certificates, or neither member of the router pair \
                      takes the other's. Said every day until another is made.",
        remedy: "Make another as the entry says -- `atomos vault rotate` and the \
                 entry's name where the configuration is -- build the images with it, \
                 and give every device that trusted the old one the new one.",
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
