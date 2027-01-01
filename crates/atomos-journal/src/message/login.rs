// SPDX-License-Identifier: Apache-2.0

//! The messages of atomos-login, the login daemon between the greeter, the
//! lock screens and PAM: its start and end, the callers it does not answer,
//! and each authentication's outcome -- what an administrator reads after
//! an attack. Each attempt's entry is one message for each kind of outcome,
//! with the account, the caller and the failures in a row its throttle
//! holds as fields of their own, so that a reader counts the
//! attempts on an account by `MESSAGE_ID` and [`ACCOUNT`], never by words.

use atomos_catalogue::journal::MessageId;

use super::declaration::messages;
use crate::entry::FieldName;

messages! {
    /// The daemon serves its socket.
    LOGIN_SERVING = {
        id: "login-serving",
        message_id: 0x16d3_cb3e_0532_4639_9a5f_0382_cace_37cd,
        kind: Information,
        category: Build,
        title: "The login daemon serves its socket",
        explanation: "The login daemon bound its socket and answers the greeter, the \
                      lock screens and the machine's services that ask a person's \
                      password through PAM. The entry names the interface; the \
                      socket is the one its unit hands it.",
        remedy: "Nothing.",
        finding: None,
    };

    /// The daemon ends on a signal.
    LOGIN_ENDING = {
        id: "login-ending",
        message_id: 0x70b8_5919_c647_4a5d_a827_5365_2fb3_4abb,
        kind: Operational,
        category: Build,
        title: "The login daemon ends on a signal",
        explanation: "The login daemon was told to end -- systemd stops it, or the \
                      machine stops -- and ends: nobody can log in or unlock a screen \
                      until it is started again. The entry names the signal.",
        remedy: "Nothing, where the machine or the unit was stopped on purpose; \
                 otherwise start the daemon's unit again.",
        finding: None,
    };

    /// The daemon could not start, or stopped for a fault.
    LOGIN_NOT_SERVING = {
        id: "login-not-serving",
        message_id: 0x834b_e05a_5a76_4337_8734_21c7_c345_6f98,
        kind: Operational,
        category: Reliability,
        title: "The login daemon could not serve",
        explanation: "The login daemon could not start or stopped serving: its \
                      command line was not as its unit writes it, the list of \
                      compromised passwords the release ships did not read, its \
                      socket could not be bound, or a signal or a thread could not \
                      be had. Nobody can log in on the screen or unlock it until it \
                      serves. The entry says why, with every cause.",
        remedy: "Mend what the entry names and start the daemon's unit again; a \
                 list that does not read is a damaged image, which an update or a \
                 rollback replaces.",
        finding: None,
    };

    /// The failed attempts' file did not read; written anew holding every
    /// account.
    LOGIN_ATTEMPTS_UNREAD = {
        id: "login-attempts-unread",
        message_id: 0xfe6a_15a3_2bd7_4ce8_9e56_a7b6_8cb3_c170,
        kind: Operational,
        category: Security,
        title: "The failed attempts did not read, and every account waits an hour",
        explanation: "The file that keeps every account's failed attempts to log in \
                      held something it never writes, or could not be read. The \
                      throttle fails closed: every account waits the longest wait, an \
                      hour, from now, and the file was written anew so, so that the \
                      machine opens again an hour later rather than at no start. The \
                      file is the one the daemon's unit hands it.",
        remedy: "Wait the hour, or log in through another way an administrator has. \
                 Where it comes again, the state directory's disk is failing: look \
                 at the kernel's messages about it.",
        finding: None,
    };

    /// The failed attempts' file did not read, nor could it be written
    /// anew.
    LOGIN_ATTEMPTS_UNREAD_UNWRITTEN = {
        id: "login-attempts-unread-unwritten",
        message_id: 0xa30a_f160_b3c0_40c1_8f3e_aec9_0968_c13c,
        kind: Operational,
        category: Security,
        title: "The failed attempts did not read, nor could they be written anew",
        explanation: "The file that keeps every account's failed attempts to log in \
                      could not be read, and the throttle, failing closed, holds \
                      every account at the longest wait, an hour, from now; the file \
                      could not be written anew either, so every start of the daemon \
                      holds every account again, and no attempt can be counted. The \
                      entry says why it could not be written; the file is the one \
                      the daemon's unit hands it.",
        remedy: "Mend the daemon's state directory -- its disk, its room, its \
                 owner -- and start the daemon's unit again.",
        finding: None,
    };

    /// A connection's process could not be judged, and was not answered.
    LOGIN_CONNECTION_NOT_ANSWERED = {
        id: "login-connection-not-answered",
        message_id: 0x181a_a1b8_e8cf_4016_a5db_c076_6c42_950b,
        kind: Operational,
        category: Security,
        title: "A connection to the login daemon is not answered",
        explanation: "A process connected to the login daemon that it could not judge \
                      to be the greeter, a lock screen or root: it is in no session \
                      the daemon answers, ended while it was judged, or lies outside \
                      the daemon's namespace. The connection is closed unanswered and \
                      holds no place. Said once a minute at most: the entry counts the \
                      connections not said since the last.",
        remedy: "Nothing, where no program of the machine is meant to ask the daemon; \
                 many of them are a process trying to reach it, whose unit the \
                 journal names by its other entries.",
        finding: None,
    };

    /// A connection was refused, every place being taken.
    LOGIN_CONNECTIONS_FULL = {
        id: "login-connections-full",
        message_id: 0xcd5c_b92b_47e4_494d_9a47_97ae_f6ca_9b10,
        kind: Operational,
        category: Security,
        title: "A connection to the login daemon is refused, every place taken",
        explanation: "The greeter, a lock screen or a service of the machine's that \
                      asks through PAM as root -- the console's login, polkit's \
                      helper -- connected while the daemon served as many \
                      connections as it serves at once; the last place is the \
                      greeter's alone. The connection is closed unanswered. The entry \
                      names the caller.",
        remedy: "Nothing, where it passes; where it stays, lock screens or services \
                 that never close their connections hold the places: log the persons \
                 out and in again, or restart the service the entry's caller names.",
        finding: None,
    };

    /// An answer was refused, its failure not being countable.
    LOGIN_ATTEMPT_NOT_COUNTED = {
        id: "login-attempt-not-counted",
        message_id: 0xcdb1_c458_6a5b_4931_ae29_c573_94ba_d08d,
        kind: Operational,
        category: Security,
        title: "An attempt to log in is not made, as it could not be counted",
        explanation: "Every attempt is counted as a failure on the disk before PAM \
                      judges it, so that no guess is ever free; this one could not be \
                      written, so it was not made, and the caller told the daemon is \
                      unavailable. The entry names the account and why \
                      the file could not be written.",
        remedy: "Mend the daemon's state directory -- its disk, its room -- and \
                 log in again.",
        finding: None,
    };

    /// An attempt's verdict could not be written to the file.
    LOGIN_ATTEMPT_NOT_SETTLED = {
        id: "login-attempt-not-settled",
        message_id: 0xb572_5eb0_37b1_48f7_b850_cdf9_6798_d729,
        kind: Operational,
        category: Security,
        title: "An attempt's verdict could not be kept",
        explanation: "An attempt to log in was judged -- right, ending the account's \
                      run of failures, or ended for a reason that spends no guess, \
                      taking its failure back -- and the file that keeps the failures \
                      could not be written. While the daemon runs the verdict holds; \
                      after a restart the failure counts again, the side that fails \
                      closed. The entry names the account and why.",
        remedy: "Mend the daemon's state directory -- its disk, its room.",
        finding: None,
    };

    /// An authentication was not begun, as many run already.
    LOGIN_TRANSACTIONS_FULL = {
        id: "login-transactions-full",
        message_id: 0xd10d_9387_e998_4a90_bc64_560d_8d3f_d7d0,
        kind: Operational,
        category: Security,
        title: "An authentication is not begun, as many run already",
        explanation: "A caller asked to authenticate an account while the most \
                      authentications the daemon runs at once were under way: PAM's \
                      modules wait on something, or callers begin and never answer. \
                      The caller is told the daemon is unavailable, and no guess is \
                      spent. The entry names the account and the caller.",
        remedy: "Nothing, where it passes; where it stays, read the entries of the \
                 PAM modules before it, which say what they wait on.",
        finding: None,
    };

    /// An account's next attempt waits, after failures in a row.
    LOGIN_LOCKED_OUT = {
        id: "login-locked-out",
        message_id: 0x83ad_9a00_0a83_4155_8df4_c8b6_c611_983a,
        kind: Operational,
        category: Security,
        title: "An attempt to log in waits after failures in a row",
        explanation: "An account's last failures in a row make its next attempt wait \
                      -- from the fifth, thirty seconds doubling to an hour at most, \
                      never a lock that lasts -- and an attempt came before the wait \
                      was over: it was refused, and its caller told how long. The entry \
                      names the account, the caller, the seconds left and the failures \
                      in a row. Many of them for one account are somebody guessing its \
                      password.",
        remedy: "Nothing, where the person mistyped and waits; where nobody of the \
                 machine tried, somebody guesses the account's password: find the \
                 caller's way to the machine, and give the person a stronger \
                 password.",
        finding: None,
    };

    /// A person was authenticated.
    LOGIN_AUTHENTICATED = {
        id: "login-authenticated",
        message_id: 0xe942_4f7b_27cf_4759_a6b6_d030_3319_d2bf,
        kind: Operational,
        category: Security,
        title: "A person was authenticated",
        explanation: "The answers given for an account were right, and its run of \
                      failures ends. The entry names the account and the caller: the \
                      greeter, before a session, a lock screen, before it unlocks, or \
                      a service of the machine's through PAM.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A guess was wrong, and counts against the account.
    LOGIN_GUESS_FAILED = {
        id: "login-guess-failed",
        message_id: 0x3118_0b40_7b7f_487a_9a99_64ae_8a3a_d348,
        kind: Operational,
        category: Security,
        title: "An attempt to log in failed, and counts against the account",
        explanation: "The answer given for an account was wrong, or a module's own \
                      limit was reached: the failure counts against the account's run, \
                      and from the fifth in a row its next attempt waits. The entry \
                      names the account, the caller, PAM's verdict and the failures in \
                      a row now.",
        remedy: "Nothing, where the person mistyped; many in a row on one account, \
                 that nobody of the machine made, are somebody guessing its \
                 password.",
        finding: None,
    };

    /// An attempt was refused without spending a guess.
    LOGIN_REFUSED = {
        id: "login-refused",
        message_id: 0x137e_b540_8a14_49e0_a1fe_3caa_fd4e_df42,
        kind: Operational,
        category: Security,
        title: "An account may not log in now",
        explanation: "PAM refused the account for a reason that is no wrong answer: it \
                      expired, it is refused, a new password was refused, or a module \
                      changed the account asked for. No guess was spent. The entry \
                      names the account, the caller, PAM's verdict and the failures in \
                      a row.",
        remedy: "Where the person is to log in, an administrator renews the account \
                 in the project's configuration, as PAM's verdict names.",
        finding: None,
    };

    /// An attempt failed for a reason of the system's.
    LOGIN_FAILED_CLOSED = {
        id: "login-failed-closed",
        message_id: 0xec38_4962_883c_4eef_8065_2197_a3d0_268d,
        kind: Operational,
        category: Security,
        title: "An attempt to log in failed closed",
        explanation: "The attempt failed for a reason of the system's -- a module that \
                      could not reach what it needs, or took too long -- or its caller \
                      abandoned it: nobody was authenticated, and no guess was spent. \
                      The entry names the account, the caller, PAM's verdict and the \
                      failures in a row.",
        remedy: "Read the entries of the PAM modules before it, which say what they \
                 could not reach.",
        finding: None,
    };

    /// A right password is on the list of compromised passwords.
    LOGIN_PASSWORD_COMPROMISED = {
        id: "login-password-compromised",
        message_id: 0x49e7_bf54_6cd9_4891_bb3a_a80a_cdba_1a3a,
        kind: Operational,
        category: Security,
        title: "A person's password is on the list of compromised passwords",
        explanation: "A person was authenticated with a password that is on the list \
                      of passwords known from breaches, which are guessed first. The \
                      person was told to change it; nothing else changes. The entry \
                      names the account, never the password.",
        remedy: "Have the person change the password now.",
        finding: None,
    };

    /// A person's session was started.
    LOGIN_SESSION_STARTED = {
        id: "login-session-started",
        message_id: 0xf2c6_0e22_bca8_4ccf_88f3_703c_a4eb_8be6,
        kind: Operational,
        category: Security,
        title: "A person's session is started",
        explanation: "The greeter asked for the session of the person it \
                      authenticated, and systemd took the session's unit. The entry \
                      names the account.",
        remedy: "Nothing.",
        finding: None,
    };

    /// An authentication given up: PAM's next step did not come within the
    /// daemon's bound, or the transaction's thread was gone (REQ-LOGIN-44);
    /// the caller was answered `Unavailable`.
    LOGIN_STEP_MISSING = {
        id: "login-step-missing",
        message_id: 0x0277_780a_7868_6501_289d_2e78_7883_1140,
        kind: Operational,
        category: Security,
        title: "An authentication given up: PAM's next step did not come",
        explanation: "The login daemon waits a bounded time for each step of a \
                      PAM transaction -- a prompt, a message or the verdict -- \
                      and fails closed where none comes, so that a module that \
                      hangs never holds a person or the daemon. The entry names \
                      the account and the caller, and the bound, or says that \
                      the transaction's thread was gone.",
        remedy: "Read the entries of the PAM modules of the stack just before \
                 this one: a module that waits on a network, a device or a \
                 service that is not there takes this long. Mend that module's \
                 cause; the authentication is not retried by itself.",
        finding: None,
    };

    /// A person's session could not be started.
    LOGIN_SESSION_NOT_STARTED = {
        id: "login-session-not-started",
        message_id: 0xd578_3681_de76_4806_bb13_0132_e8e6_61ba,
        kind: Operational,
        category: Reliability,
        title: "A person's session could not be started",
        explanation: "The greeter asked for the session of the person it \
                      authenticated, and systemd did not take the session's unit, or \
                      could not be asked: the person stays at the greeter. The entry \
                      names the account and what systemd said.",
        remedy: "Read the entries of systemd and of the person's session unit about \
                 it, mend what they name, and log in again.",
        finding: None,
    };

    /// A person's store key was handed to their store.
    LOGIN_STORE_KEY_HANDED = {
        id: "login-store-key-handed",
        message_id: 0xddd7_999f_87be_40a9_8bd7_7897_0cb2_a38d,
        kind: Operational,
        category: Security,
        title: "A person's store key is handed to their store",
        explanation: "A person logged in or unlocked their screen with their password, \
                      which opened their store key with this machine's TPM, and the \
                      key went to their store, the one holder of their passwords and \
                      keys, which said it took it. The entry names the account.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A person's store key could not be handed to their store.
    LOGIN_STORE_KEY_NOT_HANDED = {
        id: "login-store-key-not-handed",
        message_id: 0x9daf_a6f8_6602_44ab_abda_7bf9_1b95_290f,
        kind: Operational,
        category: Security,
        title: "A person's store key could not be handed to their store",
        explanation: "A person's password opened their store key, and the key did not \
                      reach their store: its socket could not be reached, the process \
                      there is not the person's store unit, or it did not say it took \
                      the key. The person's session runs, and their passwords and keys \
                      stay locked until the key reaches the store at their next unlock \
                      or login. The entry names the account and why.",
        remedy: "Read the entries of the person's store unit, \
                 atomos-credentials-store@<uid>.service, and mend what they name; \
                 then lock the screen and unlock it.",
        finding: None,
    };

    /// A person's store key could not be opened or made.
    LOGIN_STORE_KEY_NOT_OPENED = {
        id: "login-store-key-not-opened",
        message_id: 0x1400_35ba_9a90_4ff5_803d_e66d_1148_f612,
        kind: Operational,
        category: Security,
        title: "A person's store key could not be opened or made",
        explanation: "A person's password was right, and their store key was neither \
                      opened nor made: the TPM is in dictionary-attack lockout after \
                      wrong passwords, could not be reached, or refused; or the key's \
                      file could not be read, written, or is no store key. The \
                      person's session runs without the key, and their passwords and \
                      keys stay locked. The entry names the account and why.",
        remedy: "Where the TPM is in lockout, wait out its recovery time and unlock \
                 the screen again; otherwise mend what the entry names.",
        finding: None,
    };

    /// A person's record is in no state the persons' records' manifest
    /// lists: a copy put back, or moved from another person's name.
    LOGIN_RECORD_NOT_LISTED = {
        id: "login-record-not-listed",
        message_id: 0x6ef3_44f2_12f7_4dd4_843a_9c55_c648_f859,
        kind: Operational,
        category: Security,
        title: "A person's record is not the one the manifest lists, and is refused",
        explanation: "The login daemon holds every person's record to the manifest beside \
                      the records, which lists the SHA-256 of each record's text under a \
                      MAC of the persons' records' key. This record's text is in no state \
                      the manifest lists: a copy from before -- a record put back after \
                      a password change among it -- or one moved from another person's \
                      name. It is refused before any password is tried with it, and \
                      nothing is repaired; the person's session runs without their store \
                      key. The entry names the account and the record's file.",
        remedy: "Find who laid the file there. Put the record back as the manifest lists \
                 it, from where it was taken; otherwise the person's way back is their \
                 recovery code.",
        finding: None,
    };

    /// The persons' records are behind their anchor in the TPM, or not held
    /// to it.
    LOGIN_RECORDS_UNANCHORED = {
        id: "login-records-unanchored",
        message_id: 0xcfe4_9d30_a1cf_449f_b515_9a8b_7050_1c34,
        kind: Operational,
        category: Security,
        title: "The persons' records are behind their anchor in the TPM, and are refused",
        explanation: "The persons' records' manifest carries the count its anchor in the \
                      TPM was asked to reach as it was last written. It is behind the \
                      counter -- a copy of the records put back, the TPM cleared, the \
                      counter raised from another system --, or carries a count while the \
                      counter was never begun, or its MAC is not the persons' records' \
                      key's, or the key was not handed by the keyring, or the anchor could \
                      not be read. Every record is refused, and nothing is repaired; \
                      persons' sessions run without their store keys. The entry names why.",
        remedy: "Where the machine was recovered on a cleared or a new chip, the act \
                 that recovers it under the administrator's key keeps the records anew; \
                 where the key was not handed, see the keyring's journal. Otherwise find \
                 who put the records back: nothing opens them until the machine is \
                 recovered so. A new installation on this TPM is refused the same way \
                 while the earlier installation's anchors stand: installing renews them \
                 only under the TPM's owner authorization, which 06-tpmownerauth \
                 (roadmap M4.64) brings and no installation holds yet.",
        finding: None,
    };

    /// A person's store key was sealed anew under a changed password.
    LOGIN_STORE_KEY_RESEALED = {
        id: "login-store-key-resealed",
        message_id: 0xef84_c44a_1d5c_46d6_9e12_9637_f022_bf97,
        kind: Operational,
        category: Security,
        title: "A person's store key is sealed anew under their changed password",
        explanation: "A person's password was changed where their store key was not \
                      sealed anew -- on another machine, in Identity, or by a program \
                      of this one --, so it opened nothing; the person gave the \
                      password before, which opened it, and the key is now sealed \
                      under the current password. The entry names the account.",
        remedy: "Nothing.",
        finding: None,
    };

    /// A person's store key was set aside, and a new one made.
    LOGIN_STORE_KEY_SET_ASIDE = {
        id: "login-store-key-set-aside",
        message_id: 0xad7e_a452_03af_4665_82c3_2477_d357_e6bc,
        kind: Operational,
        category: Security,
        title: "A person's store key is set aside, and a new one made",
        explanation: "A person's password opened nothing of their store key, and the \
                      person said they do not know the password they had before -- \
                      their password was reset, or the one before is forgotten. The \
                      key's file is kept aside, never deleted, so that the password \
                      before, found again, still opens it; a new key is made under the \
                      current password, and the store keeps its files aside as \
                      locked, to be opened with the person's recovery code. The entry \
                      names the account and the file kept aside.",
        remedy: "The person opens their locked passwords and keys with their \
                 recovery code, in Passwords and Keys.",
        finding: None,
    };

    /// A password given as the one before opened nothing of a person's
    /// store key.
    LOGIN_STORE_KEY_PREVIOUS_WRONG = {
        id: "login-store-key-previous-wrong",
        message_id: 0x08c7_b4a4_6f89_4457_b8f0_83fe_4dac_510b,
        kind: Operational,
        category: Security,
        title: "A password given as the one before opened nothing of a store key",
        explanation: "A person whose password was changed elsewhere was asked for the \
                      password they had before, and the one they gave opened nothing \
                      of their store key: nothing was changed, and they are asked \
                      again. Each try is counted against the account by the one \
                      password policy, as a guess at a password, and the TPM counts \
                      it against its dictionary-attack protection. The entry names \
                      the account.",
        remedy: "Nothing, where the person tries again; many of them for one account \
                 are guesses at its password before.",
        finding: None,
    };

    /// A person's store key was made by another TPM: set aside, and a new
    /// one made.
    LOGIN_STORE_KEY_REPLACED = {
        id: "login-store-key-replaced",
        message_id: 0x3279_366d_50fc_4a9e_8f28_4d02_654a_039b,
        kind: Operational,
        category: Security,
        title: "A person's store key was sealed by another TPM, and is set aside",
        explanation: "A security event. This machine's TPM answered that the object of \
                      a person's store key is not its own (TPM_RC_INTEGRITY as it \
                      was loaded): the TPM was cleared, the mainboard replaced, or \
                      the file was brought from another machine. Nothing of it can be \
                      opened on this TPM. The file is kept aside, never deleted, a \
                      new store key is made under the person's password, and the \
                      store keeps its files aside as locked, to be opened with the \
                      person's recovery code; the person is told. The entry names \
                      the account and the file kept aside.",
        remedy: "Find out why the TPM changed: a clear or a replaced mainboard that \
                 nobody of this machine did is an attack on it. The person opens \
                 their locked passwords and keys with their recovery code, in \
                 Passwords and Keys.",
        finding: None,
    };

    /// A try at the TPM was not made: the TPM's count of failures stands at
    /// the machine's gate; the person is let in with their store shut.
    LOGIN_OFFLINE_TRIES_USED_UP = {
        id: "login-offline-tries-used-up",
        message_id: 0x0515_b363_ab6d_4f3e_b82e_8733_e9c6_da13,
        kind: Operational,
        category: Security,
        title: "A try at the TPM was not made: the TPM's count of failures stands at the machine's gate",
        explanation: "A person signed in, and the password the sign-in took, or the \
                      password they had before where theirs was changed elsewhere, was \
                      not tried at the TPM: the TPM's own count of failed passwords \
                      stood at the machine's gate -- the TPM's lockout less four where \
                      its lockout authorization is set, 28 of the 32 atomos sets; four \
                      where it is clear; never past one below its lockout \
                      (D-20261230-0939 as amended 2026-12-31) --, so that no try of the \
                      login daemon's reaches the TPM's lockout. Each person's own wrong \
                      tries hold that person first (login-offline-try-waits); what \
                      reaches the gate is several persons' tries, or starts after power \
                      cuts (login-tpm-start-unorderly), or a TPM another system holds. \
                      The TPM was not asked; the person, whose password the sign-in \
                      accepted, is let in with their passwords and keys shut, and told \
                      to sign in again after the wait, as the TPM heals one failure \
                      each interval it runs. The entry names the account, the TPM's \
                      count, the gate, its lockout and its interval, and the seconds \
                      until the next try at the latest.",
        remedy: "Nothing, where the person tries again later. Many of them are \
                 guesses at passwords on this machine, whoever makes them, or power \
                 cut again and again: find out which.",
        finding: None,
    };

    /// A try at the TPM was not made: the account waits for its own wrong
    /// tries; the person is let in with their store shut.
    LOGIN_OFFLINE_TRY_WAITS = {
        id: "login-offline-try-waits",
        message_id: 0x642c_b0e9_e0cd_4a73_9db2_a0c9_6bc4_520a,
        kind: Operational,
        category: Security,
        title: "A try at the TPM was not made: the account waits for its own wrong tries",
        explanation: "A person signed in, and the password the sign-in took, or the \
                      password they had before where theirs was changed elsewhere, was \
                      not tried at the TPM: the account's own line of tries at the TPM \
                      -- every try charged before the TPM sees it, given back where it \
                      opens, never ended by a sign-in -- holds its wrong tries, five \
                      free, then a wait from 30 s doubling to an hour (decision 0270's \
                      figures; D-20261230-0240-6 as amended 2026-12-31); and its share \
                      of the TPM's count holds it while five of its failures stand there \
                      not yet healed -- forgiven only as the TPM's count falls, never by \
                      a clock, a start or a day (decision 0270 as amended \
                      2026-12-31). One person's wrong tries hold that person alone: the \
                      others' tries go on. The TPM was not asked; the person, whose \
                      password the sign-in accepted, is let in with their passwords and \
                      keys shut, and told to sign in again after the wait. The entry \
                      names the account and the seconds until the next try at the \
                      latest -- for the share, while the TPM runs and no other failure \
                      begins its interval again --, and says the share where it holds.",
        remedy: "Nothing, where the person tries again later; many of them are \
                 guesses at the account's password before.",
        finding: None,
    };

    /// The TPM's last start followed no shutdown: it counted one more
    /// failure.
    LOGIN_TPM_START_UNORDERLY = {
        id: "login-tpm-start-unorderly",
        message_id: 0xd2cf_b224_299b_494c_a5a4_23e3_06ea_af03,
        kind: Operational,
        category: Security,
        title: "The TPM's last start followed no shutdown: it may have counted a failure",
        explanation: "A security event. At its start the login daemon read the TPM's \
                      own sign that its last start followed no TPM2_Shutdown \
                      (TPMA_STARTUP_CLEAR's orderly clear): power was cut, or the \
                      machine reset without shutting down. The TPM counts such a start \
                      as one more failure against its dictionary-attack protection \
                      where its recovery time is not nought and an object under it \
                      was used since its last shutdown, and no gate of the \
                      daemon's meters it: cuts alone bring the count to the machine's \
                      gate, where no person's passwords and keys open until the TPM \
                      has healed below it, and to the TPM's lockout. The entry names \
                      the TPM's count, the gate and its lockout; it is said at each \
                      start of the daemon until the machine shuts down.",
        remedy: "Nothing for one cut. Many in a row, by nobody of this machine, are \
                 an attack on its TPM's count: find out who cuts the power.",
        finding: None,
    };
}

/// The field that names the account an entry is about, as `/etc/passwd`
/// names it: every entry of an attempt, a lock-out and a session.
pub const ACCOUNT: FieldName = FieldName::new("ATOMOS_LOGIN_ACCOUNT");

/// The field that gives the failures in a row the throttle holds for the
/// [`ACCOUNT`] after the attempt, as a number: 0 where it holds none.
pub const FAILURES: FieldName = FieldName::new("ATOMOS_LOGIN_FAILURES");

/// The field of [`LOGIN_LOCKED_OUT`] that gives the seconds left until the
/// account's next attempt may begin.
pub const WAIT: FieldName = FieldName::new("ATOMOS_LOGIN_WAIT");

/// The field that names who asked, as a word: `greeter`, `lock-screen`,
/// `root` -- a service of the machine's, through PAM -- or `other`.
pub const CALLER: FieldName = FieldName::new("ATOMOS_LOGIN_CALLER");

/// The field of an attempt that failed that names PAM's verdict, as
/// Linux-PAM's headers name it: `PAM_AUTH_ERR`.
pub const STATUS: FieldName = FieldName::new("ATOMOS_LOGIN_STATUS");

/// The field of [`LOGIN_CONNECTION_NOT_ANSWERED`] that counts the
/// connections not answered since the entry before it, which were not
/// said.
pub const PASSED_OVER: FieldName = FieldName::new("ATOMOS_LOGIN_PASSED_OVER");

/// Every field of the login daemon's entries, each named once: what a
/// reader of the journal asks for by name.
pub const FIELDS: [FieldName; 6] = [ACCOUNT, FAILURES, WAIT, CALLER, STATUS, PASSED_OVER];

/// The unit that says these messages: the login daemon's, named as its
/// program (roadmap M22.16). A security receiver is sent an attempt's
/// outcome -- [`LOGIN_AUTHENTICATED`], [`LOGIN_GUESS_FAILED`],
/// [`LOGIN_REFUSED`], [`LOGIN_FAILED_CLOSED`] -- only where journald says
/// this unit wrote it (decision 0356), so the daemon's carrier gives its
/// unit this name, read from here.
pub const UNIT: &str = "atomos-login.service";

/// The identifier of `message`, one of the daemon's messages, each of which
/// has one: a constant of one without fails the build.
const fn identifier(message: &atomos_catalogue::Entry) -> MessageId {
    match message.message_id {
        Some(identifier) => identifier,
        None => panic!("a login message has an identifier"),
    }
}

/// The `MESSAGE_ID` of [`LOGIN_AUTHENTICATED`]: what a reader of the
/// journal -- the node's security events (decision 0356) -- keys an
/// authentication that succeeded by, read here beside the message so that
/// the daemon stays the one place that says it (C-WARNINGS-2).
pub const LOGIN_AUTHENTICATED_ID: MessageId = identifier(&LOGIN_AUTHENTICATED);

/// The `MESSAGE_ID` of [`LOGIN_GUESS_FAILED`], read as
/// [`LOGIN_AUTHENTICATED_ID`] is.
pub const LOGIN_GUESS_FAILED_ID: MessageId = identifier(&LOGIN_GUESS_FAILED);

/// The `MESSAGE_ID` of [`LOGIN_REFUSED`], read as
/// [`LOGIN_AUTHENTICATED_ID`] is.
pub const LOGIN_REFUSED_ID: MessageId = identifier(&LOGIN_REFUSED);

/// The `MESSAGE_ID` of [`LOGIN_FAILED_CLOSED`], read as
/// [`LOGIN_AUTHENTICATED_ID`] is.
pub const LOGIN_FAILED_CLOSED_ID: MessageId = identifier(&LOGIN_FAILED_CLOSED);

#[cfg(test)]
mod tests {
    use super::FIELDS;

    /// Requirement: every field of the login daemon's entries is its own
    /// (decision 0256 §2), each named once. Oracle: the names written out.
    #[test]
    fn every_field_is_the_login_daemon_s_and_named_once() {
        let fields = FIELDS;
        let mut names: Vec<&str> = fields.iter().map(super::FieldName::word).collect();
        assert!(
            names.iter().all(|name| name.starts_with("ATOMOS_LOGIN_")),
            "{names:?}"
        );
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), fields.len());
    }
}
