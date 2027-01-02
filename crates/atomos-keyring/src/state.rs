// SPDX-License-Identifier: Apache-2.0

//! Whether the vault opened at this start, and the machine without it
//! (Q-499, roadmap M7.34): the owner's rule that failure is local -- a vault
//! or a TPM that does not open never takes the whole machine down.
//!
//! Where the vault did not open, for its [`Cause`], the keyring stays up and
//! answers every question with a typed "not opened" -- NetworkManager's
//! agent and a hand-over to keep -- and makes no socket that gives a secret
//! ([`crate::give::SOCKET`]), so that systemd gives a credential a unit
//! starts without its default. That socket is there exactly while the
//! vault is open: what cannot start without a secret requires
//! `atomos-vault-opened.service` and is conditioned on the socket -- such a
//! unit does not start, and everything else runs.
//!
//! The gate's one step, `atomos-keyring opened`, ends well where the socket
//! is there; where the machine's measured state is not the one the TPM's
//! seal was made for -- the one cause that is the machine's, never the
//! version's --, with the status declared to systemd as its success
//! ([`MEASURED_STATE_CHANGED`]); and fails for every other cause ([`gate`]):
//! a failed unit at the start of a version on trial makes it fall back to
//! the one before, which may well open the vault, where this machine is
//! reachable only at its console while the vault is shut (the
//! coordinator's ruling of 2026-12-24).
//!
//! The cause is said at the critical priority, on the console and in the
//! journal, at every start until the vault opens ([`alarm`]) -- with the way
//! back its cause has ([`Cause::way_back`]) -- as the catalogue's message
//! `keyring-vault-not-opened`, which names the operational finding
//! `vault-not-opened` (decisions 0154 and 0256). The early key's unit
//! (Q-399) says its own the same way, as `keyring-early-key-not-opened`.

use std::os::unix::fs::FileTypeExt as _;
use std::path::Path;

/// Where the keyring leaves an empty file where the machine's measured
/// state keeps the vault shut, for the gate to read:
/// `atomos_config::schema::vault::MEASURED`.
pub const MEASURED: &str = "/run/atomos-keyring/measured-state-changed";

/// What the gate and the early unit end with where the machine's measured
/// state keeps the vault shut, which their units declare their success:
/// `atomos_config::schema::vault::MEASURED_STATE_CHANGED`, 69,
/// `EX_UNAVAILABLE` of `sysexits.h`.
pub const MEASURED_STATE_CHANGED: u8 = 69;

/// The way back where the TPM opened nothing (Q-484): nothing else is asked
/// for on the machine.
const BY_SETUP: &str = "a vault its TPM opens is never asked for on the machine (Q-484): \
                        recover it through atomos Setup, `atomos machine recover-vault` (M8.24)";

/// The way back where the passphrase was missing or wrong: the right one,
/// at the next start, as the machine's way takes it.
const BY_PASSPHRASE: &str = "start the machine again with the vault's passphrase -- typed where \
                             it is asked, or handed in by the hypervisor as the credential \
                             atomos.vault -- or recover it through atomos Setup, `atomos machine \
                             recover-vault` (M8.24)";

/// The way back where what keeps the vault is damaged.
const BY_RECOVERY: &str = "the image or the pool is damaged: recover the vault through atomos \
                           Setup, `atomos machine recover-vault` (M8.24)";

/// The way back where the device's own key does not open from its key
/// wrap with the right passphrase (D-20261224-0120): its installation is
/// not whole, which no passphrase mends.
const BY_RECOVERING_THE_KEY: &str = "the device's own key is not whole on its ESP: install the \
                                     machine again with atomos Setup, or recover its key from the \
                                     escrow beside it, `atomos machine recover-vault` (M8.24)";

/// The way back where the version's vault is sealed under another master
/// key than the device was installed with (D-20261224-0120): the version
/// before opens it, and this one only on a device installed again.
const BY_INSTALLING: &str = "the version before opens the vault, and a version on trial falls back \
                             to it; this version's vault reaches the device by installing it again \
                             with atomos Setup, until a new master key is wrapped to each device \
                             (D-20261224-0123)";

/// The way back where the image's passphrase opens none of the device's
/// key wraps (D-20261224-0120): a vault made anew since the device was
/// installed and key wraps that were changed look alike, and each has its
/// own way back.
const BY_EITHER: &str = "either the vault was made anew since the device was installed -- the \
                         version before opens it, and a version on trial falls back to it; this \
                         version's vault reaches the device by installing it again with atomos \
                         Setup (D-20261224-0123) -- or the key wraps on its ESPs were changed -- \
                         install the machine again with atomos Setup, or recover its key from the \
                         escrow beside it, `atomos machine recover-vault` (M8.24)";

/// What the vault's gate finds of the vault at this start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// The keyring holds it open: its socket that gives secrets is there.
    Open,
    /// It is shut because the machine's measured state changed: the
    /// keyring left [`MEASURED`].
    MeasuredStateChanged,
    /// It is shut for any other cause.
    Shut,
}

/// What the vault's gate finds: open where the keyring's socket that gives
/// secrets, `give`, is there -- made once the vault opened, and never where
/// it did not; in its runtime directory, which goes with the keyring --,
/// shut by the machine's measured state where `measured` is there, and
/// shut otherwise.
#[must_use]
pub fn gate(give: &Path, measured: &Path) -> Gate {
    if std::fs::symlink_metadata(give).is_ok_and(|found| found.file_type().is_socket()) {
        Gate::Open
    } else if std::fs::symlink_metadata(measured).is_ok_and(|found| found.file_type().is_file()) {
        Gate::MeasuredStateChanged
    } else {
        Gate::Shut
    }
}

atomos_error::error! {
    /// Why the vault, or the early key, did not open at this start.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Cause {
        /// The TPM's seal was made for this image under another PCR 7: the
        /// machine's measured Secure Boot state changed since it was sealed --
        /// what the TPM said, each seal with why.
        #[error(
            "this machine's Secure Boot state is not the one the vault was sealed in -- a firmware \
             update, a certificate enrolled in db or dbx, Secure Boot turned off -- and the TPM \
             opens its seal in that state alone: {0}"
        )]
        MeasuredStateChanged(String),
        /// The TPM's way opened no unlock key for any other cause: no seal that
        /// reads, the image's PCR key or signature unfit, a TPM that does not
        /// answer, a seal refused as not this moment's, a secret that is no
        /// unlock key -- said as it stands.
        #[error("the TPM opened no unlock key of the vault: {0}")]
        Unsealed(String),
        /// The passphrase is the image's, and no key wrap the device keeps
        /// opens with it to a key its master wrap opens with
        /// (D-20261224-0120): the device's installation was cut short, or its
        /// files were changed -- said as it stands.
        #[error(
            "the passphrase is this image's, and the device's own key it reaches on the ESP does \
             not open: {0}"
        )]
        Unwrapped(String),
        /// The hypervisor handed over no passphrase (Q-123).
        #[error("the hypervisor handed over no passphrase as the credential atomos.vault")]
        NoCredential,
        /// A passphrase was there, and it does not open it.
        #[error("the passphrase it was given does not open it")]
        PassphraseRefused,
        /// Nobody could be asked, or asking was given up.
        #[error("its passphrase could not be asked for, or asking was given up")]
        NotAsked,
        /// What the image or the pool carries cannot be read, or is damaged:
        /// what was found.
        #[error("what it is kept as cannot be read, or is damaged: {0}")]
        Unreadable(String),
        /// The vault this version carries is sealed under another master key
        /// than the one this device was installed with (D-20261224-0120).
        #[error(
            "the vault this version carries is sealed under another master key than the one this \
             device keeps"
        )]
        AnotherMaster,
        /// The image's passphrase, and none of the device's key wraps opens
        /// with it: a vault made anew, or key wraps changed, which look alike
        /// (D-20261224-0120).
        #[error(
            "the passphrase is this image's, and none of the key wraps on this device's ESPs opens \
             with it: the vault was made anew since the device was installed, or the key wraps were \
             changed"
        )]
        KeyWrapsUnopened,
    }
}

impl Cause {
    /// Whether it is the one cause that is the machine's and never the
    /// version's: its measured state changed. The units that stand for the
    /// vault end with [`MEASURED_STATE_CHANGED`] then, and fail for any
    /// other.
    #[must_use]
    pub fn is_measured_state_changed(&self) -> bool {
        matches!(self, Self::MeasuredStateChanged(_))
    }

    /// The way back from it: atomos Setup where the TPM opened nothing or
    /// what keeps the vault is damaged, the right passphrase where it was
    /// missing or wrong.
    #[must_use]
    pub fn way_back(&self) -> &'static str {
        match self {
            Self::MeasuredStateChanged(_) | Self::Unsealed(_) => BY_SETUP,
            Self::NoCredential | Self::PassphraseRefused | Self::NotAsked => BY_PASSPHRASE,
            Self::Unreadable(_) => BY_RECOVERY,
            Self::Unwrapped(_) => BY_RECOVERING_THE_KEY,
            Self::AnotherMaster => BY_INSTALLING,
            Self::KeyWrapsUnopened => BY_EITHER,
        }
    }
}

/// What did not open.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Held {
    /// The vault the image carries (Q-115).
    Vault,
    /// The early key of the first pool's encrypted datasets (Q-399).
    EarlyKey,
}

/// The alarm for `held` that did not open by `cause`, as the keyring says it
/// at the critical priority at every start: the cause, what the machine does
/// without it, and the way back -- the message it is said as names the
/// finding.
#[must_use]
pub fn alarm(held: Held, cause: &Cause) -> String {
    let (what, without) = match held {
        Held::Vault => (
            "the vault",
            "the machine runs without its secrets: the LAN, DHCP, DNS, routing and the firewall \
             serve, and nothing that needs a secret of the vault starts -- WireGuard, a \
             credentialed PPPoE, an encrypted pool's datasets; the clock is kept, and served to \
             the networks as plain NTP alone: its NTS key exchange is closed, so the time it \
             serves them is not authenticated",
        ),
        Held::EarlyKey => (
            "the early key",
            "the device vault's and the journal's datasets stay shut: the device vault is kept \
             in memory and the journal in /run until it opens, so this is on the console and in \
             the journal of this start alone",
        ),
    };
    format!(
        "{what} did not open at this start: {cause}. {without}; {}",
        cause.way_back()
    )
}

#[cfg(test)]
mod tests {
    use super::{
        BY_EITHER, BY_INSTALLING, BY_PASSPHRASE, BY_RECOVERING_THE_KEY, BY_RECOVERY, BY_SETUP,
        Cause, Gate, Held, alarm, gate,
    };

    /// Verifies: Q-499. Technique: known answer. Oracle: the catalogue's
    /// entry, read by its constant. A vault or an early key that did not
    /// open is said as the catalogue's operational finding (decisions 0154
    /// and 0256).
    #[test]
    fn what_did_not_open_is_said_as_the_catalogue_s_finding() {
        use atomos_journal::message::keyring::{
            KEYRING_EARLY_KEY_NOT_OPENED, KEYRING_VAULT_NOT_OPENED,
        };
        let finding = Some(atomos_config::warnings::VAULT_NOT_OPENED.id);
        for message in [&KEYRING_VAULT_NOT_OPENED, &KEYRING_EARLY_KEY_NOT_OPENED] {
            assert_eq!(message.logged().and_then(|logged| logged.finding), finding);
        }
    }

    /// Requirement: Q-499, M7.34 and the coordinator's ruling of
    /// 2026-12-24 -- the vault counts as open exactly where the keyring
    /// made its socket that gives secrets; as shut by the machine's
    /// measured state exactly where the keyring left its mark of it and
    /// the socket is not there; and as shut otherwise. Technique: decision
    /// table over what is at each path (a socket, a plain file, a
    /// directory, nothing). Oracle: the keyring makes that socket only once
    /// the vault opened, and the mark only for that one cause.
    #[test]
    fn the_gate_finds_the_vault_open_by_its_socket_and_shut_by_the_machine_by_its_mark_alone() {
        let at = atomos_testkit::shallow::directory("keyring-state").expect("a directory");
        let (give, measured) = (at.path().join("give"), at.path().join("measured"));
        assert_eq!(gate(&give, &measured), Gate::Shut);
        // A file, or a directory, in the socket's place opens nothing.
        std::fs::write(&give, b"").expect("a file");
        assert_eq!(gate(&give, &measured), Gate::Shut);
        std::fs::remove_file(&give).expect("taken away");
        // A directory in the mark's place is no mark.
        std::fs::create_dir(&measured).expect("a directory");
        assert_eq!(gate(&give, &measured), Gate::Shut);
        std::fs::remove_dir(&measured).expect("taken away");
        std::fs::write(&measured, b"").expect("the mark");
        assert_eq!(gate(&give, &measured), Gate::MeasuredStateChanged);
        // The socket is the vault open, whatever else is there.
        let _bound = std::os::unix::net::UnixListener::bind(&give).expect("bound");
        assert_eq!(gate(&give, &measured), Gate::Open);
    }

    /// Requirement: the coordinator's ruling of 2026-12-24 -- one cause
    /// alone ends the vault's units without failing: the machine's measured
    /// state changed; every other is a failure. Technique: equivalence
    /// partitioning over every cause. Oracle: the ruling's list.
    #[test]
    fn the_measured_state_alone_is_the_machine_s_cause() {
        assert!(Cause::MeasuredStateChanged("PCR 7".to_owned()).is_measured_state_changed());
        for cause in [
            Cause::Unsealed("no ESP keeps a seal".to_owned()),
            Cause::NoCredential,
            Cause::PassphraseRefused,
            Cause::NotAsked,
            Cause::Unreadable("damaged".to_owned()),
            Cause::Unwrapped("no key wrap".to_owned()),
        ] {
            assert!(!cause.is_measured_state_changed(), "{cause}");
        }
        assert_eq!(super::MEASURED, atomos_config::schema::vault::MEASURED);
        assert_eq!(
            super::MEASURED_STATE_CHANGED,
            atomos_config::schema::vault::MEASURED_STATE_CHANGED
        );
    }

    /// Requirement: Q-499 -- a loud alarm with the cause and the way back
    /// at every start, as the finding `vault-not-opened` (decision 0154);
    /// atomos Setup where nothing on the machine can open it (Q-484), the
    /// right passphrase where it was missing or wrong, the version before
    /// where this one's vault is sealed under another master key than the
    /// device keeps (D-20261224-0120), a device whose own key does not
    /// open from its key wrap is installed again or its key recovered, and
    /// where the image's passphrase opens none of the key wraps both causes
    /// with both ways back -- never the version before alone, which is no
    /// way back from a changed wrap (the review of 2026-12-28, finding 2).
    /// Technique: decision
    /// table over what did not open and every cause. Oracle: the finding's
    /// identifier, the cause's own words and its way back in each line.
    #[test]
    fn each_alarm_names_the_finding_its_cause_and_its_way_back() {
        let causes = [
            (
                Cause::MeasuredStateChanged("PCR 7 was 07.. and is 09..".to_owned()),
                BY_SETUP,
            ),
            (
                Cause::Unsealed("no ESP keeps a seal of the vault that reads".to_owned()),
                BY_SETUP,
            ),
            (Cause::NoCredential, BY_PASSPHRASE),
            (Cause::PassphraseRefused, BY_PASSPHRASE),
            (Cause::NotAsked, BY_PASSPHRASE),
            (
                Cause::Unreadable("the vault at /usr/lib/atomos/vault cannot be read".to_owned()),
                BY_RECOVERY,
            ),
            (Cause::AnotherMaster, BY_INSTALLING),
            (Cause::KeyWrapsUnopened, BY_EITHER),
            (
                Cause::Unwrapped("no key wrap of the boot set opens".to_owned()),
                BY_RECOVERING_THE_KEY,
            ),
        ];
        for held in [Held::Vault, Held::EarlyKey] {
            for (cause, way_back) in &causes {
                let said = alarm(held, cause);
                assert!(said.contains(" did not open at this start: "), "{said}");
                assert!(said.contains(&cause.to_string()), "{said}");
                assert!(said.ends_with(way_back), "{said}");
            }
            let both = alarm(held, &Cause::KeyWrapsUnopened);
            for part in [
                "the vault was made anew since the device was installed",
                "the version before opens it",
                "the key wraps on its ESPs were changed",
                "recover its key from the escrow",
            ] {
                assert!(both.contains(part), "{part:?}: {both}");
            }
        }
        assert!(alarm(Held::Vault, &Cause::NoCredential).contains("the LAN, DHCP, DNS"));
        assert!(
            alarm(Held::Vault, &Cause::NoCredential)
                .contains("its NTS key exchange is closed, so the time it serves them is not")
        );
        assert!(alarm(Held::EarlyKey, &Cause::NotAsked).contains("journal in /run"));
        for cause in [
            Cause::MeasuredStateChanged("why".to_owned()),
            Cause::Unsealed("why".to_owned()),
            Cause::Unwrapped("why".to_owned()),
        ] {
            assert!(cause.to_string().ends_with(": why"), "{cause}");
        }
    }
}
