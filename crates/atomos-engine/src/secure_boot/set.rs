// SPDX-License-Identifier: Apache-2.0

//! A project's Secure Boot key set (crypto-policy section 3.6, roadmap
//! M4.26): the platform key (PK), the key exchange key (KEK) and the db key,
//! three keys apart, each with a certificate of its own, all of one size --
//! the set's, [`Set`]. A machine is enrolled with one set and every image of
//! it is signed by that set's db key alone: one Authenticode signature per
//! PE, never two sizes in one (an Insyde firmware reads the first signature
//! alone, so a UKI carrying two would boot by luck).
//!
//! What is decided here:
//!
//! - **The size is the set's, never a parameter of a key.** [`made`] takes a
//!   [`Set`] and makes its three keys of the set's size by their kinds of
//!   the register ([`KeyKind::SecureBootPlatform`],
//!   [`KeyKind::SecureBootKeyExchange`], [`KeyKind::SecureBootDb`]); no
//!   other size can be asked for. `rsa-4096` is the default and the
//!   strongest; `rsa-3072` and `rsa-2048` are made only for a machine whose
//!   enrolment record names them (D-20261225-0925 allows RSA-2048 for Secure
//!   Boot alone).
//! - **Three certificates, by the Secure Boot signer's profile** (decision
//!   0346): each self-signed, a leaf, valid from now with no expiry --
//!   RFC 5280's latest time, as firmware compares no time with them -- its
//!   subject naming the project, the set and the role: `atomos office
//!   rsa-4096 PK`.
//! - **Where each half goes is said by the type.** The certificates are
//!   public ([`Certificates`]); the db key goes where the build signs
//!   (Q-489 as amended by R-23); PK's and KEK's private halves sign nothing
//!   but variable updates and are handed over as [`Vaulted`], whose one
//!   way out is the vault's `signing/` compartment.

use atomos_cryptography::certificate::{Certificate, Issuer};
use atomos_cryptography::key::PrivateKey;
use atomos_cryptography::policy::SecureBootSet as Set;
use atomos_cryptography::policy::keys::KeyKind;
use atomos_secret::SecretString;
use atomos_vault::compartment::{Body, Compartment, Signing};
use atomos_vault::project::Vault;

use super::{Error, NEVER};

/// A member of a set: what it is to the firmware.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Role {
    /// The platform key, PK: signs updates of KEK.
    Platform,
    /// The key exchange key, KEK: signs updates of db and dbx.
    KeyExchange,
    /// The db key: signs what the firmware starts.
    Db,
}

impl Role {
    /// The three, in the firmware's order.
    pub const ALL: [Self; 3] = [Self::Platform, Self::KeyExchange, Self::Db];

    /// Its name in UEFI's words: `PK`, `KEK`, `db`.
    #[must_use]
    pub const fn variable(self) -> &'static str {
        match self {
            Self::Platform => "PK",
            Self::KeyExchange => "KEK",
            Self::Db => "db",
        }
    }

    /// Its kind of the register.
    #[must_use]
    pub const fn kind(self) -> KeyKind {
        match self {
            Self::Platform => KeyKind::SecureBootPlatform,
            Self::KeyExchange => KeyKind::SecureBootKeyExchange,
            Self::Db => KeyKind::SecureBootDb,
        }
    }
}

/// A set's three certificates, in PEM: public, kept in the keys directory
/// and enrolled by the firmware.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Certificates {
    /// PK's.
    pub platform: String,
    /// KEK's.
    pub key_exchange: String,
    /// db's.
    pub db: String,
}

impl Certificates {
    /// The certificate of `role`.
    #[must_use]
    pub fn of(&self, role: Role) -> &str {
        match role {
            Role::Platform => &self.platform,
            Role::KeyExchange => &self.key_exchange,
            Role::Db => &self.db,
        }
    }
}

/// PK's and KEK's private halves, as PKCS #8 in PEM: for the project's
/// vault alone (crypto-policy section 3.6: "PK and KEK sign nothing but
/// variable updates, so they are kept in the project's vault, not in the
/// keys directory every build reads"). Neither is shown, and the only way
/// to them is [`Vaulted::into_compartment`], which keeps each in the
/// project's vault, in the set's `signing/` compartment of its role.
pub struct Vaulted {
    set: Set,
    platform: SecretString,
    key_exchange: SecretString,
}

impl std::fmt::Debug for Vaulted {
    /// Without the keys.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Vaulted")
            .field("set", &self.set)
            .finish_non_exhaustive()
    }
}

impl Vaulted {
    /// The set the halves are of.
    #[must_use]
    pub const fn set(&self) -> Set {
        self.set
    }

    /// The compartments its halves are kept in: PK's, then KEK's --
    /// `signing/secure_boot_rsa_4096_pk` and `signing/secure_boot_rsa_4096_kek`
    /// for the `rsa-4096` set.
    #[must_use]
    pub const fn compartments(&self) -> [Compartment; 2] {
        [
            Compartment::signing(Signing::SecureBootPlatform(self.set)),
            Compartment::signing(Signing::SecureBootKeyExchange(self.set)),
        ]
    }

    /// Each half kept in `vault`, the project's, under [`Signing::ENTRY`]
    /// of its compartment ([`Vaulted::compartments`]): PK's, then KEK's.
    /// Nothing is kept where either compartment is there already -- a set
    /// is made once and never made over (decision 0063). The vault is
    /// changed in memory; writing it is the caller's.
    ///
    /// # Errors
    ///
    /// [`Error::KeptAlready`] naming the compartment there already, the
    /// vault unchanged; [`Error::Unkept`] where the vault could not seal a
    /// half.
    pub fn into_compartment(self, vault: &mut Vault) -> Result<[Compartment; 2], Error> {
        let compartments = self.compartments();
        if let Some(kept) = compartments
            .iter()
            .find(|compartment| vault.compartments().any(|kept| kept == *compartment))
        {
            return Err(Error::KeptAlready(kept.clone()));
        }
        for (compartment, key) in compartments
            .iter()
            .zip([&self.platform, &self.key_exchange])
        {
            let mut body = Body::default();
            body.put(Signing::ENTRY, key.expose_secret().as_bytes())?;
            vault.keep(compartment, &body)?;
        }
        Ok(compartments)
    }
}

/// A set, made: its certificates, its db key and its vaulted halves.
#[derive(Debug)]
pub struct Made {
    /// The set's size.
    pub set: Set,
    /// The three certificates.
    pub certificates: Certificates,
    /// The db key, PKCS #8 in PEM: where the build signs.
    pub db: SecretString,
    /// PK's and KEK's private halves: the vault's.
    pub vaulted: Vaulted,
}

/// The set `set` of the project `project`, made (crypto-policy section 3.6):
/// three keys of the set's size, each by its kind, and their certificates.
///
/// # Errors
///
/// [`Error::Unmade`] where OpenSSL could not make a key, and
/// [`Error::Uncertified`] where a certificate could not be made by its
/// profile.
pub fn made(project: &str, set: Set) -> Result<Made, Error> {
    let member = |role: Role| -> Result<(SecretString, String), Error> {
        let (key, certificate) = member(
            &name(project, set, role),
            PrivateKey::made_for_secure_boot(role.kind(), set)?,
            |_| NEVER,
        )?;
        Ok((key.pem()?, certificate.pem()?))
    };
    let (platform, platform_certificate) = member(Role::Platform)?;
    let (key_exchange, key_exchange_certificate) = member(Role::KeyExchange)?;
    let (db, db_certificate) = member(Role::Db)?;
    Ok(Made {
        set,
        certificates: Certificates {
            platform: platform_certificate,
            key_exchange: key_exchange_certificate,
            db: db_certificate,
        },
        db,
        vaulted: Vaulted {
            set,
            platform,
            key_exchange,
        },
    })
}

/// The subject's common name of the member `role` of the set `set` of the
/// project `project`: `atomos office rsa-4096 PK`.
#[must_use]
pub fn name(project: &str, set: Set, role: Role) -> String {
    format!("atomos {project} {} {}", set.word(), role.variable())
}

/// `key`, a Secure Boot key of a set's size -- a set's member, or a test
/// run's own -- and its self-signed certificate by the Secure Boot signer's
/// profile, `common_name` its
/// subject, valid from now until what `until` makes of now, its serial drawn
/// at random.
pub(super) fn member(
    common_name: &str,
    key: PrivateKey,
    until: impl FnOnce(i64) -> i64,
) -> Result<(PrivateKey, Certificate), Error> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        });
    let certificate = atomos_pki::profile::issue(
        &atomos_pki::profile::Profile::SecureBootSigner { name: common_name },
        &key.public()?,
        Issuer::Itself(&key),
        now,
        until(now),
    )?;
    Ok((key, certificate))
}
