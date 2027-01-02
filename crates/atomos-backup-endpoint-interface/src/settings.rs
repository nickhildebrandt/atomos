// SPDX-License-Identifier: Apache-2.0

//! What the image tells each side of a connection, in the one form of
//! settings (decision 0367), written by the build and read by the program
//! through these types alone: the endpoint's ([`Served`]) -- the machine it
//! is, the datasets it sends of its own, the pool a hub holds its backups
//! in, and every key it admits, with the address and the scope it admits
//! it for -- and a client's ([`Reaching`]) -- the machine it is, and every
//! endpoint it reaches, by its address and the key it answers with.

use std::net::IpAddr;

use atomos_brake::kept::NAME;
use atomos_dns::name::is_name;
use atomos_setting_lines::{Setting, Unwritable, Writer};

use crate::names::{Dataset, is_pool};
use crate::scope::Scope;

/// The length of an Ed25519 public key, raw: what an admitted key is.
pub const ED25519: usize = 32;

/// A key the endpoint admits: whose it is, from where, for what.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Admitted {
    /// The machine whose key it is, which issues the certificate a
    /// connection is made under as its issuer.
    pub name: String,
    /// What it may ask: `own` of a hub's key on a machine the hub pulls,
    /// `returned <machine>` of a machine's own key on its hub.
    pub scope: Scope,
    /// The one address it may connect from.
    pub address: IpAddr,
    /// Its Ed25519 public key, raw.
    pub key: [u8; ED25519],
}

/// The endpoint's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Served {
    /// The machine it answers for: the principal a connection is made for
    /// ([`crate::principal`]).
    pub machine: String,
    /// The machine's own datasets it sends to its hub, none on a hub.
    pub sent: Vec<Dataset>,
    /// The pool a hub holds what it received in, none on a machine.
    pub holding: Option<String>,
    /// Every key it admits.
    pub admitted: Vec<Admitted>,
}

/// An endpoint a client reaches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reached {
    /// The machine it answers for.
    pub name: String,
    /// Its address.
    pub address: IpAddr,
    /// The `SubjectPublicKeyInfo` of the key it answers with, DER-encoded:
    /// what the client takes it by, and by nothing else (decision 0098).
    pub spki: Vec<u8>,
}

/// A client's settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reaching {
    /// The machine it is: the issuer of the certificate a connection is
    /// made under.
    pub machine: String,
    /// Every endpoint it reaches.
    pub reached: Vec<Reached>,
}

/// Why the settings do not read: their form, or a line of it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unsettled {
    /// The form of settings.
    #[error(transparent)]
    Form(#[from] atomos_setting_lines::Error),
    /// A value that is not one of its setting's.
    #[error("line {line}: {name} is {expected}, and {value:?} is not")]
    Value {
        /// The line, from one.
        line: usize,
        /// The setting.
        name: &'static str,
        /// The value.
        value: String,
        /// What a value of it is.
        expected: &'static str,
    },
}

/// `setting`'s value refused as no `expected`.
fn unvalued(setting: &Setting<'_>, name: &'static str, expected: &'static str) -> Unsettled {
    Unsettled::Value {
        line: setting.line,
        name,
        value: setting.value.to_owned(),
        expected,
    }
}

/// A machine's name, by the one grammar of names.
fn machine(setting: &Setting<'_>, name: &'static str) -> Result<String, Unsettled> {
    if is_name(setting.value, NAME) {
        Ok(setting.value.to_owned())
    } else {
        Err(unvalued(setting, name, "a machine's name"))
    }
}

/// Base64 of `length` bytes, written one way.
fn base64_of(text: &str, length: Option<usize>) -> Option<Vec<u8>> {
    atomos_cryptography::base64::decode(text)
        .ok()
        .filter(|bytes| atomos_cryptography::base64::encode(bytes) == text)
        .filter(|bytes| !bytes.is_empty() && length.is_none_or(|length| bytes.len() == length))
}

impl Served {
    /// The endpoint's settings `text` says.
    ///
    /// # Errors
    ///
    /// [`Unsettled`]: a line of the form's that is none, a setting missing,
    /// repeated or unknown, or a value that is not its setting's.
    pub fn read(text: &str) -> Result<Self, Unsettled> {
        let mut lines = atomos_setting_lines::read(text.as_bytes())?;
        let machine = machine(&lines.one("machine")?, "machine")?;
        let sent = lines
            .each("sent")
            .iter()
            .map(|setting| {
                setting
                    .value
                    .parse()
                    .map_err(|_| unvalued(setting, "sent", "a dataset, <pool>/<dataset>"))
            })
            .collect::<Result<_, _>>()?;
        let holding = lines
            .optional("holding")?
            .map(|setting| {
                if is_pool(setting.value) {
                    Ok(setting.value.to_owned())
                } else {
                    Err(unvalued(&setting, "holding", "a pool's name"))
                }
            })
            .transpose()?;
        let mut admitted: Vec<Admitted> = Vec::new();
        for setting in lines.each("admitted") {
            let one = self::admitted(&setting)?;
            // A key is judged by its issuer's name: one name, one key, one
            // scope.
            if admitted.iter().any(|before| before.name == one.name) {
                return Err(unvalued(
                    &setting,
                    "admitted",
                    "a machine no other line admits",
                ));
            }
            admitted.push(one);
        }
        lines.end()?;
        Ok(Self {
            machine,
            sent,
            holding,
            admitted,
        })
    }

    /// Its text, as [`Served::read`] reads it back, under a header that
    /// says what writes it.
    ///
    /// # Errors
    ///
    /// [`Unwritable`] where a value is none the reader takes back.
    pub fn text(&self) -> Result<String, Unwritable> {
        let mut writer = Writer::default();
        writer
            .comment("Written by atomos: what the backup's endpoint answers for (Q-454).")?
            .setting("machine", &self.machine)?;
        for dataset in &self.sent {
            writer.setting("sent", &dataset.to_string())?;
        }
        if let Some(holding) = &self.holding {
            writer.setting("holding", holding)?;
        }
        for admitted in &self.admitted {
            writer.setting(
                "admitted",
                &format!(
                    "{} {} {} {}",
                    admitted.name,
                    admitted.address,
                    atomos_cryptography::base64::encode(&admitted.key),
                    admitted.scope.line()
                ),
            )?;
        }
        Ok(writer.finish())
    }
}

/// An `admitted` line: `<machine> <address> <key> <scope>`, the scope's
/// words last, as the one grammar reads them ([`Scope::read`]).
fn admitted(setting: &Setting<'_>) -> Result<Admitted, Unsettled> {
    let unshaped = || {
        unvalued(
            setting,
            "admitted",
            "a machine, an address, an Ed25519 key in base64 and a scope",
        )
    };
    let mut words = setting.value.splitn(4, ' ');
    let (Some(name), Some(address), Some(key), Some(scope)) =
        (words.next(), words.next(), words.next(), words.next())
    else {
        return Err(unshaped());
    };
    let key = base64_of(key, Some(ED25519))
        .and_then(|key| <[u8; ED25519]>::try_from(key).ok())
        .ok_or_else(unshaped)?;
    Ok(Admitted {
        name: is_name(name, NAME)
            .then(|| name.to_owned())
            .ok_or_else(unshaped)?,
        scope: Scope::read(scope).map_err(|_| unshaped())?,
        address: address.parse().map_err(|_| unshaped())?,
        key,
    })
}

impl Reaching {
    /// A client's settings `text` says.
    ///
    /// # Errors
    ///
    /// [`Unsettled`], as [`Served::read`].
    pub fn read(text: &str) -> Result<Self, Unsettled> {
        let mut lines = atomos_setting_lines::read(text.as_bytes())?;
        let machine = machine(&lines.one("machine")?, "machine")?;
        let reached = lines
            .each("reached")
            .iter()
            .map(|setting| {
                let unshaped = || {
                    unvalued(
                        setting,
                        "reached",
                        "a machine, an address and a public key's DER in base64",
                    )
                };
                let [name, address, key] = setting.value.split(' ').collect::<Vec<_>>()[..] else {
                    return Err(unshaped());
                };
                Ok(Reached {
                    name: is_name(name, NAME)
                        .then(|| name.to_owned())
                        .ok_or_else(unshaped)?,
                    address: address.parse().map_err(|_| unshaped())?,
                    spki: base64_of(key, None).ok_or_else(unshaped)?,
                })
            })
            .collect::<Result<_, _>>()?;
        lines.end()?;
        Ok(Self { machine, reached })
    }

    /// Its text, as [`Reaching::read`] reads it back, under a header that
    /// says what writes it.
    ///
    /// # Errors
    ///
    /// [`Unwritable`] where a value is none the reader takes back.
    pub fn text(&self) -> Result<String, Unwritable> {
        let mut writer = Writer::default();
        writer
            .comment("Written by atomos: the backup's endpoints this machine reaches (Q-454).")?
            .setting("machine", &self.machine)?;
        for reached in &self.reached {
            writer.setting(
                "reached",
                &format!(
                    "{} {} {}",
                    reached.name,
                    reached.address,
                    atomos_cryptography::base64::encode(&reached.spki)
                ),
            )?;
        }
        Ok(writer.finish())
    }

    /// The endpoint of `machine`, where it reaches one.
    #[must_use]
    pub fn of(&self, machine: &str) -> Option<&Reached> {
        self.reached.iter().find(|reached| reached.name == machine)
    }
}

impl Served {
    /// The key of `issuer` it admits, where it admits one.
    #[must_use]
    pub fn admitting(&self, issuer: &str) -> Option<&Admitted> {
        self.admitted
            .iter()
            .find(|admitted| admitted.name == issuer)
    }
}
