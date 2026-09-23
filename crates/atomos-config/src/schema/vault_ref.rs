// SPDX-License-Identifier: Apache-2.0

//! References into the vault.
//!
//! A configuration never holds a secret. It holds the **name** of a vault
//! entry, written `vault:<entry>`, and the value is fetched when the system
//! needs it.
//!
//! This is a type rather than a check, and deliberately so. A check can be
//! forgotten when a new field arrives; a type cannot — a field declared as
//! [`VaultRef`] will not accept a WLAN passphrase typed in by hand, and the
//! error says what to do instead. That is the difference between a rule and a
//! rule that holds.

use std::fmt;

use serde::{Deserialize, Deserializer};

/// The name of a vault entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultRef {
    entry: String,
}

impl VaultRef {
    /// The entry name, without the `vault:` prefix.
    #[must_use]
    pub fn entry(&self) -> &str {
        &self.entry
    }

    /// Parse `vault:<entry>`.
    ///
    /// # Errors
    ///
    /// Returns a message suitable for a parse error when the value is not a
    /// vault reference, or when the entry name is not usable.
    pub fn parse(value: &str) -> Result<Self, String> {
        let Some(entry) = value.strip_prefix("vault:") else {
            return Err(format!(
                "expected a vault reference such as `vault:wifi_passphrase`, found {value:?}. \
                 Secrets are never written in the configuration -- put it in the vault and \
                 name it here"
            ));
        };
        if entry.is_empty() {
            return Err("a vault reference with no entry name".to_owned());
        }
        let usable = entry.len() <= 64
            && entry
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
        if !usable {
            return Err(format!(
                "{entry:?} is not a usable entry name: 1 to 64 characters of a-z, 0-9 and \
                 underscore"
            ));
        }
        Ok(Self {
            entry: entry.to_owned(),
        })
    }
}

impl fmt::Display for VaultRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "vault:{}", self.entry)
    }
}

impl<'de> Deserialize<'de> for VaultRef {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}
