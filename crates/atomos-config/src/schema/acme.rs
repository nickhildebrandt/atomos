// SPDX-License-Identifier: Apache-2.0

//! Who the certificates every browser trusts are asked for by (Q-247): the
//! address Let's Encrypt and `ZeroSSL` are told, for the account a machine
//! asks them with.
//!
//! ```yaml
//! acme:
//!   email: ops@office.example.com
//! ```
//!
//! Needed where a site's certificate is `public`, and nowhere else: `ZeroSSL`,
//! asked where Let's Encrypt does not issue, makes no account without one,
//! and Caddy makes that account itself from it.

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use crate::error::ConfigError;

/// The block itself.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acme {
    /// The address the certificates' issuers are told.
    pub email: Spanned<String>,
}

/// Check the block on its own terms: an address an issuer takes, a name and
/// a domain of two labels at least, and nothing a file or a command line
/// could read as two.
///
/// # Errors
///
/// [`ConfigError::Invalid`] for one that is none.
pub(super) fn validate(path: &str, block: &Spanned<Acme>) -> Result<(), ConfigError> {
    let email = &block.value.email;
    let usable = email.value.split_once('@').is_some_and(|(name, domain)| {
        !name.is_empty()
            && name.len() <= 64
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".!#$%&'*+/=?^_`{|}~-".contains(&byte))
            && super::validate_domain("", &spanned(domain, email)).is_ok()
    });
    if usable {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(email),
        field: "acme.email".to_owned(),
        problem: "not an address an issuer can be told".to_owned(),
        expected: "a name and a domain, such as ops@office.example.com".to_owned(),
        found: format!("{:?}", email.value),
        remedy: "the address Let's Encrypt and ZeroSSL are told for the account the machine asks \
                 them with: one that is read"
            .to_owned(),
    }
    .at())
}

/// `value` where `at` is written, for the domain's own check.
fn spanned(value: &str, at: &Spanned<String>) -> Spanned<String> {
    Spanned {
        value: value.to_owned(),
        referenced: at.referenced,
        defined: at.defined,
    }
}
