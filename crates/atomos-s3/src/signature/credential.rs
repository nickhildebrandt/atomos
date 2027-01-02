// SPDX-License-Identifier: Apache-2.0

//! Follows `s3s-sigv4`: `crates/s3s-sigv4/src/authorization.rs`; each part of
//! the credential read to what it is.
//!
//! A credential as `SigV4` names it: the access key and the scope its
//! signature is made for, `<access key>/<YYYYMMDD>/<region>/<service>/aws4_request`.
//!
//! s3s-sigv4's `CredentialV4`, rewritten as [`Credential`]: its grammar
//! takes any text between the slashes, its date any eight characters;
//! here each part is read to what it is -- the access key a bounded token,
//! the day a date of the calendar, the region and the service lower-case
//! names -- so that nothing a client writes there reaches a string to sign
//! unread.

use std::fmt;

/// The scope's last part, which every `SigV4` scope ends with.
pub(super) const TERMINATOR: &str = "aws4_request";

/// The longest access key read: IAM's bound on an access key's ID.
pub const LONGEST_ACCESS_KEY: usize = 128;

/// The longest region or service name read: no region AWS names is longer
/// than 32 bytes.
pub(super) const LONGEST_NAME: usize = 32;

/// The scope a signature is made for: its day, region and service.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Scope {
    /// `YYYYMMDD`.
    day: String,
    /// The region: `us-east-1`.
    region: String,
    /// The service: `s3`.
    service: String,
}

/// A credential: whose key, and for what scope.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Credential {
    /// The access key's ID.
    access_key: String,
    /// The scope.
    scope: Scope,
}

/// What of a credential is not written as `SigV4` writes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// Not five parts apart by `/`.
    #[error("a credential is <access key>/<YYYYMMDD>/<region>/<service>/aws4_request")]
    Parts,
    /// The access key is empty, longer than 128 bytes, or holds a byte
    /// that is no letter, digit, `-` or `_`.
    #[error("an access key is 1 to 128 letters, digits, '-' and '_'")]
    AccessKey,
    /// The day is no `YYYYMMDD` of the calendar.
    #[error("a credential's day is YYYYMMDD, a date of the calendar")]
    Day,
    /// The region or the service is empty, longer than 32 bytes, or holds
    /// a byte that is no lower-case letter, digit or `-`.
    #[error("a credential's region and service are 1 to 32 lower-case letters, digits and '-'")]
    Name,
    /// The last part is not `aws4_request`.
    #[error("a credential's scope ends in aws4_request")]
    Terminator,
}

impl Scope {
    /// The scope of `day`, `region` and `service`, each as
    /// [`Credential::read`] reads it.
    ///
    /// # Errors
    ///
    /// [`Malformed`], for a part that is not.
    pub fn new(day: &str, region: &str, service: &str) -> Result<Self, Malformed> {
        read_day(day)?;
        read_name(region)?;
        read_name(service)?;
        Ok(Self {
            day: day.to_owned(),
            region: region.to_owned(),
            service: service.to_owned(),
        })
    }

    /// The day, `YYYYMMDD`.
    #[must_use]
    pub fn day(&self) -> &str {
        &self.day
    }

    /// The region.
    #[must_use]
    pub fn region(&self) -> &str {
        &self.region
    }

    /// The service.
    #[must_use]
    pub fn service(&self) -> &str {
        &self.service
    }
}

impl fmt::Display for Scope {
    /// `<YYYYMMDD>/<region>/<service>/aws4_request`, the scope as a string
    /// to sign holds it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{}/{}/{}/{TERMINATOR}",
            self.day, self.region, self.service
        )
    }
}

impl Credential {
    /// The credential `text` writes.
    ///
    /// # Errors
    ///
    /// [`Malformed`], saying which part is not as `SigV4` writes it.
    pub fn read(text: &str) -> Result<Self, Malformed> {
        let mut parts = text.split('/');
        let (Some(access_key), Some(day), Some(region), Some(service), Some(terminator), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) else {
            return Err(Malformed::Parts);
        };
        read_access_key(access_key)?;
        let scope = Scope::new(day, region, service)?;
        if terminator != TERMINATOR {
            return Err(Malformed::Terminator);
        }
        Ok(Self {
            access_key: access_key.to_owned(),
            scope,
        })
    }

    /// The access key's ID.
    #[must_use]
    pub fn access_key(&self) -> &str {
        &self.access_key
    }

    /// The scope.
    #[must_use]
    pub fn scope(&self) -> &Scope {
        &self.scope
    }
}

impl fmt::Display for Credential {
    /// As [`Credential::read`] reads it.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}/{}", self.access_key, self.scope)
    }
}

/// `access_key`, if it is an access key's ID: 1 to
/// [`LONGEST_ACCESS_KEY`] letters, digits, `-` and `_`.
pub(super) fn read_access_key(access_key: &str) -> Result<(), Malformed> {
    if access_key.is_empty()
        || access_key.len() > LONGEST_ACCESS_KEY
        || !access_key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(Malformed::AccessKey);
    }
    Ok(())
}

/// `day`, if it is `YYYYMMDD` of the calendar.
fn read_day(day: &str) -> Result<(), Malformed> {
    let mut whole = [0_u8; 16];
    let bytes = day.as_bytes();
    if bytes.len() != 8 {
        return Err(Malformed::Day);
    }
    whole[..8].copy_from_slice(bytes);
    whole[8..].copy_from_slice(b"T000000Z");
    super::AmzDate::read(&whole)
        .map(|_| ())
        .map_err(|_| Malformed::Day)
}

/// `name`, if it is a region's or a service's.
fn read_name(name: &str) -> Result<(), Malformed> {
    if name.is_empty()
        || name.len() > LONGEST_NAME
        || !name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(Malformed::Name);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Credential, Malformed, Scope};

    #[test]
    fn aws_s_example_credential_is_read_into_its_parts() {
        // Oracle: the S3 API reference's header-signing example.
        let credential =
            Credential::read("AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request")
                .expect("read");
        assert_eq!(credential.access_key(), "AKIAIOSFODNN7EXAMPLE");
        assert_eq!(credential.scope().day(), "20130524");
        assert_eq!(credential.scope().region(), "us-east-1");
        assert_eq!(credential.scope().service(), "s3");
        assert_eq!(
            credential.scope().to_string(),
            "20130524/us-east-1/s3/aws4_request"
        );
        assert_eq!(
            credential.to_string(),
            "AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request"
        );
    }

    #[test]
    fn each_part_that_is_not_sigv4_s_is_named() {
        // Partition: one malformed part at a time. Oracle: SigV4's
        // credential grammar.
        for (text, refusal) in [
            ("AKID/20130524/us-east-1/s3", Malformed::Parts),
            (
                "AKID/20130524/us-east-1/s3/aws4_request/x",
                Malformed::Parts,
            ),
            ("/20130524/us-east-1/s3/aws4_request", Malformed::AccessKey),
            (
                "AK ID/20130524/us-east-1/s3/aws4_request",
                Malformed::AccessKey,
            ),
            (
                &format!("{}/20130524/us-east-1/s3/aws4_request", "A".repeat(129)),
                Malformed::AccessKey,
            ),
            ("AKID/2013052/us-east-1/s3/aws4_request", Malformed::Day),
            ("AKID/20130231/us-east-1/s3/aws4_request", Malformed::Day),
            ("AKID/20130524//s3/aws4_request", Malformed::Name),
            ("AKID/20130524/US-EAST-1/s3/aws4_request", Malformed::Name),
            (
                &format!("AKID/20130524/{}/s3/aws4_request", "a".repeat(33)),
                Malformed::Name,
            ),
            ("AKID/20130524/us-east-1/S3/aws4_request", Malformed::Name),
            (
                "AKID/20130524/us-east-1/s3/aws4_requests",
                Malformed::Terminator,
            ),
        ] {
            assert_eq!(Credential::read(text), Err(refusal), "{text}");
            assert_ne!(refusal.to_string(), "");
        }
    }

    #[test]
    fn the_longest_access_key_and_names_are_read() {
        // Boundary: 128 bytes of access key, 32 of region.
        let text = format!(
            "{}/20130524/{}/s3/aws4_request",
            "A".repeat(128),
            "a".repeat(32)
        );
        assert_eq!(Credential::read(&text).expect("read").to_string(), text);
        assert_eq!(
            Scope::new("20130524", "us-east-1", "s3")
                .expect("a scope")
                .day(),
            "20130524"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn every_credential_read_writes_back_to_its_text(text in "[A-Za-z0-9_/-]{0,40}") {
            if let Ok(credential) = Credential::read(&text) {
                prop_assert_eq!(credential.to_string(), text);
            }
        }
    }
}
