// SPDX-License-Identifier: Apache-2.0

//! A domain's name as a network may hand one to a machine: labels of
//! letters, digits and hyphens (RFC 1123, section 2.1; RFC 952), each one to
//! 63 bytes, none beginning or ending with a hyphen, 253 bytes at most
//! written as text -- and held in lower case, as DNS compares names (RFC
//! 4343).
//!
//! Narrower than what DNS carries, on purpose: a name the machine is handed
//! goes into its resolver's configuration and into what it shows, and a
//! byte outside these is a way to reach a parser that never expected it
//! (CVE-2018-1111, where a DHCP option reached a shell). Internationalised
//! names arrive as their ASCII form (`xn--`, RFC 5891) and pass.

use std::fmt;
use std::str::FromStr;

/// The longest a label is (RFC 1035, section 2.3.4).
const LABEL: usize = 63;

/// A domain's name, lower case, of one label or more: a DNS name
/// (atomos-dns, decision 0271) held to the narrower form a machine takes.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DomainName {
    name: atomos_dns::name::Name,
}

impl DomainName {
    /// The name of `labels`, each held to a label's form, the name to a
    /// name's length.
    ///
    /// # Errors
    ///
    /// Where there is no label, one is no label of letters, digits and
    /// hyphens, or the name is longer than 253 bytes written as text --
    /// 255 on the wire.
    pub fn of_labels<I, L>(labels: I) -> Result<Self, Error>
    where
        I: IntoIterator<Item = L>,
        L: AsRef<[u8]>,
    {
        let labels: Vec<L> = labels.into_iter().collect();
        if labels.is_empty() {
            return Err(Error::Empty);
        }
        if !labels.iter().all(|label| is_label(label.as_ref())) {
            return Err(Error::Label);
        }
        // Each label is one already: only the name's length is left.
        let name = atomos_dns::name::Name::from_labels(&labels).map_err(|_| Error::Long)?;
        Ok(Self {
            name: name.lowercased(),
        })
    }

    /// The DNS name of `name`, held to the form a machine takes.
    ///
    /// # Errors
    ///
    /// As [`DomainName::of_labels`].
    pub fn of_name(name: &atomos_dns::name::Name) -> Result<Self, Error> {
        Self::of_labels(name.labels())
    }

    /// Its labels, the leftmost first.
    pub fn labels(&self) -> impl Iterator<Item = &str> {
        // Letters, digits and hyphens alone, which `of_labels` holds: ASCII.
        self.name
            .labels()
            .map(|label| std::str::from_utf8(label).unwrap_or_default())
    }

    /// The name on the wire, uncompressed (RFC 1035, section 3.1): each
    /// label after its length, and the root's empty label last.
    #[must_use]
    pub fn wire(&self) -> &[u8] {
        self.name.wire()
    }
}

impl fmt::Display for DomainName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Letters, digits and hyphens, which the DNS name's text writes as
        // themselves.
        self.name.fmt(formatter)
    }
}

impl FromStr for DomainName {
    type Err = Error;

    /// A name written as text, a final dot or none.
    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let text = text.strip_suffix('.').unwrap_or(text);
        if text.is_empty() {
            return Err(Error::Empty);
        }
        Self::of_labels(text.split('.'))
    }
}

/// Whether `label` is one label of letters, digits and hyphens, neither
/// beginning nor ending with a hyphen, one to 63 bytes long.
fn is_label(label: &[u8]) -> bool {
    (1..=LABEL).contains(&label.len())
        && label
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
        && label.first() != Some(&b'-')
        && label.last() != Some(&b'-')
}

/// Why text or labels are no domain's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// No label at all.
    #[error("a name of no label")]
    Empty,
    /// A label that is not one of letters, digits and hyphens.
    #[error(
        "a label that is not one to 63 letters, digits and hyphens, beginning and ending with \
         no hyphen"
    )]
    Label,
    /// Longer than a name may be: 253 bytes as text, 255 on the wire.
    #[error("a name longer than 253 bytes")]
    Long,
}
