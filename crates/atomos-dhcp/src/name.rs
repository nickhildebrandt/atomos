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

/// The longest a name is, written as text without its final dot.
const NAME: usize = 253;

/// A domain's name, lower case, of one label or more.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DomainName {
    labels: Vec<String>,
}

impl DomainName {
    /// The name of `labels`, each held to a label's form, the name to a
    /// name's length.
    ///
    /// # Errors
    ///
    /// Where there is no label, one is no label of letters, digits and
    /// hyphens, or the name is longer than 253 bytes.
    pub fn of_labels<I, L>(labels: I) -> Result<Self, Error>
    where
        I: IntoIterator<Item = L>,
        L: AsRef<[u8]>,
    {
        let mut held = Vec::new();
        let mut length = 0;
        for label in labels {
            let label = label.as_ref();
            if !is_label(label) {
                return Err(Error::Label);
            }
            length += label.len() + usize::from(!held.is_empty());
            held.push(String::from_utf8_lossy(label).to_ascii_lowercase());
        }
        if held.is_empty() {
            return Err(Error::Empty);
        }
        if length > NAME {
            return Err(Error::Long);
        }
        Ok(Self { labels: held })
    }

    /// Its labels, the leftmost first.
    #[must_use]
    pub fn labels(&self) -> &[String] {
        &self.labels
    }

    /// The name on the wire, uncompressed (RFC 1035, section 3.1): each
    /// label after its length, and the root's empty label last.
    #[must_use]
    pub fn wire(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        for label in &self.labels {
            // A label is 63 bytes at most, which `of_labels` holds.
            bytes.push(u8::try_from(label.len()).unwrap_or(u8::MAX));
            bytes.extend_from_slice(label.as_bytes());
        }
        bytes.push(0);
        bytes
    }
}

impl fmt::Display for DomainName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.labels.join("."))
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
    /// Longer than a name may be.
    #[error("a name longer than 253 bytes")]
    Long,
}
