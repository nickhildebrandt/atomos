// SPDX-License-Identifier: Apache-2.0

//! The project domain (Q-365) and the name constraint it is.
//!
//! Every project that manages networks or issues certificates has exactly
//! one domain: a machine is `<name>.<network>.<domain>`, the CA's name
//! constraints permit that domain's subtree alone, and the SPIFFE trust
//! domain is the same name. [`ProjectDomain`] is that name, held to the form
//! a host's name takes -- labels of letters, digits and hyphens (RFC 1123,
//! 2.1), each one to 63 bytes, neither beginning nor ending with a hyphen,
//! the last never of digits alone, so that no name reads as an address
//! (RFC 1123, 2.1; RFC 3696, 2), the whole 253 bytes at most written as
//! text -- in lower case, as DNS
//! compares names (RFC 4343), and an [`atomos_dns`] name beneath (decision
//! 0271).
//!
//! [`ProjectDomain::permits`] is the constraint's matcher (RFC 5280,
//! 4.2.1.10, a `dNSName` subtree): a name is permitted where it is the
//! domain or ends in a dot and the domain, compared label by label without
//! regard to ASCII case -- never by a text's suffix, which would take
//! `evilexample.org` for `example.org`. A profile refuses to sign a name it
//! does not permit, and a verification holds the chain to it beside
//! OpenSSL's own check (decision 0346).

use std::fmt;

use atomos_dns::name::Name;

/// The longest a label is (RFC 1035, 2.3.4).
const LABEL: usize = 63;

/// The longest a name is written as text, without its final dot (RFC 1035,
/// 2.3.4: 255 bytes on the wire).
const NAME: usize = 253;

atomos_error::error! {
    /// Why a text is no domain's or no host's name.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unnamed {
        /// The text is empty, or a dot alone.
        #[error("a name of no label")]
        Empty,
        /// A label is empty, longer than 63 bytes, holds a byte that is no
        /// letter, digit or hyphen, or begins or ends with a hyphen.
        #[error(
            "{label:?} is no label of a host's name: one to 63 letters, digits and hyphens, \
             neither first nor last a hyphen (RFC 1123, 2.1)"
        )]
        Label {
            /// The label, as written.
            label: String,
        },
        /// The last label is of digits alone: the name would read as an
        /// address, `192.0.2.1` among them.
        #[error(
            "{label:?} is of digits alone, and a host's name ends in a label that is not, so that \
             it never reads as an address (RFC 1123, 2.1)"
        )]
        Numeric {
            /// The last label.
            label: String,
        },
        /// The name is longer than 253 bytes written as text.
        #[error("the name is {length} bytes long, and a name is 253 at the most (RFC 1035, 2.3.4)")]
        Long {
            /// Its length, without a final dot.
            length: usize,
        },
    }
}

/// A host's name, in lower case: what a certificate of the project's names
/// a machine or a service by.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HostName {
    text: String,
    name: Name,
}

impl HostName {
    /// `text` as a host's name, a final dot or none, held to RFC 1123's
    /// form and put in lower case.
    ///
    /// # Errors
    ///
    /// [`Unnamed`] saying what the text is not.
    pub fn read(text: &str) -> Result<Self, Unnamed> {
        let text = text.strip_suffix('.').unwrap_or(text);
        if text.is_empty() {
            return Err(Unnamed::Empty);
        }
        if text.len() > NAME {
            return Err(Unnamed::Long { length: text.len() });
        }
        if let Some(label) = text.split('.').find(|label| !is_label(label.as_bytes())) {
            return Err(Unnamed::Label {
                label: label.to_owned(),
            });
        }
        if let Some(last) = text
            .rsplit('.')
            .next()
            .filter(|last| last.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return Err(Unnamed::Numeric {
                label: last.to_owned(),
            });
        }
        let text = text.to_ascii_lowercase();
        // Every label is one, and the whole 253 bytes at the most: the DNS
        // name's own bounds hold.
        let name =
            Name::from_labels(text.split('.')).map_err(|_| Unnamed::Long { length: text.len() })?;
        Ok(Self { text, name })
    }

    /// The name as text, in lower case, without a final dot.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Whether it is `other` or a name below it: label by label, without
    /// regard to case.
    #[must_use]
    pub fn is_within(&self, other: &Self) -> bool {
        self.name.is_within(&other.name)
    }
}

impl fmt::Display for HostName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.text)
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

/// The project's one domain (Q-365): the subtree its CA vouches for names
/// in, and its SPIFFE trust domain.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProjectDomain {
    name: HostName,
}

impl ProjectDomain {
    /// `text` as the project domain.
    ///
    /// # Errors
    ///
    /// [`Unnamed`] where it is no host's name.
    pub fn read(text: &str) -> Result<Self, Unnamed> {
        Ok(Self {
            name: HostName::read(text)?,
        })
    }

    /// The domain as text, in lower case.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.name.as_str()
    }

    /// Whether its name constraint permits `name`: the domain itself or a
    /// name below it, label by label, without regard to case. A text that
    /// is no host's name -- an address, a wildcard, an empty label -- is
    /// permitted nowhere.
    #[must_use]
    pub fn permits(&self, name: &str) -> bool {
        HostName::read(name).is_ok_and(|name| name.is_within(&self.name))
    }
}

impl fmt::Display for ProjectDomain {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Proofs of the matcher for Kani (decision 0259: on the router's VM, in
/// no stage; `cargo kani -p atomos-pki`), beside the tests' exhaustive
/// enumeration: every pair of a domain and a name up to its bound, each
/// byte any of a set that holds every class the grammar tells apart.
#[cfg(kani)]
mod proofs {
    use super::{HostName, ProjectDomain};

    /// The longest domain the proof draws.
    const DOMAIN: usize = 3;
    /// The longest name the proof draws.
    const NAME: usize = 5;
    /// A byte of each class: a letter in either case, a digit, the
    /// hyphen, the dot, and bytes no label holds. (Over every ASCII byte
    /// the first run, at 4 and 6 bytes, did not finish: stopped after 80
    /// minutes, and at 3 and 5 bytes killed for its memory, 45 GB, after
    /// 138.)
    const BYTES: [u8; 7] = [b'a', b'B', b'1', b'-', b'.', b'_', b'*'];

    /// Text of up to `N` bytes of [`BYTES`].
    fn text<const N: usize>() -> ([u8; N], usize) {
        let mut bytes = [0; N];
        for byte in &mut bytes {
            let which: usize = kani::any();
            kani::assume(which < BYTES.len());
            *byte = BYTES[which];
        }
        let length: usize = kani::any();
        kani::assume(length <= N);
        (bytes, length)
    }

    /// Proof: the matcher behind `ProjectDomain::permits` -- a host's name
    /// within the domain's -- is RFC 5280, 4.2.1.10's `dNSName` subtree:
    /// the domain itself or labels added to its left, without regard to
    /// ASCII case, a final dot or none. (`permits` is that matcher over
    /// what `HostName::read` takes, and nothing else.)
    #[kani::proof]
    #[kani::unwind(8)]
    fn the_matcher_is_the_subtree_rule() {
        let (domain, domain_length) = text::<DOMAIN>();
        let (name, name_length) = text::<NAME>();
        let (Ok(domain), Ok(name)) = (
            std::str::from_utf8(&domain[..domain_length]),
            std::str::from_utf8(&name[..name_length]),
        ) else {
            return;
        };
        let (Ok(domain), Ok(host)) = (ProjectDomain::read(domain), HostName::read(name)) else {
            return;
        };
        let lower = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
        let specified = lower == domain.as_str()
            || lower
                .strip_suffix(domain.as_str())
                .is_some_and(|left| left.ends_with('.'));
        assert_eq!(host.is_within(&domain.name), specified);
    }
}

#[cfg(test)]
mod tests {
    use super::{HostName, ProjectDomain, Unnamed};

    #[test]
    fn a_domain_is_held_to_a_host_s_name_and_put_in_lower_case() {
        // Equivalence classes of RFC 1123's form, each at its boundary.
        let domain = ProjectDomain::read("Example.ORG.").expect("a domain");
        assert_eq!(domain.as_str(), "example.org");
        assert_eq!(domain.to_string(), "example.org");
        assert_eq!(
            HostName::read("Gw.Example.Org.")
                .expect("a name")
                .to_string(),
            "gw.example.org"
        );
        assert!(ProjectDomain::read("localhost").is_ok());
        assert!(HostName::read("4chan.example.org").is_ok());
        assert!(HostName::read("1.example.2a").is_ok());
        let label = "a".repeat(63);
        assert!(HostName::read(&label).is_ok());
        for (text, refusal) in [
            ("", Unnamed::Empty),
            (".", Unnamed::Empty),
            (
                &*format!("{label}a.org"),
                Unnamed::Label {
                    label: format!("{label}a"),
                },
            ),
            (
                "a..org",
                Unnamed::Label {
                    label: String::new(),
                },
            ),
            (
                "-a.org",
                Unnamed::Label {
                    label: "-a".to_owned(),
                },
            ),
            (
                "a-.org",
                Unnamed::Label {
                    label: "a-".to_owned(),
                },
            ),
            (
                "*.example.org",
                Unnamed::Label {
                    label: "*".to_owned(),
                },
            ),
            (
                "a_b.example.org",
                Unnamed::Label {
                    label: "a_b".to_owned(),
                },
            ),
            (
                "192.0.2.1",
                Unnamed::Numeric {
                    label: "1".to_owned(),
                },
            ),
        ] {
            assert_eq!(ProjectDomain::read(text), Err(refusal), "{text:?}");
        }
        // 253 bytes written as text are a name; 254 are none.
        let longest = [&*"a".repeat(63); 4].join(".")[..253].to_owned();
        let longest = longest.trim_end_matches('.').to_owned();
        assert!(HostName::read(&longest).is_ok(), "{}", longest.len());
        let longer = format!("{}.b", [&*"a".repeat(63); 4].join("."));
        assert_eq!(
            HostName::read(&longer),
            Err(Unnamed::Long {
                length: longer.len()
            })
        );
        assert_eq!(
            Unnamed::Long { length: 300 }.to_string(),
            "the name is 300 bytes long, and a name is 253 at the most (RFC 1035, 2.3.4)"
        );
        assert_eq!(Unnamed::Empty.to_string(), "a name of no label");
    }

    #[test]
    fn the_constraint_permits_the_domain_and_its_subtree_label_by_label_alone() {
        // RFC 5280, 4.2.1.10: a dNSName constraint is satisfied by the name
        // itself and by every name made of labels added to its left.
        let domain = ProjectDomain::read("example.org").expect("a domain");
        for permitted in [
            "example.org",
            "gw.example.org",
            "A.B.Example.Org",
            "x.example.org.",
        ] {
            assert!(domain.permits(permitted), "{permitted}");
        }
        for refused in [
            "evilexample.org",
            "example.org.evil",
            "org",
            "example.com",
            "",
            "192.0.2.1",
            "2001:db8::1",
            "*.example.org",
            "a..example.org",
            "a_b.example.org",
        ] {
            assert!(!domain.permits(refused), "{refused}");
        }
    }
}
