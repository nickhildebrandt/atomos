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

/// Why a text is no domain's or no host's name.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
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

/// The tag of a `GeneralName`'s `rfc822Name` [1], IMPLICIT `IA5String`:
/// a mailbox, a host every mailbox at, or, with a leading dot, the hosts
/// below one.
const MAILBOX: u8 = 0x81;
/// The tag of a `GeneralName`'s `dNSName` [2], IMPLICIT `IA5String`.
const DNS: u8 = 0x82;
/// The tag of a `GeneralName`'s `uniformResourceIdentifier` [6].
const URI: u8 = 0x86;
/// The tag of a `GeneralName`'s `iPAddress` [7], an address and its mask.
const ADDRESS: u8 = 0x87;
/// The tags of the forms of a `GeneralName` (RFC 5280, 4.2.1.6), each in
/// the one encoding DER gives it: `otherName` [0], `rfc822Name` [1],
/// `dNSName` [2], `x400Address` [3], `directoryName` [4], `ediPartyName`
/// [5], `uniformResourceIdentifier` [6], `iPAddress` [7], `registeredID`
/// [8].
const GENERAL_NAMES: [u8; 9] = [0xa0, MAILBOX, DNS, 0xa3, 0xa4, 0xa5, URI, ADDRESS, 0x88];
/// The tag of `NameConstraints`' `permittedSubtrees` [0], constructed.
const PERMITTED: u8 = 0xa0;
/// The tag of `NameConstraints`' `excludedSubtrees` [1], constructed.
const EXCLUDED: u8 = 0xa1;
/// `SEQUENCE`'s tag, constructed.
const SEQUENCE: u8 = 0x30;
/// The host no URI has: a name that never exists (RFC 6761, 6.4).
const NO_HOST: &str = "invalid";

/// Why an authority's own name constraints hold it to no name of the
/// project's domain, or are none to read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unheld {
    /// The extension's value is not RFC 5280's `NameConstraints`
    /// (4.2.1.10): a sequence of permitted and excluded subtrees, each a
    /// sequence of `GeneralSubtree`s, each a name of a form RFC 5280
    /// writes, in DER's encoding of it.
    #[error("its name constraints do not read as RFC 5280's NameConstraints (4.2.1.10)")]
    Unread,
    /// No name of the domain lies within the authority's own permitted
    /// subtrees of DNS names: the two hold nothing in common.
    #[error(
        "its own name constraints permit no name within {domain}: the two leave nothing it could \
         be trusted for"
    )]
    Outside {
        /// The domain.
        domain: String,
    },
}

/// What an organisation's authority is held to under the project's domain
/// (D-20261224-1413-11): the domain's subtree, or the narrower subtrees of
/// it the authority's own name constraints permit -- their intersection --
/// and the `NameConstraints` that say so, which its cross-certificate
/// carries ([`ProjectDomain::held`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Held {
    names: Vec<String>,
    der: Vec<u8>,
}

impl Held {
    /// The DNS subtrees it counts for, each the domain or a subtree within
    /// it, as RFC 5280 writes a `dNSName` constraint: a leading dot for the
    /// names below one alone.
    #[must_use]
    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// The `NameConstraints` (RFC 5280, 4.2.1.10) that hold it there, in
    /// DER.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }
}

/// One `GeneralSubtree` as written: its name's tag, the name's bytes, and
/// the whole subtree's DER.
struct Subtree<'a> {
    tag: u8,
    name: &'a [u8],
    whole: &'a [u8],
}

/// The first DER element of `input`, of a definite length of at most four
/// bytes (X.690 §8.1, §10.1).
///
/// # Errors
///
/// [`Unheld::Unread`] where `input` holds no such element.
fn element(input: &[u8]) -> Result<Element<'_>, Unheld> {
    let (&tag, rest) = input.split_first().ok_or(Unheld::Unread)?;
    let (&first, rest) = rest.split_first().ok_or(Unheld::Unread)?;
    let (length, rest) = match first {
        0..=0x7f => (usize::from(first), rest),
        0x81..=0x84 => {
            let (bytes, rest) = rest
                .split_at_checked(usize::from(first & 0x7f))
                .ok_or(Unheld::Unread)?;
            let length = bytes
                .iter()
                .fold(0_usize, |length, byte| (length << 8) | usize::from(*byte));
            (length, rest)
        }
        _ => return Err(Unheld::Unread),
    };
    let (contents, after) = rest.split_at_checked(length).ok_or(Unheld::Unread)?;
    let (whole, _) = input
        .split_at_checked(input.len() - after.len())
        .ok_or(Unheld::Unread)?;
    Ok(Element {
        tag,
        contents,
        after,
        whole,
    })
}

/// One DER element as read: its tag, its contents, what follows it, and
/// the element whole.
struct Element<'a> {
    tag: u8,
    contents: &'a [u8],
    after: &'a [u8],
    whole: &'a [u8],
}

/// The `GeneralSubtree`s of a `GeneralSubtrees`' contents, one at least.
///
/// # Errors
///
/// [`Unheld::Unread`] where they are none, or not subtrees.
fn subtrees(mut contents: &[u8]) -> Result<Vec<Subtree<'_>>, Unheld> {
    let mut read = Vec::new();
    while !contents.is_empty() {
        let subtree = element(contents)?;
        let name = element(subtree.contents)?;
        // A name of a form RFC 5280 writes, in its one encoding: a string
        // form spelt constructed would pass every check of its form here
        // and be copied as another, read by a verifier as what it is.
        if subtree.tag != SEQUENCE || !GENERAL_NAMES.contains(&name.tag) {
            return Err(Unheld::Unread);
        }
        read.push(Subtree {
            tag: name.tag,
            name: name.contents,
            whole: subtree.whole,
        });
        contents = subtree.after;
    }
    if read.is_empty() {
        return Err(Unheld::Unread);
    }
    Ok(read)
}

/// The permitted and the excluded subtrees of a `NameConstraints`' DER.
///
/// # Errors
///
/// [`Unheld::Unread`] where it is no `NameConstraints`.
fn constraints(der: &[u8]) -> Result<(Vec<Subtree<'_>>, Vec<Subtree<'_>>), Unheld> {
    let read = element(der)?;
    if read.tag != SEQUENCE || !read.after.is_empty() {
        return Err(Unheld::Unread);
    }
    let mut contents = read.contents;
    let (mut permitted, mut excluded) = (Vec::new(), Vec::new());
    for (wanted, list) in [(PERMITTED, &mut permitted), (EXCLUDED, &mut excluded)] {
        if contents.first() == Some(&wanted) {
            let trees = element(contents)?;
            *list = subtrees(trees.contents)?;
            contents = trees.after;
        }
    }
    if !contents.is_empty() || (permitted.is_empty() && excluded.is_empty()) {
        return Err(Unheld::Unread);
    }
    Ok((permitted, excluded))
}

impl ProjectDomain {
    /// What an organisation's authority is held to under this domain,
    /// where `theirs` is the DER of its own `NameConstraints`, if it
    /// carries any: every DNS name of the domain's subtree that its own
    /// permitted `dNSName` subtrees take too -- the domain where one of
    /// them holds it, each of them that lies within the domain otherwise
    /// -- URIs of the domain's host, where its own permit that host, else
    /// those of its own within the domain, else none; mailboxes at the
    /// domain and below it, where its own permit the domain's host or have
    /// none, else those of its own at a host within the domain, else none;
    /// no address at all; its own subtrees of every other form, and
    /// everything it excludes but addresses, kept as written. Without constraints of its
    /// own, the domain's subtree, as an internal root's (RFC 5280,
    /// 4.2.1.10).
    ///
    /// # Errors
    ///
    /// [`Unheld`] where `theirs` does not read, or permits no DNS name of
    /// the domain.
    pub fn held(&self, theirs: Option<&[u8]>) -> Result<Held, Unheld> {
        let (permitted, excluded) = theirs.map(constraints).transpose()?.unwrap_or_default();
        let of = |tag: u8| {
            permitted
                .iter()
                .filter(move |subtree| subtree.tag == tag)
                .map(|subtree| String::from_utf8_lossy(subtree.name).to_ascii_lowercase())
        };
        let names: Vec<String> = if of(DNS).next().is_none() {
            vec![self.as_str().to_owned()]
        } else {
            let mut names: Vec<String> = of(DNS)
                .filter_map(|subtree| self.common(&subtree))
                .collect();
            names.sort();
            names.dedup();
            names
        };
        if names.is_empty() {
            return Err(Unheld::Outside {
                domain: self.as_str().to_owned(),
            });
        }
        // A URI's host is matched whole, or, written with a leading dot,
        // any host below it (RFC 5280, 4.2.1.10): the domain's host alone
        // is what this domain permits, where its own take that host; else
        // those of its own within the domain; else none -- a host that
        // never exists, `invalid` (RFC 6761, 6.4), as a constraint names
        // no "none" of a form it holds.
        let uris: Vec<String> =
            if of(URI).next().is_none() || of(URI).any(|subtree| self.is_host_of(&subtree)) {
                vec![self.as_str().to_owned()]
            } else {
                let within: Vec<String> = of(URI)
                    .filter(|subtree| self.permits(subtree.strip_prefix('.').unwrap_or(subtree)))
                    .collect();
                if within.is_empty() {
                    vec![NO_HOST.to_owned()]
                } else {
                    within
                }
            };
        let name = |tag: u8, text: &str| {
            atomos_cryptography::der::element(
                SEQUENCE,
                &atomos_cryptography::der::element(tag, text.as_bytes()),
            )
        };
        // A mailbox constraint names one mailbox (`a@host`), every mailbox
        // at a host (`host`), or every mailbox at a host below one
        // (`.host`) (RFC 5280, 4.2.1.10): the domain's two, where its own
        // permit the domain's host or name none; else those of its own at
        // a host within the domain; else none -- a host that never exists.
        let host = |subtree: &str| {
            let at = subtree.rsplit_once('@').map_or(subtree, |(_, host)| host);
            at.strip_prefix('.').unwrap_or(at).to_owned()
        };
        let mailboxes: Vec<String> = if of(MAILBOX).next().is_none()
            || of(MAILBOX).any(|subtree| self.is_host_of(&subtree))
        {
            vec![self.as_str().to_owned(), format!(".{}", self.as_str())]
        } else {
            let within: Vec<String> = of(MAILBOX)
                .filter(|subtree| self.permits(&host(subtree)))
                .collect();
            if within.is_empty() {
                vec![NO_HOST.to_owned()]
            } else {
                within
            }
        };
        let mut allowed: Vec<Vec<u8>> = names.iter().map(|text| name(DNS, text)).collect();
        allowed.extend(uris.iter().map(|text| name(URI, text)));
        allowed.extend(mailboxes.iter().map(|text| name(MAILBOX, text)));
        allowed.extend(
            permitted
                .iter()
                .filter(|subtree| ![MAILBOX, DNS, URI, ADDRESS].contains(&subtree.tag))
                .map(|subtree| subtree.whole.to_vec()),
        );
        // Every address of either family, 0.0.0.0/0 and ::/0.
        let every = |bytes: usize| {
            atomos_cryptography::der::element(
                SEQUENCE,
                &atomos_cryptography::der::element(ADDRESS, &vec![0; bytes]),
            )
        };
        let mut refused = vec![every(8), every(32)];
        refused.extend(
            excluded
                .iter()
                .filter(|subtree| subtree.tag != ADDRESS)
                .map(|subtree| subtree.whole.to_vec()),
        );
        let der = atomos_cryptography::der::element(
            SEQUENCE,
            &[
                atomos_cryptography::der::element(PERMITTED, &allowed.concat()),
                atomos_cryptography::der::element(EXCLUDED, &refused.concat()),
            ]
            .concat(),
        );
        Ok(Held { names, der })
    }

    /// What this domain and one permitted `dNSName` subtree hold in common:
    /// the domain, where the subtree holds it; the subtree, where it lies
    /// within the domain; else nothing. A subtree written with a leading
    /// dot holds the names below it alone; one that is no host's name, or
    /// empty -- every name -- is taken as written.
    fn common(&self, subtree: &str) -> Option<String> {
        if subtree.is_empty() {
            return Some(self.as_str().to_owned());
        }
        let (below, bare) = match subtree.strip_prefix('.') {
            Some(bare) => (true, bare),
            None => (false, subtree),
        };
        let bare = HostName::read(bare).ok()?;
        let domain = &self.name;
        if domain.is_within(&bare) && !(below && *domain == bare) {
            Some(self.as_str().to_owned())
        } else if bare.is_within(domain) {
            Some(subtree.to_owned())
        } else {
            None
        }
    }

    /// Whether a URI subtree holds the domain's own host: written whole,
    /// that host; written with a leading dot, a name the host lies below.
    fn is_host_of(&self, subtree: &str) -> bool {
        match subtree.strip_prefix('.') {
            Some(above) => HostName::read(above)
                .is_ok_and(|above| self.name.is_within(&above) && self.name != above),
            None => subtree == self.as_str(),
        }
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
    use atomos_cryptography::der::element;

    use super::{HostName, ProjectDomain, Unheld, Unnamed};

    /// A `GeneralSubtree` of the name of `tag` written `text`.
    fn subtree(tag: u8, text: &[u8]) -> Vec<u8> {
        element(0x30, &element(tag, text))
    }

    /// A `NameConstraints` of `permitted` and `excluded` subtrees, each
    /// list left out where it is empty.
    fn constraints(permitted: &[Vec<u8>], excluded: &[Vec<u8>]) -> Vec<u8> {
        let mut parts = Vec::new();
        if !permitted.is_empty() {
            parts.extend(element(0xa0, &permitted.concat()));
        }
        if !excluded.is_empty() {
            parts.extend(element(0xa1, &excluded.concat()));
        }
        element(0x30, &parts)
    }

    /// Every address of either family, as the domain's own constraint
    /// excludes them.
    fn every_address() -> Vec<Vec<u8>> {
        vec![subtree(0x87, &[0; 8]), subtree(0x87, &[0; 32])]
    }

    /// Verifies: without constraints of its own, an authority is held to
    /// the domain's subtree, byte for byte the constraint an internal root
    /// of the domain carries. Technique: specification-based. Oracle: RFC
    /// 5280, 4.2.1.10, written out.
    #[test]
    fn an_authority_of_no_constraints_is_held_to_the_domain_s_subtree() {
        let domain = ProjectDomain::read("office.example.com").expect("a domain");
        let held = domain.held(None).expect("held");
        assert_eq!(held.names(), ["office.example.com"]);
        assert_eq!(
            held.der(),
            constraints(
                &[
                    subtree(0x82, b"office.example.com"),
                    subtree(0x86, b"office.example.com"),
                    subtree(0x81, b"office.example.com"),
                    subtree(0x81, b".office.example.com"),
                ],
                &every_address(),
            )
        );
    }

    /// Verifies: an authority's own constraints narrow what it is held to,
    /// never widen it: a DNS subtree that holds the domain leaves the
    /// domain; one within it is kept, a leading dot as written; one beside
    /// it is no name in common, and where none is left it is refused; its
    /// URIs are the domain's host where they take it, else those within
    /// it, else a host that never exists; its mailboxes likewise, the
    /// domain's two where they take its host, else those at a host within
    /// it, else a host that never exists; addresses it permits go, and
    /// every address is excluded; every other form, and all it excludes
    /// but addresses, is kept as written. Technique: equivalence classes of
    /// a subtree against the domain. Oracle: RFC 5280, 4.2.1.10, written
    /// out.
    #[test]
    fn an_authority_s_own_constraints_narrow_what_it_is_held_to() {
        let domain = ProjectDomain::read("office.example.com").expect("a domain");
        let held = |permitted: &[Vec<u8>], excluded: &[Vec<u8>]| {
            domain.held(Some(&constraints(permitted, excluded)))
        };
        for (theirs, names) in [
            ("example.com", vec!["office.example.com"]),
            (".example.com", vec!["office.example.com"]),
            ("OFFICE.example.com", vec!["office.example.com"]),
            (".office.example.com", vec![".office.example.com"]),
            ("dev.office.example.com", vec!["dev.office.example.com"]),
            ("", vec!["office.example.com"]),
        ] {
            let read = held(&[subtree(0x82, theirs.as_bytes())], &[]).expect(theirs);
            assert_eq!(read.names(), names, "{theirs}");
        }
        let two = held(
            &[
                subtree(0x82, b"b.office.example.com"),
                subtree(0x82, b"a.office.example.com"),
                subtree(0x82, b"elsewhere.org"),
            ],
            &[],
        )
        .expect("two in common");
        assert_eq!(
            two.names(),
            ["a.office.example.com", "b.office.example.com"]
        );
        for (theirs, refused) in [
            ("example.net", "beside it"),
            ("office.example.com.evil", "a suffix of its text"),
            ("*.example.com", "no host's name"),
        ] {
            assert_eq!(
                held(&[subtree(0x82, theirs.as_bytes())], &[]),
                Err(Unheld::Outside {
                    domain: "office.example.com".to_owned(),
                }),
                "{refused}"
            );
        }

        // URIs: the domain's host where theirs take it, else theirs within
        // the domain, else none.
        let mail = subtree(0x81, b"example.com");
        let nowhere = subtree(0x81, b"invalid");
        let hr = subtree(0x82, b"hr.office.example.com");
        let network = subtree(0x87, &[10, 0, 0, 0, 255, 0, 0, 0]);
        for (theirs, uri) in [
            (&b".example.com"[..], &b"office.example.com"[..]),
            (b"office.example.com", b"office.example.com"),
            (b"api.office.example.com", b"api.office.example.com"),
            (b"example.com", b"invalid"),
        ] {
            let read = held(
                &[subtree(0x86, theirs), mail.clone(), network.clone()],
                &[hr.clone(), network.clone()],
            )
            .expect("held");
            let mut refused = every_address();
            refused.push(hr.clone());
            assert_eq!(
                read.der(),
                constraints(
                    &[
                        subtree(0x82, b"office.example.com"),
                        subtree(0x86, uri),
                        nowhere.clone(),
                    ],
                    &refused,
                ),
                "{}",
                String::from_utf8_lossy(theirs)
            );
        }

        // Mailboxes: the domain's two where theirs take its host, else
        // theirs at a host within the domain, else none.
        let domain_s = [&b"office.example.com"[..], b".office.example.com"];
        for (theirs, mailboxes) in [
            (&b".example.com"[..], &domain_s[..]),
            (b"office.example.com", &domain_s[..]),
            (
                b"hr@office.example.com",
                &[&b"hr@office.example.com"[..]][..],
            ),
            (
                b".dev.office.example.com",
                &[&b".dev.office.example.com"[..]][..],
            ),
            (b"example.com", &[&b"invalid"[..]][..]),
            (b"a@example.org", &[&b"invalid"[..]][..]),
        ] {
            let read = held(&[subtree(0x81, theirs)], &[]).expect("held");
            let mut permitted = vec![
                subtree(0x82, b"office.example.com"),
                subtree(0x86, b"office.example.com"),
            ];
            permitted.extend(mailboxes.iter().map(|mailbox| subtree(0x81, mailbox)));
            assert_eq!(
                read.der(),
                constraints(&permitted, &every_address()),
                "{}",
                String::from_utf8_lossy(theirs)
            );
        }
    }

    /// Verifies: every other form an authority's own constraints permit --
    /// a directory name, a registered ID -- is kept as written, after the
    /// domain's DNS name, URI and mailboxes. Technique: equivalence class
    /// of the forms the domain does not narrow. Oracle: RFC 5280, 4.2.1.10,
    /// written out.
    #[test]
    fn an_authority_s_own_subtrees_of_other_forms_are_kept_as_written() {
        let domain = ProjectDomain::read("office.example.com").expect("a domain");
        let directory = subtree(0xa4, &element(0x30, &[]));
        let registered = subtree(0x88, &[0x2a, 0x03]);
        let theirs = constraints(&[directory.clone(), registered.clone()], &[]);
        let read = domain.held(Some(&theirs)).expect("held");
        assert_eq!(
            read.der(),
            constraints(
                &[
                    subtree(0x82, b"office.example.com"),
                    subtree(0x86, b"office.example.com"),
                    subtree(0x81, b"office.example.com"),
                    subtree(0x81, b".office.example.com"),
                    directory,
                    registered,
                ],
                &every_address(),
            )
        );
    }

    /// Verifies: what is no `NameConstraints` is refused as unread, never
    /// taken for none. Technique: error guessing over the structure --
    /// each element missing, mistagged, cut short, or followed by more.
    /// Oracle: RFC 5280, 4.2.1.10's ASN.1.
    #[test]
    fn what_is_no_name_constraints_is_refused_as_unread() {
        let domain = ProjectDomain::read("office.example.com").expect("a domain");
        let dns = subtree(0x82, b"example.com");
        let whole = constraints(std::slice::from_ref(&dns), &[]);
        assert!(domain.held(Some(&whole)).is_ok());
        let mut trailing = whole.clone();
        trailing.push(0);
        let long = [&[0x30, 0x85, 0, 0, 0, 0, 1][..], &[0]].concat();
        for unread in [
            Vec::new(),
            vec![0x30],
            vec![0x30, 0x00],
            element(0x31, &element(0xa0, &dns)),
            element(0x30, &element(0xa0, &[])),
            element(0x30, &element(0xa0, &element(0x31, &element(0x82, b"x")))),
            element(0x30, &element(0xa2, &dns)),
            whole[..whole.len() - 1].to_vec(),
            trailing,
            long,
            vec![0x30, 0x81],
            element(0x30, &element(0xa0, &element(0x30, &[]))),
            // A DNS name, a mailbox, a URI and an address spelt constructed,
            // and a tag of no form.
            constraints(&[subtree(0xa2, &element(0x16, b"example.org"))], &[]),
            constraints(&[subtree(0xa1, &element(0x16, b"example.org"))], &[]),
            constraints(&[subtree(0xa6, &element(0x16, b"example.org"))], &[]),
            constraints(&[], &[subtree(0xa7, &[10, 0, 0, 0, 255, 0, 0, 0])]),
            constraints(&[subtree(0x89, b"x")], &[]),
        ] {
            assert_eq!(
                domain.held(Some(&unread)),
                Err(Unheld::Unread),
                "{unread:?}"
            );
        }
        // A length written in its long form reads as the short one.
        let spelt = [
            &[0x30, 0x81, u8::try_from(whole.len() - 2).expect("short")][..],
            &whole[2..],
        ]
        .concat();
        assert_eq!(
            domain.held(Some(&spelt)).expect("read").names(),
            ["office.example.com"]
        );
    }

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
