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

use atomos_cryptography::der::{Reader, Value};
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

/// The tag of a `GeneralName`'s `rfc822Name` [1], IMPLICIT `IA5String`.
const MAIL: u8 = 0x81;
/// The tag of a `GeneralName`'s `dNSName` [2], IMPLICIT `IA5String`.
const DNS: u8 = 0x82;
/// The tag of a `GeneralName`'s `uniformResourceIdentifier` [6].
const URI: u8 = 0x86;
/// The tag of a `GeneralName`'s `iPAddress` [7], an address and its mask.
const ADDRESS: u8 = 0x87;
/// The tag of `NameConstraints`' `permittedSubtrees` [0], constructed.
const PERMITTED: u8 = 0xa0;
/// The tag of `NameConstraints`' `excludedSubtrees` [1], constructed.
const EXCLUDED: u8 = 0xa1;
/// `SEQUENCE`'s tag, constructed.
const SEQUENCE: u8 = 0x30;
/// The tag of a `GeneralSubtree`'s `minimum` [0], IMPLICIT `INTEGER`.
const MINIMUM: u8 = 0x80;
/// The host no URI and no mailbox has: a name that never exists (RFC
/// 6761, 6.4).
const NO_HOST: &str = "invalid";

atomos_error::error! {
    /// Why an authority's own name constraints hold it to no name of the
    /// project's domain, or are none to read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unheld {
        /// The extension's value is not RFC 5280's `NameConstraints`
        /// (4.2.1.10): a sequence of permitted and excluded subtrees, each a
        /// sequence of `GeneralSubtree`s.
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
}

/// What an organisation's authority is held to under the project's domain
/// (D-20261224-1413-11): the domain's subtree, or the narrower subtrees of
/// it the authority's own name constraints permit -- their intersection --
/// in every form of name a constraint holds in OpenSSL or `GnuTLS`, and the
/// `NameConstraints` that say so, which its cross-certificate carries
/// ([`ProjectDomain::held`]).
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

/// One `GeneralSubtree` as written: its name's tag, the name's bytes,
/// whether the name stands alone -- see [`stands_alone`] -- and the whole
/// subtree's DER.
struct Subtree<'a> {
    tag: u8,
    name: &'a [u8],
    alone: bool,
    whole: &'a [u8],
}

/// The next value of `reader`, read by the workspace's one reader of DER
/// ([`atomos_cryptography::der::Reader`]).
///
/// # Errors
///
/// [`Unheld::Unread`] where what follows is no value DER writes.
fn next<'a>(reader: &mut Reader<'a>) -> Result<Value<'a>, Unheld> {
    reader.any().map_err(|_| Unheld::Unread)
}

/// The `GeneralSubtree`s of a `GeneralSubtrees`' contents, one at least.
///
/// # Errors
///
/// [`Unheld::Unread`] where they are none, or not subtrees.
fn subtrees(contents: &[u8]) -> Result<Vec<Subtree<'_>>, Unheld> {
    let mut reader = Reader::new(contents);
    let mut read = Vec::new();
    while !reader.is_empty() {
        let subtree = next(&mut reader)?;
        if subtree.tag != SEQUENCE {
            return Err(Unheld::Unread);
        }
        // Its name first; what follows it is a minimum or a maximum.
        let mut within = Reader::new(subtree.contents);
        let name = next(&mut within)?;
        read.push(Subtree {
            tag: name.tag,
            name: name.contents,
            alone: stands_alone(within),
            whole: subtree.whole,
        });
    }
    if read.is_empty() {
        return Err(Unheld::Unread);
    }
    Ok(read)
}

/// Whether what follows a `GeneralSubtree`'s name in `rest` leaves the
/// name standing alone: nothing, or a minimum of nought alone -- RFC 5280
/// (4.2.1.10) says minimum 0 and no maximum, and OpenSSL's
/// `nc_minmax_valid` takes exactly that and refuses every name under any
/// other (`X509_V_ERR_SUBTREE_MINMAX`). A minimum nought written with more
/// than its one byte is no `INTEGER` OpenSSL reads, the certificate with it
/// none it takes, and so no subtree a name stands alone in either.
fn stands_alone(mut rest: Reader<'_>) -> bool {
    rest.is_empty()
        || (next(&mut rest).is_ok_and(|minimum| minimum.tag == MINIMUM && minimum.contents == [0])
            && rest.is_empty())
}

/// The permitted and the excluded subtrees of a `NameConstraints`' DER.
///
/// # Errors
///
/// [`Unheld::Unread`] where it is no `NameConstraints`.
fn constraints(der: &[u8]) -> Result<(Vec<Subtree<'_>>, Vec<Subtree<'_>>), Unheld> {
    let mut outer = Reader::new(der);
    let read = next(&mut outer)?;
    if read.tag != SEQUENCE || !outer.is_empty() {
        return Err(Unheld::Unread);
    }
    let mut contents = Reader::new(read.contents);
    let (mut permitted, mut excluded) = (Vec::new(), Vec::new());
    for (wanted, list) in [(PERMITTED, &mut permitted), (EXCLUDED, &mut excluded)] {
        if let Some(trees) = contents.optional(wanted).map_err(|_| Unheld::Unread)? {
            *list = subtrees(trees.contents)?;
        }
    }
    if !contents.is_empty() || (permitted.is_empty() && excluded.is_empty()) {
        return Err(Unheld::Unread);
    }
    Ok((permitted, excluded))
}

/// One `GeneralSubtree` of the name of `tag` written `text`, with neither
/// a minimum nor a maximum (RFC 5280, 4.2.1.10).
fn subtree(tag: u8, text: &[u8]) -> Vec<u8> {
    atomos_cryptography::der::tagged(SEQUENCE, &atomos_cryptography::der::tagged(tag, text))
}

/// The `NameConstraints` of the `permitted` subtrees and, beside every
/// address of either family -- `0.0.0.0/0` and `::/0`, an address and its
/// mask all noughts -- the `excluded` ones, each already written.
fn written(permitted: &[Vec<u8>], excluded: &[Vec<u8>]) -> Vec<u8> {
    let every = [subtree(ADDRESS, &[0; 8]), subtree(ADDRESS, &[0; 32])];
    atomos_cryptography::der::tagged(
        SEQUENCE,
        &[
            atomos_cryptography::der::tagged(PERMITTED, &permitted.concat()),
            atomos_cryptography::der::tagged(EXCLUDED, &[&every[..], excluded].concat().concat()),
        ]
        .concat(),
    )
}

/// Where a subtree of a host comes in the order a constraint writes them:
/// by the host, the host itself before the hosts below it.
fn host_order(text: &str) -> (&str, bool) {
    (text.trim_start_matches('.'), text.starts_with('.'))
}

/// `text` as a host's name where it is written as one exactly, but for the
/// case of its letters: a final dot, which a verifier compares as a byte
/// like any other, makes it a name of no host.
fn exactly(text: &str) -> Option<HostName> {
    HostName::read(text)
        .ok()
        .filter(|host| host.as_str().eq_ignore_ascii_case(text))
}

/// The names of the subtrees of `tag` among `subtrees`, as text, each
/// `None` where it matches no name: one of a maximum, or of a minimum
/// other than nought.
fn of(subtrees: &[Subtree<'_>], tag: u8) -> Vec<Option<String>> {
    subtrees
        .iter()
        .filter(|subtree| subtree.tag == tag)
        .map(|subtree| {
            subtree
                .alone
                .then(|| String::from_utf8_lossy(subtree.name).into_owned())
        })
        .collect()
}

impl ProjectDomain {
    /// The `NameConstraints` (RFC 5280, 4.2.1.10) the project's root and
    /// every intermediate carry (decision 0346, point 5; Q-365): this DNS
    /// subtree, a URI of this one host alone -- a SPIFFE ID of the trust
    /// domain --, and every address of either family excluded, since a
    /// constraint holds only the forms it names and a server below it is
    /// asked by its name.
    #[must_use]
    pub fn constraints(&self) -> Vec<u8> {
        let domain = self.as_str().as_bytes();
        written(&[subtree(DNS, domain), subtree(URI, domain)], &[])
    }

    /// What an organisation's authority of no name constraints of its own
    /// is held to under this domain, and the anchor that holds any is
    /// written with: [`ProjectDomain::held`] of none -- the domain in every
    /// form, no address.
    #[must_use]
    pub fn anchored(&self) -> Held {
        self.holding(vec![self.as_str().to_owned()], &[], &[])
    }

    /// What an organisation's authority is held to under this domain,
    /// where `theirs` is the DER of its own `NameConstraints`, if it
    /// carries any (D-20261224-1413-11), form by form -- each a set of
    /// names that the domain and its own permitted subtrees of that form
    /// both take, the domain's whole where it has none of that form: DNS
    /// names, the domain where one of its own holds it, each of its own
    /// that lies within the domain otherwise; a URI's host, and a mailbox's
    /// (`rfc822Name`, which OpenSSL holds an `SmtpUTF8Mailbox` and the
    /// subject's `emailAddress` to as well), the domain and every host
    /// below it, written as RFC 5280 writes either -- the host, and with a
    /// leading dot the hosts below it -- or what of them its own take, or
    /// none; no address at all; its own subtrees of every other form, and
    /// everything it excludes but addresses, kept as written. A subtree of
    /// its own of a DNS name, a URI or a mailbox that a verifier matches no
    /// name under -- one of a maximum or of a minimum other than nought, or
    /// of a host written with a final dot -- holds nothing in common, never
    /// what it would mean written otherwise.
    ///
    /// What no subtree holds is said where the record of decision 0391
    /// is: a common name without a dot, which OpenSSL takes for a host's
    /// name unconstrained; the subject's own name (`directoryName`), as no
    /// subtree writes the domain without refusing the organisation's own
    /// subjects; an SRV-ID and every other `otherName`; and in `GnuTLS`, a
    /// URI and an `SmtpUTF8Mailbox`.
    ///
    /// # Errors
    ///
    /// [`Unheld`] where `theirs` does not read, or permits no DNS name of
    /// the domain.
    pub fn held(&self, theirs: Option<&[u8]>) -> Result<Held, Unheld> {
        let Some(theirs) = theirs else {
            return Ok(self.anchored());
        };
        let (permitted, excluded) = constraints(theirs)?;
        let dns = of(&permitted, DNS);
        let names: Vec<String> = if dns.is_empty() {
            vec![self.as_str().to_owned()]
        } else {
            let mut names: Vec<String> = dns
                .iter()
                .flatten()
                .filter_map(|subtree| self.common(&subtree.to_ascii_lowercase()))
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
        Ok(self.holding(names, &permitted, &excluded))
    }

    /// The constraint of the DNS subtrees `names` and, of the authority's
    /// own `permitted` and `excluded` subtrees, the URIs and mailboxes in
    /// common with the domain ([`ProjectDomain::hosts`]), every other form
    /// permitted and every form excluded but addresses as written, and
    /// every address excluded.
    fn holding(
        &self,
        names: Vec<String>,
        permitted: &[Subtree<'_>],
        excluded: &[Subtree<'_>],
    ) -> Held {
        let mut allowed: Vec<Vec<u8>> = names
            .iter()
            .map(|text| subtree(DNS, text.as_bytes()))
            .collect();
        for (tag, mailboxes) in [(URI, false), (MAIL, true)] {
            allowed.extend(
                self.hosts(&of(permitted, tag), mailboxes)
                    .iter()
                    .map(|text| subtree(tag, text.as_bytes())),
            );
        }
        allowed.extend(
            permitted
                .iter()
                .filter(|subtree| ![DNS, URI, MAIL, ADDRESS].contains(&subtree.tag))
                .map(|subtree| subtree.whole.to_vec()),
        );
        let refused: Vec<Vec<u8>> = excluded
            .iter()
            .filter(|subtree| subtree.tag != ADDRESS)
            .map(|subtree| subtree.whole.to_vec())
            .collect();
        Held {
            names,
            der: written(&allowed, &refused),
        }
    }

    /// The subtrees of a form written as a host's name -- a URI's, or a
    /// mailbox's where `mailboxes` -- that this domain and `theirs`, an
    /// authority's own of that form (each `None` where it matches no name),
    /// hold in common: the domain and every host below it where `theirs`
    /// are none; else what each of them holds of those
    /// ([`ProjectDomain::hosted`]); else none -- a host that never exists,
    /// `invalid` (RFC 6761, 6.4), as a constraint names no "none" of a
    /// form it holds.
    fn hosts(&self, theirs: &[Option<String>], mailboxes: bool) -> Vec<String> {
        if theirs.is_empty() {
            return vec![self.as_str().to_owned(), format!(".{}", self.as_str())];
        }
        let mut common: Vec<String> = theirs
            .iter()
            .flatten()
            .flat_map(|subtree| self.hosted(subtree, mailboxes))
            .collect();
        common.sort_by(|one, other| host_order(one).cmp(&host_order(other)));
        common.dedup();
        if common.is_empty() {
            common.push(NO_HOST.to_owned());
        }
        common
    }

    /// What this domain -- its host and every host below it, written as the
    /// host and, with a leading dot, the hosts below it (RFC 5280, 4.2.1.10,
    /// for URIs and mailboxes alike) -- and one subtree of such a form hold
    /// in common: all of it, where the subtree holds the hosts below a name
    /// the domain lies below; the hosts below it alone, where the subtree
    /// holds those below the domain itself; the subtree, where it lies
    /// within the domain -- a host, the hosts below one, or, where
    /// `mailboxes`, one mailbox; else nothing, an empty subtree among them,
    /// which names no host. Hosts are put in lower case, a mailbox's local
    /// part kept as written -- ASCII, as an `rfc822Name` is (RFC 5280,
    /// 4.2.1.6), or the mailbox is none.
    fn hosted(&self, subtree: &str, mailboxes: bool) -> Vec<String> {
        let domain = &self.name;
        if let Some((local, host)) = subtree.rsplit_once('@').filter(|_| mailboxes) {
            return exactly(host)
                .filter(|host| local.is_ascii() && host.is_within(domain))
                .map(|host| format!("{local}@{host}"))
                .into_iter()
                .collect();
        }
        match subtree.strip_prefix('.') {
            Some(above) => match exactly(above) {
                Some(above) if domain.is_within(&above) && *domain != above => {
                    vec![self.as_str().to_owned(), format!(".{}", self.as_str())]
                }
                Some(above) if above.is_within(domain) => vec![format!(".{above}")],
                _ => Vec::new(),
            },
            None => exactly(subtree)
                .filter(|host| host.is_within(domain))
                .map(|host| host.to_string())
                .into_iter()
                .collect(),
        }
    }

    /// What this domain and one permitted `dNSName` subtree hold in common:
    /// the domain, where the subtree holds it; the subtree, where it lies
    /// within the domain; else nothing. A subtree written with a leading
    /// dot holds the names below it alone; an empty one -- every name --
    /// holds the domain, and one that is no host's name, or one written
    /// with a final dot, nothing.
    fn common(&self, subtree: &str) -> Option<String> {
        if subtree.is_empty() {
            return Some(self.as_str().to_owned());
        }
        let (below, bare) = match subtree.strip_prefix('.') {
            Some(bare) => (true, bare),
            None => (false, subtree),
        };
        let bare = exactly(bare)?;
        let domain = &self.name;
        if domain.is_within(&bare) && !(below && *domain == bare) {
            Some(self.as_str().to_owned())
        } else if bare.is_within(domain) {
            Some(subtree.to_owned())
        } else {
            None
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
    use atomos_cryptography::der::tagged;

    use super::{HostName, ProjectDomain, Unheld, Unnamed};

    /// A `GeneralSubtree` of the name of `tag` written `text`.
    fn subtree(tag: u8, text: &[u8]) -> Vec<u8> {
        tagged(0x30, &tagged(tag, text))
    }

    /// A `NameConstraints` of `permitted` and `excluded` subtrees, each
    /// list left out where it is empty.
    fn constraints(permitted: &[Vec<u8>], excluded: &[Vec<u8>]) -> Vec<u8> {
        let mut parts = Vec::new();
        if !permitted.is_empty() {
            parts.extend(tagged(0xa0, &permitted.concat()));
        }
        if !excluded.is_empty() {
            parts.extend(tagged(0xa1, &excluded.concat()));
        }
        tagged(0x30, &parts)
    }

    /// Every address of either family, as the domain's own constraint
    /// excludes them.
    fn every_address() -> Vec<Vec<u8>> {
        vec![subtree(0x87, &[0; 8]), subtree(0x87, &[0; 32])]
    }

    /// Every subtree of a host a URI or a mailbox may name under
    /// `office.example.com`: the host, and with a leading dot the hosts
    /// below it.
    fn office_hosts(tag: u8) -> Vec<Vec<u8>> {
        vec![
            subtree(tag, b"office.example.com"),
            subtree(tag, b".office.example.com"),
        ]
    }

    /// Verifies: REQ-IDENTITY-291 -- the project's root and intermediates
    /// carry the domain's DNS subtree, the one host a URI -- a SPIFFE ID --
    /// may name, and every address excluded (decision 0346, point 5).
    /// Technique: specification-based. Oracle: RFC 5280, 4.2.1.10:
    /// `NameConstraints`, its tags implicit -- the permitted `dNSName` [2]
    /// and `uniformResourceIdentifier` [6], each in a `GeneralSubtree`
    /// under [0], and under [1] two `iPAddress` [7] subtrees of eight and
    /// 32 noughts -- written by hand.
    #[test]
    fn the_project_s_root_permits_the_domain_s_subtree_and_its_one_host() {
        let ipv4 = ["300a", "8708", &"00".repeat(8)].concat();
        let ipv6 = ["3022", "8720", &"00".repeat(32)].concat();
        let domain = ProjectDomain::read("a.test").expect("a domain");
        assert_eq!(
            atomos_hexadecimal::encode(domain.constraints()),
            [
                "3048",
                "a014",
                "3008",
                "8206",
                &atomos_hexadecimal::encode("a.test"),
                "3008",
                "8606",
                &atomos_hexadecimal::encode("a.test"),
                "a130",
                &ipv4,
                &ipv6,
            ]
            .concat()
        );
    }

    /// Verifies: without constraints of its own, an authority is held to
    /// the domain in every form a constraint holds -- its DNS subtree, the
    /// hosts of URIs and of mailboxes at the domain and below it, each
    /// written as the domain and as the hosts below it (RFC 5280, 4.2.1.10:
    /// a host names itself alone, a leading dot the hosts below it) -- and
    /// to no address. Technique: specification-based. Oracle: RFC 5280,
    /// 4.2.1.10, written out.
    #[test]
    fn an_authority_of_no_constraints_is_held_to_the_domain_in_every_form() {
        let domain = ProjectDomain::read("office.example.com").expect("a domain");
        let held = domain.held(None).expect("held");
        assert_eq!(held.names(), ["office.example.com"]);
        assert_eq!(
            held.der(),
            constraints(
                &[
                    vec![subtree(0x82, b"office.example.com")],
                    office_hosts(0x86),
                    office_hosts(0x81),
                ]
                .concat(),
                &every_address(),
            )
        );
    }

    /// Verifies: an authority's own constraints narrow what it is held to,
    /// never widen it: a DNS subtree that holds the domain leaves the
    /// domain; one within it is kept, a leading dot as written; one beside
    /// it is no name in common, and where none is left it is refused;
    /// addresses it permits go, and every address is excluded; every other
    /// form, and all it excludes but addresses, is kept as written.
    /// Technique: equivalence classes of a subtree against the domain.
    /// Oracle: RFC 5280, 4.2.1.10, written out.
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
            (
                "example.com.",
                "written with a final dot, which matches no name",
            ),
        ] {
            assert_eq!(
                held(&[subtree(0x82, theirs.as_bytes())], &[]),
                Err(Unheld::Outside {
                    domain: "office.example.com".to_owned(),
                }),
                "{refused}"
            );
        }

        // Every other form is kept as written, beside the domain's own; an
        // address it permits goes, and what it excludes but addresses stays.
        let registered = subtree(0x88, &[0x2a, 0x03]);
        let hr = subtree(0x82, b"hr.office.example.com");
        let network = subtree(0x87, &[10, 0, 0, 0, 255, 0, 0, 0]);
        let read = held(
            &[registered.clone(), network.clone()],
            &[hr.clone(), network.clone()],
        )
        .expect("held");
        let mut refused = every_address();
        refused.push(hr);
        assert_eq!(
            read.der(),
            constraints(
                &[
                    vec![subtree(0x82, b"office.example.com")],
                    office_hosts(0x86),
                    office_hosts(0x81),
                    vec![registered],
                ]
                .concat(),
                &refused,
            )
        );
    }

    /// Verifies: without constraints of its own, an authority is held to
    /// what the anchor that holds any is written with; a subtree of its own
    /// with nothing or a minimum of nought after its name holds what a
    /// subtree of that name holds; and one with a maximum, a minimum other
    /// than nought, or a nought written in two bytes -- which OpenSSL
    /// matches no name under, or reads no certificate of -- holds nothing in
    /// common with the domain: a DNS name's refused as none left, a URI's
    /// and a mailbox's a host that never exists. Technique: equivalence
    /// classes of what follows a subtree's name, in each form. Oracle: RFC
    /// 5280, 4.2.1.10 (minimum 0, no maximum), OpenSSL's `nc_minmax_valid`,
    /// and probe 6 of block projectroots2 (OpenSSL 3.5.10: a minimum 0
    /// takes the name within and refuses the one outside, error 47; a
    /// minimum 1 and a maximum 0 refuse both, error 49; a padded nought
    /// gives a certificate OpenSSL reads none of, error 20).
    #[test]
    fn a_subtree_with_a_maximum_or_a_minimum_but_nought_holds_nothing_in_common() {
        let domain = ProjectDomain::read("office.example.com").expect("a domain");
        assert_eq!(domain.held(None), Ok(domain.anchored()));
        let written = |tag: u8, after: &[u8]| {
            tagged(
                0x30,
                &[tagged(tag, b"office.example.com").as_slice(), after].concat(),
            )
        };
        let nought = tagged(0x80, &[0]);
        let bounds = [
            ("nothing", Vec::new(), true),
            ("a minimum of nought", nought.clone(), true),
            ("a minimum of one", tagged(0x80, &[1]), false),
            (
                "a minimum of nought in two bytes",
                tagged(0x80, &[0, 0]),
                false,
            ),
            ("a maximum of nought", tagged(0x81, &[0]), false),
            (
                "a minimum and a maximum of nought",
                [nought, tagged(0x81, &[0])].concat(),
                false,
            ),
        ];
        let dns = vec![subtree(0x82, b"office.example.com")];
        for (said, after, alone) in bounds {
            let names = domain
                .held(Some(&constraints(&[written(0x82, &after)], &[])))
                .map(|held| held.der().to_vec());
            let wanted = if alone {
                Ok(constraints(
                    &[dns.clone(), office_hosts(0x86), office_hosts(0x81)].concat(),
                    &every_address(),
                ))
            } else {
                Err(Unheld::Outside {
                    domain: "office.example.com".to_owned(),
                })
            };
            assert_eq!(names, wanted, "a DNS name followed by {said}");
            for tag in [0x86, 0x81] {
                let held = domain
                    .held(Some(&constraints(&[written(tag, &after)], &[])))
                    .expect("held");
                let host: &[u8] = if alone {
                    b"office.example.com"
                } else {
                    b"invalid"
                };
                let own = vec![subtree(tag, host)];
                let (uris, mails) = if tag == 0x86 {
                    (own, office_hosts(0x81))
                } else {
                    (office_hosts(0x86), own)
                };
                assert_eq!(
                    held.der(),
                    constraints(&[dns.clone(), uris, mails].concat(), &every_address()),
                    "{tag:#x} followed by {said}"
                );
            }
        }
    }

    /// Verifies: an authority's own subtrees of a URI's host or of a
    /// mailbox narrow that form alone to what they and the domain hold in
    /// common: all of it where one holds the hosts below a name the domain
    /// lies below; the hosts below it where one holds those below the
    /// domain; one within it as written, its host in lower case and a
    /// mailbox's local part as it is; where none lies within -- an empty
    /// one, one written with a final dot or a local part beyond ASCII among
    /// them, which match no name -- a host that never exists. A mailbox is
    /// a form of mail alone, and the other form keeps the domain whole.
    /// Technique: equivalence classes of a subtree against the domain, in
    /// each form. Oracle: RFC 5280, 4.2.1.10, written out.
    #[test]
    fn an_authority_s_own_hosts_of_uris_and_mailboxes_narrow_their_form_alone() {
        let domain = ProjectDomain::read("office.example.com").expect("a domain");
        let all = ["office.example.com", ".office.example.com"];
        for (theirs, uris, mails) in [
            (&[".example.com"][..], &all[..], &all[..]),
            (&[""], &["invalid"], &["invalid"]),
            (&["office.example.com."], &["invalid"], &["invalid"]),
            (&[".example.com."], &["invalid"], &["invalid"]),
            (
                &["office.example.com"],
                &["office.example.com"],
                &["office.example.com"],
            ),
            (
                &["OFFICE.Example.com"],
                &["office.example.com"],
                &["office.example.com"],
            ),
            (
                &[".office.example.com"],
                &[".office.example.com"],
                &[".office.example.com"],
            ),
            (
                &[".api.office.example.com"],
                &[".api.office.example.com"],
                &[".api.office.example.com"],
            ),
            (
                &["api.office.example.com"],
                &["api.office.example.com"],
                &["api.office.example.com"],
            ),
            (&["example.com"], &["invalid"], &["invalid"]),
            (
                &[".example.net", "*.example.com"],
                &["invalid"],
                &["invalid"],
            ),
            (
                &["Ada@Office.Example.com"],
                &["invalid"],
                &["Ada@office.example.com"],
            ),
            (&["ada@example.com"], &["invalid"], &["invalid"]),
            (&["\u{fc}@office.example.com"], &["invalid"], &["invalid"]),
            (
                &[
                    "b.office.example.com",
                    ".b.office.example.com",
                    "a.office.example.com",
                ],
                &[
                    "a.office.example.com",
                    "b.office.example.com",
                    ".b.office.example.com",
                ],
                &[
                    "a.office.example.com",
                    "b.office.example.com",
                    ".b.office.example.com",
                ],
            ),
        ] {
            let of = |tag: u8| -> Vec<Vec<u8>> {
                theirs
                    .iter()
                    .map(|text| subtree(tag, text.as_bytes()))
                    .collect()
            };
            let written = |texts: &[&str], tag: u8| -> Vec<Vec<u8>> {
                texts
                    .iter()
                    .map(|text| subtree(tag, text.as_bytes()))
                    .collect()
            };
            let dns = vec![subtree(0x82, b"office.example.com")];
            let uri = domain
                .held(Some(&constraints(&of(0x86), &[])))
                .expect("held");
            assert_eq!(
                uri.der(),
                constraints(
                    &[dns.clone(), written(uris, 0x86), office_hosts(0x81)].concat(),
                    &every_address(),
                ),
                "URI {theirs:?}"
            );
            let mail = domain
                .held(Some(&constraints(&of(0x81), &[])))
                .expect("held");
            assert_eq!(
                mail.der(),
                constraints(
                    &[dns, office_hosts(0x86), written(mails, 0x81)].concat(),
                    &every_address(),
                ),
                "mail {theirs:?}"
            );
        }
    }

    /// The names of the permitted subtrees of `tag` in `der`, a
    /// `NameConstraints`, as the module's own reader reads them.
    fn permitted_of(der: &[u8], tag: u8) -> Vec<String> {
        let (permitted, _) = super::constraints(der).expect("a constraint");
        permitted
            .iter()
            .filter(|subtree| subtree.tag == tag)
            .map(|subtree| String::from_utf8(subtree.name.to_vec()).expect("text"))
            .collect()
    }

    /// Whether a host subtree `base` -- a URI's, or the host of a mailbox
    /// subtree -- takes `host`: written with a leading dot, a host whose text
    /// ends in it and is longer; else the host itself; without regard to
    /// ASCII case. RFC 5280, 4.2.1.10, as OpenSSL's `nc_uri` and `nc_email`
    /// match it.
    fn host_takes(base: &str, host: &str) -> bool {
        let (base, host) = (base.to_ascii_lowercase(), host.to_ascii_lowercase());
        if base.starts_with('.') {
            host.len() > base.len() && host.ends_with(&base)
        } else {
            host == base
        }
    }

    /// Whether a mailbox subtree `base` takes the mailbox `local@host`: a
    /// mailbox of its own, that one (its local part as written); else its
    /// host by [`host_takes`].
    fn mailbox_takes(base: &str, local: &str, host: &str) -> bool {
        match base.rsplit_once('@') {
            Some((own, at)) => own == local && at.eq_ignore_ascii_case(host),
            None => host_takes(base, host),
        }
    }

    /// A host around `office.example.com`: no label, or some, put before
    /// the domain, its parent, a sibling or a name whose text ends in it.
    fn host() -> impl proptest::strategy::Strategy<Value = String> {
        use proptest::prelude::*;
        (
            proptest::collection::vec(prop_oneof![Just("a"), Just("api"), Just("Wiki")], 0..3),
            prop_oneof![
                Just("office.example.com"),
                Just("example.com"),
                Just("example.net"),
                Just("xoffice.example.com"),
            ],
        )
            .prop_map(|(labels, under)| {
                let mut parts: Vec<&str> = labels;
                parts.push(under);
                parts.join(".")
            })
    }

    /// A subtree of a host an authority may write: a host, or the hosts
    /// below one.
    fn host_subtree() -> impl proptest::strategy::Strategy<Value = String> {
        use proptest::prelude::*;
        (host(), any::<bool>())
            .prop_map(|(host, below)| if below { format!(".{host}") } else { host })
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Property: what an authority is held to, in the forms of a URI's
        /// host and a mailbox, takes a name exactly where the domain and
        /// its own subtrees of that form both take it -- never wider than
        /// either, never narrower than both. Oracle: RFC 5280, 4.2.1.10's
        /// matching of each subtree (`host_takes`, `mailbox_takes`),
        /// applied to the domain's subtrees and the authority's apart.
        #[test]
        fn what_is_held_takes_a_name_exactly_where_both_take_it(
            theirs in proptest::collection::vec(host_subtree(), 1..4),
            mailbox in proptest::collection::vec(("ada|bob", host()), 0..2),
            asked in host(),
            local in "ada|bob",
        ) {
            let domain = ProjectDomain::read("office.example.com").expect("a domain");
            let ours = ["office.example.com", ".office.example.com"];
            let mails: Vec<String> = theirs
                .iter()
                .cloned()
                .chain(mailbox.iter().map(|(local, host)| format!("{local}@{host}")))
                .collect();
            let written = constraints(
                &[
                    theirs.iter().map(|text| subtree(0x86, text.as_bytes())).collect::<Vec<_>>(),
                    mails.iter().map(|text| subtree(0x81, text.as_bytes())).collect(),
                ]
                .concat(),
                &[],
            );
            let held = domain.held(Some(&written)).expect("held");
            let uris = permitted_of(held.der(), 0x86);
            proptest::prop_assert_eq!(
                uris.iter().any(|base| host_takes(base, &asked)),
                ours.iter().any(|base| host_takes(base, &asked))
                    && theirs.iter().any(|base| host_takes(base, &asked)),
                "URIs {:?} of {:?}", uris, theirs
            );
            let held_mails = permitted_of(held.der(), 0x81);
            proptest::prop_assert_eq!(
                held_mails.iter().any(|base| mailbox_takes(base, &local, &asked)),
                ours.iter().any(|base| mailbox_takes(base, &local, &asked))
                    && mails.iter().any(|base| mailbox_takes(base, &local, &asked)),
                "mailboxes {:?} of {:?}", held_mails, mails
            );
        }
    }

    /// Verifies: what is no `NameConstraints` in DER is refused as unread,
    /// never taken for none. Technique: error guessing over the structure
    /// -- each element missing, mistagged, cut short, followed by more, or
    /// its length not in DER's fewest bytes.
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
            tagged(0x31, &tagged(0xa0, &dns)),
            tagged(0x30, &tagged(0xa0, &[])),
            tagged(0x30, &tagged(0xa0, &tagged(0x31, &tagged(0x82, b"x")))),
            tagged(0x30, &tagged(0xa2, &dns)),
            whole[..whole.len() - 1].to_vec(),
            trailing,
            long,
            vec![0x30, 0x81],
            tagged(0x30, &tagged(0xa0, &tagged(0x30, &[]))),
        ] {
            assert_eq!(
                domain.held(Some(&unread)),
                Err(Unheld::Unread),
                "{unread:?}"
            );
        }
        // A length under 128 written in its long form is no DER (X.690
        // section 10.1): refused as unread, never read as the short one.
        let spelt = [
            &[0x30, 0x81, u8::try_from(whole.len() - 2).expect("short")][..],
            &whole[2..],
        ]
        .concat();
        assert_eq!(domain.held(Some(&spelt)), Err(Unheld::Unread));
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
