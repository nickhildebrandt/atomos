// SPDX-License-Identifier: Apache-2.0

//! A trusted list as ETSI TS 119 612 (V2.x) writes it -- the EU's list of
//! the lists (LOTL) or a territory's -- read from its XML at build, and
//! believed only once its signature verified ([`Unverified::verified`]): the
//! LOTL's against the signers the Official Journal publishes, pinned
//! ([`lotl_signers`]), a territory's against the signers the
//! verified LOTL names for it ([`List::signers_of`]).
//!
//! What is read is what a signature is validated by: the scheme's
//! territory, sequence number, issue and next update; the LOTL's pointers
//! to the territories' lists, each with its signers' certificates; and the
//! providers, each service of a kind the anchors keep ([`Kind`]) with its
//! certificates and its status history, its current status and every
//! earlier one, each with the qualifications of clause 5.5.9.2 it carries.
//! A service whose every period is of a kind not kept is left out; a
//! status, qualifier or criterion this reader does not know refuses the
//! list, since what a service then was cannot be judged; so does a
//! service's identity that is no certificate atomos reads, since no
//! certificate could be judged by it, and a service whose history holds a
//! status later than its current one, since which was current is then not
//! known.
//! The anchors assembled are read back from the file they are written as
//! before they are given: the build ships nothing its reader refuses.

use atomos_cryptography::Refused;
use atomos_xml::document::Document;
use atomos_xml::{Bounds, Spaces};

use crate::anchors::{
    Anchors, Assert, Criteria, Criterion, Identity, Issue, KeyUsageBit, Kind, Period, Provider,
    Qualification, Qualifier, Service, Status, Territory, Unreadable, Usage,
};
use crate::instant::Instant;
use crate::signature::{self, Signers, Verified};

/// The bounds a list is read within: the largest territory's list was
/// 6.5 MB on 2026-12-23 (Germany's), its deepest nesting 14 elements.
pub const BOUNDS: Bounds = Bounds {
    bytes: 64 << 20,
    depth: 32,
    elements: 4 << 20,
    attributes: 32,
    declarations: 64,
    text: 1 << 20,
    namespaces: 64,
    definitions: 0,
};

/// TS 119 612's namespace.
const TSL: &str = "http://uri.etsi.org/02231/v2#";
/// TS 119 612's namespace of additional types.
const ADDITIONAL: &str = "http://uri.etsi.org/02231/v2/additionaltypes#";
/// The namespace of a service's qualifications (TS 119 612, clause
/// 5.5.9.2).
const QUALIFICATIONS: &str =
    "http://uri.etsi.org/TrstSvc/SvcInfoExt/eSigDir-1999-93-EC-TrustedList/#";
/// The media type of a trusted list in XML (TS 119 612, clause 5.3.13).
const XML_LIST: &str = "application/vnd.etsi.tsl+xml";
/// The type of the EU's list of the lists.
const LOTL_TYPE: &str = "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUlistofthelists";
/// The type of an EU territory's list.
const EU_TYPE: &str = "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric";

/// The signers of the EU's list of the lists, the SHA-256 of each
/// certificate's DER, as `data/lotl-signers` pins them.
///
/// A line whose first word is not 64 hexadecimal digits pins no signer:
/// it is refused, never read as a digest of zeros or of what part of it
/// decodes. The file is the crate's own, and its unit test holds every
/// line of it to the form.
#[must_use]
pub fn lotl_signers() -> Signers {
    Signers(
        include_str!("../data/lotl-signers")
            .lines()
            .filter_map(pinned)
            .collect(),
    )
}

/// The digest a line of `data/lotl-signers` pins: its first word, 64
/// hexadecimal digits; `None` for a comment, an empty line or a line amiss.
fn pinned(line: &str) -> Option<[u8; 32]> {
    let word = line.split(' ').next()?;
    atomos_hexadecimal::decode(word).ok()
}

/// The namespaces a list's reader tells apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Space {
    /// TS 119 612's.
    Tsl,
    /// TS 119 612's additional types.
    Additional,
    /// The qualifications'.
    Qualifications,
    /// `XAdES`', of an identifier.
    Xades,
    /// XML Signature's.
    Signature,
    /// XML's own, of `xml:lang`.
    Xml,
    /// Any other, or none.
    Other,
}

impl Spaces for Space {
    fn named(namespace: Option<&[u8]>) -> Self {
        match namespace {
            Some(uri) if uri == TSL.as_bytes() => Self::Tsl,
            Some(uri) if uri == ADDITIONAL.as_bytes() => Self::Additional,
            Some(uri) if uri == QUALIFICATIONS.as_bytes() => Self::Qualifications,
            Some(uri) if uri == signature::XADES.as_bytes() => Self::Xades,
            Some(uri) if uri == signature::DSIG.as_bytes() => Self::Signature,
            Some(b"http://www.w3.org/XML/1998/namespace") => Self::Xml,
            _ => Self::Other,
        }
    }
}

/// An element of a list, resolved.
type Element = atomos_xml::Element<Space>;

/// A pointer of the LOTL's to a territory's list (TS 119 612, clause
/// 5.3.13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pointer {
    /// The territory.
    pub territory: String,
    /// Where its list is published.
    pub location: String,
    /// Whether it points at the list in XML, not in PDF.
    pub xml: bool,
    /// The certificates its list may be signed with, in DER.
    pub signers: Vec<Vec<u8>>,
}

/// A trusted list, verified.
#[derive(Debug, Clone)]
pub struct List {
    /// Its territory, its issue and the providers kept of it.
    pub territory: Territory,
    /// Its pointers to other lists: the LOTL's to the territories'.
    pub pointers: Vec<Pointer>,
    /// What its signature said.
    pub signature: Verified,
    /// The signers its authority names, which it was verified against:
    /// the pinned ones for the LOTL ([`lotl_signers`]), the LOTL's for a
    /// territory's list ([`List::signers_of`]). The sequence numbers taken
    /// before count only where taken under one of them ([`Locked`]).
    pub named: Signers,
}

/// A sequence number a build took of a territory's list, with the
/// territory and the signer whose list it was -- the SHA-256 of its
/// certificate in DER: an entry of the lock list (roadmap M22.308), never
/// a number alone (CONTRIBUTING §12, C-KEPT-1).
///
/// A list is held to the highest number locked of its territory under any
/// signer its authority names now ([`List::current`]): TS 119 612 goes on
/// counting across the signers of one territory (clause 5.3.2), and the
/// LOTL names several at once, so an older list of any of them is refused.
/// A lock taken under a signer the authority no longer names stops
/// counting: whoever holds a copy of a signer's key and signs a list
/// numbered `u64::MAX` -- TUF 1.0.37's fast-forward, its section 5.3.11 --
/// locks the territory's later lists out only until the LOTL names another
/// signer, or a release of atomos pins others for the LOTL. That re-base is
/// atomos's: TS 119 612 states none (decision 0321, amended 2026-12-30).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Locked {
    /// The territory of the list taken, as its scheme names it.
    territory: String,
    /// Its signer.
    signer: [u8; 32],
    /// Its sequence number.
    sequence: u64,
}

impl Locked {
    /// The lock of the sequence number `sequence` of `territory`'s list
    /// `signer` signed, `signer` the SHA-256 of its certificate in DER: as
    /// the lock list reads it back.
    #[must_use]
    pub fn new(territory: &str, signer: [u8; 32], sequence: u64) -> Locked {
        Locked {
            territory: territory.to_owned(),
            signer,
            sequence,
        }
    }

    /// The territory, as its list's scheme names it.
    #[must_use]
    pub fn territory(&self) -> &str {
        &self.territory
    }

    /// The signer, the SHA-256 of its certificate in DER.
    #[must_use]
    pub fn signer(&self) -> [u8; 32] {
        self.signer
    }

    /// The sequence number.
    #[must_use]
    pub fn sequence(&self) -> u64 {
        self.sequence
    }
}

/// A list read and not yet verified: what it says, held back until its
/// signature verifies.
#[derive(Debug)]
pub struct Unverified {
    /// The document, as written.
    document: Document,
    /// Its type.
    kind: String,
    /// What it says.
    territory: Territory,
    /// Its pointers.
    pointers: Vec<Pointer>,
}

atomos_error::error! {
    /// Why a list is refused.
    #[derive(Debug)]
    pub enum Error {
        /// What atomos's XML reader refuses; it says where and why.
        #[error("in the list")]
        Xml(#[from] atomos_xml::Error),
        /// No trusted list.
        #[error("the document is no trusted list of ETSI TS 119 612")]
        NotAList,
        /// Something it must hold missing or malformed.
        #[error("the list's {0} is missing or malformed")]
        Malformed(&'static str),
        /// An instant that is none.
        #[error("the list's {what} is no instant")]
        Instant {
            /// What.
            what: &'static str,
            /// Why.
            #[source]
            source: crate::instant::Malformed,
        },
        /// A status this reader does not know.
        #[error("the list gives a service the status `{0}`, which is not judged")]
        Status(String),
        /// A list of another type than the one expected.
        #[error("the list is of the type `{found}`, and a list of `{wanted}` was expected")]
        Type {
            /// The type found.
            found: String,
            /// The type wanted.
            wanted: &'static str,
        },
        /// A territory's list the LOTL names no signer of in XML, or whose
        /// signer it does not name, or given twice.
        #[error("the list of the lists names no signer in XML of {0}'s list as it was given")]
        Unpointed(String),
        /// A signature refused.
        #[error("the list's signature is refused")]
        Signature(#[from] signature::Error),
        /// A service's identity that is no certificate atomos reads.
        #[error("the list gives a service an identity that is no certificate atomos reads")]
        Identity(#[source] Refused),
        /// An authority of the organisation's that is no certificate atomos
        /// reads.
        #[error("an authority of the organisation's is no certificate atomos reads")]
        Organisation(#[source] Refused),
        /// Anchors whose file its reader refuses.
        #[error("the anchors assembled do not read back from the file they are written as")]
        Unwritable(#[source] Unreadable),
        /// A service whose history holds an entry later than its current
        /// status (TS 119 612, clause 5.6).
        #[error("the list gives the service `{0}` a history entry later than its current status")]
        History(String),
        /// A qualifier this reader does not know.
        #[error("the list qualifies a service by `{0}`, which is not judged")]
        Qualifier(String),
        /// A criterion of a qualification this reader does not know.
        #[error("the list qualifies a service by the criterion `{0}`, which is not judged")]
        Criterion(String),
        /// A list closed for good: it names no next update.
        #[error("the list is closed: it names no next update")]
        Closed,
        /// A list whose next update lies before the build's instant.
        #[error("the list was to be issued again by {0}, before the build's instant")]
        Stale(Instant),
        /// A list whose signer's certificate is valid only from after the
        /// build's instant.
        #[error("the list's signer {signer} is valid only from {from}, after the build's instant")]
        Unborn {
            /// The signer's certificate: its subject and its SHA-256.
            signer: String,
            /// Its `notBefore`.
            from: Instant,
        },
        /// A list whose signer's certificate expired before the build's
        /// instant.
        #[error("the list's signer {signer} was valid only until {until}, before the build's instant")]
        Expired {
            /// The signer's certificate: its subject and its SHA-256.
            signer: String,
            /// Its `notAfter`.
            until: Instant,
        },
        /// A list older than one the build took before under a signer its
        /// authority still names.
        #[error(
            "the list's sequence number is {found}, lower than the {locked} taken before under a \
             signer still named for it"
        )]
        Older {
            /// Its sequence number.
            found: u64,
            /// The highest one taken before under a signer still named.
            locked: u64,
        },
    }
}

/// The list `bytes` holds, read and held back until verified.
///
/// # Errors
///
/// [`Error`], where it is no XML within [`BOUNDS`] or no trusted list.
pub fn read(bytes: &[u8]) -> Result<Unverified, Error> {
    let document = atomos_xml::document::read(bytes, &BOUNDS)?;
    let root: Element = atomos_xml::resolved(&document);
    if !root.is(Space::Tsl, "TrustServiceStatusList") {
        return Err(Error::NotAList);
    }
    let scheme = root
        .child(Space::Tsl, "SchemeInformation")
        .ok_or(Error::Malformed("scheme information"))?;
    let kind = scheme
        .text_of(Space::Tsl, "TSLType")
        .ok_or(Error::Malformed("type"))?
        .to_owned();
    let code = scheme
        .text_of(Space::Tsl, "SchemeTerritory")
        .ok_or(Error::Malformed("territory"))?;
    let sequence = scheme
        .text_of(Space::Tsl, "TSLSequenceNumber")
        .and_then(|number| number.parse().ok())
        .ok_or(Error::Malformed("sequence number"))?;
    let issued = instant(scheme.text_of(Space::Tsl, "ListIssueDateTime"), "issue")?;
    let next = scheme
        .child(Space::Tsl, "NextUpdate")
        .ok_or(Error::Malformed("next update"))?;
    let next_update = match next.text_of(Space::Tsl, "dateTime") {
        Some(text) => Some(instant(Some(text), "next update")?),
        None => None,
    };
    let pointers = scheme
        .child(Space::Tsl, "PointersToOtherTSL")
        .map(|pointers| {
            pointers
                .all(Space::Tsl, "OtherTSLPointer")
                .map(pointer)
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?
        .unwrap_or_default();
    let providers = root
        .child(Space::Tsl, "TrustServiceProviderList")
        .map(|list| {
            list.all(Space::Tsl, "TrustServiceProvider")
                .map(provider)
                .collect::<Result<Vec<_>, _>>()
        })
        .transpose()?
        .unwrap_or_default();
    Ok(Unverified {
        document,
        kind,
        territory: Territory {
            code: code.to_owned(),
            issue: Issue {
                sequence,
                issued,
                next_update,
            },
            providers: providers.into_iter().flatten().collect(),
        },
        pointers,
    })
}

impl Unverified {
    /// The list, once its signature verified against `signers` and it is
    /// of the type `wanted`.
    fn believed(self, signers: &Signers, wanted: &'static str) -> Result<List, Error> {
        if self.kind != wanted {
            return Err(Error::Type {
                found: self.kind,
                wanted,
            });
        }
        let signature = signature::verified(&self.document, signers)?;
        Ok(List {
            territory: self.territory,
            pointers: self.pointers,
            signature,
            named: signers.clone(),
        })
    }

    /// The EU's list of the lists, verified against the signers pinned
    /// ([`lotl_signers`]).
    ///
    /// # Errors
    ///
    /// [`Error`], where it is no list of the lists or its signature is
    /// refused.
    pub fn verified_lotl(self) -> Result<List, Error> {
        self.believed(&lotl_signers(), LOTL_TYPE)
    }

    /// A territory's list, verified against the signers `lotl` names for
    /// its territory.
    ///
    /// # Errors
    ///
    /// [`Error`], where the LOTL names no signer of its territory's list,
    /// it is no territory's list, or its signature is refused.
    pub fn verified(self, lotl: &List) -> Result<List, Error> {
        let signers = lotl.signers_of(&self.territory.code)?;
        self.believed(&signers, EU_TYPE)
    }
}

impl List {
    /// Nothing, where this list is current for a build at `epoch` --
    /// `SOURCE_DATE_EPOCH` -- that took the lists `locked` before: a list
    /// whose next update lies before the build, or one older than the
    /// highest of its territory taken under a signer its authority still
    /// names ([`Locked`]), is a genuine signature replayed, not the
    /// territory's word now; and a list whose signer's certificate is
    /// not valid at the build's instant, from its `notBefore` to its
    /// `notAfter` both included (RFC 5280, section 4.1.2.5), is a signature
    /// of a key nobody guards as a live one any more, or not yet (EN 319
    /// 102-1's check of the signer; the coordinator's ruling of
    /// 2026-12-28).
    ///
    /// # Errors
    ///
    /// [`Error::Unborn`], [`Error::Expired`], [`Error::Closed`],
    /// [`Error::Stale`] or [`Error::Older`]; [`Error::Signature`] where
    /// OpenSSL cannot count the signer's validity.
    pub fn current(&self, epoch: Instant, locked: &[Locked]) -> Result<(), Error> {
        let signer = &self.signature.signer;
        let refused = |error| Error::Signature(signature::Error::Refused(error));
        let named = || -> Result<String, Error> {
            Ok(format!(
                "{} (SHA-256 {})",
                signer.subject(),
                atomos_hexadecimal::encode(signer.fingerprint().map_err(refused)?)
            ))
        };
        let from = Instant(signer.not_before().map_err(refused)?);
        if epoch < from {
            return Err(Error::Unborn {
                signer: named()?,
                from,
            });
        }
        let until = Instant(signer.not_after().map_err(refused)?);
        if epoch > until {
            return Err(Error::Expired {
                signer: named()?,
                until,
            });
        }
        let issue = &self.territory.issue;
        let next = issue.next_update.ok_or(Error::Closed)?;
        if next < epoch {
            return Err(Error::Stale(next));
        }
        let highest = locked
            .iter()
            .filter(|lock| {
                lock.territory == self.territory.code && self.named.0.contains(&lock.signer)
            })
            .map(|lock| lock.sequence)
            .max();
        if let Some(locked) = highest.filter(|highest| issue.sequence < *highest) {
            return Err(Error::Older {
                found: issue.sequence,
                locked,
            });
        }
        Ok(())
    }

    /// What taking this list locks: its sequence number under its
    /// territory and its signer, for the lock list to keep ([`Locked`]).
    ///
    /// # Errors
    ///
    /// [`Error::Signature`] where OpenSSL cannot digest the signer's
    /// certificate.
    pub fn locked(&self) -> Result<Locked, Error> {
        let signer = self
            .signature
            .signer
            .fingerprint()
            .map_err(signature::Error::Refused)?;
        Ok(Locked::new(
            &self.territory.code,
            signer,
            self.territory.issue.sequence,
        ))
    }

    /// The signers this list, the LOTL, names for `territory`'s list in
    /// XML.
    ///
    /// # Errors
    ///
    /// [`Error::Unpointed`], where it names none.
    pub fn signers_of(&self, territory: &str) -> Result<Signers, Error> {
        let signers: Vec<[u8; 32]> = self
            .pointers
            .iter()
            .filter(|pointer| pointer.xml && pointer.territory == territory)
            .flat_map(|pointer| &pointer.signers)
            .map(|der| atomos_cryptography::digest::content(der))
            .collect();
        if signers.is_empty() {
            return Err(Error::Unpointed(territory.to_owned()));
        }
        Ok(Signers(signers))
    }
}

/// The anchors of the verified `lotl`, the territories' lists it vouched
/// for, `territories`, and the organisation's own certificate authorities,
/// `organisation`, in DER: the territories in the order of their codes,
/// and every territory the LOTL points at in XML whose list is not among
/// them named as missing.
///
/// # Errors
///
/// [`Error::Unpointed`], where a territory's list was signed by none of the
/// signers the LOTL names for it, or two lists are of one territory;
/// [`Error::Organisation`], where an authority of the organisation's is no
/// certificate; [`Error::Unwritable`], where the file the anchors are
/// would not read back.
pub fn anchors(
    lotl: &List,
    territories: Vec<List>,
    organisation: Vec<Vec<u8>>,
) -> Result<Anchors, Error> {
    let mut kept: Vec<Territory> = Vec::with_capacity(territories.len());
    for list in territories {
        let code = list.territory.code.clone();
        let signer = list
            .signature
            .signer
            .fingerprint()
            .map_err(signature::Error::Refused)?;
        let vouched = lotl.signers_of(&code)?.0.contains(&signer);
        if !vouched || kept.iter().any(|territory| territory.code == code) {
            return Err(Error::Unpointed(code));
        }
        kept.push(list.territory);
    }
    kept.sort_by(|left, right| left.code.cmp(&right.code));
    let mut missing: Vec<String> = lotl
        .pointers
        .iter()
        .filter(|pointer| pointer.xml && pointer.territory != lotl.territory.code)
        .filter(|pointer| {
            !kept
                .iter()
                .any(|territory| territory.code == pointer.territory)
        })
        .map(|pointer| pointer.territory.clone())
        .collect();
    missing.sort();
    missing.dedup();
    let organisation = organisation
        .into_iter()
        .map(Identity::new)
        .collect::<Result<_, _>>()
        .map_err(Error::Organisation)?;
    let anchors = Anchors {
        lotl: lotl.territory.issue,
        territories: kept,
        missing,
        organisation,
    };
    // What ships is what its reader reads back.
    Anchors::read(&anchors.written()).map_err(Error::Unwritable)
}

/// The instant `text` writes, of the list's `what`.
fn instant(text: Option<&str>, what: &'static str) -> Result<Instant, Error> {
    let text = text.ok_or(Error::Malformed(what))?;
    Instant::parsed(text).map_err(|source| Error::Instant { what, source })
}

/// The certificates of a service's digital identity, or of a pointer's
/// digital identities: each `DigitalId`'s `X509Certificate`, in DER.
fn certificates(identity: &Element) -> Result<Vec<Vec<u8>>, Error> {
    identity
        .all(Space::Tsl, "DigitalId")
        .filter_map(|id| id.text_of(Space::Tsl, "X509Certificate"))
        .map(|text| {
            let packed: String = text.split_whitespace().collect();
            atomos_cryptography::base64::decode(&packed)
                .map_err(|_| Error::Malformed("certificate"))
        })
        .collect()
}

/// The pointer `element` is.
fn pointer(element: &Element) -> Result<Pointer, Error> {
    let information: Vec<&Element> = element
        .child(Space::Tsl, "AdditionalInformation")
        .map_or_default(|additional| additional.all(Space::Tsl, "OtherInformation").collect());
    let territory = information
        .iter()
        .find_map(|other| other.text_of(Space::Tsl, "SchemeTerritory"))
        .ok_or(Error::Malformed("pointer's territory"))?;
    let xml = information
        .iter()
        .find_map(|other| other.text_of(Space::Additional, "MimeType"))
        == Some(XML_LIST);
    let mut signers = Vec::new();
    for identities in element.all(Space::Tsl, "ServiceDigitalIdentities") {
        for identity in identities.all(Space::Tsl, "ServiceDigitalIdentity") {
            signers.extend(certificates(identity)?);
        }
    }
    Ok(Pointer {
        territory: territory.to_owned(),
        location: element
            .text_of(Space::Tsl, "TSLLocation")
            .ok_or(Error::Malformed("pointer's location"))?
            .to_owned(),
        xml,
        signers,
    })
}

/// The name a list gives in `names`, `Name` elements of a language each:
/// the English one where there is one, else the first; its whitespace
/// made single spaces.
fn name(names: Option<&Element>) -> Result<String, Error> {
    let names: Vec<&Element> =
        names.map_or_default(|names| names.all(Space::Tsl, "Name").collect());
    let english = names.iter().find(|name| {
        name.attributes.iter().any(|attribute| {
            attribute.space == Space::Xml && attribute.name == "lang" && attribute.value == "en"
        })
    });
    let chosen = english.or(names.first()).ok_or(Error::Malformed("name"))?;
    let words: Vec<&str> = chosen.text.split_whitespace().collect();
    if words.is_empty() {
        return Err(Error::Malformed("name"));
    }
    Ok(words.join(" "))
}

/// The provider `element` is, with the services the anchors keep; `None`
/// where it has none of them.
fn provider(element: &Element) -> Result<Option<Provider>, Error> {
    let information = element
        .child(Space::Tsl, "TSPInformation")
        .ok_or(Error::Malformed("provider's information"))?;
    let mut services = Vec::new();
    if let Some(list) = element.child(Space::Tsl, "TSPServices") {
        for service in list.all(Space::Tsl, "TSPService") {
            services.extend(self::service(service)?);
        }
    }
    if services.is_empty() {
        return Ok(None);
    }
    Ok(Some(Provider {
        name: name(information.child(Space::Tsl, "TSPName"))?,
        services,
    }))
}

/// The period a `ServiceInformation` or `ServiceHistoryInstance` element
/// is.
fn period(element: &Element) -> Result<Period, Error> {
    let status = element
        .text_of(Space::Tsl, "ServiceStatus")
        .ok_or(Error::Malformed("service's status"))?;
    let status = Status::of_uri(status).ok_or_else(|| Error::Status(status.to_owned()))?;
    let kind = element
        .text_of(Space::Tsl, "ServiceTypeIdentifier")
        .ok_or(Error::Malformed("service's type"))?;
    let extensions: Vec<&Element> = element
        .child(Space::Tsl, "ServiceInformationExtensions")
        .map_or_default(|extensions| extensions.all(Space::Tsl, "Extension").collect());
    let usages = extensions
        .iter()
        .flat_map(|extension| extension.all(Space::Tsl, "AdditionalServiceInformation"))
        .filter_map(|additional| additional.text_of(Space::Tsl, "URI"))
        .filter_map(Usage::of_uri)
        .collect();
    let mut qualifications = Vec::new();
    for extension in extensions {
        for list in extension.all(Space::Qualifications, "Qualifications") {
            for element in list.all(Space::Qualifications, "QualificationElement") {
                qualifications.push(qualification(element)?);
            }
        }
    }
    Ok(Period {
        since: instant(
            element.text_of(Space::Tsl, "StatusStartingTime"),
            "status's starting time",
        )?,
        status,
        kind: Kind::of_uri(kind),
        usages,
        qualifications,
    })
}

/// The qualification a `QualificationElement` is: its qualifiers, one at
/// least, and its criteria.
fn qualification(element: &Element) -> Result<Qualification, Error> {
    let qualifiers = element
        .child(Space::Qualifications, "Qualifiers")
        .map_or_default(|qualifiers| {
            qualifiers
                .all(Space::Qualifications, "Qualifier")
                .collect::<Vec<_>>()
        })
        .into_iter()
        .map(|qualifier| {
            let uri = qualifier.attribute("uri").unwrap_or_default();
            Qualifier::of_uri(uri).ok_or_else(|| Error::Qualifier(uri.to_owned()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if qualifiers.is_empty() {
        return Err(Error::Malformed("qualification's qualifiers"));
    }
    let list = element
        .child(Space::Qualifications, "CriteriaList")
        .ok_or(Error::Malformed("qualification's criteria"))?;
    Ok(Qualification {
        qualifiers,
        criteria: criteria(list)?,
    })
}

/// The criteria a `CriteriaList` is: its assertion -- `all` where it
/// names none, as the schema's default -- and each criterion in it, its
/// descriptions passed over.
fn criteria(list: &Element) -> Result<Criteria, Error> {
    let assert = match list.attribute("assert") {
        Some(word) => Assert::of_word(word).ok_or(Error::Malformed("criteria's assertion"))?,
        None => Assert::All,
    };
    let mut criteria = Vec::new();
    for child in &list.children {
        match (child.space, child.name.as_str()) {
            (Space::Qualifications, "Description") => {}
            (Space::Qualifications, "KeyUsage") => criteria.push(key_usage(child)?),
            (Space::Qualifications, "PolicySet") => criteria.push(Criterion::Policies(
                identifiers(child.all(Space::Qualifications, "PolicyIdentifier"))?,
            )),
            (Space::Qualifications, "CriteriaList") => {
                criteria.push(Criterion::Criteria(self::criteria(child)?));
            }
            (Space::Qualifications, "otherCriteriaList") => {
                for other in &child.children {
                    criteria.push(match (other.space, other.name.as_str()) {
                        (Space::Additional, "ExtendedKeyUsage") => Criterion::ExtendedKeyUsages(
                            identifiers(other.all(Space::Additional, "KeyPurposeId"))?,
                        ),
                        (Space::Additional, "CertSubjectDNAttribute") => {
                            Criterion::SubjectAttributes(identifiers(
                                other.all(Space::Additional, "AttributeOID"),
                            )?)
                        }
                        _ => return Err(Error::Criterion(other.name.clone())),
                    });
                }
            }
            _ => return Err(Error::Criterion(child.name.clone())),
        }
    }
    Ok(Criteria { assert, criteria })
}

/// The key usage criterion a `KeyUsage` is: each bit, one at least, set or
/// clear.
fn key_usage(element: &Element) -> Result<Criterion, Error> {
    let bits = element
        .all(Space::Qualifications, "KeyUsageBit")
        .map(|bit| {
            let named = KeyUsageBit::of_word(bit.attribute("name").unwrap_or_default());
            let set = match bit.text.trim() {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            };
            named.zip(set).ok_or(Error::Malformed("key usage"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    if bits.is_empty() {
        return Err(Error::Malformed("key usage"));
    }
    Ok(Criterion::KeyUsage(bits))
}

/// The identifiers of `holders`, each the `xades:Identifier` of one, one at
/// least: an object identifier as its dotted numbers, `urn:oid:` and
/// `oid:` taken away, any other as written; each with its whitespace at
/// the ends taken away, and none empty or holding whitespace.
fn identifiers<'a>(holders: impl Iterator<Item = &'a Element>) -> Result<Vec<String>, Error> {
    let identifiers = holders
        .map(|holder| {
            let text = holder
                .text_of(Space::Xades, "Identifier")
                .unwrap_or_default();
            let text = text
                .strip_prefix("urn:oid:")
                .or_else(|| text.strip_prefix("oid:"))
                .unwrap_or(text);
            if text.is_empty()
                || text
                    .chars()
                    .any(|character| character.is_whitespace() || character.is_control())
            {
                return Err(Error::Malformed("criterion's identifier"));
            }
            Ok(text.to_owned())
        })
        .collect::<Result<Vec<_>, _>>()?;
    if identifiers.is_empty() {
        return Err(Error::Malformed("criterion's identifiers"));
    }
    Ok(identifiers)
}

/// The service `element` is, its periods in the order of their instants,
/// of those from one instant the latest alone; `None` where none of its
/// periods is of a kind the anchors keep.
fn service(element: &Element) -> Result<Option<Service>, Error> {
    let information = element
        .child(Space::Tsl, "ServiceInformation")
        .ok_or(Error::Malformed("service's information"))?;
    let mut periods = vec![period(information)?];
    if let Some(history) = element.child(Space::Tsl, "ServiceHistory") {
        for instance in history.all(Space::Tsl, "ServiceHistoryInstance") {
            periods.push(period(instance)?);
        }
    }
    if periods.iter().all(|period| period.kind.is_none()) {
        return Ok(None);
    }
    let name = name(information.child(Space::Tsl, "ServiceName"))?;
    // The current status is the latest (TS 119 612, clause 5.6): a history
    // entry after it would judge the service by what it no longer is.
    let current = periods[0].since;
    if periods[1..].iter().any(|period| period.since > current) {
        return Err(Error::History(name));
    }
    // Of the periods from one instant, the one written nearer the current
    // information is the later: the list writes its history newest first
    // (TS 119 612, clause 5.6), so the others held for no instant at all.
    let mut written: Vec<(usize, Period)> = periods.into_iter().enumerate().collect();
    written.sort_by_key(|(at, period)| (period.since, std::cmp::Reverse(*at)));
    let mut periods: Vec<Period> = Vec::with_capacity(written.len());
    for (_, period) in written {
        if periods
            .last()
            .is_some_and(|last| last.since == period.since)
        {
            periods.pop();
        }
        periods.push(period);
    }
    let identities = information
        .child(Space::Tsl, "ServiceDigitalIdentity")
        .map(certificates)
        .transpose()?
        .unwrap_or_default()
        .into_iter()
        .map(Identity::new)
        .collect::<Result<_, _>>()
        .map_err(Error::Identity)?;
    Ok(Some(Service {
        name,
        identities,
        periods,
    }))
}

#[cfg(test)]
mod tests {
    use super::{BOUNDS, Element, Error, period, pinned, service};
    use crate::anchors::{Assert, Criteria, Criterion, KeyUsageBit, Qualifier, Status};

    /// Verifies: REQ-SIGN-154. Technique: example-based testing of the
    /// file's lines and boundary-value analysis of a digest's length.
    /// Oracle: the file's form -- every line not a comment pins a signer,
    /// and a word one digit short or long, or not hexadecimal, pins none.
    #[test]
    fn every_line_of_the_pinned_signers_is_a_digest_and_a_line_amiss_pins_none() {
        let file = include_str!("../data/lotl-signers");
        for line in file
            .lines()
            .filter(|line| !line.starts_with('#') && !line.is_empty())
        {
            assert!(pinned(line).is_some(), "{line}");
        }
        let whole = "d2064fdd70f6982dcc516b86d9d5c56aea939417c624b2e478c0b29de54f8474";
        assert_eq!(
            pinned(&format!("{whole} 1000 Citizen CA"))
                .map(atomos_hexadecimal::encode)
                .as_deref(),
            Some(whole)
        );
        let digits = |count: usize| whole.chars().take(count).collect::<String>();
        for amiss in [
            digits(63),
            digits(62),
            format!("{whole}0"),
            format!("{whole}00"),
            format!("g{}", whole.chars().skip(1).collect::<String>()),
            format!("# {whole}"),
            String::new(),
        ] {
            assert_eq!(pinned(&amiss), None, "{amiss}");
        }
    }

    /// A service of `information`'s status and instant, with the history
    /// `history`, each a status's word and an instant, newest first.
    fn written(information: (&str, &str), history: &[(&str, &str)]) -> Element {
        let period = |(status, since): (&str, &str)| {
            format!(
                "<ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/CA/QC</ServiceTypeIdentifier>\
                 <ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/{status}</ServiceStatus>\
                 <StatusStartingTime>{since}</StatusStartingTime>"
            )
        };
        let mut instances = String::new();
        for &instance in history {
            instances.push_str("<ServiceHistoryInstance>");
            instances.push_str(&period(instance));
            instances.push_str("</ServiceHistoryInstance>");
        }
        let text = format!(
            "<TSPService xmlns=\"http://uri.etsi.org/02231/v2#\"><ServiceInformation>{}\
             <ServiceName><Name>S</Name></ServiceName></ServiceInformation>\
             <ServiceHistory>{instances}</ServiceHistory></TSPService>",
            period(information)
        );
        atomos_xml::read(text.as_bytes(), &BOUNDS).expect("read")
    }

    /// Verifies: REQ-SIGN-155. Technique: equivalence partitioning of the
    /// periods from one instant -- the current information's with a
    /// history entry's, two history entries' of different statuses -- the
    /// statuses chosen to differ, so that keeping the wrong one shows.
    /// Oracle: TS 119 612 clause 5.6, the history written newest first --
    /// of two entries from one instant, the one nearer the current
    /// information was written later and holds.
    #[test]
    fn of_two_periods_from_one_instant_the_one_written_nearer_the_current_information_holds() {
        let element = written(
            ("granted", "2020-01-01T00:00:00Z"),
            &[
                ("undersupervision", "2020-01-01T00:00:00Z"),
                ("withdrawn", "2019-01-01T00:00:00Z"),
                ("accredited", "2019-01-01T00:00:00Z"),
            ],
        );
        let service = service(&element).expect("read").expect("kept");
        let statuses: Vec<Status> = service.periods.iter().map(|period| period.status).collect();
        assert_eq!(statuses, [Status::Withdrawn, Status::Granted]);
    }

    /// Verifies: REQ-SIGN-155. Technique: example-based testing of the
    /// clause 5.6 order. Oracle: TS 119 612 -- the current status is the
    /// latest, so a history entry after it refuses the service by name.
    #[test]
    fn a_history_entry_after_the_current_status_refuses_the_service() {
        let element = written(
            ("granted", "2020-01-01T00:00:00Z"),
            &[("withdrawn", "2021-01-01T00:00:00Z")],
        );
        let refused = service(&element).expect_err("refused");
        assert!(
            matches!(&refused, Error::History(name) if name == "S"),
            "{refused:?}"
        );
    }

    /// The period of a granted CA/QC service whose qualifications are
    /// `elements`, `q:QualificationElement`s.
    fn qualified(elements: &str) -> Result<crate::anchors::Period, Error> {
        let text = format!(
            "<ServiceInformation xmlns=\"http://uri.etsi.org/02231/v2#\" \
             xmlns:q=\"http://uri.etsi.org/TrstSvc/SvcInfoExt/eSigDir-1999-93-EC-TrustedList/#\" \
             xmlns:a=\"http://uri.etsi.org/02231/v2/additionaltypes#\" \
             xmlns:x=\"http://uri.etsi.org/01903/v1.3.2#\">\
             <ServiceTypeIdentifier>http://uri.etsi.org/TrstSvc/Svctype/CA/QC</ServiceTypeIdentifier>\
             <ServiceStatus>http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted</ServiceStatus>\
             <StatusStartingTime>2020-01-01T00:00:00Z</StatusStartingTime>\
             <ServiceInformationExtensions><Extension Critical=\"true\">\
             <q:Qualifications>{elements}</q:Qualifications></Extension>\
             </ServiceInformationExtensions></ServiceInformation>"
        );
        let element: Element = atomos_xml::read(text.as_bytes(), &BOUNDS).expect("read");
        period(&element)
    }

    /// A qualification of `qualifiers` and `criteria`, as a list writes it.
    fn element(qualifiers: &str, criteria: &str) -> String {
        format!(
            "<q:QualificationElement><q:Qualifiers>{qualifiers}</q:Qualifiers>{criteria}</q:QualificationElement>"
        )
    }

    /// The qualifier `word`, as a list writes it.
    fn qualifier(word: &str) -> String {
        format!("<q:Qualifier uri=\"http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/{word}\"/>")
    }

    /// A policy set of `identifiers`, as a list writes it.
    fn policies(identifiers: &[&str]) -> String {
        let mut out = String::from("<q:PolicySet>");
        for identifier in identifiers {
            out.push_str("<q:PolicyIdentifier><x:Identifier>");
            out.push_str(identifier);
            out.push_str("</x:Identifier></q:PolicyIdentifier>");
        }
        out.push_str("</q:PolicySet>");
        out
    }

    /// Verifies: REQ-SIGN-155. Technique: example-based testing of one
    /// qualification holding every kind of criterion and every spelling of
    /// an identifier. Oracle: TS 119 612 clause 5.5.9.2 -- the qualifiers in
    /// order, the assertion, each criterion, the descriptions passed over,
    /// an object identifier's `urn:oid:` and `oid:` taken away and its
    /// whitespace at the ends, any other identifier kept as written.
    #[test]
    fn a_qualification_is_read_with_every_criterion() {
        let criteria = format!(
            "<q:CriteriaList assert=\"atLeastOne\"><q:Description>words</q:Description>\
             <q:KeyUsage><q:KeyUsageBit name=\"nonRepudiation\">true</q:KeyUsageBit>\
             <q:KeyUsageBit name=\"keyCertSign\"> false </q:KeyUsageBit></q:KeyUsage>\
             {}<q:CriteriaList>{}</q:CriteriaList><q:otherCriteriaList>\
             <a:ExtendedKeyUsage><a:KeyPurposeId><x:Identifier>1.3.6.1.5.5.7.3.4</x:Identifier>\
             </a:KeyPurposeId></a:ExtendedKeyUsage><a:CertSubjectDNAttribute><a:AttributeOID>\
             <x:Identifier>2.5.4.97</x:Identifier></a:AttributeOID></a:CertSubjectDNAttribute>\
             </q:otherCriteriaList></q:CriteriaList>",
            policies(&["urn:oid:1.2.3", " oid:1.2.4 ", "urn:x:policy"]),
            policies(&["1.2.5"]),
        );
        let period = qualified(&element(
            &format!("{}{}", qualifier("QCStatement"), qualifier("QCForESig")),
            &criteria,
        ))
        .expect("read");
        assert_eq!(
            period.qualifications.len(),
            1,
            "{:?}",
            period.qualifications
        );
        let qualification = period.qualifications.first().expect("one qualification");
        assert_eq!(
            qualification.qualifiers,
            [Qualifier::Statement, Qualifier::ForSignatures]
        );
        let text =
            |identifiers: &[&str]| identifiers.iter().map(|text| (*text).to_owned()).collect();
        assert_eq!(
            qualification.criteria,
            Criteria {
                assert: Assert::AtLeastOne,
                criteria: vec![
                    Criterion::KeyUsage(vec![
                        (KeyUsageBit::NonRepudiation, true),
                        (KeyUsageBit::KeyCertSign, false),
                    ]),
                    Criterion::Policies(text(&["1.2.3", "1.2.4", "urn:x:policy"])),
                    Criterion::Criteria(Criteria {
                        assert: Assert::All,
                        criteria: vec![Criterion::Policies(text(&["1.2.5"]))],
                    }),
                    Criterion::ExtendedKeyUsages(text(&["1.3.6.1.5.5.7.3.4"])),
                    Criterion::SubjectAttributes(text(&["2.5.4.97"])),
                ],
            }
        );
    }

    /// Verifies: REQ-SIGN-155. Technique: fault injection, one
    /// qualification per way it can be amiss. Oracle: fail closed -- what
    /// cannot be judged refuses the list by name, never passed over.
    #[test]
    fn a_qualification_amiss_refuses_the_list_by_name() {
        let statement = qualifier("QCStatement");
        let criteria = |inner: &str| format!("<q:CriteriaList>{inner}</q:CriteriaList>");
        let bits = |bits: &str| criteria(&format!("<q:KeyUsage>{bits}</q:KeyUsage>"));
        let cases = [
            (
                element(&qualifier("QCSometimes"), &criteria("")),
                "QCSometimes",
            ),
            (element("<q:Qualifier/>", &criteria("")), "not judged"),
            (element("", &criteria("")), "qualification's qualifiers"),
            (element(&statement, ""), "qualification's criteria"),
            (
                element(&statement, "<q:CriteriaList assert=\"some\"/>"),
                "criteria's assertion",
            ),
            (element(&statement, &bits("")), "key usage"),
            (
                element(
                    &statement,
                    &bits("<q:KeyUsageBit name=\"all\">true</q:KeyUsageBit>"),
                ),
                "key usage",
            ),
            (
                element(
                    &statement,
                    &bits("<q:KeyUsageBit name=\"crlSign\">yes</q:KeyUsageBit>"),
                ),
                "key usage",
            ),
            (
                element(&statement, &criteria(&policies(&[]))),
                "criterion's identifiers",
            ),
            (
                element(&statement, &criteria(&policies(&[" "]))),
                "criterion's identifier",
            ),
            (
                element(&statement, &criteria(&policies(&["1.2 3"]))),
                "criterion's identifier",
            ),
            (
                element(
                    &statement,
                    &criteria(
                        "<q:PolicySet><q:PolicyIdentifier><o:Identifier xmlns:o=\"urn:other\">\
                         1.2.3</o:Identifier></q:PolicyIdentifier></q:PolicySet>",
                    ),
                ),
                "criterion's identifier",
            ),
            (
                element(&statement, &criteria("<q:Whatever/>")),
                "`Whatever`",
            ),
            (
                element(
                    &statement,
                    &criteria("<q:otherCriteriaList><a:Other/></q:otherCriteriaList>"),
                ),
                "`Other`",
            ),
        ];
        for (elements, wanted) in cases {
            let refused = qualified(&elements).expect_err("refused");
            let said = atomos_error::said(&refused);
            assert!(said.contains(wanted), "{elements}: {said}");
        }
    }
}
