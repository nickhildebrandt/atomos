// SPDX-License-Identifier: Apache-2.0

//! The trust anchors of signatures as an image ships them: the EU's trusted
//! lists as their verified signatures vouched for them at build -- each
//! territory's providers, each provider's services of the kinds a
//! signature is validated by, each service's certificates and its status
//! from the instant it had it on, with the qualifications a list adds to
//! it ([`Anchors`]) -- the territories whose list the build could not take,
//! by name, and the organisation's own certificate authorities beside them.
//!
//! The file is plain text, a line a fact, written by [`Anchors::written`]
//! and read by [`Anchors::read`], the one reader at run time: no XML is
//! read once the image is built.
//!
//! ```text
//! atomos-trust-anchors
//! lotl <sequence> <issued> <next update or ->
//! territory <code> <sequence> <issued> <next update or ->
//! provider <name>
//! service <name>
//! identity <certificate, DER in base64>
//! period <since> <status> <kind or other> [<usage>...]
//! qualification <qualifier>...
//! criteria <all, atLeastOne or none>
//! keyusage <bit>=<true or false>...
//! policies <identifier>...
//! extendedkeyusages <identifier>...
//! subjectattributes <identifier>...
//! end
//! missing <code>
//! organisation <certificate, DER in base64>
//! ```
//!
//! A territory's lines follow the `lotl` line, a provider's its territory's,
//! a service's its provider's, and a service's periods are in the order of
//! their instants. A period's qualifications follow it, each its
//! qualifiers and then its criteria: a `criteria` line, the criteria in
//! it -- criteria of their own among them -- and an `end` line. The
//! territories whose list is missing follow the territories; the
//! organisation's certificates come last.
//!
//! [`Anchors::judged`] judges a certificate's issuer by the status its
//! service had at an instant: a certificate is qualified only by a service
//! whose status was *granted* at the signing time (REQ-SIGN-155) -- before
//! eIDAS applied, one of the statuses ETSI TS 119 615 counts as granted --
//! and it is said to be unknown, never not granted, where the issuer's
//! territory's list is missing (REQ-SIGN-158).

use std::fmt::Write as _;

use atomos_cryptography::Refused;
use atomos_cryptography::certificate::Certificate;

use crate::instant::Instant;

/// The first line of the file.
const HEADER: &str = "atomos-trust-anchors";

/// The most bytes the file may have.
pub const MOST: usize = 64 << 20;

/// When eIDAS applied, 2016-07-01T00:00:00Z: the statuses before it are
/// judged as ETSI TS 119 615 maps them.
pub const EIDAS: Instant = Instant(1_467_331_200);

/// What a list's issue says of it (ETSI TS 119 612, clauses 5.3.2, 5.3.14
/// and 5.3.15).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Issue {
    /// Its sequence number.
    pub sequence: u64,
    /// When it was issued.
    pub issued: Instant,
    /// When it is to be issued again at the latest; `None` for a list
    /// closed for good.
    pub next_update: Option<Instant>,
}

/// The anchors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Anchors {
    /// The EU's list of the lists the territories' lists were vouched for
    /// by.
    pub lotl: Issue,
    /// The territories' lists.
    pub territories: Vec<Territory>,
    /// The territories the list of the lists points at whose list the
    /// build could not take: not fetched, refused or out of date.
    pub missing: Vec<String>,
    /// The organisation's own certificate authorities.
    pub organisation: Vec<Identity>,
}

/// A certificate of the anchors: its DER, and the digest of its key, read
/// once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// Its DER.
    der: Vec<u8>,
    /// The SHA-256 of its public key, its `SubjectPublicKeyInfo`.
    key: [u8; 32],
}

impl Identity {
    /// The certificate `der` is.
    ///
    /// # Errors
    ///
    /// [`Refused`], where it is no certificate atomos reads.
    pub fn new(der: Vec<u8>) -> Result<Self, Refused> {
        let key = Certificate::read_der(&der)?.key_digest()?;
        Ok(Self { der, key })
    }

    /// Its DER.
    #[must_use]
    pub fn der(&self) -> &[u8] {
        &self.der
    }
}

/// A territory's trusted list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Territory {
    /// The territory, as the list's scheme names it: ISO 3166-1's two
    /// letters, `EL` for Greece and `UK` as the EU writes them.
    pub code: String,
    /// The list's issue.
    pub issue: Issue,
    /// Its trust service providers.
    pub providers: Vec<Provider>,
}

/// A trust service provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Provider {
    /// Its name, in English where the list gives one.
    pub name: String,
    /// Its services the anchors keep.
    pub services: Vec<Service>,
}

/// A trust service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    /// Its name, in English where the list gives one.
    pub name: String,
    /// Its certificates.
    pub identities: Vec<Identity>,
    /// What it was from each instant on, in the order of their instants.
    pub periods: Vec<Period>,
}

/// What a service was from an instant on, until the next period's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Period {
    /// From when.
    pub since: Instant,
    /// Its status.
    pub status: Status,
    /// Its kind; `None` for one the anchors do not keep.
    pub kind: Option<Kind>,
    /// What it was for, where the list says (its additional service
    /// information).
    pub usages: Vec<Usage>,
    /// The qualifications the list adds to it (ETSI TS 119 612, clause
    /// 5.5.9.2): what its certificates are, by criteria they meet.
    pub qualifications: Vec<Qualification>,
}

/// A qualification: qualifiers, said of each certificate of the service
/// that meets the criteria.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Qualification {
    /// What is said of such a certificate.
    pub qualifiers: Vec<Qualifier>,
    /// Which certificates.
    pub criteria: Criteria,
}

/// Criteria, and how many of them a certificate is to meet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Criteria {
    /// All, at least one, or none.
    pub assert: Assert,
    /// The criteria.
    pub criteria: Vec<Criterion>,
}

/// A criterion a certificate meets or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Criterion {
    /// Its key usage has each bit set or clear as said.
    KeyUsage(Vec<(KeyUsageBit, bool)>),
    /// It names each of the certificate policies.
    Policies(Vec<String>),
    /// Its extended key usage names each of the key purposes.
    ExtendedKeyUsages(Vec<String>),
    /// Its subject names an attribute of each of the types.
    SubjectAttributes(Vec<String>),
    /// It meets criteria of their own.
    Criteria(Criteria),
}

/// An enum of the words a list writes: each variant with its word, the
/// tail of its URI after the prefix every one shares (empty for a word a
/// list writes alone), and the ways from a word and a URI to it.
macro_rules! uri_words {
    ($(#[$meta:meta])* $name:ident, $prefix:literal, { $($(#[$variant_meta:meta])* $variant:ident => $word:literal,)+ }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub enum $name {
            $($(#[$variant_meta])* $variant,)+
        }

        impl $name {
            /// Every one, in order.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            /// The URI's prefix every one shares.
            pub const PREFIX: &'static str = $prefix;

            /// Its word: its URI's tail, as the file writes it.
            #[must_use]
            pub const fn word(self) -> &'static str {
                match self {
                    $(Self::$variant => $word,)+
                }
            }

            /// The one whose word is `word`.
            #[must_use]
            pub fn of_word(word: &str) -> Option<Self> {
                Self::ALL.iter().copied().find(|known| known.word() == word)
            }

            /// The one `uri` names.
            #[must_use]
            pub fn of_uri(uri: &str) -> Option<Self> {
                uri.strip_prefix(Self::PREFIX).and_then(Self::of_word)
            }
        }
    };
}

uri_words!(
    /// A service's status (ETSI TS 119 612, clause 5.5.4 and annex D; the
    /// statuses before eIDAS applied, 1 July 2016, among them).
    Status,
    "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/",
    {
        /// Granted: qualified under eIDAS.
        Granted => "granted",
        /// Withdrawn.
        Withdrawn => "withdrawn",
        /// Recognised at national level.
        RecognisedAtNationalLevel => "recognisedatnationallevel",
        /// Deprecated at national level.
        DeprecatedAtNationalLevel => "deprecatedatnationallevel",
        /// Under supervision, before eIDAS.
        UnderSupervision => "undersupervision",
        /// Supervision in cessation, before eIDAS.
        SupervisionInCessation => "supervisionincessation",
        /// Supervision ceased, before eIDAS.
        SupervisionCeased => "supervisionceased",
        /// Supervision revoked, before eIDAS.
        SupervisionRevoked => "supervisionrevoked",
        /// Accredited, before eIDAS.
        Accredited => "accredited",
        /// Accreditation ceased, before eIDAS.
        AccreditationCeased => "accreditationceased",
        /// Accreditation revoked, before eIDAS.
        AccreditationRevoked => "accreditationrevoked",
        /// Set by national law, before eIDAS.
        SetByNationalLaw => "setbynationallaw",
        /// Deprecated by national law, before eIDAS.
        DeprecatedByNationalLaw => "deprecatedbynationallaw",
    }
);

uri_words!(
    /// A kind of service the anchors keep: those a signature, its
    /// certificate's status and its time stamps are validated by (ETSI TS
    /// 119 612, clause 5.5.1.1).
    Kind,
    "http://uri.etsi.org/TrstSvc/Svctype/",
    {
        /// Issues qualified certificates.
        QualifiedCertificates => "CA/QC",
        /// A national root of qualified certificates.
        NationalRoot => "NationalRootCA-QC",
        /// Answers OCSP of qualified certificates.
        QualifiedStatusByOcsp => "Certstatus/OCSP/QC",
        /// Issues CRLs of qualified certificates.
        QualifiedStatusByCrl => "Certstatus/CRL/QC",
        /// Issues qualified electronic time stamps.
        QualifiedTimeStamps => "TSA/QTST",
        /// Issues time stamps of qualified certificates.
        TimeStampsOfQualifiedCertificates => "TSA/TSS-QC",
        /// Issues time stamps of advanced and qualified signatures.
        TimeStampsOfSignatures => "TSA/TSS-AdESQCandQES",
    }
);

uri_words!(
    /// What a service's certificates are for (ETSI TS 119 612, clause
    /// 5.5.9.4).
    Usage,
    "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/",
    {
        /// Electronic signatures.
        Signatures => "ForeSignatures",
        /// Electronic seals.
        Seals => "ForeSeals",
        /// Website authentication.
        WebsiteAuthentication => "ForWebSiteAuthentication",
    }
);

uri_words!(
    /// What a qualification says of a certificate (ETSI TS 119 612, clause
    /// 5.5.9.2.3).
    Qualifier,
    "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/",
    {
        /// Its private key is on a secure signature creation device.
        WithSscd => "QCWithSSCD",
        /// Its private key is on no secure signature creation device.
        NoSscd => "QCNoSSCD",
        /// Its own statements say whether the device is secure.
        SscdAsInCertificate => "QCSSCDStatusAsInCert",
        /// Its private key is on a qualified creation device.
        WithQscd => "QCWithQSCD",
        /// Its private key is on no qualified creation device.
        NoQscd => "QCNoQSCD",
        /// Its own statements say whether the device is qualified.
        QscdAsInCertificate => "QCQSCDStatusAsInCert",
        /// Its qualified device is managed on the signer's behalf.
        QscdManagedOnBehalf => "QCQSCDManagedOnBehalf",
        /// It is issued to a legal person.
        LegalPerson => "QCForLegalPerson",
        /// It is for electronic signatures.
        ForSignatures => "QCForESig",
        /// It is for electronic seals.
        ForSeals => "QCForESeal",
        /// It is for website authentication.
        ForWebsiteAuthentication => "QCForWSA",
        /// It is not qualified.
        NotQualified => "NotQualified",
        /// It is qualified.
        Statement => "QCStatement",
    }
);

uri_words!(
    /// A bit of a certificate's key usage (RFC 5280, section 4.2.1.3), as a
    /// qualification's criteria name it.
    KeyUsageBit,
    "",
    {
        /// `digitalSignature`.
        DigitalSignature => "digitalSignature",
        /// `nonRepudiation`, also called `contentCommitment`.
        NonRepudiation => "nonRepudiation",
        /// `keyEncipherment`.
        KeyEncipherment => "keyEncipherment",
        /// `dataEncipherment`.
        DataEncipherment => "dataEncipherment",
        /// `keyAgreement`.
        KeyAgreement => "keyAgreement",
        /// `keyCertSign`.
        KeyCertSign => "keyCertSign",
        /// `crlSign`.
        CrlSign => "crlSign",
        /// `encipherOnly`.
        EncipherOnly => "encipherOnly",
        /// `decipherOnly`.
        DecipherOnly => "decipherOnly",
    }
);

uri_words!(
    /// How many of their criteria a certificate is to meet (ETSI TS 119
    /// 612, clause 5.5.9.2.2).
    Assert,
    "",
    {
        /// Every one.
        All => "all",
        /// At least one.
        AtLeastOne => "atLeastOne",
        /// None.
        None => "none",
    }
);

impl Status {
    /// Whether a service of this status at `at` counts as granted: granted
    /// itself, or -- before eIDAS applied ([`EIDAS`]) -- under
    /// supervision, in cessation of it, accredited or set by national law,
    /// as ETSI TS 119 615 maps the statuses of then.
    #[must_use]
    pub fn granted_at(self, at: Instant) -> bool {
        match self {
            Self::Granted => true,
            Self::UnderSupervision
            | Self::SupervisionInCessation
            | Self::Accredited
            | Self::SetByNationalLaw => at < EIDAS,
            _ => false,
        }
    }
}

/// A service granted at an instant, and where it stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Grant<'a> {
    /// Its territory's list.
    pub territory: &'a Territory,
    /// Its provider.
    pub provider: &'a Provider,
    /// The service.
    pub service: &'a Service,
    /// Its period at the instant.
    pub period: &'a Period,
}

/// What the anchors say of a certificate's issuer at an instant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Judgment<'a> {
    /// A service of the kind holding the issuer's key was granted then,
    /// and the list adds no qualification to it.
    Granted(Grant<'a>),
    /// A service of the kind holding the issuer's key was granted then,
    /// and the list adds qualifications to it, whose criteria are not
    /// judged yet: the certificate is not said to be qualified.
    Conditional(Grant<'a>),
    /// No service of the kind holding the issuer's key was granted then,
    /// and the issuer's territory's list is among the anchors.
    NotGranted,
    /// The issuer's territory's list is missing from the anchors -- named,
    /// or `None` where the issuer names no country and some list is
    /// missing: nothing is known of it.
    Unknown(Option<String>),
}

atomos_error::error! {
    /// Why the file cannot be read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Unreadable {
        /// More bytes than [`MOST`].
        #[error("the anchors are larger than the {MOST} bytes they may be")]
        Large,
        /// A line that is amiss.
        #[error("line {line} of the anchors {problem}")]
        Line {
            /// The line, from 1.
            line: usize,
            /// What is amiss.
            problem: Problem,
        },
    }
}

atomos_error::error! {
    /// What is amiss in a line of the anchors.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Problem {
        /// It is not the anchors' header.
        #[error("is not the anchors' header")]
        Header,
        /// It is not the list of lists' issue.
        #[error("is not the list of lists' issue")]
        Lotl,
        /// It is no issue of the list of lists.
        #[error("is no issue of the list of lists")]
        LotlIssue,
        /// It has no value.
        #[error("has no value")]
        Value,
        /// It stands after the organisation's certificates.
        #[error("stands after the organisation's certificates")]
        AfterOrganisation,
        /// It is no territory.
        #[error("is no territory")]
        Territory,
        /// It names no territory of two capital letters.
        #[error("names no territory of two capital letters")]
        Code,
        /// It names a territory named before.
        #[error("names a territory named before")]
        Twice,
        /// It is no issue of a territory's list.
        #[error("is no issue of a territory's list")]
        TerritoryIssue,
        /// It names a provider outside a territory.
        #[error("names a provider outside a territory")]
        Provider,
        /// It names a service outside a provider.
        #[error("names a service outside a provider")]
        Service,
        /// It stands outside a service.
        #[error("stands outside a service")]
        OutsideService,
        /// It is a period not after the one before it.
        #[error("is a period not after the one before it")]
        Order,
        /// It begins with no word of the anchors.
        #[error("begins with no word of the anchors")]
        Word,
        /// It names nothing, or with a character of control or a space at an end.
        #[error("names nothing, or with a character of control or a space at an end")]
        Name,
        /// It holds no base64.
        #[error("holds no base64")]
        Base64,
        /// It holds no certificate atomos reads.
        #[error("holds no certificate atomos reads")]
        Certificate,
        /// It is a period from no instant.
        #[error("is a period from no instant")]
        Since,
        /// It is a period of no status.
        #[error("is a period of no status")]
        Status,
        /// It is a period of no kind.
        #[error("is a period of no kind")]
        Kind,
        /// It is a period of a usage the anchors do not know.
        #[error("is a period of a usage the anchors do not know")]
        Usage,
        /// It is a qualification outside a period.
        #[error("is a qualification outside a period")]
        Qualification,
        /// It names a qualifier the anchors do not know.
        #[error("names a qualifier the anchors do not know")]
        Qualifier,
        /// It stands outside a qualification's criteria.
        #[error("stands outside a qualification's criteria")]
        Criteria,
        /// It names no assertion of criteria.
        #[error("names no assertion of criteria")]
        Assert,
        /// It names a bit of a key usage the anchors do not know, or no value
        /// of it.
        #[error("names a bit of a key usage the anchors do not know, or no value of it")]
        KeyUsage,
        /// It names an identifier that is empty or holds a character of
        /// control.
        #[error("names an identifier that is empty or holds a character of control")]
        Identifier,
        /// It ends no criteria.
        #[error("ends no criteria")]
        End,
        /// It stands where criteria are not ended, or ends the file there.
        #[error("stands where criteria are not ended")]
        Unended,
    }
}

impl Service {
    /// Its period at `at`: the last whose instant is not after it; `None`
    /// before its first.
    #[must_use]
    pub fn at(&self, at: Instant) -> Option<&Period> {
        self.periods.iter().rev().find(|period| period.since <= at)
    }
}

/// The territory of a trusted list a certificate's `country` is in: ISO
/// 3166-1's code, but `EL` for Greece and `UK` for the United Kingdom, as
/// the EU's lists write them.
fn territory_of(country: &str) -> &str {
    match country {
        "GR" => "EL",
        "GB" => "UK",
        other => other,
    }
}

impl Anchors {
    /// What the anchors say of `issuer`, the issuer of a certificate, for
    /// a service of `kind` at `at`, the signing time: the service of the
    /// kind whose certificates carry the issuer's key and whose status at
    /// `at` counts as granted ([`Status::granted_at`]) -- a grant with no
    /// qualification, or one whose qualifications are the validator's
    /// still to judge -- else not granted where the issuer's territory's
    /// list is among the anchors, and unknown where it is missing. A
    /// grant's usages ([`Period::usages`]) narrow it further.
    ///
    /// # Errors
    ///
    /// [`Refused`], where the issuer's key cannot be read.
    pub fn judged(
        &self,
        issuer: &Certificate,
        kind: Kind,
        at: Instant,
    ) -> Result<Judgment<'_>, Refused> {
        let key = issuer.key_digest()?;
        for territory in &self.territories {
            for provider in &territory.providers {
                for service in &provider.services {
                    if !service
                        .identities
                        .iter()
                        .any(|identity| identity.key == key)
                    {
                        continue;
                    }
                    let Some(period) = service.at(at) else {
                        continue;
                    };
                    if period.kind != Some(kind) || !period.status.granted_at(at) {
                        continue;
                    }
                    let grant = Grant {
                        territory,
                        provider,
                        service,
                        period,
                    };
                    return Ok(if period.qualifications.is_empty() {
                        Judgment::Granted(grant)
                    } else {
                        Judgment::Conditional(grant)
                    });
                }
            }
        }
        let territory = issuer
            .country()
            .map(|country| territory_of(&country).to_owned());
        Ok(match territory {
            Some(code) if self.missing.contains(&code) => Judgment::Unknown(Some(code)),
            None if !self.missing.is_empty() => Judgment::Unknown(None),
            _ => Judgment::NotGranted,
        })
    }

    /// The file the anchors are.
    #[must_use]
    pub fn written(&self) -> String {
        let mut out = String::new();
        let issue = |issue: &Issue| {
            format!(
                "{} {} {}",
                issue.sequence,
                issue.issued,
                issue
                    .next_update
                    .map_or_else(|| "-".to_owned(), |next| next.to_string())
            )
        };
        let base64 = atomos_cryptography::base64::encode;
        // Writing to a String cannot fail.
        let _ = writeln!(out, "{HEADER}");
        let _ = writeln!(out, "lotl {}", issue(&self.lotl));
        for territory in &self.territories {
            let _ = writeln!(
                out,
                "territory {} {}",
                territory.code,
                issue(&territory.issue)
            );
            for provider in &territory.providers {
                let _ = writeln!(out, "provider {}", provider.name);
                for service in &provider.services {
                    let _ = writeln!(out, "service {}", service.name);
                    for identity in &service.identities {
                        let _ = writeln!(out, "identity {}", base64(&identity.der));
                    }
                    for period in &service.periods {
                        written_period(&mut out, period);
                    }
                }
            }
        }
        for code in &self.missing {
            let _ = writeln!(out, "missing {code}");
        }
        for certificate in &self.organisation {
            let _ = writeln!(out, "organisation {}", base64(&certificate.der));
        }
        out
    }

    /// The anchors the file `text` is.
    ///
    /// # Errors
    ///
    /// [`Unreadable`], naming the line amiss and what is amiss in it.
    pub fn read(text: &str) -> Result<Self, Unreadable> {
        if text.len() > MOST {
            return Err(Unreadable::Large);
        }
        let mut lines = text.lines().enumerate().map(|(at, line)| (at + 1, line));
        let amiss = |line, problem| Unreadable::Line { line, problem };
        match lines.next() {
            Some((_, HEADER)) => {}
            _ => return Err(amiss(1, Problem::Header)),
        }
        let (line, first) = lines.next().unwrap_or((2, ""));
        let lotl = match first.split_once(' ') {
            Some(("lotl", rest)) => issue(rest).ok_or_else(|| amiss(line, Problem::LotlIssue))?,
            _ => return Err(amiss(line, Problem::Lotl)),
        };
        let mut reading = Reading {
            anchors: Self {
                lotl,
                territories: Vec::new(),
                missing: Vec::new(),
                organisation: Vec::new(),
            },
            qualifiers: None,
            open: Vec::new(),
        };
        let mut last = line;
        for (line, text) in lines {
            last = line;
            reading
                .taken(text)
                .map_err(|problem| amiss(line, problem))?;
        }
        if reading.qualifiers.is_some() {
            return Err(amiss(last + 1, Problem::Unended));
        }
        Ok(reading.anchors)
    }
}

/// The lines of `period` and its qualifications, written to `out`.
fn written_period(out: &mut String, period: &Period) {
    let _ = write!(
        out,
        "period {} {} {}",
        period.since,
        period.status.word(),
        period.kind.map_or("other", Kind::word)
    );
    for usage in &period.usages {
        let _ = write!(out, " {}", usage.word());
    }
    out.push('\n');
    for qualification in &period.qualifications {
        out.push_str("qualification");
        for qualifier in &qualification.qualifiers {
            let _ = write!(out, " {}", qualifier.word());
        }
        out.push('\n');
        written_criteria(out, &qualification.criteria);
    }
}

/// The lines of `criteria`, written to `out`.
fn written_criteria(out: &mut String, criteria: &Criteria) {
    let _ = writeln!(out, "criteria {}", criteria.assert.word());
    for criterion in &criteria.criteria {
        let (word, identifiers) = match criterion {
            Criterion::KeyUsage(bits) => {
                out.push_str("keyusage");
                for (bit, set) in bits {
                    let _ = write!(out, " {}={set}", bit.word());
                }
                out.push('\n');
                continue;
            }
            Criterion::Criteria(own) => {
                written_criteria(out, own);
                continue;
            }
            Criterion::Policies(identifiers) => ("policies", identifiers),
            Criterion::ExtendedKeyUsages(identifiers) => ("extendedkeyusages", identifiers),
            Criterion::SubjectAttributes(identifiers) => ("subjectattributes", identifiers),
        };
        let _ = writeln!(out, "{word} {}", identifiers.join(" "));
    }
    out.push_str("end\n");
}

/// The anchors as they are read: what is read so far, and the
/// qualification being read, its qualifiers and its criteria open,
/// innermost last.
struct Reading {
    /// The anchors so far.
    anchors: Anchors,
    /// The qualifiers of the qualification being read.
    qualifiers: Option<Vec<Qualifier>>,
    /// Its criteria not yet ended, innermost last.
    open: Vec<Criteria>,
}

impl Reading {
    /// The line `text` taken into the anchors.
    fn taken(&mut self, text: &str) -> Result<(), Problem> {
        if text == "end" {
            return self.ended();
        }
        let (word, rest) = text.split_once(' ').ok_or(Problem::Value)?;
        match word {
            "criteria" => {
                let assert = Assert::of_word(rest).ok_or(Problem::Assert)?;
                if self.qualifiers.is_none() {
                    return Err(Problem::Criteria);
                }
                self.open.push(Criteria {
                    assert,
                    criteria: Vec::new(),
                });
                return Ok(());
            }
            "keyusage" | "policies" | "extendedkeyusages" | "subjectattributes" => {
                let criterion = criterion(word, rest)?;
                let open = self.open.last_mut().ok_or(Problem::Criteria)?;
                open.criteria.push(criterion);
                return Ok(());
            }
            _ if self.qualifiers.is_some() => return Err(Problem::Unended),
            _ => {}
        }
        let anchors = &mut self.anchors;
        if !anchors.organisation.is_empty() && word != "organisation" {
            return Err(Problem::AfterOrganisation);
        }
        match word {
            "territory" => {
                let (code, issued) = rest.split_once(' ').ok_or(Problem::Territory)?;
                let code = anchors.unnamed(code)?;
                anchors.territories.push(Territory {
                    code,
                    issue: issue(issued).ok_or(Problem::TerritoryIssue)?,
                    providers: Vec::new(),
                });
            }
            "provider" => {
                let territory = anchors.territories.last_mut().ok_or(Problem::Provider)?;
                territory.providers.push(Provider {
                    name: name(rest)?,
                    services: Vec::new(),
                });
            }
            "service" => {
                let provider = anchors
                    .territories
                    .last_mut()
                    .and_then(|territory| territory.providers.last_mut())
                    .ok_or(Problem::Service)?;
                provider.services.push(Service {
                    name: name(rest)?,
                    identities: Vec::new(),
                    periods: Vec::new(),
                });
            }
            "identity" | "period" | "qualification" => {
                let service = anchors.service().ok_or(Problem::OutsideService)?;
                match word {
                    "identity" => service.identities.push(identity(rest)?),
                    "period" => {
                        let period = period(rest)?;
                        if service
                            .periods
                            .last()
                            .is_some_and(|last| last.since >= period.since)
                        {
                            return Err(Problem::Order);
                        }
                        service.periods.push(period);
                    }
                    _ => {
                        if service.periods.is_empty() {
                            return Err(Problem::Qualification);
                        }
                        let qualifiers = rest
                            .split(' ')
                            .map(|word| Qualifier::of_word(word).ok_or(Problem::Qualifier))
                            .collect::<Result<_, _>>()?;
                        self.qualifiers = Some(qualifiers);
                    }
                }
            }
            "missing" => {
                let code = anchors.unnamed(rest)?;
                anchors.missing.push(code);
            }
            "organisation" => anchors.organisation.push(identity(rest)?),
            _ => return Err(Problem::Word),
        }
        Ok(())
    }

    /// The innermost criteria open ended: taken into the criteria around
    /// them, or, the outermost, into the period as its qualification.
    fn ended(&mut self) -> Result<(), Problem> {
        let criteria = self.open.pop().ok_or(Problem::End)?;
        if let Some(around) = self.open.last_mut() {
            around.criteria.push(Criterion::Criteria(criteria));
            return Ok(());
        }
        let qualifiers = self.qualifiers.take().unwrap_or_default();
        // A qualification is only begun inside a period of a service.
        let period = self
            .anchors
            .service()
            .and_then(|service| service.periods.last_mut())
            .ok_or(Problem::Qualification)?;
        period.qualifications.push(Qualification {
            qualifiers,
            criteria,
        });
        Ok(())
    }
}

impl Anchors {
    /// The service read last.
    fn service(&mut self) -> Option<&mut Service> {
        self.territories
            .last_mut()
            .and_then(|territory| territory.providers.last_mut())
            .and_then(|provider| provider.services.last_mut())
    }

    /// `code`, a territory's of two capital letters named neither as a
    /// territory nor as missing before.
    fn unnamed(&self, code: &str) -> Result<String, Problem> {
        if code.len() != 2 || !code.bytes().all(|byte| byte.is_ascii_uppercase()) {
            return Err(Problem::Code);
        }
        if self
            .territories
            .iter()
            .any(|territory| territory.code == code)
            || self.missing.iter().any(|missing| missing == code)
        {
            return Err(Problem::Twice);
        }
        Ok(code.to_owned())
    }
}

/// The criterion of the line `word` `rest`.
fn criterion(word: &str, rest: &str) -> Result<Criterion, Problem> {
    let identifiers = || {
        rest.split(' ')
            .map(|identifier| {
                if identifier.is_empty() || identifier.chars().any(char::is_control) {
                    Err(Problem::Identifier)
                } else {
                    Ok(identifier.to_owned())
                }
            })
            .collect::<Result<Vec<_>, _>>()
    };
    Ok(match word {
        "keyusage" => Criterion::KeyUsage(
            rest.split(' ')
                .map(|bit| {
                    let (bit, set) = bit.split_once('=').ok_or(Problem::KeyUsage)?;
                    let set = match set {
                        "true" => true,
                        "false" => false,
                        _ => return Err(Problem::KeyUsage),
                    };
                    Ok((KeyUsageBit::of_word(bit).ok_or(Problem::KeyUsage)?, set))
                })
                .collect::<Result<_, _>>()?,
        ),
        "policies" => Criterion::Policies(identifiers()?),
        "extendedkeyusages" => Criterion::ExtendedKeyUsages(identifiers()?),
        _ => Criterion::SubjectAttributes(identifiers()?),
    })
}

/// The issue `text` writes: a sequence number, an instant and an instant
/// or `-`.
fn issue(text: &str) -> Option<Issue> {
    let mut fields = text.split(' ');
    let sequence = fields.next()?.parse().ok()?;
    let issued = Instant::parsed(fields.next()?).ok()?;
    let next_update = match fields.next()? {
        "-" => None,
        next => Some(Instant::parsed(next).ok()?),
    };
    fields.next().is_none().then_some(Issue {
        sequence,
        issued,
        next_update,
    })
}

/// A name: text that is not empty, with no character of control and no
/// space at either end.
fn name(text: &str) -> Result<String, Problem> {
    if text.is_empty() || text.trim() != text || text.chars().any(char::is_control) {
        return Err(Problem::Name);
    }
    Ok(text.to_owned())
}

/// A certificate, its DER written in base64 as the anchors write it --
/// the one text `atomos_cryptography::base64::decode` takes, so no other
/// writing of the same bytes passes: read, and its key's digest taken.
fn identity(text: &str) -> Result<Identity, Problem> {
    let der = atomos_cryptography::base64::decode(text).map_err(|_| Problem::Base64)?;
    Identity::new(der).map_err(|_| Problem::Certificate)
}

/// A period: an instant, a status, a kind or `other`, and usages.
fn period(text: &str) -> Result<Period, Problem> {
    let mut fields = text.split(' ');
    let since = fields
        .next()
        .and_then(|since| Instant::parsed(since).ok())
        .ok_or(Problem::Since)?;
    let status = fields
        .next()
        .and_then(Status::of_word)
        .ok_or(Problem::Status)?;
    let kind = match fields.next() {
        Some("other") => None,
        Some(kind) => Some(Kind::of_word(kind).ok_or(Problem::Kind)?),
        None => return Err(Problem::Kind),
    };
    let usages = fields
        .map(|usage| Usage::of_word(usage).ok_or(Problem::Usage))
        .collect::<Result<_, _>>()?;
    Ok(Period {
        since,
        status,
        kind,
        usages,
        qualifications: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::territory_of;

    /// Verifies: REQ-SIGN-158. Technique: equivalence partitioning of a
    /// country's code -- the two the EU's lists spell otherwise, and any
    /// other. Oracle: the LOTL's own territory codes, `EL` and `UK`.
    #[test]
    fn a_country_is_the_territory_the_eu_s_lists_name_it() {
        assert_eq!(territory_of("GR"), "EL");
        assert_eq!(territory_of("GB"), "UK");
        assert_eq!(territory_of("IS"), "IS");
        assert_eq!(territory_of("EL"), "EL");
    }
}
