// SPDX-License-Identifier: Apache-2.0

//! The organisation's own certificate authorities a project names, which
//! every machine of it trusts (the owner, 2026-12-23 06:52,
//! D-20261223-0652-4) for the project's own domain alone
//! (D-20261224-1413-11): `authorities` in the project file, each the
//! certificate in PEM -- written in the file, or read from a PEM file of
//! the project's by a variable's `file` (decision 0282), as every value
//! given from a file is.
//!
//! Each is judged by `atomos-pki`'s reader of an organisation's authority
//! ([`atomos_pki::organisation`]): one certificate alone, no private key,
//! an authority, not ended, its key of 128 bits of security at the least.
//! What it counts for is not a field: the project's domain, which every
//! certificate it signed is held to by the anchor atomos makes for it,
//! however far its own constraints reach -- narrowed to what they leave of
//! it where they are narrower, and refused where they leave nothing -- and
//! which Chromium is told by its policy. A domain is therefore needed
//! beside it.
//!
//! The authorities count for the people's programs alone -- their browser
//! and their own tools; containers not yet (roadmap M18.53) -- never for
//! atomos's own fetches, which validate against the public roots alone
//! (Q-568), nor for Java's keystore, whose verifier ignores name
//! constraints.

use atomos_pki::domain::ProjectDomain;
use atomos_yaml::Spanned;

use crate::error::{Error, Invalid, Location};
use crate::schema::at;

/// The field, as the project file writes it.
pub const FIELD: &str = "authorities";

/// One authority a machine of the project trusts, as the project names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Authority {
    /// Its certificate, in PEM, as written.
    pub certificate: String,
    /// Its subject's common name, as a person reads it.
    pub name: String,
    /// Its fingerprint, the SHA-256 of its DER in pairs of upper-case
    /// hexadecimal digits with colons.
    pub fingerprint: String,
    /// When it ends, in seconds since 1970.
    pub ends: i64,
    /// The project's domain, which it is held to.
    pub domain: String,
    /// The DNS subtrees it counts for: the domain, or the narrower ones
    /// within it its own name constraints permit -- a leading dot for the
    /// names below one alone ([`atomos_pki::domain::Held::names`]).
    pub names: Vec<String>,
    /// Where it is written in the project file.
    pub entered: Location,
    /// The anchor atomos made for it and its cross-certificate, in PEM, as
    /// kept beside the project's keys and bound by the command that reads
    /// the project from beside it: none where the build has not made them
    /// yet.
    pub constrained: Option<String>,
}

impl Authority {
    /// Its fingerprint without colons, in lower case: what the files atomos
    /// writes of it are named by.
    #[must_use]
    pub fn file_stem(&self) -> String {
        self.fingerprint.replace(':', "").to_ascii_lowercase()
    }

    /// The files its anchor and its cross-certificate are laid in, in that
    /// order, among the machine's own roots beside the instance's
    /// ([`crate::project::Trust::FILE`]): where the trust module writes them
    /// and a development environment reads them.
    #[must_use]
    pub fn laid_in(&self) -> [String; 2] {
        let stem = self.file_stem();
        [
            format!("{LOCAL}/atomos-authority-{stem}-anchor.crt"),
            format!("{LOCAL}/atomos-authority-{stem}.crt"),
        ]
    }
}

/// The directory of the machine's own roots, which Debian's
/// `update-ca-certificates` reads beside the distribution's.
const LOCAL: &str = "/usr/local/share/ca-certificates";

/// The moment the project is read at, in seconds since 1970, by this
/// computer's clock: what an authority's days, and its pair's, are judged
/// against.
#[must_use]
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            i64::try_from(since.as_secs()).unwrap_or(i64::MAX)
        })
}

/// The refusal of `written` as an authority, at its line.
fn refused(path: &str, location: Location, problem: String, found: String) -> Error {
    Invalid {
        path: path.to_owned(),
        location,
        field: FIELD.to_owned(),
        problem,
        expected: "the certificate of an authority of the organisation's, in PEM, alone: \
                   -----BEGIN CERTIFICATE----- ... -----END CERTIFICATE-----"
            .to_owned(),
        found,
        remedy: "give the certificate of the authority whose certificates the project's machines \
                 are to trust, and nothing else -- written here, or read from its PEM file by a \
                 variable's `file`"
            .to_owned(),
    }
    .at()
}

/// `written`, each an authority the project's machines trust, judged at
/// `now`, seconds since 1970, in a project whose domain is `domain`: every
/// one read alone, held to the domain, and none named twice.
///
/// # Errors
///
/// An authority in a project with no domain, which it would count for;
/// one that is no authority to trust, at its line, saying why; and one
/// named twice, at the second.
pub fn read(
    path: &str,
    written: &[Spanned<String>],
    domain: Option<&Spanned<String>>,
    now: i64,
) -> Result<Vec<Authority>, Error> {
    let Some(first) = written.first() else {
        return Ok(Vec::new());
    };
    let Some(domain) = domain else {
        return Err(Invalid {
            path: path.to_owned(),
            location: at(first),
            field: FIELD.to_owned(),
            problem: "an organisation's authority in a project with no domain".to_owned(),
            expected: "a `domain:` beside it".to_owned(),
            found: "no domain".to_owned(),
            remedy: "write the project's domain: an organisation's authority counts for it and \
                     every name below it alone (D-20261224-1413-11)"
                .to_owned(),
        }
        .at());
    };
    let mut read: Vec<Authority> = Vec::with_capacity(written.len());
    for pem in written {
        let authority =
            atomos_pki::organisation::Authority::read(&pem.value, now).map_err(|why| {
                refused(
                    path,
                    at(pem),
                    format!(
                        "not an authority the machines can trust: {}",
                        atomos_error::said(&why)
                    ),
                    format!("{} PEM block(s)", pem.value.matches("-----BEGIN ").count()),
                )
            })?;
        let unheld = |why: &dyn std::error::Error| {
            refused(
                path,
                at(pem),
                format!(
                    "{} cannot be held to the project's domain {}: {}",
                    authority.name(),
                    domain.value,
                    atomos_error::said(why)
                ),
                "an authority constrained to other names".to_owned(),
            )
        };
        let project = ProjectDomain::read(&domain.value).map_err(|why| unheld(&why))?;
        let held = authority.held(&project).map_err(|why| unheld(&why))?;
        if read
            .iter()
            .any(|earlier| earlier.fingerprint == authority.fingerprint())
        {
            return Err(refused(
                path,
                at(pem),
                format!(
                    "{} is named a second time, by its fingerprint {}",
                    authority.name(),
                    authority.fingerprint()
                ),
                "the same certificate again".to_owned(),
            ));
        }
        read.push(Authority {
            certificate: pem.value.clone(),
            name: authority.name().to_owned(),
            fingerprint: authority.fingerprint().to_owned(),
            ends: authority.ends(),
            domain: domain.value.to_ascii_lowercase(),
            names: held.names().to_vec(),
            entered: at(pem),
            constrained: None,
        });
    }
    Ok(read)
}

/// Why an organisation's authority is not trusted yet, in one sentence: what
/// `validate` and a build say where a project names one
/// ([`held_back`]).
pub const NOT_YET: &str = "a program that checks a certificate by OpenSSL, curl among them, would \
                           accept a name outside the project's domain below this authority, so it \
                           is not trusted until that is closed";

/// Every organisation's authority of `config`, the file at `path`'s,
/// refused as `validate` and a build read it, at the first one's line
/// ([`NOT_YET`]; the coordinator's ruling of 2027-01-02 07:51, decision
/// 0391): OpenSSL takes a certificate below a constrained authority whose
/// common name, where no DNS name stands beside it, lies outside the
/// constraint, and curl with it (272a52b452d3). Until atomos holds every
/// verifier to the domain, no image carries one. Reading the project still
/// reads each, as [`read`] does: the refusal is the commands'.
///
/// # Errors
///
/// [`Error::Invalid`] at the first authority's line, where the project
/// names one.
pub fn held_back(config: &crate::schema::Config, path: &str) -> Result<(), Error> {
    let Some(first) = config.authorities.first() else {
        return Ok(());
    };
    let named = config.authorities.len();
    Err(Invalid {
        path: path.to_owned(),
        location: first.entered,
        field: FIELD.to_owned(),
        problem: format!("the organisation's authority {}: {NOT_YET}", first.name),
        expected: "no organisation's authority, until atomos holds every program's check to the \
                   project's domain"
            .to_owned(),
        found: if named == 1 {
            "one authority".to_owned()
        } else {
            format!("{named} authorities")
        },
        remedy: "take `authorities` out of the project's file: the project's own names are \
                 trusted by the instance's root meanwhile"
            .to_owned(),
    }
    .at())
}

/// Where the browser's managed policy of the authorities it trusts beyond
/// its own root store lies: Chromium reads every file of the directory, and
/// no bundle of the machine's.
pub const BROWSER_POLICY: &str = "/etc/chromium/policies/managed/atomos-authorities.json";

/// The addresses a certificate the browser is told counts for: none -- each
/// family's one unspecified address, which no server has (RFC 4291 2.5.2,
/// RFC 1122 3.2.1.3) -- since a constraint of names alone leaves a
/// certificate for an address unconstrained (RFC 5280 4.2.1.10), and the
/// anchor atomos makes excludes every address too.
const NO_ADDRESS: [&str; 2] = ["0.0.0.0/32", "::/128"];

/// The browser's managed policy on the image `config` describes, where it
/// carries the browser -- a desktop session's, or a kiosk's that shows a
/// page -- and its project has a domain and something of its own to
/// trust: the instance's root and each organisation's authority, in that
/// order, for the domain alone -- each certificate's DER in base64 with the
/// names it permits, the domain's or an authority's
/// ([`Authority::names`]), and no address but each family's unspecified
/// one, as Chromium's `CACertificatesWithConstraints` takes them, every
/// name below a name it permits permitted with it. None elsewhere.
///
/// # Errors
///
/// A certificate OpenSSL cannot read, which the project's reading read
/// before.
pub fn browser_policy(
    config: &crate::schema::Config,
) -> Result<Option<String>, atomos_cryptography::Refused> {
    let root = config
        .trust
        .as_ref()
        .and_then(|trust| trust.root.as_deref());
    let (Some(domain), true) = (config.domain.as_ref(), carries_the_browser(config)) else {
        return Ok(None);
    };
    let domain = [domain.value.to_ascii_lowercase()];
    let instance = root.map(|root| (root, &domain[..]));
    let certificates: Vec<(&str, &[String])> = instance
        .into_iter()
        .chain(
            config
                .authorities
                .iter()
                .map(|authority| (authority.certificate.as_str(), &authority.names[..])),
        )
        .collect();
    if certificates.is_empty() {
        return Ok(None);
    }
    let mut entries = Vec::with_capacity(certificates.len());
    for (pem, names) in certificates {
        let certificate = atomos_cryptography::certificate::Certificate::read_pem(pem.as_bytes())?;
        entries.push(atomos_json::json!({
            "certificate": atomos_cryptography::base64::encode(&certificate.der()?),
            "constraints": {
                "permitted_dns_names": names,
                "permitted_cidrs": NO_ADDRESS,
            },
        }));
    }
    let policy = atomos_json::json!({ "CACertificatesWithConstraints": entries });
    Ok(Some(format!("{policy:#}\n")))
}

/// Whether the image `config` describes carries the browser: a desktop
/// session's, whose pages open in it, or a kiosk's that shows a page --
/// what the desktop and kiosk modules install it for, and what its policy
/// is written for.
fn carries_the_browser(config: &crate::schema::Config) -> bool {
    config.desktop.is_some()
        || config
            .kiosk
            .as_ref()
            .is_some_and(|kiosk| kiosk.value.url.is_some())
}
