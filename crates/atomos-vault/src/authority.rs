// SPDX-License-Identifier: Apache-2.0

//! The internal CA (Q-134, as Q-201 changed it): a root, made once and kept
//! in the vault, and the intermediates the keyring issues from it at every
//! boot.
//!
//! The root signs intermediates and nothing else, and its key lives in the
//! vault on the machine, as one entry, [`ENTRY`], with its certificate and the
//! domain it is for: what `atomos vault ca` makes, and what `atomos-keyring`
//! reads when the vault opens. From it the keyring issues the **servers'**
//! intermediate afresh at every boot -- no stored state, nothing renewed by
//! hand -- which signs what Caddy serves. Here, rather than on either side,
//! because both the command and the keyring link this crate and neither may
//! link the other.
//!
//! What is decided here:
//!
//! - **ECDSA over P-384 with SHA-384** (Q-202), which every TLS client
//!   verifies; an Ed25519 certificate is one browsers do not. Made by OpenSSL,
//!   the one cryptography library (decision 0040).
//! - **The instance's domain, and nothing else** (name constraints): the root
//!   and the servers' intermediate may vouch for names under it alone, so that
//!   trusting the root is trusting it for this instance's names, and a key
//!   taken from the machine issues nothing for anybody else's.
//! - **One intermediate below the root, none below an intermediate**
//!   (`pathLenConstraint` 1 and 0), and each intermediate for one purpose.
//! - **How long each lives**: [`ROOT_DAYS`] and [`INTERMEDIATE_DAYS`] (Q-162,
//!   Q-201), an intermediate never past its root.

use std::time::SystemTime;

use openssl::asn1::{Asn1Integer, Asn1Object, Asn1OctetString, Asn1Time};
use openssl::bn::{BigNum, MsbOption};
use openssl::ec::{EcGroup, EcKey};
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::nid::Nid;
use openssl::pkey::{PKey, Private};
use openssl::x509::extension::{
    AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName,
    SubjectKeyIdentifier,
};
use openssl::x509::{X509, X509Builder, X509Extension, X509NameBuilder};
use secrecy::{ExposeSecret as _, SecretBox, SecretString};

/// The vault entry the root is: its domain, its certificate and its key.
pub const ENTRY: &str = "ca_root";

/// What the keyring gives in the root's name, issued or read from it rather
/// than kept: the root's certificate, and the servers' intermediate's
/// certificate and key. Names no entry the vault holds may have, as every
/// name beginning `ca_` is the CA's.
pub const ROOT_CERTIFICATE: &str = "ca_root_certificate";
/// The servers' intermediate's certificate.
pub const SERVERS_CERTIFICATE: &str = "ca_servers_certificate";
/// The servers' intermediate's key.
pub const SERVERS_KEY: &str = "ca_servers_key";

/// How long the root is good for: ten years (Q-162, Q-201).
pub const ROOT_DAYS: i64 = 3650;

/// How long an intermediate is good for at most: a year, never past its
/// root (Q-201) -- issued again at every boot.
pub const INTERMEDIATE_DAYS: i64 = 365;

/// How far back a certificate is valid from: an hour before it was made, so
/// that a client whose clock is a little behind does not refuse it.
const SKEW: i64 = 60 * 60;

/// A day, in the seconds certificates count in.
const DAY: i64 = 24 * 60 * 60;

/// What could not be made or read.
#[derive(Debug, thiserror::Error)]
#[error("the internal CA: {what}: {why}")]
pub struct Error {
    what: &'static str,
    why: String,
}

/// The root: the domain it vouches for, its certificate and its key.
pub struct Root {
    domain: String,
    certificate: X509,
    key: PKey<Private>,
}

impl std::fmt::Debug for Root {
    /// Without the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Root")
            .field("domain", &self.domain)
            .finish_non_exhaustive()
    }
}

/// An intermediate the root issued: its certificate, which anybody may have,
/// and its key, which only the unit it is given to.
pub struct Issued {
    certificate: String,
    key: SecretString,
    ends: i64,
}

impl std::fmt::Debug for Issued {
    /// Without the key.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Issued")
            .field("certificate", &self.certificate)
            .finish_non_exhaustive()
    }
}

impl Issued {
    /// The certificate, in PEM.
    #[must_use]
    pub fn certificate(&self) -> &str {
        &self.certificate
    }

    /// The key, as PKCS #8 in PEM.
    #[must_use]
    pub fn key(&self) -> &SecretString {
        &self.key
    }

    /// When it ends, in seconds since 1970: what the keyring's watch issues
    /// another before.
    #[must_use]
    pub fn ends(&self) -> i64 {
        self.ends
    }

    /// A certificate for a server of the machine's, under `names` -- each a
    /// name under the instance's domain, which is all this intermediate may
    /// vouch for -- issued by this intermediate at `now`, until it ends: it
    /// is issued again at every start, as the intermediate is (Q-263). Its
    /// certificate is the chain a client is handed, the leaf first and this
    /// intermediate after it.
    ///
    /// # Errors
    ///
    /// [`Error`] if there is no name, if this intermediate or its key do not
    /// read, or if the certificate cannot be made or signed.
    pub fn server(&self, names: &[&str], now: SystemTime) -> Result<Self, Error> {
        let Some(first) = names.first() else {
            return Err(Error {
                what: "issuing a server's certificate",
                why: "it names no server".to_owned(),
            });
        };
        let issuer = X509::from_pem(self.certificate.as_bytes())
            .map_err(failed("reading the servers' intermediate"))?;
        let issuing = PKey::private_key_from_pem(self.key.expose_secret().as_bytes())
            .map_err(failed("reading the servers' intermediate's key"))?;
        let from = seconds(now)? - SKEW;
        let key = key()?;
        let certificate = signed(
            first,
            (from, self.ends),
            &key,
            Some((&issuer, &issuing)),
            Usage::Server,
            |builder| {
                builder.append_extension(BasicConstraints::new().critical().build()?)?;
                builder.append_extension(ExtendedKeyUsage::new().server_auth().build()?)?;
                let mut alternative = SubjectAlternativeName::new();
                for name in names {
                    alternative.dns(name);
                }
                let alternative =
                    alternative.build(&builder.x509v3_context(Some(&issuer), None))?;
                builder.append_extension(alternative)
            },
        )
        .map_err(failed("signing a server's certificate"))?;
        Ok(Self {
            certificate: format!(
                "{}{}",
                pem(&certificate).map_err(failed("writing a server's certificate"))?,
                self.certificate
            ),
            key: SecretString::from(
                String::from_utf8(
                    key.private_key_to_pem_pkcs8()
                        .map_err(failed("writing a server's key"))?,
                )
                .map_err(|_| Error {
                    what: "writing a server's key",
                    why: "it is not text".to_owned(),
                })?,
            ),
            ends: self.ends,
        })
    }

    /// A certificate for a client, `name` -- a device, an account; no name a
    /// server is known by -- issued by this intermediate at `now` for `days`
    /// (Q-180): what an app that issues hands a device, or `atomos` on the
    /// build machine. It outlives the intermediate's certificate, which is
    /// issued again at every boot with the same key (Q-279) and verifies it
    /// as the one before did.
    ///
    /// # Errors
    ///
    /// [`Error`] if this intermediate or its key do not read, or if the
    /// certificate cannot be made or signed.
    pub fn client(&self, name: &str, days: i64, now: SystemTime) -> Result<Self, Error> {
        let issuer = X509::from_pem(self.certificate.as_bytes())
            .map_err(failed("reading a client intermediate"))?;
        let issuing = PKey::private_key_from_pem(self.key.expose_secret().as_bytes())
            .map_err(failed("reading a client intermediate's key"))?;
        let from = seconds(now)? - SKEW;
        let until = from + SKEW + days * DAY;
        let key = key()?;
        let certificate = signed(
            name,
            (from, until),
            &key,
            Some((&issuer, &issuing)),
            Usage::Client,
            |builder| {
                builder.append_extension(BasicConstraints::new().critical().build()?)?;
                builder.append_extension(ExtendedKeyUsage::new().client_auth().build()?)
            },
        )
        .map_err(failed("signing a client's certificate"))?;
        Ok(Self {
            certificate: pem(&certificate).map_err(failed("writing a client's certificate"))?,
            key: SecretString::from(
                String::from_utf8(
                    key.private_key_to_pem_pkcs8()
                        .map_err(failed("writing a client's key"))?,
                )
                .map_err(|_| Error {
                    what: "writing a client's key",
                    why: "it is not text".to_owned(),
                })?,
            ),
            ends: until,
        })
    }
}

/// What a certificate's key may be used for: signing certificates, or
/// proving a server's handshake, or a client's.
#[derive(Clone, Copy)]
enum Usage {
    Authority,
    Server,
    Client,
}

impl Root {
    /// A root nobody has seen before, for the instance `instance` and its
    /// `domain` -- as the configuration's check accepted it, which is what
    /// makes it a name -- valid from `now`.
    ///
    /// # Errors
    ///
    /// [`Error`] if the key cannot be made -- the machine's randomness -- or
    /// the certificate cannot be signed.
    pub fn made(instance: &str, domain: &str, now: SystemTime) -> Result<Self, Error> {
        let from = seconds(now)? - SKEW;
        let key = key()?;
        let certificate = signed(
            &format!("atomos {instance} root"),
            (from, from + ROOT_DAYS * DAY),
            &key,
            None,
            Usage::Authority,
            |builder| {
                within(builder, domain)?;
                builder
                    .append_extension(BasicConstraints::new().critical().ca().pathlen(1).build()?)
            },
        )
        .map_err(failed("signing the root"))?;
        Ok(Self {
            domain: domain.to_owned(),
            certificate,
            key,
        })
    }

    /// The root as [`Root::entry`] wrote it into the vault.
    ///
    /// # Errors
    ///
    /// [`Error`] for an entry that does not begin with the domain, or holds no
    /// certificate or no key, or a key that is not the certificate's.
    pub fn read(entry: &[u8]) -> Result<Self, Error> {
        let unreadable = |why: &str| Error {
            what: "reading the root from the vault",
            why: why.to_owned(),
        };
        let text = std::str::from_utf8(entry).map_err(|_| unreadable("it is not text"))?;
        let (first, _) = text
            .split_once('\n')
            .ok_or_else(|| unreadable("it is one line"))?;
        let domain = first
            .strip_prefix("domain ")
            .filter(|domain| !domain.is_empty())
            .ok_or_else(|| unreadable("its first line names no domain"))?;
        let certificate =
            X509::from_pem(entry).map_err(failed("reading the root's certificate"))?;
        let key = PKey::private_key_from_pem(entry).map_err(failed("reading the root's key"))?;
        let ours = certificate
            .public_key()
            .map(|public| public.public_eq(&key))
            .map_err(failed("reading the root's public key"))?;
        if !ours {
            return Err(unreadable("its key is not its certificate's"));
        }
        Ok(Self {
            domain: domain.to_owned(),
            certificate,
            key,
        })
    }

    /// What the vault keeps of it, as [`ENTRY`]: the domain on a line of its
    /// own, the certificate, and the key -- PKCS #8 in PEM.
    ///
    /// # Errors
    ///
    /// [`Error`] where OpenSSL cannot write either.
    pub fn entry(&self) -> Result<SecretBox<Vec<u8>>, Error> {
        let mut out = format!("domain {}\n", self.domain).into_bytes();
        out.extend(self.certificate()?.into_bytes());
        let key = SecretBox::new(Box::new(
            self.key
                .private_key_to_pem_pkcs8()
                .map_err(failed("writing the root's key"))?,
        ));
        out.extend_from_slice(key.expose_secret());
        Ok(SecretBox::new(Box::new(out)))
    }

    /// The domain it vouches for names under.
    #[must_use]
    pub fn domain(&self) -> &str {
        &self.domain
    }

    /// The certificate, in PEM: what the devices that are to trust it trust.
    ///
    /// # Errors
    ///
    /// [`Error`] where OpenSSL cannot write it.
    pub fn certificate(&self) -> Result<String, Error> {
        pem(&self.certificate).map_err(failed("writing the root's certificate"))
    }

    /// The servers' intermediate, issued now: for names under the domain,
    /// to serve them, from an hour ago for [`INTERMEDIATE_DAYS`] -- or until
    /// the root ends, where that is sooner.
    ///
    /// # Errors
    ///
    /// [`Error`] if its key cannot be made or it cannot be signed.
    pub fn servers(&self, now: SystemTime) -> Result<Issued, Error> {
        self.servers_lasting(now, INTERMEDIATE_DAYS * DAY)
    }

    /// [`Self::servers`], lasting `lasts` seconds from an hour ago, as a
    /// clock an hour behind still takes it -- the long run's short periods
    /// (Q-266), more than that hour -- and never past the root.
    ///
    /// # Errors
    ///
    /// As [`Self::servers`].
    pub fn servers_lasting(&self, now: SystemTime, lasts: i64) -> Result<Issued, Error> {
        let from = seconds(now)? - SKEW;
        let ends = self.ends()?;
        let name = self.named();
        let key = key()?;
        let until = (from + lasts).min(ends);
        let certificate = signed(
            &format!("{name} servers"),
            (from, until),
            &key,
            Some((&self.certificate, &self.key)),
            Usage::Authority,
            |builder| {
                builder.append_extension(
                    BasicConstraints::new().critical().ca().pathlen(0).build()?,
                )?;
                builder.append_extension(ExtendedKeyUsage::new().server_auth().build()?)?;
                within(builder, &self.domain)
            },
        )
        .map_err(failed("signing the servers' intermediate"))?;
        Ok(Issued {
            certificate: pem(&certificate).map_err(failed("writing an intermediate"))?,
            key: SecretString::from(
                String::from_utf8(
                    key.private_key_to_pem_pkcs8()
                        .map_err(failed("writing an intermediate's key"))?,
                )
                .map_err(|_| Error {
                    what: "writing an intermediate's key",
                    why: "it is not text".to_owned(),
                })?,
            ),
            ends: until,
        })
    }

    /// The client intermediate of the app `app` (Q-180, Q-181), issued now
    /// as the servers' is -- from an hour ago for [`INTERMEDIATE_DAYS`], or
    /// until the root ends -- but with a key that is the same at every issue,
    /// derived from the root's for `app` alone (Q-279): what it signed at one
    /// boot verifies at the next, and it vouches for clients alone.
    ///
    /// # Errors
    ///
    /// [`Error`] if its key cannot be derived or it cannot be signed.
    pub fn clients(&self, app: &str, now: SystemTime) -> Result<Issued, Error> {
        let from = seconds(now)? - SKEW;
        let until = (from + INTERMEDIATE_DAYS * DAY).min(self.ends()?);
        let key = derived(&self.key, CLIENTS, app)?;
        let certificate = signed(
            &format!("{} clients of {app}", self.named()),
            (from, until),
            &key,
            Some((&self.certificate, &self.key)),
            Usage::Authority,
            |builder| {
                builder.append_extension(
                    BasicConstraints::new().critical().ca().pathlen(0).build()?,
                )?;
                builder.append_extension(ExtendedKeyUsage::new().client_auth().build()?)?;
                within(builder, &self.domain)
            },
        )
        .map_err(failed("signing a client intermediate"))?;
        Ok(Issued {
            certificate: pem(&certificate).map_err(failed("writing an intermediate"))?,
            key: SecretString::from(
                String::from_utf8(
                    key.private_key_to_pem_pkcs8()
                        .map_err(failed("writing an intermediate's key"))?,
                )
                .map_err(|_| Error {
                    what: "writing an intermediate's key",
                    why: "it is not text".to_owned(),
                })?,
            ),
            ends: until,
        })
    }

    /// The authority of the machine's PostgreSQL's clients (Q-264), issued
    /// now: its own root -- signed by itself, so that the server, which
    /// takes no chain short of a root, trusts it and nothing else of the
    /// instance's -- with a key derived from the root's for it alone, the
    /// same at every issue, as a client intermediate's (Q-279). What it
    /// signed at one boot, or on the build machine, verifies at the next.
    /// Valid from an hour ago for [`INTERMEDIATE_DAYS`], or until the root
    /// ends.
    ///
    /// Beside the instance's root rather than under it: OpenSSL, which the
    /// server verifies with, takes a certificate as an anchor only where it
    /// is a root, and with the instance's root as the anchor every client
    /// intermediate's client -- whatever an app issues -- would be one too.
    ///
    /// # Errors
    ///
    /// [`Error`] if its key cannot be derived or it cannot be signed.
    pub fn postgres_clients(&self, now: SystemTime) -> Result<Issued, Error> {
        let from = seconds(now)? - SKEW;
        let until = (from + INTERMEDIATE_DAYS * DAY).min(self.ends()?);
        let key = derived(&self.key, POSTGRES_CLIENTS, "")?;
        let certificate = signed(
            &format!("{} PostgreSQL clients", self.named()),
            (from, until),
            &key,
            None,
            Usage::Authority,
            |builder| {
                builder.append_extension(
                    BasicConstraints::new().critical().ca().pathlen(0).build()?,
                )?;
                builder.append_extension(ExtendedKeyUsage::new().client_auth().build()?)
            },
        )
        .map_err(failed("signing the PostgreSQL clients' authority"))?;
        Ok(Issued {
            certificate: pem(&certificate).map_err(failed("writing an authority"))?,
            key: SecretString::from(
                String::from_utf8(
                    key.private_key_to_pem_pkcs8()
                        .map_err(failed("writing an authority's key"))?,
                )
                .map_err(|_| Error {
                    what: "writing an authority's key",
                    why: "it is not text".to_owned(),
                })?,
            ),
            ends: until,
        })
    }

    /// The instance's name, as the root's own carries it.
    fn named(&self) -> String {
        let name = self
            .certificate
            .subject_name()
            .entries_by_nid(Nid::COMMONNAME)
            .next()
            .and_then(|entry| entry.data().to_string().ok())
            .unwrap_or_default();
        name.strip_suffix(" root").unwrap_or(&name).to_owned()
    }

    /// When the root ends, in seconds since 1970: what the keyring's watch
    /// counts down to.
    ///
    /// # Errors
    ///
    /// [`Error`] where OpenSSL cannot read the certificate's end.
    pub fn ends(&self) -> Result<i64, Error> {
        let epoch = Asn1Time::from_unix(0).map_err(failed("reading the root's lifetime"))?;
        let difference = epoch
            .diff(self.certificate.not_after())
            .map_err(failed("reading the root's lifetime"))?;
        Ok(i64::from(difference.days) * DAY + i64::from(difference.secs))
    }
}

/// A moment in seconds since 1970 as a certificate's times are written --
/// `Dec 19 10:00:00 2036 GMT` -- for a person to read.
#[must_use]
pub fn written(at: i64) -> String {
    Asn1Time::from_unix(at).map_or_else(
        |_| format!("{at} seconds after 1970"),
        |time| time.to_string(),
    )
}

/// `now`, in the seconds certificates count in.
fn seconds(now: SystemTime) -> Result<i64, Error> {
    now.duration_since(SystemTime::UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_secs()).ok())
        .ok_or(Error {
            what: "the time",
            why: "this machine's clock is before 1970".to_owned(),
        })
}

/// A certificate for `name`, valid between the two times, for the public
/// half of `key`, its key used as `usage` says: signed by `issuer` and its
/// key, or by `key` itself where there is none. `extended` adds what is
/// particular to it.
fn signed(
    name: &str,
    (from, until): (i64, i64),
    key: &PKey<Private>,
    issuer: Option<(&X509, &PKey<Private>)>,
    usage: Usage,
    extended: impl FnOnce(&mut X509Builder) -> Result<(), ErrorStack>,
) -> Result<X509, ErrorStack> {
    let mut subject = X509NameBuilder::new()?;
    subject.append_entry_by_nid(Nid::COMMONNAME, name)?;
    let subject = subject.build();

    let mut builder = X509Builder::new()?;
    builder.set_version(2)?;
    // A serial nobody can guess, positive and below 2^159, as RFC 5280 asks.
    let mut serial = BigNum::new()?;
    serial.rand(159, MsbOption::MAYBE_ZERO, false)?;
    let serial: Asn1Integer = Asn1Integer::from_bn(&serial)?;
    builder.set_serial_number(&serial)?;
    builder.set_subject_name(&subject)?;
    builder
        .set_issuer_name(issuer.map_or(&subject, |(certificate, _)| certificate.subject_name()))?;
    builder.set_pubkey(key)?;
    let (before, after) = (Asn1Time::from_unix(from)?, Asn1Time::from_unix(until)?);
    builder.set_not_before(&before)?;
    builder.set_not_after(&after)?;
    builder.append_extension(match usage {
        Usage::Authority => KeyUsage::new()
            .critical()
            .key_cert_sign()
            .crl_sign()
            .build()?,
        Usage::Server | Usage::Client => KeyUsage::new().critical().digital_signature().build()?,
    })?;
    let identifier = SubjectKeyIdentifier::new().build(
        &builder.x509v3_context(issuer.map(|(certificate, _)| certificate.as_ref()), None),
    )?;
    builder.append_extension(identifier)?;
    if let Some((certificate, _)) = issuer {
        let authority = AuthorityKeyIdentifier::new()
            .keyid(true)
            .build(&builder.x509v3_context(Some(certificate), None))?;
        builder.append_extension(authority)?;
    }
    extended(&mut builder)?;
    let signing = issuer.map_or(key, |(_, issuing)| issuing);
    builder.sign(signing, MessageDigest::sha384())?;
    Ok(builder.build())
}

/// Names under `domain`, and no others: the name constraints extension,
/// critical, permitting the one DNS subtree. Its DER is written here -- a
/// structure, not cryptography -- since OpenSSL's builders have none for it,
/// and the build side's DER writer is the build's.
fn within(builder: &mut X509Builder, domain: &str) -> Result<(), ErrorStack> {
    // permittedSubtrees [0], one GeneralSubtree, a dNSName [2] IMPLICIT.
    let name = tagged(0x82, domain.as_bytes());
    let constraints = tagged(0x30, &tagged(0xa0, &tagged(0x30, &name)));
    let name: Asn1Object = Asn1Object::from_str("2.5.29.30")?;
    let value: Asn1OctetString = Asn1OctetString::new_from_bytes(&constraints)?;
    let extension = X509Extension::new_from_der(&name, true, &value)?;
    builder.append_extension(extension)
}

/// A DER value: its tag, its length -- short below 128 bytes, long from there
/// -- and its contents.
fn tagged(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let length = contents.len();
    if length < 0x80 {
        out.push(u8::try_from(length).unwrap_or(0));
    } else {
        let bytes: Vec<u8> = length
            .to_be_bytes()
            .into_iter()
            .skip_while(|byte| *byte == 0)
            .collect();
        out.push(0x80 | u8::try_from(bytes.len()).unwrap_or(0));
        out.extend(bytes);
    }
    out.extend_from_slice(contents);
    out
}

/// What a client intermediate's key is derived for, before the app's name
/// (Q-279): one purpose, ended by a byte no name holds.
const CLIENTS: &[u8] = b"atomos client intermediate\0";

/// What the key of the PostgreSQL clients' authority is derived for (Q-264):
/// a purpose of its own, which no app's name after [`CLIENTS`] makes.
const POSTGRES_CLIENTS: &[u8] = b"atomos postgres clients\0";

/// The P-384 key of what `purpose` and `name` say -- the client
/// intermediate of an app, for [`CLIENTS`] and the app's name -- derived from
/// the root's (Q-279): HKDF-SHA-384 (RFC 5869) over the root's private
/// scalar, for the purpose and the name, and the 64 bytes it gives made a
/// scalar as FIPS 186-5 makes one from extra random bits (A.2.1): reduced
/// modulo the group's order less one, and one added, so that it is never
/// zero and its bias is 2^-128.
fn derived(root: &PKey<Private>, purpose: &[u8], name: &str) -> Result<PKey<Private>, Error> {
    use openssl::bn::BigNumContext;
    use openssl::ec::EcPoint;
    use openssl::md::Md;
    use openssl::pkey::Id;
    use openssl::pkey_ctx::PkeyCtx;
    use secrecy::ExposeSecretMut as _;

    let deriving = failed("deriving a client intermediate's key");
    let secret = SecretBox::new(Box::new(
        root.ec_key().map_err(&deriving)?.private_key().to_vec(),
    ));
    let mut bytes = SecretBox::new(Box::new([0_u8; 64]));
    let mut hkdf = PkeyCtx::new_id(Id::HKDF).map_err(&deriving)?;
    hkdf.derive_init().map_err(&deriving)?;
    hkdf.set_hkdf_md(Md::sha384()).map_err(&deriving)?;
    hkdf.set_hkdf_key(secret.expose_secret())
        .map_err(&deriving)?;
    hkdf.add_hkdf_info(purpose).map_err(&deriving)?;
    hkdf.add_hkdf_info(name.as_bytes()).map_err(&deriving)?;
    hkdf.derive(Some(bytes.expose_secret_mut()))
        .map_err(&deriving)?;
    let group = EcGroup::from_curve_name(Nid::SECP384R1).map_err(&deriving)?;
    let mut context = BigNumContext::new_secure().map_err(&deriving)?;
    let mut less_one = BigNum::new().map_err(&deriving)?;
    group
        .order(&mut less_one, &mut context)
        .map_err(&deriving)?;
    less_one.sub_word(1).map_err(&deriving)?;
    let wide = BigNum::from_slice(bytes.expose_secret()).map_err(&deriving)?;
    let mut scalar = BigNum::new_secure().map_err(&deriving)?;
    scalar
        .nnmod(&wide, &less_one, &mut context)
        .map_err(&deriving)?;
    scalar.add_word(1).map_err(&deriving)?;
    let mut point = EcPoint::new(&group).map_err(&deriving)?;
    point
        .mul_generator2(&group, &scalar, &mut context)
        .map_err(&deriving)?;
    EcKey::from_private_components(&group, &scalar, &point)
        .and_then(PKey::from_ec_key)
        .map_err(deriving)
}

/// A P-384 key from the machine's randomness.
fn key() -> Result<PKey<Private>, Error> {
    EcGroup::from_curve_name(Nid::SECP384R1)
        .and_then(|group| EcKey::generate(&group))
        .and_then(PKey::from_ec_key)
        .map_err(failed("making a key"))
}

/// A certificate, in PEM.
fn pem(certificate: &X509) -> Result<String, ErrorStack> {
    certificate
        .to_pem()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

/// What OpenSSL could not do, while doing `what`.
fn failed(what: &'static str) -> impl Fn(ErrorStack) -> Error {
    move |error| Error {
        what,
        why: error.to_string(),
    }
}
