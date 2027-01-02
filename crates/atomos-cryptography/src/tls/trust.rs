// SPDX-License-Identifier: Apache-2.0

//! Where the machine keeps the roots it trusts, found by this crate rather
//! than where the OpenSSL it links was built to look: an OpenSSL compiled
//! into a program -- the static command line's, when it is built
//! ([decision 0045](../../../../docs/decisions/0045-a-static-cli-and-image-programs-built-on-trixie.md))
//! -- looks under its own `/usr/local/ssl`, which no distribution fills.
//! The same rule for every [`super::Client::machine`], Debian's libssl or
//! not:
//!
//! - **The directories**: `SSL_CERT_DIR` where it is set, colons apart, and
//!   otherwise `/etc/ssl/certs` where it holds hashed roots -- looked a
//!   root up in by the hash of its subject when one is needed, so a root
//!   added and rehashed later is found by a client made before, and a
//!   client holds only the roots its servers' chains have asked for.
//! - **The file**: `SSL_CERT_FILE` where it is set, read whole when the
//!   client is made; otherwise the first bundle there of Debian's and
//!   Ubuntu's, Fedora's and RHEL's, openSUSE's, Alpine's (`BUNDLES`) -- but
//!   not Debian's, `/etc/ssl/certs/ca-certificates.crt`, where its own
//!   directory, `/etc/ssl/certs`, is among the directories:
//!   `update-ca-certificates` (Debian's and Alpine's, and atomos's `trust`
//!   module, which writes as it) writes that bundle and that directory's
//!   hashed names from one list in one run, so the directory finds every
//!   root the bundle holds, and parsing the bundle as well (148 roots,
//!   222 KB on trixie) cost every client milliseconds and three quarters of
//!   a megabyte for nothing (decision 0261, amended 2026-12-26). Every
//!   atomos image has both, and a test image's `SSL_CERT_DIR` names the
//!   directory beside the world's authority. Any other bundle is read, its
//!   directory hashed or not: Fedora's and openSUSE's are written by
//!   another program than the names a person may have made beside them.
//!
//! **On an atomos machine** the store is atomos's own, [`ATOMOS`], which
//! the trust module writes on every image, read whole, and no directory is
//! looked in: the distribution's roots and the
//! instance's own, and never an organisation's authority a project names,
//! which the machine's people trust and its directory links -- atomos's own
//! fetches validate against the public roots alone (Q-568). Where a
//! variable names a store, that store is taken, as everywhere.
//!
//! Each variable replaces its half alone, as OpenSSL's own defaults do:
//! `SSL_CERT_FILE` alone is that file and the directory. A variable set
//! empty counts as not set. A program running with raised privileges
//! (`AT_SECURE`: set-user-id, set-group-id, file capabilities) reads
//! neither, as OpenSSL does not, so that whoever started it cannot hand it
//! roots. A store that yields no root is refused, naming what it is and
//! which variable named it, rather than made into a client that trusts
//! nothing and fails every handshake; so is a machine with none of these.
//! A directory yields one where OpenSSL would find one there: a regular
//! file named `<eight hexadecimal digits>.0` that holds one certificate
//! (PEM's `CERTIFICATE`, as `update-ca-certificates` and `openssl rehash`
//! link it) whose subject hashes to its name, read when the store is
//! found.
//!
//! This is the roots alone. The rest of OpenSSL's policy -- its
//! configuration file's `MinProtocol`, `CipherString`, security level -- is
//! read where the linked OpenSSL reads it: Debian's libssl reads
//! `/etc/ssl/openssl.cnf`, a compiled-in OpenSSL reads none of the
//! distribution's. The client's own version, TLS 1.3 alone but where a
//! declared exception names the server, is set in code either way. No root
//! is compiled in (Q-237).

use std::ffi::OsString;
use std::fmt;
use std::path::{Path, PathBuf};

use atomos_openssl::x509::X509;
use atomos_syscall_process::bounded;

/// The variable naming the file of roots, as OpenSSL reads it.
pub(crate) const FILE_VARIABLE: &str = "SSL_CERT_FILE";

/// The variable naming the directories of hashed roots, as OpenSSL reads
/// it.
pub(crate) const DIRECTORY_VARIABLE: &str = "SSL_CERT_DIR";

/// The bundles distributions keep, in the order they are looked for: Debian
/// and Ubuntu; Fedora and RHEL; openSUSE; Alpine.
pub(crate) const BUNDLES: [&str; 4] = [
    DEBIAN_BUNDLE,
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// Debian's bundle, which `update-ca-certificates` writes into
/// [`DIRECTORY`] with the directory's hashed names, from one list.
const DEBIAN_BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

/// The directory of hashed roots, where no variable names one.
pub(crate) const DIRECTORY: &str = "/etc/ssl/certs";

/// Where a machine of a project keeps the project's root among its
/// authorities, where Debian's `ca-certificates` takes a local one from:
/// the bundle holds it beside the distribution's, and the revocation
/// check tells a chain to it by it, which the register's standing answers
/// for (decision 0415 item 6; `atomos-config`'s `Trust::FILE`).
pub const PROJECT_ROOT: &str = "/usr/local/share/ca-certificates/atomos-instance.crt";

/// atomos's own store on an atomos machine, which its trust module writes:
/// the distribution's roots and the instance's own, without the
/// authorities of an organisation the machine's people trust (Q-568).
pub const ATOMOS: &str = "/etc/atomos/roots.pem";

/// `AT_SECURE`, the auxiliary vector's entry that says the kernel started
/// the program with raised privileges (`<linux/auxvec.h>`).
const AT_SECURE: usize = 23;

/// One place roots are read from, and the variable that named it, where
/// one did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    /// The file or the directory.
    pub path: PathBuf,
    /// The variable that named it; none where it was looked for.
    pub named_by: Option<&'static str>,
}

impl Place {
    /// `path`, looked for rather than named.
    fn found(path: &str) -> Self {
        Self {
            path: PathBuf::from(path),
            named_by: None,
        }
    }

    /// `path`, as `variable` named it.
    fn named(path: impl Into<PathBuf>, variable: &'static str) -> Self {
        Self {
            path: path.into(),
            named_by: Some(variable),
        }
    }
}

impl fmt::Display for Place {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.path.display())?;
        if let Some(variable) = self.named_by {
            write!(formatter, " (named by {variable})")?;
        }
        Ok(())
    }
}

/// Where the roots are read from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Store {
    /// The file of roots, read whole when a client is made; none where the
    /// directories find the distribution's roots by themselves.
    pub file: Option<Place>,
    /// The directories of hashed roots, looked in when a root is needed.
    pub directories: Vec<Place>,
}

impl Store {
    /// The directories as OpenSSL takes them, colons apart; none where
    /// there are none.
    #[must_use]
    pub fn lookup_path(&self) -> Option<OsString> {
        let mut joined = OsString::new();
        for (at, directory) in self.directories.iter().enumerate() {
            if at > 0 {
                joined.push(":");
            }
            joined.push(&directory.path);
        }
        (!joined.is_empty()).then_some(joined)
    }
}

impl fmt::Display for Store {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts: Vec<String> = self
            .file
            .iter()
            .map(|file| format!("the file {file}"))
            .collect();
        parts.extend(
            self.directories
                .iter()
                .map(|directory| format!("the directory {directory}")),
        );
        write!(formatter, "{}", parts.join(" and "))
    }
}

atomos_error::error! {
    /// Why no client could be made that trusts the machine's roots.
    #[derive(Debug)]
    pub enum Error {
        /// None of the places is there, and no variable named one.
        #[error(
            "no trust store on this machine: {read}and none of {searched} is there with a root in it; \
             install the distribution's CA certificates (ca-certificates), or name a bundle of roots \
             in SSL_CERT_FILE",
            searched = searched()
        )]
        Nowhere {
            /// What was said of the variables.
            read: &'static str,
        },
        /// A variable named a file that is not there.
        #[error("the trust store's file {place} is not there; name a bundle of roots that is")]
        Missing {
            /// The file.
            place: Place,
        },
        /// A directory holds no root under the first name of its subject's
        /// hash, the name OpenSSL looks a root up by first.
        #[error(
            "the trust store's directory {place} holds no root under the first name of its \
             subject's hash (`<hash>.0`); run `openssl rehash` on it, or name another"
        )]
        Unhashed {
            /// The directory.
            place: Place,
        },
        /// OpenSSL could not read the store, or read no root from its file.
        #[error("the trust store, {store}, yields no root: {why}")]
        Unread {
            /// The store.
            store: Store,
            /// What OpenSSL said, or that the file held no certificate.
            why: String,
        },
    }
}

/// The places looked in, as a person reads them.
fn searched() -> String {
    let mut places = BUNDLES.to_vec();
    places.push(DIRECTORY);
    places.join(", ")
}

/// The machine's store, read from its environment -- unless the program
/// runs with raised privileges -- and its file system.
///
/// # Errors
///
/// [`Error`] where a variable names what is not a store, or nothing is.
pub(crate) fn machine() -> Result<Store, Error> {
    let secure = std::fs::read("/proc/self/auxv")
        .ok()
        .and_then(|auxv| raised(&auxv))
        // An auxiliary vector that cannot be read says nothing either way:
        // the variables are not read, the safe side.
        .unwrap_or(true);
    found(|name| std::env::var_os(name), Path::exists, hashed, secure)
}

/// Whether the auxiliary vector `auxv` -- pairs of native words, a key and
/// its value, as `/proc/self/auxv` holds it -- says the program runs with
/// raised privileges; none where it says nothing of it.
pub(crate) fn raised(auxv: &[u8]) -> Option<bool> {
    const WORD: usize = size_of::<usize>();
    let word = |bytes: &[u8]| bytes.try_into().ok().map(usize::from_ne_bytes);
    let (pairs, _) = auxv.as_chunks::<{ 2 * WORD }>();
    pairs.iter().find_map(|pair| {
        let (key, value) = pair.split_at(WORD);
        (word(key)? == AT_SECURE).then(|| word(value).map(|value| value != 0))?
    })
}

/// Whether `directory` holds a root OpenSSL finds there: under the first
/// name of its subject's hash, `<eight hexadecimal digits>.0`, as
/// `openssl rehash` and `update-ca-certificates` make it, a regular file of
/// at most [`LARGEST_ROOT`] bytes holding one `CERTIFICATE` whose subject
/// hashes to that name (`holds_its_root`). The first such root ends the
/// search.
pub(crate) fn hashed(directory: &Path) -> bool {
    std::fs::read_dir(directory).is_ok_and(|entries| {
        entries.filter_map(Result::ok).any(|entry| {
            entry
                .file_name()
                .to_str()
                .is_some_and(|name| looked_up_by(name) && holds_its_root(&entry.path(), name))
        })
    })
}

/// The most a file of one root may hold: a root of the largest key in
/// Mozilla's list is under 3 KB of PEM.
const LARGEST_ROOT: u64 = 64 * 1024;

/// Whether the file at `path` is the root OpenSSL finds by its `name`: a
/// regular file of [`LARGEST_ROOT`] at the most -- never a pipe or a device
/// a read would wait on -- holding one certificate, whose name as the first
/// of its subject's hash ([`Hashed::name`]) is `name`. OpenSSL looks for
/// `<hash>.0` first and stops at the first number missing, so a root it
/// finds has the first name. It is read whole through the one bounded read
/// (`atomos_syscall_process::bounded`), and a file grown past the bound
/// since its length was asked is none.
fn holds_its_root(path: &Path, name: &str) -> bool {
    std::fs::metadata(path).is_ok_and(|kind| kind.is_file() && kind.len() <= LARGEST_ROOT)
        && bounded::read_file(path, LARGEST_ROOT)
            .is_ok_and(|pem| Hashed::read(&pem).is_ok_and(|root| root.name(0) == name))
}

/// One certificate as a directory of hashed roots holds it: what OpenSSL
/// looks it up by there -- the hash of its subject, which `openssl rehash`
/// and `update-ca-certificates` name its link after -- and the certificate
/// itself, by which two links that hold one certificate are told apart.
///
/// The hash is OpenSSL's `X509_NAME_hash`: the first four bytes of the
/// SHA-1 of the subject in its canonical form, read as a little-endian
/// number. SHA-1 because the format names a certificate so, not as a
/// security boundary: the directory is looked in by name, and what is found
/// there is verified as any certificate is (standing exception EX-5,
/// [`crate::policy::Exception::Ex5`], whose places name OpenSSL's hashed
/// certificate directory).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hashed {
    /// The hash of its subject.
    subject: u32,
    /// The certificate, DER.
    der: Vec<u8>,
}

atomos_error::error! {
    /// Why a file is not one certificate a hashed directory can hold.
    #[derive(Debug)]
    pub enum Unhashable {
        /// It holds no certificate, or more than one: `openssl rehash` links
        /// only a file that holds exactly one.
        #[error("it holds {found} certificates, and a root in a directory of hashed roots is one")]
        NotOne {
            /// How many it holds.
            found: usize,
        },
        /// OpenSSL could not read it.
        #[error("OpenSSL could not read it")]
        Unread(#[from] crate::Refused),
    }
}

impl Hashed {
    /// The one certificate `pem` holds, as PEM writes it.
    ///
    /// # Errors
    ///
    /// [`Unhashable`] where `pem` holds no certificate or more than one, or
    /// one OpenSSL cannot read.
    pub fn read(pem: &[u8]) -> Result<Self, Unhashable> {
        let mut certificates = X509::stack_from_pem(pem).map_err(crate::Refused::from)?;
        let found = certificates.len();
        let (Some(certificate), 1) = (certificates.pop(), found) else {
            return Err(Unhashable::NotOne { found });
        };
        Ok(Self {
            subject: certificate.subject_name_hash(),
            der: certificate.to_der().map_err(crate::Refused::from)?,
        })
    }

    /// The hash of its subject.
    #[must_use]
    pub fn subject_hash(&self) -> u32 {
        self.subject
    }

    /// The name OpenSSL looks it up by as the `nth` of the certificates
    /// whose subjects share its hash, counted from nought:
    /// `<eight hexadecimal digits>.<nth>`.
    #[must_use]
    pub fn name(&self, nth: usize) -> String {
        format!("{:08x}.{nth}", self.subject)
    }
}

/// Whether `name` is a name OpenSSL looks a certificate up by in a
/// directory of hashed roots: `<eight hexadecimal digits>.<number>`, as
/// [`Hashed::name`] makes them.
#[must_use]
pub fn looked_up_by(name: &str) -> bool {
    name.split_once('.').is_some_and(|(hash, number)| {
        hash.len() == 8
            && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
            && !number.is_empty()
            && number.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// The store `variable`, `exists` and `hashed` say -- the variables unread
/// where `secure`, the program running with raised privileges: the
/// directories a variable names or else the one where it holds hashed
/// roots, and the file a variable names or else the first bundle there,
/// but Debian's where its own directory is among them -- on an atomos
/// machine, where no variable names another, [`ATOMOS`] alone and no
/// directory.
///
/// # Errors
///
/// [`Error::Missing`] or [`Error::Unhashed`] where a variable names what is
/// not there or holds no hashed root; [`Error::Nowhere`] where nothing is
/// found.
pub(crate) fn found(
    variable: impl Fn(&str) -> Option<OsString>,
    exists: impl Fn(&Path) -> bool,
    hashed: impl Fn(&Path) -> bool,
    secure: bool,
) -> Result<Store, Error> {
    let set = |name| {
        (!secure)
            .then(|| variable(name))
            .flatten()
            .filter(|value: &OsString| !value.is_empty())
    };
    // On an atomos machine, its own file and no directory, each where no
    // variable names another.
    let atomos = exists(Path::new(ATOMOS));
    let named_file = match set(FILE_VARIABLE) {
        Some(named) => {
            let place = Place::named(named, FILE_VARIABLE);
            if !exists(&place.path) {
                return Err(Error::Missing { place });
            }
            Some(place)
        }
        None if atomos => Some(Place::found(ATOMOS)),
        None => None,
    };
    let directories = match set(DIRECTORY_VARIABLE) {
        Some(named) => {
            let mut directories = Vec::new();
            for path in std::env::split_paths(&named).filter(|path| !path.as_os_str().is_empty()) {
                let place = Place::named(path, DIRECTORY_VARIABLE);
                if !hashed(&place.path) {
                    return Err(Error::Unhashed { place });
                }
                directories.push(place);
            }
            directories
        }
        None => [DIRECTORY]
            .into_iter()
            .filter(|directory| !atomos && hashed(Path::new(directory)))
            .map(Place::found)
            .collect(),
    };
    // Debian's bundle is written with the names of its own directory, which
    // finds every root it holds.
    let beside = directories
        .iter()
        .any(|directory| directory.path == Path::new(DIRECTORY));
    let file = named_file.or_else(|| {
        BUNDLES
            .iter()
            .find(|bundle| exists(Path::new(bundle)))
            .filter(|bundle| !(beside && **bundle == DEBIAN_BUNDLE))
            .map(|bundle| Place::found(bundle))
    });
    if file.is_none() && directories.is_empty() {
        return Err(Error::Nowhere {
            read: if secure {
                "SSL_CERT_FILE and SSL_CERT_DIR go unread by a program with raised privileges, "
            } else {
                "neither SSL_CERT_FILE nor SSL_CERT_DIR is set, "
            },
        });
    }
    Ok(Store { file, directories })
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::Path;

    use super::{
        AT_SECURE, ATOMOS, BUNDLES, DIRECTORY, DIRECTORY_VARIABLE, FILE_VARIABLE, Hashed,
        LARGEST_ROOT, Place, Store, Unhashable, found, hashed, raised,
    };
    use crate::tls::Client;
    use crate::tls::revocation::Authority;
    use crate::tls::revocation::tests::unchecked;
    use crate::tls::tests::{
        AGAIN, Server, again, alternatively_named, answered, certificates, common_name_only,
        connected, directory,
    };

    /// The store found where `set` are the variables, `there` the files
    /// and `rehashed` the directories that hold hashed roots.
    fn store(set: &[(&str, &str)], there: &[&str], rehashed: &[&str]) -> Result<Store, String> {
        found(
            |name| {
                set.iter()
                    .find(|(variable, _)| *variable == name)
                    .map(|(_, value)| OsString::from(value))
            },
            |path| there.iter().any(|place| Path::new(place) == path),
            |path| rehashed.iter().any(|place| Path::new(place) == path),
            false,
        )
        .map_err(|error| atomos_error::said(&error))
    }

    fn of(file: Option<Place>, directories: &[Place]) -> Store {
        Store {
            file,
            directories: directories.to_vec(),
        }
    }

    fn named_file(path: &str) -> Place {
        Place::named(path, FILE_VARIABLE)
    }

    fn named_directory(path: &str) -> Place {
        Place::named(path, DIRECTORY_VARIABLE)
    }

    /// Verifies: on an atomos machine its own store is taken alone -- its
    /// file, and no directory, whatever bundles and hashed directory are
    /// there -- and a variable naming another half replaces that half
    /// alone.
    /// Technique: decision table over atomos's store there or not, and
    /// each variable set or not. Oracle: Q-568 (atomos's own fetches by
    /// the public roots alone) and OpenSSL's variables.
    #[test]
    fn on_an_atomos_machine_its_own_store_is_taken_alone_unless_a_variable_names_another() {
        let mut there = BUNDLES.to_vec();
        there.push(ATOMOS);
        assert_eq!(
            store(&[], &there, &[DIRECTORY]),
            Ok(of(Some(Place::found(ATOMOS)), &[]))
        );
        assert_eq!(
            store(
                &[(FILE_VARIABLE, "/srv/roots.pem")],
                &[ATOMOS, "/srv/roots.pem"],
                &[DIRECTORY]
            ),
            Ok(of(Some(named_file("/srv/roots.pem")), &[]))
        );
        assert_eq!(
            store(
                &[(DIRECTORY_VARIABLE, "/srv/hashed")],
                &[ATOMOS],
                &["/srv/hashed"]
            ),
            Ok(of(
                Some(Place::found(ATOMOS)),
                &[named_directory("/srv/hashed")]
            ))
        );
    }

    /// Verifies: without a directory of hashed roots, the first bundle
    /// there is the store, in the distributions' order. Technique: each
    /// bundle the first of those there. Oracle: `BUNDLES`' order.
    #[test]
    fn the_first_bundle_there_is_taken_in_the_distributions_order_where_no_directory_is_hashed() {
        for first in 0..BUNDLES.len() {
            assert_eq!(
                store(&[], &BUNDLES[first..], &[]),
                Ok(of(Some(Place::found(BUNDLES[first])), &[])),
                "{first}"
            );
        }
    }

    /// Verifies: Debian's bundle is left unread where its own directory of
    /// hashed roots is looked in, looked for or named; any other bundle is
    /// read beside the directory -- Fedora's, openSUSE's, Alpine's -- since
    /// another program writes it than the names beside it. Technique:
    /// decision table over the bundles there. Oracle: the rule of the
    /// module's documentation (decision 0261, amended 2026-12-26).
    #[test]
    fn debian_s_bundle_is_left_unread_where_its_own_hashed_directory_is_looked_in() {
        let directory = [Place::found(DIRECTORY)];
        assert_eq!(store(&[], &BUNDLES, &[DIRECTORY]), Ok(of(None, &directory)));
        for other in &BUNDLES[1..] {
            assert_eq!(
                store(&[], &[*other], &[DIRECTORY]),
                Ok(of(Some(Place::found(other)), &directory)),
                "{other}"
            );
        }
        assert_eq!(store(&[], &[], &[DIRECTORY]), Ok(of(None, &directory)));
        // A test image's units name it beside the world's authority.
        assert_eq!(
            store(
                &[(
                    DIRECTORY_VARIABLE,
                    "/etc/ssl/certs:/usr/lib/atomos/test-world"
                )],
                &BUNDLES,
                &[DIRECTORY, "/usr/lib/atomos/test-world"]
            ),
            Ok(of(
                None,
                &[
                    named_directory("/etc/ssl/certs"),
                    named_directory("/usr/lib/atomos/test-world")
                ]
            ))
        );
    }

    #[test]
    fn the_directory_alone_is_taken_where_no_bundle_is_and_only_where_it_is_hashed() {
        assert_eq!(
            store(&[], &["/usr/local/ssl/cert.pem"], &[DIRECTORY]),
            Ok(of(None, &[Place::found(DIRECTORY)]))
        );
        // trixie's `openssl` without `ca-certificates`: the directory is
        // there, and empty.
        let why = store(&[], &[DIRECTORY], &[]).expect_err("refused");
        assert!(why.starts_with("no trust store on this machine"), "{why}");
    }

    #[test]
    fn each_variable_replaces_its_half_alone() {
        // The file alone: that file, and the directory still looked in.
        assert_eq!(
            store(
                &[(FILE_VARIABLE, "/root.pem")],
                &["/root.pem", BUNDLES[0]],
                &[DIRECTORY]
            ),
            Ok(of(
                Some(named_file("/root.pem")),
                &[Place::found(DIRECTORY)]
            ))
        );
        // Directories of their own alone, an empty file variable unset:
        // the bundle still read, as the distribution's directory is not
        // among them.
        assert_eq!(
            store(
                &[(DIRECTORY_VARIABLE, "/run/ca"), (FILE_VARIABLE, "")],
                &BUNDLES,
                &[DIRECTORY, "/run/ca"]
            ),
            Ok(of(
                Some(Place::found(BUNDLES[0])),
                &[named_directory("/run/ca")]
            ))
        );
        // Both: nothing looked for.
        assert_eq!(
            store(
                &[
                    (FILE_VARIABLE, "/root.pem"),
                    (DIRECTORY_VARIABLE, "/run/ca")
                ],
                &["/root.pem"],
                &["/run/ca"]
            ),
            Ok(of(
                Some(named_file("/root.pem")),
                &[named_directory("/run/ca")]
            ))
        );
    }

    #[test]
    fn what_a_variable_names_that_holds_no_root_is_refused_by_its_name() {
        assert_eq!(
            store(&[(FILE_VARIABLE, "/gone.pem")], &BUNDLES, &[DIRECTORY]),
            Err(
                "the trust store's file /gone.pem (named by SSL_CERT_FILE) is not there; name a \
                 bundle of roots that is"
                    .to_owned()
            )
        );
        assert_eq!(
            store(
                &[(DIRECTORY_VARIABLE, "/nonexistent")],
                &BUNDLES,
                &[DIRECTORY]
            ),
            Err(
                "the trust store's directory /nonexistent (named by SSL_CERT_DIR) holds no root \
                 under the first name of its subject's hash (`<hash>.0`); run `openssl rehash` \
                 on it, or name another"
                    .to_owned()
            )
        );
    }

    #[test]
    fn a_machine_with_none_is_refused_naming_every_place_searched_and_the_remedy() {
        let said = store(
            &[(DIRECTORY_VARIABLE, "")],
            &["/usr/local/ssl/cert.pem"],
            &[],
        )
        .expect_err("refused");
        assert_eq!(
            said,
            "no trust store on this machine: neither SSL_CERT_FILE nor SSL_CERT_DIR is set, and \
             none of /etc/ssl/certs/ca-certificates.crt, /etc/pki/tls/certs/ca-bundle.crt, \
             /etc/ssl/ca-bundle.pem, /etc/ssl/cert.pem, /etc/ssl/certs is there with a root in \
             it; install the distribution's CA certificates (ca-certificates), or name a bundle \
             of roots in SSL_CERT_FILE"
        );
    }

    #[test]
    fn a_program_with_raised_privileges_reads_neither_variable() {
        let secure = |there: &[&str]| {
            found(
                |_| Some(OsString::from("/root.pem")),
                |path| there.iter().any(|place| Path::new(place) == path),
                |_| false,
                true,
            )
            .map_err(|error| atomos_error::said(&error))
        };
        // Both variables say `/root.pem`, which is there: the bundle is
        // taken all the same.
        assert_eq!(
            secure(&["/root.pem", BUNDLES[0]]),
            Ok(of(Some(Place::found(BUNDLES[0])), &[]))
        );
        let why = secure(&["/root.pem"]).expect_err("refused");
        assert!(
            why.contains(
                "SSL_CERT_FILE and SSL_CERT_DIR go unread by a program with raised privileges"
            ),
            "{why}"
        );
    }

    /// An auxiliary vector of `pairs`, as the kernel lays it out.
    fn auxv(pairs: &[(usize, usize)]) -> Vec<u8> {
        pairs
            .iter()
            .flat_map(|(key, value)| [key.to_ne_bytes(), value.to_ne_bytes()])
            .flatten()
            .collect()
    }

    #[test]
    fn raised_privileges_are_read_from_the_auxiliary_vector() {
        assert_eq!(
            raised(&auxv(&[(6, 4096), (AT_SECURE, 1), (0, 0)])),
            Some(true)
        );
        assert_eq!(raised(&auxv(&[(AT_SECURE, 0), (0, 0)])), Some(false));
        assert_eq!(raised(&auxv(&[(6, 4096), (0, 0)])), None);
        assert_eq!(raised(&[]), None);
        // This test runs with none.
        let own = std::fs::read("/proc/self/auxv").expect("its own vector");
        assert_eq!(raised(&own), Some(false));
    }

    /// Verifies: a directory yields a root only where OpenSSL would find
    /// one: one certificate, in a regular file under the first name of its
    /// subject's hash. Technique: equivalence classes of the name (hashed
    /// or not, its own hash or another, the first number or a later one)
    /// and of what it names (a certificate, empty, other text, a
    /// directory). Oracle: OpenSSL's lookup of a hashed directory, which
    /// opens `<hash>.0`, `<hash>.1` and on up to the first missing, and
    /// reads each as PEM; and `openssl rehash`'s name for ISRG Root X1,
    /// `4042bcee.0`.
    #[test]
    fn a_directory_counts_only_with_a_root_under_the_first_name_of_its_subject_s_hash() {
        let temporary = crate::tls::tests::directory("hashed");
        let at = temporary.path();
        assert!(!hashed(at));
        assert!(!hashed(&at.join("nonexistent")));
        // A root under names OpenSSL never opens, under another subject's
        // hash, and under a later number with no first.
        for name in [
            "README",
            "4042bcee",
            "4042bcee.",
            "4042bceX.0",
            "4042bce.0",
            "ca.pem",
            "5ad8a5d6.0",
            "4042bcee.1",
        ] {
            std::fs::write(at.join(name), ISRG_ROOT_X1).expect("a file");
        }
        assert!(!hashed(at));
        // Its name naming no certificate, or a directory.
        std::fs::write(at.join("4042bcee.0"), "").expect("a file");
        assert!(!hashed(at));
        std::fs::write(at.join("4042bcee.0"), "no certificate\n").expect("a file");
        assert!(!hashed(at));
        std::fs::remove_file(at.join("4042bcee.0")).expect("removed");
        std::fs::create_dir(at.join("4042bcee.0")).expect("a directory");
        assert!(!hashed(at));
        std::fs::remove_dir(at.join("4042bcee.0")).expect("removed");
        // The root, padded to the most a root's file may hold and past it.
        let largest = usize::try_from(LARGEST_ROOT).expect("a size");
        let padded = |length: usize| {
            let mut bytes = ISRG_ROOT_X1.as_bytes().to_vec();
            bytes.resize(length, b'\n');
            bytes
        };
        std::fs::write(at.join("4042bcee.0"), padded(largest + 1)).expect("a file");
        assert!(!hashed(at));
        std::fs::write(at.join("4042bcee.0"), padded(largest)).expect("a file");
        assert!(hashed(at));
        std::fs::remove_file(at.join("4042bcee.0")).expect("removed");
        // The root under its own first name: found, a link to it as well.
        std::fs::write(at.join("isrg-root-x1.pem"), ISRG_ROOT_X1).expect("a file");
        std::os::unix::fs::symlink("isrg-root-x1.pem", at.join("4042bcee.0")).expect("linked");
        assert!(hashed(at));
    }

    #[test]
    fn the_store_says_what_it_is_and_gives_openssl_its_directories() {
        let store = of(
            Some(named_file("/root.pem")),
            &[Place::found(DIRECTORY), named_directory("/run/ca")],
        );
        assert_eq!(
            store.to_string(),
            "the file /root.pem (named by SSL_CERT_FILE) and the directory /etc/ssl/certs and the \
             directory /run/ca (named by SSL_CERT_DIR)"
        );
        assert_eq!(store.lookup_path(), Some("/etc/ssl/certs:/run/ca".into()));
        assert_eq!(of(Some(named_file("/root.pem")), &[]).lookup_path(), None);
    }

    #[test]
    fn this_machine_has_one() {
        assert!(super::machine().is_ok());
    }

    /// ISRG Root X1, as Mozilla's list and Debian's `ca-certificates` ship
    /// it.
    const ISRG_ROOT_X1: &str = include_str!("../../tests/fixtures/trust/isrg-root-x1.pem");

    /// Verifies: the hashed directory's naming. Technique: specification-
    /// based. Oracle: the name every distribution's `/etc/ssl/certs` links
    /// ISRG Root X1 by, `4042bcee.0` -- what `openssl rehash` wrote from
    /// the same certificate.
    #[test]
    fn a_root_is_named_by_the_hash_of_its_subject_as_openssl_looks_it_up() {
        let root = Hashed::read(ISRG_ROOT_X1.as_bytes()).expect("one certificate");
        assert_eq!(root.subject_hash(), 0x4042_bcee);
        assert_eq!(root.name(0), "4042bcee.0");
        assert_eq!(root.name(1), "4042bcee.1");
        // Read from the same certificate it is the same one; PEM's own
        // framing -- a line ending of the other kind -- changes nothing.
        let crlf = ISRG_ROOT_X1.replace('\n', "\r\n");
        assert_eq!(Hashed::read(crlf.as_bytes()).expect("read"), root);
    }

    /// The certificate `openssl` makes of `subject`, self-signed, in `at`
    /// under `file`, and the hash `openssl x509 -subject_hash` gives it.
    fn made(at: &Path, file: &str, subject: &str) -> (Vec<u8>, u32) {
        crate::tls::tests::openssl(
            at,
            &[
                "req",
                "-x509",
                "-newkey",
                "ec",
                "-pkeyopt",
                "ec_paramgen_curve:P-256",
                "-nodes",
                "-keyout",
                "/dev/null",
                "-out",
                file,
                "-days",
                "2",
                "-subj",
                subject,
            ],
        );
        let said = atomos_testkit::run::command("openssl")
            .args(["x509", "-noout", "-subject_hash", "-in", file])
            .current_dir(at)
            .output()
            .expect("openssl runs");
        assert!(said.status.success(), "{said:?}");
        let hash = String::from_utf8(said.stdout).expect("text");
        (
            std::fs::read(at.join(file)).expect("made"),
            u32::from_str_radix(hash.trim(), 16).expect("eight hexadecimal digits"),
        )
    }

    /// Verifies: the hash is of the subject's canonical form. Technique:
    /// specification-based (OpenSSL's `x509_name_canon`: case and runs of
    /// white space folded). Oracle: `openssl x509 -subject_hash`.
    #[test]
    fn subjects_that_differ_in_case_and_spacing_alone_share_a_hash_and_stay_two_roots() {
        let temporary = crate::tls::tests::directory("subject-hash");
        let at = temporary.path();
        let (spaced, said) = made(at, "spaced.crt", "/CN=Office  Root/O=Example");
        let (folded, _) = made(at, "folded.crt", "/CN=office root/O=EXAMPLE");
        let (other, other_said) = made(at, "other.crt", "/CN=another root");
        let spaced = Hashed::read(&spaced).expect("one certificate");
        let folded = Hashed::read(&folded).expect("one certificate");
        let other = Hashed::read(&other).expect("one certificate");
        assert_eq!(spaced.subject_hash(), said);
        assert_eq!(folded.subject_hash(), said);
        assert_eq!(other.subject_hash(), other_said);
        assert_ne!(other_said, said, "two subjects, two hashes");
        assert_ne!(spaced, folded, "one hash, two certificates");
    }

    /// Verifies: a hashed directory links a file of exactly one
    /// certificate. Technique: boundary values -- none, one, two. Oracle:
    /// `openssl rehash`'s rule, which skips any other file.
    #[test]
    fn a_file_of_none_or_two_certificates_or_of_what_is_none_is_no_root_and_says_why() {
        let not_one = |pem: &[u8]| match Hashed::read(pem) {
            Err(Unhashable::NotOne { found }) => found,
            other => panic!("{other:?}"),
        };
        assert_eq!(not_one(b""), 0);
        assert_eq!(not_one(b"no certificate here\n"), 0);
        assert_eq!(
            not_one(format!("{ISRG_ROOT_X1}{ISRG_ROOT_X1}").as_bytes()),
            2
        );
        let said = atomos_error::said(&Hashed::read(b"").expect_err("none"));
        assert_eq!(
            said,
            "it holds 0 certificates, and a root in a directory of hashed roots is one"
        );
        let unread =
            Hashed::read(b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n")
                .expect_err("no certificate's DER");
        assert!(matches!(unread, Unhashable::Unread(_)), "{unread:?}");
        let said = atomos_error::said(&unread);
        assert!(said.starts_with("OpenSSL could not read it: "), "{said}");
    }

    /// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: reference.
    ///
    /// The server's certificate naming the host among its subject alternative names, and one of the
    /// same key and root naming it in its Common Name alone, each shown by `openssl s_server`,
    /// through the client of the world's servers and the client trusting its roots alone: the
    /// second refused, as RFC 9525 has a client never seek a match in the Common Name (section 2
    /// and Appendix A).
    #[test]
    fn a_server_named_by_its_common_name_alone_is_refused_for_the_name() {
        let temporary = directory("common");
        let at = temporary.path();
        certificates(at, "registry.test");
        // Both levels of exchange: the client trusting its roots alone asks
        // the highest alone, as between atomos machines.
        let groups = ["-groups", "SecP384r1MLKEM1024:X25519MLKEM768"];
        let named = Server::start(at, &groups);
        let common = Server::start(at, &[&groups[..], &common_name_only(at)].concat());
        let root = at.join("root.crt");
        let only = Client::trusting_only(
            &std::fs::read(&root).expect("the root"),
            Authority::Project,
            unchecked(),
        )
        .expect("a client");
        let page = answered(Some(&root), "registry.test", named.port()).expect("answered");
        assert!(page.starts_with("HTTP/1.0 200 ok"), "{page}");
        only.connect("registry.test", connected(named.port()))
            .expect("connected by the name it carries")
            .close();
        let refused = "TLS with registry.test: certificate verify failed: hostname mismatch";
        let why = answered(Some(&root), "registry.test", common.port()).expect_err("refused");
        assert_eq!(why, refused);
        let error = only
            .connect("registry.test", connected(common.port()))
            .map(|_| ())
            .expect_err("refused");
        assert_eq!(atomos_error::said(&error), refused);
    }

    /// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: reference.
    ///
    /// A server whose certificate names it by a wildcard as the whole left-most label,
    /// `*.registry.test`, and one of the same key and root that names it by a wildcard inside the
    /// label, `w*.registry.test`, each shown by `openssl s_server`, through the client trusting its
    /// roots alone, asked for `www.registry.test`: the first connected, the second refused, as RFC
    /// 9525 has a wildcard stand for the whole left-most label and nothing less (section 6.3).
    #[test]
    fn a_wildcard_names_a_host_as_its_whole_left_most_label_alone() {
        let temporary = directory("wildcard");
        let at = temporary.path();
        certificates(at, "registry.test");
        let groups = ["-groups", "SecP384r1MLKEM1024:X25519MLKEM768"];
        let whole = alternatively_named(at, "whole.crt", "*.registry.test");
        let whole = Server::start(at, &[&groups[..], &whole].concat());
        let partial = alternatively_named(at, "partial.crt", "w*.registry.test");
        let partial = Server::start(at, &[&groups[..], &partial].concat());
        let root = std::fs::read(at.join("root.crt")).expect("the root");
        let only = Client::trusting_only(&root, Authority::Project, unchecked()).expect("a client");
        only.connect("www.registry.test", connected(whole.port()))
            .expect("connected by the whole label")
            .close();
        let error = only
            .connect("www.registry.test", connected(partial.port()))
            .map(|_| ())
            .expect_err("refused");
        assert_eq!(
            atomos_error::said(&error),
            "TLS with www.registry.test: certificate verify failed: hostname mismatch"
        );
    }

    /// Verifies: REQ-CRYPTO-278. Technique: partition. Oracle: reference.
    ///
    /// The machine's client of the roots `SSL_CERT_FILE` names, in a run of its own, asking a
    /// server whose certificate names the host among its subject alternative names and one whose
    /// certificate of the same key and root names it in its Common Name alone, each shown by
    /// `openssl s_server` (RFC 9525 section 2 and Appendix A).
    #[test]
    fn the_machine_s_client_refuses_a_server_named_by_its_common_name_alone() {
        if let Some(ports) = std::env::var_os(AGAIN) {
            let ports = ports.to_string_lossy().into_owned();
            let (named, common) = ports.split_once(',').expect("two ports");
            let port = |port: &str| port.parse().expect("a port");
            assert!(answered(None, "registry.test", port(named)).is_ok());
            assert_eq!(
                answered(None, "registry.test", port(common)).expect_err("refused"),
                "TLS with registry.test: certificate verify failed: hostname mismatch"
            );
            return;
        }
        let temporary = directory("machine-common");
        let at = temporary.path();
        certificates(at, "registry.test");
        let named = Server::start(at, &[]);
        let common = Server::start(at, &common_name_only(at));
        let ports = format!("{},{}", named.port(), common.port());
        let root = at.join("root.crt");
        again(
            "tls::trust::tests::the_machine_s_client_refuses_a_server_named_by_its_common_name_alone",
            &[(AGAIN, ports.as_ref()), (FILE_VARIABLE, root.as_os_str())],
            &[DIRECTORY_VARIABLE],
        );
    }
}
