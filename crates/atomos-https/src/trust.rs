// SPDX-License-Identifier: Apache-2.0

//! Where the machine keeps the roots it trusts, found by this crate rather
//! than where the OpenSSL it links was built to look: an OpenSSL compiled
//! into a program -- the static command line's, when it is built
//! ([decision 0045](../../../docs/decisions/0045-a-static-cli-and-image-programs-built-on-trixie.md))
//! -- looks under its own `/usr/local/ssl`, which no distribution fills.
//! The same rule for every client [`crate::agent`] makes, Debian's libssl
//! or not:
//!
//! - **The file**: `SSL_CERT_FILE` where it is set, and otherwise the first
//!   bundle there of Debian's and Ubuntu's, Fedora's and RHEL's,
//!   openSUSE's, Alpine's ([`BUNDLES`]) -- read whole when the client is
//!   made.
//! - **The directories**: `SSL_CERT_DIR` where it is set, colons apart, and
//!   otherwise `/etc/ssl/certs` where it holds hashed certificates --
//!   looked a certificate up in when one is needed, so a root added and
//!   rehashed later is found by a client made before.
//!
//! Each variable replaces its half alone, as OpenSSL's own defaults do:
//! `SSL_CERT_FILE` alone is that file and the directory. A variable set
//! empty counts as not set. A program running with raised privileges
//! (`AT_SECURE`: set-user-id, set-group-id, file capabilities) reads
//! neither, as OpenSSL does not, so that whoever started it cannot hand it
//! roots. A store that yields no root is refused, naming what it is and
//! which variable named it, rather than made into a client that trusts
//! nothing and fails every handshake; so is a machine with none of these.
//!
//! This is the roots alone. The rest of OpenSSL's policy -- its
//! configuration file's `MinProtocol`, `CipherString`, security level -- is
//! read where the linked OpenSSL reads it: Debian's libssl reads
//! `/etc/ssl/openssl.cnf`, a compiled-in OpenSSL reads none of the
//! distribution's. This crate's own floor, TLS 1.2, is set in code either
//! way. No root is compiled in (Q-237).

use std::ffi::{OsStr, OsString};
use std::fmt;
use std::path::{Path, PathBuf};

/// The variable naming the file of roots, as OpenSSL reads it.
pub(crate) const FILE_VARIABLE: &str = "SSL_CERT_FILE";

/// The variable naming the directories of hashed roots, as OpenSSL reads
/// it.
pub(crate) const DIRECTORY_VARIABLE: &str = "SSL_CERT_DIR";

/// The bundles distributions keep, in the order they are looked for: Debian
/// and Ubuntu; Fedora and RHEL; openSUSE; Alpine.
pub(crate) const BUNDLES: [&str; 4] = [
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// The directory of hashed roots, where no variable names one.
pub(crate) const DIRECTORY: &str = "/etc/ssl/certs";

/// `AT_SECURE`, the auxiliary vector's entry that says the kernel started
/// the program with raised privileges (`<linux/auxvec.h>`).
const AT_SECURE: usize = 23;

/// One place roots are read from, and the variable that named it, where
/// one did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Place {
    /// The file or the directory.
    pub(crate) path: PathBuf,
    /// The variable that named it; none where it was looked for.
    pub(crate) named_by: Option<&'static str>,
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
pub(crate) struct Store {
    /// The file of roots, read whole when a client is made.
    pub(crate) file: Option<Place>,
    /// The directories of hashed roots, looked in when a root is needed.
    pub(crate) directories: Vec<Place>,
}

impl Store {
    /// The directories as OpenSSL takes them, colons apart; none where
    /// there are none.
    pub(crate) fn lookup_path(&self) -> Option<OsString> {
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

/// Why no client could be made that trusts the machine's roots.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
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
    /// A directory holds no certificate OpenSSL can look up.
    #[error(
        "the trust store's directory {place} holds no hashed certificate (`<hash>.<n>`); run \
         `openssl rehash` on it, or name another"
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

/// Whether `directory` holds a certificate OpenSSL can look up there: a
/// name `<eight hexadecimal digits>.<number>`, as `openssl rehash` and
/// `update-ca-certificates` make them.
pub(crate) fn hashed(directory: &Path) -> bool {
    std::fs::read_dir(directory).is_ok_and(|entries| {
        entries
            .filter_map(Result::ok)
            .any(|entry| looked_up_as(&entry.file_name()))
    })
}

/// Whether `name` is a name OpenSSL looks a certificate up by.
fn looked_up_as(name: &OsStr) -> bool {
    name.to_str()
        .and_then(|name| name.split_once('.'))
        .is_some_and(|(hash, number)| {
            hash.len() == 8
                && hash.bytes().all(|byte| byte.is_ascii_hexdigit())
                && !number.is_empty()
                && number.bytes().all(|byte| byte.is_ascii_digit())
        })
}

/// The store `variable`, `exists` and `hashed` say -- the variables unread
/// where `secure`, the program running with raised privileges: the file a
/// variable names or else the first
/// bundle there, and the directories a variable names or else the one
/// where it holds hashed roots.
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
    let file = match set(FILE_VARIABLE) {
        Some(named) => {
            let place = Place::named(named, FILE_VARIABLE);
            if !exists(&place.path) {
                return Err(Error::Missing { place });
            }
            Some(place)
        }
        None => BUNDLES
            .iter()
            .find(|bundle| exists(Path::new(bundle)))
            .map(|bundle| Place::found(bundle)),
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
            .filter(|directory| hashed(Path::new(directory)))
            .map(Place::found)
            .collect(),
    };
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
        AT_SECURE, BUNDLES, DIRECTORY, DIRECTORY_VARIABLE, FILE_VARIABLE, Place, Store, found,
        hashed, raised,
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
        .map_err(|error| error.to_string())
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

    #[test]
    fn the_first_bundle_there_is_taken_in_the_distributions_order_with_the_directory() {
        let directory = [Place::found(DIRECTORY)];
        assert_eq!(
            store(&[], &BUNDLES, &[DIRECTORY]),
            Ok(of(Some(Place::found(BUNDLES[0])), &directory))
        );
        assert_eq!(
            store(&[], &BUNDLES[1..], &[]),
            Ok(of(Some(Place::found(BUNDLES[1])), &[]))
        );
        assert_eq!(
            store(&[], &BUNDLES[2..], &[]),
            Ok(of(Some(Place::found(BUNDLES[2])), &[]))
        );
        assert_eq!(
            store(&[], &[BUNDLES[3]], &[DIRECTORY]),
            Ok(of(Some(Place::found(BUNDLES[3])), &directory))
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
        let said = store(&[], &[DIRECTORY], &[]).expect_err("refused");
        assert!(said.starts_with("no trust store on this machine"), "{said}");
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
        // The directories alone, an empty file variable unset: the bundle
        // still read.
        assert_eq!(
            store(
                &[
                    (DIRECTORY_VARIABLE, "/etc/ssl/certs:/run/ca"),
                    (FILE_VARIABLE, "")
                ],
                &BUNDLES,
                &["/etc/ssl/certs", "/run/ca"]
            ),
            Ok(of(
                Some(Place::found(BUNDLES[0])),
                &[
                    named_directory("/etc/ssl/certs"),
                    named_directory("/run/ca")
                ]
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
                "the trust store's directory /nonexistent (named by SSL_CERT_DIR) holds no hashed \
                 certificate (`<hash>.<n>`); run `openssl rehash` on it, or name another"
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
            .map_err(|error| error.to_string())
        };
        // Both variables say `/root.pem`, which is there: the bundle is
        // taken all the same.
        assert_eq!(
            secure(&["/root.pem", BUNDLES[0]]),
            Ok(of(Some(Place::found(BUNDLES[0])), &[]))
        );
        let said = secure(&["/root.pem"]).expect_err("refused");
        assert!(
            said.contains(
                "SSL_CERT_FILE and SSL_CERT_DIR go unread by a program with raised privileges"
            ),
            "{said}"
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

    #[test]
    fn a_directory_counts_only_with_a_name_openssl_looks_a_root_up_by() {
        let temporary = crate::tests::directory("hashed");
        let at = temporary.path();
        assert!(!hashed(at));
        assert!(!hashed(&at.join("nonexistent")));
        for name in [
            "README",
            "5ad8a5d6",
            "5ad8a5d6.",
            "5ad8a5dX.0",
            "5ad8a5d.0",
            "ca.pem",
        ] {
            std::fs::write(at.join(name), "").expect("a file");
        }
        assert!(!hashed(at));
        std::fs::write(at.join("5ad8a5d6.0"), "").expect("a file");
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
}
