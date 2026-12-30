// SPDX-License-Identifier: Apache-2.0

//! What a package's maintainer script makes for the one machine it believes
//! it is installed on -- keys, certificates, identities -- and what the image
//! carries in its place.
//!
//! A maintainer script that runs in the build sandbox makes such material for
//! the sandbox, which is not a machine: every image built from one
//! configuration would carry the same key, the same certificate and the same
//! identity, and every machine started from those images would share a
//! secret that is meant to be one machine's alone. So none of it belongs in
//! an image.
//!
//! [`CATALOGUE`] is the one written list of it, each entry with the package
//! that makes it and what the image has instead. The package facility,
//! [`crate::apt`], applies it after every package step it runs
//! ([`forget`]), whichever module or plain `packages` list asked for the
//! package: no module takes such material out on its own.
//!
//! What the image has instead is one of three things ([`Instead`]):
//!
//! - **made on the machine by what reads it**, where that already makes its
//!   own when it finds none -- the SSH host keys, which the `ssh` module's
//!   unit makes, and systemd's random seed;
//! - **the identity the machine has when it starts**: `/etc/machine-id`
//!   emptied and D-Bus's copy a link to it ([`crate::identity`]);
//! - **nothing, on the machine either**, where nothing atomos configures
//!   reads it and what the package would make is below the cryptography
//!   standard of 2026-12-13 -- ssl-cert's snakeoil pair, a self-signed
//!   RSA-2048 certificate, which some of Debian's configurations name --
//!   Dovecot's and Postfix's among them -- and nothing atomos configures
//!   reads.
//!
//! Material that is in no entry of the catalogue is what the build's audit
//! refuses at its end, when it is a private key: a package found making one
//! is a package to add here.

use std::collections::BTreeMap;

use atomos_journal::entry::FieldName;
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::{Content, Entry, Rootfs};

/// One kind of material a maintainer script makes for one machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Made {
    /// The package whose script makes it.
    pub package: &'static str,
    /// What it is, as the build's log names it.
    pub what: &'static str,
    /// Where it is found in the image.
    pub found: Found,
    /// What the image carries in its place.
    pub instead: Instead,
}

/// Where a kind of material is found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    /// At one path.
    At(&'static str),
    /// Every entry directly in a directory whose name begins so.
    Named {
        /// The directory.
        directory: &'static str,
        /// How each name begins.
        beginning: &'static str,
    },
    /// Every link directly in a directory that points at one file of it, by
    /// its name or its whole path: the links OpenSSL finds a certificate by,
    /// named for its hash, which nobody can know before it is made.
    LinkedTo {
        /// The directory.
        directory: &'static str,
        /// The file's name in it.
        file: &'static str,
    },
}

impl Found {
    /// Every path in `image` this names, as the image keys them -- without
    /// the leading `/` -- in path order. A directory is never one: what a
    /// script makes is a file or a link.
    fn in_image(self, image: &Rootfs) -> Vec<String> {
        let entries = image.entries();
        match self {
            Self::At(at) => {
                let key = at.trim_start_matches('/');
                entries
                    .get(key)
                    .filter(|entry| entry.content != Content::Directory)
                    .map_or_default(|_| vec![key.to_owned()])
            }
            Self::Named {
                directory,
                beginning,
            } => directly_in(entries, directory)
                .filter(|(_, name, entry)| {
                    entry.content != Content::Directory && name.starts_with(beginning)
                })
                .map(|(path, ..)| path.clone())
                .collect(),
            Self::LinkedTo { directory, file } => {
                let whole = format!("{directory}/{file}");
                directly_in(entries, directory)
                    .filter(|(.., entry)| {
                        matches!(
                            &entry.content,
                            Content::Symlink(target) if target == file || *target == whole
                        )
                    })
                    .map(|(path, ..)| path.clone())
                    .collect()
            }
        }
    }
}

/// Every entry directly in `directory`, with its name there: the range of
/// the tree's keys beneath it, and of those the ones a level down.
fn directly_in<'a>(
    entries: &'a BTreeMap<String, Entry>,
    directory: &str,
) -> impl Iterator<Item = (&'a String, &'a str, &'a Entry)> {
    let beneath = format!("{}/", directory.trim_start_matches('/'));
    let length = beneath.len();
    entries
        .range(beneath.clone()..)
        .take_while(move |(path, _)| path.starts_with(&beneath))
        .filter_map(move |(path, entry)| {
            let name = &path[length..];
            (!name.contains('/')).then_some((path, name, entry))
        })
}

/// What an image carries in the place of material a script made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Instead {
    /// Nothing; what reads it makes the machine's own where it finds none --
    /// said by whom.
    MadeOnTheMachine(&'static str),
    /// The identity the machine has when it starts: `/etc/machine-id` empty,
    /// which atomos-init and systemd fill, and D-Bus's copy a link to it
    /// ([`crate::identity::forget_the_machine`]).
    TheMachinesIdentity,
    /// Nothing, and nothing made on the machine either -- said why.
    NotMade(&'static str),
}

impl Instead {
    /// What stands in its place, as the build's log says it.
    fn said(self) -> String {
        match self {
            Self::MadeOnTheMachine(by) => format!("the machine makes its own: {by}"),
            Self::TheMachinesIdentity => "the machine's identity in its place".to_owned(),
            Self::NotMade(why) => format!("not made: {why}"),
        }
    }
}

/// The snakeoil key: ssl-cert's, readable by its group.
const SNAKEOIL_KEY: &str = "/etc/ssl/private/ssl-cert-snakeoil.key";

/// The certificate beside it, and where OpenSSL looks for it by its hash.
const SNAKEOIL_CERTIFICATE: &str = "/etc/ssl/certs/ssl-cert-snakeoil.pem";
const CERTIFICATES: &str = "/etc/ssl/certs";
const SNAKEOIL: &str = "ssl-cert-snakeoil.pem";

/// Why ssl-cert's snakeoil pair is not made, in the image or on the
/// machine (the cryptography standard of 2026-12-13): nothing atomos
/// configures reads it, and what ssl-cert makes is a self-signed RSA-2048
/// certificate, below the standard's floor and refused by atomos's own TLS
/// audit. A program an operator adds that names the pair finds none, and
/// says so, rather than serving it.
const SNAKEOIL_NOT_MADE: &str = "nothing atomos configures reads it, and a self-signed RSA-2048 \
     certificate is below the cryptography standard of 2026-12-13";

/// Every kind of material a maintainer script makes for one machine that
/// atomos knows of, in Debian trixie, and what the image has instead.
///
/// Found by reading every maintainer script of the packages a build machine
/// had installed (3,204, 2026-12-12) for what makes a key, a certificate or
/// an identity: ssl-cert's, openssh-server's, systemd's and dbus-daemon's
/// make one. systemd's own two secrets are made by no script today, and are
/// here because the build's audit, which reads for a private key's text,
/// would not see either: a script that ran `systemd-creds` or
/// `systemd-random-seed` in the sandbox would make one for every machine.
pub const CATALOGUE: &[Made] = &[
    Made {
        package: "ssl-cert",
        what: "the snakeoil key",
        found: Found::At(SNAKEOIL_KEY),
        instead: Instead::NotMade(SNAKEOIL_NOT_MADE),
    },
    Made {
        package: "ssl-cert",
        what: "the snakeoil certificate",
        found: Found::At(SNAKEOIL_CERTIFICATE),
        instead: Instead::NotMade(SNAKEOIL_NOT_MADE),
    },
    Made {
        package: "ssl-cert",
        what: "the link that names the snakeoil certificate by its hash",
        found: Found::LinkedTo {
            directory: CERTIFICATES,
            file: SNAKEOIL,
        },
        instead: Instead::NotMade(SNAKEOIL_NOT_MADE),
    },
    Made {
        package: "openssh-server",
        what: "the SSH host keys",
        found: Found::Named {
            directory: "/etc/ssh",
            beginning: "ssh_host_",
        },
        instead: Instead::MadeOnTheMachine(
            "the ssh module's sshd-keygen.service, at every start that finds none -- once, \
             where the vault keeps it",
        ),
    },
    Made {
        package: "systemd",
        what: "the machine id",
        found: Found::At(crate::identity::MACHINE_ID),
        instead: Instead::TheMachinesIdentity,
    },
    Made {
        package: "dbus-daemon",
        what: "D-Bus's machine id",
        found: Found::At(crate::identity::DBUS_MACHINE_ID),
        instead: Instead::TheMachinesIdentity,
    },
    Made {
        package: "systemd",
        what: "the random seed",
        found: Found::At("/var/lib/systemd/random-seed"),
        instead: Instead::MadeOnTheMachine(
            "systemd-random-seed.service, which makes the machine's own at its start",
        ),
    },
    Made {
        package: "systemd",
        what: "the key credentials are encrypted with",
        found: Found::At("/var/lib/systemd/credential.secret"),
        instead: Instead::MadeOnTheMachine(
            "systemd, the first time a credential is encrypted on the machine",
        ),
    },
];

/// Take out of `image` everything [`CATALOGUE`] names that a script made,
/// and put in its place what the image carries instead: after every package
/// step ([`crate::apt`]).
///
/// The machine's identity is forgotten whether or not a script made one --
/// the tree may hold one already.
///
/// # Errors
///
/// [`Error::Tree`], naming what was being taken out or the identity that
/// could not be forgotten.
pub fn forget(image: &mut Rootfs) -> Result<(), Error> {
    for made in CATALOGUE {
        if made.instead == Instead::TheMachinesIdentity {
            continue;
        }
        let found = made.found.in_image(image);
        let made_by = format!(
            "{}, which {}'s script made in the sandbox",
            made.what, made.package
        );
        for path in &found {
            atomos_journal::event!(
                Debug,
                fields = &[
                    (PATH, format!("/{path}").as_str()),
                    (WHAT, made.what),
                    (PACKAGE, made.package),
                    (INSTEAD, made.instead.said().as_str()),
                ],
                MACHINE_UNIQUE_FILE_TAKEN_OUT
            );
            image.remove(&format!("/{path}")).map_err(|source| {
                Error::tree(crate::apt::ID, format!("taking out {made_by}"), source)
            })?;
        }
    }
    crate::identity::forget_the_machine(image)
}

/// What [`forget`] says at debug of each file a script made that it takes
/// out: the file in its [`PATH`] field, what it is in [`WHAT`], the
/// package whose script made it in [`PACKAGE`], and what the image carries
/// in its place in [`INSTEAD`].
const MACHINE_UNIQUE_FILE_TAKEN_OUT: &str = "a file unique to a machine taken out";

/// A file taken out, by its path in the image.
const PATH: FieldName = FieldName::new("ATOMOS_PATH");

/// What a file taken out is, as the build's log names it.
const WHAT: FieldName = FieldName::new("ATOMOS_WHAT");

/// The package whose script made a file taken out.
const PACKAGE: FieldName = FieldName::new("ATOMOS_PACKAGE");

/// What the image carries in place of a file taken out.
const INSTEAD: FieldName = FieldName::new("ATOMOS_INSTEAD");

/// Whether `path`, as the image keys it, is one [`forget`] puts right after
/// every package step: what a package does there is the catalogue's to
/// answer, not a package taking a module's file.
pub(crate) fn corrects(path: &str) -> bool {
    CATALOGUE
        .iter()
        .filter(|made| made.instead == Instead::TheMachinesIdentity)
        .any(|made| matches!(made.found, Found::At(at) if at.trim_start_matches('/') == path))
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::rootfs::{Content, Rootfs};

    use super::{CATALOGUE, Found, Instead, corrects, forget};

    /// An image with what ssl-cert's and openssh-server's scripts make, and
    /// what they do not.
    fn made_in_the_sandbox() -> Rootfs {
        let mut image = Rootfs::new();
        for (path, contents) in [
            ("/etc/ssl/private/ssl-cert-snakeoil.key", "key"),
            ("/etc/ssl/certs/ssl-cert-snakeoil.pem", "certificate"),
            ("/etc/ssl/certs/ca-certificates.crt", "the bundle"),
            ("/etc/ssh/ssh_host_ed25519_key", "key"),
            ("/etc/ssh/ssh_host_ed25519_key.pub", "public"),
            ("/etc/ssh/sshd_config", "configuration"),
            ("/etc/machine-id", "0123456789abcdef0123456789abcdef"),
            (
                "/var/lib/dbus/machine-id",
                "0123456789abcdef0123456789abcdef",
            ),
            ("/var/lib/systemd/random-seed", "seed"),
            ("/var/lib/systemd/credential.secret", "secret"),
            (
                "/usr/share/ca-certificates/mozilla/ISRG_Root_X1.crt",
                "root",
            ),
        ] {
            image
                .write(path, contents.as_bytes(), 0o600)
                .expect("written");
        }
        for (link, target) in [
            // The snakeoil certificate by its hash, by its name and by its
            // whole path; another certificate by its own hash; and a link
            // further down that only looks like one.
            ("/etc/ssl/certs/0a1b2c3d.0", "ssl-cert-snakeoil.pem"),
            (
                "/etc/ssl/certs/0a1b2c3d.1",
                "/etc/ssl/certs/ssl-cert-snakeoil.pem",
            ),
            (
                "/etc/ssl/certs/4042bcee.0",
                "/usr/share/ca-certificates/mozilla/ISRG_Root_X1.crt",
            ),
            ("/etc/ssl/certs/java/0a1b2c3d.0", "ssl-cert-snakeoil.pem"),
            // A package's link to the pair, which it reads at run time.
            (
                "/etc/dovecot/private/dovecot.pem",
                "/etc/ssl/certs/ssl-cert-snakeoil.pem",
            ),
        ] {
            image.link(link, target).expect("linked");
        }
        image
    }

    #[test]
    fn what_a_script_made_for_one_machine_is_taken_out_and_nothing_else() {
        let mut image = made_in_the_sandbox();
        forget(&mut image).expect("forgotten");
        for gone in [
            "/etc/ssl/private/ssl-cert-snakeoil.key",
            "/etc/ssl/certs/ssl-cert-snakeoil.pem",
            "/etc/ssl/certs/0a1b2c3d.0",
            "/etc/ssl/certs/0a1b2c3d.1",
            "/etc/ssh/ssh_host_ed25519_key",
            "/etc/ssh/ssh_host_ed25519_key.pub",
            "/var/lib/systemd/random-seed",
            "/var/lib/systemd/credential.secret",
        ] {
            assert!(!image.exists(gone), "{gone} is still there");
        }
        for kept in [
            "/etc/ssl/certs/ca-certificates.crt",
            "/etc/ssl/certs/4042bcee.0",
            "/etc/ssl/certs/java/0a1b2c3d.0",
            "/etc/ssl/private",
            "/etc/ssh/sshd_config",
            "/etc/dovecot/private/dovecot.pem",
        ] {
            assert!(image.entry(kept).is_some(), "{kept} was taken out");
        }
        // The machine's identity: emptied, and D-Bus's a link to it.
        assert_eq!(image.read("/etc/machine-id"), Some(&b""[..]));
        assert_eq!(
            image
                .entry("/var/lib/dbus/machine-id")
                .map(|entry| &entry.content),
            Some(&Content::Symlink("/etc/machine-id".to_owned()))
        );
    }

    #[test]
    fn the_snakeoil_pair_is_not_made_on_the_machine_either() {
        // No unit stands in for it: nothing atomos configures reads it, and
        // a self-signed RSA-2048 certificate is below the cryptography
        // standard of 2026-12-13.
        let mut image = made_in_the_sandbox();
        forget(&mut image).expect("forgotten");
        let units = image
            .entries()
            .keys()
            .filter(|path| path.starts_with("etc/systemd/system/") && path.contains("snakeoil"))
            .cloned()
            .collect::<Vec<_>>();
        assert_eq!(units, Vec::<String>::new());
        for made in CATALOGUE.iter().filter(|made| made.package == "ssl-cert") {
            let Instead::NotMade(why) = made.instead else {
                panic!("made after all: {made:?}");
            };
            assert!(
                why.contains("RSA-2048") && why.contains("cryptography standard of 2026-12-13"),
                "{why}"
            );
        }
    }

    #[test]
    fn what_stands_in_the_place_of_each_is_said() {
        assert_eq!(
            Instead::MadeOnTheMachine("its unit").said(),
            "the machine makes its own: its unit"
        );
        assert_eq!(
            Instead::TheMachinesIdentity.said(),
            "the machine's identity in its place"
        );
        assert_eq!(Instead::NotMade("weak").said(), "not made: weak");
    }

    #[test]
    fn an_image_no_script_made_anything_in_keeps_what_it_has() {
        let mut image = Rootfs::new();
        image
            .write("/etc/ssl/certs/ca-certificates.crt", b"the bundle", 0o644)
            .expect("written");
        forget(&mut image).expect("forgotten");
        assert!(image.exists("/etc/ssl/certs/ca-certificates.crt"));
        // And the identity is the machine's all the same, whoever made the
        // one there.
        assert_eq!(image.read("/etc/machine-id"), Some(&b""[..]));
        // Asked again, nothing changes.
        let before = image.entries().clone();
        forget(&mut image).expect("forgotten again");
        assert_eq!(image.entries(), &before);
    }

    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "a test lays or puts back a tree as the package manager, the sandbox or the cache does, systemd's directories open to it (ci/owners.tsv)"
    )]
    fn what_cannot_be_reached_is_refused_naming_what_and_whose() {
        // A tree put back unchecked, with a link above a host key: it is not
        // taken out through the link.
        let mut image = Rootfs::new();
        image
            .restore(
                "/etc/ssh/ssh_host_ed25519_key",
                atomos_modulekit::rootfs::Entry::file("k", 0o600),
            )
            .expect("restored");
        image
            .restore(
                "/etc/ssh",
                atomos_modulekit::rootfs::Entry {
                    content: Content::Symlink("/elsewhere".to_owned()),
                    ..atomos_modulekit::rootfs::Entry::file("", 0o777)
                },
            )
            .expect("restored");
        let said = forget(&mut image).expect_err("refused").to_string();
        assert!(
            said.contains("taking out the SSH host keys, which openssh-server's script made"),
            "{said}"
        );
    }

    #[test]
    fn every_entry_names_its_package_and_a_place_and_the_identity_is_corrected() {
        for made in CATALOGUE {
            assert!(
                !made.package.is_empty() && !made.what.is_empty(),
                "{made:?}"
            );
            let place = match made.found {
                Found::At(path) => path,
                Found::Named { directory, .. } | Found::LinkedTo { directory, .. } => directory,
            };
            assert!(
                place.starts_with("/etc/") || place.starts_with("/var/"),
                "{made:?}"
            );
            if let Instead::MadeOnTheMachine(by) = made.instead {
                assert!(!by.is_empty(), "{made:?}");
            }
        }
        // The identity is put right after every package step; nothing else
        // is a path a package may be said to have taken from a module.
        assert!(corrects("etc/machine-id"));
        assert!(corrects("var/lib/dbus/machine-id"));
        assert!(!corrects("etc/ssl/private/ssl-cert-snakeoil.key"));
        assert!(!corrects("etc/hostname"));
    }
}
