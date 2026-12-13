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
//! - **Made again on the machine, at every start where it is missing**, by a
//!   unit the catalogue ships beside the package ([`Remaking`]), where the
//!   package's other programs expect to find it -- ssl-cert's snakeoil pair,
//!   which PostgreSQL's, Dovecot's and Postfix's configurations name;
//! - **made on the machine by what reads it**, where that already makes its
//!   own when it finds none -- the SSH host keys, which the `ssh` module's
//!   unit makes, and systemd's random seed;
//! - **the identity the machine has when it starts**: `/etc/machine-id`
//!   emptied and D-Bus's copy a link to it ([`crate::identity`]).
//!
//! The root file system an atomos machine runs on is the image under a
//! writable layer in memory (docs/boot/atomos-init.md), so `/etc` is
//! writable at every start and forgets at every stop: what a unit makes
//! there is made again at the next start, as the SSH host key of a machine
//! with no pool is.
//!
//! Material that is in no entry of the catalogue is what the build's audit
//! refuses at its end, when it is a private key: a package found making one
//! is a package to add here.

use std::collections::BTreeMap;

use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::{Content, Entry, Rootfs};

use crate::systemd::{self, Capability, Kind, Network, Restart, Service};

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
    /// Nothing; a unit of the catalogue's makes the machine's own at every
    /// start that finds none, before the services that read it.
    Remade(&'static Remaking),
    /// Nothing; what reads it makes the machine's own where it finds none --
    /// said by whom.
    MadeOnTheMachine(&'static str),
    /// The identity the machine has when it starts: `/etc/machine-id` empty,
    /// which atomos-init and systemd fill, and D-Bus's copy a link to it
    /// ([`crate::identity::forget_the_machine`]).
    TheMachinesIdentity,
}

/// A unit that makes a machine's own material where a package's programs
/// expect it, at every start that finds none: made as the package's own
/// program makes it, by programs a finished image carries -- never by one
/// that needs the package tooling (Q-402) -- run as atomos runs its units
/// ([`crate::systemd`]).
///
/// It runs as a user systemd makes up for it, never as root (§12b), given
/// the two powers making root's files takes -- writing where only root may,
/// and giving what it made to root -- and the places it writes. What it made
/// as its own account is given to root by the commands after the program's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Remaking {
    /// The unit's name, without `.service`.
    pub unit: &'static str,
    /// What it does, one line.
    pub description: &'static str,
    /// The file whose absence starts it.
    pub missing: &'static str,
    /// What runs first, in order, each to its end: what makes the material
    /// among them.
    pub before: &'static [&'static [&'static str]],
    /// What runs last: the unit's start.
    pub start: &'static [&'static str],
    /// Where it writes.
    pub writes: &'static [&'static str],
}

impl Remaking {
    /// The unit, as [`crate::systemd`] writes it.
    fn service(&self) -> Service {
        let owned = |command: &[&str]| -> Vec<String> {
            command.iter().map(|word| (*word).to_owned()).collect()
        };
        let mut service = Service::new(self.unit, self.description);
        service.start = owned(self.start);
        service.start_before = self.before.iter().map(|command| owned(command)).collect();
        service.kind = Kind::Oneshot;
        service.restart = Restart::Never;
        // The name the machine has, through the resolver's socket, and no
        // network: what it makes is made before there is one.
        service.network = Network::Unix;
        service.capabilities = vec![Capability::OverridePermissions, Capability::ChangeOwner];
        service.writable = self.writes.iter().map(|path| (*path).to_owned()).collect();
        service.conditions = vec![(
            "ConditionPathExists".to_owned(),
            format!("!{}", self.missing),
        )];
        // Before the network is set up, and so before every service that
        // waits for it: every daemon that serves TLS with what this makes.
        service.before = vec![NETWORK_PRE.to_owned()];
        service.wants = vec![NETWORK_PRE.to_owned()];
        service.wanted_by("multi-user.target")
    }

    /// Write the unit.
    fn install(&self, image: &mut Rootfs) -> Result<(), Error> {
        systemd::install(image, &self.service())
    }
}

/// What a unit that runs before the network is set up is ordered before, and
/// pulls in: systemd.special(7)'s passive target for it.
const NETWORK_PRE: &str = "network-pre.target";

/// The snakeoil key: ssl-cert's, readable by its group.
const SNAKEOIL_KEY: &str = "/etc/ssl/private/ssl-cert-snakeoil.key";

/// The certificate beside it, and where OpenSSL looks for it by its hash.
const SNAKEOIL_CERTIFICATE: &str = "/etc/ssl/certs/ssl-cert-snakeoil.pem";
const CERTIFICATES: &str = "/etc/ssl/certs";
const SNAKEOIL: &str = "ssl-cert-snakeoil.pem";

/// How the snakeoil pair is made, as `sh` runs it: what ssl-cert's
/// `make-ssl-cert generate-default-snakeoil` makes, made as it makes it --
/// the machine's fully qualified name, or the kernel's where it has none or
/// one too long for a common name, a self-signed RSA key of 2048 bits and a
/// SHA-256 certificate for ten years, not a CA's, named for that name; the
/// key root's and readable by `ssl-cert`, the certificate readable by all,
/// and a link that names it by its hash beside the others.
///
/// `make-ssl-cert` itself sources debconf's `confmodule` at its first
/// line, and debconf is package tooling, which no finished image carries
/// (Q-402): the program stays in the image as ssl-cert shipped it, and the
/// machine makes the pair without it.
const SNAKEOIL_MADE: &str = "set -e; \
     name=$(hostname --fqdn 2>/dev/null) || name=$(cat /proc/sys/kernel/hostname); \
     common=$name; \
     [ ${#common} -le 64 ] || common=$(cat /proc/sys/kernel/hostname); \
     umask 077; \
     openssl req -config /dev/null -new -x509 -days 3650 -nodes -sha256 -quiet \
     -newkey rsa:2048 -subj \"/CN=$common\" -addext \"subjectAltName=DNS:$name\" \
     -addext basicConstraints=CA:FALSE \
     -out /etc/ssl/certs/ssl-cert-snakeoil.pem -keyout /etc/ssl/private/ssl-cert-snakeoil.key; \
     chmod 644 /etc/ssl/certs/ssl-cert-snakeoil.pem; \
     chmod 640 /etc/ssl/private/ssl-cert-snakeoil.key; \
     chown root:ssl-cert /etc/ssl/private/ssl-cert-snakeoil.key; \
     hash=$(openssl x509 -hash -noout -in /etc/ssl/certs/ssl-cert-snakeoil.pem); \
     at=0; \
     while [ -L \"/etc/ssl/certs/$hash.$at\" ] && \
     [ \"$(readlink \"/etc/ssl/certs/$hash.$at\")\" != ssl-cert-snakeoil.pem ]; do at=$((at + 1)); done; \
     ln -sf ssl-cert-snakeoil.pem \"/etc/ssl/certs/$hash.$at\"";

/// ssl-cert's snakeoil pair, made again on the machine as ssl-cert's own
/// program makes it (`SNAKEOIL_MADE`), for its name.
///
/// It makes the key root's, readable by `ssl-cert`; the certificate and the
/// link that names it by its hash are given to root afterwards.
pub const SNAKEOIL_PAIR: Remaking = Remaking {
    unit: "atomos-snakeoil",
    description: "Make this machine's snakeoil key and certificate, which ssl-cert's users read",
    missing: SNAKEOIL_KEY,
    before: &[
        &["/bin/sh", "-c", SNAKEOIL_MADE],
        &["/usr/bin/chown", "root:root", SNAKEOIL_CERTIFICATE],
    ],
    start: &[
        "/usr/bin/find",
        CERTIFICATES,
        "-maxdepth",
        "1",
        "-lname",
        SNAKEOIL,
        "-exec",
        "/usr/bin/chown",
        "--no-dereference",
        "root:root",
        "{}",
        "+",
    ],
    writes: &["/etc/ssl"],
};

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
        instead: Instead::Remade(&SNAKEOIL_PAIR),
    },
    Made {
        package: "ssl-cert",
        what: "the snakeoil certificate",
        found: Found::At(SNAKEOIL_CERTIFICATE),
        instead: Instead::Remade(&SNAKEOIL_PAIR),
    },
    Made {
        package: "ssl-cert",
        what: "the link that names the snakeoil certificate by its hash",
        found: Found::LinkedTo {
            directory: CERTIFICATES,
            file: SNAKEOIL,
        },
        instead: Instead::Remade(&SNAKEOIL_PAIR),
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
/// the tree may hold one already -- and a unit that makes the machine's own
/// is written where what it makes was found.
///
/// # Errors
///
/// [`Error::Tree`], naming what was being taken out, and [`Error`] from
/// writing a unit.
pub fn forget(image: &mut Rootfs) -> Result<(), Error> {
    let mut remade: Vec<&'static Remaking> = Vec::new();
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
            tracing::debug!("/{path}: {made_by}, taken out");
            image.remove(&format!("/{path}")).map_err(|source| {
                Error::tree(crate::apt::ID, format!("taking out {made_by}"), source)
            })?;
        }
        if let Instead::Remade(remaking) = made.instead
            && !found.is_empty()
            && !remade.contains(&remaking)
        {
            remade.push(remaking);
        }
    }
    crate::identity::forget_the_machine(image)?;
    for remaking in remade {
        remaking.install(image)?;
    }
    Ok(())
}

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

    use super::{CATALOGUE, Found, Instead, SNAKEOIL_PAIR, corrects, forget};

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
    fn the_snakeoil_pair_is_made_again_at_the_start_before_the_network() {
        let mut image = made_in_the_sandbox();
        forget(&mut image).expect("forgotten");
        let unit = String::from_utf8_lossy(
            image
                .read("/etc/systemd/system/atomos-snakeoil.service")
                .expect("the unit"),
        )
        .into_owned();
        for line in [
            "ConditionPathExists=!/etc/ssl/private/ssl-cert-snakeoil.key\n",
            "Before=network-pre.target\n",
            "Wants=network-pre.target\n",
            "ExecStartPre=/bin/sh -c ",
            "ExecStartPre=/usr/bin/chown root:root /etc/ssl/certs/ssl-cert-snakeoil.pem\n",
            "ExecStart=/usr/bin/find /etc/ssl/certs -maxdepth 1 -lname ssl-cert-snakeoil.pem \
             -exec /usr/bin/chown --no-dereference root:root {} +\n",
            "Type=oneshot\n",
            "DynamicUser=yes\n",
            "ReadWritePaths=/etc/ssl\n",
        ] {
            assert!(unit.contains(line), "{line:?} in:\n{unit}");
        }
        assert!(
            unit.contains("CAP_CHOWN") && unit.contains("CAP_DAC_OVERRIDE"),
            "{unit}"
        );
        // Made without make-ssl-cert, which needs debconf: package tooling,
        // which no finished image carries (Q-402).
        assert!(
            !unit.contains("make-ssl-cert") && !unit.contains("DEBCONF"),
            "{unit}"
        );
        assert!(!image.exists("/etc/atomos/debconf-in-memory.conf"));
        assert_eq!(
            image
                .entry("/etc/systemd/system/multi-user.target.wants/atomos-snakeoil.service")
                .map(|entry| &entry.content),
            Some(&Content::Symlink("../atomos-snakeoil.service".to_owned()))
        );
    }

    #[test]
    fn the_pair_is_made_where_ssl_cert_s_program_makes_it_and_given_as_it_gives_it() {
        let made = super::SNAKEOIL_MADE;
        for said in [
            super::SNAKEOIL_KEY,
            super::SNAKEOIL_CERTIFICATE,
            "openssl req -config /dev/null -new -x509 -days 3650 -nodes -sha256",
            "-newkey rsa:2048",
            "-addext basicConstraints=CA:FALSE",
            "chmod 644 /etc/ssl/certs/ssl-cert-snakeoil.pem",
            "chmod 640 /etc/ssl/private/ssl-cert-snakeoil.key",
            "chown root:ssl-cert /etc/ssl/private/ssl-cert-snakeoil.key",
            "ln -sf ssl-cert-snakeoil.pem",
        ] {
            assert!(made.contains(said), "{said:?} in {made}");
        }
        // Its modes set while it is the unit's own, before it is given away.
        let at = |said: &str| made.find(said).unwrap_or(usize::MAX);
        assert!(at("chmod 640") < at("chown root:ssl-cert"), "{made}");
    }

    #[test]
    fn an_image_no_script_made_anything_in_gets_no_unit() {
        let mut image = Rootfs::new();
        image
            .write("/etc/ssl/certs/ca-certificates.crt", b"the bundle", 0o644)
            .expect("written");
        forget(&mut image).expect("forgotten");
        assert!(!image.exists("/etc/systemd/system/atomos-snakeoil.service"));
        // And the identity is the machine's all the same, whoever made the
        // one there.
        assert_eq!(image.read("/etc/machine-id"), Some(&b""[..]));
        // Asked again, nothing changes.
        let before = image.entries().clone();
        forget(&mut image).expect("forgotten again");
        assert_eq!(image.entries(), &before);
    }

    #[test]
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

    #[test]
    fn a_remaking_with_nothing_before_its_start_runs_its_start_alone() {
        let service = super::Remaking {
            before: &[],
            start: &["/usr/bin/true"],
            ..SNAKEOIL_PAIR
        }
        .service();
        assert_eq!(service.start, ["/usr/bin/true"]);
        assert_eq!(service.start_before, Vec::<Vec<String>>::new());
    }
}
