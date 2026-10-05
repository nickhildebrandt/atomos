// SPDX-License-Identifier: Apache-2.0

//! What a finished image must not contain.
//!
//! Asked of the tree, once, after every step has run and before anything is
//! packed — which is the only place the question can be answered at all. A
//! module sees the part of the image it wrote; the assertion daemon sees a
//! *running* machine, where the same file may be something the machine made for
//! itself. In between there is exactly one moment at which "this is what will
//! ship" is a true statement, and this is it.
//!
//! ## Three rules
//!
//! **Private key material.** A private key inside the image is the same private key on
//! every machine built from that configuration, which is the fault the `ssh`
//! module takes the packaged host keys out again to avoid, which
//! `keys: generate` hands to the operator instead of writing down
//! ([decision 0013](../../../docs/decisions/0013-generated-key-material.md)),
//! and which the vault exists so that nobody has to commit.
//!
//! Each of those is a rule somebody has to keep. This is the one place that
//! notices when one of them was not kept — including by a package that ships an
//! example key, or by a `files:` copy that was never meant to be in a build.
//!
//! **A machine's identity.** `/etc/machine-id` is emptied after every package
//! run, because a maintainer script that ran `systemd-machine-id-setup` made one
//! for a sandbox — and D-Bus keeps the same thing in a second file that no
//! package owns, which is how a fleet of machines came to agree about something
//! each of them is supposed to decide for itself. Both are handled in the
//! `identity` module; this is what notices when a third file turns up.
//!
//! **Anything anybody may write to.** A file or directory with the world-write
//! bit is a file any account on the machine can replace — a configuration
//! somebody else decides, or a binary somebody else provides. The three places
//! where it is correct are the shared temporary directories, and they say so
//! with the sticky bit: `/tmp`, `/var/tmp` and `/dev/shm` are `1777`, which
//! means anybody may create and only the owner may remove. Without the sticky
//! bit there is no such argument.
//!
//! **It refuses rather than warns.** §12: an image that carries a secret is not
//! an image to ship with a note attached.

use atomos_modulekit::Rootfs;
use atomos_modulekit::rootfs::Content;

/// What the beginning of a private key looks like, whoever wrote it.
///
/// PEM, OpenSSH's own format and PKCS#8 all say it in the first line, and all
/// three end the line this way. Spelled here as well as in the assertion
/// daemon, because the two run on opposite sides of a build and share no crate
/// (§5) — and because a check that depended on the daemon being installed would
/// not be a check on a shipped image.
const PRIVATE_KEY: &str = "PRIVATE KEY-----";

/// How much of a file says whether it is text: a binary has a NUL byte in its
/// beginning, and a key in text form has none anywhere.
const ENOUGH: usize = 256;

/// Whether a file holds a private key in a text form keys are kept in.
///
/// A text file is read whole, a line at a time, for a line that opens a key —
/// `-----BEGIN ... PRIVATE KEY-----` — because that is where the key in a
/// bundle is: after the certificates, not at the top. A line that only
/// mentions those words, a script looking for them, does not open one. A
/// binary is asked about its beginning alone: a library that reads keys
/// carries the same words as a constant, and that is not a key.
fn holds_a_private_key(contents: &[u8]) -> bool {
    let beginning = &contents[..contents.len().min(ENOUGH)];
    if beginning.contains(&0) {
        return String::from_utf8_lossy(beginning).contains(PRIVATE_KEY);
    }
    contents.split(|byte| *byte == b'\n').any(|line| {
        let line = line.trim_ascii();
        line.starts_with(b"-----BEGIN ") && line.ends_with(PRIVATE_KEY.as_bytes())
    })
}

/// Where a machine writes down who it is.
///
/// Neither may travel. The first is systemd's and is emptied after every
/// package run; the second is D-Bus's, belongs to no package, and is made by a
/// maintainer script — in the sandbox, once, for every machine built from that
/// configuration. A link is fine: it carries no identity, and what it points at
/// is written on the first boot.
const AN_IDENTITY: &[&str] = &["etc/machine-id", "var/lib/dbus/machine-id"];

/// The image carries something it must not.
#[derive(Debug, thiserror::Error)]
pub enum Carries {
    /// A private key.
    #[error(
        "{path:?} in the finished image looks like private key material, and an image that \
         carries one carries it to every machine built from this configuration. If a package \
         shipped it, remove it in a step; if it is a secret this machine needs, it belongs in \
         the vault; if it is somebody's own key, `keys: generate` hands the private half to the \
         operator instead"
    )]
    Secret {
        /// The path, as the image keys it.
        path: String,
    },

    /// A path anybody on the machine may write to.
    #[error(
        "{path:?} in the finished image is writable by anybody ({mode:o}), so any account on \
         the machine can replace it. A shared temporary directory says so with the sticky bit \
         -- 1777, where anybody may create and only the owner may remove -- and everything \
         else with this bit is a file somebody other than this configuration decides"
    )]
    Writable {
        /// The path, as the image keys it.
        path: String,
        /// The mode it has.
        mode: u32,
    },

    /// An identity the build machine or its sandbox decided.
    #[error(
        "{path:?} in the finished image says who this machine is, and it was written where the \
         image was built -- so every machine built from this configuration would be that same \
         one. {remedy}"
    )]
    Identity {
        /// The path, as the image keys it.
        path: String,
        /// What to do about it, which for the file the machine writes for
        /// itself is not to point it at itself.
        remedy: &'static str,
    },
}

/// Look through the finished tree for what must not be in it.
///
/// # Errors
///
/// [`Carries`], naming the first such file. The first rather than all of them:
/// the second is nearly always the same mistake, and a build that stops says
/// what to do about one thing.
pub fn nothing_secret(image: &Rootfs) -> Result<(), Carries> {
    for (path, entry) in image.entries() {
        // A link's mode is meaningless -- every symbolic link is 0777 and the
        // kernel reads the permissions of what it points at -- so the question
        // is asked of the things that have one.
        let has_a_mode = matches!(
            entry.content,
            Content::Directory | Content::File(_) | Content::HardLink(_)
        );
        // World-writable is right for one thing: a shared temporary
        // directory, where the sticky bit lets anybody create and only the
        // owner remove. On a file the bit means nothing of the kind.
        let shared = matches!(entry.content, Content::Directory) && entry.mode & 0o1000 != 0;
        if has_a_mode && entry.mode & 0o002 != 0 && !shared {
            return Err(Carries::Writable {
                path: format!("/{path}"),
                mode: entry.mode,
            });
        }

        let Content::File(contents) = &entry.content else {
            continue;
        };
        if AN_IDENTITY.contains(&path.as_str()) && !contents.trim_ascii().is_empty() {
            return Err(Carries::Identity {
                path: format!("/{path}"),
                remedy: if path == "etc/machine-id" {
                    "Empty it: an empty one is how systemd is told to make the machine's own on \
                     its first boot"
                } else {
                    "Empty it, or point it at \"/etc/machine-id\", which the machine writes on \
                     its first boot"
                },
            });
        }
        if holds_a_private_key(contents) {
            return Err(Carries::Secret {
                path: format!("/{path}"),
            });
        }
    }
    Ok(())
}
