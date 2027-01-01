// SPDX-License-Identifier: Apache-2.0

//! The release key the programs of this tree trust: one file of the tree,
//! [`docs/release-key.pem`](../../../docs/release-key.pem), read here as the
//! program is compiled and nowhere else
//! ([decision 0429](../../../docs/decisions/0429-an-own-atomos-is-the-same-tree-with-its-maker-s-two-files.md)).
//! An own atomos is the same tree with this file and the name the system
//! goes by changed: its programs trust its maker's key alone, so no index
//! of atomos's is taken by them and none of theirs by atomos's, with no
//! second path and no mark (the owner's D-20261225-0931-2).
//!
//! The file is the key's public half as one PEM block `PUBLIC KEY`, the
//! composite's file form (decision 0353), which the owner writes there
//! when he has made the key; until then it holds no block, only the
//! sentence that says so -- text beside a block is RFC 7468's explanatory
//! text, which a reader passes over -- and no index is trusted. A block
//! that is no composite key, or a second block, is refused when the key is
//! asked for, and the tree's own file is held to it by its test.

use atomos_cryptography::signature::{PublicKey, Unreadable};
use atomos_ledger::key::{self, Verifier};

/// Where the release key's public half lies, from the repository's root.
pub const FILE: &str = "docs/release-key.pem";

/// The name the release key signs a note under, and is trusted by: the
/// name in the note's signature line, which with the key makes its ID.
pub const KEY: &str = "release-key";

/// The file's text, as the program was compiled.
const TEXT: &str = include_str!("../../../docs/release-key.pem");

/// What opens a PEM block (RFC 7468 section 2).
const BLOCK: &str = "-----BEGIN ";

atomos_error::error! {
    /// Why the release key's file gives no key.
    #[derive(Debug)]
    pub enum Unread {
        /// It holds more than one block: a tree trusts one release key.
        #[error("{FILE} holds {blocks} PEM blocks, and a tree trusts one release key")]
        Blocks {
            /// How many it holds.
            blocks: usize,
        },
        /// Its block is no public half of the composite.
        #[error("{FILE} holds no public half of a composite key")]
        Key(#[from] Unreadable),
        /// The key could not be named `name`.
        #[error("the release key cannot be named {name:?}")]
        Named {
            /// The name.
            name: String,
            /// Why.
            #[source]
            cause: key::Error,
        },
    }
}

/// The release key this tree's programs trust: none where its file holds
/// no key yet, else the one its file holds, named [`KEY`].
///
/// # Errors
///
/// [`Unread`], where the file holds what is not one composite key.
pub fn trusted() -> Result<Option<Verifier>, Unread> {
    read(TEXT)
}

/// The release key the file text `text` holds, as [`trusted`] reads the
/// tree's: none where no line opens a PEM block, else its one block's
/// composite key.
///
/// # Errors
///
/// [`Unread::Blocks`] where more than one line opens a block, and
/// [`Unread::Key`] where its block is no composite public key.
pub fn read(text: &str) -> Result<Option<Verifier>, Unread> {
    read_as(text, KEY)
}

/// The key the file text `text` holds, as [`read`] reads it, named
/// `name`.
fn read_as(text: &str, name: &str) -> Result<Option<Verifier>, Unread> {
    let blocks = text.lines().filter(|line| line.starts_with(BLOCK)).count();
    if blocks > 1 {
        return Err(Unread::Blocks { blocks });
    }
    if blocks == 0 {
        return Ok(None);
    }
    let public = PublicKey::read_pem(text.as_bytes())?;
    let named = Verifier::composite(name, &public).map_err(|cause| Unread::Named {
        name: name.to_owned(),
        cause,
    })?;
    Ok(Some(named))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_cryptography::signature::SigningKey;
    use atomos_secret::Key;

    use super::{FILE, KEY, Unread, read, read_as, trusted};

    /// The public half of the composite key `seed` makes, in its file form.
    fn pem(seed: u8) -> String {
        SigningKey::from_seed(&Key::new(Box::new([seed; 32])))
            .expect("a key")
            .public()
            .to_pem()
            .expect("written")
    }

    /// Verifies: REQ-RELEASE-122. Technique: partition. Oracle:
    /// specification.
    ///
    /// The trusted key is the tree's one file, read by the same reader as
    /// the test reads it from the tree -- the one key it holds, or none
    /// while the owner has made none -- and this module is the one source
    /// that compiles it in (decision 0429: the build reads each file once).
    #[test]
    fn the_trusted_key_is_the_tree_s_file_read_once() {
        let file = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/release-key.pem"
        ))
        .expect("the tree's key file");
        let compiled = trusted().expect("the tree's key file reads");
        let read_now = read(&file).expect("the tree's key file reads");
        assert_eq!(
            compiled.map(|key| key.write()),
            read_now.map(|key| key.write())
        );
        let readers = atomos_testkit::workspace::compiled_in(
            Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/..")),
            Path::new(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../docs/release-key.pem"
            )),
        )
        .expect("the crates read");
        assert_eq!(
            readers,
            [Path::new(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/src/trust.rs"
            ))]
        );
        assert_eq!(FILE, "docs/release-key.pem");
    }

    /// Verifies: REQ-RELEASE-122. Technique: partition. Oracle:
    /// specification.
    ///
    /// No block, one block with explanatory text around it, two blocks, a
    /// block of another label, a block of no composite key: RFC 7468
    /// section 2 (text outside a block is passed over), decision 0353 (one
    /// PEM block, the composite's file form) and the key the seed makes.
    #[test]
    fn a_key_file_gives_its_one_composite_key_or_none() {
        assert!(read("").expect("no key").is_none());
        assert!(
            read("No release key has been made yet.\n")
                .expect("no key")
                .is_none()
        );
        let one = format!("The release key.\n{}Made 2026-12-30.\n", pem(7));
        let key = read(&one).expect("a key").expect("one key");
        assert_eq!(key.name(), KEY);
        assert_eq!(
            key.write(),
            read(&pem(7)).expect("a key").expect("one key").write()
        );
        let two = format!("{}{}", pem(7), pem(8));
        assert!(matches!(read(&two), Err(Unread::Blocks { blocks: 2 })));
        let label = pem(7).replace("PUBLIC KEY", "CERTIFICATE");
        assert!(matches!(read(&label), Err(Unread::Key(_))));
        let ed25519 = "-----BEGIN PUBLIC KEY-----\n\
                       MCowBQYDK2VwAyEAyso+EW/xdEBZgDot3Dw8NS3RR9ihXEOCMhcXCm49M7w=\n\
                       -----END PUBLIC KEY-----\n";
        assert!(matches!(read(ed25519), Err(Unread::Key(_))));
        assert_eq!(
            Unread::Blocks { blocks: 2 }.to_string(),
            "docs/release-key.pem holds 2 PEM blocks, and a tree trusts one release key"
        );
        let unread = read(&label).expect_err("a certificate's block is refused");
        assert_eq!(
            unread.to_string(),
            "docs/release-key.pem holds no public half of a composite key"
        );
    }

    /// Verifies: REQ-RELEASE-122. Technique: partition. Oracle:
    /// specification.
    ///
    /// A name signed-note's grammar refuses -- one with a space -- is
    /// refused with the name, and the tree's own name is one a key has.
    #[test]
    fn a_key_that_cannot_be_named_is_said_with_the_name() {
        let refused = read_as(&pem(7), "release key").expect_err("no name");
        assert!(matches!(&refused, Unread::Named { name, .. } if name == "release key"));
        assert_eq!(
            refused.to_string(),
            "the release key cannot be named \"release key\""
        );
        assert!(read_as(&pem(7), KEY).expect("named").is_some());
    }
}
