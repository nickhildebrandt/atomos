// SPDX-License-Identifier: Apache-2.0

//! An attachment of a container to the pods' network, as CNI names it --
//! the container's identifier and the name of its interface
//! (`CNI_CONTAINERID`, `CNI_IFNAME`; a member of GC's
//! `cni.dev/valid-attachments`) -- and the file of its port in
//! [`atomos_pod_ports_definition::DIRECTORY`], `<container>.<interface>.nft`.
//!
//! **Each name is checked before it names a file.** A container's
//! identifier is what CNI 1.1.0 allows one -- an ASCII letter or digit,
//! then letters, digits, `_`, `.` and `-` -- and no longer than leaves its
//! file's name within the kernel's 255 bytes ([`LONGEST_CONTAINER`]); an
//! interface's name is what Linux holds one as (`dev_valid_name`: between 1
//! and 15 bytes, neither `.` nor `..`, no `/`, `:` or white space), and of
//! printable ASCII without `"` and `\`, so that it stands in nft's quotes
//! as it is. So a file's name has no `/` and is never `.` or `..`: it
//! names a file of the directory and nothing beyond it. An attachment's
//! interface holds no `.` either, though Linux allows one, so that a
//! file's name is one attachment's alone: its last dot ends the
//! container's identifier.

use atomos_pod_ports_definition::SUFFIX;

/// The longest name of an interface, its NUL not counted (`IFNAMSIZ`
/// less one).
pub const LONGEST_INTERFACE: usize = 15;

/// The longest name of a file the kernel holds (`NAME_MAX`).
const LONGEST_FILE: usize = 255;

/// The longest identifier of a container: what leaves its file's name,
/// with the dot, the longest interface's name and the suffix, within the
/// kernel's 255 bytes.
pub const LONGEST_CONTAINER: usize = LONGEST_FILE - SUFFIX.len() - 1 - LONGEST_INTERFACE;

/// Why a name is no attachment's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// A container's identifier empty, longer than
    /// [`LONGEST_CONTAINER`], not beginning with an ASCII letter or digit,
    /// or holding another character than letters, digits, `_`, `.` and
    /// `-`.
    #[error(
        "a container's identifier is an ASCII letter or digit, then letters, digits, '_', '.' and '-', 235 bytes at most"
    )]
    Container,
    /// An interface's name Linux does not hold, that nft's quotes do not
    /// hold as it is, or that holds a `.`, which would make its file's
    /// name another attachment's too.
    #[error(
        "an attachment's interface has between 1 and 15 bytes of printable ASCII and holds no '.', '/', ':', '\"' or '\\'"
    )]
    Interface,
}

/// A container's attachment: its identifier and its interface's name,
/// each checked.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Attachment {
    container: String,
    interface: String,
}

impl Attachment {
    /// The attachment of the container `container` by its interface
    /// `interface`.
    ///
    /// # Errors
    ///
    /// [`Refusal::Container`] or [`Refusal::Interface`] for a name that is
    /// none.
    pub fn new(container: &str, interface: &str) -> Result<Self, Refusal> {
        if !is_container(container) {
            return Err(Refusal::Container);
        }
        if !is_interface(interface) || interface.contains('.') {
            return Err(Refusal::Interface);
        }
        Ok(Self {
            container: container.to_owned(),
            interface: interface.to_owned(),
        })
    }

    /// The container's identifier.
    #[must_use]
    pub fn container(&self) -> &str {
        &self.container
    }

    /// The name of the container's interface.
    #[must_use]
    pub fn interface(&self) -> &str {
        &self.interface
    }

    /// The name of its file in the directory:
    /// `<container>.<interface>.nft`.
    #[must_use]
    pub fn file_name(&self) -> String {
        format!("{}.{}{SUFFIX}", self.container, self.interface)
    }
}

/// Whether `name` is a container's identifier CNI allows and its file
/// holds.
fn is_container(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphanumeric())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-'))
        && name.len() <= LONGEST_CONTAINER
}

/// Whether `name` is an interface's name Linux holds and nft's quotes
/// hold as it is.
#[must_use]
pub fn is_interface(name: &str) -> bool {
    (1..=LONGEST_INTERFACE).contains(&name.len())
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && !matches!(byte, b'/' | b':' | b'"' | b'\\'))
}

/// Whether `name` is the name of an attachment's file: `.nft` after a
/// container's identifier and an interface's name joined by the stem's
/// last dot. A file of the directory whose stem holds no such pair -- a
/// stem of no dot, as `own.nft` -- is none.
#[must_use]
pub fn is_file_name(name: &str) -> bool {
    named(name).is_some()
}

/// The attachment whose file `name` names, the one there is.
fn named(name: &str) -> Option<Attachment> {
    let (container, interface) = name.strip_suffix(SUFFIX)?.rsplit_once('.')?;
    Attachment::new(container, interface).ok()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{any, proptest};

    use super::{Attachment, LONGEST_CONTAINER, Refusal, is_file_name, is_interface, named};

    /// Verifies: REQ-FIREWALL-234. Technique: boundary. Oracle: specification.
    /// Decided by: CNI 1.1.0's `CNI_CONTAINERID` and Linux's `dev_valid_name`.
    /// A container's identifier begins with a letter or a digit and holds
    /// letters, digits, `_`, `.` and `-`, at most 235 bytes, so that its file's
    /// name holds within 255; an interface's name is between 1 and 15 printable
    /// bytes, neither `.` nor `..`, without `/`, `:`, `"` or `\`; every other
    /// is refused before it names a file.
    #[test]
    fn a_name_is_an_attachment_s_only_where_it_names_a_file_of_the_directory() {
        let pod = Attachment::new("4f1c0e9a_b.c-d", "eth0").expect("an attachment");
        assert_eq!(pod.container(), "4f1c0e9a_b.c-d");
        assert_eq!(pod.interface(), "eth0");
        assert_eq!(pod.file_name(), "4f1c0e9a_b.c-d.eth0.nft");
        let longest = "c".repeat(LONGEST_CONTAINER);
        let widest = Attachment::new(&longest, "abcdefghijklmno").expect("the longest");
        assert_eq!(widest.file_name().len(), 255);
        for container in [
            "",
            ".hidden",
            "-dash",
            "_under",
            "a/b",
            "..",
            "a b",
            "a\u{0}b",
            "caf\u{e9}",
            &"c".repeat(LONGEST_CONTAINER + 1),
        ] {
            assert_eq!(
                Attachment::new(container, "eth0"),
                Err(Refusal::Container),
                "{container:?}"
            );
        }
        for interface in [
            "",
            ".",
            "..",
            "a/b",
            "a:b",
            "a b",
            "a\tb",
            "a\"b",
            "a\\b",
            "a\u{0}b",
            "abcdefghijklmnop",
            "\u{e9}th0",
            "a.b",
            "eth0.",
            "...",
        ] {
            assert_eq!(
                Attachment::new("pod", interface),
                Err(Refusal::Interface),
                "{interface:?}"
            );
        }
        for interface in ["eth0", "veth59fa7aa1", "a.b", "...", "cni0", "e@th-0_1"] {
            assert!(is_interface(interface), "{interface:?}");
        }
        // Two attachments that would share a file's name, were a dot
        // allowed in an interface's: the second is none.
        assert_eq!(
            Attachment::new("a.b", "c")
                .expect("an attachment")
                .file_name(),
            "a.b.c.nft"
        );
        assert_eq!(Attachment::new("a", "b.c"), Err(Refusal::Interface));
        assert_ne!(
            Refusal::Container.to_string(),
            Refusal::Interface.to_string()
        );
    }

    /// Verifies: REQ-FIREWALL-234. Technique: partition. Oracle: specification.
    /// Decided by: the attachments' files. The name of an attachment's file is
    /// one at its stem's last dot; a file of a stem of no dot, as `own.nft`, or
    /// of another suffix, is none.
    #[test]
    fn only_an_attachment_s_file_is_named_as_one() {
        for (name, ours) in [
            ("pod.eth0.nft", true),
            ("pod.a.b.nft", true),
            ("pod.eth0..nft", false),
            ("a.b.c.eth0.nft", true),
            ("own.nft", false),
            ("pod.eth0.conf", false),
            ("pod.eth0", false),
            (".eth0.nft", false),
            ("pod..nft", false),
            ("pod.e/x.nft", false),
            (".nft", false),
        ] {
            assert_eq!(is_file_name(name), ours, "{name}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-FIREWALL-234. Technique: property. Oracle: invariant.
        /// Property: any two texts that make an attachment -- drawn near the
        /// rule, past its lengths and with every printable byte, and any text
        /// at all -- make a file's name that is one, holds no `/`, is neither
        /// `.` nor `..` and fits the kernel's 255 bytes.
        #[test]
        fn any_attachment_names_one_file_of_the_directory(
            container in "[a-zA-Z0-9][a-zA-Z0-9_.-]{0,240}",
            interface in "[!-~]{0,17}",
            text in any::<String>(),
        ) {
            for (container, interface) in [(&container, &interface), (&text, &interface), (&container, &text)] {
                if let Ok(attachment) = Attachment::new(container, interface) {
                    let name = attachment.file_name();
                    assert_eq!(named(&name), Some(attachment), "{name:?}");
                    assert!(!name.contains('/') && name != "." && name != "..");
                    assert!(name.len() <= 255);
                }
            }
        }
    }
}
