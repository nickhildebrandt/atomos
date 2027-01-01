// SPDX-License-Identifier: Apache-2.0

//! The requests one object is asked with (`gitprotocol-v2(5)`): each the
//! body of a `POST <repository>/git-upload-pack` -- its command, the hash
//! its names are in where the host names one, a delimiter, its arguments, a
//! flush.

use crate::advertisement::Capabilities;
use crate::line::{DELIMITER, FLUSH, LARGEST};
use crate::{Error, ObjectName};

/// The prefix every tag's reference begins with.
pub const TAGS: &str = "refs/tags/";

/// `ls-refs` for the tag `tag`: the references that begin with its whole
/// name, each with the object an annotated tag names (`peel`).
///
/// # Errors
///
/// [`Error::Oversized`] for a tag no packet can hold.
pub fn references(capabilities: &Capabilities, tag: &str) -> Result<Vec<u8>, Error> {
    let prefix = format!("ref-prefix {TAGS}{tag}\n");
    let length = prefix.len() + 4;
    if length > LARGEST {
        return Err(Error::Oversized { length });
    }
    Ok(written(capabilities, "ls-refs", &["peel\n", &prefix]))
}

/// A `fetch` of the one object `want` -- with `filter tree:0`, which leaves
/// out every tree and blob it reaches, Git sending an object wanted by name
/// all the same, and for a commit `deepen 1`, which leaves out its parents
/// -- without progress, and done: the answer is its pack, at once. Its
/// lines are its own words and a name of forty digits, each a packet.
#[must_use]
pub fn fetch(capabilities: &Capabilities, want: &ObjectName, commit: bool) -> Vec<u8> {
    let want = format!("want {want}\n");
    let mut arguments = vec![want.as_str()];
    if commit {
        arguments.push("deepen 1\n");
    }
    arguments.extend(["filter tree:0\n", "no-progress\n", "done\n"]);
    written(capabilities, "fetch", &arguments)
}

/// The request of `command` with `arguments`, each a line of at most
/// [`LARGEST`] bytes with its length: a packet each.
fn written(capabilities: &Capabilities, command: &str, arguments: &[&str]) -> Vec<u8> {
    let mut request = Vec::new();
    packet(&mut request, &format!("command={command}\n"));
    if capabilities.names_object_format() {
        packet(&mut request, "object-format=sha1\n");
    }
    request.extend_from_slice(DELIMITER);
    for argument in arguments {
        packet(&mut request, argument);
    }
    request.extend_from_slice(FLUSH);
    request
}

/// `line` written as a packet, its length first in four hexadecimal
/// digits: a line its caller holds to [`LARGEST`] bytes with them.
fn packet(request: &mut Vec<u8>, line: &str) {
    // The caller holds a line to `LARGEST` bytes, so its length with the
    // four digits is one of two bytes.
    let length = u16::try_from(line.len() + 4).unwrap_or(u16::MAX);
    request.extend_from_slice(atomos_hexadecimal::encode(length.to_be_bytes()).as_bytes());
    request.extend_from_slice(line.as_bytes());
}
