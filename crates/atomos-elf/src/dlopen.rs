// SPDX-License-Identifier: Apache-2.0

//! The libraries a program or a library loads by `dlopen`, as its
//! `.note.dlopen` says them: the UAPI group's "ELF dlopen metadata"
//! (UAPI.12). Each note is owned by `FDO`, of the type `0x407c0c0a`, in a
//! segment of notes the file loads, and its description is a JSON array of
//! objects, NUL-terminated: each object one dependency, its `soname` a
//! list of the libraries that meet it in the order they are tried -- one
//! meets it --, its `feature` the name of what it brings, its
//! `description` a sentence for people, and its `priority` how much the
//! object wants it: `required`, `recommended` (where none is said) or
//! `suggested`. A key the specification does not name is passed by, as it
//! asks of a reader, so that a later key breaks no reading.
//!
//! systemd writes one note for each `dlopen` site, so one feature may be
//! several notes -- its `tpm` is `libtss2-esys.so.0`, `libtss2-rc.so.0`
//! and `libtss2-mu.so.0`, three notes, each wanted -- and the dependencies
//! are kept one by one, never merged by their feature.

use super::Error;

/// The owner of a dlopen note.
const OWNER: &[u8] = b"FDO";

/// The type of a dlopen note (`FDO_DLOPEN_METADATA`).
pub(super) const KIND: u32 = 0x407c_0c0a;

/// Whether a note is a dlopen note.
pub(super) fn is_dlopen(owner: &[u8], kind: u32) -> bool {
    owner == OWNER && kind == KIND
}

/// One library a program loads by `dlopen`, as one entry of its note says
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dlopen {
    /// What it brings, where the note names it.
    pub feature: Option<String>,
    /// The sentence for people, where the note has one.
    pub description: Option<String>,
    /// How much the program wants it.
    pub priority: Priority,
    /// The libraries that meet it, by their sonames, in the order the
    /// program tries them: one of them meets it.
    pub sonames: Vec<String>,
}

/// How much a program wants a library it loads by `dlopen` (UAPI.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Priority {
    /// `required`: the program does not work without it.
    Required,
    /// `recommended`: what it brings is wanted where the program is.
    Recommended,
    /// `suggested`: what it brings is wanted where it is asked for.
    Suggested,
}

impl Priority {
    /// The word the note writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Required => "required",
            Self::Recommended => "recommended",
            Self::Suggested => "suggested",
        }
    }
}

atomos_error::error! {
    /// Why a dlopen note's description is no list of libraries: each a
    /// sentence about "it", the note.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Malformed {
        /// Not UTF-8 up to its NUL, or a NUL inside the text.
        #[error("it is not text")]
        NotText,
        /// Not JSON.
        #[error("it is not JSON")]
        NotJson,
        /// JSON, and not an array.
        #[error("it is not a JSON array")]
        NotArray,
        /// An entry that is not an object.
        #[error("an entry of it is not a JSON object")]
        NotObject,
        /// An entry without `soname`, or with an empty list of them.
        #[error("an entry of it names no soname")]
        NoSoname,
        /// A soname that is not a string, or no file's name.
        #[error("a soname of it is not a file's name")]
        SonameUnnamed,
        /// A `feature` or a `description` that is not a string.
        #[error("a feature or a description of it is not a string")]
        NotString,
        /// A `priority` of none of the three words.
        #[error("a priority of it is none of required, recommended and suggested")]
        PriorityUnknown,
    }
}

/// The libraries a dlopen note's description `description` names, in its
/// order.
///
/// # Errors
///
/// [`Error::DlopenMalformed`], with what is wrong with it.
pub fn read(description: &[u8]) -> Result<Vec<Dlopen>, Error> {
    entries(description).map_err(Error::DlopenMalformed)
}

/// [`read`], saying only what is wrong.
fn entries(description: &[u8]) -> Result<Vec<Dlopen>, Malformed> {
    // The text ends at its NUL; the padding after it is NULs as well.
    let end = description
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(description.len());
    if description[end..].iter().any(|byte| *byte != 0) {
        return Err(Malformed::NotText);
    }
    let text = std::str::from_utf8(&description[..end]).map_err(|_| Malformed::NotText)?;
    let value: atomos_json::Value = atomos_json::from_str(text).map_err(|_| Malformed::NotJson)?;
    let atomos_json::Value::Array(entries) = value else {
        return Err(Malformed::NotArray);
    };
    entries.iter().map(entry).collect()
}

/// One entry of the array.
fn entry(value: &atomos_json::Value) -> Result<Dlopen, Malformed> {
    let atomos_json::Value::Object(fields) = value else {
        return Err(Malformed::NotObject);
    };
    let text = |key: &str| match fields.get(key) {
        None => Ok(None),
        Some(atomos_json::Value::String(text)) => Ok(Some(text.clone())),
        Some(_) => Err(Malformed::NotString),
    };
    let priority = match fields.get("priority") {
        None => Priority::Recommended,
        Some(atomos_json::Value::String(word)) => [
            Priority::Required,
            Priority::Recommended,
            Priority::Suggested,
        ]
        .into_iter()
        .find(|priority| priority.word() == word)
        .ok_or(Malformed::PriorityUnknown)?,
        Some(_) => return Err(Malformed::PriorityUnknown),
    };
    let Some(atomos_json::Value::Array(listed)) = fields.get("soname") else {
        return Err(Malformed::NoSoname);
    };
    if listed.is_empty() {
        return Err(Malformed::NoSoname);
    }
    let sonames = listed
        .iter()
        .map(|soname| match soname {
            atomos_json::Value::String(name) if super::a_file_name(name) => Ok(name.clone()),
            _ => Err(Malformed::SonameUnnamed),
        })
        .collect::<Result<Vec<String>, Malformed>>()?;
    Ok(Dlopen {
        feature: text("feature")?,
        description: text("description")?,
        priority,
        sonames,
    })
}

#[cfg(test)]
mod tests {
    use super::{Dlopen, Malformed, Priority, read};
    use crate::Error;

    /// systemd 257's note for its `bpf` feature, as Debian 13's
    /// `libsystemd-shared-257.so` carries it, NUL and padding included.
    const BPF: &[u8] = b"[{\"feature\":\"bpf\",\"description\":\"Support firewalling and \
        sandboxing with BPF\",\"priority\":\"suggested\",\"soname\":[\"libbpf.so.1\",\
        \"libbpf.so.0\"]}]\0\0\0";

    /// Verifies: REQ-IMAGE-2. Technique: partition. Oracle: specification.
    /// A note's entries are read as UAPI.12 writes them, every key with its
    /// meaning and the alternatives in their order. Held to: UAPI.12's
    /// definition of each key, and systemd's own note.
    #[test]
    fn a_note_says_its_feature_its_priority_and_its_alternatives_in_order() {
        assert_eq!(
            read(BPF),
            Ok(vec![Dlopen {
                feature: Some("bpf".to_owned()),
                description: Some("Support firewalling and sandboxing with BPF".to_owned()),
                priority: Priority::Suggested,
                sonames: vec!["libbpf.so.1".to_owned(), "libbpf.so.0".to_owned()],
            }])
        );
        // Only the sonames said: recommended, as the specification has it,
        // and a key it does not name passed by.
        assert_eq!(
            read(b"[{\"soname\":[\"libz.so.1\"],\"later\":7}]\0"),
            Ok(vec![Dlopen {
                feature: None,
                description: None,
                priority: Priority::Recommended,
                sonames: vec!["libz.so.1".to_owned()],
            }])
        );
        // Each priority by its word, two entries in their order.
        let both = read(
            b"[{\"priority\":\"required\",\"soname\":[\"a.so\"]},\
              {\"priority\":\"recommended\",\"soname\":[\"b.so\"]}]",
        )
        .expect("read");
        assert_eq!(
            both.iter().map(|entry| entry.priority).collect::<Vec<_>>(),
            [Priority::Required, Priority::Recommended]
        );
        // An empty array: a note that names nothing.
        assert_eq!(read(b"[]\0"), Ok(Vec::new()));
    }

    /// Verifies: REQ-IMAGE-2. Technique: syntax. Oracle: specification.
    /// What is not a list of libraries is refused, naming why, never read as
    /// fewer of them (the owner's 2026-12-23: detect, never repair). Held to:
    /// UAPI.12's types of each key.
    #[test]
    fn what_is_not_a_list_of_libraries_is_refused_naming_why() {
        for (text, why) in [
            (&b"[{\"soname\":[\"a.so\"]}]\0x"[..], Malformed::NotText),
            (b"\xff", Malformed::NotText),
            (b"[{\"soname\":", Malformed::NotJson),
            (b"{\"soname\":[\"a.so\"]}", Malformed::NotArray),
            (b"[\"a.so\"]", Malformed::NotObject),
            (b"[{\"feature\":\"x\"}]", Malformed::NoSoname),
            (b"[{\"soname\":\"a.so\"}]", Malformed::NoSoname),
            (b"[{\"soname\":[]}]", Malformed::NoSoname),
            (b"[{\"soname\":[1]}]", Malformed::SonameUnnamed),
            (b"[{\"soname\":[\"\"]}]", Malformed::SonameUnnamed),
            (
                b"[{\"soname\":[\"/usr/lib/a.so\"]}]",
                Malformed::SonameUnnamed,
            ),
            (
                b"[{\"soname\":[\"a.so\"],\"feature\":1}]",
                Malformed::NotString,
            ),
            (
                b"[{\"soname\":[\"a.so\"],\"description\":[]}]",
                Malformed::NotString,
            ),
            (
                b"[{\"soname\":[\"a.so\"],\"priority\":\"wanted\"}]",
                Malformed::PriorityUnknown,
            ),
            (
                b"[{\"soname\":[\"a.so\"],\"priority\":2}]",
                Malformed::PriorityUnknown,
            ),
        ] {
            assert_eq!(read(text), Err(Error::DlopenMalformed(why)), "{text:?}");
        }
        assert_eq!(
            atomos_error::said(&Error::DlopenMalformed(Malformed::NoSoname)),
            "its dlopen note is no list of libraries: an entry of it names no soname"
        );
    }
}
