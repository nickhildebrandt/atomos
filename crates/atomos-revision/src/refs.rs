// SPDX-License-Identifier: Apache-2.0

//! References as Git keeps them in files (`gitrepository-layout(5)`): one
//! a file -- `HEAD`, or a loose ref under `refs/` -- that names an object
//! or, symbolically, another reference; and `packed-refs`, a line a
//! reference, where `git pack-refs` put those it took out of their files.

use std::collections::BTreeMap;

use crate::object::{NAME, Name};

/// What is wrong with a reference's file or with `packed-refs`.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// The file names neither an object nor another reference.
    #[error("the reference names neither an object nor another reference")]
    Target,
    /// A line of `packed-refs` that is no reference.
    #[error("line {0} of packed-refs is no reference")]
    Line(usize),
}

/// What a reference's file says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// Another reference, by its whole name: `refs/heads/main`.
    Symbolic(String),
    /// An object, by its name.
    Direct(Name),
}

impl Target {
    /// A reference's file: `ref: <name>` and a line's end, or an object's
    /// name in lower-case hexadecimal and a line's end, as Git writes them.
    ///
    /// # Errors
    ///
    /// [`Error::Target`] for anything else: a name outside `refs/` or with
    /// what no reference's name holds, or a broken object name.
    pub fn read(file: &[u8]) -> Result<Self, Error> {
        let line = file.strip_suffix(b"\n").unwrap_or(file);
        if let Some(name) = line.strip_prefix(b"ref: ") {
            let name = std::str::from_utf8(name).map_err(|_| Error::Target)?;
            return if named(name) {
                Ok(Self::Symbolic(name.to_owned()))
            } else {
                Err(Error::Target)
            };
        }
        object(line).map(Self::Direct).ok_or(Error::Target)
    }
}

/// What `packed-refs` says: each reference it holds, and the object it
/// names -- not the one an annotated tag's peeled line, `^<name>`, adds.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Packed {
    /// Each reference by its whole name.
    references: BTreeMap<String, Name>,
}

impl Packed {
    /// `packed-refs`: a first line of `#` that says how it was written,
    /// then `<name of an object> <name of a reference>` a line, and after a
    /// tag's line the object it peels to.
    ///
    /// # Errors
    ///
    /// [`Error::Line`] for a line that is none of these, or a peeled line
    /// after no reference.
    pub fn read(file: &[u8]) -> Result<Self, Error> {
        let mut references = BTreeMap::new();
        let mut after_reference = false;
        for (at, line) in file.split(|byte| *byte == b'\n').enumerate() {
            let number = at + 1;
            if line.is_empty() {
                continue;
            }
            if line.starts_with(b"#") && at == 0 {
                continue;
            }
            if let Some(peeled) = line.strip_prefix(b"^") {
                if !after_reference || object(peeled).is_none() {
                    return Err(Error::Line(number));
                }
                after_reference = false;
                continue;
            }
            let (hexadecimal, name) = line
                .get(..2 * NAME)
                .zip(line.get(2 * NAME..))
                .ok_or(Error::Line(number))?;
            let name = name
                .strip_prefix(b" ")
                .and_then(|name| std::str::from_utf8(name).ok())
                .filter(|name| named(name))
                .ok_or(Error::Line(number))?;
            let id = object(hexadecimal).ok_or(Error::Line(number))?;
            references.insert(name.to_owned(), id);
            after_reference = true;
        }
        Ok(Self { references })
    }

    /// The object the reference `name` names, where it is held here.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<Name> {
        self.references.get(name).copied()
    }
}

/// An object's name in lower-case hexadecimal, as a reference writes it.
fn object(hexadecimal: &[u8]) -> Option<Name> {
    let lower = hexadecimal
        .iter()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte));
    let mut name = [0u8; NAME];
    (lower && hex::decode_to_slice(hexadecimal, &mut name).is_ok()).then_some(name)
}

/// Whether `name` is a reference's whole name as this reads one: under
/// `refs/`, with no part empty, `.` or `..`, and none of what
/// `git-check-ref-format(1)` keeps out of one -- a control character, a
/// space, `~^:?*[\`.
fn named(name: &str) -> bool {
    name.strip_prefix("refs/").is_some_and(|rest| {
        rest.split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
    }) && !name
        .chars()
        .any(|character| character.is_control() || " ~^:?*[\\".contains(character))
}

#[cfg(test)]
mod tests {
    use super::{Error, Packed, Target};

    const ID: &str = "0123456789abcdef0123456789abcdef01234567";

    fn id() -> [u8; 20] {
        let mut name = [0u8; 20];
        hex::decode_to_slice(ID, &mut name).expect("hexadecimal");
        name
    }

    #[test]
    fn a_reference_names_another_or_an_object() {
        assert_eq!(
            Target::read(b"ref: refs/heads/feat/version-identity\n"),
            Ok(Target::Symbolic(
                "refs/heads/feat/version-identity".to_owned()
            ))
        );
        assert_eq!(
            Target::read(format!("{ID}\n").as_bytes()),
            Ok(Target::Direct(id()))
        );
        assert_eq!(Target::read(ID.as_bytes()), Ok(Target::Direct(id())));
    }

    #[test]
    fn a_reference_that_names_nothing_git_names_is_refused() {
        for file in [
            &b""[..],
            b"ref: \n",
            b"ref: HEAD\n",
            b"ref: refs/heads/a b\n",
            b"ref: refs/heads/../x\n",
            b"ref: refs//x\n",
            b"ref: refs/heads/\xff\n",
            b"0123456789ABCDEF0123456789ABCDEF01234567\n",
            b"0123456789abcdef0123456789abcdef0123456\n",
            b"0123456789abcdef0123456789abcdef012345678\n",
            b"0123456789abcdef0123456789abcdef0123456g\n",
        ] {
            assert_eq!(Target::read(file), Err(Error::Target), "{file:?}");
        }
    }

    #[test]
    fn packed_references_name_their_objects_and_skip_what_a_tag_peels_to() {
        let file = format!(
            "# pack-refs with: peeled fully-peeled sorted \n{ID} refs/heads/main\n{ID} \
             refs/tags/v1\n^{}\n\n",
            "f".repeat(40)
        );
        let packed = Packed::read(file.as_bytes()).expect("packed references");
        assert_eq!(packed.get("refs/heads/main"), Some(id()));
        assert_eq!(packed.get("refs/tags/v1"), Some(id()));
        assert_eq!(packed.get("refs/heads/other"), None);
        assert_eq!(Packed::read(b""), Ok(Packed::default()));
    }

    #[test]
    fn a_packed_line_that_is_no_reference_is_refused_by_its_number() {
        for (file, line) in [
            (format!("{ID} refs/heads/main\n# a note\n"), 2),
            (format!("^{ID}\n"), 1),
            (format!("{ID} refs/heads/main\n^{ID}\n^{ID}\n"), 3),
            (format!("{ID} refs/heads/main\n^nothing\n"), 2),
            ("0123\n".to_owned(), 1),
            (format!("{ID}refs/heads/main\n"), 1),
            (format!("{ID} HEAD\n"), 1),
            (format!("{} refs/heads/main\n", "g".repeat(40)), 1),
        ] {
            assert_eq!(
                Packed::read(file.as_bytes()),
                Err(Error::Line(line)),
                "{file}"
            );
        }
    }

    proptest::proptest! {
        #[test]
        fn a_packed_reference_to_any_object_reads_back(
            name in proptest::array::uniform20(proptest::num::u8::ANY),
        ) {
            let file = format!("{} refs/heads/any\n", hex::encode(name));
            let packed = Packed::read(file.as_bytes()).expect("packed references");
            proptest::prop_assert_eq!(packed.get("refs/heads/any"), Some(name));
            proptest::prop_assert_eq!(Target::read(&file.as_bytes()[..40]), Ok(Target::Direct(name)));
        }
    }
}
