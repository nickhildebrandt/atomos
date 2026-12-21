// SPDX-License-Identifier: Apache-2.0
//
// From wayland-scanner 0.31.11 (`src/protocol.rs`) by Elinor Berger and the
// wayland-rs contributors, under the MIT licence, whose notice is in this
// crate's ATTRIBUTION.md; restructured for atomos.

//! A Wayland protocol as its XML describes it: the elements and attributes
//! of `wayland.dtd`, each one field, read by [`read`](crate::read).
//!
//! The model is the XML's and no more: what a name becomes in Rust is the
//! generator's business, and a reference -- an argument's interface, its
//! enumeration -- is kept as the text the XML names it by and resolved only
//! when the code is generated, against every protocol generated together.

/// One protocol: the XML file's `<protocol>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protocol {
    /// Its name, as `<protocol name>` gives it: `wayland`, `xdg_shell`.
    pub name: String,
    /// The `<copyright>` text, as written.
    pub copyright: Option<String>,
    /// The protocol's `<description>`.
    pub description: Option<Description>,
    /// Its interfaces, in the order the XML lists them.
    pub interfaces: Vec<Interface>,
}

/// A `<description>`: its one-line summary and its text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Description {
    /// The `summary` attribute, its runs of white space made one space.
    pub summary: String,
    /// The text, as written between the tags.
    pub text: String,
}

/// An `<interface>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Interface {
    /// Its name: `wl_surface`.
    pub name: String,
    /// The newest version the XML describes.
    pub version: u32,
    /// Whether it is `frozen`: no version after this one will be made.
    pub frozen: bool,
    /// Its `<description>`.
    pub description: Option<Description>,
    /// Its requests, in their order, which is their opcode.
    pub requests: Vec<Message>,
    /// Its events, in their order, which is their opcode.
    pub events: Vec<Message>,
    /// Its enumerations.
    pub enumerations: Vec<Enumeration>,
}

/// A `<request>` or an `<event>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// Its name: `attach`.
    pub name: String,
    /// Whether it is a destructor (`type="destructor"`): the object is gone
    /// once it is sent.
    pub destructor: bool,
    /// The version of the interface it came in.
    pub since: u32,
    /// The version from which it is no longer to be used, where the XML
    /// says one.
    pub deprecated_since: Option<u32>,
    /// Its `<description>`.
    pub description: Option<Description>,
    /// Its arguments, in their order on the wire.
    pub arguments: Vec<Argument>,
}

/// An `<arg>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Argument {
    /// Its name: `buffer`.
    pub name: String,
    /// What it is on the wire.
    pub kind: Kind,
    /// The interface an `object` or `new_id` is of; none for one of any
    /// interface.
    pub interface: Option<String>,
    /// The `summary` attribute, its runs of white space made one space.
    pub summary: Option<String>,
    /// Its `<description>`.
    pub description: Option<Description>,
    /// Whether a null object or string may be sent (`allow-null`).
    pub nullable: bool,
    /// The enumeration an `int` or `uint` takes its values from: `format`
    /// for the interface's own, `wl_shm.format` for another's.
    pub enumeration: Option<String>,
}

/// What an argument is on the wire: the `type` attribute.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// A signed 32-bit integer.
    Int,
    /// An unsigned 32-bit integer.
    Uint,
    /// A signed 24.8 fixed-point number.
    Fixed,
    /// A string, NUL-terminated on the wire.
    String,
    /// An object's ID.
    Object,
    /// The ID of an object the message makes.
    NewId,
    /// An array of bytes.
    Array,
    /// A file descriptor, passed beside the bytes.
    Fd,
}

impl Kind {
    /// The kind `type` names; none for a word that names no kind.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        Some(match word {
            "int" => Self::Int,
            "uint" => Self::Uint,
            "fixed" => Self::Fixed,
            "string" => Self::String,
            "object" => Self::Object,
            "new_id" => Self::NewId,
            "array" => Self::Array,
            "fd" => Self::Fd,
            _ => return None,
        })
    }

    /// Whether `allow-null` may be said of it: a string or an object may be
    /// null on the wire, nothing else may -- as libwayland's own scanner
    /// refuses the attribute anywhere else.
    #[must_use]
    pub fn nullable(self) -> bool {
        matches!(self, Self::String | Self::Object)
    }
}

/// An `<enum>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Enumeration {
    /// Its name: `format`.
    pub name: String,
    /// The version of the interface it came in.
    pub since: u32,
    /// Whether its values are flags, combined by OR (`bitfield="true"`).
    pub bitfield: bool,
    /// Its `<description>`.
    pub description: Option<Description>,
    /// Its entries, in their order.
    pub entries: Vec<Entry>,
}

/// An `<entry>` of an enumeration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Its name: `argb8888`, or `90` for a name that is a number.
    pub name: String,
    /// Its value.
    pub value: u32,
    /// Whether the XML writes the value in hexadecimal, after `0x`: a
    /// format code's four characters read so, as the generated code
    /// writes it too.
    pub hexadecimal: bool,
    /// The version of the interface it came in.
    pub since: u32,
    /// The version from which it is no longer to be used, where the XML
    /// says one.
    pub deprecated_since: Option<u32>,
    /// The `summary` attribute, its runs of white space made one space.
    pub summary: Option<String>,
    /// Its `<description>`.
    pub description: Option<Description>,
}

#[cfg(test)]
mod tests {
    use super::Kind;

    #[test]
    fn every_wire_type_is_named_by_its_word() {
        for (word, kind) in [
            ("int", Kind::Int),
            ("uint", Kind::Uint),
            ("fixed", Kind::Fixed),
            ("string", Kind::String),
            ("object", Kind::Object),
            ("new_id", Kind::NewId),
            ("array", Kind::Array),
            ("fd", Kind::Fd),
        ] {
            assert_eq!(Kind::named(word), Some(kind), "{word}");
        }
        assert_eq!(
            Kind::named("destructor"),
            None,
            "a message's type, no argument's"
        );
        assert_eq!(Kind::named("Int"), None, "the words are lower case");
    }

    #[test]
    fn only_strings_and_objects_may_be_null() {
        let nullable: Vec<Kind> = [
            Kind::Int,
            Kind::Uint,
            Kind::Fixed,
            Kind::String,
            Kind::Object,
            Kind::NewId,
            Kind::Array,
            Kind::Fd,
        ]
        .into_iter()
        .filter(|kind| kind.nullable())
        .collect();
        assert_eq!(nullable, [Kind::String, Kind::Object]);
    }
}
