// SPDX-License-Identifier: Apache-2.0

//! XMP's native model (decision 0315 point 3): a packet read into the
//! data model of XMP Specification Part 1 (2012), section 6 -- properties
//! named by their namespace's URI and a local name, each a simple value, a
//! URI, a structure of fields or an array of items, with qualifiers -- from
//! every RDF form its section 7 serialises one in, and written back in one
//! canonical form that reads as the same model; and Extended XMP (Part 3,
//! section 1.1.3.1), a packet too large for a JPEG's segment split into a
//! standard packet and an extension named by its MD5, and joined again.
//!
//! Nothing is dropped because no list names it: a property in a namespace
//! no constant here names is read, kept and written like any other, by the
//! one XML reader with its namespaces open (`atomos_xml::read_open`). What
//! the model holds no place for is refused rather than lost -- an RDF form
//! XMP does not use, such as `rdf:ID` or a typed node -- and the caller
//! keeps such a packet's bytes as a block it does not read. Comments, the
//! packet wrapper's attributes, padding and the `x:xmptk` of `x:xmpmeta`
//! are the packet's framing, not its data, and are written afresh.
//!
//! The reader is bounded before it builds anything: a packet is at most
//! 16 MiB -- a standard one is under 64 KiB, an Extended XMP's joined a
//! few megabytes -- its values nest at most [`DEEPEST`] levels, its
//! elements twice that and three more and number at most 2^20, an
//! element has at most 4,096 attributes and 1,024 namespace declarations
//! are in scope at once, a text is at most the packet's bytes, and a
//! packet names at most 2^18 properties, fields and qualifiers
//! ([`MOST_NAMES`]): each name holds a copy of its namespace's URI, at most
//! 256 bytes, so the model costs a bounded multiple of its bytes. The
//! reader counts each value it descends into against [`DEEPEST`]; the
//! writer and the measures of Extended XMP go through a packet with a
//! stack of their own, so a packet built in code to any depth is written
//! without recursion.
//!
//! The model's equality is the data model's: two packets are equal when
//! their properties and their subject (`rdf:about`) are, whatever prefixes
//! they were written with ([`Packet::prefixes`]). A packet reads back from
//! its writing as itself (`Packet::written`) where it is one XML can
//! write: every namespace a non-empty URI outside RDF's and XML's own,
//! with none of `&<>"'`, a tab, a line feed or a carriage return in it;
//! every local name an XML name without a colon; every text of characters
//! XML holds; and the names of the properties at each level -- the
//! packet's, a structure's fields, a property's qualifiers -- distinct.
//! Every packet [`read`] gives is one.

mod extended;
mod read;
mod write;

use std::collections::BTreeMap;

use atomos_text_location::Location;

pub use self::extended::joined;
pub(crate) use self::extended::split;
pub use self::read::read;

/// RDF's namespace, of `rdf:RDF`, `rdf:Description` and the arrays.
pub const RDF: &str = "http://www.w3.org/1999/02/22-rdf-syntax-ns#";
/// XML's own namespace, of `xml:lang`.
pub const XML: &str = "http://www.w3.org/XML/1998/namespace";
/// The namespace of the packet's outer element, `x:xmpmeta`.
pub const META: &str = "adobe:ns:meta/";
/// Dublin Core, `dc`.
pub const DC: &str = "http://purl.org/dc/elements/1.1/";
/// XMP's basic schema, `xmp`.
pub const XMP: &str = "http://ns.adobe.com/xap/1.0/";
/// XMP's media management, `xmpMM`.
pub const XMP_MM: &str = "http://ns.adobe.com/xap/1.0/mm/";
/// XMP's graphical image type, `xmpGImg`, of a thumbnail's fields (XMP
/// Part 2, the Thumbnail type).
pub const XMP_GRAPHICS_IMAGE: &str = "http://ns.adobe.com/xap/1.0/g/img/";
/// XMP's rights management, `xmpRights`.
pub const XMP_RIGHTS: &str = "http://ns.adobe.com/xap/1.0/rights/";
/// XMP's note, `xmpNote`, of `xmpNote:HasExtendedXMP`.
pub const XMP_NOTE: &str = "http://ns.adobe.com/xmp/note/";
/// EXIF's properties, `exif`.
pub const EXIF: &str = "http://ns.adobe.com/exif/1.0/";
/// EXIF 2.3's properties as CIPA names them, `exifEX`.
pub const EXIF_EX: &str = "http://cipa.jp/exif/1.0/";
/// TIFF's properties, `tiff`.
pub const TIFF: &str = "http://ns.adobe.com/tiff/1.0/";
/// Photoshop's properties, `photoshop`.
pub const PHOTOSHOP: &str = "http://ns.adobe.com/photoshop/1.0/";
/// IPTC Core, `Iptc4xmpCore`.
pub const IPTC_CORE: &str = "http://iptc.org/std/Iptc4xmpCore/1.0/xmlns/";
/// IPTC Extension, `Iptc4xmpExt`.
pub const IPTC_EXTENSION: &str = "http://iptc.org/std/Iptc4xmpExt/2008-02-29/";
/// Camera Raw's settings, `crs`.
pub const CRS: &str = "http://ns.adobe.com/camera-raw-settings/1.0/";
/// The Metadata Working Group's regions, `mwg-rs`.
pub const MWG_REGIONS: &str = "http://www.metadataworkinggroup.com/schemas/regions/";

/// The language of a language alternative's default item (Part 1,
/// section 8.2.2.4).
pub const X_DEFAULT: &str = "x-default";

/// The most properties, fields and qualifiers a packet read may name.
pub const MOST_NAMES: usize = 1 << 18;

/// The deepest a value read may nest: a top-level property's value is at
/// depth 1, a field's, an item's or a qualifier's one deeper than the
/// value holding it. The deepest schema in wide use, the Metadata Working
/// Group's regions, nests five (a region's area in a list in its
/// information); 32 leaves the rest to schemas no one has met, while the
/// descent's frames stay within the fuzz targets' fixed stack.
pub const DEEPEST: usize = 32;

/// A property's name: its namespace's URI and its local name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Name {
    /// Its namespace's URI.
    pub namespace: String,
    /// Its local name.
    pub local: String,
}

/// A value (Part 1, section 6.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Value {
    /// A simple value: text.
    Simple(String),
    /// A simple value that is a URI, written as `rdf:resource`.
    Resource(String),
    /// A structure: its fields, in order, each named.
    Structure(Vec<Property>),
    /// An array.
    Array(Array),
}

/// A property, a structure's field or a qualifier: its name, its value,
/// its language and its other qualifiers (Part 1, section 6.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Property {
    /// Its name.
    pub name: Name,
    /// Its value.
    pub value: Value,
    /// Its `xml:lang` qualifier, the one qualifier XMP names itself (Part
    /// 1, section 6.3.2), held apart from the others.
    pub language: Option<String>,
    /// Its other qualifiers, in order.
    pub qualifiers: Vec<Property>,
}

/// The kind of an array (Part 1, section 6.2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ArrayKind {
    /// Unordered, `rdf:Bag`.
    Bag,
    /// Ordered, `rdf:Seq`.
    Seq,
    /// Alternatives, `rdf:Alt`: a language alternative where its items
    /// carry languages.
    Alt,
}

impl ArrayKind {
    /// Its RDF element's local name.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Bag => "Bag",
            Self::Seq => "Seq",
            Self::Alt => "Alt",
        }
    }
}

/// An array: its kind and its items in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Array {
    /// Its kind.
    pub kind: ArrayKind,
    /// Its items.
    pub items: Vec<Item>,
}

/// An array's item: its value, its language -- what tells a language
/// alternative's items apart -- and its other qualifiers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    /// Its value.
    pub value: Value,
    /// Its `xml:lang` qualifier.
    pub language: Option<String>,
    /// Its other qualifiers, in order.
    pub qualifiers: Vec<Property>,
}

/// An XMP packet: its top-level properties in document order, the
/// subject they are about, and the prefixes it was written with.
#[derive(Debug, Clone, Default)]
pub struct Packet {
    /// Its top-level properties, in document order.
    pub properties: Vec<Property>,
    /// What its properties are about, `rdf:about`: usually empty.
    pub about: String,
    /// The prefix the packet read was written with for each namespace its
    /// names use, by URI: no part of the data model, and so of no
    /// packet's equality, but what a writer writes a namespace with again
    /// where it can.
    pub prefixes: BTreeMap<String, String>,
}

/// Two packets are equal when their data models are: their properties
/// and their subject, whatever prefixes they were written with.
impl PartialEq for Packet {
    fn eq(&self, other: &Self) -> bool {
        self.properties == other.properties && self.about == other.about
    }
}

impl Eq for Packet {}

atomos_error::error! {
    /// Why a packet was refused, or could not be split or joined; where the
    /// packet's document has a place for it, that place.
    #[derive(Debug)]
    pub enum Error {
        /// What atomos's XML reader refuses -- no well-formed XML, or XML past
        /// the reader's bounds or that it does not read; it says where and why.
        #[error("in the XMP packet")]
        Xml(#[source] atomos_xml::Error),
        /// A root element that is neither `x:xmpmeta` holding one `rdf:RDF`
        /// nor `rdf:RDF`.
        #[error(
            "the XMP packet's element at {at} is neither x:xmpmeta holding one rdf:RDF nor rdf:RDF"
        )]
        Root {
            /// Where the element starts.
            at: Location,
        },
        /// An element where RDF takes a node: an `rdf:Description`, or in a
        /// property an array.
        #[error("the element `{name}` at {at} stands where RDF takes an rdf:Description or an array")]
        Node {
            /// Where the element starts.
            at: Location,
            /// Its local name.
            name: String,
        },
        /// Text beside elements: in a property element with children, or in
        /// RDF's own elements.
        #[error("the element at {at} holds text beside its elements")]
        Mixed {
            /// Where the element starts.
            at: Location,
        },
        /// A property element of more than one element inside it.
        #[error("the property element at {at} holds more than one element")]
        Children {
            /// Where the element starts.
            at: Location,
        },
        /// An `rdf:li` outside an array.
        #[error("the rdf:li at {at} stands outside an array")]
        Item {
            /// Where the element starts.
            at: Location,
        },
        /// An element in an array that is no `rdf:li`.
        #[error("the element `{name}` at {at} stands in an array, where only rdf:li may")]
        Unlisted {
            /// Where the element starts.
            at: Location,
            /// Its local name.
            name: String,
        },
        /// An attribute of RDF's or XML's namespace that XMP does not take
        /// where it stands: `rdf:ID`, `rdf:nodeID`, `rdf:datatype`, a
        /// `rdf:parseType` other than `Resource`, `xml:space`.
        #[error("the attribute `{name}` of the element at {at} is none XMP takes there")]
        Attribute {
            /// Where its element starts.
            at: Location,
            /// Its local name.
            name: String,
        },
        /// A property, or an attribute standing for one, in no namespace.
        #[error("the property `{name}` at {at} is in no namespace")]
        Unqualified {
            /// Where its element starts.
            at: Location,
            /// Its local name.
            name: String,
        },
        /// A property named in RDF's or XML's own namespace, or with a name
        /// XML writes no element with.
        #[error("the property `{name}` at {at} is named in RDF's or XML's namespace, or is no name")]
        Reserved {
            /// Where its element starts.
            at: Location,
            /// Its local name.
            name: String,
        },
        /// A namespace whose URI the writer could not write as it was read.
        #[error("the namespace `{uri}` of the element at {at} holds a character written only escaped")]
        Namespace {
            /// Where its element starts.
            at: Location,
            /// The URI.
            uri: String,
        },
        /// A property element of two forms at once: `rdf:resource` beside
        /// content or fields, `rdf:parseType` beside fields, fields beside
        /// content.
        #[error("the property element at {at} joins forms RDF keeps apart")]
        Combined {
            /// Where the element starts.
            at: Location,
        },
        /// A qualified value (Part 1, section 7.8) whose `rdf:value` carries
        /// qualifiers of its own, or a language beside the property's.
        #[error("the qualified value at {at} gives its rdf:value qualifiers or a language of its own")]
        Valued {
            /// Where the property element starts.
            at: Location,
        },
        /// A name given twice at one level: two top-level properties, two
        /// fields of a structure or two qualifiers.
        #[error("the property `{name}` at {at} is given twice")]
        Twice {
            /// Where the second starts.
            at: Location,
            /// Its namespace's URI and local name.
            name: String,
        },
        /// Two `rdf:Description`s about different subjects.
        #[error("the rdf:Description at {at} is about `{about}`, another subject than the packet's")]
        About {
            /// Where it starts.
            at: Location,
            /// Its subject.
            about: String,
        },
        /// A value nested deeper than [`DEEPEST`].
        #[error("the value at {at} nests deeper than the {limit} levels a value may")]
        Deep {
            /// Where its element starts.
            at: Location,
            /// The bound.
            limit: usize,
        },
        /// More names than [`MOST_NAMES`].
        #[error("the XMP packet names more than the {limit} properties it may")]
        Crowded {
            /// The bound.
            limit: usize,
        },
        /// A standard packet that does not fit its limit even with every
        /// property but `xmpNote:HasExtendedXMP` moved to the extension.
        #[error("the standard XMP does not fit in {limit} bytes with every property moved out")]
        Unsplittable {
            /// The limit.
            limit: usize,
        },
        /// MD5 could not be computed.
        #[error("the MD5 of the Extended XMP could not be computed")]
        Digest(#[source] atomos_cryptography::Refused),
        /// A standard packet that does not name the extension's GUID.
        #[error("the standard XMP names the extension `{named}`, and the one given is `{given}`")]
        Unnamed {
            /// The GUID its `xmpNote:HasExtendedXMP` names, empty for none.
            named: String,
            /// The GUID given.
            given: String,
        },
        /// An extension whose MD5 is not its GUID.
        #[error("the Extended XMP's MD5 is {digest}, where its GUID is `{guid}`")]
        Checksum {
            /// The GUID it was given with.
            guid: String,
            /// Its MD5, as a GUID is written.
            digest: String,
        },
        /// An extension that is no packet that reads.
        #[error("the Extended XMP is no packet that reads")]
        Extension(#[source] Box<Error>),
        /// An extension about another subject than its standard packet.
        #[error("the Extended XMP is about `{extension}`, and its standard XMP about `{standard}`")]
        Subject {
            /// The standard packet's subject.
            standard: String,
            /// The extension's.
            extension: String,
        },
        /// An extension that gives a property its standard packet has.
        #[error("the Extended XMP gives `{name}`, which its standard XMP has")]
        Overlap {
            /// Its namespace's URI and local name.
            name: String,
        },
    }
}

impl Name {
    /// The name `local` in the namespace `namespace`.
    #[must_use]
    pub fn new(namespace: &str, local: &str) -> Self {
        Self {
            namespace: namespace.to_owned(),
            local: local.to_owned(),
        }
    }

    /// Whether it is `local` in the namespace `namespace`.
    #[must_use]
    pub fn is(&self, namespace: &str, local: &str) -> bool {
        self.namespace == namespace && self.local == local
    }

    /// The name as a refusal says it: the URI and the local name joined,
    /// as XMP writes a name without a prefix.
    fn said(&self) -> String {
        format!("{}{}", self.namespace, self.local)
    }
}

impl Value {
    /// Its text, where it is a simple value.
    #[must_use]
    pub fn text(&self) -> Option<&str> {
        match self {
            Self::Simple(text) => Some(text),
            _ => None,
        }
    }

    /// The array it is, where it is one.
    #[must_use]
    pub fn array(&self) -> Option<&Array> {
        match self {
            Self::Array(array) => Some(array),
            _ => None,
        }
    }
}

impl Property {
    /// The property `local` in the namespace `namespace` of the value
    /// `value`, with no language and no qualifiers.
    #[must_use]
    pub fn new(namespace: &str, local: &str, value: Value) -> Self {
        Self {
            name: Name::new(namespace, local),
            value,
            language: None,
            qualifiers: Vec::new(),
        }
    }
}

impl Item {
    /// The item of the simple value `text`, with no language and no
    /// qualifiers.
    #[must_use]
    pub fn simple(text: &str) -> Self {
        Self {
            value: Value::Simple(text.to_owned()),
            language: None,
            qualifiers: Vec::new(),
        }
    }
}

impl Array {
    /// The texts of its items that are simple values, in order.
    pub fn texts(&self) -> impl Iterator<Item = &str> {
        self.items.iter().filter_map(|item| item.value.text())
    }

    /// The text of its first simple item in the language `language`,
    /// compared as RFC 3066 compares tags, ignoring case: of a language
    /// alternative, the item in that language, its default for
    /// [`X_DEFAULT`].
    #[must_use]
    pub fn alternative(&self, language: &str) -> Option<&str> {
        self.items
            .iter()
            .filter(|item| {
                item.language
                    .as_deref()
                    .is_some_and(|own| own.eq_ignore_ascii_case(language))
            })
            .find_map(|item| item.value.text())
    }
}

/// XMP's basic schema's property of the thumbnails (XMP Part 2).
const THUMBNAILS: &str = "Thumbnails";

/// The text of the `xmpGImg:image` field of the structure `value`, where
/// it is one with such a field.
fn image(value: &Value) -> Option<&str> {
    let Value::Structure(fields) = value else {
        return None;
    };
    fields
        .iter()
        .find(|field| field.name.is(XMP_GRAPHICS_IMAGE, "image"))?
        .value
        .text()
}

/// An image of `xmp:Thumbnails` ([`Packet::thumbnails`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Thumbnail<'a> {
    /// Its bytes, decoded from base64.
    Decoded(Vec<u8>),
    /// Its text, which does not decode as base64.
    Undecoded(&'a str),
}

/// The text of the `xmpGImg:image` field of the structure `value`, to
/// change.
fn image_mut(value: &mut Value) -> Option<&mut String> {
    let Value::Structure(fields) = value else {
        return None;
    };
    match &mut fields
        .iter_mut()
        .find(|field| field.name.is(XMP_GRAPHICS_IMAGE, "image"))?
        .value
    {
        Value::Simple(text) => Some(text),
        _ => None,
    }
}

/// The bytes an image's base64 `text` writes, its white space (RFC 2045's
/// line breaks) passed over.
fn decoded_image(text: &str) -> Option<Vec<u8>> {
    let base64: String = text
        .chars()
        .filter(|character| !character.is_ascii_whitespace())
        .collect();
    atomos_cryptography::base64::decode(&base64).ok()
}

impl Packet {
    /// Its top-level property `local` in the namespace `namespace`.
    #[must_use]
    pub fn property(&self, namespace: &str, local: &str) -> Option<&Property> {
        self.properties
            .iter()
            .find(|property| property.name.is(namespace, local))
    }

    /// `property` set: in the place of the top-level property of its name,
    /// which it gives back, or after the others where there is none.
    pub(crate) fn set(&mut self, property: Property) -> Option<Property> {
        let name = &property.name;
        if let Some(own) = self.properties.iter_mut().find(|own| own.name == *name) {
            return Some(std::mem::replace(own, property));
        }
        self.properties.push(property);
        None
    }

    /// Its top-level property `local` in the namespace `namespace`,
    /// removed.
    pub(crate) fn remove(&mut self, namespace: &str, local: &str) -> Option<Property> {
        let index = self
            .properties
            .iter()
            .position(|property| property.name.is(namespace, local))?;
        Some(self.properties.remove(index))
    }

    /// The images of `xmp:Thumbnails` -- an alternative of `xmpGImg`
    /// structures (XMP Part 2's basic schema), each image the thumbnail's
    /// bytes in base64 as RFC 2045 (6.8) writes it, line breaks among them
    /// -- in order: each decoded, or its text where it does not decode.
    #[must_use]
    pub fn thumbnails(&self) -> Vec<Thumbnail<'_>> {
        let Some(property) = self.property(XMP, THUMBNAILS) else {
            return Vec::new();
        };
        let images: Vec<&str> = match &property.value {
            Value::Array(array) => array
                .items
                .iter()
                .filter_map(|item| image(&item.value))
                .collect(),
            value => image(value).into_iter().collect(),
        };
        images
            .into_iter()
            .map(|text| decoded_image(text).map_or(Thumbnail::Undecoded(text), Thumbnail::Decoded))
            .collect()
    }

    /// Each image of `xmp:Thumbnails` ([`Packet::thumbnails`]) replaced by
    /// what `replaced` makes of its bytes, written in base64; the
    /// structure holding it taken out where its image does not decode or
    /// `replaced` makes nothing of it, and the property once it holds none.
    pub(crate) fn replace_thumbnails(&mut self, replaced: impl Fn(&[u8]) -> Option<Vec<u8>>) {
        let Some(property) = self
            .properties
            .iter_mut()
            .find(|property| property.name.is(XMP, THUMBNAILS))
        else {
            return;
        };
        // Whether the structure `value` is kept: without an image, or
        // with its image replaced.
        let kept = |value: &mut Value| {
            let Some(text) = image_mut(value) else {
                return true;
            };
            match decoded_image(text).and_then(|bytes| replaced(&bytes)) {
                Some(bytes) => {
                    *text = atomos_cryptography::base64::encode(&bytes);
                    true
                }
                None => false,
            }
        };
        let empty = match &mut property.value {
            Value::Array(array) => {
                array.items.retain_mut(|item| kept(&mut item.value));
                array.items.is_empty()
            }
            value => !kept(value),
        };
        if empty {
            self.remove(XMP, THUMBNAILS);
        }
    }

    /// The text of its top-level property `local` in the namespace
    /// `namespace`, where it is a simple value.
    #[must_use]
    pub fn text(&self, namespace: &str, local: &str) -> Option<&str> {
        self.property(namespace, local)
            .and_then(|property| property.value.text())
    }

    /// The text in the language `language` -- [`X_DEFAULT`] for its
    /// default -- of its top-level property `local` in the namespace
    /// `namespace`, where it is an array ([`Array::alternative`]).
    #[must_use]
    pub fn alternative(&self, namespace: &str, local: &str, language: &str) -> Option<&str> {
        self.property(namespace, local)
            .and_then(|property| property.value.array())
            .and_then(|array| array.alternative(language))
    }

    /// The texts of the simple items of its top-level property `local` in
    /// the namespace `namespace`, where it is an array; none where it is
    /// not.
    #[must_use]
    pub fn texts(&self, namespace: &str, local: &str) -> Vec<&str> {
        self.property(namespace, local)
            .and_then(|property| property.value.array())
            .map_or_default(|array| array.texts().collect())
    }

    /// The text `text` set in the language `language` of its top-level
    /// property `local` in the namespace `namespace`, a language
    /// alternative: the item in that language given the text, or a new
    /// item -- the default first, as Part 1, section 8.2.2.4 has it, any
    /// other last. A property of that name that is no `rdf:Alt` is
    /// replaced by a language alternative of the one item.
    pub(crate) fn set_alternative(
        &mut self,
        namespace: &str,
        local: &str,
        language: &str,
        text: &str,
    ) {
        let item = Item {
            language: Some(language.to_owned()),
            ..Item::simple(text)
        };
        let existing = self
            .properties
            .iter_mut()
            .find(|property| property.name.is(namespace, local))
            .and_then(|property| match &mut property.value {
                Value::Array(array) if array.kind == ArrayKind::Alt => Some(array),
                _ => None,
            });
        let Some(array) = existing else {
            self.set(Property::new(
                namespace,
                local,
                Value::Array(Array {
                    kind: ArrayKind::Alt,
                    items: vec![item],
                }),
            ));
            return;
        };
        let same = array.items.iter_mut().find(|own| {
            own.language
                .as_deref()
                .is_some_and(|own| own.eq_ignore_ascii_case(language))
        });
        match same {
            Some(own) => own.value = item.value,
            None if language.eq_ignore_ascii_case(X_DEFAULT) => array.items.insert(0, item),
            None => array.items.push(item),
        }
    }

    /// Its top-level property `local` in the namespace `namespace` set to
    /// an array of the kind `kind` of the simple items `texts`, in their
    /// order.
    pub(crate) fn set_texts(
        &mut self,
        namespace: &str,
        local: &str,
        kind: ArrayKind,
        texts: &[&str],
    ) {
        self.set(Property::new(
            namespace,
            local,
            Value::Array(Array {
                kind,
                items: texts.iter().map(|text| Item::simple(text)).collect(),
            }),
        ));
    }

    /// The packet written in one canonical form: the packet wrapper,
    /// `x:xmpmeta`, one `rdf:RDF` and one `rdf:Description` about
    /// [`Packet::about`] that declares every namespace its names use,
    /// every property in element form, and no padding. A namespace is
    /// written with the prefix the packet was read with where that is free
    /// ([`Packet::prefixes`]), else with its well-known one, else `ns1`,
    /// `ns2` and on; the text escaped by `atomos_xml::escaped`.
    #[must_use]
    pub(crate) fn written(&self) -> Vec<u8> {
        write::written(self, &write::Prefixes::of(self)).into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Array, ArrayKind, DC, Item, Name, Packet, Property, Thumbnail, Value, X_DEFAULT, XMP,
        XMP_GRAPHICS_IMAGE,
    };

    /// The packet of a title in two languages, a subject and a rating.
    fn sample() -> Packet {
        let mut packet = Packet::default();
        packet.set_alternative(DC, "title", "de", "Titel");
        packet.set_alternative(DC, "title", X_DEFAULT, "Title");
        packet.set_texts(DC, "subject", ArrayKind::Bag, &["one", "two"]);
        packet.set(Property::new(
            super::XMP,
            "Rating",
            Value::Simple("3".to_owned()),
        ));
        packet
    }

    /// A thumbnail's structure of `fields`, each an `xmpGImg` name and its
    /// value.
    fn thumbnail(fields: Vec<(&str, Value)>) -> Value {
        Value::Structure(
            fields
                .into_iter()
                .map(|(local, value)| Property::new(XMP_GRAPHICS_IMAGE, local, value))
                .collect(),
        )
    }

    /// A packet whose `xmp:Thumbnails` is `value`.
    fn thumbnails(value: Value) -> Packet {
        let mut packet = Packet::default();
        packet.set(Property::new(XMP, "Thumbnails", value));
        packet
    }

    /// Verifies: REQ-METADATA-17. Technique: partition. Oracle: specification.
    /// XMP Part 2's Thumbnail type and RFC 2045 (6.8): a thumbnail's image is read from its base64, line breaks passed over,
    /// in an alternative or a structure of its own; one that does not
    /// decode is given as its text. Replaced, each image is written anew,
    /// a structure without an image kept, and one whose image does not
    /// decode or is given nothing taken out, with the property once empty.
    #[test]
    fn thumbnails_are_read_from_base64_and_replaced_or_taken_out() {
        let image = |text: &str| ("image", Value::Simple(text.to_owned()));
        let format = ("format", Value::Simple("JPEG".to_owned()));
        let item = |value: Value| Item {
            value,
            language: None,
            qualifiers: Vec::new(),
        };
        let mut packet = thumbnails(Value::Array(Array {
            kind: ArrayKind::Alt,
            items: vec![
                item(thumbnail(vec![format.clone(), image("YWJj\nZGVm")])),
                item(thumbnail(vec![format.clone()])),
                item(thumbnail(vec![image("not base64")])),
                // An image of another value than text is no image.
                item(thumbnail(vec![("image", Value::Structure(Vec::new()))])),
                item(Value::Simple("no structure".to_owned())),
            ],
        }));
        assert_eq!(
            packet.thumbnails(),
            [
                Thumbnail::Decoded(b"abcdef".to_vec()),
                Thumbnail::Undecoded("not base64")
            ]
        );
        packet.replace_thumbnails(|bytes| Some([bytes, b"!"].concat()));
        assert_eq!(
            packet.thumbnails(),
            [Thumbnail::Decoded(b"abcdef!".to_vec())]
        );
        let items = |packet: &Packet| {
            packet
                .property(XMP, "Thumbnails")
                .and_then(|thumbnails| thumbnails.value.array())
                .map(|array| array.items.len())
        };
        assert_eq!(items(&packet), Some(4));
        packet.replace_thumbnails(|_| None);
        assert_eq!(items(&packet), Some(3));
        // A structure of its own, not in an alternative.
        let mut packet = thumbnails(thumbnail(vec![image("YWJj")]));
        assert_eq!(packet.thumbnails(), [Thumbnail::Decoded(b"abc".to_vec())]);
        packet.replace_thumbnails(|bytes| Some(bytes.to_vec()));
        assert_eq!(packet.thumbnails(), [Thumbnail::Decoded(b"abc".to_vec())]);
        packet.replace_thumbnails(|_| None);
        assert_eq!(packet.property(XMP, "Thumbnails"), None);
        // An alternative left empty goes with its property, and a packet
        // without thumbnails has none to give or replace.
        let mut packet = thumbnails(Value::Array(Array {
            kind: ArrayKind::Alt,
            items: vec![item(thumbnail(vec![image("####")]))],
        }));
        packet.replace_thumbnails(|bytes| Some(bytes.to_vec()));
        assert_eq!(packet, Packet::default());
        assert_eq!(packet.thumbnails(), []);
        packet.replace_thumbnails(|bytes| Some(bytes.to_vec()));
        assert_eq!(packet, Packet::default());
    }

    /// Verifies: REQ-METADATA-11. Technique: scenario. Oracle: specification.
    /// A language alternative keeps its default first (Part 1, section
    /// 8.2.2.4), and each language is found ignoring case.
    #[test]
    fn a_language_alternative_keeps_its_default_first() {
        let mut packet = sample();
        assert_eq!(
            packet.property(DC, "title").map(|title| &title.value),
            Some(&Value::Array(Array {
                kind: ArrayKind::Alt,
                items: vec![
                    Item {
                        language: Some("x-default".to_owned()),
                        ..Item::simple("Title")
                    },
                    Item {
                        language: Some("de".to_owned()),
                        ..Item::simple("Titel")
                    },
                ],
            }))
        );
        assert_eq!(packet.alternative(DC, "title", "DE"), Some("Titel"));
        assert_eq!(packet.alternative(DC, "title", "fr"), None);
        packet.set_alternative(DC, "title", "X-Default", "Other");
        assert_eq!(packet.alternative(DC, "title", X_DEFAULT), Some("Other"));
        packet.set_alternative(DC, "title", "fr", "Titre");
        assert_eq!(
            packet
                .property(DC, "title")
                .and_then(|title| title.value.array())
                .map(|array| array.items.len()),
            Some(3)
        );
    }

    /// Verifies: REQ-METADATA-11. Technique: state-transition. Oracle: specification.
    /// A property set takes the place of the one of its name, a new one
    /// goes last, and one removed is given back; a language alternative set
    /// over a property that is none replaces it.
    #[test]
    fn a_property_set_keeps_its_place_and_a_new_one_goes_last() {
        let mut packet = sample();
        let old = packet.set(Property::new(DC, "subject", Value::Simple("s".to_owned())));
        assert_eq!(
            old.map(|old| old.value.array().map(|array| array.texts().count())),
            Some(Some(2))
        );
        assert_eq!(
            packet
                .properties
                .iter()
                .map(|property| property.name.local.as_str())
                .collect::<Vec<_>>(),
            ["title", "subject", "Rating"]
        );
        assert_eq!(packet.text(DC, "subject"), Some("s"));
        assert_eq!(packet.texts(DC, "subject"), Vec::<&str>::new());
        assert_eq!(packet.text(DC, "title"), None);
        packet.set_alternative(DC, "subject", X_DEFAULT, "alone");
        assert_eq!(packet.alternative(DC, "subject", X_DEFAULT), Some("alone"));
        let removed = packet.remove(super::XMP, "Rating");
        assert_eq!(
            removed.map(|removed| removed.name),
            Some(Name::new(super::XMP, "Rating"))
        );
        assert_eq!(packet.remove(super::XMP, "Rating"), None);
        assert_eq!(packet.properties.len(), 2);
    }

    /// Verifies: REQ-METADATA-11. Technique: partition. Oracle: specification.
    /// An array's texts are its simple items'; a bag's are its members in
    /// order; the kinds' words are RDF's element names.
    #[test]
    fn an_array_s_texts_are_its_simple_items() {
        let packet = sample();
        assert_eq!(packet.texts(DC, "subject"), ["one", "two"]);
        assert_eq!(packet.texts(DC, "absent"), Vec::<&str>::new());
        let mixed = Array {
            kind: ArrayKind::Seq,
            items: vec![
                Item::simple("a"),
                Item {
                    value: Value::Resource("urn:b".to_owned()),
                    ..Item::simple("")
                },
            ],
        };
        assert_eq!(mixed.texts().collect::<Vec<_>>(), ["a"]);
        assert_eq!(
            [ArrayKind::Bag, ArrayKind::Seq, ArrayKind::Alt].map(ArrayKind::word),
            ["Bag", "Seq", "Alt"]
        );
    }

    /// Verifies: REQ-METADATA-11. Technique: partition. Oracle: specification.
    /// Packets are equal by their data model, whatever prefixes they were
    /// written with.
    #[test]
    fn packets_are_equal_by_their_data_model_not_their_prefixes() {
        let mut prefixed = sample();
        prefixed.prefixes.insert(DC.to_owned(), "dublin".to_owned());
        assert_eq!(prefixed, sample());
        let mut other = sample();
        other.about = "uuid:1".to_owned();
        assert_ne!(other, sample());
    }

    mod packets {
        //! What holds for every XMP packet and every byte string, not just the
        //! chosen ones: a packet written reads back as the same data model; a
        //! packet split for any limit joins back into itself; and no bytes, a
        //! written packet's mutated ones among them, make the reader panic. The
        //! packets are written and split by the model's own writer, which is the
        //! engine's alone.

        use std::collections::BTreeSet;

        use proptest::prelude::*;

        use crate::xmp::{self, Array, ArrayKind, Item, Name, Packet, Property, Value, XMP_NOTE};

        /// The namespaces names are drawn from: well-known ones and others.
        const NAMESPACES: &[&str] = &[
            xmp::DC,
            xmp::XMP,
            xmp::EXIF,
            xmp::CRS,
            "urn:unknown",
            "http://example.com/schema/1.0/",
            "urn:another#",
        ];

        /// Text any value may hold: every character XML holds but the noncharacters
        /// and the private and control ones -- a tab, a line feed and a carriage
        /// return among them.
        fn text() -> impl Strategy<Value = String> {
            "[\\PC\t\n\r]{0,12}"
        }

        fn name() -> impl Strategy<Value = Name> {
            (
                proptest::sample::select(NAMESPACES),
                "[a-zA-Z_][a-zA-Z0-9_.-]{0,6}",
            )
                .prop_map(|(namespace, local)| Name::new(namespace, &local))
        }

        fn language() -> impl Strategy<Value = Option<String>> {
            proptest::option::of(prop_oneof![
                Just("x-default".to_owned()),
                "[a-z]{2}(-[A-Z]{2})?",
            ])
        }

        /// `properties` with each name once, its first.
        fn distinct(properties: Vec<Property>) -> Vec<Property> {
            let mut names = BTreeSet::new();
            properties
                .into_iter()
                .filter(|property| names.insert(property.name.clone()))
                .collect()
        }

        /// A property of a value `value` makes: a name, a language and qualifiers
        /// of simple values.
        fn property(value: impl Strategy<Value = Value>) -> impl Strategy<Value = Property> {
            (
                name(),
                value,
                language(),
                proptest::collection::vec((name(), text(), language()), 0..3),
            )
                .prop_map(|(name, value, language, qualifiers)| Property {
                    name,
                    value,
                    language,
                    qualifiers: distinct(
                        qualifiers
                            .into_iter()
                            .map(|(name, text, language)| Property {
                                language,
                                ..Property::new(&name.namespace, &name.local, Value::Simple(text))
                            })
                            .collect(),
                    ),
                })
        }

        /// Values nested up to four levels: text and URIs, structures and arrays
        /// of them, each item with a language and qualifiers.
        fn value() -> impl Strategy<Value = Value> {
            let leaf = prop_oneof![
                text().prop_map(Value::Simple),
                text().prop_map(Value::Resource)
            ];
            leaf.prop_recursive(4, 48, 4, |inner| {
                let item = (
                    inner.clone(),
                    language(),
                    proptest::collection::vec(property(text().prop_map(Value::Simple)), 0..2),
                )
                    .prop_map(|(value, language, qualifiers)| Item {
                        value,
                        language,
                        qualifiers: distinct(qualifiers),
                    });
                prop_oneof![
                    proptest::collection::vec(property(inner), 0..4)
                        .prop_map(|fields| Value::Structure(distinct(fields))),
                    (
                        proptest::sample::select(vec![
                            ArrayKind::Bag,
                            ArrayKind::Seq,
                            ArrayKind::Alt
                        ]),
                        proptest::collection::vec(item, 0..4),
                    )
                        .prop_map(|(kind, items)| Value::Array(Array { kind, items })),
                ]
            })
        }

        fn packet() -> impl Strategy<Value = Packet> {
            (proptest::collection::vec(property(value()), 0..6), text()).prop_map(
                |(properties, about)| Packet {
                    properties: distinct(properties),
                    about,
                    ..Packet::default()
                },
            )
        }

        proptest! {
            #![proptest_config(atomos_testkit::properties::configuration())]

            /// Verifies: REQ-METADATA-11. Technique: property. Oracle: relation.
            /// Every packet written reads back as itself, and its writing written
            /// again is the same bytes.
            #[test]
            fn every_packet_written_reads_back_as_itself(packet in packet()) {
                let written = packet.written();
                let read = xmp::read(&written);
                prop_assert!(read.is_ok(), "{}: {:?}", String::from_utf8_lossy(&written), read);
                let read = read.expect("read");
                prop_assert_eq!(&read, &packet);
                prop_assert_eq!(read.written(), written);
            }

            /// Verifies: REQ-METADATA-12. Technique: property. Oracle: relation.
            /// A packet split for any limit it can be split for gives a standard
            /// packet within the limit, and the two joined back are the packet --
            /// its properties in another order, and the standard's
            /// `xmpNote:HasExtendedXMP` naming the extension.
            #[test]
            fn every_packet_split_joins_back_into_itself(
                packet in packet(),
                limit in 0_usize..4096,
            ) {
                let Ok(split) = xmp::split(&packet, limit, None) else {
                    return Ok(());
                };
                prop_assert!(split.standard.len() <= limit);
                let standard = xmp::read(&split.standard).expect("read");
                let mut joined = match split.extension {
                    Some(extension) => xmp::joined(standard, &extension.bytes, &extension.guid)
                        .expect("joined"),
                    None => standard,
                };
                joined.remove(XMP_NOTE, "HasExtendedXMP");
                let mut expected = packet;
                expected.remove(XMP_NOTE, "HasExtendedXMP");
                let sorted = |packet: &mut Packet| {
                    packet.properties.sort_by(|one, other| one.name.cmp(&other.name));
                };
                sorted(&mut joined);
                sorted(&mut expected);
                prop_assert_eq!(joined, expected);
            }

            /// Verifies: REQ-METADATA-20. Technique: property. Oracle: invariant.
            /// Reading any bytes ends in a packet or a refusal, never a panic.
            #[test]
            fn reading_any_bytes_ends_in_a_packet_or_a_refusal(
                bytes in proptest::collection::vec(any::<u8>(), 0..512),
            ) {
                if let Ok(packet) = xmp::read(&bytes) {
                    prop_assert_eq!(xmp::read(&packet.written()).ok(), Some(packet));
                }
            }

            /// Verifies: REQ-METADATA-20, REQ-METADATA-11. Technique: property. Oracle: invariant.
            /// A written packet with a byte changed, inserted or removed reads as a
            /// packet or is refused, never a panic; where it reads, its writing
            /// reads back as it.
            #[test]
            fn a_written_packet_mutated_reads_or_is_refused(
                packet in packet(),
                at in any::<proptest::sample::Index>(),
                byte in any::<u8>(),
                change in 0_u8..3,
            ) {
                let mut bytes = packet.written();
                let place = at.index(bytes.len());
                match change {
                    0 => bytes[place] = byte,
                    1 => bytes.insert(place, byte),
                    _ => {
                        bytes.remove(place);
                    }
                }
                if let Ok(read) = xmp::read(&bytes) {
                    prop_assert_eq!(xmp::read(&read.written()).ok(), Some(read));
                }
            }
        }
    }
}
