// SPDX-License-Identifier: Apache-2.0

//! The writer of an XMP packet: its one canonical serialisation, and the
//! prefixes its namespaces are written with. A packet is gone through with
//! a stack of the writer's own, never by recursion, so that a packet of
//! any depth is written.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use atomos_xml::escaped;

use super::{ArrayKind, META, Name, Packet, Property, RDF, Value};

/// The packet wrapper's start (Part 1, section 7.3.2): its byte order mark
/// and the identifier every packet carries.
const BEGIN: &str = "<?xpacket begin=\"\u{feff}\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>\n";

/// The packet wrapper's end: a packet that may be written in place.
const END: &str = "<?xpacket end=\"w\"?>";

/// The prefixes of the namespaces XMP's specifications and the schemas in
/// wide use name, which a namespace is written with where the packet was
/// read with none of its own.
const WELL_KNOWN: &[(&str, &str)] = &[
    (super::DC, "dc"),
    (super::XMP, "xmp"),
    (super::XMP_MM, "xmpMM"),
    (super::XMP_RIGHTS, "xmpRights"),
    (super::XMP_NOTE, "xmpNote"),
    (super::EXIF, "exif"),
    (super::EXIF_EX, "exifEX"),
    (super::TIFF, "tiff"),
    (super::PHOTOSHOP, "photoshop"),
    (super::IPTC_CORE, "Iptc4xmpCore"),
    (super::IPTC_EXTENSION, "Iptc4xmpExt"),
    (super::CRS, "crs"),
    (super::MWG_REGIONS, "mwg-rs"),
    ("http://ns.adobe.com/xap/1.0/sType/ResourceEvent#", "stEvt"),
    ("http://ns.adobe.com/xap/1.0/sType/ResourceRef#", "stRef"),
    ("http://ns.adobe.com/xmp/sType/Area#", "stArea"),
    ("http://ns.adobe.com/xap/1.0/sType/Dimensions#", "stDim"),
    ("http://ns.adobe.com/exif/1.0/aux/", "aux"),
    ("http://ns.adobe.com/xap/1.0/t/pg/", "xmpTPg"),
    ("http://ns.adobe.com/xap/1.0/g/img/", "xmpGImg"),
    ("http://ns.adobe.com/xmp/1.0/DynamicMedia/", "xmpDM"),
    ("http://ns.adobe.com/pdf/1.3/", "pdf"),
    ("http://ns.adobe.com/lightroom/1.0/", "lr"),
    ("http://ns.useplus.org/ldf/xmp/1.0/", "plus"),
    ("http://ns.google.com/photos/1.0/panorama/", "GPano"),
    ("http://ns.google.com/photos/1.0/camera/", "GCamera"),
    ("http://ns.google.com/photos/1.0/image/", "GImage"),
    ("http://ns.google.com/photos/1.0/depthmap/", "GDepth"),
];

/// The prefixes the writer itself writes with: RDF's and the packet's
/// outer element's, XML's own and the one of declarations.
const TAKEN: [&str; 4] = ["rdf", "x", "xml", "xmlns"];

/// The longest prefix kept from a packet read.
const LONGEST_PREFIX: usize = 64;

/// The prefix of each namespace a packet's names use, by URI.
#[derive(Debug)]
pub(super) struct Prefixes {
    /// The prefix of each URI.
    by_namespace: BTreeMap<String, String>,
}

impl Prefixes {
    /// The prefixes of `packet`'s namespaces: for each in the order its
    /// names first use it, the prefix it was read with where that is an
    /// XML name and free, else its well-known one where free, else the
    /// first of `ns1`, `ns2` and on that is.
    pub(super) fn of(packet: &Packet) -> Self {
        let mut taken: HashSet<String> = TAKEN.iter().map(|&prefix| prefix.to_owned()).collect();
        let mut by_namespace = BTreeMap::new();
        let mut counter = 0_usize;
        for namespace in namespaces(&packet.properties) {
            let read = packet
                .prefixes
                .get(namespace)
                .map(String::as_str)
                .filter(|prefix| is_prefix(prefix) && !taken.contains(*prefix));
            let known = WELL_KNOWN
                .iter()
                .find(|(uri, _)| *uri == namespace)
                .map(|(_, prefix)| *prefix)
                .filter(|prefix| !taken.contains(*prefix));
            let prefix = match read.or(known) {
                Some(prefix) => prefix.to_owned(),
                None => loop {
                    counter += 1;
                    let numbered = format!("ns{counter}");
                    if !taken.contains(&numbered) {
                        break numbered;
                    }
                },
            };
            taken.insert(prefix.clone());
            by_namespace.insert(namespace.to_owned(), prefix);
        }
        Self { by_namespace }
    }

    /// The prefix of `namespace`; none where it is no namespace of the
    /// packet these are the prefixes of.
    fn of_namespace(&self, namespace: &str) -> &str {
        self.by_namespace.get(namespace).map_or("", String::as_str)
    }
}

/// Whether `prefix` may be written as one: an XML name of ASCII letters,
/// digits, `_`, `-` and `.`, beginning with a letter or `_`, not with
/// `xml` (reserved by Namespaces in XML, section 3), and at most
/// [`LONGEST_PREFIX`] long.
fn is_prefix(prefix: &str) -> bool {
    let mut characters = prefix.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
        && characters.all(|character| {
            character.is_ascii_alphanumeric() || matches!(character, '_' | '-' | '.')
        })
        && prefix.len() <= LONGEST_PREFIX
        && !prefix
            .get(..3)
            .is_some_and(|start| start.eq_ignore_ascii_case("xml"))
}

/// A place in a packet the writer goes through.
#[derive(Clone, Copy)]
enum Visit<'a> {
    /// A property, a field or a qualifier.
    Property(&'a Property),
    /// A value.
    Value(&'a Value),
}

/// The namespaces `properties`' names use, each once, in the order the
/// writer meets them.
pub(super) fn namespaces(properties: &[Property]) -> Vec<&str> {
    let mut seen = BTreeSet::new();
    let mut order = Vec::new();
    let mut stack: Vec<Visit<'_>> = properties.iter().rev().map(Visit::Property).collect();
    while let Some(visit) = stack.pop() {
        match visit {
            Visit::Property(property) => {
                let namespace = property.name.namespace.as_str();
                if seen.insert(namespace) {
                    order.push(namespace);
                }
                stack.extend(property.qualifiers.iter().rev().map(Visit::Property));
                stack.push(Visit::Value(&property.value));
            }
            Visit::Value(Value::Simple(_) | Value::Resource(_)) => {}
            Visit::Value(Value::Structure(fields)) => {
                stack.extend(fields.iter().rev().map(Visit::Property));
            }
            Visit::Value(Value::Array(array)) => {
                for item in array.items.iter().rev() {
                    stack.extend(item.qualifiers.iter().rev().map(Visit::Property));
                    stack.push(Visit::Value(&item.value));
                }
            }
        }
    }
    order
}

/// `packet` written with `prefixes`: the wrapper, `x:xmpmeta`, `rdf:RDF`
/// and one `rdf:Description` declaring the namespaces its names use, each
/// property in element form.
pub(super) fn written(packet: &Packet, prefixes: &Prefixes) -> String {
    let mut out = String::from(BEGIN);
    out.push_str("<x:xmpmeta xmlns:x=\"");
    out.push_str(META);
    out.push_str("\">\n <rdf:RDF xmlns:rdf=\"");
    out.push_str(RDF);
    out.push_str("\">\n  <rdf:Description rdf:about=\"");
    out.push_str(&escaped(&packet.about));
    out.push('"');
    for namespace in namespaces(&packet.properties) {
        // A namespace is written as it is: one the reader takes holds no
        // character that is escaped (the module's `//!`).
        out.push_str(" xmlns:");
        out.push_str(prefixes.of_namespace(namespace));
        out.push_str("=\"");
        out.push_str(namespace);
        out.push('"');
    }
    if packet.properties.is_empty() {
        out.push_str("/>\n");
    } else {
        out.push_str(">\n");
        for property in &packet.properties {
            element(&mut out, property, prefixes);
        }
        out.push_str("  </rdf:Description>\n");
    }
    out.push_str(" </rdf:RDF>\n</x:xmpmeta>\n");
    out.push_str(END);
    out
}

/// The tag of an element the writer writes.
#[derive(Clone, Copy)]
enum Tag<'a> {
    /// A property's, a field's or a qualifier's: its name.
    Named(&'a Name),
    /// An array's item, `rdf:li`.
    Item,
    /// A qualified value's value, `rdf:value`.
    Value,
    /// An array, `rdf:Bag`, `rdf:Seq` or `rdf:Alt`.
    Array(ArrayKind),
}

/// A step of writing an element.
enum Step<'a> {
    /// An element of a value: its tag, language, value and qualifiers, at
    /// its depth.
    Element {
        /// Its tag.
        tag: Tag<'a>,
        /// Its language.
        language: Option<&'a str>,
        /// Its value.
        value: &'a Value,
        /// Its other qualifiers.
        qualifiers: &'a [Property],
        /// How deep it is, which it is indented by.
        depth: usize,
    },
    /// An element's end tag, at its depth.
    End {
        /// Its tag.
        tag: Tag<'a>,
        /// How deep it is.
        depth: usize,
    },
}

/// `tag` written into `out`.
fn tagged(out: &mut String, tag: Tag<'_>, prefixes: &Prefixes) {
    match tag {
        Tag::Named(name) => {
            out.push_str(prefixes.of_namespace(&name.namespace));
            out.push(':');
            out.push_str(&name.local);
        }
        Tag::Item => out.push_str("rdf:li"),
        Tag::Value => out.push_str("rdf:value"),
        Tag::Array(kind) => {
            out.push_str("rdf:");
            out.push_str(kind.word());
        }
    }
}

/// `depth` spaces into `out`.
fn indented(out: &mut String, depth: usize) {
    out.extend(std::iter::repeat_n(' ', depth));
}

/// `property` written into `out` as a top-level property element, with
/// `prefixes`: its text alone where it is simple and unqualified, else
/// the elements of its value inside it.
pub(super) fn element(out: &mut String, property: &Property, prefixes: &Prefixes) {
    let mut steps = vec![Step::Element {
        tag: Tag::Named(&property.name),
        language: property.language.as_deref(),
        value: &property.value,
        qualifiers: &property.qualifiers,
        depth: 3,
    }];
    while let Some(step) = steps.pop() {
        let (tag, language, value, qualifiers, depth) = match step {
            Step::End { tag, depth } => {
                indented(out, depth);
                out.push_str("</");
                tagged(out, tag, prefixes);
                out.push_str(">\n");
                continue;
            }
            Step::Element {
                tag,
                language,
                value,
                qualifiers,
                depth,
            } => (tag, language, value, qualifiers, depth),
        };
        indented(out, depth);
        out.push('<');
        tagged(out, tag, prefixes);
        if let Some(language) = language {
            out.push_str(" xml:lang=\"");
            out.push_str(&escaped(language));
            out.push('"');
        }
        if !qualifiers.is_empty() {
            // The general form (Part 1, section 7.8): the value as
            // `rdf:value` and its qualifiers beside it.
            out.push_str(" rdf:parseType=\"Resource\">\n");
            steps.push(Step::End { tag, depth });
            steps.extend(
                qualifiers
                    .iter()
                    .rev()
                    .map(|qualifier| field(qualifier, depth)),
            );
            steps.push(Step::Element {
                tag: Tag::Value,
                language: None,
                value,
                qualifiers: &[],
                depth: depth + 1,
            });
            continue;
        }
        match value {
            Value::Simple(text) => {
                out.push('>');
                out.push_str(&escaped(text));
                out.push_str("</");
                tagged(out, tag, prefixes);
                out.push_str(">\n");
            }
            Value::Resource(uri) => {
                out.push_str(" rdf:resource=\"");
                out.push_str(&escaped(uri));
                out.push_str("\"/>\n");
            }
            Value::Structure(fields) if fields.is_empty() => {
                out.push_str(" rdf:parseType=\"Resource\"/>\n");
            }
            Value::Structure(fields) => {
                out.push_str(" rdf:parseType=\"Resource\">\n");
                steps.push(Step::End { tag, depth });
                steps.extend(fields.iter().rev().map(|own| field(own, depth)));
            }
            Value::Array(array) => {
                out.push_str(">\n");
                indented(out, depth + 1);
                out.push('<');
                tagged(out, Tag::Array(array.kind), prefixes);
                steps.push(Step::End { tag, depth });
                if array.items.is_empty() {
                    out.push_str("/>\n");
                    continue;
                }
                out.push_str(">\n");
                steps.push(Step::End {
                    tag: Tag::Array(array.kind),
                    depth: depth + 1,
                });
                steps.extend(array.items.iter().rev().map(|item| Step::Element {
                    tag: Tag::Item,
                    language: item.language.as_deref(),
                    value: &item.value,
                    qualifiers: &item.qualifiers,
                    depth: depth + 2,
                }));
            }
        }
    }
}

/// The step writing `property` as a field or a qualifier inside an
/// element at `depth`.
fn field(property: &Property, depth: usize) -> Step<'_> {
    Step::Element {
        tag: Tag::Named(&property.name),
        language: property.language.as_deref(),
        value: &property.value,
        qualifiers: &property.qualifiers,
        depth: depth + 1,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{Prefixes, is_prefix, namespaces};
    use crate::xmp::{Array, ArrayKind, DC, Item, Packet, Property, Value, XMP, XMP_NOTE, read};

    /// Verifies: REQ-METADATA-11. Technique: scenario. Oracle: specification.
    /// The canonical form, written out by hand from Part 1, sections 7.3
    /// to 7.8: the wrapper, `x:xmpmeta`, one `rdf:RDF`, one
    /// `rdf:Description` declaring each namespace with its well-known
    /// prefix or a numbered one, every property in element form -- text,
    /// a URI, a structure, an array of items with languages, a qualified
    /// value, empty ones -- escaped, and no padding.
    #[test]
    fn a_packet_is_written_in_the_canonical_form() {
        let packet = Packet {
            properties: vec![
                Property {
                    language: Some("en".to_owned()),
                    ..Property::new(XMP, "Label", Value::Simple("a<b & \"c\"\n".to_owned()))
                },
                Property::new("urn:u", "link", Value::Resource("urn:x?a&b".to_owned())),
                Property::new(
                    "urn:u",
                    "size",
                    Value::Structure(vec![Property::new(
                        "urn:v",
                        "w",
                        Value::Simple("4".to_owned()),
                    )]),
                ),
                Property::new(
                    DC,
                    "title",
                    Value::Array(Array {
                        kind: ArrayKind::Alt,
                        items: vec![Item {
                            language: Some("x-default".to_owned()),
                            ..Item::simple("T")
                        }],
                    }),
                ),
                Property {
                    qualifiers: vec![Property::new(
                        "urn:u",
                        "role",
                        Value::Simple("r".to_owned()),
                    )],
                    ..Property::new(DC, "creator", Value::Simple("Ann".to_owned()))
                },
                Property::new("urn:u", "none", Value::Structure(Vec::new())),
                Property::new(
                    "urn:u",
                    "empty",
                    Value::Array(Array {
                        kind: ArrayKind::Bag,
                        items: Vec::new(),
                    }),
                ),
            ],
            about: "uuid:'1'".to_owned(),
            prefixes: BTreeMap::new(),
        };
        let expected = "<?xpacket begin=\"\u{feff}\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>\n\
            <x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\n \
            <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\n  \
            <rdf:Description rdf:about=\"uuid:&apos;1&apos;\" \
            xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\" xmlns:ns1=\"urn:u\" xmlns:ns2=\"urn:v\" \
            xmlns:dc=\"http://purl.org/dc/elements/1.1/\">\n   \
            <xmp:Label xml:lang=\"en\">a&lt;b &amp; &quot;c&quot;&#10;</xmp:Label>\n   \
            <ns1:link rdf:resource=\"urn:x?a&amp;b\"/>\n   \
            <ns1:size rdf:parseType=\"Resource\">\n    \
            <ns2:w>4</ns2:w>\n   \
            </ns1:size>\n   \
            <dc:title>\n    \
            <rdf:Alt>\n     \
            <rdf:li xml:lang=\"x-default\">T</rdf:li>\n    \
            </rdf:Alt>\n   \
            </dc:title>\n   \
            <dc:creator rdf:parseType=\"Resource\">\n    \
            <rdf:value>Ann</rdf:value>\n    \
            <ns1:role>r</ns1:role>\n   \
            </dc:creator>\n   \
            <ns1:none rdf:parseType=\"Resource\"/>\n   \
            <ns1:empty>\n    \
            <rdf:Bag/>\n   \
            </ns1:empty>\n  \
            </rdf:Description>\n \
            </rdf:RDF>\n\
            </x:xmpmeta>\n\
            <?xpacket end=\"w\"?>";
        let written = packet.written();
        assert_eq!(String::from_utf8_lossy(&written), expected);
        assert_eq!(read(&written).expect("read"), packet);
        let empty = Packet::default().written();
        assert_eq!(
            String::from_utf8_lossy(&empty),
            "<?xpacket begin=\"\u{feff}\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>\n\
             <x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\n \
             <rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\n  \
             <rdf:Description rdf:about=\"\"/>\n \
             </rdf:RDF>\n</x:xmpmeta>\n<?xpacket end=\"w\"?>"
        );
    }

    /// Verifies: REQ-METADATA-11. Technique: decision-table. Oracle: specification.
    /// A namespace's prefix: the one it was read with where that is an XML
    /// name and free, else its well-known one where free, else the first
    /// numbered one free -- the writer's own and a prefix beginning with
    /// `xml` never.
    #[test]
    fn a_namespace_keeps_its_prefix_where_it_can() {
        let names = [
            "urn:a", "urn:b", "urn:c", "urn:d", "urn:e", DC, XMP_NOTE, "urn:f",
        ];
        let packet = Packet {
            properties: names
                .iter()
                .map(|namespace| Property::new(namespace, "p", Value::Simple(String::new())))
                .collect(),
            about: String::new(),
            prefixes: [
                ("urn:a", "ns1"),
                ("urn:b", "rdf"),
                ("urn:c", "XMLish"),
                ("urn:d", "mine"),
                ("urn:e", "dc"),
                ("urn:f", "ns3"),
                ("urn:unused", "unused"),
            ]
            .into_iter()
            .map(|(uri, prefix)| (uri.to_owned(), prefix.to_owned()))
            .collect(),
        };
        let prefixes = Prefixes::of(&packet);
        assert_eq!(
            names.map(|namespace| prefixes.of_namespace(namespace)),
            ["ns1", "ns2", "ns3", "mine", "dc", "ns4", "xmpNote", "ns5"]
        );
        assert_eq!(prefixes.of_namespace("urn:unused"), "");
        assert_eq!(read(&packet.written()).expect("read"), packet);
        assert_eq!(
            [
                "a",
                "_a1.b-c",
                "",
                "1a",
                "a b",
                "xmlns",
                "Xml",
                "\u{e9}",
                &"a".repeat(65)
            ]
            .map(is_prefix),
            [true, true, false, false, false, false, false, false, false]
        );
    }

    /// Verifies: REQ-METADATA-11. Technique: partition. Oracle: specification.
    /// The namespaces a packet's names use, each once, in the order the
    /// writer meets them: names, values, items and qualifiers alike.
    #[test]
    fn a_packet_s_namespaces_are_met_once_in_order() {
        let item = Item {
            qualifiers: vec![Property::new("urn:q", "q", Value::Simple(String::new()))],
            ..Item::simple("i")
        };
        let properties = vec![
            Property {
                qualifiers: vec![Property::new("urn:r", "r", Value::Simple(String::new()))],
                ..Property::new(
                    "urn:a",
                    "a",
                    Value::Structure(vec![Property::new(
                        "urn:b",
                        "b",
                        Value::Array(Array {
                            kind: ArrayKind::Seq,
                            items: vec![item],
                        }),
                    )]),
                )
            },
            Property::new("urn:b", "c", Value::Resource(String::new())),
        ];
        assert_eq!(
            namespaces(&properties),
            ["urn:a", "urn:b", "urn:q", "urn:r"]
        );
    }
}
