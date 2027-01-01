// SPDX-License-Identifier: Apache-2.0

//! The reader of a serialised XMP packet: its RDF/XML, read by the one XML
//! reader with its namespaces open, into the data model, in every form
//! XMP Specification Part 1 (2012), section 7 writes a property in.
//!
//! A property is an element of an `rdf:Description`, or one of its
//! attributes for a simple value (section 7.9.2.2). An element's value is
//! its text where it holds nothing else (7.5); a URI where it carries
//! `rdf:resource` (7.5); a structure where it carries
//! `rdf:parseType="Resource"` (7.9.2.1), holds one `rdf:Description`
//! (7.6) or is empty with fields as attributes (7.9.2.3); an array where
//! it holds one `rdf:Bag`, `rdf:Seq` or `rdf:Alt`, whose `rdf:li` items
//! are read as property elements are (7.7). A structure holding an
//! `rdf:value` is a qualified value, its other fields the qualifiers
//! (7.8); `xml:lang` on an element is its language. Each value inside
//! another is a step of the descent, counted against [`DEEPEST`] and
//! refused past it; the XML reader's depth is derived from it.

use std::collections::BTreeSet;

use atomos_text_location::Location;
use atomos_xml::{Bounds, Element, Namespace, Opened};

use super::{
    Array, ArrayKind, DEEPEST, Error, Item, META, MOST_NAMES, Name, Packet, Property, RDF, Value,
    XML,
};

/// What a packet may make the XML reader hold (the module's `//!`). Its
/// depth follows from [`DEEPEST`]: below the frame's three elements --
/// `x:xmpmeta`, `rdf:RDF` and `rdf:Description` -- a value takes two
/// elements at most, a property element and the `rdf:Bag` or
/// `rdf:Description` inside it, whose `rdf:li` or fields are the next
/// value's; so the element of a value at depth `d` stands at most `2d + 2`
/// deep. A packet one value deeper than [`DEEPEST`] is read as XML, and
/// refused by this reader's own count.
const BOUNDS: Bounds = Bounds {
    bytes: 16 << 20,
    depth: 2 * (DEEPEST + 1) + 2,
    elements: 1 << 20,
    attributes: 4096,
    declarations: 1024,
    text: 16 << 20,
    namespaces: 1024,
    definitions: 0,
};

/// The characters a namespace's URI may not hold: those the writer would
/// escape, which the XML reader would not unescape in a declaration.
const ESCAPED: [char; 8] = ['&', '<', '>', '"', '\'', '\t', '\n', '\r'];

/// The packet `input` holds: a serialised XMP packet -- an optional packet
/// wrapper (`<?xpacket ...?>`) and padding around an `x:xmpmeta` holding
/// one `rdf:RDF`, or an `rdf:RDF` alone -- each of its
/// `rdf:Description`s' properties in document order.
///
/// # Errors
///
/// [`Error::Xml`] for a document the XML reader refuses within the
/// bounds, and another [`Error`], naming the place, for what is no RDF
/// that XMP writes.
pub fn read(input: &[u8]) -> Result<Packet, Error> {
    let opened = atomos_xml::read_open(input, &BOUNDS).map_err(Error::Xml)?;
    let mut reader = Reader {
        opened: &opened,
        rdf: opened.namespace(RDF),
        xml: opened.namespace(XML),
        names: 0,
        packet: Packet::default(),
    };
    let root = opened.root();
    let meta = opened.namespace(META);
    let rdf = if is(root, meta, "xmpmeta") || is(root, meta, "xapmeta") {
        match root.children.as_slice() {
            [only] if blank(&root.text) => only,
            _ => return Err(Error::Root { at: root.at }),
        }
    } else {
        root
    };
    if !is(rdf, reader.rdf, "RDF") {
        return Err(Error::Root { at: rdf.at });
    }
    reader.descriptions(rdf)?;
    Ok(reader.packet)
}

/// Whether `element` is `local` in `namespace`, where the document uses it.
fn is(element: &Element<Namespace>, namespace: Option<Namespace>, local: &str) -> bool {
    Some(element.space) == namespace && element.name == local
}

/// Whether `text` is XML's whitespace alone.
fn blank(text: &str) -> bool {
    text.chars()
        .all(|character| matches!(character, ' ' | '\t' | '\n' | '\r'))
}

/// Whether `local` is a name the writer writes an element with: an XML
/// name with no colon, so that a prefix put before it reads back as it.
fn is_local(local: &str) -> bool {
    local
        .chars()
        .next()
        .is_some_and(|first| !first.is_ascii_digit() && !matches!(first, '-' | '.'))
        && !local.contains(':')
}

/// `properties`' names distinct.
fn distinct(properties: &[(Property, Location)]) -> Result<(), Error> {
    let mut names = BTreeSet::new();
    for (property, at) in properties {
        if !names.insert(&property.name) {
            return Err(Error::Twice {
                at: *at,
                name: property.name.said(),
            });
        }
    }
    Ok(())
}

/// `properties` without their places.
fn unplaced(properties: Vec<(Property, Location)>) -> Vec<Property> {
    properties
        .into_iter()
        .map(|(property, _)| property)
        .collect()
}

/// What a property element or an item gives: its value, its language and
/// its other qualifiers.
struct Valued {
    /// Its value.
    value: Value,
    /// Its `xml:lang`.
    language: Option<String>,
    /// Its other qualifiers.
    qualifiers: Vec<Property>,
}

/// The reader of one document: its table of namespaces, the two it looks
/// for, how many names it has made, and the packet so far.
struct Reader<'a> {
    /// The document.
    opened: &'a Opened,
    /// RDF's namespace, where the document uses it.
    rdf: Option<Namespace>,
    /// XML's, where the document uses it.
    xml: Option<Namespace>,
    /// The names made so far.
    names: usize,
    /// The packet so far.
    packet: Packet,
}

/// What an attribute of a node or a property element is.
enum Attributed<'e> {
    /// `xml:lang`.
    Language(&'e str),
    /// An attribute of RDF's, by its local name.
    Rdf(&'e str, &'e str),
    /// A property, or a field.
    Property(Property),
}

impl Reader<'_> {
    /// The properties of `rdf`'s `rdf:Description`s, merged in order into
    /// the packet; each about one subject.
    fn descriptions(&mut self, rdf: &Element<Namespace>) -> Result<(), Error> {
        if !blank(&rdf.text) {
            return Err(Error::Mixed { at: rdf.at });
        }
        let mut about: Option<&str> = None;
        let mut properties = Vec::new();
        for description in &rdf.children {
            if !is(description, self.rdf, "Description") {
                return Err(Error::Node {
                    at: description.at,
                    name: description.name.clone(),
                });
            }
            for attribute in &description.attributes {
                match self.attributed(description, attribute)? {
                    Attributed::Rdf("about", subject) => match about {
                        Some(own) if own != subject => {
                            return Err(Error::About {
                                at: description.at,
                                about: subject.to_owned(),
                            });
                        }
                        _ => about = Some(subject),
                    },
                    Attributed::Property(property) => {
                        properties.push((property, description.at));
                    }
                    Attributed::Language(_) | Attributed::Rdf(..) => {
                        return Err(unaccepted(description, attribute));
                    }
                }
            }
            if !blank(&description.text) {
                return Err(Error::Mixed { at: description.at });
            }
            for element in &description.children {
                if is(element, self.rdf, "value") {
                    return Err(Error::Reserved {
                        at: element.at,
                        name: element.name.clone(),
                    });
                }
                properties.push((self.property(element, 1)?, element.at));
            }
        }
        distinct(&properties)?;
        self.packet.properties = unplaced(properties);
        self.packet.about = about.unwrap_or_default().to_owned();
        Ok(())
    }

    /// What `attribute` of `element` is: a language, an attribute of RDF's,
    /// or a property of a simple value.
    fn attributed<'e>(
        &mut self,
        element: &Element<Namespace>,
        attribute: &'e atomos_xml::Attribute<Namespace>,
    ) -> Result<Attributed<'e>, Error> {
        let space = Some(attribute.space);
        if space == self.xml && attribute.name == "lang" {
            return Ok(Attributed::Language(&attribute.value));
        }
        if space == self.rdf {
            return Ok(Attributed::Rdf(&attribute.name, &attribute.value));
        }
        let name = self.name(attribute.space, &attribute.name, element.at)?;
        Ok(Attributed::Property(Property {
            name,
            value: Value::Simple(attribute.value.clone()),
            language: None,
            qualifiers: Vec::new(),
        }))
    }

    /// The name `local` in `space`, of an element or an attribute at `at`:
    /// counted against [`MOST_NAMES`], and its namespace's prefix noted.
    fn name(&mut self, space: Namespace, local: &str, at: Location) -> Result<Name, Error> {
        let reserved = || Error::Reserved {
            at,
            name: local.to_owned(),
        };
        let uri = self
            .opened
            .uri(space)
            .filter(|uri| !uri.is_empty())
            .ok_or_else(|| Error::Unqualified {
                at,
                name: local.to_owned(),
            })?;
        if Some(space) == self.xml || !is_local(local) {
            return Err(reserved());
        }
        if Some(space) == self.rdf {
            // RDF names one property element of its own: a qualified
            // value's `rdf:value`; its other names are syntax.
            return match local {
                "value" => Ok(Name::new(RDF, local)),
                "li" => Err(Error::Item { at }),
                _ => Err(reserved()),
            };
        }
        if uri.contains(ESCAPED) {
            return Err(Error::Namespace {
                at,
                uri: uri.to_owned(),
            });
        }
        self.names += 1;
        if self.names > MOST_NAMES {
            return Err(Error::Crowded { limit: MOST_NAMES });
        }
        if let Some(prefix) = self.opened.prefix(space)
            && !self.packet.prefixes.contains_key(uri)
        {
            self.packet
                .prefixes
                .insert(uri.to_owned(), prefix.to_owned());
        }
        Ok(Name::new(uri, local))
    }

    /// The property `element` is, its value at the depth `depth`.
    fn property(&mut self, element: &Element<Namespace>, depth: usize) -> Result<Property, Error> {
        let name = self.name(element.space, &element.name, element.at)?;
        let Valued {
            value,
            language,
            qualifiers,
        } = self.valued(element, depth)?;
        Ok(Property {
            name,
            value,
            language,
            qualifiers,
        })
    }

    /// The value, language and qualifiers of the property element or the
    /// item `element`, in whichever form RDF writes it: a value at the
    /// depth `depth`, refused past [`DEEPEST`].
    fn valued(&mut self, element: &Element<Namespace>, depth: usize) -> Result<Valued, Error> {
        let at = element.at;
        if depth > DEEPEST {
            return Err(Error::Deep { at, limit: DEEPEST });
        }
        let mut language = None;
        let mut resource = None;
        let mut structure = false;
        let mut fields = Vec::new();
        for attribute in &element.attributes {
            match self.attributed(element, attribute)? {
                Attributed::Language(own) => language = Some(own.to_owned()),
                Attributed::Rdf("resource", uri) => resource = Some(uri.to_owned()),
                Attributed::Rdf("parseType", "Resource") => structure = true,
                Attributed::Rdf("value", text) => fields.push((
                    Property::new(RDF, "value", Value::Simple(text.to_owned())),
                    at,
                )),
                Attributed::Rdf(..) => return Err(unaccepted(element, attribute)),
                Attributed::Property(property) => fields.push((property, at)),
            }
        }
        let has_text = !blank(&element.text);
        let has_children = !element.children.is_empty();
        if structure {
            if resource.is_some() || !fields.is_empty() {
                return Err(Error::Combined { at });
            }
            if has_text {
                return Err(Error::Mixed { at });
            }
            let fields = self.fields(&element.children, depth)?;
            return qualified(fields, language, at);
        }
        if let Some(uri) = resource {
            if !fields.is_empty() || has_children || has_text {
                return Err(Error::Combined { at });
            }
            return Ok(Valued {
                value: Value::Resource(uri),
                language,
                qualifiers: Vec::new(),
            });
        }
        if !fields.is_empty() {
            if has_children || has_text {
                return Err(Error::Combined { at });
            }
            distinct(&fields)?;
            return qualified(unplaced(fields), language, at);
        }
        match element.children.as_slice() {
            [] => Ok(Valued {
                value: Value::Simple(element.text.clone()),
                language,
                qualifiers: Vec::new(),
            }),
            _ if has_text => Err(Error::Mixed { at }),
            [only] => self.node(only, language, depth),
            _ => Err(Error::Children { at }),
        }
    }

    /// The value of the node `element`, the one element inside a property
    /// element of the language `language` whose value is at the depth
    /// `depth`: an array, or a structure as an `rdf:Description`.
    fn node(
        &mut self,
        element: &Element<Namespace>,
        language: Option<String>,
        depth: usize,
    ) -> Result<Valued, Error> {
        let kind = [ArrayKind::Bag, ArrayKind::Seq, ArrayKind::Alt]
            .into_iter()
            .find(|kind| is(element, self.rdf, kind.word()));
        if let Some(kind) = kind {
            return Ok(Valued {
                value: Value::Array(self.array(element, kind, depth)?),
                language,
                qualifiers: Vec::new(),
            });
        }
        if is(element, self.rdf, "li") {
            return Err(Error::Item { at: element.at });
        }
        if !is(element, self.rdf, "Description") {
            return Err(Error::Node {
                at: element.at,
                name: element.name.clone(),
            });
        }
        let mut fields = Vec::new();
        for attribute in &element.attributes {
            match self.attributed(element, attribute)? {
                Attributed::Property(property) => fields.push((property, element.at)),
                Attributed::Rdf("value", text) => fields.push((
                    Property::new(RDF, "value", Value::Simple(text.to_owned())),
                    element.at,
                )),
                Attributed::Language(_) | Attributed::Rdf(..) => {
                    return Err(unaccepted(element, attribute));
                }
            }
        }
        if !blank(&element.text) {
            return Err(Error::Mixed { at: element.at });
        }
        fields.extend(self.placed(&element.children, depth)?);
        distinct(&fields)?;
        qualified(unplaced(fields), language, element.at)
    }

    /// The array `element` is, of the kind `kind` and at the depth `depth`:
    /// its `rdf:li` items, one deeper.
    fn array(
        &mut self,
        element: &Element<Namespace>,
        kind: ArrayKind,
        depth: usize,
    ) -> Result<Array, Error> {
        if let Some(attribute) = element.attributes.first() {
            return Err(unaccepted(element, attribute));
        }
        if !blank(&element.text) {
            return Err(Error::Mixed { at: element.at });
        }
        let mut items = Vec::with_capacity(element.children.len());
        for child in &element.children {
            if !is(child, self.rdf, "li") {
                return Err(Error::Unlisted {
                    at: child.at,
                    name: child.name.clone(),
                });
            }
            let Valued {
                value,
                language,
                qualifiers,
            } = self.valued(child, depth + 1)?;
            items.push(Item {
                value,
                language,
                qualifiers,
            });
        }
        Ok(Array { kind, items })
    }

    /// The fields `elements` are of a value at the depth `depth`, each one
    /// deeper and at its place.
    fn placed(
        &mut self,
        elements: &[Element<Namespace>],
        depth: usize,
    ) -> Result<Vec<(Property, Location)>, Error> {
        elements
            .iter()
            .map(|element| Ok((self.property(element, depth + 1)?, element.at)))
            .collect()
    }

    /// The fields `elements` are of a value at the depth `depth`, distinct.
    fn fields(
        &mut self,
        elements: &[Element<Namespace>],
        depth: usize,
    ) -> Result<Vec<Property>, Error> {
        let fields = self.placed(elements, depth)?;
        distinct(&fields)?;
        Ok(unplaced(fields))
    }
}

/// The value `fields` make, of the language `language`, at `at`: a
/// structure, or where one is `rdf:value` a qualified value, the others
/// its qualifiers (Part 1, section 7.8) and the language the value's
/// where the property has none.
fn qualified(
    mut fields: Vec<Property>,
    language: Option<String>,
    at: Location,
) -> Result<Valued, Error> {
    let Some(index) = fields.iter().position(|field| field.name.is(RDF, "value")) else {
        return Ok(Valued {
            value: Value::Structure(fields),
            language,
            qualifiers: Vec::new(),
        });
    };
    let value = fields.remove(index);
    if !value.qualifiers.is_empty() || (language.is_some() && value.language.is_some()) {
        return Err(Error::Valued { at });
    }
    Ok(Valued {
        value: value.value,
        language: language.or(value.language),
        qualifiers: fields,
    })
}

/// The refusal of `attribute` of `element`: RDF's or XML's, and none XMP
/// takes there.
fn unaccepted(element: &Element<Namespace>, attribute: &atomos_xml::Attribute<Namespace>) -> Error {
    Error::Attribute {
        at: element.at,
        name: attribute.name.clone(),
    }
}

#[cfg(test)]
mod tests {
    use atomos_xml::{Refused, Unread};

    use super::{blank, is_local, read};
    use crate::xmp::{
        Array, ArrayKind, DC, DEEPEST, Error, Item, MOST_NAMES, Name, Packet, Property, Value, XMP,
    };

    /// The packet `body` makes inside an `rdf:RDF` declaring `rdf`, `dc`,
    /// `xmp` and `u` (`urn:unknown`), the body on the second line.
    fn rdf(body: &str) -> String {
        format!(
            "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" \
             xmlns:dc=\"http://purl.org/dc/elements/1.1/\" \
             xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\" \
             xmlns:u=\"urn:unknown\">\n{body}</rdf:RDF>"
        )
    }

    /// The packet of one `rdf:Description`, on the second line, holding
    /// `body` on the third.
    fn in_a_description(body: &str) -> String {
        rdf(&format!(
            "<rdf:Description rdf:about=\"\">\n{body}</rdf:Description>"
        ))
    }

    /// The properties `text` reads as.
    fn properties(text: &str) -> Vec<Property> {
        read(text.as_bytes())
            .expect("a packet that reads")
            .properties
    }

    /// The one property `body` makes in a description.
    fn one(body: &str) -> Property {
        let mut read = properties(&in_a_description(body));
        assert_eq!(read.len(), 1, "{body}");
        read.remove(0)
    }

    /// The refusal of `text`, said, with its place.
    fn refused(text: &str) -> String {
        read(text.as_bytes()).expect_err("refused").to_string()
    }

    fn simple(text: &str) -> Value {
        Value::Simple(text.to_owned())
    }

    fn field(namespace: &str, local: &str, text: &str) -> Property {
        Property::new(namespace, local, simple(text))
    }

    /// Verifies: REQ-METADATA-11. Technique: partition. Oracle: specification.
    /// Part 1, section 7.9.2.2: a simple unqualified property as an
    /// attribute of `rdf:Description`, beside one in element form (7.5),
    /// its text as written.
    #[test]
    fn a_simple_property_reads_as_an_attribute_and_as_an_element() {
        assert_eq!(
            properties(&in_a_description(
                "<xmp:CreatorTool> Adobe\n</xmp:CreatorTool>"
            )),
            [field(XMP, "CreatorTool", " Adobe\n")]
        );
        let attributes = rdf("<rdf:Description rdf:about=\"\" xmp:Rating=\"3\" u:x=\" a \"/>");
        assert_eq!(
            properties(&attributes),
            [field(XMP, "Rating", "3"), field("urn:unknown", "x", " a ")]
        );
    }

    /// Verifies: REQ-METADATA-11. Technique: partition. Oracle: specification.
    /// Part 1, section 7.5: a URI value written as `rdf:resource`, and an
    /// empty element an empty simple value.
    #[test]
    fn a_uri_reads_from_rdf_resource_and_an_empty_element_as_empty_text() {
        assert_eq!(
            one("<u:link rdf:resource=\"http://example.com/\"/>"),
            Property::new(
                "urn:unknown",
                "link",
                Value::Resource("http://example.com/".to_owned())
            )
        );
        assert_eq!(one("<u:empty/>"), field("urn:unknown", "empty", ""));
    }

    /// Verifies: REQ-METADATA-11. Technique: partition. Oracle: specification.
    /// Part 1, sections 7.6, 7.9.2.1 and 7.9.2.3: a structure as a nested
    /// `rdf:Description` (fields as its attributes and elements), with
    /// `rdf:parseType="Resource"`, and as an empty element whose
    /// attributes are its fields -- the three alike.
    #[test]
    fn a_structure_reads_in_each_of_its_three_forms_alike() {
        let expected = Property::new(
            "urn:unknown",
            "dimensions",
            Value::Structure(vec![
                field("urn:unknown", "w", "4"),
                field("urn:unknown", "h", "3"),
            ]),
        );
        for body in [
            "<u:dimensions> <rdf:Description u:w=\"4\"> <u:h>3</u:h> </rdf:Description> \
             </u:dimensions>",
            "<u:dimensions rdf:parseType=\"Resource\"> <u:w>4</u:w>\n<u:h>3</u:h> \
             </u:dimensions>",
            "<u:dimensions u:w=\"4\" u:h=\"3\"/>",
        ] {
            assert_eq!(one(body), expected, "{body}");
        }
        assert_eq!(
            one("<u:none rdf:parseType=\"Resource\"/>"),
            Property::new("urn:unknown", "none", Value::Structure(Vec::new()))
        );
    }

    /// Verifies: REQ-METADATA-11. Technique: partition. Oracle: specification.
    /// Part 1, section 7.7: each kind of array, its items in any form --
    /// text, a URI, a structure, an array, empty -- and an empty array.
    #[test]
    fn each_kind_of_array_reads_with_items_of_every_form() {
        let read = one(
            "<u:list><rdf:Seq><rdf:li>a</rdf:li><rdf:li rdf:resource=\"urn:b\"/>\
             <rdf:li rdf:parseType=\"Resource\"><u:f>c</u:f></rdf:li>\
             <rdf:li><rdf:Bag><rdf:li>d</rdf:li></rdf:Bag></rdf:li><rdf:li/></rdf:Seq></u:list>",
        );
        let item = |value| Item {
            value,
            language: None,
            qualifiers: Vec::new(),
        };
        assert_eq!(
            read.value,
            Value::Array(Array {
                kind: ArrayKind::Seq,
                items: vec![
                    item(simple("a")),
                    item(Value::Resource("urn:b".to_owned())),
                    item(Value::Structure(vec![field("urn:unknown", "f", "c")])),
                    item(Value::Array(Array {
                        kind: ArrayKind::Bag,
                        items: vec![Item::simple("d")],
                    })),
                    item(simple("")),
                ],
            })
        );
        assert_eq!(
            one("<u:none><rdf:Alt/></u:none>").value,
            Value::Array(Array {
                kind: ArrayKind::Alt,
                items: Vec::new(),
            })
        );
    }

    /// Verifies: REQ-METADATA-11. Technique: partition. Oracle: specification.
    /// Part 1, section 7.8: a qualified value in the general form --
    /// `rdf:value` beside its qualifiers, in a nested `rdf:Description`
    /// as elements and as attributes, with `rdf:parseType="Resource"` and
    /// as the property element's attributes -- and `xml:lang` on the
    /// property element or on `rdf:value`.
    #[test]
    fn a_qualified_value_reads_in_the_general_form() {
        let expected = Property {
            name: Name::new(DC, "creator"),
            value: simple("Ann"),
            language: Some("en".to_owned()),
            qualifiers: vec![field("urn:unknown", "role", "author")],
        };
        for body in [
            "<dc:creator xml:lang=\"en\"><rdf:Description><rdf:value>Ann</rdf:value>\
             <u:role>author</u:role></rdf:Description></dc:creator>",
            "<dc:creator xml:lang=\"en\"><rdf:Description rdf:value=\"Ann\" \
             u:role=\"author\"/></dc:creator>",
            "<dc:creator rdf:parseType=\"Resource\"><rdf:value xml:lang=\"en\">Ann</rdf:value>\
             <u:role>author</u:role></dc:creator>",
            "<dc:creator xml:lang=\"en\" rdf:value=\"Ann\" u:role=\"author\"/>",
        ] {
            assert_eq!(one(body), expected, "{body}");
        }
    }

    /// Verifies: REQ-METADATA-11. Technique: scenario. Oracle: specification.
    /// Part 1's sample of a title in two languages and a bag of keywords
    /// (section 7.7, `dc:title` and `dc:subject`), wrapped as a packet is
    /// (7.3): `x:xmpmeta`, padding and the trailer, two descriptions merged
    /// in order, the prefix kept.
    #[test]
    fn part_one_s_sample_reads_into_its_data_model() {
        let text = format!(
            "<?xpacket begin=\"\u{feff}\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>\n\
             <x:xmpmeta xmlns:x=\"adobe:ns:meta/\" x:xmptk=\"XMP Core\">{}</x:xmpmeta>\n{}\n\
             <?xpacket end=\"w\"?>",
            rdf("<rdf:Description rdf:about=\"\"><dc:title><rdf:Alt>\
                 <rdf:li xml:lang=\"x-default\">XMP - Extensible Metadata Platform</rdf:li>\
                 <rdf:li xml:lang=\"fr-FR\">XMP - Une Plateforme Extensible pour les \
                 M\u{e9}tadonn\u{e9}es</rdf:li></rdf:Alt></dc:title></rdf:Description>\
                 <rdf:Description rdf:about=\"\"><dc:subject><rdf:Bag><rdf:li>XMP</rdf:li>\
                 <rdf:li>metadata</rdf:li></rdf:Bag></dc:subject></rdf:Description>"),
            " ".repeat(100)
        );
        let read = read(text.as_bytes()).expect("read");
        let language = |language: &str, text: &str| Item {
            language: Some(language.to_owned()),
            ..Item::simple(text)
        };
        assert_eq!(
            read,
            Packet {
                properties: vec![
                    Property::new(
                        DC,
                        "title",
                        Value::Array(Array {
                            kind: ArrayKind::Alt,
                            items: vec![
                                language("x-default", "XMP - Extensible Metadata Platform"),
                                language(
                                    "fr-FR",
                                    "XMP - Une Plateforme Extensible pour les \
                                     M\u{e9}tadonn\u{e9}es"
                                ),
                            ],
                        })
                    ),
                    Property::new(
                        DC,
                        "subject",
                        Value::Array(Array {
                            kind: ArrayKind::Bag,
                            items: vec![Item::simple("XMP"), Item::simple("metadata")],
                        })
                    ),
                ],
                about: String::new(),
                prefixes: std::collections::BTreeMap::new(),
            }
        );
        assert_eq!(
            read.prefixes.into_iter().collect::<Vec<_>>(),
            [(DC.to_owned(), "dc".to_owned())]
        );
    }

    /// Verifies: REQ-METADATA-11. Technique: partition. Oracle: specification.
    /// The subject is the descriptions' `rdf:about`, one they agree on, a
    /// description without one agreeing with any.
    #[test]
    fn the_subject_is_the_descriptions_rdf_about() {
        let read = read(
            rdf("<rdf:Description/><rdf:Description rdf:about=\"uuid:1\"/>\
                 <rdf:Description rdf:about=\"uuid:1\"/>")
            .as_bytes(),
        )
        .expect("read");
        assert_eq!((read.about.as_str(), read.properties.len()), ("uuid:1", 0));
        assert_eq!(
            refused(&rdf(
                "<rdf:Description rdf:about=\"uuid:1\"/>\n<rdf:Description rdf:about=\"uuid:2\"/>"
            )),
            "the rdf:Description at line 3, column 1 is about `uuid:2`, another subject than the \
             packet's"
        );
    }

    /// Verifies: REQ-METADATA-11. Technique: partition. Oracle: specification.
    /// What is no RDF that XMP writes is refused at its place (Part 1,
    /// section 7.9; RDF 1.1 XML Syntax, section 7.2): an `rdf:li` outside
    /// an array, text beside elements, two elements in a property, an
    /// array's member that is no `rdf:li`, a typed node, forms joined. The
    /// places are counted by hand: the body stands on line 3.
    #[test]
    fn what_is_no_rdf_form_xmp_writes_is_refused_at_its_place() {
        let outside = "stands outside an array";
        let mixed = "holds text beside its elements";
        let joined = "the property element at line 3, column 1 joins forms RDF keeps apart";
        for (body, said) in [
            (
                "<rdf:li>a</rdf:li>",
                format!("the rdf:li at line 3, column 1 {outside}"),
            ),
            (
                "<u:p><rdf:li>a</rdf:li></u:p>",
                format!("the rdf:li at line 3, column 6 {outside}"),
            ),
            (
                "<u:p rdf:parseType=\"Resource\"><rdf:li>a</rdf:li></u:p>",
                format!("the rdf:li at line 3, column 31 {outside}"),
            ),
            (
                "<u:p>a<u:q/></u:p>",
                format!("the element at line 3, column 1 {mixed}"),
            ),
            (
                "<u:p><u:q/><u:r/></u:p>",
                "the property element at line 3, column 1 holds more than one element".to_owned(),
            ),
            (
                "<u:p><rdf:Bag><u:q/></rdf:Bag></u:p>",
                "the element `q` at line 3, column 15 stands in an array, where only rdf:li may"
                    .to_owned(),
            ),
            (
                "<u:p><u:Type/></u:p>",
                "the element `Type` at line 3, column 6 stands where RDF takes an rdf:Description \
                 or an array"
                    .to_owned(),
            ),
            ("<u:p rdf:resource=\"u\">a</u:p>", joined.to_owned()),
            ("<u:p rdf:resource=\"u\" u:f=\"1\"/>", joined.to_owned()),
            (
                "<u:p rdf:parseType=\"Resource\" u:f=\"1\"/>",
                joined.to_owned(),
            ),
            (
                "<u:p rdf:parseType=\"Resource\" rdf:resource=\"u\"/>",
                joined.to_owned(),
            ),
            ("<u:p u:f=\"1\">a</u:p>", joined.to_owned()),
            (
                "<u:p u:f=\"1\" rdf:value=\"a\" rdf:resource=\"r\"/>",
                joined.to_owned(),
            ),
            (
                "<u:p rdf:parseType=\"Resource\">a</u:p>",
                format!("the element at line 3, column 1 {mixed}"),
            ),
            (
                "<u:p><rdf:Bag>a</rdf:Bag></u:p>",
                format!("the element at line 3, column 6 {mixed}"),
            ),
            (
                "<u:p><rdf:Description>a</rdf:Description></u:p>",
                format!("the element at line 3, column 6 {mixed}"),
            ),
        ] {
            assert_eq!(refused(&in_a_description(body)), said, "{body}");
        }
    }

    /// Verifies: REQ-METADATA-11. Technique: partition. Oracle: specification.
    /// What XMP names no property by is refused at its place: an attribute
    /// XMP does not take, names outside every namespace or in RDF's and
    /// XML's own, a name given twice, a qualified value's `rdf:value` with
    /// qualifiers or a language of its own, a namespace written escaped.
    /// The places are counted by hand: the body stands on line 3.
    #[test]
    fn what_names_no_property_is_refused_at_its_place() {
        let reserved = "is named in RDF's or XML's namespace, or is no name";
        let valued = "the qualified value at line 3, column 1 gives its rdf:value qualifiers or a \
                      language of its own";
        for (body, said) in [
            (
                "<u:p rdf:parseType=\"Literal\">a</u:p>",
                "the attribute `parseType` of the element at line 3, column 1 is none XMP takes \
                 there"
                    .to_owned(),
            ),
            (
                "<u:p rdf:ID=\"i\">a</u:p>",
                "the attribute `ID` of the element at line 3, column 1 is none XMP takes there"
                    .to_owned(),
            ),
            (
                "<u:p><rdf:Bag rdf:ID=\"i\"/></u:p>",
                "the attribute `ID` of the element at line 3, column 6 is none XMP takes there"
                    .to_owned(),
            ),
            (
                "<u:p><rdf:Description rdf:about=\"\"/></u:p>",
                "the attribute `about` of the element at line 3, column 6 is none XMP takes there"
                    .to_owned(),
            ),
            (
                "<u:p xml:space=\"preserve\">a</u:p>",
                format!("the property `space` at line 3, column 1 {reserved}"),
            ),
            (
                "<rdf:value>a</rdf:value>",
                format!("the property `value` at line 3, column 1 {reserved}"),
            ),
            (
                "<rdf:type>a</rdf:type>",
                format!("the property `type` at line 3, column 1 {reserved}"),
            ),
            (
                "<p xmlns=\"\">a</p>",
                "the property `p` at line 3, column 1 is in no namespace".to_owned(),
            ),
            (
                "<u:p f=\"1\"/>",
                "the property `f` at line 3, column 1 is in no namespace".to_owned(),
            ),
            (
                "<u:p>a</u:p><u:p>b</u:p>",
                "the property `urn:unknownp` at line 3, column 13 is given twice".to_owned(),
            ),
            (
                "<u:p><rdf:Description u:f=\"1\"><u:f>2</u:f></rdf:Description></u:p>",
                "the property `urn:unknownf` at line 3, column 31 is given twice".to_owned(),
            ),
            (
                "<u:p rdf:parseType=\"Resource\"><rdf:value rdf:parseType=\"Resource\">\
                 <rdf:value>a</rdf:value><u:q>b</u:q></rdf:value></u:p>",
                valued.to_owned(),
            ),
            (
                "<u:p xml:lang=\"en\" rdf:parseType=\"Resource\">\
                 <rdf:value xml:lang=\"de\">a</rdf:value></u:p>",
                valued.to_owned(),
            ),
            (
                "<a:q xmlns:a=\"urn:a&amp;b\">x</a:q>",
                "the namespace `urn:a&b` of the element at line 3, column 1 holds a character \
                 written only escaped"
                    .to_owned(),
            ),
        ] {
            assert_eq!(refused(&in_a_description(body)), said, "{body}");
        }
    }

    /// Verifies: REQ-METADATA-11. Technique: partition. Oracle: specification.
    /// What is no XMP packet's frame is refused at its place: a root of
    /// another name, an `x:xmpmeta` of no single `rdf:RDF` or with text,
    /// an `rdf:RDF` holding anything but `rdf:Description`s, text in RDF's
    /// own elements, an attribute a description does not take. An
    /// `x:xmpmeta`, or the older `x:xapmeta`, around an empty `rdf:RDF` is
    /// an empty packet.
    #[test]
    fn what_is_no_packet_s_frame_is_refused_at_its_place() {
        let meta =
            |inner: &str| format!("<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">{inner}</x:xmpmeta>");
        let root = "is neither x:xmpmeta holding one rdf:RDF nor rdf:RDF";
        let first = format!("the XMP packet's element at line 1, column 1 {root}");
        for (text, said) in [
            ("<u:a xmlns:u=\"urn:u\"/>".to_owned(), first.clone()),
            (meta(""), first.clone()),
            (meta(&format!("a{}", rdf(""))), first.clone()),
            (
                meta("<x:other/>"),
                format!("the XMP packet's element at line 1, column 37 {root}"),
            ),
            (
                rdf("a"),
                "the element at line 1, column 1 holds text beside its elements".to_owned(),
            ),
            (
                rdf("<u:p/>"),
                "the element `p` at line 2, column 1 stands where RDF takes an rdf:Description \
                 or an array"
                    .to_owned(),
            ),
            (
                rdf("<rdf:Description>a</rdf:Description>"),
                "the element at line 2, column 1 holds text beside its elements".to_owned(),
            ),
            (
                rdf("<rdf:Description rdf:ID=\"i\"/>"),
                "the attribute `ID` of the element at line 2, column 1 is none XMP takes there"
                    .to_owned(),
            ),
            (
                rdf("<rdf:Description xml:lang=\"en\"/>"),
                "the attribute `lang` of the element at line 2, column 1 is none XMP takes there"
                    .to_owned(),
            ),
            (
                rdf("<rdf:Description about=\"\"/>"),
                "the property `about` at line 2, column 1 is in no namespace".to_owned(),
            ),
        ] {
            assert_eq!(refused(&text), said, "{text}");
        }
        assert_eq!(
            read(meta(&rdf("")).as_bytes()).expect("read"),
            Packet::default()
        );
        let older = "<x:xapmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF \
                     xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\"/></x:xapmeta>";
        assert_eq!(read(older.as_bytes()).expect("read"), Packet::default());
    }

    /// Verifies: REQ-METADATA-20. Technique: boundary. Oracle: specification.
    /// The reader's bounds: values nested [`DEEPEST`] levels deep at most --
    /// as arrays, two elements each, in a whole packet's frame, and as
    /// structures -- the next level refused by the reader's own count at its
    /// place, counted by hand, and the XML reader's depth, derived from it,
    /// refusing what is deeper still; and a packet naming at most
    /// [`MOST_NAMES`] properties, one more refused.
    #[test]
    fn the_reader_holds_its_depth_and_its_names_to_their_bounds() {
        let arrays = |depth: usize| {
            let levels = depth - 1;
            format!(
                "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">{}</x:xmpmeta>",
                in_a_description(&format!(
                    "<u:p>{}a{}</u:p>",
                    "<rdf:Seq><rdf:li>".repeat(levels),
                    "</rdf:li></rdf:Seq>".repeat(levels)
                ))
            )
        };
        assert!(read(arrays(DEEPEST).as_bytes()).is_ok());
        assert_eq!(
            refused(&arrays(DEEPEST + 1)),
            "the value at line 3, column 542 nests deeper than the 32 levels a value may"
        );
        assert!(matches!(
            read(arrays(DEEPEST + 2).as_bytes()),
            Err(Error::Xml(atomos_xml::Error {
                why: Refused::Unread(Unread::Depth { limit: 68 }),
                ..
            }))
        ));
        let structures = |depth: usize| {
            in_a_description(&format!(
                "{}<u:p>a</u:p>{}",
                "<u:p rdf:parseType=\"Resource\">".repeat(depth - 1),
                "</u:p>".repeat(depth - 1)
            ))
        };
        assert!(read(structures(DEEPEST).as_bytes()).is_ok());
        assert_eq!(
            refused(&structures(DEEPEST + 1)),
            "the value at line 3, column 961 nests deeper than the 32 levels a value may"
        );
        let many = |count: usize| {
            let mut body = String::new();
            for index in 0..count {
                body.push_str("<u:p");
                body.push_str(&index.to_string());
                body.push_str("/>");
            }
            in_a_description(&body)
        };
        assert_eq!(properties(&many(MOST_NAMES)).len(), MOST_NAMES);
        assert_eq!(
            refused(&many(MOST_NAMES + 1)),
            format!("the XMP packet names more than the {MOST_NAMES} properties it may")
        );
    }

    /// Verifies: REQ-METADATA-20. Technique: partition. Oracle: specification.
    /// A document that is no XML is refused as the XML reader refuses it.
    #[test]
    fn a_document_that_is_no_xml_is_refused_by_the_xml_reader() {
        let refused = read(b"<rdf:RDF").expect_err("no XML");
        assert!(matches!(refused, Error::Xml(_)));
        assert_eq!(
            atomos_error::said(&refused),
            "in the XMP packet: line 1, column 1: a start tag is not closed before the document ends"
        );
    }

    /// Verifies: REQ-METADATA-11. Technique: partition. Oracle: specification.
    /// XML's whitespace is its four characters (XML 1.0, production 3), and
    /// a local name the writer can prefix is an XML name without a colon.
    #[test]
    fn whitespace_and_local_names_are_xml_s() {
        assert!(blank(" \t\r\n"));
        assert!(!blank("\u{a0}"));
        assert_eq!(
            ["a", "_b", "\u{e9}t\u{e9}", "", "1a", "-a", ".a", "a:b"].map(is_local),
            [true, true, true, false, false, false, false, false]
        );
    }
}
