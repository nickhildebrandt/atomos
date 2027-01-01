// SPDX-License-Identifier: Apache-2.0

//! Extended XMP (XMP Specification Part 3, section 1.1.3.1): a packet too
//! large for the one segment a JPEG gives XMP split into a standard
//! packet that fits and an extension holding the properties moved out of
//! it, the standard naming the extension by its GUID -- the 32 uppercase
//! hexadecimal digits of the MD5 of the extension's serialised bytes --
//! in `xmpNote:HasExtendedXMP`; and the two joined again where the
//! extension is the one its standard names. The chunks a JPEG carries an
//! extension in are the container's, which frames these bytes.

use std::collections::BTreeSet;

use atomos_cryptography::digest::Checksum;

use super::write::{self, Prefixes};
use super::{Error, Packet, Property, Value, XMP_NOTE, read};

/// The local name of the property naming the extension, in [`XMP_NOTE`].
const HAS_EXTENDED_XMP: &str = "HasExtendedXMP";

/// A GUID's stand-in while the extension is measured: as long as any
/// GUID, so that the standard packet's length is the one it will have.
const STAND_IN: &str = "00000000000000000000000000000000";

/// A packet split for a container that bounds its standard packet: the
/// standard packet's bytes, and the extension where it does not fit
/// whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Split {
    /// The standard packet, serialised.
    pub(crate) standard: Vec<u8>,
    /// The extension, where there is one.
    pub(crate) extension: Option<Extension>,
}

/// An Extended XMP: its serialised bytes and the GUID naming them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Extension {
    /// The extension packet, serialised.
    pub(crate) bytes: Vec<u8>,
    /// Its GUID: the 32 uppercase hexadecimal digits of the MD5 of
    /// [`Extension::bytes`].
    pub(crate) guid: String,
}

/// The GUID of the extension `bytes`: the uppercase hexadecimal digits of
/// their MD5 (Part 3, section 1.1.3.1).
fn guid_of(bytes: &[u8]) -> Result<String, Error> {
    let digest = Checksum::Md5.of(bytes).map_err(Error::Digest)?;
    Ok(atomos_hexadecimal::encode_upper(digest))
}

/// `packet` split for a container whose standard packet is at most `limit`
/// bytes -- 65,502 in a JPEG's segment. A packet whose writing fits is
/// written whole: naming `carried` in `xmpNote:HasExtendedXMP` where the
/// file keeps an extension of that GUID it could not read, and without the
/// property otherwise, since it names no extension then. One that does not
/// fit keeps its properties in order but moves the largest top-level ones,
/// one after another, into an extension packet until the standard packet,
/// given `xmpNote:HasExtendedXMP` naming the extension's GUID, fits; the
/// two are written with the same prefixes. A carried extension is no
/// longer named then: the file keeps its segments as blocks no reader
/// reads, which [`crate::Record::unreadable`] names already.
///
/// # Errors
///
/// [`Error::Unsplittable`] where the standard packet does not fit with
/// every other property moved; [`Error::Digest`] where MD5 could not be
/// computed.
pub(crate) fn split(packet: &Packet, limit: usize, carried: Option<&str>) -> Result<Split, Error> {
    let mut standard = packet.clone();
    standard.remove(XMP_NOTE, HAS_EXTENDED_XMP);
    if let Some(guid) = carried {
        let mut naming = standard.clone();
        naming.properties.push(Property::new(
            XMP_NOTE,
            HAS_EXTENDED_XMP,
            Value::Simple(guid.to_owned()),
        ));
        let whole = naming.written();
        if whole.len() <= limit {
            return Ok(Split {
                standard: whole,
                extension: None,
            });
        }
    }
    let whole = standard.written();
    if whole.len() <= limit {
        return Ok(Split {
            standard: whole,
            extension: None,
        });
    }
    standard.properties.push(Property::new(
        XMP_NOTE,
        HAS_EXTENDED_XMP,
        Value::Simple(STAND_IN.to_owned()),
    ));
    let prefixes = Prefixes::of(&standard);
    // Each property's element is written alike in either packet, with the
    // same prefixes, and a namespace no longer used is declared no more:
    // so the standard packet's length less the elements moved is at most
    // the length it will have.
    let mut length = write::written(&standard, &prefixes).len();
    let movable = standard.properties.len().saturating_sub(1);
    let mut sizes: Vec<(usize, usize)> = standard
        .properties
        .iter()
        .take(movable)
        .enumerate()
        .map(|(index, property)| {
            let mut element = String::new();
            write::element(&mut element, property, &prefixes);
            (element.len(), index)
        })
        .collect();
    sizes.sort_by(|one, other| other.0.cmp(&one.0).then(one.1.cmp(&other.1)));
    let mut moved = BTreeSet::new();
    for (size, index) in sizes {
        if length <= limit {
            break;
        }
        length = length.saturating_sub(size);
        moved.insert(index);
    }
    if length > limit {
        return Err(Error::Unsplittable { limit });
    }
    // The stand-in, last and never moved, gives way to the GUID.
    standard.properties.pop();
    let (out, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut standard.properties)
        .into_iter()
        .enumerate()
        .partition(|(index, _)| moved.contains(index));
    let extension = Packet {
        properties: out.into_iter().map(|(_, property)| property).collect(),
        about: standard.about.clone(),
        prefixes: standard.prefixes.clone(),
    };
    let bytes = write::written(&extension, &prefixes).into_bytes();
    let guid = guid_of(&bytes)?;
    standard.properties = kept.into_iter().map(|(_, property)| property).collect();
    standard.properties.push(Property::new(
        XMP_NOTE,
        HAS_EXTENDED_XMP,
        Value::Simple(guid.clone()),
    ));
    Ok(Split {
        standard: write::written(&standard, &prefixes).into_bytes(),
        extension: Some(Extension { bytes, guid }),
    })
}

/// The packet `standard` and its extension `extension`, the GUID `guid`
/// given with it, joined: the extension's properties after the standard's,
/// where the standard names `guid` in `xmpNote:HasExtendedXMP` and the
/// MD5 of the extension's bytes is `guid`. A caller that is refused keeps
/// the extension's bytes as a block it does not read.
///
/// # Errors
///
/// [`Error::Unnamed`] where the standard names no extension or another;
/// [`Error::Checksum`] where the extension's MD5 is not `guid`;
/// [`Error::Extension`] where the extension does not read;
/// [`Error::Subject`] where it is about another subject; [`Error::Overlap`]
/// where it gives a property the standard has; [`Error::Digest`] where
/// MD5 could not be computed.
pub fn joined(standard: Packet, extension: &[u8], guid: &str) -> Result<Packet, Error> {
    let named = standard
        .text(XMP_NOTE, HAS_EXTENDED_XMP)
        .unwrap_or_default();
    if named != guid {
        return Err(Error::Unnamed {
            named: named.to_owned(),
            given: guid.to_owned(),
        });
    }
    let digest = guid_of(extension)?;
    if digest != guid {
        return Err(Error::Checksum {
            guid: guid.to_owned(),
            digest,
        });
    }
    let extension = read(extension).map_err(|error| Error::Extension(Box::new(error)))?;
    if extension.about != standard.about {
        return Err(Error::Subject {
            standard: standard.about,
            extension: extension.about,
        });
    }
    let mut joined = standard;
    let held: BTreeSet<_> = joined
        .properties
        .iter()
        .map(|property| property.name.clone())
        .collect();
    if let Some(twice) = extension
        .properties
        .iter()
        .find(|property| held.contains(&property.name))
    {
        return Err(Error::Overlap {
            name: twice.name.said(),
        });
    }
    joined.properties.extend(extension.properties);
    for (namespace, prefix) in extension.prefixes {
        joined.prefixes.entry(namespace).or_insert(prefix);
    }
    Ok(joined)
}

#[cfg(test)]
mod tests {
    use super::{HAS_EXTENDED_XMP, guid_of, joined, split};
    use crate::xmp::{DC, Error, Packet, Property, Value, XMP_NOTE, read};

    /// The packet of `count` properties `p<n>` in `urn:u`, the `n`th of
    /// `n + 1` times `size` letters.
    fn packet(count: usize, size: usize) -> Packet {
        Packet {
            properties: (0..count)
                .map(|index| {
                    Property::new(
                        "urn:u",
                        &format!("p{index}"),
                        Value::Simple("a".repeat(size * (index + 1))),
                    )
                })
                .collect(),
            ..Packet::default()
        }
    }

    /// Verifies: REQ-METADATA-12. Technique: boundary. Oracle: specification.
    /// A packet whose writing is exactly the limit stays whole, and one
    /// byte less of limit splits it (Part 3, section 1.1.3.1).
    #[test]
    fn a_packet_of_exactly_the_limit_stays_whole_and_one_byte_more_splits() {
        let packet = packet(4, 100);
        let written = packet.written();
        let whole = split(&packet, written.len(), None).expect("split");
        assert_eq!(
            whole,
            super::Split {
                standard: written.clone(),
                extension: None,
            }
        );
        let parts = split(&packet, written.len() - 1, None).expect("split");
        let extension = parts.extension.expect("an extension");
        assert!(parts.standard.len() < written.len());
        // The largest property, the last, is the one moved.
        let standard = read(&parts.standard).expect("read");
        assert_eq!(
            standard
                .properties
                .iter()
                .map(|property| property.name.local.as_str())
                .collect::<Vec<_>>(),
            ["p0", "p1", "p2", HAS_EXTENDED_XMP]
        );
        assert_eq!(
            standard.text(XMP_NOTE, HAS_EXTENDED_XMP),
            Some(extension.guid.as_str())
        );
        let moved = read(&extension.bytes).expect("read");
        assert_eq!(moved.properties, packet.properties[3..]);
        assert_eq!(
            joined(standard, &extension.bytes, &extension.guid)
                .map(|mut joined| {
                    joined.remove(XMP_NOTE, HAS_EXTENDED_XMP);
                    joined
                        .properties
                        .sort_by(|one, other| one.name.cmp(&other.name));
                    joined
                })
                .expect("joined"),
            packet
        );
    }

    /// Verifies: REQ-METADATA-12. Technique: scenario. Oracle: relation.
    /// A packet split under a limit far below it moves its largest
    /// properties first until the standard fits, never
    /// `xmpNote:HasExtendedXMP`, which it names afresh; joined, the two are
    /// the packet; a joined packet split again fits as it did.
    #[test]
    fn a_split_moves_the_largest_first_and_joins_back_into_the_packet() {
        let mut packet = packet(6, 1000);
        packet.set(Property::new(
            XMP_NOTE,
            HAS_EXTENDED_XMP,
            Value::Simple("0123".to_owned()),
        ));
        let parts = split(&packet, 4000, None).expect("split");
        assert!(parts.standard.len() <= 4000, "{}", parts.standard.len());
        let extension = parts.extension.expect("an extension");
        let standard = read(&parts.standard).expect("read");
        let kept: Vec<&str> = standard
            .properties
            .iter()
            .map(|property| property.name.local.as_str())
            .collect();
        assert_eq!(kept, ["p0", "p1", HAS_EXTENDED_XMP]);
        let back = joined(standard, &extension.bytes, &extension.guid).expect("joined");
        let mut expected = packet.clone();
        expected.remove(XMP_NOTE, HAS_EXTENDED_XMP);
        let mut without = back.clone();
        let named = without.remove(XMP_NOTE, HAS_EXTENDED_XMP);
        assert_eq!(
            named.map(|named| named.value),
            Some(Value::Simple(extension.guid.clone()))
        );
        without
            .properties
            .sort_by(|one, other| one.name.cmp(&other.name));
        assert_eq!(without, expected);
        let again = split(&back, 4000, None).expect("split");
        assert_eq!(
            again.extension.map(|extension| extension.guid),
            Some(extension.guid)
        );
        let small = split(&back, usize::MAX, None).expect("split");
        assert_eq!(
            read(&small.standard)
                .expect("read")
                .text(XMP_NOTE, HAS_EXTENDED_XMP),
            None
        );
    }

    /// Verifies: REQ-METADATA-12. Technique: boundary. Oracle: specification.
    /// A limit the standard packet cannot meet with every property moved is
    /// refused.
    #[test]
    fn a_limit_no_standard_packet_meets_is_refused() {
        assert_eq!(
            split(&packet(3, 10), 100, None).map_err(|error| error.to_string()),
            Err(
                "the standard XMP does not fit in 100 bytes with every property moved out"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-METADATA-19. Technique: partition. Oracle: specification.
    /// An extension the file keeps unread stays named by the standard packet
    /// that fits whole, so that its segments are not orphaned; one that no
    /// longer fits names its new extension instead.
    #[test]
    fn a_carried_extension_stays_named_while_the_packet_fits() {
        let carried = "0123456789ABCDEF0123456789ABCDEF";
        let packet = packet(2, 10);
        let whole = split(&packet, usize::MAX, Some(carried)).expect("split");
        assert_eq!(whole.extension, None);
        assert_eq!(
            read(&whole.standard)
                .expect("read")
                .text(XMP_NOTE, HAS_EXTENDED_XMP),
            Some(carried)
        );
        let large = self::packet(4, 100);
        let limit = large.written().len() - 1;
        let parts = split(&large, limit, Some(carried)).expect("split");
        let extension = parts.extension.expect("an extension");
        assert_eq!(
            read(&parts.standard)
                .expect("read")
                .text(XMP_NOTE, HAS_EXTENDED_XMP),
            Some(extension.guid.as_str())
        );
        assert_ne!(extension.guid, carried);
    }

    /// Verifies: REQ-METADATA-12. Technique: partition. Oracle: specification.
    /// The GUID is the MD5 of the bytes in uppercase hexadecimal: RFC 1321's
    /// test suite's MD5 of the empty string and of "abc".
    #[test]
    fn the_guid_is_the_md5_of_the_bytes_in_uppercase() {
        assert_eq!(
            guid_of(b"").expect("digest"),
            "D41D8CD98F00B204E9800998ECF8427E"
        );
        assert_eq!(
            guid_of(b"abc").expect("digest"),
            "900150983CD24FB0D6963F7D28E17F72"
        );
    }

    /// Verifies: REQ-METADATA-12. Technique: decision-table. Oracle: specification.
    /// An extension is joined only where its standard names its GUID and
    /// its MD5 is that GUID (Part 3, section 1.1.3.1), and where it reads,
    /// is about the standard's subject and gives no property the standard
    /// has; each other rule refused, saying why.
    #[test]
    fn an_extension_is_joined_only_where_its_guid_holds() {
        let named = |guid: &str| Packet {
            properties: vec![
                Property::new(DC, "format", Value::Simple("image/jpeg".to_owned())),
                Property::new(XMP_NOTE, HAS_EXTENDED_XMP, Value::Simple(guid.to_owned())),
            ],
            ..Packet::default()
        };
        let extension = Packet {
            properties: vec![Property::new("urn:u", "big", Value::Simple("b".to_owned()))],
            ..Packet::default()
        }
        .written();
        let guid = guid_of(&extension).expect("digest");
        let said =
            |result: Result<Packet, Error>| result.map_err(|error| atomos_error::said(&error));
        assert_eq!(
            said(joined(named(&guid), &extension, &guid)).map(|joined| joined.properties.len()),
            Ok(3)
        );
        assert_eq!(
            said(joined(Packet::default(), &extension, &guid)),
            Err(format!(
                "the standard XMP names the extension ``, and the one given is `{guid}`"
            ))
        );
        let other = "D41D8CD98F00B204E9800998ECF8427E";
        assert_eq!(
            said(joined(named(other), &extension, other)),
            Err(format!(
                "the Extended XMP's MD5 is {guid}, where its GUID is `{other}`"
            ))
        );
        let unread = b"<a/>";
        let unread_guid = guid_of(unread).expect("digest");
        assert!(matches!(
            joined(named(&unread_guid), unread, &unread_guid),
            Err(Error::Extension(error)) if matches!(*error, Error::Root { .. })
        ));
        let about = Packet {
            about: "uuid:1".to_owned(),
            ..Packet::default()
        }
        .written();
        let about_guid = guid_of(&about).expect("digest");
        assert_eq!(
            said(joined(named(&about_guid), &about, &about_guid)),
            Err("the Extended XMP is about `uuid:1`, and its standard XMP about ``".to_owned())
        );
        let overlapping = Packet {
            properties: vec![Property::new(DC, "format", Value::Simple("x".to_owned()))],
            ..Packet::default()
        }
        .written();
        let overlapping_guid = guid_of(&overlapping).expect("digest");
        assert_eq!(
            said(joined(
                named(&overlapping_guid),
                &overlapping,
                &overlapping_guid
            )),
            Err(format!(
                "the Extended XMP gives `{DC}format`, which its standard XMP has"
            ))
        );
    }
}
