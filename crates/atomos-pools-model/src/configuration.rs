// SPDX-License-Identifier: Apache-2.0

//! Whose pool a label is of: the pool's name, its GUID and the host ID of
//! the machine that last had it, as the label's configuration says them
//! (Q-370).
//!
//! A label's configuration, `vl_vdev_phys`, is a list of names and values
//! packed as `nvlist_pack` packs one in XDR, which is how OpenZFS writes it
//! on every machine whatever its byte order (`vdev_label_init`,
//! `NV_ENCODE_XDR`): four bytes saying the encoding, the list's version and
//! flags, and then pair after pair -- each its encoded size, its decoded
//! size, its name as an XDR string, its type, how many elements, and the
//! value -- until a pair of size nought. Only the list's own pairs are read,
//! never the ones nested in them, and only three: `name`, a string;
//! `pool_guid` and `hostid`, numbers of 64 bits. A list that says anything
//! else of those three, or is cut short before them, is no pool's to this
//! reader: [`identity`] says nothing.

/// The encoding byte of a list packed in XDR, `NV_ENCODE_XDR`.
const XDR: u8 = 1;

/// A string's type, `DATA_TYPE_STRING`.
const STRING: u32 = 9;

/// A 64-bit number's type, `DATA_TYPE_UINT64`.
const NUMBER: u32 = 8;

/// Whose pool a label is of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Identity {
    /// The pool's name, `name`.
    pub name: String,
    /// The pool's GUID, `pool_guid`: drawn at random as it is created, and
    /// the same on every member and at every import.
    pub guid: u64,
    /// The host ID of the machine that created or last imported it,
    /// `hostid`: none where that machine had none.
    pub hostid: Option<u64>,
}

/// Four bytes at `at` of `bytes`, big-endian, as XDR writes every number.
fn word(bytes: &[u8], at: usize) -> Option<u32> {
    let four = bytes.get(at..at.checked_add(4)?)?;
    Some(u32::from_be_bytes(four.try_into().ok()?))
}

/// The XDR string at `at` of `bytes`, and where what follows it starts: its
/// length, its bytes, and noughts to a multiple of four.
fn string(bytes: &[u8], at: usize) -> Option<(&[u8], usize)> {
    let length = usize::try_from(word(bytes, at)?).ok()?;
    let from = at.checked_add(4)?;
    let to = from.checked_add(length)?;
    Some((bytes.get(from..to)?, to.next_multiple_of(4)))
}

/// Whose pool the configuration `packed` is of, as its own pairs say: its
/// `name`, its `pool_guid` -- never nought -- and its `hostid` where it
/// has one. Nothing for a list not packed in XDR, cut short, holding either
/// of the first two of another type or more than once, or without them.
#[must_use]
pub fn identity(packed: &[u8]) -> Option<Identity> {
    if packed.first() != Some(&XDR) {
        return None;
    }
    // The four bytes of the encoding, and the list's version and flags.
    let mut at = 12;
    let (mut name, mut guid, mut hostid) = (None, None, None);
    loop {
        let size = usize::try_from(word(packed, at)?).ok()?;
        if size == 0 {
            break;
        }
        let end = at.checked_add(size)?;
        let pair = packed.get(at..end)?;
        let (named, after) = string(pair, 8)?;
        let kind = word(pair, after)?;
        let elements = word(pair, after + 4)?;
        let value = after + 8;
        match (named, kind, elements) {
            (b"name", STRING, 1) if name.is_none() => {
                let (text, _) = string(pair, value)?;
                name = Some(String::from_utf8(text.to_vec()).ok()?);
            }
            (b"pool_guid", NUMBER, 1) if guid.is_none() => {
                guid = Some(number(pair, value)?);
            }
            (b"hostid", NUMBER, 1) if hostid.is_none() => {
                hostid = Some(number(pair, value)?);
            }
            (b"name" | b"pool_guid" | b"hostid", _, _) => return None,
            _ => {}
        }
        at = end;
    }
    Some(Identity {
        name: name?,
        guid: guid.filter(|guid| *guid != 0)?,
        hostid,
    })
}

/// The 64-bit number at `at` of `pair`, as XDR writes a `hyper`.
fn number(pair: &[u8], at: usize) -> Option<u64> {
    let eight = pair.get(at..at.checked_add(8)?)?;
    Some(u64::from_be_bytes(eight.try_into().ok()?))
}

#[cfg(test)]
mod tests {
    use super::{Identity, identity};

    /// A string as XDR writes one.
    fn xdr(text: &str) -> Vec<u8> {
        let mut out = u32::try_from(text.len())
            .expect("short")
            .to_be_bytes()
            .to_vec();
        out.extend(text.as_bytes());
        out.resize(out.len().next_multiple_of(4), 0);
        out
    }

    /// One pair, as `nvlist_pack` writes it.
    fn pair(name: &str, kind: u32, value: &[u8]) -> Vec<u8> {
        let mut body = xdr(name);
        body.extend(kind.to_be_bytes());
        body.extend(1u32.to_be_bytes());
        body.extend(value);
        let mut out = (u32::try_from(body.len()).expect("short") + 8)
            .to_be_bytes()
            .to_vec();
        out.extend(0u32.to_be_bytes());
        out.extend(body);
        out
    }

    /// A list packed in XDR of `pairs`.
    fn packed(pairs: &[Vec<u8>]) -> Vec<u8> {
        let mut out = vec![1, 1, 0, 0];
        out.extend([0u32.to_be_bytes(), 1u32.to_be_bytes()].concat());
        out.extend(pairs.concat());
        out.extend([0u8; 8]);
        out
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn whatever_a_label_holds_is_read_without_a_panic(
            bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..512),
        ) {
            let _ = identity(&bytes);
            let mut xdr = vec![1, 1, 0, 0];
            xdr.extend(&bytes);
            let _ = identity(&xdr);
        }
    }

    #[test]
    fn a_label_says_its_pool_s_name_guid_and_host_id() {
        let name = pair("name", 9, &xdr("data"));
        let guid = pair("pool_guid", 8, &0x1111_u64.to_be_bytes());
        let hostid = pair("hostid", 8, &0xe5f6_0718_u64.to_be_bytes());
        // Among others, nested lists too, in any order.
        let nested = pair(
            "vdev_tree",
            19,
            &packed(&[pair("name", 9, &xdr("inner"))])[4..],
        );
        let whole = packed(&[
            pair("version", 8, &5000u64.to_be_bytes()),
            hostid.clone(),
            nested,
            name.clone(),
            guid.clone(),
        ]);
        assert_eq!(
            identity(&whole),
            Some(Identity {
                name: "data".to_owned(),
                guid: 0x1111,
                hostid: Some(0xe5f6_0718),
            })
        );
        // No host ID: none said.
        assert_eq!(
            identity(&packed(&[name.clone(), guid.clone()])).map(|one| one.hostid),
            Some(None)
        );
        // Without a name or a GUID, a GUID of nought, either twice or of
        // another type, a list cut short or not in XDR: nobody's.
        let refused = [
            packed(std::slice::from_ref(&guid)),
            packed(std::slice::from_ref(&name)),
            packed(&[name.clone(), pair("pool_guid", 8, &0u64.to_be_bytes())]),
            packed(&[name.clone(), guid.clone(), guid.clone()]),
            packed(&[name.clone(), name.clone(), guid.clone()]),
            packed(&[name.clone(), guid.clone(), hostid.clone(), hostid.clone()]),
            packed(&[pair("name", 8, &1u64.to_be_bytes()), guid.clone()]),
            packed(&[name.clone(), pair("pool_guid", 9, &xdr("1"))]),
            packed(&[
                pair("name", 9, &[0, 0, 0, 2, 0xff, 0xfe, 0, 0]),
                guid.clone(),
            ]),
            whole[..whole.len() - 9].to_vec(),
            [&[0, 1, 0, 0][..], &whole[4..]].concat(),
            Vec::new(),
        ];
        for (index, bytes) in refused.iter().enumerate() {
            assert_eq!(identity(bytes), None, "{index}");
        }
    }
}
