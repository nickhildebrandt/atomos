// SPDX-License-Identifier: Apache-2.0

//! CFF programs the tests write themselves, laid out as Adobe's Technical
//! Note #5176 (the Compact Font Format) lays out a font set of one font,
//! its glyphs Type 2 charstrings (Technical Note #5177).
//!
//! As in [`super::sfnt`], every glyph, `.notdef` too, is the closed
//! rectangle of [`super::sfnt::rectangle`] for its glyph number, a thousand units to
//! the em (the default `FontMatrix`), advancing 500: an outline names the
//! glyph it was drawn from. A program is keyed by names -- its charset
//! names each glyph, and an encoding of its own may give glyphs their
//! codes -- or by CIDs, its charset giving each glyph its CID, one font
//! dictionary in its `FDArray`.
//!
//! Beside them, Type 1 programs ([`type1_program`]) of the same glyphs,
//! laid out as the Adobe Type 1 Font Format (version 1.1) lays out a font
//! in its PFA form.

use std::fmt::Write as _;

use super::sfnt::rectangle_edges;

/// Every glyph's advance.
const ADVANCE: i32 = 500;

/// The first string identifier of the program's own strings: those
/// below are the standard strings (Technical Note #5176, Appendix A).
const FIRST_CUSTOM_STRING: usize = 391;

/// How a program's glyphs are known.
#[derive(Debug, Clone)]
enum Keying {
    /// By the names of glyphs 1 on, and the codes an encoding of the
    /// program's own gives glyphs 1 on; none: the standard encoding.
    Names { names: Vec<String>, codes: Vec<u8> },
    /// By the CIDs of glyphs 1 on.
    Cids(Vec<u16>),
}

/// A CFF program being written.
#[derive(Debug, Clone)]
pub(crate) struct Program {
    name: &'static str,
    keying: Keying,
    /// A glyph drawn by `seac` -- an accent over a base, both of the
    /// standard encoding (Technical Note #5177, appendix C) -- in place of
    /// its rectangle: the glyph, the base's code and the accent's.
    accented: Option<(usize, u8, u8)>,
}

impl Program {
    /// A program of `name` whose glyphs from 1 on are named `names`, in
    /// the standard encoding.
    pub(crate) fn named(name: &'static str, names: &[&str]) -> Self {
        Self {
            name,
            keying: Keying::Names {
                names: names.iter().map(|name| (*name).to_owned()).collect(),
                codes: Vec::new(),
            },
            accented: None,
        }
    }

    /// This program with an encoding of its own (format 0) giving its
    /// glyphs from 1 on `codes`.
    pub(crate) fn encoded(mut self, codes: &[u8]) -> Self {
        if let Keying::Names { codes: own, .. } = &mut self.keying {
            *own = codes.to_vec();
        }
        self
    }

    /// This program with its glyph `glyph` drawn by `seac`: the accent of
    /// the standard code `accent` over the base of the standard code
    /// `base`, the accent moved up by 100 units.
    pub(crate) fn accented(mut self, glyph: usize, base: u8, accent: u8) -> Self {
        self.accented = Some((glyph, base, accent));
        self
    }

    /// A CID-keyed program of `name`, registry `Adobe`, ordering
    /// `Identity`, whose glyphs from 1 on have the CIDs `cids`.
    pub(crate) fn cid_keyed(name: &'static str, cids: &[u16]) -> Self {
        Self {
            name,
            keying: Keying::Cids(cids.to_vec()),
            accented: None,
        }
    }

    /// The number of its glyphs, `.notdef` with them.
    fn glyph_count(&self) -> usize {
        1 + match &self.keying {
            Keying::Names { names, .. } => names.len(),
            Keying::Cids(cids) => cids.len(),
        }
    }

    /// The program's bytes: header, Name INDEX, Top DICT INDEX, String
    /// INDEX, Global Subr INDEX (empty), charset, encoding, `CharStrings`
    /// INDEX and Private DICT; a CID-keyed program's `FDArray`, `FDSelect`
    /// and its font dictionary's Private DICT in place of the encoding and
    /// the Private DICT.
    pub(crate) fn bytes(&self) -> Vec<u8> {
        let header = vec![1, 0, 4, 4];
        let names = index(&[self.name.as_bytes().to_vec()]);
        let (strings, charset, encoding) = match &self.keying {
            Keying::Names { names, codes } => {
                let strings: Vec<Vec<u8>> =
                    names.iter().map(|name| name.as_bytes().to_vec()).collect();
                let mut charset = vec![0];
                for sid in (FIRST_CUSTOM_STRING..).take(names.len()) {
                    charset.extend_from_slice(&u16::try_from(sid).unwrap().to_be_bytes());
                }
                let encoding = (!codes.is_empty()).then(|| {
                    let mut encoding = vec![0, u8::try_from(codes.len()).unwrap()];
                    encoding.extend_from_slice(codes);
                    encoding
                });
                (strings, charset, encoding)
            }
            Keying::Cids(cids) => {
                let strings = vec![b"Adobe".to_vec(), b"Identity".to_vec()];
                let mut charset = vec![0];
                for cid in cids {
                    charset.extend_from_slice(&cid.to_be_bytes());
                }
                (strings, charset, None)
            }
        };
        let strings = index(&strings);
        let global_subrs = index(&[]);
        let charstrings = index(
            &(0..self.glyph_count())
                .map(|glyph| match self.accented {
                    Some((accented, base, accent)) if accented == glyph => seac(base, accent),
                    _ => charstring(u32::try_from(glyph).unwrap()),
                })
                .collect::<Vec<_>>(),
        );
        let private = private_dict();

        // Every offset in a DICT takes five bytes, so the Top DICT is as
        // long whatever offsets it holds: it is measured with none first.
        let top_length = index(&[self.top_dict(&Offsets::default())]).len();
        let mut offsets = Offsets::default();
        let mut place =
            header.len() + names.len() + top_length + strings.len() + global_subrs.len();
        offsets.charset = place;
        place += charset.len();
        if let Some(encoding) = &encoding {
            offsets.encoding = Some(place);
            place += encoding.len();
        }
        offsets.charstrings = place;
        place += charstrings.len();
        let mut tail = Vec::new();
        match &self.keying {
            Keying::Names { .. } => {
                offsets.private = place;
                tail.extend_from_slice(&private);
            }
            Keying::Cids(_) => {
                // The FDArray of one font dictionary, the FDSelect of
                // format 0 giving every glyph that one, then its Private
                // DICT.
                let font_dict_length = index(&[font_dict(0)]).len();
                let fd_select_length = 1 + self.glyph_count();
                offsets.fd_array = Some(place);
                offsets.fd_select = Some(place + font_dict_length);
                let private_place = place + font_dict_length + fd_select_length;
                tail.extend_from_slice(&index(&[font_dict(private_place)]));
                tail.push(0);
                tail.resize(tail.len() + self.glyph_count(), 0);
                tail.extend_from_slice(&private);
            }
        }
        let top = index(&[self.top_dict(&offsets)]);
        assert_eq!(top.len(), top_length, "the Top DICT keeps its length");

        let mut program = header;
        program.extend_from_slice(&names);
        program.extend_from_slice(&top);
        program.extend_from_slice(&strings);
        program.extend_from_slice(&global_subrs);
        program.extend_from_slice(&charset);
        if let Some(encoding) = &encoding {
            program.extend_from_slice(encoding);
        }
        program.extend_from_slice(&charstrings);
        program.extend_from_slice(&tail);
        program
    }

    /// The Top DICT: a CID-keyed program's `ROS` and `CIDCount` first,
    /// then the charset, the encoding, the `CharStrings` and the Private
    /// DICT, or the `FDArray` and the `FDSelect`.
    fn top_dict(&self, offsets: &Offsets) -> Vec<u8> {
        let mut dictionary = Vec::new();
        if let Keying::Cids(cids) = &self.keying {
            for sid in [FIRST_CUSTOM_STRING, FIRST_CUSTOM_STRING + 1] {
                dictionary.extend_from_slice(&number(i32::try_from(sid).unwrap()));
            }
            dictionary.extend_from_slice(&number(0));
            dictionary.extend_from_slice(&[12, 30]);
            let count = cids
                .iter()
                .copied()
                .max()
                .map_or(1, |cid| i32::from(cid) + 1);
            dictionary.extend_from_slice(&number(count));
            dictionary.extend_from_slice(&[12, 34]);
        }
        dictionary.extend_from_slice(&offset(offsets.charset));
        dictionary.push(15);
        if let Keying::Names { codes, .. } = &self.keying
            && !codes.is_empty()
        {
            dictionary.extend_from_slice(&offset(offsets.encoding.unwrap_or_default()));
            dictionary.push(16);
        }
        dictionary.extend_from_slice(&offset(offsets.charstrings));
        dictionary.push(17);
        match &self.keying {
            Keying::Names { .. } => {
                dictionary.extend_from_slice(&number(i32::try_from(private_dict().len()).unwrap()));
                dictionary.extend_from_slice(&offset(offsets.private));
                dictionary.push(18);
            }
            Keying::Cids(_) => {
                dictionary.extend_from_slice(&offset(offsets.fd_array.unwrap_or_default()));
                dictionary.extend_from_slice(&[12, 36]);
                dictionary.extend_from_slice(&offset(offsets.fd_select.unwrap_or_default()));
                dictionary.extend_from_slice(&[12, 37]);
            }
        }
        dictionary
    }
}

/// Where the Top DICT's structures lie, from the program's start.
#[derive(Debug, Default)]
struct Offsets {
    charset: usize,
    encoding: Option<usize>,
    charstrings: usize,
    private: usize,
    fd_array: Option<usize>,
    fd_select: Option<usize>,
}

/// A Private DICT of `defaultWidthX` and `nominalWidthX` 0: a
/// charstring's width is its first operand itself.
fn private_dict() -> Vec<u8> {
    let mut dictionary = number(0);
    dictionary.push(20);
    dictionary.extend_from_slice(&number(0));
    dictionary.push(21);
    dictionary
}

/// A font dictionary of the `FDArray`: its Private DICT at `place`.
fn font_dict(place: usize) -> Vec<u8> {
    let mut dictionary = number(i32::try_from(private_dict().len()).unwrap());
    dictionary.extend_from_slice(&offset(place));
    dictionary.push(18);
    dictionary
}

/// The Type 2 charstring of glyph `glyph`: its width, a move to the
/// rectangle's lower left corner, three lines round it, `endchar`
/// closing it.
pub(crate) fn charstring(glyph: u32) -> Vec<u8> {
    let (left, right, top) = rectangle_edges(glyph);
    let (left, top) = (i32::from(left), i32::from(top));
    let width = i32::from(right) - left;
    let mut charstring = Vec::new();
    for operand in [ADVANCE, left, 0] {
        charstring.extend_from_slice(&number(operand));
    }
    charstring.push(21);
    for operand in [width, 0, 0, top, -width, 0] {
        charstring.extend_from_slice(&number(operand));
    }
    charstring.push(5);
    charstring.push(14);
    charstring
}

/// The Type 2 charstring of a glyph drawn by `seac`: its width, the
/// accent's offset (none across, 100 up), the base's and the accent's
/// standard codes, `endchar` (Technical Note #5177, appendix C).
fn seac(base: u8, accent: u8) -> Vec<u8> {
    let mut charstring = Vec::new();
    for operand in [ADVANCE, 0, 100, i32::from(base), i32::from(accent)] {
        charstring.extend_from_slice(&number(operand));
    }
    charstring.push(14);
    charstring
}

/// A Type 1 program of `name` in the form a document embeds it (ISO
/// 32000-2 section 9.9) whose glyphs from 1 on are named `names`, an
/// encoding of its own giving them `codes`: the clear text of its font
/// dictionary, then its private dictionary encrypted by `eexec` as binary
/// (section 7.2; the cipher's first byte, 0xE9, is no hexadecimal digit),
/// each charstring unencrypted (`/lenIV -1`, section 5.1).
pub(crate) fn type1_program(name: &str, names: &[&str], codes: &[u8]) -> Vec<u8> {
    let mut encoding = String::new();
    for (code, glyph) in codes.iter().zip(names) {
        writeln!(encoding, "dup {code} /{glyph} put").unwrap();
    }
    let clear = format!(
        "%!FontType1-1.0: {name} 001.000\n\
         11 dict begin\n\
         /FontName /{name} def\n\
         /FontType 1 def\n\
         /PaintType 0 def\n\
         /FontMatrix [0.001 0 0 0.001 0 0] readonly def\n\
         /FontBBox {{0 0 1000 1000}} readonly def\n\
         /Encoding 256 array\n\
         0 1 255 {{1 index exch /.notdef put}} for\n\
         {encoding}readonly def\n\
         currentfile eexec\n"
    );
    let mut private = b"dup /Private 8 dict dup begin\n\
        /RD{string currentfile exch readstring pop}executeonly def\n\
        /ND{noaccess def}executeonly def\n\
        /NP{noaccess put}executeonly def\n\
        /lenIV -1 def\n\
        /MinFeature {16 16} def\n\
        /password 5839 def\n"
        .to_vec();
    let glyphs = names.len() + 1;
    private.extend_from_slice(format!("2 index /CharStrings {glyphs} dict dup begin\n").as_bytes());
    for (glyph, glyph_name) in
        (0_u32..).zip(std::iter::once(".notdef").chain(names.iter().copied()))
    {
        let charstring = type1_charstring(glyph);
        private.extend_from_slice(format!("/{glyph_name} {} RD ", charstring.len()).as_bytes());
        private.extend_from_slice(&charstring);
        private.extend_from_slice(b" ND\n");
    }
    private.extend_from_slice(b"end\nend\nreadonly put\nnoaccess put\n");
    // Four bytes of the cipher's start, which a reader skips (section 7.2).
    let plain = [b"0000".as_slice(), &private].concat();
    let mut program = clear.into_bytes();
    program.extend_from_slice(&eexec_encrypted(&plain));
    program.extend_from_slice(b"\ncleartomark\n");
    program
}

/// The Type 1 charstring (section 6) of glyph `glyph`: its side bearing 0
/// and width, a move to the rectangle's lower left corner, three lines
/// round it, closed, `endchar`.
fn type1_charstring(glyph: u32) -> Vec<u8> {
    let (left, right, top) = rectangle_edges(glyph);
    let (left, top) = (i32::from(left), i32::from(top));
    let width = i32::from(right) - left;
    let mut charstring = Vec::new();
    for (operands, operator) in [
        ([0, ADVANCE], 13),
        ([left, 0], 21),
        ([width, 0], 5),
        ([0, top], 5),
        ([-width, 0], 5),
    ] {
        for operand in operands {
            charstring.extend_from_slice(&number(operand));
        }
        charstring.push(operator);
    }
    charstring.extend_from_slice(&[9, 14]);
    charstring
}

/// `plain` encrypted as `eexec` encrypts a private dictionary (section
/// 7.1, the key 55665).
fn eexec_encrypted(plain: &[u8]) -> Vec<u8> {
    let mut key = 55665_u16;
    plain
        .iter()
        .map(|byte| {
            let [high, _] = key.to_be_bytes();
            let cipher = byte ^ high;
            key = u16::from(cipher)
                .wrapping_add(key)
                .wrapping_mul(52845)
                .wrapping_add(22719);
            cipher
        })
        .collect()
}

/// An integer operand of a DICT or a charstring in its shortest form of
/// one, two or three bytes (Technical Note #5176, Table 3); a Type 1
/// charstring's of one or two bytes are the same (section 6.2).
fn number(value: i32) -> Vec<u8> {
    match value {
        -107..=107 => vec![u8::try_from(value + 139).unwrap()],
        108..=1131 => {
            let value = value - 108;
            vec![
                u8::try_from((value >> 8) + 247).unwrap(),
                u8::try_from(value & 0xFF).unwrap(),
            ]
        }
        -1131..=-108 => {
            let value = -value - 108;
            vec![
                u8::try_from((value >> 8) + 251).unwrap(),
                u8::try_from(value & 0xFF).unwrap(),
            ]
        }
        _ => {
            let mut bytes = vec![28];
            bytes.extend_from_slice(&i16::try_from(value).unwrap().to_be_bytes());
            bytes
        }
    }
}

/// An offset operand of a DICT, always in the five-byte form.
fn offset(value: usize) -> Vec<u8> {
    let mut bytes = vec![29];
    bytes.extend_from_slice(&i32::try_from(value).unwrap().to_be_bytes());
    bytes
}

/// An INDEX of `items`: its count, the size of its offsets, the offsets
/// from 1 and the items (Technical Note #5176, section 5).
fn index(items: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = u16::try_from(items.len()).unwrap().to_be_bytes().to_vec();
    if items.is_empty() {
        return bytes;
    }
    let last = 1 + items.iter().map(Vec::len).sum::<usize>();
    let size = match last {
        0..=0xFF => 1,
        0x100..=0xFFFF => 2,
        0x1_0000..=0xFF_FFFF => 3,
        _ => 4,
    };
    bytes.push(u8::try_from(size).unwrap());
    let mut place = 1;
    let push = |bytes: &mut Vec<u8>, place: usize| {
        let wide = u32::try_from(place).unwrap().to_be_bytes();
        bytes.extend_from_slice(&wide[4 - size..]);
    };
    push(&mut bytes, place);
    for item in items {
        place += item.len();
        push(&mut bytes, place);
    }
    for item in items {
        bytes.extend_from_slice(item);
    }
    bytes
}
