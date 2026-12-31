// SPDX-License-Identifier: Apache-2.0

//! CFF programs the tests write themselves, laid out as Adobe's Technical
//! Note 5176 (the Compact Font Format) lays out a font set of one font,
//! its glyphs Type 2 charstrings (Technical Note 5177).
//!
//! As in [`super::sfnt`], every glyph, `.notdef` too, is the closed
//! rectangle of [`super::sfnt::rectangle`] for its glyph number, a thousand units to
//! the em (the default `FontMatrix`), advancing 500: an outline names the
//! glyph it was drawn from. A program is keyed by names -- its charset
//! names each glyph, and an encoding of its own may give glyphs their
//! codes -- or by CIDs, its charset giving each glyph its CID, one font
//! dictionary in its `FDArray`.
//!
//! Beside them, Type 1 programs ([`Type1`]) of the same glyphs, laid out
//! as the Adobe Type 1 Font Format (version 1.1) lays out a font: as a
//! document embeds one, as PFA's hexadecimal digits or as PFB's segments,
//! with subroutines and hint replacement, encrypted charstrings and a glyph
//! composed by `seac` where a test asks for them.

use std::fmt::Write as _;

use super::sfnt::rectangle_edges;

/// Every glyph's advance.
const ADVANCE: i32 = 500;

/// The first string identifier of the program's own strings: those
/// below are the standard strings (Technical Note 5176, Appendix A).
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
    /// standard encoding (Technical Note 5177, appendix C) -- in place of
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
/// standard codes, `endchar` (Technical Note 5177, appendix C).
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
/// encoding of its own giving them `codes`: [`Type1`] in its first form.
pub(crate) fn type1_program(name: &str, names: &[&str], codes: &[u8]) -> Vec<u8> {
    Type1::new(name, names, codes).bytes()
}

/// The form a [`Type1`] program is laid out in (Adobe Type 1 Font Format,
/// version 1.1, chapter 7; Adobe Technical Note 5040, section 3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Type1Form {
    /// As a document embeds it (ISO 32000-2 section 9.9): the clear text,
    /// the cipher as binary -- its first byte, 0xE9, no hexadecimal digit
    /// -- and the trailer.
    Embedded,
    /// PFA, a printer's form: the cipher written as hexadecimal digits, 64
    /// to a line, then the trailer.
    Hexadecimal,
    /// PFB: the clear text, the binary cipher and the trailer, each a
    /// segment behind its marker 0x80, its type -- 1 text, 2 binary -- and
    /// its length in four bytes, least significant first; then 0x80 0x03.
    Segmented,
}

/// A Type 1 program the tests write, laid out as the Adobe Type 1 Font
/// Format (version 1.1) lays out a font (chapter 2): the clear text of its
/// font dictionary, then its private dictionary and charstrings encrypted
/// by `eexec` (section 7.2), the dictionary closed and defined as a font
/// and the file closed inside the cipher, and the trailer of 512 zeros and
/// `cleartomark`. Its glyphs from 1 on are named `names`, an encoding of
/// its own giving them `codes`; each charstring is in clear (`/lenIV -1`,
/// chapter 5) but where the program is [`Type1::encrypted`].
#[derive(Debug, Clone)]
pub(crate) struct Type1 {
    name: String,
    names: Vec<String>,
    codes: Vec<u8>,
    form: Type1Form,
    subroutines: bool,
    encrypted: bool,
    accented: Option<Accented>,
    /// The six numbers of its `/FontMatrix`, as the clear text writes them.
    matrix: String,
    /// The four numbers of its `/FontBBox`, as the clear text writes them.
    bounding_box: String,
}

/// A glyph [`Type1::accented`] composes of two others by `seac`.
#[derive(Debug, Clone)]
struct Accented {
    /// The composed glyph's name.
    name: String,
    /// The base's code in the standard encoding.
    base: u8,
    /// The accent's code in the standard encoding.
    accent: u8,
    /// The accent's displacement from the base's origin, along and up.
    displacement: (i32, i32),
}

/// The first subroutine of a [`Type1::subroutines`] program that is its
/// own: 0 to 3 are the four every program with hint replacement carries
/// (section 8.4), 4 its one hint subroutine.
const FIRST_GLYPH_SUBROUTINE: u32 = 5;

/// The hint subroutine a [`Type1::subroutines`] program's glyphs replace
/// their hints with (section 8.1).
const HINT_SUBROUTINE: i32 = 4;

impl Type1 {
    /// The program of `name`, glyphs 1 on named `names` and given `codes`,
    /// in the embedded form, each glyph its own rectangle.
    pub(crate) fn new(name: &str, names: &[&str], codes: &[u8]) -> Self {
        Self {
            name: name.to_owned(),
            names: names.iter().map(|&glyph| glyph.to_owned()).collect(),
            codes: codes.to_vec(),
            form: Type1Form::Embedded,
            subroutines: false,
            encrypted: false,
            accented: None,
            matrix: "0.001 0 0 0.001 0 0".to_owned(),
            bounding_box: "0 0 1000 1000".to_owned(),
        }
    }

    /// Its `/FontMatrix` the six numbers `matrix` and its `/FontBBox` the
    /// four numbers `bounding_box`, each as the clear text writes them.
    pub(crate) fn values(mut self, matrix: &str, bounding_box: &str) -> Self {
        matrix.clone_into(&mut self.matrix);
        bounding_box.clone_into(&mut self.bounding_box);
        self
    }

    /// Laid out in `form`.
    pub(crate) fn form(mut self, form: Type1Form) -> Self {
        self.form = form;
        self
    }

    /// With subroutines (chapter 8): the private dictionary's `/Subrs`, the
    /// first four those of section 8.4 and `/OtherSubrs` beside them; each
    /// glyph's hints replaced through the fourth of `OtherSubrs` and a hint
    /// subroutine (section 8.1), and its rectangle closed by a subroutine
    /// of its own, `callsubr` and `return` (section 6.4).
    pub(crate) fn subroutines(mut self) -> Self {
        self.subroutines = true;
        self
    }

    /// Each charstring and subroutine encrypted as section 7.3 encrypts
    /// one: the key 4330, four bytes before it, `/lenIV` its default of 4.
    pub(crate) fn encrypted(mut self) -> Self {
        self.encrypted = true;
        self
    }

    /// The glyph `name` drawn by `seac` (section 6.4, Appendix 3) as the
    /// glyphs the standard encoding names at `base` and `accent`, the
    /// accent displaced by `displacement` from the base's origin; each of
    /// the two must be a glyph of the program under its standard name.
    pub(crate) fn accented(
        mut self,
        name: &str,
        base: u8,
        accent: u8,
        displacement: (i32, i32),
    ) -> Self {
        self.accented = Some(Accented {
            name: name.to_owned(),
            base,
            accent,
            displacement,
        });
        self
    }

    /// The program's bytes.
    pub(crate) fn bytes(&self) -> Vec<u8> {
        let mut encoding = String::new();
        for (code, glyph) in self.codes.iter().zip(&self.names) {
            writeln!(encoding, "dup {code} /{glyph} put").unwrap();
        }
        let (name, matrix, bounding_box) = (&self.name, &self.matrix, &self.bounding_box);
        let clear = format!(
            "%!FontType1-1.0: {name} 001.000\n\
             11 dict begin\n\
             /FontName /{name} def\n\
             /FontType 1 def\n\
             /PaintType 0 def\n\
             /FontMatrix [{matrix}] readonly def\n\
             /FontBBox {{{bounding_box}}} readonly def\n\
             /Encoding 256 array\n\
             0 1 255 {{1 index exch /.notdef put}} for\n\
             {encoding}readonly def\n\
             currentdict end\n\
             currentfile eexec\n"
        );
        // Four bytes of the cipher's start, which a reader skips (section 7.2).
        let plain = [b"0000".as_slice(), &self.private()].concat();
        let cipher = encrypted(&plain, EEXEC);
        let trailer = format!(
            "\n{}cleartomark\n",
            format!("{}\n", "0".repeat(64)).repeat(8)
        );
        match self.form {
            Type1Form::Embedded => [clear.as_bytes(), &cipher, trailer.as_bytes()].concat(),
            Type1Form::Hexadecimal => {
                let mut program = clear.into_bytes();
                for line in cipher.chunks(32) {
                    program.extend_from_slice(atomos_hexadecimal::encode(line).as_bytes());
                    program.push(b'\n');
                }
                program.extend_from_slice(&trailer.as_bytes()[1..]);
                program
            }
            Type1Form::Segmented => {
                let mut program = Vec::new();
                for (kind, segment) in
                    [(1, clear.as_bytes()), (2, &cipher), (1, trailer.as_bytes())]
                {
                    program.extend_from_slice(&[0x80, kind]);
                    program.extend_from_slice(&u32::try_from(segment.len()).unwrap().to_le_bytes());
                    program.extend_from_slice(segment);
                }
                program.extend_from_slice(&[0x80, 3]);
                program
            }
        }
    }

    /// `charstring` as the private dictionary holds it: encrypted behind
    /// four bytes where the program is [`Type1::encrypted`].
    fn held(&self, charstring: &[u8]) -> Vec<u8> {
        if self.encrypted {
            encrypted(&[b"0000".as_slice(), charstring].concat(), CHARSTRING)
        } else {
            charstring.to_vec()
        }
    }

    /// The private dictionary in clear: its procedures and entries, the
    /// subroutines where the program has them, the charstrings, and what
    /// closes the font and the cipher.
    fn private(&self) -> Vec<u8> {
        let mut private = b"dup /Private 8 dict dup begin\n\
            /RD{string currentfile exch readstring pop}executeonly def\n\
            /ND{noaccess def}executeonly def\n\
            /NP{noaccess put}executeonly def\n"
            .to_vec();
        if !self.encrypted {
            private.extend_from_slice(b"/lenIV -1 def\n");
        }
        private.extend_from_slice(b"/MinFeature {16 16} def\n/password 5839 def\n");
        let glyphs = self.names.len() + 1;
        if self.subroutines {
            private.extend_from_slice(b"/OtherSubrs [{} {} {} {pop 3}] ND\n");
            let mut subroutines = vec![
                type1_operations(&[(&[3, 0], &[12, 16]), (&[], &[12, 17, 12, 17, 12, 33, 11])]),
                type1_operations(&[(&[0, 1], &[12, 16, 11])]),
                type1_operations(&[(&[0, 2], &[12, 16, 11])]),
                vec![11],
                type1_operations(&[(&[0, 700], &[1, 11])]),
            ];
            subroutines.extend((0_u32..).take(glyphs).map(type1_closing));
            private.extend_from_slice(format!("/Subrs {} array\n", subroutines.len()).as_bytes());
            for (number, subroutine) in subroutines.iter().enumerate() {
                let held = self.held(subroutine);
                private.extend_from_slice(format!("dup {number} {} RD ", held.len()).as_bytes());
                private.extend_from_slice(&held);
                private.extend_from_slice(b" NP\n");
            }
            private.extend_from_slice(b"ND\n");
        }
        private.extend_from_slice(
            format!("2 index /CharStrings {glyphs} dict dup begin\n").as_bytes(),
        );
        for (glyph, glyph_name) in
            (0_u32..).zip(std::iter::once(".notdef").chain(self.names.iter().map(String::as_str)))
        {
            let charstring = match &self.accented {
                Some(accented) if accented.name == glyph_name => type1_seac(accented),
                _ => type1_charstring(glyph, self.subroutines),
            };
            let held = self.held(&charstring);
            private.extend_from_slice(format!("/{glyph_name} {} RD ", held.len()).as_bytes());
            private.extend_from_slice(&held);
            private.extend_from_slice(b" ND\n");
        }
        private.extend_from_slice(
            b"end\nend\nreadonly put\nnoaccess put\n\
              dup /FontName get exch definefont pop\n\
              mark currentfile closefile\n",
        );
        private
    }
}

/// `operations`, each its operands and its operator, as a Type 1
/// charstring's bytes (section 6.2).
fn type1_operations(operations: &[(&[i32], &[u8])]) -> Vec<u8> {
    let mut charstring = Vec::new();
    for (operands, operator) in operations {
        for &operand in *operands {
            charstring.extend_from_slice(&type1_number(operand));
        }
        charstring.extend_from_slice(operator);
    }
    charstring
}

/// An integer operand of a Type 1 charstring (section 6.2): one byte, two,
/// or 255 and four bytes, most significant first.
fn type1_number(value: i32) -> Vec<u8> {
    if (-1131..=1131).contains(&value) {
        number(value)
    } else {
        [[255].as_slice(), &value.to_be_bytes()].concat()
    }
}

/// The Type 1 charstring (section 6) of glyph `glyph`: its side bearing 0
/// and width, a move to the rectangle's lower left corner, three lines
/// round it, closed, `endchar`. Where `subroutines`, its hints are
/// replaced first, and the last two lines and the closing are the glyph's
/// own subroutine's.
fn type1_charstring(glyph: u32, subroutines: bool) -> Vec<u8> {
    let (left, right, _) = rectangle_edges(glyph);
    let (left, width) = (i32::from(left), i32::from(right) - i32::from(left));
    let mut charstring = type1_operations(&[(&[0, ADVANCE], &[13])]);
    if subroutines {
        charstring.extend_from_slice(&type1_operations(&[(
            &[HINT_SUBROUTINE, 1, 3],
            &[12, 16, 12, 17, 10],
        )]));
    }
    charstring.extend_from_slice(&type1_operations(&[
        (&[left, 0], &[21]),
        (&[width, 0], &[5]),
    ]));
    if subroutines {
        let own = i32::try_from(FIRST_GLYPH_SUBROUTINE + glyph).unwrap();
        charstring.extend_from_slice(&type1_operations(&[(&[own], &[10])]));
    } else {
        let mut closing = type1_closing(glyph);
        closing.pop();
        charstring.extend_from_slice(&closing);
    }
    charstring.push(14);
    charstring
}

/// The end of glyph `glyph`'s rectangle from its lower right corner: up,
/// left, closed, `return` (section 6.4).
fn type1_closing(glyph: u32) -> Vec<u8> {
    let (left, right, top) = rectangle_edges(glyph);
    let width = i32::from(right) - i32::from(left);
    type1_operations(&[
        (&[0, i32::from(top)], &[5]),
        (&[-width, 0], &[5]),
        (&[], &[9]),
        (&[], &[11]),
    ])
}

/// The charstring of `accented`: its width, then `seac` of the accent's
/// side bearing 0 -- as its own charstring gives it --, its displacement
/// and the two standard codes (section 6.4).
fn type1_seac(accented: &Accented) -> Vec<u8> {
    let (along, up) = accented.displacement;
    type1_operations(&[
        (&[0, ADVANCE], &[13]),
        (
            &[
                0,
                along,
                up,
                i32::from(accented.base),
                i32::from(accented.accent),
            ],
            &[12, 6],
        ),
    ])
}

/// The key `eexec` encrypts a private dictionary with (section 7.2).
const EEXEC: u16 = 55665;

/// The key a charstring is encrypted with (section 7.3).
const CHARSTRING: u16 = 4330;

/// `plain` encrypted as Type 1 encrypts (section 7.1), from `key`.
fn encrypted(plain: &[u8], key: u16) -> Vec<u8> {
    let mut key = key;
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
/// one, two or three bytes (Technical Note 5176, Table 3); a Type 1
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
/// from 1 and the items (Technical Note 5176, section 5).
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
