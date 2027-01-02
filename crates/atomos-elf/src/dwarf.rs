// SPDX-License-Identifier: Apache-2.0

//! The functions a program's or a library's debugging information says are
//! variadic (DWARF, versions 2 to 5, "DWARF Debugging Information Format",
//! dwarfstd.org): each function defined with code, its entry, the name it
//! is known by and the compiler that made it -- what [`crate::variadic`]
//! holds the code at each entry to.
//!
//! A function is variadic where its entry in `.debug_info` (a
//! `DW_TAG_subprogram`) has a child `DW_TAG_unspecified_parameters`, its
//! `...` (DWARF 5, section 3.3.4); a function defined apart from its
//! declaration -- a member of a C++ class -- says so through the
//! declaration its `DW_AT_specification` names, and a copy of an inline
//! function through the abstract instance its `DW_AT_abstract_origin`
//! names (section 3.3.8), so each is followed. A C function defined
//! without a prototype (`int f()`) has no `...`, by Clang 19 and GCC 14
//! alike (measurement 0584), and is none. The compiler is the one its
//! compile unit names (`DW_AT_producer`); the entry
//! is its lowest address (`DW_AT_low_pc`), where the function's code
//! begins. A variadic function LLVM compiled whose code is given by ranges
//! alone (`DW_AT_ranges`, as `-fbasic-block-sections` and
//! `-fsplit-machine-functions` write it), with no entry, is refused
//! ([`Unread::Ranged`]): where its code begins, they do not say. GCC's
//! (a function split into its hot and cold parts) is passed by, as GCC's
//! code is right. A function whose code the link discarded keeps its entry,
//! written as no address of the file, which [`crate::variadic`] finds in no
//! section of code.
//!
//! What is read is read whole and bounded by the bytes it is given: every
//! form of DWARF 5 and the GNU extensions before it is read or stepped
//! over by its size, and a form, a unit or a reference this does not know
//! is refused ([`Unread`]) rather than passed by: a variadic function
//! missed would be one whose code is never held. Split units -- a skeleton
//! naming a `.dwo` file, by DWARF 5's unit type or by its name's attribute
//! (`DW_AT_dwo_name`, GNU's before it) -- are refused for the same reason:
//! their functions are in another file. The 64-bit format is refused; no
//! compiler of the line writes it.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use super::dynamic::{u16_at, u32_at, u64_at};

/// The sections of an object's debugging information this reads, each by
/// its bytes; a section the file has not is none.
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Sections<'a> {
    /// `.debug_info`: the entries.
    pub(super) info: Option<&'a [u8]>,
    /// `.debug_abbrev`: the form of each entry.
    pub(super) abbrev: Option<&'a [u8]>,
    /// `.debug_str`: the strings an entry names by their offset.
    pub(super) str: Option<&'a [u8]>,
    /// `.debug_line_str`: the strings of the line tables, which an entry
    /// may name too (`DW_FORM_line_strp`).
    pub(super) line_str: Option<&'a [u8]>,
    /// `.debug_str_offsets`: the offsets of the strings an entry names by
    /// their index (`DW_FORM_strx`).
    pub(super) str_offsets: Option<&'a [u8]>,
    /// `.debug_addr`: the addresses an entry names by their index
    /// (`DW_FORM_addrx`).
    pub(super) addr: Option<&'a [u8]>,
}

/// A variadic function with code, as the debugging information describes
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Described {
    /// The name it is linked by (`DW_AT_linkage_name`), else the name it
    /// is declared by (`DW_AT_name`), each as its declaration gives it
    /// where its definition does not; empty where neither names it.
    pub(super) name: String,
    /// The address of its first instruction (`DW_AT_low_pc`).
    pub(super) entry: u64,
    /// The compiler its compile unit names (`DW_AT_producer`); empty where
    /// the unit names none.
    pub(super) producer: String,
}

atomos_error::error! {
    /// Why an object's debugging information could not be read whole.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Unread {
        /// A unit, an entry or a table runs past its section, or a section it
        /// needs is not there.
        #[error("its debugging information stops in the middle")]
        Cut,
        /// A unit of the 64-bit format.
        #[error("its debugging information is of DWARF's 64-bit format")]
        Wide,
        /// A unit of a version before 2 or after 5.
        #[error("its debugging information is of DWARF's version {0}, not 2 to 5")]
        Version(u16),
        /// A unit for another size of address than 8 bytes.
        #[error("its debugging information gives addresses of {0} bytes, not 8")]
        AddressSize(u8),
        /// A split unit, whose entries are in another file.
        #[error("its debugging information is split into another file")]
        Split,
        /// A unit of a type this does not know.
        #[error("its debugging information holds a unit of type {0}")]
        UnitType(u8),
        /// An entry of a form its unit's table does not hold.
        #[error("its debugging information names an abbreviation its table does not hold")]
        Abbreviation,
        /// An attribute of a form this does not know.
        #[error("its debugging information holds an attribute of the unknown form {0:#x}")]
        Form(u64),
        /// A function's declaration or origin named by a reference this does
        /// not follow, or to no function.
        #[error("its debugging information names a function's declaration it cannot find")]
        Reference,
        /// A chain of declarations and origins that comes back on itself.
        #[error("its debugging information names a function's declaration in a circle")]
        Circle,
        /// A variadic function LLVM compiled whose code is given by ranges
        /// (`DW_AT_ranges`) and no entry (`DW_AT_low_pc`).
        #[error(
            "its debugging information gives a variadic function LLVM compiled by ranges of code alone"
        )]
        Ranged,
    }
}

/// The tag of a compile unit, of a partial unit, of a function and of the
/// `...` of a function's parameters (DWARF 5, section 7.5.3).
const DW_TAG_COMPILE_UNIT: u64 = 0x11;
const DW_TAG_PARTIAL_UNIT: u64 = 0x3c;
const DW_TAG_SUBPROGRAM: u64 = 0x2e;
const DW_TAG_UNSPECIFIED_PARAMETERS: u64 = 0x18;

/// The attributes read (DWARF 5, section 7.5.4, and the GNU extension of
/// the linkage name before DWARF 4 named it).
const DW_AT_NAME: u64 = 0x03;
const DW_AT_LOW_PC: u64 = 0x11;
const DW_AT_PRODUCER: u64 = 0x25;
const DW_AT_RANGES: u64 = 0x55;
const DW_AT_ABSTRACT_ORIGIN: u64 = 0x31;
const DW_AT_SPECIFICATION: u64 = 0x47;
const DW_AT_LINKAGE_NAME: u64 = 0x6e;
const DW_AT_STR_OFFSETS_BASE: u64 = 0x72;
const DW_AT_ADDR_BASE: u64 = 0x73;
const DW_AT_DWO_NAME: u64 = 0x76;
const DW_AT_MIPS_LINKAGE_NAME: u64 = 0x2007;
const DW_AT_GNU_DWO_NAME: u64 = 0x2130;

/// The unit types of DWARF 5 (section 7.5.1): a compile unit, a type unit,
/// a partial unit, a skeleton unit, a split compile unit and a split type
/// unit.
const DW_UT_COMPILE: u8 = 1;
const DW_UT_TYPE: u8 = 2;
const DW_UT_PARTIAL: u8 = 3;
const DW_UT_SKELETON: u8 = 4;
const DW_UT_SPLIT_COMPILE: u8 = 5;
const DW_UT_SPLIT_TYPE: u8 = 6;

/// The most links from a definition to the entry that says it is variadic:
/// a definition, its abstract instance, the declaration of that. More
/// than these is a circle or a file made to be one.
const MOST_LINKS: usize = 8;

/// A string an entry names, by the form it names it in, read once the
/// unit's bases are known.
#[derive(Debug, Clone, Copy)]
enum Text<'a> {
    /// The bytes, in the entry (`DW_FORM_string`).
    Inline(&'a [u8]),
    /// At an offset of `.debug_str`.
    Str(u64),
    /// At an offset of `.debug_line_str`.
    LineStr(u64),
    /// At an index of the unit's `.debug_str_offsets`.
    Indexed(u64),
}

/// An address an entry names, by the form it names it in.
#[derive(Debug, Clone, Copy)]
enum Address {
    /// The address itself.
    Given(u64),
    /// At an index of the unit's `.debug_addr`.
    Indexed(u64),
}

/// An attribute's value, as far as this reads it.
#[derive(Debug, Clone, Copy)]
enum Value<'a> {
    /// An address.
    Address(Address),
    /// A string.
    Text(Text<'a>),
    /// A reference to an entry, by its offset in `.debug_info`.
    Reference(u64),
    /// A reference to an entry this does not follow: of another file or a
    /// type unit.
    Foreign,
    /// A constant, a flag or an offset into another section.
    Constant(u64),
    /// Bytes this does not read: a block, an expression.
    Other,
}

/// What a unit's entries are read with: its bases, from its own entry.
#[derive(Debug, Clone, Copy)]
struct Unit<'a> {
    producer: Option<Text<'a>>,
    str_offsets_base: u64,
    addr_base: u64,
}

/// A function's entry, as far as it decides what is variadic.
#[derive(Debug, Clone, Copy)]
struct Function<'a> {
    unit: usize,
    linkage: Option<Text<'a>>,
    name: Option<Text<'a>>,
    low_pc: Option<Address>,
    /// Whether its code is given by ranges (`DW_AT_ranges`).
    ranged: bool,
    links: [Option<u64>; 2],
    unspecified: bool,
}

/// What a function and the declarations and origins it names say of it
/// together ([`traced`]).
#[derive(Debug, Clone, Copy)]
struct Traced<'a> {
    /// The first name found, its own first.
    name: Option<Text<'a>>,
    /// Whether one has a `...`.
    unspecified: bool,
}

/// An entry's abbreviation: its tag, whether it has children, and each
/// attribute's name, form and implicit constant (`DW_FORM_implicit_const`).
#[derive(Debug, Clone)]
struct Abbreviation {
    tag: u64,
    children: bool,
    attributes: Vec<(u64, u64, i64)>,
}

/// Every variadic function with code `sections` describe, in the order of
/// their entries.
///
/// # Errors
///
/// [`Unread`]: debugging information that cannot be read whole.
pub(super) fn variadic(sections: &Sections<'_>) -> Result<Vec<Described>, Unread> {
    let Some(info) = sections.info else {
        return Ok(Vec::new());
    };
    let mut units: Vec<Unit<'_>> = Vec::new();
    let mut functions: BTreeMap<u64, Function<'_>> = BTreeMap::new();
    let mut tables: BTreeMap<u64, BTreeMap<u64, Abbreviation>> = BTreeMap::new();
    let mut start = 0usize;
    while start < info.len() {
        start = unit(
            sections,
            info,
            start,
            &mut tables,
            &mut units,
            &mut functions,
        )?;
    }
    let mut described = Vec::new();
    for function in functions.values() {
        if function.low_pc.is_none() && !function.ranged {
            continue;
        }
        let traced = traced(function, &functions)?;
        if !traced.unspecified {
            continue;
        }
        let unit = units.get(function.unit).ok_or(Unread::Cut)?;
        let producer = (unit.producer)
            .map(|text| string(sections, unit, text))
            .transpose()?
            .unwrap_or_default();
        let Some(low_pc) = function.low_pc else {
            if super::by_llvm(&producer) {
                return Err(Unread::Ranged);
            }
            continue;
        };
        described.push(Described {
            name: (traced.name)
                .map(|text| string(sections, unit, text))
                .transpose()?
                .unwrap_or_default(),
            entry: address(sections, unit, low_pc)?,
            producer,
        });
    }
    Ok(described)
}

/// Reads the unit at `start` of `info` into `units` and its functions into
/// `functions`, its abbreviations through `tables`; returns where the next
/// unit starts.
///
/// # Errors
///
/// [`Unread`]: a unit that cannot be read whole.
fn unit<'a>(
    sections: &Sections<'a>,
    info: &'a [u8],
    start: usize,
    tables: &mut BTreeMap<u64, BTreeMap<u64, Abbreviation>>,
    units: &mut Vec<Unit<'a>>,
    functions: &mut BTreeMap<u64, Function<'a>>,
) -> Result<usize, Unread> {
    let length = u32_at(info, start).ok_or(Unread::Cut)?;
    if length >= 0xffff_fff0 {
        return Err(Unread::Wide);
    }
    let end = (start.checked_add(4))
        .and_then(|after| after.checked_add(usize::try_from(length).ok()?))
        .filter(|end| *end <= info.len())
        .ok_or(Unread::Cut)?;
    let mut cursor = Cursor {
        bytes: info.get(..end).ok_or(Unread::Cut)?,
        at: start + 4,
    };
    let Some(header) = header(&mut cursor)? else {
        return Ok(end);
    };
    let abbrev = sections.abbrev.ok_or(Unread::Cut)?;
    let table = match tables.entry(u64::from(header.abbrev_offset)) {
        Entry::Occupied(found) => found.into_mut(),
        Entry::Vacant(free) => free.insert(abbreviations(abbrev, header.abbrev_offset)?),
    };
    let index = units.len();
    units.push(Unit {
        producer: None,
        str_offsets_base: 8,
        addr_base: 8,
    });
    // The entries whose children are read, each a function's key where it
    // is one: a `...` among a function's children makes it variadic.
    let mut open: Vec<Option<u64>> = Vec::new();
    while cursor.at < end {
        let offset = cursor.at as u64;
        let code = cursor.uleb()?;
        if code == 0 {
            open.pop();
            continue;
        }
        let abbreviation = table.get(&code).ok_or(Unread::Abbreviation)?;
        let mut function = Function {
            unit: index,
            linkage: None,
            name: None,
            low_pc: None,
            ranged: false,
            links: [None, None],
            unspecified: false,
        };
        for (name, form, constant) in &abbreviation.attributes {
            let value = cursor.value(*form, *constant, header.version, start)?;
            match abbreviation.tag {
                DW_TAG_COMPILE_UNIT | DW_TAG_PARTIAL_UNIT => {
                    units
                        .get_mut(index)
                        .ok_or(Unread::Cut)?
                        .take(*name, value)?;
                }
                DW_TAG_SUBPROGRAM => function.take(*name, value)?,
                _ => {}
            }
        }
        if abbreviation.tag == DW_TAG_UNSPECIFIED_PARAMETERS
            && let Some(Some(parent)) = open.last()
            && let Some(parent) = functions.get_mut(parent)
        {
            parent.unspecified = true;
        }
        let key = (abbreviation.tag == DW_TAG_SUBPROGRAM).then(|| {
            functions.insert(offset, function);
            offset
        });
        if abbreviation.children {
            open.push(key);
        }
    }
    Ok(end)
}

/// What a unit's header says its entries are read by.
struct Header {
    version: u16,
    abbrev_offset: u32,
}

/// The header of the unit `cursor` stands after the length of: none for a
/// type unit, whose entries describe no function.
///
/// # Errors
///
/// [`Unread`]: a header cut short, of a version, a size of address or a
/// unit type this does not read.
fn header(cursor: &mut Cursor<'_>) -> Result<Option<Header>, Unread> {
    let version = cursor.u16()?;
    let (abbrev_offset, address_size) = match version {
        2..=4 => {
            let offset = cursor.u32()?;
            (offset, cursor.u8()?)
        }
        5 => {
            let kind = cursor.u8()?;
            let size = cursor.u8()?;
            let offset = cursor.u32()?;
            match kind {
                DW_UT_COMPILE | DW_UT_PARTIAL => {}
                DW_UT_TYPE | DW_UT_SPLIT_TYPE => return Ok(None),
                DW_UT_SKELETON | DW_UT_SPLIT_COMPILE => return Err(Unread::Split),
                other => return Err(Unread::UnitType(other)),
            }
            (offset, size)
        }
        other => return Err(Unread::Version(other)),
    };
    if address_size != 8 {
        return Err(Unread::AddressSize(address_size));
    }
    Ok(Some(Header {
        version,
        abbrev_offset,
    }))
}

impl<'a> Unit<'a> {
    /// Takes the attribute `name` of the unit's own entry, of `value`.
    ///
    /// # Errors
    ///
    /// [`Unread::Split`]: the unit names the file its entries are in.
    fn take(&mut self, name: u64, value: Value<'a>) -> Result<(), Unread> {
        match (name, value) {
            (DW_AT_PRODUCER, Value::Text(text)) => self.producer = Some(text),
            (DW_AT_STR_OFFSETS_BASE, Value::Constant(base)) => self.str_offsets_base = base,
            (DW_AT_ADDR_BASE, Value::Constant(base)) => self.addr_base = base,
            (DW_AT_DWO_NAME | DW_AT_GNU_DWO_NAME, _) => return Err(Unread::Split),
            _ => {}
        }
        Ok(())
    }
}

impl<'a> Function<'a> {
    /// Takes the attribute `name` of a function's entry, of `value`.
    ///
    /// # Errors
    ///
    /// [`Unread::Reference`]: a declaration or an origin named by a
    /// reference this does not follow.
    fn take(&mut self, name: u64, value: Value<'a>) -> Result<(), Unread> {
        match (name, value) {
            (DW_AT_NAME, Value::Text(text)) => self.name = Some(text),
            (DW_AT_LINKAGE_NAME | DW_AT_MIPS_LINKAGE_NAME, Value::Text(text)) => {
                self.linkage = Some(text);
            }
            (DW_AT_LOW_PC, Value::Address(address)) => self.low_pc = Some(address),
            (DW_AT_RANGES, _) => self.ranged = true,
            (DW_AT_SPECIFICATION, Value::Reference(to)) => self.links[0] = Some(to),
            (DW_AT_ABSTRACT_ORIGIN, Value::Reference(to)) => self.links[1] = Some(to),
            (DW_AT_SPECIFICATION | DW_AT_ABSTRACT_ORIGIN, _) => return Err(Unread::Reference),
            _ => {}
        }
        Ok(())
    }
}

/// What `function` and every declaration and origin it names, through as
/// many links as there are, say of it together: the first name found, its
/// own first, and whether one has a `...`.
///
/// # Errors
///
/// [`Unread::Reference`] for a link to no function, [`Unread::Circle`]
/// for more links than [`MOST_LINKS`].
fn traced<'a>(
    function: &Function<'a>,
    functions: &BTreeMap<u64, Function<'a>>,
) -> Result<Traced<'a>, Unread> {
    let mut traced = Traced {
        name: None,
        unspecified: false,
    };
    let mut reached = vec![function];
    for _ in 0..MOST_LINKS {
        let mut next = Vec::new();
        for each in &reached {
            traced.name = traced.name.or(each.linkage).or(each.name);
            traced.unspecified |= each.unspecified;
            for to in each.links.iter().flatten() {
                next.push(functions.get(to).ok_or(Unread::Reference)?);
            }
        }
        if next.is_empty() {
            return Ok(traced);
        }
        reached = next;
    }
    Err(Unread::Circle)
}

/// The abbreviations of the table at `offset` of `abbrev`, by their code.
///
/// # Errors
///
/// [`Unread::Cut`]: a table that runs past its section.
fn abbreviations(abbrev: &[u8], offset: u32) -> Result<BTreeMap<u64, Abbreviation>, Unread> {
    let mut cursor = Cursor {
        bytes: abbrev,
        at: usize::try_from(offset).map_err(|_| Unread::Cut)?,
    };
    let mut table = BTreeMap::new();
    loop {
        let code = cursor.uleb()?;
        if code == 0 {
            return Ok(table);
        }
        let tag = cursor.uleb()?;
        let children = cursor.u8()? != 0;
        let mut attributes = Vec::new();
        loop {
            let name = cursor.uleb()?;
            let form = cursor.uleb()?;
            if name == 0 && form == 0 {
                break;
            }
            let constant = if form == DW_FORM_IMPLICIT_CONST {
                cursor.sleb()?
            } else {
                0
            };
            attributes.push((name, form, constant));
        }
        table.insert(
            code,
            Abbreviation {
                tag,
                children,
                attributes,
            },
        );
    }
}

/// The string `text` of a function or a unit of `unit`.
///
/// # Errors
///
/// [`Unread::Cut`]: a string past its section, or a section it needs not
/// there.
fn string(sections: &Sections<'_>, unit: &Unit<'_>, text: Text<'_>) -> Result<String, Unread> {
    let bytes = match text {
        Text::Inline(bytes) => bytes,
        Text::Str(offset) => terminated(sections.str, offset)?,
        Text::LineStr(offset) => terminated(sections.line_str, offset)?,
        Text::Indexed(index) => {
            let at = index
                .checked_mul(4)
                .and_then(|from| from.checked_add(unit.str_offsets_base))
                .and_then(|at| usize::try_from(at).ok())
                .ok_or(Unread::Cut)?;
            let offsets = sections.str_offsets.ok_or(Unread::Cut)?;
            let offset = u32_at(offsets, at).ok_or(Unread::Cut)?;
            terminated(sections.str, u64::from(offset))?
        }
    };
    Ok(String::from_utf8_lossy(bytes).into_owned())
}

/// The bytes of `section` from `offset` up to their NUL.
///
/// # Errors
///
/// [`Unread::Cut`]: no section, or no NUL before its end.
fn terminated(section: Option<&[u8]>, offset: u64) -> Result<&[u8], Unread> {
    let rest = (section.ok_or(Unread::Cut)?)
        .get(usize::try_from(offset).map_err(|_| Unread::Cut)?..)
        .ok_or(Unread::Cut)?;
    let end = rest.iter().position(|byte| *byte == 0).ok_or(Unread::Cut)?;
    rest.get(..end).ok_or(Unread::Cut)
}

/// The address `named` of a function of `unit`.
///
/// # Errors
///
/// [`Unread::Cut`]: an index past `.debug_addr`, or no such section.
fn address(sections: &Sections<'_>, unit: &Unit<'_>, named: Address) -> Result<u64, Unread> {
    match named {
        Address::Given(address) => Ok(address),
        Address::Indexed(index) => {
            let at = index
                .checked_mul(8)
                .and_then(|from| from.checked_add(unit.addr_base))
                .and_then(|at| usize::try_from(at).ok())
                .ok_or(Unread::Cut)?;
            u64_at(sections.addr.ok_or(Unread::Cut)?, at).ok_or(Unread::Cut)
        }
    }
}

/// The forms of DWARF 5 (section 7.5.6) and of the GNU extensions before
/// it, by their codes.
const DW_FORM_ADDR: u64 = 0x01;
const DW_FORM_BLOCK2: u64 = 0x03;
const DW_FORM_BLOCK4: u64 = 0x04;
const DW_FORM_DATA2: u64 = 0x05;
const DW_FORM_DATA4: u64 = 0x06;
const DW_FORM_DATA8: u64 = 0x07;
const DW_FORM_STRING: u64 = 0x08;
const DW_FORM_BLOCK: u64 = 0x09;
const DW_FORM_BLOCK1: u64 = 0x0a;
const DW_FORM_DATA1: u64 = 0x0b;
const DW_FORM_FLAG: u64 = 0x0c;
const DW_FORM_SDATA: u64 = 0x0d;
const DW_FORM_STRP: u64 = 0x0e;
const DW_FORM_UDATA: u64 = 0x0f;
const DW_FORM_REF_ADDR: u64 = 0x10;
const DW_FORM_REF1: u64 = 0x11;
const DW_FORM_REF2: u64 = 0x12;
const DW_FORM_REF4: u64 = 0x13;
const DW_FORM_REF8: u64 = 0x14;
const DW_FORM_REF_UDATA: u64 = 0x15;
const DW_FORM_INDIRECT: u64 = 0x16;
const DW_FORM_SEC_OFFSET: u64 = 0x17;
const DW_FORM_EXPRLOC: u64 = 0x18;
const DW_FORM_FLAG_PRESENT: u64 = 0x19;
const DW_FORM_STRX: u64 = 0x1a;
const DW_FORM_ADDRX: u64 = 0x1b;
const DW_FORM_REF_SUP4: u64 = 0x1c;
const DW_FORM_STRP_SUP: u64 = 0x1d;
const DW_FORM_DATA16: u64 = 0x1e;
const DW_FORM_LINE_STRP: u64 = 0x1f;
const DW_FORM_REF_SIG8: u64 = 0x20;
const DW_FORM_IMPLICIT_CONST: u64 = 0x21;
const DW_FORM_LOCLISTX: u64 = 0x22;
const DW_FORM_RNGLISTX: u64 = 0x23;
const DW_FORM_REF_SUP8: u64 = 0x24;
const DW_FORM_STRX1: u64 = 0x25;
const DW_FORM_STRX2: u64 = 0x26;
const DW_FORM_STRX3: u64 = 0x27;
const DW_FORM_STRX4: u64 = 0x28;
const DW_FORM_ADDRX1: u64 = 0x29;
const DW_FORM_ADDRX2: u64 = 0x2a;
const DW_FORM_ADDRX3: u64 = 0x2b;
const DW_FORM_ADDRX4: u64 = 0x2c;
const DW_FORM_GNU_ADDR_INDEX: u64 = 0x1f01;
const DW_FORM_GNU_STR_INDEX: u64 = 0x1f02;
const DW_FORM_GNU_REF_ALT: u64 = 0x1f20;
const DW_FORM_GNU_STRP_ALT: u64 = 0x1f21;

/// The most `DW_FORM_indirect` an attribute may name in a row before its
/// form: one is what a producer writes; more is a file made to loop.
const MOST_INDIRECT: usize = 4;

/// A place in a section, read forward, every read bounded by its bytes.
struct Cursor<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    /// The next `count` bytes.
    fn take(&mut self, count: usize) -> Result<&'a [u8], Unread> {
        let end = self.at.checked_add(count).ok_or(Unread::Cut)?;
        let taken = self.bytes.get(self.at..end).ok_or(Unread::Cut)?;
        self.at = end;
        Ok(taken)
    }

    /// The next byte.
    fn u8(&mut self) -> Result<u8, Unread> {
        let taken = self.take(1)?;
        taken.first().copied().ok_or(Unread::Cut)
    }

    /// The next little-endian `u16`.
    fn u16(&mut self) -> Result<u16, Unread> {
        let value = u16_at(self.bytes, self.at).ok_or(Unread::Cut)?;
        self.at += 2;
        Ok(value)
    }

    /// The next little-endian `u32`.
    fn u32(&mut self) -> Result<u32, Unread> {
        let value = u32_at(self.bytes, self.at).ok_or(Unread::Cut)?;
        self.at += 4;
        Ok(value)
    }

    /// The next little-endian `u64`.
    fn u64(&mut self) -> Result<u64, Unread> {
        let value = u64_at(self.bytes, self.at).ok_or(Unread::Cut)?;
        self.at += 8;
        Ok(value)
    }

    /// The next `count` bytes as a little-endian number (`count` at most
    /// 8).
    fn unsigned(&mut self, count: usize) -> Result<u64, Unread> {
        let taken = self.take(count)?;
        Ok(taken
            .iter()
            .rev()
            .fold(0, |value, byte| (value << 8) | u64::from(*byte)))
    }

    /// The next unsigned LEB128 number; bits past 64 are refused.
    fn uleb(&mut self) -> Result<u64, Unread> {
        let mut value = 0u64;
        let mut shift = 0u32;
        loop {
            let byte = self.u8()?;
            let bits = u64::from(byte & 0x7f);
            if shift >= 64 || (shift > 57 && bits >> (64 - shift) != 0) {
                return Err(Unread::Cut);
            }
            value |= bits << shift;
            if byte & 0x80 == 0 {
                return Ok(value);
            }
            shift += 7;
        }
    }

    /// The next signed LEB128 number, its bits past 64 dropped as a
    /// producer that writes no such number never asks.
    fn sleb(&mut self) -> Result<i64, Unread> {
        let mut value = 0i64;
        let mut shift = 0u32;
        loop {
            let byte = self.u8()?;
            if shift < 64 {
                value |= i64::from(byte & 0x7f) << shift;
            }
            shift = shift.saturating_add(7);
            if byte & 0x80 == 0 {
                if shift < 64 && byte & 0x40 != 0 {
                    value |= -1i64 << shift;
                }
                return Ok(value);
            }
        }
    }

    /// The bytes up to the next NUL, which is passed.
    fn terminated(&mut self) -> Result<&'a [u8], Unread> {
        let rest = self.bytes.get(self.at..).ok_or(Unread::Cut)?;
        let end = rest.iter().position(|byte| *byte == 0).ok_or(Unread::Cut)?;
        let taken = self.take(end)?;
        self.at += 1;
        Ok(taken)
    }

    /// The next attribute's value, of `form`, in a unit of `version` that
    /// starts at `unit` of `.debug_info`; `constant` is its
    /// abbreviation's, for `DW_FORM_implicit_const`.
    fn value(
        &mut self,
        form: u64,
        constant: i64,
        version: u16,
        unit: usize,
    ) -> Result<Value<'a>, Unread> {
        let mut form = form;
        for _ in 0..MOST_INDIRECT {
            if form != DW_FORM_INDIRECT {
                return self.direct(form, constant, version, unit);
            }
            form = self.uleb()?;
        }
        Err(Unread::Form(DW_FORM_INDIRECT))
    }

    /// The next attribute's value, of `form`, which is not
    /// `DW_FORM_indirect`.
    fn direct(
        &mut self,
        form: u64,
        constant: i64,
        version: u16,
        unit: usize,
    ) -> Result<Value<'a>, Unread> {
        let unit = unit as u64;
        Ok(match form {
            DW_FORM_ADDR => Value::Address(Address::Given(self.u64()?)),
            DW_FORM_ADDRX | DW_FORM_GNU_ADDR_INDEX => {
                Value::Address(Address::Indexed(self.uleb()?))
            }
            DW_FORM_ADDRX1 => Value::Address(Address::Indexed(self.unsigned(1)?)),
            DW_FORM_ADDRX2 => Value::Address(Address::Indexed(self.unsigned(2)?)),
            DW_FORM_ADDRX3 => Value::Address(Address::Indexed(self.unsigned(3)?)),
            DW_FORM_ADDRX4 => Value::Address(Address::Indexed(self.unsigned(4)?)),
            DW_FORM_STRING => Value::Text(Text::Inline(self.terminated()?)),
            DW_FORM_STRP => Value::Text(Text::Str(u64::from(self.u32()?))),
            DW_FORM_LINE_STRP => Value::Text(Text::LineStr(u64::from(self.u32()?))),
            DW_FORM_STRX | DW_FORM_GNU_STR_INDEX => Value::Text(Text::Indexed(self.uleb()?)),
            DW_FORM_STRX1 => Value::Text(Text::Indexed(self.unsigned(1)?)),
            DW_FORM_STRX2 => Value::Text(Text::Indexed(self.unsigned(2)?)),
            DW_FORM_STRX3 => Value::Text(Text::Indexed(self.unsigned(3)?)),
            DW_FORM_STRX4 => Value::Text(Text::Indexed(self.unsigned(4)?)),
            DW_FORM_REF1 => Value::Reference(unit + self.unsigned(1)?),
            DW_FORM_REF2 => Value::Reference(unit + self.unsigned(2)?),
            DW_FORM_REF4 => Value::Reference(unit + self.unsigned(4)?),
            DW_FORM_REF8 => {
                Value::Reference(unit.checked_add(self.u64()?).ok_or(Unread::Reference)?)
            }
            DW_FORM_REF_UDATA => {
                Value::Reference(unit.checked_add(self.uleb()?).ok_or(Unread::Reference)?)
            }
            // An offset into `.debug_info` itself; of an address's size in
            // DWARF 2, of an offset's since.
            DW_FORM_REF_ADDR if version == 2 => Value::Reference(self.u64()?),
            DW_FORM_REF_ADDR => Value::Reference(u64::from(self.u32()?)),
            DW_FORM_REF_SIG8 | DW_FORM_REF_SUP8 => {
                self.u64()?;
                Value::Foreign
            }
            DW_FORM_REF_SUP4 | DW_FORM_GNU_REF_ALT => {
                self.u32()?;
                Value::Foreign
            }
            DW_FORM_DATA1 | DW_FORM_FLAG => Value::Constant(self.unsigned(1)?),
            DW_FORM_DATA2 => Value::Constant(self.unsigned(2)?),
            DW_FORM_DATA4 | DW_FORM_SEC_OFFSET => Value::Constant(u64::from(self.u32()?)),
            DW_FORM_DATA8 => Value::Constant(self.u64()?),
            DW_FORM_DATA16 => {
                self.take(16)?;
                Value::Other
            }
            DW_FORM_SDATA => Value::Constant(self.sleb()?.cast_unsigned()),
            DW_FORM_UDATA | DW_FORM_LOCLISTX | DW_FORM_RNGLISTX => Value::Constant(self.uleb()?),
            DW_FORM_IMPLICIT_CONST => Value::Constant(constant.cast_unsigned()),
            DW_FORM_FLAG_PRESENT => Value::Constant(1),
            DW_FORM_STRP_SUP | DW_FORM_GNU_STRP_ALT => {
                self.u32()?;
                Value::Other
            }
            DW_FORM_BLOCK1 => {
                let length = self.unsigned(1)?;
                self.skip(length)?
            }
            DW_FORM_BLOCK2 => {
                let length = self.unsigned(2)?;
                self.skip(length)?
            }
            DW_FORM_BLOCK4 => {
                let length = u64::from(self.u32()?);
                self.skip(length)?
            }
            DW_FORM_BLOCK | DW_FORM_EXPRLOC => {
                let length = self.uleb()?;
                self.skip(length)?
            }
            other => return Err(Unread::Form(other)),
        })
    }

    /// Steps over `length` bytes.
    fn skip(&mut self, length: u64) -> Result<Value<'a>, Unread> {
        self.take(usize::try_from(length).map_err(|_| Unread::Cut)?)?;
        Ok(Value::Other)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DW_AT_ABSTRACT_ORIGIN, DW_AT_ADDR_BASE, DW_AT_DWO_NAME, DW_AT_GNU_DWO_NAME,
        DW_AT_LINKAGE_NAME, DW_AT_LOW_PC, DW_AT_MIPS_LINKAGE_NAME, DW_AT_NAME, DW_AT_PRODUCER,
        DW_AT_RANGES, DW_AT_SPECIFICATION, DW_AT_STR_OFFSETS_BASE, DW_FORM_ADDR, DW_FORM_ADDRX,
        DW_FORM_ADDRX1, DW_FORM_ADDRX2, DW_FORM_ADDRX3, DW_FORM_ADDRX4, DW_FORM_BLOCK,
        DW_FORM_BLOCK1, DW_FORM_BLOCK2, DW_FORM_BLOCK4, DW_FORM_DATA1, DW_FORM_DATA2,
        DW_FORM_DATA4, DW_FORM_DATA8, DW_FORM_DATA16, DW_FORM_EXPRLOC, DW_FORM_FLAG,
        DW_FORM_FLAG_PRESENT, DW_FORM_GNU_ADDR_INDEX, DW_FORM_GNU_REF_ALT, DW_FORM_GNU_STR_INDEX,
        DW_FORM_GNU_STRP_ALT, DW_FORM_IMPLICIT_CONST, DW_FORM_INDIRECT, DW_FORM_LINE_STRP,
        DW_FORM_LOCLISTX, DW_FORM_REF_ADDR, DW_FORM_REF_SIG8, DW_FORM_REF_SUP4, DW_FORM_REF_SUP8,
        DW_FORM_REF_UDATA, DW_FORM_REF1, DW_FORM_REF2, DW_FORM_REF4, DW_FORM_REF8,
        DW_FORM_RNGLISTX, DW_FORM_SDATA, DW_FORM_SEC_OFFSET, DW_FORM_STRING, DW_FORM_STRP,
        DW_FORM_STRP_SUP, DW_FORM_STRX, DW_FORM_STRX1, DW_FORM_STRX2, DW_FORM_STRX3, DW_FORM_STRX4,
        DW_FORM_UDATA, DW_TAG_COMPILE_UNIT, DW_TAG_SUBPROGRAM, DW_TAG_UNSPECIFIED_PARAMETERS,
        Described, Sections, Unread, variadic,
    };

    /// A tag of no interest here: a base type.
    const DW_TAG_BASE_TYPE: u64 = 0x24;
    /// An attribute of no interest here: a declaration's line.
    const DW_AT_DECL_LINE: u64 = 0x3b;

    /// Appends `value` as unsigned LEB128.
    fn uleb(out: &mut Vec<u8>, mut value: u64) {
        loop {
            let byte = u8::try_from(value & 0x7f).unwrap_or(0);
            value >>= 7;
            if value == 0 {
                out.push(byte);
                return;
            }
            out.push(byte | 0x80);
        }
    }

    /// Appends `value` as signed LEB128.
    fn sleb(out: &mut Vec<u8>, mut value: i64) {
        loop {
            let byte = u8::try_from(value & 0x7f).unwrap_or(0);
            value >>= 7;
            let done = (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0);
            if done {
                out.push(byte);
                return;
            }
            out.push(byte | 0x80);
        }
    }

    /// One attribute of an abbreviation: its name, form and implicit
    /// constant.
    type Attribute = (u64, u64, i64);

    /// The debugging information a test writes: an abbreviation table, its
    /// units' entries, the strings and the addresses.
    #[derive(Default)]
    struct Written {
        abbrev: Vec<u8>,
        info: Vec<u8>,
        str: Vec<u8>,
        line_str: Vec<u8>,
        str_offsets: Vec<u8>,
        addr: Vec<u8>,
    }

    impl Written {
        /// An abbreviation `code` of `tag`, with children or not, of
        /// `attributes`.
        fn abbreviation(&mut self, code: u64, tag: u64, children: bool, attributes: &[Attribute]) {
            uleb(&mut self.abbrev, code);
            uleb(&mut self.abbrev, tag);
            self.abbrev.push(u8::from(children));
            for (name, form, constant) in attributes {
                uleb(&mut self.abbrev, *name);
                uleb(&mut self.abbrev, *form);
                if *form == DW_FORM_IMPLICIT_CONST {
                    sleb(&mut self.abbrev, *constant);
                }
            }
            self.abbrev.extend([0, 0]);
        }

        /// The end of the abbreviation table.
        fn end_abbreviations(&mut self) {
            self.abbrev.push(0);
        }

        /// A string of `.debug_str`, by its offset.
        fn string(&mut self, text: &str) -> u32 {
            let at = u32::try_from(self.str.len()).unwrap_or(0);
            self.str.extend(text.as_bytes());
            self.str.push(0);
            at
        }

        /// A string of `.debug_str`, by its index in `.debug_str_offsets`,
        /// whose base is 8.
        fn indexed(&mut self, text: &str) -> u8 {
            if self.str_offsets.is_empty() {
                self.str_offsets.extend([0; 8]);
            }
            let at = self.string(text);
            self.str_offsets.extend(at.to_le_bytes());
            u8::try_from((self.str_offsets.len() - 8) / 4 - 1).unwrap_or(0)
        }

        /// An address of `.debug_addr`, by its index, whose base is 8.
        fn address(&mut self, address: u64) -> u8 {
            if self.addr.is_empty() {
                self.addr.extend([0; 8]);
            }
            self.addr.extend(address.to_le_bytes());
            u8::try_from((self.addr.len() - 8) / 8 - 1).unwrap_or(0)
        }

        /// A unit of DWARF 5 of `kind`, of `entries`, its abbreviations at
        /// offset 0; returns its offset in `.debug_info`.
        fn unit(&mut self, kind: u8, entries: &[u8]) -> usize {
            let start = self.info.len();
            let length = u32::try_from(2 + 1 + 1 + 4 + entries.len()).unwrap_or(0);
            self.info.extend(length.to_le_bytes());
            self.info.extend(5u16.to_le_bytes());
            self.info.extend([kind, 8]);
            self.info.extend(0u32.to_le_bytes());
            self.info.extend(entries);
            start
        }

        /// The sections it wrote.
        fn sections(&self) -> Sections<'_> {
            Sections {
                info: Some(&self.info),
                abbrev: Some(&self.abbrev),
                str: Some(&self.str),
                line_str: Some(&self.line_str),
                str_offsets: Some(&self.str_offsets),
                addr: Some(&self.addr),
            }
        }
    }

    /// The abbreviations of a unit as Clang 23 writes one, numbered: 1 its
    /// unit, 2 a function with code, 3 a `...`, 4 a declaration, 5 a
    /// member's definition, 6 a copy of an inline function, 7 a base type.
    fn clang_abbreviations(written: &mut Written) {
        written.abbreviation(
            1,
            DW_TAG_COMPILE_UNIT,
            true,
            &[
                (DW_AT_PRODUCER, DW_FORM_STRX1, 0),
                (DW_AT_STR_OFFSETS_BASE, DW_FORM_SEC_OFFSET, 0),
                (DW_AT_ADDR_BASE, DW_FORM_SEC_OFFSET, 0),
            ],
        );
        written.abbreviation(
            2,
            DW_TAG_SUBPROGRAM,
            true,
            &[
                (DW_AT_LOW_PC, DW_FORM_ADDRX, 0),
                (DW_AT_NAME, DW_FORM_STRX1, 0),
            ],
        );
        written.abbreviation(3, DW_TAG_UNSPECIFIED_PARAMETERS, false, &[]);
        written.abbreviation(
            4,
            DW_TAG_SUBPROGRAM,
            true,
            &[
                (DW_AT_LINKAGE_NAME, DW_FORM_STRX1, 0),
                (DW_AT_NAME, DW_FORM_STRX1, 0),
            ],
        );
        written.abbreviation(
            5,
            DW_TAG_SUBPROGRAM,
            false,
            &[
                (DW_AT_LOW_PC, DW_FORM_ADDRX, 0),
                (DW_AT_SPECIFICATION, DW_FORM_REF4, 0),
            ],
        );
        written.abbreviation(
            6,
            DW_TAG_SUBPROGRAM,
            false,
            &[
                (DW_AT_LOW_PC, DW_FORM_ADDR, 0),
                (DW_AT_ABSTRACT_ORIGIN, DW_FORM_REF_ADDR, 0),
            ],
        );
        written.abbreviation(
            7,
            DW_TAG_BASE_TYPE,
            false,
            &[(DW_AT_NAME, DW_FORM_STRING, 0)],
        );
        written.end_abbreviations();
    }

    /// The unit's own entry, naming `producer`, its bases 8.
    fn unit_entry(written: &mut Written, producer: &str) -> Vec<u8> {
        let mut entries = vec![1, written.indexed(producer)];
        entries.extend(8u32.to_le_bytes());
        entries.extend(8u32.to_le_bytes());
        entries
    }

    const CLANG: &str = "clang version 23.1.8 (https://github.com/llvm/llvm-project 8bd1f7f)";

    /// Verifies: REQ-BUILD-795. Technique: partition. Oracle: specification.
    ///
    /// A function with a `...` among its children is variadic; one
    /// without, and an entry of another tag, says nothing of one.
    #[test]
    fn a_function_with_a_child_for_its_dots_is_variadic_and_one_without_is_not() {
        let mut written = Written::default();
        clang_abbreviations(&mut written);
        let mut entries = unit_entry(&mut written, CLANG);
        // first(int, ...): code at 0x1130, a `...`.
        entries.extend([2, written.address(0x1130), written.indexed("first")]);
        entries.extend([3, 0]);
        // second(void): code, no `...`.
        entries.extend([2, written.address(0x1200), written.indexed("second")]);
        entries.push(0);
        // A base type between them, which says nothing of functions.
        entries.push(7);
        entries.extend(b"double\0");
        entries.push(0);
        written.unit(1, &entries);
        assert_eq!(
            variadic(&written.sections()),
            Ok(vec![Described {
                name: "first".to_owned(),
                entry: 0x1130,
                producer: CLANG.to_owned(),
            }])
        );
    }

    /// Verifies: REQ-BUILD-795. Technique: partition; breaker. Oracle:
    /// specification.
    ///
    /// A variadic function whose code is given by ranges and no entry, as
    /// Clang writes one under `-fbasic-block-sections`, is refused where
    /// LLVM compiled it -- where its code begins, they do not say -- and
    /// passed by where GCC did, as GCC writes a function split into its hot
    /// and cold parts; one given by ranges without a `...` is no variadic
    /// function (the review of clangvariadic, finding 4).
    #[test]
    fn a_variadic_function_given_by_ranges_alone_is_refused_where_llvm_compiled_it() {
        let ranged = |producer: &str, dots: bool| {
            let mut written = Written::default();
            written.abbreviation(
                1,
                DW_TAG_COMPILE_UNIT,
                true,
                &[
                    (DW_AT_PRODUCER, DW_FORM_STRX1, 0),
                    (DW_AT_STR_OFFSETS_BASE, DW_FORM_SEC_OFFSET, 0),
                ],
            );
            written.abbreviation(
                2,
                DW_TAG_SUBPROGRAM,
                true,
                &[
                    (DW_AT_RANGES, DW_FORM_RNGLISTX, 0),
                    (DW_AT_NAME, DW_FORM_STRX1, 0),
                ],
            );
            written.abbreviation(3, DW_TAG_UNSPECIFIED_PARAMETERS, false, &[]);
            written.end_abbreviations();
            let mut entries = vec![1, written.indexed(producer)];
            entries.extend(8u32.to_le_bytes());
            entries.extend([2, 0, written.indexed("first")]);
            if dots {
                entries.push(3);
            }
            entries.extend([0, 0]);
            written.unit(1, &entries);
            variadic(&written.sections())
        };
        assert_eq!(ranged(CLANG, true), Err(Unread::Ranged));
        assert_eq!(ranged("GNU C17 14.2.0 -O2", true), Ok(Vec::new()));
        assert_eq!(ranged(CLANG, false), Ok(Vec::new()));
    }

    /// Verifies: REQ-BUILD-795. Technique: partition. Oracle: specification.
    ///
    /// A member's definition is variadic by its declaration's `...`, and a
    /// copy of it by its origin, each named as its declaration links it.
    #[test]
    fn a_member_defined_apart_is_variadic_by_its_declaration_and_named_by_its_linkage() {
        let mut written = Written::default();
        clang_abbreviations(&mut written);
        let mut entries = unit_entry(&mut written, CLANG);
        // The declaration S::first(int, ...), its children a `...`; the
        // unit's header is 12 bytes, the declaration after the unit's own
        // entry.
        let declaration = 12 + entries.len();
        entries.extend([
            4,
            written.indexed("_ZN1S5firstEiz"),
            written.indexed("first"),
            3,
            0,
        ]);
        let definition = 12 + entries.len();
        entries.extend([5, written.address(0x2000)]);
        entries.extend(u32::try_from(declaration).unwrap_or(0).to_le_bytes());
        // A copy of it, its origin the definition, by an offset into the
        // section; a declaration with no code is no function to hold.
        entries.push(6);
        entries.extend(0x3000u64.to_le_bytes());
        entries.extend(u32::try_from(definition).unwrap_or(0).to_le_bytes());
        entries.push(0);
        written.unit(1, &entries);
        let described = variadic(&written.sections()).map(|all| {
            all.into_iter()
                .map(|each| (each.name, each.entry))
                .collect::<Vec<_>>()
        });
        assert_eq!(
            described,
            Ok(vec![
                ("_ZN1S5firstEiz".to_owned(), 0x2000),
                ("_ZN1S5firstEiz".to_owned(), 0x3000),
            ])
        );
    }

    /// Verifies: REQ-BUILD-795. Technique: partition. Oracle: specification.
    ///
    /// A unit of DWARF 4, as GCC writes one, names by offsets into its
    /// string sections, and by GNU's linkage name; a function of no name
    /// is described all the same.
    #[test]
    fn a_unit_of_dwarf_4_names_by_offsets_and_the_gnu_linkage_name() {
        let mut written = Written::default();
        written.abbreviation(
            1,
            DW_TAG_COMPILE_UNIT,
            true,
            &[(DW_AT_PRODUCER, DW_FORM_STRP, 0)],
        );
        written.abbreviation(
            2,
            DW_TAG_SUBPROGRAM,
            true,
            &[
                (DW_AT_MIPS_LINKAGE_NAME, DW_FORM_LINE_STRP, 0),
                (DW_AT_LOW_PC, DW_FORM_ADDR, 0),
            ],
        );
        written.abbreviation(3, DW_TAG_UNSPECIFIED_PARAMETERS, false, &[]);
        // A function with no name at all.
        written.abbreviation(
            4,
            DW_TAG_SUBPROGRAM,
            true,
            &[(DW_AT_LOW_PC, DW_FORM_ADDR, 0)],
        );
        written.end_abbreviations();
        let producer = written.string("GNU C17 14.2.0 -O2");
        written.line_str.extend(b"vprinted\0");
        let mut entries = vec![1];
        entries.extend(producer.to_le_bytes());
        entries.push(2);
        entries.extend(0u32.to_le_bytes());
        entries.extend(0x4000u64.to_le_bytes());
        entries.extend([3, 0]);
        entries.push(4);
        entries.extend(0x5000u64.to_le_bytes());
        entries.extend([3, 0, 0]);
        let mut info = Vec::new();
        info.extend(
            u32::try_from(2 + 4 + 1 + entries.len())
                .unwrap_or(0)
                .to_le_bytes(),
        );
        info.extend(4u16.to_le_bytes());
        info.extend(0u32.to_le_bytes());
        info.push(8);
        info.extend(entries);
        written.info = info;
        let described = variadic(&written.sections());
        assert_eq!(
            described,
            Ok(vec![
                Described {
                    name: "vprinted".to_owned(),
                    entry: 0x4000,
                    producer: "GNU C17 14.2.0 -O2".to_owned(),
                },
                Described {
                    name: String::new(),
                    entry: 0x5000,
                    producer: "GNU C17 14.2.0 -O2".to_owned(),
                },
            ])
        );
    }

    /// Verifies: REQ-BUILD-795. Technique: partition. Oracle: specification.
    ///
    /// A type unit describes no function, and neither does a file without
    /// debugging information.
    #[test]
    fn a_type_unit_is_passed_by_and_no_information_describes_nothing() {
        let mut written = Written::default();
        clang_abbreviations(&mut written);
        // A type unit's header has a signature and an offset after it,
        // which its length covers: nothing of it is read.
        written.unit(2, &[0xff; 12]);
        assert_eq!(variadic(&written.sections()), Ok(Vec::new()));
        assert_eq!(variadic(&Sections::default()), Ok(Vec::new()));
    }

    /// Verifies: REQ-BUILD-795. Technique: boundary, partition. Oracle:
    /// specification.
    ///
    /// A unit cut short, of the 64-bit format, of a version, a size of
    /// address or a unit type this does not read, split, or of an
    /// abbreviation its table has not, is refused for that reason.
    #[test]
    fn a_unit_this_cannot_read_whole_is_refused_by_why() {
        let mut written = Written::default();
        clang_abbreviations(&mut written);
        let with_info = |info: Vec<u8>| {
            let copy = Written {
                abbrev: written.abbrev.clone(),
                info,
                ..Written::default()
            };
            variadic(&copy.sections())
        };
        let header = |version: u16, kind: u8, size: u8| {
            let mut info = 8u32.to_le_bytes().to_vec();
            info.extend(version.to_le_bytes());
            info.extend([kind, size]);
            info.extend(0u32.to_le_bytes());
            info
        };
        assert_eq!(
            with_info(0xffff_ffffu32.to_le_bytes().to_vec()),
            Err(Unread::Wide)
        );
        assert_eq!(with_info(vec![1, 2]), Err(Unread::Cut));
        assert_eq!(with_info(100u32.to_le_bytes().to_vec()), Err(Unread::Cut));
        assert_eq!(with_info(header(6, 1, 8)), Err(Unread::Version(6)));
        assert_eq!(with_info(header(5, 1, 4)), Err(Unread::AddressSize(4)));
        assert_eq!(with_info(header(5, 4, 8)), Err(Unread::Split));
        assert_eq!(with_info(header(5, 5, 8)), Err(Unread::Split));
        assert_eq!(with_info(header(5, 9, 8)), Err(Unread::UnitType(9)));
        // An entry of an abbreviation the table does not hold.
        let mut unknown = header(5, 1, 8);
        unknown.push(42);
        unknown[0] = 9;
        assert_eq!(with_info(unknown), Err(Unread::Abbreviation));
        // No abbreviation table at all.
        let bare = header(5, 1, 8);
        let sections = Sections {
            info: Some(&bare),
            ..Sections::default()
        };
        assert_eq!(variadic(&sections), Err(Unread::Cut));
        // An abbreviation table that runs out.
        let cut = Sections {
            info: Some(&bare),
            abbrev: Some(&[1, 0x2e]),
            ..Sections::default()
        };
        assert_eq!(variadic(&cut), Err(Unread::Cut));
    }

    /// The sections of one unit whose function, `first` with a `...`,
    /// carries one more attribute of `form`, `value` its bytes.
    fn with_form(form: u64, constant: i64, value: &[u8]) -> Result<Vec<Described>, Unread> {
        let mut written = Written::default();
        clang_abbreviations(&mut written);
        written.abbrev.pop();
        written.abbreviation(
            8,
            DW_TAG_SUBPROGRAM,
            true,
            &[
                (DW_AT_DECL_LINE, form, constant),
                (DW_AT_LOW_PC, DW_FORM_ADDRX, 0),
                (DW_AT_NAME, DW_FORM_STRX1, 0),
            ],
        );
        written.end_abbreviations();
        let mut entries = unit_entry(&mut written, CLANG);
        entries.push(8);
        entries.extend(value);
        entries.extend([written.address(0x1000), written.indexed("first"), 3, 0, 0]);
        written.unit(1, &entries);
        variadic(&written.sections())
    }

    /// Verifies: REQ-BUILD-795. Technique: exhaustive. Oracle: specification.
    ///
    /// Every form of DWARF 5 and of GNU's is read over by its size, the
    /// function after it read right; an unknown form is refused.
    #[test]
    fn every_form_of_dwarf_5_and_of_gnu_s_is_read_over_by_its_size() {
        let mut block = vec![3, 0xaa, 0xbb, 0xcc];
        let mut leb = Vec::new();
        uleb(&mut leb, 300);
        let mut indirect = Vec::new();
        uleb(&mut indirect, DW_FORM_DATA2);
        indirect.extend([1, 2]);
        let mut negative = Vec::new();
        sleb(&mut negative, -129);
        let forms: Vec<(u64, Vec<u8>)> = vec![
            (DW_FORM_ADDR, vec![0; 8]),
            (DW_FORM_ADDRX, leb.clone()),
            (DW_FORM_GNU_ADDR_INDEX, leb.clone()),
            (DW_FORM_ADDRX1, vec![0]),
            (DW_FORM_ADDRX2, vec![0; 2]),
            (DW_FORM_ADDRX3, vec![0; 3]),
            (DW_FORM_ADDRX4, vec![0; 4]),
            (DW_FORM_STRING, b"x\0".to_vec()),
            (DW_FORM_STRP, vec![0; 4]),
            (DW_FORM_LINE_STRP, vec![0; 4]),
            (DW_FORM_STRX, leb.clone()),
            (DW_FORM_GNU_STR_INDEX, leb.clone()),
            (DW_FORM_STRX1, vec![0]),
            (DW_FORM_STRX2, vec![0; 2]),
            (DW_FORM_STRX3, vec![0; 3]),
            (DW_FORM_STRX4, vec![0; 4]),
            (DW_FORM_REF1, vec![0]),
            (DW_FORM_REF2, vec![0; 2]),
            (DW_FORM_REF4, vec![0; 4]),
            (DW_FORM_REF8, vec![0; 8]),
            (DW_FORM_REF_UDATA, leb.clone()),
            (DW_FORM_REF_ADDR, vec![0; 4]),
            (DW_FORM_REF_SIG8, vec![0; 8]),
            (DW_FORM_REF_SUP8, vec![0; 8]),
            (DW_FORM_REF_SUP4, vec![0; 4]),
            (DW_FORM_GNU_REF_ALT, vec![0; 4]),
            (DW_FORM_DATA1, vec![0]),
            (DW_FORM_FLAG, vec![1]),
            (DW_FORM_DATA2, vec![0; 2]),
            (DW_FORM_DATA4, vec![0; 4]),
            (DW_FORM_SEC_OFFSET, vec![0; 4]),
            (DW_FORM_DATA8, vec![0; 8]),
            (DW_FORM_DATA16, vec![0; 16]),
            (DW_FORM_SDATA, negative),
            (DW_FORM_UDATA, leb.clone()),
            (DW_FORM_LOCLISTX, leb.clone()),
            (DW_FORM_RNGLISTX, leb.clone()),
            (DW_FORM_IMPLICIT_CONST, Vec::new()),
            (DW_FORM_FLAG_PRESENT, Vec::new()),
            (DW_FORM_STRP_SUP, vec![0; 4]),
            (DW_FORM_GNU_STRP_ALT, vec![0; 4]),
            (DW_FORM_BLOCK1, block.clone()),
            (DW_FORM_BLOCK2, [vec![3, 0], vec![0; 3]].concat()),
            (DW_FORM_BLOCK4, [vec![3, 0, 0, 0], vec![0; 3]].concat()),
            (DW_FORM_BLOCK, block.clone()),
            (DW_FORM_EXPRLOC, block.clone()),
            (DW_FORM_INDIRECT, indirect),
        ];
        for (form, value) in forms {
            let found = with_form(form, -7, &value);
            assert_eq!(
                found.map(|all| all.into_iter().map(|each| each.entry).collect::<Vec<_>>()),
                Ok(vec![0x1000]),
                "the form {form:#x}"
            );
        }
        // An unknown form, and a block past its section.
        assert_eq!(with_form(0x99, 0, &[]), Err(Unread::Form(0x99)));
        block[0] = 200;
        assert_eq!(with_form(DW_FORM_BLOCK1, 0, &block), Err(Unread::Cut));
    }

    /// Verifies: REQ-BUILD-795. Technique: boundary. Oracle: specification.
    ///
    /// More `DW_FORM_indirect` in a row than a producer writes is refused.
    #[test]
    fn indirection_past_what_a_producer_writes_is_refused() {
        let mut value = Vec::new();
        for _ in 0..super::MOST_INDIRECT {
            uleb(&mut value, DW_FORM_INDIRECT);
        }
        value.push(0);
        assert_eq!(
            with_form(DW_FORM_INDIRECT, 0, &value),
            Err(Unread::Form(DW_FORM_INDIRECT))
        );
    }

    /// Verifies: REQ-BUILD-795. Technique: boundary. Oracle: specification.
    ///
    /// An unsigned LEB128 number past 64 bits is refused, the widest that
    /// fits read; a signed one's bits past 64 are dropped.
    #[test]
    fn a_number_past_sixty_four_bits_is_refused_and_a_negative_one_extended() {
        // An unsigned LEB128 of ten bytes whose last holds more than 64
        // bits, as the value of a constant.
        let mut wide = vec![0xff; 9];
        wide.push(0x7f);
        assert_eq!(with_form(DW_FORM_UDATA, 0, &wide), Err(Unread::Cut));
        // The widest that fits.
        let mut fits = vec![0xff; 9];
        fits.push(0x01);
        assert!(with_form(DW_FORM_UDATA, 0, &fits).is_ok());
        // Eleven bytes, the shift past 64.
        let mut long = vec![0x80; 10];
        long.push(0);
        assert_eq!(with_form(DW_FORM_UDATA, 0, &long), Err(Unread::Cut));
        // A signed one of eleven bytes: its bits past 64 dropped.
        assert!(with_form(DW_FORM_SDATA, 0, &long).is_ok());
    }

    /// Verifies: REQ-BUILD-795. Technique: partition. Oracle: specification.
    ///
    /// A definition whose declaration is no function, and copies each the
    /// other's origin, are refused.
    #[test]
    fn a_declaration_named_by_no_function_or_in_a_circle_is_refused() {
        let mut written = Written::default();
        clang_abbreviations(&mut written);
        let mut entries = unit_entry(&mut written, CLANG);
        // A definition whose declaration is nowhere.
        entries.extend([5, written.address(0x2000)]);
        entries.extend(0x7777u32.to_le_bytes());
        entries.push(0);
        written.unit(1, &entries);
        assert_eq!(variadic(&written.sections()), Err(Unread::Reference));

        // Two copies, each the other's origin.
        let mut written = Written::default();
        clang_abbreviations(&mut written);
        let mut entries = unit_entry(&mut written, CLANG);
        let first = 12 + entries.len();
        let second = first + 1 + 8 + 4;
        for (address, origin) in [(0x10u64, second), (0x20, first)] {
            entries.push(6);
            entries.extend(address.to_le_bytes());
            entries.extend(u32::try_from(origin).unwrap_or(0).to_le_bytes());
        }
        entries.push(0);
        written.unit(1, &entries);
        assert_eq!(variadic(&written.sections()), Err(Unread::Circle));
    }

    /// Verifies: REQ-BUILD-795. Technique: partition. Oracle: specification.
    ///
    /// A definition whose declaration is in a type unit or another file is
    /// refused: its `...` cannot be read.
    #[test]
    fn a_declaration_named_from_another_file_is_refused() {
        let mut written = Written::default();
        written.abbreviation(1, DW_TAG_COMPILE_UNIT, true, &[]);
        written.abbreviation(
            2,
            DW_TAG_SUBPROGRAM,
            false,
            &[
                (DW_AT_LOW_PC, DW_FORM_ADDR, 0),
                (DW_AT_SPECIFICATION, DW_FORM_REF_SIG8, 0),
            ],
        );
        written.end_abbreviations();
        let mut entries = vec![1, 2];
        entries.extend(0x10u64.to_le_bytes());
        entries.extend([0; 8]);
        entries.push(0);
        written.unit(1, &entries);
        assert_eq!(variadic(&written.sections()), Err(Unread::Reference));
    }

    /// Verifies: REQ-BUILD-795. Technique: boundary. Oracle: specification.
    ///
    /// A name, a producer or an address past its section, or in a section
    /// that is not there, is refused.
    #[test]
    fn a_name_or_an_address_past_its_section_is_refused() {
        let mut written = Written::default();
        clang_abbreviations(&mut written);
        let mut entries = unit_entry(&mut written, CLANG);
        // An address index past `.debug_addr`.
        entries.extend([2, 9, written.indexed("first"), 3, 0, 0]);
        written.unit(1, &entries);
        assert_eq!(variadic(&written.sections()), Err(Unread::Cut));
        // A name index past `.debug_str_offsets`.
        let mut written = Written::default();
        clang_abbreviations(&mut written);
        let mut entries = unit_entry(&mut written, CLANG);
        entries.extend([2, written.address(0x10), 9, 3, 0, 0]);
        written.unit(1, &entries);
        assert_eq!(variadic(&written.sections()), Err(Unread::Cut));
        // No `.debug_addr`, no `.debug_str_offsets`.
        let mut written = Written::default();
        clang_abbreviations(&mut written);
        let mut entries = unit_entry(&mut written, CLANG);
        entries.extend([2, written.address(0x10), written.indexed("first"), 3, 0, 0]);
        written.unit(1, &entries);
        let mut sections = written.sections();
        sections.addr = None;
        assert_eq!(variadic(&sections), Err(Unread::Cut));
        sections.str_offsets = None;
        assert_eq!(variadic(&sections), Err(Unread::Cut));
        // A name whose string has no end.
        written.str.pop();
        assert_eq!(variadic(&written.sections()), Err(Unread::Cut));
        // A producer index past `.debug_str_offsets`.
        let mut written = Written::default();
        clang_abbreviations(&mut written);
        let mut entries = unit_entry(&mut written, CLANG);
        entries[1] = 9;
        entries.extend([2, written.address(0x10), written.indexed("first"), 3, 0, 0]);
        written.unit(1, &entries);
        assert_eq!(variadic(&written.sections()), Err(Unread::Cut));
    }

    /// Verifies: REQ-BUILD-795. Technique: partition. Oracle: specification.
    ///
    /// Each reason is said as a sentence about the file.
    #[test]
    fn every_reason_is_said_as_a_sentence_about_the_file() {
        for (reason, said) in [
            (Unread::Cut, "its debugging information stops in the middle"),
            (
                Unread::Version(6),
                "its debugging information is of DWARF's version 6, not 2 to 5",
            ),
            (
                Unread::Form(0x99),
                "its debugging information holds an attribute of the unknown form 0x99",
            ),
        ] {
            assert_eq!(reason.to_string(), said);
        }
    }

    /// Verifies: REQ-BUILD-795. Technique: partition. Oracle: specification.
    ///
    /// A copy whose origin is the declaration itself is variadic by it.
    #[test]
    fn a_member_s_abstract_origin_and_its_specification_both_lead_to_its_dots() {
        let mut written = Written::default();
        clang_abbreviations(&mut written);
        let mut entries = unit_entry(&mut written, CLANG);
        let declaration = 12 + entries.len();
        entries.extend([4, written.indexed("_Z1fiz"), written.indexed("f"), 3, 0]);
        // A copy whose origin is the declaration itself.
        entries.push(6);
        entries.extend(0x4000u64.to_le_bytes());
        entries.extend(u32::try_from(declaration).unwrap_or(0).to_le_bytes());
        entries.push(0);
        written.unit(1, &entries);
        assert_eq!(variadic(&written.sections()).map(|all| all.len()), Ok(1));
    }

    /// Verifies: REQ-BUILD-795. Technique: partition. Oracle: specification.
    ///
    /// A unit that names the `.dwo` file its entries are in -- DWARF 5's
    /// attribute, or GNU's before it, in a unit of DWARF 4 -- is refused as
    /// split.
    #[test]
    fn a_unit_that_names_its_split_file_is_refused() {
        for (name, form) in [
            (DW_AT_DWO_NAME, DW_FORM_STRX1),
            (DW_AT_GNU_DWO_NAME, DW_FORM_STRP),
        ] {
            let mut written = Written::default();
            written.abbreviation(1, DW_TAG_COMPILE_UNIT, true, &[(name, form, 0)]);
            written.end_abbreviations();
            let index = written.indexed("unit.dwo");
            let entries = if form == DW_FORM_STRX1 {
                vec![1, index, 0]
            } else {
                vec![1, 0, 0, 0, 0, 0]
            };
            written.unit(1, &entries);
            assert_eq!(variadic(&written.sections()), Err(Unread::Split));
        }
    }

    /// Verifies: REQ-BUILD-795. Technique: partition. Oracle: specification.
    ///
    /// Two units read by one table of abbreviations each describe their
    /// own functions; an attribute of a unit this has no use for is
    /// passed by.
    #[test]
    fn units_sharing_a_table_are_each_read_and_other_attributes_passed_by() {
        let mut written = Written::default();
        clang_abbreviations(&mut written);
        written.abbrev.pop();
        written.abbreviation(
            8,
            DW_TAG_COMPILE_UNIT,
            true,
            &[
                (DW_AT_NAME, DW_FORM_STRING, 0),
                (DW_AT_PRODUCER, DW_FORM_STRX1, 0),
            ],
        );
        written.end_abbreviations();
        for (name, address) in [("first", 0x1000), ("second", 0x2000)] {
            let mut entries = vec![8];
            entries.extend(b"unit.c\0");
            entries.push(written.indexed(CLANG));
            entries.extend([2, written.address(address), written.indexed(name), 3, 0, 0]);
            written.unit(1, &entries);
        }
        assert_eq!(
            variadic(&written.sections()).map(|all| {
                all.into_iter()
                    .map(|each| (each.name, each.entry))
                    .collect::<Vec<_>>()
            }),
            Ok(vec![
                ("first".to_owned(), 0x1000),
                ("second".to_owned(), 0x2000)
            ])
        );
    }

    /// Verifies: REQ-BUILD-795. Technique: boundary. Oracle: specification.
    ///
    /// In a unit of DWARF 2 a reference into the section is of an
    /// address's size, eight bytes; a copy is variadic by the origin it
    /// names so.
    #[test]
    fn a_unit_of_dwarf_2_refers_by_an_address_s_size() {
        let mut written = Written::default();
        written.abbreviation(1, DW_TAG_COMPILE_UNIT, true, &[]);
        written.abbreviation(
            2,
            DW_TAG_SUBPROGRAM,
            true,
            &[(DW_AT_NAME, DW_FORM_STRING, 0)],
        );
        written.abbreviation(3, DW_TAG_UNSPECIFIED_PARAMETERS, false, &[]);
        written.abbreviation(
            4,
            DW_TAG_SUBPROGRAM,
            false,
            &[
                (DW_AT_LOW_PC, DW_FORM_ADDR, 0),
                (DW_AT_ABSTRACT_ORIGIN, DW_FORM_REF_ADDR, 0),
            ],
        );
        written.end_abbreviations();
        // The header of DWARF 2: 11 bytes; the unit's entry, then the
        // abstract instance at 12.
        let mut entries = vec![1, 2];
        entries.extend(b"old\0");
        entries.extend([3, 0, 4]);
        entries.extend(0x6000u64.to_le_bytes());
        entries.extend(12u64.to_le_bytes());
        entries.push(0);
        written.info.extend(
            u32::try_from(2 + 4 + 1 + entries.len())
                .unwrap_or(0)
                .to_le_bytes(),
        );
        written.info.extend(2u16.to_le_bytes());
        written.info.extend(0u32.to_le_bytes());
        written.info.push(8);
        written.info.extend(entries);
        assert_eq!(
            variadic(&written.sections()).map(|all| {
                all.into_iter()
                    .map(|each| (each.name, each.entry))
                    .collect::<Vec<_>>()
            }),
            Ok(vec![("old".to_owned(), 0x6000)])
        );
    }
}
