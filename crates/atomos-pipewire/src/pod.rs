// SPDX-License-Identifier: Apache-2.0

//! SPA's POD, the "plain old data" every PipeWire message is made of
//! (`spa/pod/pod.h`): a value of one of SPA's nineteen types, read and
//! written as SPA lays it out.
//!
//! **The layout.** A POD is a header of two 32-bit words in the machine's
//! own order -- the size of its body, then its type -- and its body,
//! padded with zeros to the next eight bytes. A container's body holds
//! PODs, each padded so; an array's or a choice's body holds one header
//! for its elements, and the elements packed one after another, each the
//! size that header says.
//!
//! **Checked in full before use.** [`read`] hands back a value only when
//! every byte of the input is accounted for: each size within the bytes
//! there are, a fixed type of exactly its size, a string ended by its one
//! zero, an array's elements of a type SPA packs and filling it exactly, a
//! choice of a kind SPA defines, no container nested deeper than
//! [`MOST_DEPTH`], and nothing after the POD's padding. What breaks any of
//! these is refused with what broke, never a panic, and nothing is
//! allocated for a count that the input does not hold the bytes of. The
//! padding is not read, as SPA's own reader does not read it; it is
//! written as zeros, as SPA's builder writes it.
//!
//! **A string is bytes.** SPA's strings are C's: bytes up to a zero, in
//! no encoding of their own. A client of the daemon may set a property
//! that is not UTF-8, and the daemon hands it on to every other client as
//! it came; a reader that refused it would let any client end every
//! other's connection. So a string is [`Text`] -- bytes that hold no zero
//! -- and its UTF-8 is asked for where it matters ([`Text::to_str`]).

use std::fmt;
use std::str::FromStr;

/// The deepest a POD nests: a container -- a struct, an object, a
/// sequence -- inside another at most this many times. What PipeWire's
/// daemon writes itself nests four deep at the most (a link's format: the
/// message's struct, the format's object, a property's array); a POD a
/// client chose and the daemon hands on -- a property it added to a
/// format -- may nest deeper, and the connection passes the event that
/// carries it over (`connection::Error`, `protocol::Event::Unreadable`).
/// The bound keeps a reader's recursion, which an input of 16 MiB could
/// otherwise take two million levels deep, to a few kilobytes of stack.
pub const MOST_DEPTH: usize = 32;

/// The longest a POD is written: what the 24 bits of a message's size
/// hold (`connection.c`), the most any message carries.
pub const MOST_LENGTH: usize = 0x00FF_FFFF;

/// A POD's header: its body's size and its type, a 32-bit word each.
const HEADER: usize = 8;

atomos_error::error! {
    /// Why bytes are not a POD, or a value cannot be written as one.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// The input ends before what its sizes say is there.
        #[error("the POD needs {need} bytes where {have} are left")]
        Truncated {
            /// The bytes the layout needs from where it was read.
            need: usize,
            /// The bytes there were.
            have: usize,
        },
        /// Bytes follow the POD and its padding.
        #[error("{count} bytes follow the POD")]
        Trailing {
            /// How many.
            count: usize,
        },
        /// A type SPA does not lay out as a POD.
        #[error("type {0} is no type of SPA's PODs")]
        UnknownType(u32),
        /// A type of a fixed size, of another size.
        #[error("{kind} is {size} bytes long where SPA lays it out in {expected}")]
        Size {
            /// The type, its word.
            kind: &'static str,
            /// Its size.
            size: u32,
            /// The size SPA gives it.
            expected: u32,
        },
        /// A string whose last byte is not its terminating zero.
        #[error("a string does not end with its terminating zero")]
        Unterminated,
        /// A string, or a text made into one, holding a zero before its end.
        #[error("a string holds a zero before its end")]
        InteriorZero,
        /// An array or a choice whose elements are of a type SPA does not pack
        /// in one: anything but a fixed-size value.
        #[error("an array or a choice holds elements of type {0}, which SPA does not pack")]
        Element(u32),
        /// An array's or a choice's elements do not fill its body exactly.
        #[error("elements of {size} bytes do not fill an array of {length} bytes")]
        Ragged {
            /// The size of one element.
            size: u32,
            /// The bytes of the elements.
            length: usize,
        },
        /// A choice of a kind SPA does not define (`enum spa_choice_type`).
        #[error("a choice of kind {0}, which SPA does not define")]
        UnknownChoice(u32),
        /// A container nested deeper than [`MOST_DEPTH`].
        #[error("the POD nests deeper than {MOST_DEPTH} containers")]
        TooDeep,
        /// A value longer, written, than [`MOST_LENGTH`].
        #[error("the POD is {0} bytes long, more than the {MOST_LENGTH} a message holds")]
        TooLong(usize),
    }
}

/// SPA's types of POD (`enum spa_type`), each its number on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// `SPA_TYPE_None`: no value.
    None,
    /// `SPA_TYPE_Bool`.
    Bool,
    /// `SPA_TYPE_Id`: a 32-bit identifier of a table SPA defines.
    Id,
    /// `SPA_TYPE_Int`: 32 bits, signed.
    Int,
    /// `SPA_TYPE_Long`: 64 bits, signed.
    Long,
    /// `SPA_TYPE_Float`: IEEE 754 single precision.
    Float,
    /// `SPA_TYPE_Double`: IEEE 754 double precision.
    Double,
    /// `SPA_TYPE_String`: bytes and their terminating zero.
    String,
    /// `SPA_TYPE_Bytes`.
    Bytes,
    /// `SPA_TYPE_Rectangle`: a width and a height.
    Rectangle,
    /// `SPA_TYPE_Fraction`: a numerator and a denominator.
    Fraction,
    /// `SPA_TYPE_Bitmap`: bytes of bits.
    Bitmap,
    /// `SPA_TYPE_Array`: values of one fixed-size type.
    Array,
    /// `SPA_TYPE_Struct`: PODs one after another.
    Struct,
    /// `SPA_TYPE_Object`: a type, an identifier and keyed properties.
    Object,
    /// `SPA_TYPE_Sequence`: timed controls.
    Sequence,
    /// `SPA_TYPE_Pointer`: a pointer of the sender's, meaningless here.
    Pointer,
    /// `SPA_TYPE_Fd`: the index of a descriptor its message carries.
    Fd,
    /// `SPA_TYPE_Choice`: a value and the values it may take.
    Choice,
}

impl Kind {
    /// Every type, in the order of their numbers.
    pub const ALL: [Self; 19] = [
        Self::None,
        Self::Bool,
        Self::Id,
        Self::Int,
        Self::Long,
        Self::Float,
        Self::Double,
        Self::String,
        Self::Bytes,
        Self::Rectangle,
        Self::Fraction,
        Self::Bitmap,
        Self::Array,
        Self::Struct,
        Self::Object,
        Self::Sequence,
        Self::Pointer,
        Self::Fd,
        Self::Choice,
    ];

    /// Its number on the wire.
    #[must_use]
    pub const fn number(self) -> u32 {
        match self {
            Self::None => 1,
            Self::Bool => 2,
            Self::Id => 3,
            Self::Int => 4,
            Self::Long => 5,
            Self::Float => 6,
            Self::Double => 7,
            Self::String => 8,
            Self::Bytes => 9,
            Self::Rectangle => 10,
            Self::Fraction => 11,
            Self::Bitmap => 12,
            Self::Array => 13,
            Self::Struct => 14,
            Self::Object => 15,
            Self::Sequence => 16,
            Self::Pointer => 17,
            Self::Fd => 18,
            Self::Choice => 19,
        }
    }

    /// The type of `number`, where SPA lays one out as a POD.
    #[must_use]
    pub fn of(number: u32) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.number() == number)
    }

    /// The word the type is written with in SPA's headers.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::None => "None",
            Self::Bool => "Bool",
            Self::Id => "Id",
            Self::Int => "Int",
            Self::Long => "Long",
            Self::Float => "Float",
            Self::Double => "Double",
            Self::String => "String",
            Self::Bytes => "Bytes",
            Self::Rectangle => "Rectangle",
            Self::Fraction => "Fraction",
            Self::Bitmap => "Bitmap",
            Self::Array => "Array",
            Self::Struct => "Struct",
            Self::Object => "Object",
            Self::Sequence => "Sequence",
            Self::Pointer => "Pointer",
            Self::Fd => "Fd",
            Self::Choice => "Choice",
        }
    }

    /// The size of its body where that size is fixed: what an array or a
    /// choice packs each element in, and what a POD of it must be.
    const fn fixed(self) -> Option<u32> {
        match self {
            Self::None => Some(0),
            Self::Bool | Self::Id | Self::Int | Self::Float => Some(4),
            Self::Long | Self::Double | Self::Rectangle | Self::Fraction | Self::Fd => Some(8),
            Self::Pointer => Some(16),
            Self::String
            | Self::Bytes
            | Self::Bitmap
            | Self::Array
            | Self::Struct
            | Self::Object
            | Self::Sequence
            | Self::Choice => None,
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// A string's bytes, without its terminating zero: bytes that hold no
/// zero, in no encoding of their own (see the module's documentation).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Text(Vec<u8>);

impl Text {
    /// `bytes` as a string's.
    ///
    /// # Errors
    ///
    /// [`Error::InteriorZero`] where they hold a zero, which would end the
    /// string there.
    pub fn new(bytes: impl Into<Vec<u8>>) -> Result<Self, Error> {
        let bytes = bytes.into();
        if bytes.contains(&0) {
            return Err(Error::InteriorZero);
        }
        Ok(Self(bytes))
    }

    /// Its bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// It as UTF-8, where it is.
    #[must_use]
    pub fn to_str(&self) -> Option<&str> {
        std::str::from_utf8(&self.0).ok()
    }
}

impl FromStr for Text {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Error> {
        Self::new(text)
    }
}

impl fmt::Display for Text {
    /// Its bytes as UTF-8, each sequence that is not shown as U+FFFD.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&String::from_utf8_lossy(&self.0))
    }
}

/// `SPA_TYPE_Rectangle`'s value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Rectangle {
    /// Its width.
    pub width: u32,
    /// Its height.
    pub height: u32,
}

/// `SPA_TYPE_Fraction`'s value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fraction {
    /// Its numerator.
    pub numerator: u32,
    /// Its denominator.
    pub denominator: u32,
}

/// The elements of an array or a choice: values of one fixed-size type,
/// packed. One variant per type SPA packs, so that elements of two types
/// cannot be held in one.
#[derive(Debug, Clone, PartialEq)]
pub enum Elements {
    /// No type: no elements, as SPA's builder ends an array or a choice it
    /// was given none of.
    None,
    /// `Bool`s.
    Bool(Vec<bool>),
    /// `Id`s.
    Id(Vec<u32>),
    /// `Int`s.
    Int(Vec<i32>),
    /// `Long`s.
    Long(Vec<i64>),
    /// `Float`s.
    Float(Vec<f32>),
    /// `Double`s.
    Double(Vec<f64>),
    /// `Rectangle`s.
    Rectangle(Vec<Rectangle>),
    /// `Fraction`s.
    Fraction(Vec<Fraction>),
    /// `Fd`s.
    Fd(Vec<i64>),
}

impl Elements {
    /// The type of the elements.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        match self {
            Self::None => Kind::None,
            Self::Bool(_) => Kind::Bool,
            Self::Id(_) => Kind::Id,
            Self::Int(_) => Kind::Int,
            Self::Long(_) => Kind::Long,
            Self::Float(_) => Kind::Float,
            Self::Double(_) => Kind::Double,
            Self::Rectangle(_) => Kind::Rectangle,
            Self::Fraction(_) => Kind::Fraction,
            Self::Fd(_) => Kind::Fd,
        }
    }

    /// How many there are.
    #[must_use]
    pub fn len(&self) -> usize {
        match self {
            Self::None => 0,
            Self::Bool(values) => values.len(),
            Self::Id(values) => values.len(),
            Self::Int(values) => values.len(),
            Self::Long(values) | Self::Fd(values) => values.len(),
            Self::Float(values) => values.len(),
            Self::Double(values) => values.len(),
            Self::Rectangle(values) => values.len(),
            Self::Fraction(values) => values.len(),
        }
    }

    /// Whether there are none.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// The kinds of choice (`enum spa_choice_type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChoiceKind {
    /// `SPA_CHOICE_None`: the first value is the value.
    None,
    /// `SPA_CHOICE_Range`: the default, the least and the most.
    Range,
    /// `SPA_CHOICE_Step`: a range and its step.
    Step,
    /// `SPA_CHOICE_Enum`: the default and its alternatives.
    Enum,
    /// `SPA_CHOICE_Flags`: the default and the flags possible.
    Flags,
}

impl ChoiceKind {
    /// Its number on the wire.
    #[must_use]
    pub const fn number(self) -> u32 {
        match self {
            Self::None => 0,
            Self::Range => 1,
            Self::Step => 2,
            Self::Enum => 3,
            Self::Flags => 4,
        }
    }

    /// The kind of `number`, where SPA defines one.
    fn of(number: u32) -> Result<Self, Error> {
        [Self::None, Self::Range, Self::Step, Self::Enum, Self::Flags]
            .into_iter()
            .find(|kind| kind.number() == number)
            .ok_or(Error::UnknownChoice(number))
    }
}

/// `SPA_TYPE_Choice`'s value.
#[derive(Debug, Clone, PartialEq)]
pub struct Choice {
    /// Its kind.
    pub kind: ChoiceKind,
    /// Its flags, which SPA defines none of yet.
    pub flags: u32,
    /// Its values, as its kind orders them.
    pub values: Elements,
}

/// One property of an object (`struct spa_pod_prop`).
#[derive(Debug, Clone, PartialEq)]
pub struct Property {
    /// Its key, of the table the object's type names.
    pub key: u32,
    /// Its flags (`SPA_POD_PROP_FLAG_*`).
    pub flags: u32,
    /// Its value.
    pub value: Value,
}

/// `SPA_TYPE_Object`'s value.
#[derive(Debug, Clone, PartialEq)]
pub struct Object {
    /// The object's type, one of SPA's `SPA_TYPE_OBJECT_*`.
    pub kind: u32,
    /// Its identifier, which its type gives a meaning (a parameter's).
    pub id: u32,
    /// Its properties, in their order.
    pub properties: Vec<Property>,
}

/// One control of a sequence (`struct spa_pod_control`).
#[derive(Debug, Clone, PartialEq)]
pub struct Control {
    /// Its offset in the sequence's unit.
    pub offset: u32,
    /// Its type (`enum spa_control_type`).
    pub kind: u32,
    /// Its value.
    pub value: Value,
}

/// `SPA_TYPE_Sequence`'s value.
#[derive(Debug, Clone, PartialEq)]
pub struct Sequence {
    /// The unit its offsets count in.
    pub unit: u32,
    /// Its controls, in their order.
    pub controls: Vec<Control>,
}

/// A POD's value.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// `None`.
    None,
    /// `Bool`.
    Bool(bool),
    /// `Id`.
    Id(u32),
    /// `Int`.
    Int(i32),
    /// `Long`.
    Long(i64),
    /// `Float`.
    Float(f32),
    /// `Double`.
    Double(f64),
    /// `String`.
    String(Text),
    /// `Bytes`.
    Bytes(Vec<u8>),
    /// `Rectangle`.
    Rectangle(Rectangle),
    /// `Fraction`.
    Fraction(Fraction),
    /// `Bitmap`.
    Bitmap(Vec<u8>),
    /// `Array`.
    Array(Elements),
    /// `Struct`: its fields.
    Struct(Vec<Value>),
    /// `Object`.
    Object(Object),
    /// `Sequence`.
    Sequence(Sequence),
    /// `Pointer`: the pointer's type and the sender's address, which means
    /// nothing in another process.
    Pointer {
        /// The type it points at (`SPA_TYPE_POINTER_*`).
        kind: u32,
        /// The address, as the sender's 64 bits.
        address: u64,
    },
    /// `Fd`: the index of a descriptor among those its message carries.
    Fd(i64),
    /// `Choice`.
    Choice(Choice),
}

impl Value {
    /// Its type.
    #[must_use]
    pub const fn kind(&self) -> Kind {
        match self {
            Self::None => Kind::None,
            Self::Bool(_) => Kind::Bool,
            Self::Id(_) => Kind::Id,
            Self::Int(_) => Kind::Int,
            Self::Long(_) => Kind::Long,
            Self::Float(_) => Kind::Float,
            Self::Double(_) => Kind::Double,
            Self::String(_) => Kind::String,
            Self::Bytes(_) => Kind::Bytes,
            Self::Rectangle(_) => Kind::Rectangle,
            Self::Fraction(_) => Kind::Fraction,
            Self::Bitmap(_) => Kind::Bitmap,
            Self::Array(_) => Kind::Array,
            Self::Struct(_) => Kind::Struct,
            Self::Object(_) => Kind::Object,
            Self::Sequence(_) => Kind::Sequence,
            Self::Pointer { .. } => Kind::Pointer,
            Self::Fd(_) => Kind::Fd,
            Self::Choice(_) => Kind::Choice,
        }
    }

    /// The value written as SPA's builder writes it: its header, its body,
    /// and the zeros that pad it to eight bytes.
    ///
    /// # Errors
    ///
    /// [`Error::TooLong`] where that is longer than [`MOST_LENGTH`].
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut written = Vec::new();
        self.write(&mut written);
        if written.len() > MOST_LENGTH {
            return Err(Error::TooLong(written.len()));
        }
        Ok(written)
    }

    /// The value written onto `out`, with no bound: every caller bounds
    /// what it wrote whole, which bounds each size in it too, since each
    /// is a part of it.
    pub(crate) fn write(&self, out: &mut Vec<u8>) {
        let start = out.len();
        out.extend_from_slice(&[0; HEADER]);
        match self {
            Self::None => {}
            Self::Bool(value) => out.extend_from_slice(&i32::from(*value).to_ne_bytes()),
            Self::Id(value) => out.extend_from_slice(&value.to_ne_bytes()),
            Self::Int(value) => out.extend_from_slice(&value.to_ne_bytes()),
            Self::Long(value) | Self::Fd(value) => out.extend_from_slice(&value.to_ne_bytes()),
            Self::Float(value) => out.extend_from_slice(&value.to_ne_bytes()),
            Self::Double(value) => out.extend_from_slice(&value.to_ne_bytes()),
            Self::String(text) => {
                out.extend_from_slice(text.as_bytes());
                out.push(0);
            }
            Self::Bytes(bytes) | Self::Bitmap(bytes) => out.extend_from_slice(bytes),
            Self::Rectangle(rectangle) => {
                out.extend_from_slice(&rectangle.width.to_ne_bytes());
                out.extend_from_slice(&rectangle.height.to_ne_bytes());
            }
            Self::Fraction(fraction) => {
                out.extend_from_slice(&fraction.numerator.to_ne_bytes());
                out.extend_from_slice(&fraction.denominator.to_ne_bytes());
            }
            Self::Array(elements) => write_elements(elements, out),
            Self::Struct(fields) => {
                for field in fields {
                    field.write(out);
                }
            }
            Self::Object(object) => {
                out.extend_from_slice(&object.kind.to_ne_bytes());
                out.extend_from_slice(&object.id.to_ne_bytes());
                for property in &object.properties {
                    out.extend_from_slice(&property.key.to_ne_bytes());
                    out.extend_from_slice(&property.flags.to_ne_bytes());
                    property.value.write(out);
                }
            }
            Self::Sequence(sequence) => {
                out.extend_from_slice(&sequence.unit.to_ne_bytes());
                out.extend_from_slice(&0_u32.to_ne_bytes());
                for control in &sequence.controls {
                    out.extend_from_slice(&control.offset.to_ne_bytes());
                    out.extend_from_slice(&control.kind.to_ne_bytes());
                    control.value.write(out);
                }
            }
            Self::Pointer { kind, address } => {
                out.extend_from_slice(&kind.to_ne_bytes());
                out.extend_from_slice(&0_u32.to_ne_bytes());
                out.extend_from_slice(&address.to_ne_bytes());
            }
            Self::Choice(choice) => {
                out.extend_from_slice(&choice.kind.number().to_ne_bytes());
                out.extend_from_slice(&choice.flags.to_ne_bytes());
                write_elements(&choice.values, out);
            }
        }
        let size = word(out.len() - start - HEADER);
        out[start..start + 4].copy_from_slice(&size.to_ne_bytes());
        out[start + 4..start + HEADER].copy_from_slice(&self.kind().number().to_ne_bytes());
        out.resize(padded(out.len() - start) + start, 0);
    }
}

/// `elements`' header and the elements packed after it, as SPA's builder
/// writes an array's or a choice's: an array it was given none of has the
/// header of no type and no size.
fn write_elements(elements: &Elements, out: &mut Vec<u8>) {
    let kind = elements.kind();
    out.extend_from_slice(&kind.fixed().unwrap_or(0).to_ne_bytes());
    out.extend_from_slice(&kind.number().to_ne_bytes());
    match elements {
        Elements::None => {}
        Elements::Bool(values) => {
            for value in values {
                out.extend_from_slice(&i32::from(*value).to_ne_bytes());
            }
        }
        Elements::Id(values) => values
            .iter()
            .for_each(|value| out.extend_from_slice(&value.to_ne_bytes())),
        Elements::Int(values) => values
            .iter()
            .for_each(|value| out.extend_from_slice(&value.to_ne_bytes())),
        Elements::Long(values) | Elements::Fd(values) => values
            .iter()
            .for_each(|value| out.extend_from_slice(&value.to_ne_bytes())),
        Elements::Float(values) => values
            .iter()
            .for_each(|value| out.extend_from_slice(&value.to_ne_bytes())),
        Elements::Double(values) => values
            .iter()
            .for_each(|value| out.extend_from_slice(&value.to_ne_bytes())),
        Elements::Rectangle(values) => {
            for value in values {
                out.extend_from_slice(&value.width.to_ne_bytes());
                out.extend_from_slice(&value.height.to_ne_bytes());
            }
        }
        Elements::Fraction(values) => {
            for value in values {
                out.extend_from_slice(&value.numerator.to_ne_bytes());
                out.extend_from_slice(&value.denominator.to_ne_bytes());
            }
        }
    }
}

/// `length` as a POD's 32-bit size. A length past 32 bits is written as
/// the most there is; the value it is part of is then longer than
/// [`MOST_LENGTH`], which every caller refuses before it hands it on.
fn word(length: usize) -> u32 {
    u32::try_from(length).unwrap_or(u32::MAX)
}

/// `length` padded to the next eight bytes.
const fn padded(length: usize) -> usize {
    length.div_ceil(8).saturating_mul(8)
}

/// The one POD `input` is, its padding to eight bytes included and
/// nothing after it.
///
/// # Errors
///
/// [`Error`] for what breaks SPA's layout first.
pub fn read(input: &[u8]) -> Result<Value, Error> {
    let (value, length) = read_prefix(input)?;
    match input.len() - length {
        0 => Ok(value),
        count => Err(Error::Trailing { count }),
    }
}

/// The POD `input` begins with, and how many bytes it takes, its padding
/// included: what a message's payload and footer are read by.
pub(crate) fn read_prefix(input: &[u8]) -> Result<(Value, usize), Error> {
    read_at(input, 0)
}

/// The POD `input` begins with, nested `depth` containers deep, and its
/// length with its padding.
fn read_at(input: &[u8], depth: usize) -> Result<(Value, usize), Error> {
    let size = number(input, 0)?;
    let number_of_kind = number(input, 4)?;
    let body_end = HEADER.saturating_add(usize::try_from(size).unwrap_or(usize::MAX));
    let length = padded(body_end);
    if input.len() < length {
        return Err(Error::Truncated {
            need: length,
            have: input.len(),
        });
    }
    let kind = Kind::of(number_of_kind).ok_or(Error::UnknownType(number_of_kind))?;
    let value = body(kind, size, &input[HEADER..body_end], depth)?;
    Ok((value, length))
}

/// The 32-bit word at `at` in `input`.
fn number(input: &[u8], at: usize) -> Result<u32, Error> {
    input
        .get(at..at + 4)
        .and_then(|bytes| bytes.try_into().ok())
        .map(u32::from_ne_bytes)
        .ok_or(Error::Truncated {
            need: at + 4,
            have: input.len(),
        })
}

/// The 64-bit word at `at` in `input`, which the caller has checked is
/// long enough.
fn long(input: &[u8], at: usize) -> u64 {
    let mut bytes = [0; 8];
    bytes.copy_from_slice(&input[at..at + 8]);
    u64::from_ne_bytes(bytes)
}

/// The value of a POD of `kind` whose body of `size` bytes is `bytes`.
fn body(kind: Kind, size: u32, bytes: &[u8], depth: usize) -> Result<Value, Error> {
    if let Some(expected) = kind.fixed()
        && size != expected
    {
        return Err(Error::Size {
            kind: kind.word(),
            size,
            expected,
        });
    }
    let container = || {
        if depth + 1 > MOST_DEPTH {
            Err(Error::TooDeep)
        } else {
            Ok(depth + 1)
        }
    };
    Ok(match kind {
        Kind::None => Value::None,
        Kind::Bool => Value::Bool(number(bytes, 0)? != 0),
        Kind::Id => Value::Id(number(bytes, 0)?),
        Kind::Int => Value::Int(number(bytes, 0)?.cast_signed()),
        Kind::Float => Value::Float(f32::from_bits(number(bytes, 0)?)),
        Kind::Long => Value::Long(long(bytes, 0).cast_signed()),
        Kind::Double => Value::Double(f64::from_bits(long(bytes, 0))),
        Kind::Fd => Value::Fd(long(bytes, 0).cast_signed()),
        Kind::Rectangle => Value::Rectangle(Rectangle {
            width: number(bytes, 0)?,
            height: number(bytes, 4)?,
        }),
        Kind::Fraction => Value::Fraction(Fraction {
            numerator: number(bytes, 0)?,
            denominator: number(bytes, 4)?,
        }),
        Kind::Pointer => Value::Pointer {
            kind: number(bytes, 0)?,
            address: long(bytes, 8),
        },
        Kind::String => Value::String(string(bytes)?),
        Kind::Bytes => Value::Bytes(bytes.to_vec()),
        Kind::Bitmap => Value::Bitmap(bytes.to_vec()),
        Kind::Array => Value::Array(elements(bytes)?),
        Kind::Choice => {
            let kind = ChoiceKind::of(number(bytes, 0)?)?;
            let flags = number(bytes, 4)?;
            Value::Choice(Choice {
                kind,
                flags,
                values: elements(&bytes[8..])?,
            })
        }
        Kind::Struct => {
            let inner = container()?;
            let mut fields = Vec::new();
            let mut rest = bytes;
            while !rest.is_empty() {
                let (field, length) = read_at(rest, inner)?;
                fields.push(field);
                rest = &rest[length..];
            }
            Value::Struct(fields)
        }
        Kind::Object => {
            let inner = container()?;
            let kind = number(bytes, 0)?;
            let id = number(bytes, 4)?;
            let mut properties = Vec::new();
            let mut rest = &bytes[8..];
            while !rest.is_empty() {
                let key = number(rest, 0)?;
                let flags = number(rest, 4)?;
                let (value, length) = read_at(&rest[8..], inner)?;
                properties.push(Property { key, flags, value });
                rest = &rest[8 + length..];
            }
            Value::Object(Object {
                kind,
                id,
                properties,
            })
        }
        Kind::Sequence => {
            let inner = container()?;
            let unit = number(bytes, 0)?;
            number(bytes, 4)?;
            let mut controls = Vec::new();
            let mut rest = &bytes[8..];
            while !rest.is_empty() {
                let offset = number(rest, 0)?;
                let kind = number(rest, 4)?;
                let (value, length) = read_at(&rest[8..], inner)?;
                controls.push(Control {
                    offset,
                    kind,
                    value,
                });
                rest = &rest[8 + length..];
            }
            Value::Sequence(Sequence { unit, controls })
        }
    })
}

/// A string's body: its bytes, ended by their one zero.
fn string(bytes: &[u8]) -> Result<Text, Error> {
    match bytes.split_last() {
        Some((0, text)) => Text::new(text),
        _ => Err(Error::Unterminated),
    }
}

/// An array's or a choice's elements: their header, then the elements,
/// packed, filling the rest exactly.
fn elements(bytes: &[u8]) -> Result<Elements, Error> {
    let size = number(bytes, 0)?;
    let number_of_kind = number(bytes, 4)?;
    let packed = &bytes[8..];
    let kind = Kind::of(number_of_kind)
        .filter(|kind| kind.fixed().is_some() && *kind != Kind::Pointer)
        .ok_or(Error::Element(number_of_kind))?;
    let expected = kind.fixed().unwrap_or(0);
    if size != expected {
        return Err(Error::Size {
            kind: kind.word(),
            size,
            expected,
        });
    }
    let width = usize::try_from(size).unwrap_or(usize::MAX);
    // No width is a multiple of nothing but an empty body.
    if !packed.len().is_multiple_of(width) {
        return Err(Error::Ragged {
            size,
            length: packed.len(),
        });
    }
    let words = || {
        packed
            .as_chunks::<4>()
            .0
            .iter()
            .map(|chunk| u32::from_ne_bytes(*chunk))
    };
    let longs = || {
        packed
            .as_chunks::<8>()
            .0
            .iter()
            .map(|chunk| u64::from_ne_bytes(*chunk))
    };
    let pairs = || {
        packed
            .as_chunks::<4>()
            .0
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[first, second]| (u32::from_ne_bytes(*first), u32::from_ne_bytes(*second)))
    };
    Ok(match kind {
        Kind::Bool => Elements::Bool(words().map(|word| word != 0).collect()),
        Kind::Id => Elements::Id(words().collect()),
        Kind::Int => Elements::Int(words().map(u32::cast_signed).collect()),
        Kind::Float => Elements::Float(words().map(f32::from_bits).collect()),
        Kind::Long => Elements::Long(longs().map(u64::cast_signed).collect()),
        Kind::Fd => Elements::Fd(longs().map(u64::cast_signed).collect()),
        Kind::Double => Elements::Double(longs().map(f64::from_bits).collect()),
        Kind::Rectangle => Elements::Rectangle(
            pairs()
                .map(|(width, height)| Rectangle { width, height })
                .collect(),
        ),
        Kind::Fraction => Elements::Fraction(
            pairs()
                .map(|(numerator, denominator)| Fraction {
                    numerator,
                    denominator,
                })
                .collect(),
        ),
        _ => Elements::None,
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        Choice, ChoiceKind, Control, Elements, Error, Fraction, Kind, MOST_DEPTH, MOST_LENGTH,
        Object, Property, Rectangle, Sequence, Text, Value, padded, read, read_prefix,
    };

    /// A POD's header as `spa/pod/pod.h` lays it out: the body's size, then
    /// the type, each a 32-bit word in the machine's order.
    fn header(size: u32, kind: u32) -> Vec<u8> {
        [size.to_ne_bytes(), kind.to_ne_bytes()].concat()
    }

    /// `words` as 32-bit words in the machine's order.
    fn words(words: &[u32]) -> Vec<u8> {
        words.iter().flat_map(|word| word.to_ne_bytes()).collect()
    }

    /// The text of `bytes`, which hold no zero.
    fn text(bytes: &[u8]) -> Text {
        Text::new(bytes).expect("no zero")
    }

    /// Each type, written with the bytes SPA's builder writes for it
    /// (`spa/pod/builder.h`): the expected layout derived from the
    /// header's structures, never from the writer.
    #[expect(
        clippy::too_many_lines,
        reason = "a table, one row for each of SPA's types"
    )]
    fn laid_out() -> Vec<(Value, Vec<u8>)> {
        vec![
            (Value::None, header(0, 1)),
            (Value::Bool(true), [header(4, 2), words(&[1, 0])].concat()),
            (Value::Id(7), [header(4, 3), words(&[7, 0])].concat()),
            (
                Value::Int(-2),
                [header(4, 4), words(&[(-2_i32).cast_unsigned(), 0])].concat(),
            ),
            (
                Value::Long(-3),
                [header(8, 5), (-3_i64).to_ne_bytes().to_vec()].concat(),
            ),
            (
                Value::Float(1.5),
                [header(4, 6), words(&[1.5_f32.to_bits(), 0])].concat(),
            ),
            (
                Value::Double(2.5),
                [header(8, 7), 2.5_f64.to_ne_bytes().to_vec()].concat(),
            ),
            (
                Value::String(text(b"abc")),
                [header(4, 8), b"abc\0".to_vec(), vec![0; 4]].concat(),
            ),
            (
                Value::String(text(b"")),
                [header(1, 8), vec![0; 8]].concat(),
            ),
            (
                Value::Bytes(vec![1, 2, 3, 4, 5, 6, 7, 8, 9]),
                [header(9, 9), vec![1, 2, 3, 4, 5, 6, 7, 8, 9], vec![0; 7]].concat(),
            ),
            (
                Value::Rectangle(Rectangle {
                    width: 640,
                    height: 480,
                }),
                [header(8, 10), words(&[640, 480])].concat(),
            ),
            (
                Value::Fraction(Fraction {
                    numerator: 30,
                    denominator: 1,
                }),
                [header(8, 11), words(&[30, 1])].concat(),
            ),
            (
                Value::Bitmap(vec![0xF0]),
                [header(1, 12), vec![0xF0], vec![0; 7]].concat(),
            ),
            (
                Value::Array(Elements::Id(vec![3, 4, 5])),
                [header(20, 13), words(&[4, 3, 3, 4, 5]), vec![0; 4]].concat(),
            ),
            (
                Value::Array(Elements::None),
                [header(8, 13), words(&[0, 1])].concat(),
            ),
            (
                Value::Struct(vec![Value::Int(1), Value::None]),
                [header(24, 14), header(4, 4), words(&[1, 0]), header(0, 1)].concat(),
            ),
            (
                Value::Object(Object {
                    kind: 0x40003,
                    id: 4,
                    properties: vec![Property {
                        key: 1,
                        flags: 8,
                        value: Value::Id(2),
                    }],
                }),
                [
                    header(32, 15),
                    words(&[0x40003, 4, 1, 8]),
                    header(4, 3),
                    words(&[2, 0]),
                ]
                .concat(),
            ),
            (
                Value::Sequence(Sequence {
                    unit: 0,
                    controls: vec![Control {
                        offset: 10,
                        kind: 1,
                        value: Value::Int(5),
                    }],
                }),
                [
                    header(32, 16),
                    words(&[0, 0, 10, 1]),
                    header(4, 4),
                    words(&[5, 0]),
                ]
                .concat(),
            ),
            (
                Value::Pointer {
                    kind: 0x10003,
                    address: 0xDEAD_BEEF,
                },
                [
                    header(16, 17),
                    words(&[0x10003, 0]),
                    0xDEAD_BEEF_u64.to_ne_bytes().to_vec(),
                ]
                .concat(),
            ),
            (
                Value::Fd(2),
                [header(8, 18), 2_i64.to_ne_bytes().to_vec()].concat(),
            ),
            (
                Value::Choice(Choice {
                    kind: ChoiceKind::Range,
                    flags: 0,
                    values: Elements::Int(vec![48_000, 1, 384_000]),
                }),
                [
                    header(28, 19),
                    words(&[1, 0, 4, 4, 48_000, 1, 384_000]),
                    vec![0; 4],
                ]
                .concat(),
            ),
        ]
    }

    /// Verifies: REQ-PIPEWIRE-2. Technique: partition. Oracle: specification.
    #[test]
    fn every_type_is_written_as_spa_s_builder_lays_it_out() {
        for (value, bytes) in laid_out() {
            assert_eq!(value.encode(), Ok(bytes), "{value:?}");
        }
    }

    /// Verifies: REQ-PIPEWIRE-1. Technique: partition. Oracle: specification.
    #[test]
    fn every_type_laid_out_as_spa_s_builder_lays_it_out_is_read() {
        for (value, bytes) in laid_out() {
            assert_eq!(read(&bytes), Ok(value));
        }
    }

    /// Verifies: REQ-PIPEWIRE-1. Technique: partition. Oracle: specification.
    #[test]
    fn padding_is_not_read_as_spa_s_reader_does_not_read_it() {
        let mut bytes = [header(4, 4), words(&[9, 0])].concat();
        bytes[12] = 0xAA;
        assert_eq!(read(&bytes), Ok(Value::Int(9)));
        let mut sequence = [header(8, 16), words(&[0, 0])].concat();
        sequence[12] = 0xAA;
        assert_eq!(
            read(&sequence),
            Ok(Value::Sequence(Sequence {
                unit: 0,
                controls: Vec::new()
            }))
        );
    }

    /// Verifies: REQ-PIPEWIRE-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_bool_is_true_for_every_word_but_zero_as_spa_reads_it() {
        for (word, truth) in [(0, false), (1, true), (2, true), (u32::MAX, true)] {
            let bytes = [header(4, 2), words(&[word, 0])].concat();
            assert_eq!(read(&bytes), Ok(Value::Bool(truth)));
            let array = [header(12, 13), words(&[4, 2, word]), vec![0; 4]].concat();
            assert_eq!(read(&array), Ok(Value::Array(Elements::Bool(vec![truth]))));
        }
    }

    /// Every invalid class of the reader's input, one representative each,
    /// with the refusal SPA's layout gives it.
    #[expect(
        clippy::too_many_lines,
        reason = "a table, one row for each invalid class"
    )]
    fn refused() -> Vec<(&'static str, Vec<u8>, Error)> {
        vec![
            (
                "no header",
                vec![0; 4],
                Error::Truncated { need: 8, have: 4 },
            ),
            (
                "a body past the input",
                header(16, 9),
                Error::Truncated { need: 24, have: 8 },
            ),
            (
                "no padding after the body",
                [header(1, 9), vec![7]].concat(),
                Error::Truncated { need: 16, have: 9 },
            ),
            ("type 0", header(0, 0), Error::UnknownType(0)),
            ("SPA_TYPE_Pod", header(0, 20), Error::UnknownType(20)),
            ("a type past SPA's", header(0, 21), Error::UnknownType(21)),
            (
                "an Int of eight bytes",
                [header(8, 4), vec![0; 8]].concat(),
                Error::Size {
                    kind: "Int",
                    size: 8,
                    expected: 4,
                },
            ),
            (
                "a None with a body",
                [header(4, 1), vec![0; 8]].concat(),
                Error::Size {
                    kind: "None",
                    size: 4,
                    expected: 0,
                },
            ),
            ("an empty string", header(0, 8), Error::Unterminated),
            (
                "a string without its zero",
                [header(3, 8), b"abc".to_vec(), vec![0; 5]].concat(),
                Error::Unterminated,
            ),
            (
                "a string with a zero inside",
                [header(4, 8), b"a\0c\0".to_vec(), vec![0; 4]].concat(),
                Error::InteriorZero,
            ),
            (
                "an array of strings",
                [
                    header(12, 13),
                    words(&[4, 8]),
                    b"abc\0".to_vec(),
                    vec![0; 4],
                ]
                .concat(),
                Error::Element(8),
            ),
            (
                "an array of pointers",
                [header(8, 13), words(&[16, 17])].concat(),
                Error::Element(17),
            ),
            (
                "an array of a type SPA does not define",
                [header(8, 13), words(&[4, 99])].concat(),
                Error::Element(99),
            ),
            (
                "an array of Ints of eight bytes",
                [header(8, 13), words(&[8, 4])].concat(),
                Error::Size {
                    kind: "Int",
                    size: 8,
                    expected: 4,
                },
            ),
            (
                "an array whose Ints do not fill it",
                [header(14, 13), words(&[4, 4, 1]), vec![0; 2], vec![0; 2]].concat(),
                Error::Ragged { size: 4, length: 6 },
            ),
            (
                "an array of no type with elements",
                [header(12, 13), words(&[0, 1, 1]), vec![0; 4]].concat(),
                Error::Ragged { size: 0, length: 4 },
            ),
            (
                "an array without its elements' header",
                [header(4, 13), words(&[4, 0])].concat(),
                Error::Truncated { need: 8, have: 4 },
            ),
            (
                "a choice of an undefined kind",
                [header(16, 19), words(&[5, 0, 0, 1])].concat(),
                Error::UnknownChoice(5),
            ),
            (
                "a struct whose field runs past it",
                [header(8, 14), header(8, 5), vec![0; 8]].concat(),
                Error::Truncated { need: 16, have: 8 },
            ),
            (
                "an object without its type and id",
                [header(4, 15), words(&[0, 0])].concat(),
                Error::Truncated { need: 8, have: 4 },
            ),
            (
                "an object's property without its key and flags",
                [header(12, 15), words(&[1, 2, 3, 0])].concat(),
                Error::Truncated { need: 8, have: 4 },
            ),
            (
                "a sequence without its unit and padding",
                [header(4, 16), words(&[0, 0])].concat(),
                Error::Truncated { need: 8, have: 4 },
            ),
            (
                "a sequence's control without its offset and type",
                [header(12, 16), words(&[0, 0, 1, 0])].concat(),
                Error::Truncated { need: 8, have: 4 },
            ),
            (
                "a pointer of eight bytes",
                [header(8, 17), vec![0; 8]].concat(),
                Error::Size {
                    kind: "Pointer",
                    size: 8,
                    expected: 16,
                },
            ),
            (
                "bytes after the POD",
                [header(0, 1), vec![0; 8]].concat(),
                Error::Trailing { count: 8 },
            ),
        ]
    }

    /// Verifies: REQ-PIPEWIRE-1. Technique: partition. Oracle: specification.
    #[test]
    fn every_class_of_input_outside_spa_s_layout_is_refused_by_its_cause() {
        for (class, bytes, error) in refused() {
            assert_eq!(read(&bytes), Err(error), "{class}");
        }
    }

    /// A struct holding `depth` structs nested one in another.
    fn nested(depth: usize) -> Value {
        (1..depth).fold(Value::Struct(Vec::new()), |inner, _| {
            Value::Struct(vec![inner])
        })
    }

    /// Verifies: REQ-PIPEWIRE-3. Technique: boundary. Oracle: specification.
    #[test]
    fn containers_nest_as_deep_as_the_bound_and_no_deeper() {
        let deepest = nested(MOST_DEPTH).encode().expect("short");
        assert_eq!(read(&deepest), Ok(nested(MOST_DEPTH)));
        let deeper = nested(MOST_DEPTH + 1).encode().expect("short");
        assert_eq!(read(&deeper), Err(Error::TooDeep));
        for container in [
            |inner| {
                Value::Object(Object {
                    kind: 1,
                    id: 2,
                    properties: vec![Property {
                        key: 3,
                        flags: 0,
                        value: inner,
                    }],
                })
            },
            |inner| {
                Value::Sequence(Sequence {
                    unit: 0,
                    controls: vec![Control {
                        offset: 0,
                        kind: 1,
                        value: inner,
                    }],
                })
            },
        ] as [fn(Value) -> Value; 2]
        {
            let deepest = container(nested(MOST_DEPTH - 1)).encode().expect("short");
            assert!(read(&deepest).is_ok());
            let deeper = container(nested(MOST_DEPTH)).encode().expect("short");
            assert_eq!(read(&deeper), Err(Error::TooDeep));
        }
    }

    /// Verifies: REQ-PIPEWIRE-3. Technique: boundary. Oracle: specification.
    #[test]
    fn a_value_is_written_up_to_what_a_message_holds_and_no_longer() {
        // A header of eight bytes and the body, padded: the longest body
        // that fits is a multiple of eight below the bound.
        let longest = padded(MOST_LENGTH - 7) - 8;
        let fits = Value::Bytes(vec![1; longest]);
        assert_eq!(fits.encode().map(|bytes| bytes.len()), Ok(longest + 8));
        let over = Value::Bytes(vec![1; longest + 1]);
        assert_eq!(over.encode(), Err(Error::TooLong(longest + 16)));
    }

    /// Verifies: REQ-PIPEWIRE-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_text_holds_every_byte_but_zero_and_says_its_utf_8_where_it_is_some() {
        assert_eq!(Text::new(b"a\0".to_vec()), Err(Error::InteriorZero));
        let latin = text(&[b'n', 0xE9]);
        assert_eq!(latin.to_str(), None);
        assert_eq!(latin.to_string(), "n\u{FFFD}");
        let utf: Text = "caf\u{E9}".parse().expect("no zero");
        assert_eq!(utf.to_str(), Some("caf\u{E9}"));
        assert_eq!(utf.as_bytes(), "caf\u{E9}".as_bytes());
    }

    /// Verifies: REQ-PIPEWIRE-1. Technique: exhaustive. Oracle: specification.
    #[test]
    fn every_type_has_spa_s_number_and_word_and_no_other_number_is_a_type() {
        let numbers: Vec<u32> = Kind::ALL.iter().map(|kind| kind.number()).collect();
        assert_eq!(numbers, (1..=19).collect::<Vec<_>>());
        for kind in Kind::ALL {
            assert_eq!(Kind::of(kind.number()), Some(kind));
            assert_eq!(kind.to_string(), kind.word());
        }
        assert_eq!(Kind::of(0), None);
        assert_eq!(Kind::of(20), None);
        let words: Vec<&str> = Kind::ALL.iter().map(|kind| kind.word()).collect();
        assert_eq!(
            words,
            [
                "None",
                "Bool",
                "Id",
                "Int",
                "Long",
                "Float",
                "Double",
                "String",
                "Bytes",
                "Rectangle",
                "Fraction",
                "Bitmap",
                "Array",
                "Struct",
                "Object",
                "Sequence",
                "Pointer",
                "Fd",
                "Choice"
            ]
        );
        for (value, bytes) in laid_out() {
            let written = u32::from_ne_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            assert_eq!(written, value.kind().number(), "{value:?}");
        }
    }

    /// Verifies: REQ-PIPEWIRE-1. Technique: partition. Oracle: specification.
    #[test]
    fn elements_say_their_type_and_count() {
        let every = [
            (Elements::None, Kind::None, 0),
            (Elements::Bool(vec![true]), Kind::Bool, 1),
            (Elements::Id(vec![1, 2]), Kind::Id, 2),
            (Elements::Int(vec![1]), Kind::Int, 1),
            (Elements::Long(vec![1]), Kind::Long, 1),
            (Elements::Float(vec![1.0]), Kind::Float, 1),
            (Elements::Double(vec![1.0, 2.0, 3.0]), Kind::Double, 3),
            (
                Elements::Rectangle(vec![Rectangle {
                    width: 1,
                    height: 2,
                }]),
                Kind::Rectangle,
                1,
            ),
            (
                Elements::Fraction(vec![Fraction {
                    numerator: 1,
                    denominator: 2,
                }]),
                Kind::Fraction,
                1,
            ),
            (Elements::Fd(Vec::new()), Kind::Fd, 0),
        ];
        for (elements, kind, count) in every {
            assert_eq!(elements.kind(), kind);
            assert_eq!(elements.len(), count);
            assert_eq!(elements.is_empty(), count == 0);
            let bytes = Value::Array(elements.clone()).encode().expect("short");
            assert_eq!(read(&bytes), Ok(Value::Array(elements)));
        }
    }

    /// Verifies: REQ-PIPEWIRE-1. Technique: exhaustive. Oracle: specification.
    #[test]
    fn every_kind_of_choice_has_spa_s_number() {
        for (kind, number) in [
            (ChoiceKind::None, 0),
            (ChoiceKind::Range, 1),
            (ChoiceKind::Step, 2),
            (ChoiceKind::Enum, 3),
            (ChoiceKind::Flags, 4),
        ] {
            assert_eq!(kind.number(), number);
            let choice = Value::Choice(Choice {
                kind,
                flags: 0,
                values: Elements::None,
            });
            let bytes = choice.encode().expect("short");
            assert_eq!(bytes[8..12], number.to_ne_bytes());
            assert_eq!(read(&bytes), Ok(choice));
        }
    }

    /// Verifies: REQ-PIPEWIRE-1. Technique: boundary. Oracle: specification.
    #[test]
    fn read_prefix_takes_one_pod_and_its_padding_and_leaves_the_rest() {
        let bytes = [Value::Int(1).encode().expect("short"), vec![9; 3]].concat();
        assert_eq!(read_prefix(&bytes), Ok((Value::Int(1), 16)));
    }

    /// A float that is no NaN, so that a value equals itself.
    fn float() -> impl Strategy<Value = f32> {
        any::<f32>().prop_filter("no NaN", |value| !value.is_nan())
    }

    /// A double that is no NaN.
    fn double() -> impl Strategy<Value = f64> {
        any::<f64>().prop_filter("no NaN", |value| !value.is_nan())
    }

    /// Elements of any type SPA packs.
    fn elements() -> impl Strategy<Value = Elements> {
        let few = 0..4;
        prop_oneof![
            Just(Elements::None),
            proptest::collection::vec(any::<bool>(), few.clone()).prop_map(Elements::Bool),
            proptest::collection::vec(any::<u32>(), few.clone()).prop_map(Elements::Id),
            proptest::collection::vec(any::<i32>(), few.clone()).prop_map(Elements::Int),
            proptest::collection::vec(any::<i64>(), few.clone()).prop_map(Elements::Long),
            proptest::collection::vec(float(), few.clone()).prop_map(Elements::Float),
            proptest::collection::vec(double(), few.clone()).prop_map(Elements::Double),
            proptest::collection::vec(any::<(u32, u32)>(), few.clone()).prop_map(|pairs| {
                Elements::Rectangle(
                    pairs
                        .into_iter()
                        .map(|(width, height)| Rectangle { width, height })
                        .collect(),
                )
            }),
            proptest::collection::vec(any::<(u32, u32)>(), few.clone()).prop_map(|pairs| {
                Elements::Fraction(
                    pairs
                        .into_iter()
                        .map(|(numerator, denominator)| Fraction {
                            numerator,
                            denominator,
                        })
                        .collect(),
                )
            }),
            proptest::collection::vec(any::<i64>(), few).prop_map(Elements::Fd),
        ]
    }

    /// Any value of any type, containers nested a few deep.
    fn value() -> impl Strategy<Value = Value> {
        let choice = (0_u32..5, any::<u32>(), elements()).prop_map(|(kind, flags, values)| {
            Value::Choice(Choice {
                kind: [
                    ChoiceKind::None,
                    ChoiceKind::Range,
                    ChoiceKind::Step,
                    ChoiceKind::Enum,
                    ChoiceKind::Flags,
                ][usize::try_from(kind).expect("small")],
                flags,
                values,
            })
        });
        let leaf = prop_oneof![
            Just(Value::None),
            any::<bool>().prop_map(Value::Bool),
            any::<u32>().prop_map(Value::Id),
            any::<i32>().prop_map(Value::Int),
            any::<i64>().prop_map(Value::Long),
            float().prop_map(Value::Float),
            double().prop_map(Value::Double),
            proptest::collection::vec(1_u8.., 0..12)
                .prop_map(|bytes| Value::String(Text::new(bytes).expect("no zero"))),
            proptest::collection::vec(any::<u8>(), 0..12).prop_map(Value::Bytes),
            any::<(u32, u32)>()
                .prop_map(|(width, height)| Value::Rectangle(Rectangle { width, height })),
            any::<(u32, u32)>().prop_map(|(numerator, denominator)| {
                Value::Fraction(Fraction {
                    numerator,
                    denominator,
                })
            }),
            proptest::collection::vec(any::<u8>(), 0..12).prop_map(Value::Bitmap),
            elements().prop_map(Value::Array),
            any::<(u32, u64)>().prop_map(|(kind, address)| Value::Pointer { kind, address }),
            any::<i64>().prop_map(Value::Fd),
            choice,
        ];
        leaf.prop_recursive(4, 48, 4, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..4).prop_map(Value::Struct),
                (
                    any::<u32>(),
                    any::<u32>(),
                    proptest::collection::vec((any::<u32>(), any::<u32>(), inner.clone()), 0..3)
                )
                    .prop_map(|(kind, id, properties)| {
                        Value::Object(Object {
                            kind,
                            id,
                            properties: properties
                                .into_iter()
                                .map(|(key, flags, value)| Property { key, flags, value })
                                .collect(),
                        })
                    }),
                (
                    any::<u32>(),
                    proptest::collection::vec((any::<u32>(), any::<u32>(), inner), 0..3)
                )
                    .prop_map(|(unit, controls)| {
                        Value::Sequence(Sequence {
                            unit,
                            controls: controls
                                .into_iter()
                                .map(|(offset, kind, value)| Control {
                                    offset,
                                    kind,
                                    value,
                                })
                                .collect(),
                        })
                    }),
            ]
        })
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-PIPEWIRE-2. Technique: property. Oracle: relation.
        #[test]
        fn any_value_written_reads_as_itself_in_whole_eights(value in value()) {
            let bytes = value.encode().expect("short");
            prop_assert_eq!(bytes.len() % 8, 0);
            prop_assert_eq!(read(&bytes), Ok(value));
        }

        /// Verifies: REQ-PIPEWIRE-1. Technique: property. Oracle: invariant.
        #[test]
        fn every_proper_prefix_of_a_value_is_refused(value in value(), cut in any::<prop::sample::Index>()) {
            let bytes = value.encode().expect("short");
            let prefix = &bytes[..cut.index(bytes.len())];
            prop_assert!(read(prefix).is_err());
        }

        /// Verifies: REQ-PIPEWIRE-1, REQ-PIPEWIRE-2. Technique: property. Oracle: relation.
        #[test]
        fn any_bytes_are_read_or_refused_and_what_reads_is_written_as_what_reads_alike(
            bytes in proptest::collection::vec(any::<u8>(), 0..96),
        ) {
            if let Ok(value) = read(&bytes) {
                let written = value.encode().expect("no longer than read");
                let again = read(&written).expect("a value written reads");
                prop_assert_eq!(again.encode().expect("short"), written);
            }
        }

        /// Verifies: REQ-PIPEWIRE-2. Technique: property. Oracle: relation.
        #[test]
        fn a_float_of_any_bits_nan_too_is_written_as_its_bits(single in any::<u32>(), double in any::<u64>()) {
            let value = Value::Struct(vec![
                Value::Float(f32::from_bits(single)),
                Value::Double(f64::from_bits(double)),
                Value::Array(Elements::Float(vec![f32::from_bits(single)])),
            ]);
            let bytes = value.encode().expect("short");
            let again = read(&bytes).expect("reads");
            prop_assert_eq!(again.encode().expect("short"), bytes);
        }
    }
}
