// SPDX-License-Identifier: Apache-2.0

//! The payload keywords that read numbers out of the buffer or look at
//! its extent: `byte_test`, `byte_jump`, `byte_extract`, `byte_math`,
//! `isdataat`, `base64_decode` and `asn1`, each read into its own type
//! and written in one canonical spelling that reads back as itself.
//! Suricata 8's documentation is the specification: the pages "Payload
//! Keywords", "Base64 keywords" and "Differences From Snort". It has no
//! page on `asn1`, whose reading is said where it is made. Where the
//! documentation is silent the strict reading is taken and said at its
//! place, to be compared with Suricata in the lab.

use std::fmt;

use crate::integer::number;
use crate::refusal::Error;

/// The largest offset, position, multiplier or `post_offset`, in magnitude.
// The documentation is silent on the widths of offsets, positions,
// multipliers and `post_offset`; read as 16 bits, the strict reading.
const LARGEST_OFFSET: i64 = 65_535;

/// A number written in the rule, or the name of a variable that a
/// `byte_extract` or a `byte_math` before it stored.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Operand {
    /// A number, written in decimal.
    Number(i64),
    /// The name of a variable.
    Variable(String),
}

impl Operand {
    /// The operand `text` writes: a signed decimal number (an optional
    /// `-`, then digits) or a variable's name. The bounds of a number are
    /// each keyword's own.
    ///
    /// # Errors
    ///
    /// The text says why `text` is neither.
    pub(crate) fn read(text: &str) -> Result<Self, Error> {
        if text.starts_with(|character: char| character.is_ascii_digit() || character == '-') {
            let digits = text.strip_prefix('-').unwrap_or(text);
            if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(Error::Malformed(format!(
                    "{text:?} is no number: write decimal digits, a '-' before them for a negative one"
                )));
            }
            return text.parse().map(Self::Number).map_err(|_| {
                Error::Malformed(format!("{text:?} is out of range of a 64-bit number"))
            });
        }
        // The documentation is silent on the characters of a variable's
        // name; read as letters, digits, '_' and '.' (ET Open's
        // `SSL.Client_Hello.length`), the first no digit.
        if !text.is_empty()
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'.')
        {
            Ok(Self::Variable(text.to_owned()))
        } else {
            Err(Error::Malformed(format!(
                "{text:?} is neither a number nor a variable's name: a name holds letters, digits, '_' and '.'"
            )))
        }
    }

    /// The number, if the operand is one.
    #[must_use]
    pub(crate) const fn number(&self) -> Option<i64> {
        match self {
            Self::Number(value) => Some(*value),
            Self::Variable(_) => None,
        }
    }
}

impl fmt::Display for Operand {
    /// A number in decimal, a variable by its name.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Number(value) => write!(formatter, "{value}"),
            Self::Variable(name) => formatter.write_str(name),
        }
    }
}

/// The order of the bytes of a number read in binary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ByteOrder {
    /// `big`: the most significant byte at the lowest address.
    Big,
    /// `little`: the most significant byte at the highest address.
    Little,
    /// `dce`: the order the DCE module determines from the DCE/RPC request.
    Dce,
}

impl ByteOrder {
    /// The byte order `text` names.
    fn read(text: &str) -> Result<Self, Error> {
        match text {
            "big" => Ok(Self::Big),
            "little" => Ok(Self::Little),
            "dce" => Ok(Self::Dce),
            _ => Err(Error::Malformed(format!(
                "{text:?} is no byte order: big, little or dce"
            ))),
        }
    }
}

impl fmt::Display for ByteOrder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Big => "big",
            Self::Little => "little",
            Self::Dce => "dce",
        })
    }
}

/// The base of a number written as text (`string`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Base {
    /// `hex`: hexadecimal digits.
    Hexadecimal,
    /// `dec`: decimal digits.
    Decimal,
    /// `oct`: octal digits.
    Octal,
}

impl Base {
    /// The base `text` names.
    fn read(text: &str) -> Result<Self, Error> {
        match text {
            "hex" => Ok(Self::Hexadecimal),
            "dec" => Ok(Self::Decimal),
            "oct" => Ok(Self::Octal),
            _ => Err(Error::Malformed(format!(
                "{text:?} is no base of a string: hex, dec or oct"
            ))),
        }
    }
}

impl fmt::Display for Base {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Hexadecimal => "hex",
            Self::Decimal => "dec",
            Self::Octal => "oct",
        })
    }
}

/// How `byte_test` compares the number it read with its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Operator {
    /// `<`: less than.
    Less,
    /// `>`: greater than.
    Greater,
    /// `=`: equal.
    Equal,
    /// `<=`: less than or equal.
    LessOrEqual,
    /// `>=`: greater than or equal.
    GreaterOrEqual,
    /// `&`: bitwise AND.
    And,
    /// `^`: what the documentation calls bitwise OR.
    Or,
}

impl Operator {
    /// The operator `text` writes and whether a `!` negates it.
    fn read(text: &str) -> Result<(bool, Self), Error> {
        let (negated, symbol) = text
            .strip_prefix('!')
            .map_or((false, text), |symbol| (true, symbol));
        let operator = match symbol {
            "<" => Self::Less,
            ">" => Self::Greater,
            "=" => Self::Equal,
            "<=" => Self::LessOrEqual,
            ">=" => Self::GreaterOrEqual,
            "&" => Self::And,
            "^" => Self::Or,
            _ => {
                return Err(Error::Malformed(format!(
                    "{text:?} is no operator: <, >, =, <=, >=, & or ^, a ! before it to negate"
                )));
            }
        };
        Ok((negated, operator))
    }
}

impl fmt::Display for Operator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Less => "<",
            Self::Greater => ">",
            Self::Equal => "=",
            Self::LessOrEqual => "<=",
            Self::GreaterOrEqual => ">=",
            Self::And => "&",
            Self::Or => "^",
        })
    }
}

/// The operation of `byte_math` (`oper`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Arithmetic {
    /// `+`: addition.
    Add,
    /// `-`: subtraction.
    Subtract,
    /// `*`: multiplication.
    Multiply,
    /// `/`: division; by 0 it never matches.
    Divide,
    /// `<<`: a shift to the left.
    ShiftLeft,
    /// `>>`: a shift to the right.
    ShiftRight,
}

impl Arithmetic {
    /// The operation `text` names.
    fn read(text: &str) -> Result<Self, Error> {
        match text {
            "+" => Ok(Self::Add),
            "-" => Ok(Self::Subtract),
            "*" => Ok(Self::Multiply),
            "/" => Ok(Self::Divide),
            "<<" => Ok(Self::ShiftLeft),
            ">>" => Ok(Self::ShiftRight),
            _ => Err(Error::Malformed(format!(
                "{text:?} is no operator of byte_math: +, -, *, /, << or >>"
            ))),
        }
    }
}

impl fmt::Display for Arithmetic {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Add => "+",
            Self::Subtract => "-",
            Self::Multiply => "*",
            Self::Divide => "/",
            Self::ShiftLeft => "<<",
            Self::ShiftRight => ">>",
        })
    }
}

/// Where `byte_jump` jumps from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JumpStart {
    /// Where the detection pointer is: the default.
    Cursor,
    /// `from_beginning`: the beginning of the buffer.
    Beginning,
    /// `from_end`: the end of the buffer.
    End,
}

/// The boundary `byte_extract` rounds its value up to (`align`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Boundary {
    /// `align 2`: the next multiple of 2.
    Two,
    /// `align 4`: the next multiple of 4.
    Four,
}

impl Boundary {
    /// The boundary `text` names.
    fn read(text: &str) -> Result<Self, Error> {
        match text {
            "2" => Ok(Self::Two),
            "4" => Ok(Self::Four),
            _ => Err(Error::Malformed(format!(
                "{text:?} is no alignment: 2 or 4"
            ))),
        }
    }
}

impl fmt::Display for Boundary {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Two => "2",
            Self::Four => "4",
        })
    }
}

/// Where `asn1` begins to decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Asn1Offset {
    /// `absolute_offset`: this many bytes from the beginning of the buffer.
    Absolute(u16),
    /// `relative_offset`: this many bytes after the last match.
    Relative(u16),
}

/// `byte_test`: a number read from the buffer, compared with a value.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ByteTest {
    /// How many bytes are read, or the variable that says it.
    pub bytes: Operand,
    /// Whether a `!` negates the operator.
    pub negated: bool,
    /// How the number is compared with the value.
    pub operator: Operator,
    /// What the number is compared with.
    pub value: Operand,
    /// Where the bytes begin.
    pub offset: Operand,
    /// Whether the offset counts from the last match (`relative`).
    pub relative: bool,
    /// The byte order of a binary number, if one is given.
    pub byte_order: Option<ByteOrder>,
    /// The base of a number written as text (`string`), if it is one.
    pub string: Option<Base>,
    /// The mask applied to the number before it is compared (`bitmask`).
    pub bitmask: Option<u32>,
}

impl ByteTest {
    /// The `byte_test` that `text` writes.
    ///
    /// # Errors
    ///
    /// The text says why `text` is none.
    pub(crate) fn read(text: &str) -> Result<Self, Error> {
        let mut parts = text.split(',').map(str::trim);
        let bytes = operand(
            required(&mut parts, "number of bytes")?,
            0,
            10,
            "number of bytes",
        )?;
        let (negated, operator) = Operator::read(required(&mut parts, "operator")?)?;
        let value = test_value(required(&mut parts, "value")?)?;
        let offset = operand(
            required(&mut parts, "offset")?,
            -LARGEST_OFFSET,
            LARGEST_OFFSET,
            "offset",
        )?;
        let mut shared = Shared::default();
        while let Some(part) = parts.next() {
            if !shared.take(part, &mut parts)? {
                return Err(unknown(part, "byte_test"));
            }
        }
        // The documentation is silent on 0 bytes; ET Open tests a decimal
        // string of 0 bytes, so 0 is read with `string` alone.
        check_bytes(bytes.number(), shared.string, shared.string.is_some())?;
        check_order(shared.byte_order, shared.string)?;
        check_offset(offset.number(), shared.relative)?;
        Ok(Self {
            bytes,
            negated,
            operator,
            value,
            offset,
            relative: shared.relative,
            byte_order: shared.byte_order,
            string: shared.string,
            bitmask: shared.bitmask,
        })
    }
}

impl fmt::Display for ByteTest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let negation = if self.negated { "!" } else { "" };
        let Self {
            bytes,
            operator,
            value,
            offset,
            ..
        } = self;
        write!(formatter, "{bytes},{negation}{operator},{value},{offset}")?;
        write_shared(formatter, self.relative, self.byte_order, self.string)?;
        write_bitmask(formatter, self.bitmask)
    }
}

/// `byte_jump`: a number read from the buffer, the detection pointer
/// moved by it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ByteJump {
    /// How many bytes are read, or the variable that says it.
    pub bytes: Operand,
    /// Where the bytes begin.
    pub offset: Operand,
    /// Whether the offset counts from the last match (`relative`).
    pub relative: bool,
    /// What the number is multiplied by (`multiplier`), if anything.
    pub multiplier: Option<u16>,
    /// The byte order of a binary number, if one is given.
    pub byte_order: Option<ByteOrder>,
    /// The base of a number written as text (`string`), if it is one.
    pub string: Option<Base>,
    /// Whether the number is rounded up to the next 32-bit boundary (`align`).
    pub align: bool,
    /// Where the jump starts.
    pub start: JumpStart,
    /// How far the pointer moves after the jump (`post_offset`), if at all.
    pub post_offset: Option<i32>,
    /// The mask applied to the number before the jump (`bitmask`).
    pub bitmask: Option<u32>,
}

impl ByteJump {
    /// The `byte_jump` that `text` writes.
    ///
    /// # Errors
    ///
    /// The text says why `text` is none.
    pub(crate) fn read(text: &str) -> Result<Self, Error> {
        let mut parts = text.split(',').map(str::trim);
        let bytes = operand(
            required(&mut parts, "number of bytes")?,
            0,
            10,
            "number of bytes",
        )?;
        let offset = operand(
            required(&mut parts, "offset")?,
            -LARGEST_OFFSET,
            LARGEST_OFFSET,
            "offset",
        )?;
        let mut shared = Shared::default();
        let mut jump = JumpParts::default();
        while let Some(part) = parts.next() {
            if !shared.take(part, &mut parts)? && !jump.take(part)? {
                return Err(unknown(part, "byte_jump"));
            }
        }
        // The documentation's own example jumps by 0 bytes
        // (`byte_jump:0,0, from_end, post_offset -8`): read as allowed.
        check_bytes(bytes.number(), shared.string, true)?;
        // The documentation is silent on a byte order beside `string`; ET
        // Open writes `little,string,hex` in a `byte_jump`, read as allowed
        // here and refused in the other keywords.
        check_offset(offset.number(), shared.relative)?;
        let start = jump.start()?;
        Ok(Self {
            bytes,
            offset,
            relative: shared.relative,
            multiplier: jump.multiplier,
            byte_order: shared.byte_order,
            string: shared.string,
            align: jump.align,
            start,
            post_offset: jump.post_offset,
            bitmask: shared.bitmask,
        })
    }
}

impl fmt::Display for ByteJump {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{},{}", self.bytes, self.offset)?;
        write_shared(formatter, self.relative, self.byte_order, self.string)?;
        if let Some(multiplier) = self.multiplier {
            write!(formatter, ",multiplier {multiplier}")?;
        }
        if self.align {
            formatter.write_str(",align")?;
        }
        match self.start {
            JumpStart::Cursor => {}
            JumpStart::Beginning => formatter.write_str(",from_beginning")?,
            JumpStart::End => formatter.write_str(",from_end")?,
        }
        if let Some(post_offset) = self.post_offset {
            write!(formatter, ",post_offset {post_offset}")?;
        }
        write_bitmask(formatter, self.bitmask)
    }
}

/// `byte_extract`: a number read from the buffer, stored in a variable.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ByteExtract {
    /// How many bytes are read.
    pub bytes: u8,
    /// Where the bytes begin.
    pub offset: i32,
    /// The variable the number is stored in.
    pub name: String,
    /// Whether the offset counts from the last match (`relative`).
    pub relative: bool,
    /// The byte order of a binary number, if one is given.
    pub byte_order: Option<ByteOrder>,
    /// The base of a number written as text (`string`), if it is one.
    pub string: Option<Base>,
    /// What the number is multiplied by (`multiplier`), if anything.
    pub multiplier: Option<u16>,
    /// The boundary the number is rounded up to (`align`), if any.
    pub align: Option<Boundary>,
}

impl ByteExtract {
    /// The `byte_extract` that `text` writes.
    ///
    /// # Errors
    ///
    /// The text says why `text` is none.
    pub(crate) fn read(text: &str) -> Result<Self, Error> {
        let mut parts = text.split(',').map(str::trim);
        // The documentation is silent on 0 bytes to extract; read as refused.
        let bytes: u8 = integer(
            required(&mut parts, "number of bytes")?,
            1,
            10,
            "number of bytes",
        )?;
        let offset: i32 = integer(
            required(&mut parts, "offset")?,
            -LARGEST_OFFSET,
            LARGEST_OFFSET,
            "offset",
        )?;
        let name = variable_name(required(&mut parts, "variable's name")?)?;
        let mut shared = Shared::default();
        let (mut multiplier, mut align) = (None, None);
        while let Some(part) = parts.next() {
            if shared.take(part, &mut parts)? {
                continue;
            }
            match split_word(part) {
                ("multiplier", Some(value)) => {
                    once(&mut multiplier, read_multiplier(value)?, part, "multiplier")?;
                }
                ("align", Some(value)) => {
                    once(&mut align, Boundary::read(value)?, part, "alignment")?;
                }
                _ => return Err(unknown(part, "byte_extract")),
            }
        }
        // The documentation is silent on a bitmask for `byte_extract`: its
        // format names none. Read as refused.
        if shared.bitmask.is_some() {
            return Err(Error::Malformed("byte_extract takes no bitmask".to_owned()));
        }
        check_bytes(Some(i64::from(bytes)), shared.string, false)?;
        check_order(shared.byte_order, shared.string)?;
        check_offset(Some(i64::from(offset)), shared.relative)?;
        Ok(Self {
            bytes,
            offset,
            name,
            relative: shared.relative,
            byte_order: shared.byte_order,
            string: shared.string,
            multiplier,
            align,
        })
    }
}

impl fmt::Display for ByteExtract {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{},{},{}", self.bytes, self.offset, self.name)?;
        write_shared(formatter, self.relative, self.byte_order, self.string)?;
        if let Some(multiplier) = self.multiplier {
            write!(formatter, ",multiplier {multiplier}")?;
        }
        if let Some(align) = self.align {
            write!(formatter, ",align {align}")?;
        }
        Ok(())
    }
}

/// `byte_math`: a number read from the buffer, an operation applied, the
/// result stored in a variable.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ByteMath {
    /// How many bytes are read, or the variable that says it.
    pub bytes: Operand,
    /// Where the bytes begin.
    pub offset: i32,
    /// The operation (`oper`).
    pub operator: Arithmetic,
    /// The other operand (`rvalue`): a number or a variable.
    pub rvalue: Operand,
    /// The variable the result is stored in (`result`).
    pub result: String,
    /// Whether the offset counts from the last match (`relative`).
    pub relative: bool,
    /// The byte order of a binary number (`endian` or `dce`), if one is given.
    pub byte_order: Option<ByteOrder>,
    /// The base of a number written as text (`string`), if it is one.
    pub string: Option<Base>,
    /// The mask applied to the number before the operation (`bitmask`).
    pub bitmask: Option<u32>,
}

impl ByteMath {
    /// The `byte_math` that `text` writes.
    ///
    /// # Errors
    ///
    /// The text says why `text` is none.
    pub(crate) fn read(text: &str) -> Result<Self, Error> {
        let mut parts = MathParts::default();
        for part in text.split(',').map(str::trim) {
            parts.take(part)?;
        }
        let missing = |what: &str| format!("byte_math names no {what}");
        let bytes = parts.bytes.ok_or_else(|| missing("bytes"))?;
        let offset = parts.offset.ok_or_else(|| missing("offset"))?;
        let operator = parts.operator.ok_or_else(|| missing("oper"))?;
        let rvalue = parts.rvalue.ok_or_else(|| missing("rvalue"))?;
        let result = parts.result.ok_or_else(|| missing("result"))?;
        // The documentation: a shift by 64 or more gives 0, and a rule
        // giving such a number loads with a warning unless the keyword is
        // strict. Read as strict: refused.
        if matches!(operator, Arithmetic::ShiftLeft | Arithmetic::ShiftRight)
            && let Some(count) = rvalue.number()
            && count >= 64
        {
            return Err(Error::Malformed(format!(
                "a shift by {count} bits always gives 0: the rvalue of a shift is below 64"
            )));
        }
        // The documentation is silent on 0 bytes; read as refused.
        check_bytes(bytes.number(), parts.string, false)?;
        check_order(parts.byte_order, parts.string)?;
        check_offset(Some(i64::from(offset)), parts.relative)?;
        Ok(Self {
            bytes,
            offset,
            operator,
            rvalue,
            result,
            relative: parts.relative,
            byte_order: parts.byte_order,
            string: parts.string,
            bitmask: parts.bitmask,
        })
    }
}

impl fmt::Display for ByteMath {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self {
            bytes,
            offset,
            operator,
            rvalue,
            result,
            ..
        } = self;
        let shown = format!("bytes {bytes},offset {offset},oper {operator},rvalue {rvalue}");
        write!(formatter, "{shown},result {result}")?;
        if self.relative {
            formatter.write_str(",relative")?;
        }
        match self.byte_order {
            Some(ByteOrder::Dce) => formatter.write_str(",dce")?,
            Some(order) => write!(formatter, ",endian {order}")?,
            None => {}
        }
        if let Some(base) = self.string {
            write!(formatter, ",string {base}")?;
        }
        write_bitmask(formatter, self.bitmask)
    }
}

/// `isdataat`: whether the buffer holds a byte at a position.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DataAt {
    /// Whether a `!` negates it: no byte there.
    pub negated: bool,
    /// The position, or the variable that says it.
    pub position: Operand,
    /// Whether the position counts from the last match (`relative`).
    pub relative: bool,
}

impl DataAt {
    /// The `isdataat` that `text` writes. `rawbytes` is read and left out:
    /// the documentation says it has no effect.
    ///
    /// # Errors
    ///
    /// The text says why `text` is none.
    pub(crate) fn read(text: &str) -> Result<Self, Error> {
        let mut parts = text.split(',').map(str::trim);
        let first = required(&mut parts, "position")?;
        let (negated, position) = first
            .strip_prefix('!')
            .map_or((false, first), |position| (true, position));
        let position = operand(position, 0, LARGEST_OFFSET, "position")?;
        let (mut relative, mut rawbytes) = (false, false);
        for part in parts {
            match part {
                "relative" => flag(&mut relative, part)?,
                "rawbytes" => flag(&mut rawbytes, part)?,
                _ => return Err(unknown(part, "isdataat")),
            }
        }
        Ok(Self {
            negated,
            position,
            relative,
        })
    }
}

impl fmt::Display for DataAt {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let negation = if self.negated { "!" } else { "" };
        write!(formatter, "{negation}{}", self.position)?;
        if self.relative {
            formatter.write_str(",relative")?;
        }
        Ok(())
    }
}

/// `base64_decode`: a part of the buffer decoded from base64 for
/// `base64_data`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Base64Decode {
    /// How many bytes are decoded (`bytes`), at most 64 KiB; to the end
    /// of the buffer if none is given.
    pub bytes: Option<u32>,
    /// How many bytes are skipped before decoding (`offset`).
    pub offset: u16,
    /// Whether the offset counts from the last match (`relative`).
    pub relative: bool,
}

impl Base64Decode {
    /// The `base64_decode` that `text` writes; each part may be left out,
    /// all of them too.
    ///
    /// # Errors
    ///
    /// The text says why `text` is none.
    pub(crate) fn read(text: &str) -> Result<Self, Error> {
        let mut decode = Self {
            bytes: None,
            offset: 0,
            relative: false,
        };
        if text.is_empty() {
            return Ok(decode);
        }
        let mut offset: Option<u16> = None;
        for part in text.split(',').map(str::trim) {
            match split_word(part) {
                // The documentation limits `bytes` to 64 KiB and is silent
                // on 0; read as refused.
                ("bytes", Some(value)) => once(
                    &mut decode.bytes,
                    integer(value, 1, 65_536, "bytes")?,
                    part,
                    "bytes",
                )?,
                ("offset", Some(value)) => once(
                    &mut offset,
                    integer(value, 0, LARGEST_OFFSET, "offset")?,
                    part,
                    "offset",
                )?,
                ("relative", None) => flag(&mut decode.relative, part)?,
                _ => return Err(unknown(part, "base64_decode")),
            }
        }
        decode.offset = offset.unwrap_or_default();
        Ok(decode)
    }
}

impl fmt::Display for Base64Decode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts = Vec::new();
        if let Some(bytes) = self.bytes {
            parts.push(format!("bytes {bytes}"));
        }
        if self.offset != 0 {
            parts.push(format!("offset {}", self.offset));
        }
        if self.relative {
            parts.push("relative".to_owned());
        }
        formatter.write_str(&parts.join(","))
    }
}

/// `asn1`: the ASN.1 objects of the buffer checked for the flaws named.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Asn1 {
    /// `bitstring_overflow`: a bit string longer than its length says.
    pub bitstring_overflow: bool,
    /// `double_overflow`: a real number too long to hold.
    pub double_overflow: bool,
    /// `oversize_length`: an object longer than this.
    pub oversize_length: Option<u32>,
    /// Where decoding begins, if not at the beginning of the buffer.
    pub offset: Option<Asn1Offset>,
}

impl Asn1 {
    /// The `asn1` that `text` writes.
    ///
    /// # Errors
    ///
    /// The text says why `text` is none.
    pub(crate) fn read(text: &str) -> Result<Self, Error> {
        // The documentation has no page on `asn1`; read as the options ET
        // Open writes (`bitstring_overflow`, `double_overflow`,
        // `oversize_length`, `relative_offset`) and `absolute_offset`
        // beside them, each once, one offset at most, no offset negative,
        // and at least one flaw named.
        let mut asn1 = Self {
            bitstring_overflow: false,
            double_overflow: false,
            oversize_length: None,
            offset: None,
        };
        for part in text.split(',').map(str::trim) {
            match split_word(part) {
                ("bitstring_overflow", None) => flag(&mut asn1.bitstring_overflow, part)?,
                ("double_overflow", None) => flag(&mut asn1.double_overflow, part)?,
                ("oversize_length", Some(value)) => {
                    once(
                        &mut asn1.oversize_length,
                        integer(value, 0, i64::from(u32::MAX), "oversize_length")?,
                        part,
                        "length",
                    )?;
                }
                ("absolute_offset", Some(value)) => {
                    once(
                        &mut asn1.offset,
                        Asn1Offset::Absolute(integer(value, 0, LARGEST_OFFSET, "offset")?),
                        part,
                        "offset",
                    )?;
                }
                ("relative_offset", Some(value)) => {
                    once(
                        &mut asn1.offset,
                        Asn1Offset::Relative(integer(value, 0, LARGEST_OFFSET, "offset")?),
                        part,
                        "offset",
                    )?;
                }
                _ => return Err(unknown(part, "asn1")),
            }
        }
        if !asn1.bitstring_overflow && !asn1.double_overflow && asn1.oversize_length.is_none() {
            return Err(Error::Malformed("asn1 names nothing to look for: bitstring_overflow, double_overflow or oversize_length".to_owned()));
        }
        Ok(asn1)
    }
}

impl fmt::Display for Asn1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts = Vec::new();
        if self.bitstring_overflow {
            parts.push("bitstring_overflow".to_owned());
        }
        if self.double_overflow {
            parts.push("double_overflow".to_owned());
        }
        if let Some(length) = self.oversize_length {
            parts.push(format!("oversize_length {length}"));
        }
        match self.offset {
            Some(Asn1Offset::Absolute(offset)) => parts.push(format!("absolute_offset {offset}")),
            Some(Asn1Offset::Relative(offset)) => parts.push(format!("relative_offset {offset}")),
            None => {}
        }
        formatter.write_str(&parts.join(","))
    }
}

/// The parts `byte_test`, `byte_jump` and `byte_extract` share.
#[derive(Debug, Default)]
struct Shared {
    /// `relative`.
    relative: bool,
    /// `big`, `little` or `dce`.
    byte_order: Option<ByteOrder>,
    /// `string` and the base after it.
    string: Option<Base>,
    /// `bitmask` and its mask.
    bitmask: Option<u32>,
}

impl Shared {
    /// Takes `part` if it is a shared one; `string` takes its base from
    /// `rest`. False if `part` is none of them.
    fn take<'t>(
        &mut self,
        part: &str,
        rest: &mut impl Iterator<Item = &'t str>,
    ) -> Result<bool, Error> {
        match split_word(part) {
            ("relative", None) => flag(&mut self.relative, part)?,
            (word @ ("big" | "little" | "dce"), None) => once(
                &mut self.byte_order,
                ByteOrder::read(word)?,
                part,
                "byte order",
            )?,
            ("string", None) => {
                // `byte_extract`'s format writes the base as optional; the
                // documentation is silent on the base then. Read as refused.
                let base = rest.next().ok_or_else(|| {
                    "\"string\" names no base after it: hex, dec or oct".to_owned()
                })?;
                once(&mut self.string, Base::read(base)?, part, "string")?;
            }
            ("bitmask", Some(value)) => once(&mut self.bitmask, mask(value)?, part, "bitmask")?,
            _ => return Ok(false),
        }
        Ok(true)
    }
}

/// The parts of `byte_jump` alone.
#[derive(Debug, Default)]
struct JumpParts {
    /// `multiplier`.
    multiplier: Option<u16>,
    /// `align`.
    align: bool,
    /// `from_beginning`.
    from_beginning: bool,
    /// `from_end`.
    from_end: bool,
    /// `post_offset`.
    post_offset: Option<i32>,
}

impl JumpParts {
    /// Takes `part` if it is one of `byte_jump`'s own; false if not.
    fn take(&mut self, part: &str) -> Result<bool, Error> {
        match split_word(part) {
            ("multiplier", Some(value)) => once(
                &mut self.multiplier,
                read_multiplier(value)?,
                part,
                "multiplier",
            )?,
            ("align", None) => flag(&mut self.align, part)?,
            ("from_beginning", None) => flag(&mut self.from_beginning, part)?,
            ("from_end", None) => flag(&mut self.from_end, part)?,
            ("post_offset", Some(value)) => {
                once(
                    &mut self.post_offset,
                    integer(value, -LARGEST_OFFSET, LARGEST_OFFSET, "post_offset")?,
                    part,
                    "post_offset",
                )?;
            }
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Where the jump starts; never both from the beginning and the end.
    fn start(&self) -> Result<JumpStart, Error> {
        match (self.from_beginning, self.from_end) {
            (true, true) => Err(Error::Malformed(
                "from_beginning with from_end: a jump starts at one place".to_owned(),
            )),
            (true, false) => Ok(JumpStart::Beginning),
            (false, true) => Ok(JumpStart::End),
            (false, false) => Ok(JumpStart::Cursor),
        }
    }
}

/// The parts of `byte_math`, each named by its word.
#[derive(Debug, Default)]
struct MathParts {
    /// `bytes`.
    bytes: Option<Operand>,
    /// `offset`.
    offset: Option<i32>,
    /// `oper`.
    operator: Option<Arithmetic>,
    /// `rvalue`.
    rvalue: Option<Operand>,
    /// `result`.
    result: Option<String>,
    /// `relative`.
    relative: bool,
    /// `endian` or `dce`.
    byte_order: Option<ByteOrder>,
    /// `string`.
    string: Option<Base>,
    /// `bitmask`.
    bitmask: Option<u32>,
}

impl MathParts {
    /// Takes `part`, refusing one `byte_math` does not have or has already
    /// ("Differences From Snort": a repeated part is refused).
    fn take(&mut self, part: &str) -> Result<(), Error> {
        // The documentation is silent on the order of the named parts;
        // read in any order, each once.
        match split_word(part) {
            ("bytes", Some(value)) => once(
                &mut self.bytes,
                operand(value, 0, 10, "number of bytes")?,
                part,
                "number of bytes",
            ),
            // The documentation lets a variable stand for `rvalue` alone,
            // not for `offset`.
            ("offset", Some(value)) => once(
                &mut self.offset,
                integer(value, -LARGEST_OFFSET, LARGEST_OFFSET, "offset")?,
                part,
                "offset",
            ),
            ("oper", Some(value)) => once(
                &mut self.operator,
                Arithmetic::read(value)?,
                part,
                "operator",
            ),
            ("rvalue", Some(value)) => once(
                &mut self.rvalue,
                operand(value, 0, i64::from(u32::MAX), "rvalue")?,
                part,
                "rvalue",
            ),
            ("result", Some(value)) => {
                once(&mut self.result, variable_name(value)?, part, "result")
            }
            ("relative", None) => flag(&mut self.relative, part),
            ("endian", Some(value)) => once(
                &mut self.byte_order,
                ByteOrder::read(value)?,
                part,
                "byte order",
            ),
            ("dce", None) => once(&mut self.byte_order, ByteOrder::Dce, part, "byte order"),
            ("string", Some(value)) => once(&mut self.string, Base::read(value)?, part, "string"),
            ("bitmask", Some(value)) => once(&mut self.bitmask, mask(value)?, part, "bitmask"),
            _ => Err(unknown(part, "byte_math")),
        }
    }
}

/// A part's word and the value after its first space, if any.
fn split_word(part: &str) -> (&str, Option<&str>) {
    part.split_once(' ').map_or((part, None), |(word, value)| {
        (word, Some(value.trim_start()))
    })
}

/// The next of `parts`, refused if it is missing or empty.
fn required<'t>(parts: &mut impl Iterator<Item = &'t str>, what: &str) -> Result<&'t str, Error> {
    parts
        .next()
        .filter(|part| !part.is_empty())
        .ok_or_else(|| Error::Malformed(format!("the {what} is missing")))
}

/// Why `part` is refused: no part of `keyword`.
fn unknown(part: &str, keyword: &str) -> Error {
    Error::Malformed(format!("{part:?} is no part of {keyword}"))
}

/// `value` into `slot`, refused if the slot holds one.
// The documentation refuses a repeated part of `byte_math` ("Differences
// From Snort") and is silent on the others; read as refused everywhere.
fn once<T>(slot: &mut Option<T>, value: T, part: &str, what: &str) -> Result<(), Error> {
    if slot.is_some() {
        return Err(Error::Malformed(format!(
            "{part:?}: the {what} is given already"
        )));
    }
    *slot = Some(value);
    Ok(())
}

/// The flag `slot` set, refused if it is set already.
fn flag(slot: &mut bool, part: &str) -> Result<(), Error> {
    if *slot {
        return Err(Error::Malformed(format!("{part:?} is given twice")));
    }
    *slot = true;
    Ok(())
}

/// `value` if it lies from `low` to `high`.
fn within(value: i64, low: i64, high: i64, what: &str) -> Result<i64, Error> {
    if (low..=high).contains(&value) {
        Ok(value)
    } else {
        Err(Error::Malformed(format!(
            "{value} is out of range for the {what}: {low} to {high}"
        )))
    }
}

/// An operand whose number lies from `low` to `high`.
fn operand(text: &str, low: i64, high: i64, what: &str) -> Result<Operand, Error> {
    let operand = Operand::read(text)?;
    if let Some(value) = operand.number() {
        within(value, low, high, what)?;
    }
    Ok(operand)
}

/// A number from `low` to `high` where no variable may stand.
fn integer<N: TryFrom<i64>>(text: &str, low: i64, high: i64, what: &str) -> Result<N, Error> {
    let Operand::Number(value) = Operand::read(text)? else {
        return Err(Error::Malformed(format!(
            "the {what} is a number here, never the variable {text:?}"
        )));
    };
    let value = within(value, low, high, what)?;
    let out_of_range = Error::Malformed(format!("{value} is out of range for the {what}"));
    N::try_from(value).map_err(|_| out_of_range)
}

/// A number written in decimal or `0x` hexadecimal, at most `bits` wide:
/// the integer grammar's numbers without its units.
fn unsigned(text: &str, bits: u32, what: &str) -> Result<u64, Error> {
    let (digits, hexadecimal) = text
        .strip_prefix("0x")
        .map_or((text, false), |digits| (digits, true));
    let written = !digits.is_empty()
        && digits.bytes().all(|byte| {
            if hexadecimal {
                byte.is_ascii_hexdigit()
            } else {
                byte.is_ascii_digit()
            }
        });
    if !written {
        return Err(Error::Malformed(format!(
            "{text:?} is no {what}: write decimal digits or 0x and hexadecimal ones"
        )));
    }
    number(text, bits)
}

/// `byte_test`'s value: "hex or decimal accepted", or a variable.
// The documentation is silent on the width of the value; read as 63
// bits, the largest a signed 64-bit number holds.
fn test_value(text: &str) -> Result<Operand, Error> {
    if text.starts_with(|character: char| character.is_ascii_digit()) {
        // 63 bits always fit a signed 64-bit number.
        let value = unsigned(text, 63, "value")?;
        return Ok(Operand::Number(i64::try_from(value).unwrap_or(i64::MAX)));
    }
    operand(text, 0, i64::MAX, "value")
}

/// A bitmask: decimal or hexadecimal, 32 bits, never 0.
// The documentation is silent on the width and the spelling of a bitmask
// and on a bitmask of 0 (which keeps no bit and has no last set bit to
// shift by); read as 32 bits, decimal or 0x hexadecimal, 0 refused.
fn mask(text: &str) -> Result<u32, Error> {
    let value = unsigned(text, 32, "bitmask")?;
    if value == 0 {
        return Err(Error::Malformed("the bitmask 0 keeps no bit".to_owned()));
    }
    // 32 bits always fit: `unsigned` read at most that many.
    Ok(u32::try_from(value).unwrap_or(u32::MAX))
}

/// A multiplier: from 1 to the largest offset.
// The documentation is silent on a multiplier of 0; read as refused.
fn read_multiplier(text: &str) -> Result<u16, Error> {
    integer(text, 1, LARGEST_OFFSET, "multiplier")
}

/// The name of a variable `byte_extract` or `byte_math` stores.
fn variable_name(text: &str) -> Result<String, Error> {
    match Operand::read(text) {
        Ok(Operand::Variable(name)) => Ok(name),
        _ => Err(Error::Malformed(format!(
            "{text:?} is no variable name: a name holds letters, digits, '_' and '.', and begins with no digit"
        ))),
    }
}

/// A number of bytes held to what a number of that kind may have; 0 only
/// where `zero` allows it.
// The documentation is silent on the largest number of bytes; read as 10
// for a number written as text and 8 (64 bits) for a binary one.
fn check_bytes(count: Option<i64>, string: Option<Base>, zero: bool) -> Result<(), Error> {
    match (count, string) {
        (Some(0), _) if !zero => Err(Error::Malformed("0 bytes hold no number".to_owned())),
        (Some(count), None) if count > 8 => Err(Error::Malformed(format!(
            "{count} bytes are more than the 8 of a binary number"
        ))),
        _ => Ok(()),
    }
}

/// No byte order beside `string`.
// The documentation is silent on a byte order beside `string`; read as
// refused (but in `byte_jump`, where ET Open writes one).
fn check_order(byte_order: Option<ByteOrder>, string: Option<Base>) -> Result<(), Error> {
    if let (Some(order), Some(base)) = (byte_order, string) {
        return Err(Error::Malformed(format!(
            "{order} with string {base}: a number written as text has no byte order"
        )));
    }
    Ok(())
}

/// No negative offset but a relative one.
// The documentation is silent on a negative offset; ET Open writes them
// with `relative` alone, read as allowed there and refused elsewhere.
fn check_offset(offset: Option<i64>, relative: bool) -> Result<(), Error> {
    match offset {
        Some(value) if value < 0 && !relative => Err(Error::Malformed(format!(
            "the offset {value} lies before the buffer: a negative offset needs relative"
        ))),
        _ => Ok(()),
    }
}

/// `relative`, the byte order and `string` with its base, as
/// `byte_test`, `byte_jump` and `byte_extract` write them.
fn write_shared(
    formatter: &mut fmt::Formatter<'_>,
    relative: bool,
    byte_order: Option<ByteOrder>,
    string: Option<Base>,
) -> Result<(), fmt::Error> {
    if relative {
        formatter.write_str(",relative")?;
    }
    if let Some(order) = byte_order {
        write!(formatter, ",{order}")?;
    }
    if let Some(base) = string {
        write!(formatter, ",string,{base}")?;
    }
    Ok(())
}

/// The bitmask, in hexadecimal.
fn write_bitmask(
    formatter: &mut fmt::Formatter<'_>,
    bitmask: Option<u32>,
) -> Result<(), fmt::Error> {
    if let Some(mask) = bitmask {
        write!(formatter, ",bitmask 0x{mask:x}")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        Arithmetic, Asn1, Asn1Offset, Base, Base64Decode, Boundary, ByteExtract, ByteJump,
        ByteMath, ByteOrder, ByteTest, DataAt, JumpStart, Operand, Operator,
    };

    /// Each text reads, is written in its canonical spelling, and the
    /// spelling reads as the same value.
    fn writes_canonically<T: std::fmt::Display + std::fmt::Debug + PartialEq>(
        read: fn(&str) -> Result<T, crate::refusal::Error>,
        cases: &[(&str, &str)],
    ) {
        for &(text, canonical) in cases {
            let value = read(text);
            assert_eq!(
                value.as_ref().map(|written| format!("{written}")),
                Ok(canonical.to_owned()),
                "{text}"
            );
            assert_eq!(read(canonical), value, "{text}");
        }
    }

    /// Verifies: REQ-IDS-3. Technique: partition. Oracle: specification.
    /// Every form of `byte_test` and `byte_jump` that ET Open's enabled
    /// rules write reads, in each its canonical spelling, and the
    /// documentation's examples too (Suricata 8, "Payload Keywords").
    #[test]
    fn every_form_of_byte_test_and_byte_jump_et_open_writes_reads() {
        writes_canonically(
            ByteTest::read,
            &[
                ("1,&,128,6,relative", "1,&,128,6,relative"),
                ("1,!&,128,6,relative", "1,!&,128,6,relative"),
                ("0,=,0,0,string,dec", "0,=,0,0,string,dec"),
                ("4,>,1024,0,little", "4,>,1024,0,little"),
                (
                    "1,!=,0x20,0,string,hex,relative",
                    "1,!=,32,0,relative,string,hex",
                ),
                (
                    "1, >, 0, 0, relative, string, dec",
                    "1,>,0,0,relative,string,dec",
                ),
                (
                    "1, <, 2, 0, relative, string, dec",
                    "1,<,2,0,relative,string,dec",
                ),
                ("2,^,1,5,relative", "2,^,1,5,relative"),
                ("1,!&,0x80,0,relative,big", "1,!&,128,0,relative,big"),
                ("4,>,32,-16,relative,little", "4,>,32,-16,relative,little"),
                (
                    "1,!=,Dridex.Pivot,0,relative",
                    "1,!=,Dridex.Pivot,0,relative",
                ),
                (
                    "2,>,SSL.Client_Hello.length,0,relative",
                    "2,>,SSL.Client_Hello.length,0,relative",
                ),
                (
                    "0,>=,33554431,0,string,dec,relative",
                    "0,>=,33554431,0,relative,string,dec",
                ),
                ("0,<=,400,0,string,dec", "0,<=,400,0,string,dec"),
                ("1,>,0x29,-7,relative", "1,>,41,-7,relative"),
                (
                    "2,<,0x21,0,relative,string,hex",
                    "2,<,33,0,relative,string,hex",
                ),
                (
                    "5,>,256,0,string,dec,relative",
                    "5,>,256,0,relative,string,dec",
                ),
                ("4,=,0,4,relative,big", "4,=,0,4,relative,big"),
                ("2,=,0x01,0", "2,=,1,0"),
                ("2,<,536,0,big,relative", "2,<,536,0,relative,big"),
                (
                    "4,=,1337,1,relative,string,dec",
                    "4,=,1337,1,relative,string,dec",
                ),
                ("2, =, var, 13", "2,=,var,13"),
            ],
        );
        writes_canonically(
            ByteJump::read,
            &[
                (
                    "2,-17,relative,from_beginning,little",
                    "2,-17,relative,little,from_beginning",
                ),
                ("2,0,little,relative", "2,0,relative,little"),
                ("4,4,relative,align", "4,4,relative,align"),
                (
                    "4,-10,relative,little,from_beginning, post_offset -1",
                    "4,-10,relative,little,from_beginning,post_offset -1",
                ),
                ("0,0,relative,post_offset -5", "0,0,relative,post_offset -5"),
                ("0,0,from_end,post_offset -4", "0,0,from_end,post_offset -4"),
                (
                    "8,114,relative,multiplier 2,little,string,hex",
                    "8,114,relative,little,string,hex,multiplier 2",
                ),
                ("0,0,string,dec", "0,0,string,dec"),
                (
                    "4,0, little, from_beginning, post_offset 3",
                    "4,0,little,from_beginning,post_offset 3",
                ),
                ("4,86,little,align,relative", "4,86,relative,little,align"),
                ("1,0, from_beginning", "1,0,from_beginning"),
                ("3,0,relative,big", "3,0,relative,big"),
                ("4,0, post_offset -1", "4,0,post_offset -1"),
                ("2,0", "2,0"),
                (
                    "0,0, from_end, post_offset -8",
                    "0,0,from_end,post_offset -8",
                ),
            ],
        );
    }

    /// Verifies: REQ-IDS-3. Technique: partition. Oracle: specification.
    /// Every form of `byte_extract`, `byte_math`, `isdataat`,
    /// `base64_decode` and `asn1` that ET Open's enabled rules write reads,
    /// in each its canonical spelling, and the documentation's examples
    /// too (Suricata 8, "Payload Keywords", "Base64 keywords").
    #[test]
    fn every_form_of_the_other_keywords_et_open_writes_reads() {
        writes_canonically(
            ByteExtract::read,
            &[
                ("1,15,data_len", "1,15,data_len"),
                ("1,0,orglen,relative", "1,0,orglen,relative"),
                ("4,0,compressed_size,little", "4,0,compressed_size,little"),
                (
                    "3,0,SSL.Client_Hello.length,relative",
                    "3,0,SSL.Client_Hello.length,relative",
                ),
                ("8,896,byte0", "8,896,byte0"),
                (
                    "4,4,config_len,relative,little",
                    "4,4,config_len,relative,little",
                ),
                (
                    "1, 0, extracted_val, relative",
                    "1,0,extracted_val,relative",
                ),
            ],
        );
        writes_canonically(
            ByteMath::read,
            &[
                (
                    "bytes 4, offset 0,oper +,rvalue 6,result length,relative",
                    "bytes 4,offset 0,oper +,rvalue 6,result length,relative",
                ),
                (
                    "bytes 1, offset 1, oper +, rvalue extracted_val, result var",
                    "bytes 1,offset 1,oper +,rvalue extracted_val,result var",
                ),
            ],
        );
        writes_canonically(
            DataAt::read,
            &[
                ("!1,relative", "!1,relative"),
                ("4,relative", "4,relative"),
                ("2049", "2049"),
                ("!length", "!length"),
                ("data_len", "data_len"),
                ("1, relative", "1,relative"),
                ("!length,relative", "!length,relative"),
                ("0,relative", "0,relative"),
                ("50, relative", "50,relative"),
                ("512,rawbytes", "512"),
            ],
        );
        writes_canonically(
            Base64Decode::read,
            &[
                ("offset 0,relative", "relative"),
                ("offset 0, relative", "relative"),
                ("relative", "relative"),
                ("bytes 250", "bytes 250"),
                ("bytes 100, offset 0, relative", "bytes 100,relative"),
                ("bytes 11, offset 0", "bytes 11"),
                ("offset 24,relative", "offset 24,relative"),
                ("bytes 14, offset 8", "bytes 14,offset 8"),
                ("bytes 156, relative", "bytes 156,relative"),
                ("", ""),
                ("bytes 8, offset 1, relative", "bytes 8,offset 1,relative"),
            ],
        );
        writes_canonically(
            Asn1::read,
            &[
                (
                    "double_overflow, bitstring_overflow, relative_offset 54, oversize_length 2048",
                    "bitstring_overflow,double_overflow,oversize_length 2048,relative_offset 54",
                ),
                (
                    "oversize_length 10,absolute_offset 0",
                    "oversize_length 10,absolute_offset 0",
                ),
            ],
        );
    }

    /// Verifies: REQ-IDS-3. Technique: partition. Oracle: specification.
    /// Each keyword reads into the typed value its parts name: numbers,
    /// variables, flags and the closed sets (Suricata 8, "Payload
    /// Keywords", "Base64 keywords").
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "a table of the keywords, one case each"
    )]
    fn each_keyword_reads_into_the_value_its_parts_name() {
        assert_eq!(
            ByteTest::read("1,!&,0x80,-2,relative,dce,bitmask 0x0f"),
            Ok(ByteTest {
                bytes: Operand::Number(1),
                negated: true,
                operator: Operator::And,
                value: Operand::Number(128),
                offset: Operand::Number(-2),
                relative: true,
                byte_order: Some(ByteOrder::Dce),
                string: None,
                bitmask: Some(15),
            })
        );
        assert_eq!(
            ByteJump::read("size,at,multiplier 4,string,oct,from_end,bitmask 255"),
            Ok(ByteJump {
                bytes: Operand::Variable("size".to_owned()),
                offset: Operand::Variable("at".to_owned()),
                relative: false,
                multiplier: Some(4),
                byte_order: None,
                string: Some(Base::Octal),
                align: false,
                start: JumpStart::End,
                post_offset: None,
                bitmask: Some(255),
            })
        );
        assert_eq!(
            ByteExtract::read("2,-1,len,relative,string,hex,multiplier 3,align 4"),
            Ok(ByteExtract {
                bytes: 2,
                offset: -1,
                name: "len".to_owned(),
                relative: true,
                byte_order: None,
                string: Some(Base::Hexadecimal),
                multiplier: Some(3),
                align: Some(Boundary::Four),
            })
        );
        assert_eq!(
            (Boundary::Two.to_string(), Boundary::Four.to_string()),
            ("2".to_owned(), "4".to_owned())
        );
        assert_eq!(
            ByteMath::read("result r,rvalue 63,oper <<,offset 2,bytes n,endian dce,bitmask 0x10"),
            Ok(ByteMath {
                bytes: Operand::Variable("n".to_owned()),
                offset: 2,
                operator: Arithmetic::ShiftLeft,
                rvalue: Operand::Number(63),
                result: "r".to_owned(),
                relative: false,
                byte_order: Some(ByteOrder::Dce),
                string: None,
                bitmask: Some(16),
            })
        );
        assert_eq!(
            ByteMath::read("bytes 2,offset 0,oper /,rvalue 0,result q,dce")
                .map(|math| (math.operator, math.byte_order)),
            Ok((Arithmetic::Divide, Some(ByteOrder::Dce)))
        );
        assert_eq!(
            ByteMath::read("bytes 10,offset 0,oper -,rvalue 1,result q,string dec")
                .map(|math| math.string),
            Ok(Some(Base::Decimal))
        );
        assert_eq!(
            DataAt::read("!length,relative,rawbytes"),
            Ok(DataAt {
                negated: true,
                position: Operand::Variable("length".to_owned()),
                relative: true
            })
        );
        assert_eq!(
            Base64Decode::read(""),
            Ok(Base64Decode {
                bytes: None,
                offset: 0,
                relative: false
            })
        );
        assert_eq!(
            Base64Decode::read("bytes 65536, offset 3"),
            Ok(Base64Decode {
                bytes: Some(65_536),
                offset: 3,
                relative: false
            })
        );
        assert_eq!(
            Asn1::read("bitstring_overflow, relative_offset 27"),
            Ok(Asn1 {
                bitstring_overflow: true,
                double_overflow: false,
                oversize_length: None,
                offset: Some(Asn1Offset::Relative(27))
            })
        );
        assert_eq!(Operand::read("-0"), Ok(Operand::Number(0)));
        assert_eq!(
            Operand::read(".x_1"),
            Ok(Operand::Variable(".x_1".to_owned()))
        );
        assert_eq!(Operand::Variable("v".to_owned()).number(), None);
    }

    /// Verifies: REQ-IDS-5. Technique: partition. Oracle: specification.
    /// What is no number, no name or past its bound is refused with the
    /// reason, quoting the part (Suricata 8, "Payload Keywords").
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "a table of the refusals, one case each"
    )]
    fn a_number_or_name_out_of_its_form_is_refused_with_its_reason() {
        for (text, why) in [
            (
                "5x,=,1,0",
                "\"5x\" is no number: write decimal digits, a '-' before them for a negative one",
            ),
            (
                "-,=,1,0",
                "\"-\" is no number: write decimal digits, a '-' before them for a negative one",
            ),
            (
                "99999999999999999999,=,1,0",
                "\"99999999999999999999\" is out of range of a 64-bit number",
            ),
            (
                "a-b,=,1,0",
                "\"a-b\" is neither a number nor a variable's name: a name holds letters, digits, '_' and '.'",
            ),
            (
                "11,=,1,0,string,dec",
                "11 is out of range for the number of bytes: 0 to 10",
            ),
            (
                "1,=,0xg,0",
                "\"0xg\" is no value: write decimal digits or 0x and hexadecimal ones",
            ),
            (
                "1,=,0x,0",
                "\"0x\" is no value: write decimal digits or 0x and hexadecimal ones",
            ),
            (
                "1,=,0x8000000000000000,0",
                "9223372036854775808 is wider than 63 bits",
            ),
            (
                "1,=,-1,0",
                "-1 is out of range for the value: 0 to 9223372036854775807",
            ),
            (
                "1,=,1,65536,relative",
                "65536 is out of range for the offset: -65535 to 65535",
            ),
            ("1,=,1,0,bitmask 0", "the bitmask 0 keeps no bit"),
            (
                "1,=,1,0,bitmask 0x100000000",
                "4294967296 is wider than 32 bits",
            ),
            (
                "1,=,1,0,bitmask x",
                "\"x\" is no bitmask: write decimal digits or 0x and hexadecimal ones",
            ),
            (
                "1,~,1,0",
                "\"~\" is no operator: <, >, =, <=, >=, & or ^, a ! before it to negate",
            ),
            (
                "1,!!=,1,0",
                "\"!!=\" is no operator: <, >, =, <=, >=, & or ^, a ! before it to negate",
            ),
        ] {
            assert_eq!(
                ByteTest::read(text)
                    .err()
                    .as_ref()
                    .map(crate::refusal::Error::why),
                Some(why),
                "{text}"
            );
        }
        for (text, why) in [
            (
                "1,x,name",
                "the offset is a number here, never the variable \"x\"",
            ),
            (
                "1,0,5x",
                "\"5x\" is no variable name: a name holds letters, digits, '_' and '.', and begins with no digit",
            ),
            (
                "1,0,7",
                "\"7\" is no variable name: a name holds letters, digits, '_' and '.', and begins with no digit",
            ),
            (
                "0,0,name",
                "0 is out of range for the number of bytes: 1 to 10",
            ),
            (
                "1,0,name,multiplier 0",
                "0 is out of range for the multiplier: 1 to 65535",
            ),
            ("1,0,name,align 3", "\"3\" is no alignment: 2 or 4"),
        ] {
            assert_eq!(
                ByteExtract::read(text)
                    .err()
                    .as_ref()
                    .map(crate::refusal::Error::why),
                Some(why),
                "{text}"
            );
        }
        assert_eq!(
            Operand::read("")
                .err()
                .as_ref()
                .map(crate::refusal::Error::why),
            Some(
                "\"\" is neither a number nor a variable's name: a name holds letters, digits, '_' and '.'"
            )
        );
        assert_eq!(
            DataAt::read("!")
                .err()
                .as_ref()
                .map(crate::refusal::Error::why),
            Some(
                "\"\" is neither a number nor a variable's name: a name holds letters, digits, '_' and '.'"
            )
        );
        assert_eq!(
            DataAt::read("65536")
                .err()
                .as_ref()
                .map(crate::refusal::Error::why),
            Some("65536 is out of range for the position: 0 to 65535")
        );
        assert_eq!(
            Base64Decode::read("bytes 0")
                .err()
                .as_ref()
                .map(crate::refusal::Error::why),
            Some("0 is out of range for the bytes: 1 to 65536")
        );
        assert_eq!(
            Base64Decode::read("bytes 65537")
                .err()
                .as_ref()
                .map(crate::refusal::Error::why),
            Some("65537 is out of range for the bytes: 1 to 65536")
        );
    }

    /// Verifies: REQ-IDS-5. Technique: decision-table. Oracle: specification.
    /// The parts that conflict or repeat, and the parts a keyword has
    /// not, are refused: more bytes than a number holds, a byte order
    /// beside `string`, `dce` beside an endianness, both starts of a
    /// jump, a negative offset not relative, a repeated part (Suricata 8,
    /// "Payload Keywords", "Differences From Snort").
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "a table of the refusals, one case each"
    )]
    fn conflicting_repeated_and_foreign_parts_are_refused() {
        for (text, why) in [
            ("1,&,1", "the offset is missing"),
            ("", "the number of bytes is missing"),
            ("0,=,1,0", "0 bytes hold no number"),
            ("9,=,1,0", "9 bytes are more than the 8 of a binary number"),
            (
                "1,=,1,0,little,string,dec",
                "little with string dec: a number written as text has no byte order",
            ),
            (
                "1,=,1,0,big,dce",
                "\"dce\": the byte order is given already",
            ),
            (
                "1,=,1,-2",
                "the offset -2 lies before the buffer: a negative offset needs relative",
            ),
            ("1,=,1,0,relative,relative", "\"relative\" is given twice"),
            (
                "1,=,1,0,string",
                "\"string\" names no base after it: hex, dec or oct",
            ),
            (
                "1,=,1,0,string,bin",
                "\"bin\" is no base of a string: hex, dec or oct",
            ),
            (
                "1,=,1,0,string,dec,string,hex",
                "\"string\": the string is given already",
            ),
            (
                "1,=,1,0,bitmask 1,bitmask 2",
                "\"bitmask 2\": the bitmask is given already",
            ),
            ("1,=,1,0,align", "\"align\" is no part of byte_test"),
        ] {
            assert_eq!(
                ByteTest::read(text)
                    .err()
                    .as_ref()
                    .map(crate::refusal::Error::why),
                Some(why),
                "{text}"
            );
        }
        for (text, why) in [
            (
                "2,0,from_beginning,from_end",
                "from_beginning with from_end: a jump starts at one place",
            ),
            ("2,0,align,align", "\"align\" is given twice"),
            (
                "2,0,multiplier 2,multiplier 3",
                "\"multiplier 3\": the multiplier is given already",
            ),
            (
                "2,0,post_offset 1,post_offset 2",
                "\"post_offset 2\": the post_offset is given already",
            ),
            (
                "2,0,post_offset -65536",
                "-65536 is out of range for the post_offset: -65535 to 65535",
            ),
            ("9,0", "9 bytes are more than the 8 of a binary number"),
            (
                "11,0",
                "11 is out of range for the number of bytes: 0 to 10",
            ),
            (
                "2,65536",
                "65536 is out of range for the offset: -65535 to 65535",
            ),
            (
                "2,-1",
                "the offset -1 lies before the buffer: a negative offset needs relative",
            ),
            ("2,0,from_middle", "\"from_middle\" is no part of byte_jump"),
        ] {
            assert_eq!(
                ByteJump::read(text)
                    .err()
                    .as_ref()
                    .map(crate::refusal::Error::why),
                Some(why),
                "{text}"
            );
        }
        for (text, why) in [
            ("1,0,v,bitmask 1", "byte_extract takes no bitmask"),
            (
                "1,0,v,big,string,dec",
                "big with string dec: a number written as text has no byte order",
            ),
            ("9,0,v", "9 bytes are more than the 8 of a binary number"),
            (
                "1,-1,v",
                "the offset -1 lies before the buffer: a negative offset needs relative",
            ),
            (
                "1,0,v,align 2,align 4",
                "\"align 4\": the alignment is given already",
            ),
            (
                "1,0,v,multiplier 2,multiplier 2",
                "\"multiplier 2\": the multiplier is given already",
            ),
            ("1,0,v,from_end", "\"from_end\" is no part of byte_extract"),
            ("1,0", "the variable's name is missing"),
        ] {
            assert_eq!(
                ByteExtract::read(text)
                    .err()
                    .as_ref()
                    .map(crate::refusal::Error::why),
                Some(why),
                "{text}"
            );
        }
    }

    /// Verifies: REQ-IDS-5. Technique: decision-table. Oracle: specification.
    /// `byte_math` refuses a missing required part, a repeated one, an
    /// unknown operator or byte order, a shift by 64 or more, 0 bytes;
    /// `isdataat`, `base64_decode` and `asn1` refuse parts they do not
    /// have (Suricata 8, "Payload Keywords", "Base64 keywords",
    /// "Differences From Snort").
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "a table of the refusals, one case each"
    )]
    fn byte_math_and_the_others_refuse_what_their_forms_lack() {
        for (text, why) in [
            (
                "offset 0,oper +,rvalue 1,result r",
                "byte_math names no bytes",
            ),
            (
                "bytes 1,oper +,rvalue 1,result r",
                "byte_math names no offset",
            ),
            (
                "bytes 1,offset 0,rvalue 1,result r",
                "byte_math names no oper",
            ),
            (
                "bytes 1,offset 0,oper +,result r",
                "byte_math names no rvalue",
            ),
            (
                "bytes 1,offset 0,oper +,rvalue 1",
                "byte_math names no result",
            ),
            (
                "bytes 1,offset 0,oper %,rvalue 1,result r",
                "\"%\" is no operator of byte_math: +, -, *, /, << or >>",
            ),
            (
                "bytes 1,offset 0,oper >>,rvalue 64,result r",
                "a shift by 64 bits always gives 0: the rvalue of a shift is below 64",
            ),
            (
                "bytes 1,offset 0,oper +,rvalue 4294967296,result r",
                "4294967296 is out of range for the rvalue: 0 to 4294967295",
            ),
            (
                "bytes 1,offset 0,oper +,rvalue 1,result 1r",
                "\"1r\" is no variable name: a name holds letters, digits, '_' and '.', and begins with no digit",
            ),
            (
                "bytes 0,offset 0,oper +,rvalue 1,result r",
                "0 bytes hold no number",
            ),
            (
                "bytes 1,offset 0,oper +,rvalue 1,result r,endian middle",
                "\"middle\" is no byte order: big, little or dce",
            ),
            (
                "bytes 1,offset 0,oper +,rvalue 1,result r,endian big,dce",
                "\"dce\": the byte order is given already",
            ),
            (
                "bytes 1,offset 0,oper +,rvalue 1,result r,endian little,string hex",
                "little with string hex: a number written as text has no byte order",
            ),
            (
                "bytes 1,offset -1,oper +,rvalue 1,result r",
                "the offset -1 lies before the buffer: a negative offset needs relative",
            ),
            (
                "bytes 1,offset 0,oper +,rvalue 1,result r,bytes 2",
                "\"bytes 2\": the number of bytes is given already",
            ),
            (
                "bytes 1,offset 0,oper +,rvalue 1,result r,relative,relative",
                "\"relative\" is given twice",
            ),
            (
                "bytes 1,offset 0,oper +,rvalue 1,result r,from_end",
                "\"from_end\" is no part of byte_math",
            ),
        ] {
            assert_eq!(
                ByteMath::read(text)
                    .err()
                    .as_ref()
                    .map(crate::refusal::Error::why),
                Some(why),
                "{text}"
            );
        }
        for (text, why) in [
            ("", "the position is missing"),
            ("1,relative,relative", "\"relative\" is given twice"),
            ("1,rawbytes,rawbytes", "\"rawbytes\" is given twice"),
            ("1,distance", "\"distance\" is no part of isdataat"),
        ] {
            assert_eq!(
                DataAt::read(text)
                    .err()
                    .as_ref()
                    .map(crate::refusal::Error::why),
                Some(why),
                "{text}"
            );
        }
        for (text, why) in [
            ("bytes 1,bytes 2", "\"bytes 2\": the bytes is given already"),
            (
                "offset 1,offset 1",
                "\"offset 1\": the offset is given already",
            ),
            ("bytes 1,", "\"\" is no part of base64_decode"),
            (
                "mode rfc2045",
                "\"mode rfc2045\" is no part of base64_decode",
            ),
        ] {
            assert_eq!(
                Base64Decode::read(text)
                    .err()
                    .as_ref()
                    .map(crate::refusal::Error::why),
                Some(why),
                "{text}"
            );
        }
        for (text, why) in [
            (
                "relative_offset 1",
                "asn1 names nothing to look for: bitstring_overflow, double_overflow or oversize_length",
            ),
            (
                "double_overflow,absolute_offset 1,relative_offset 2",
                "\"relative_offset 2\": the offset is given already",
            ),
            (
                "double_overflow,relative_offset 1,absolute_offset 2",
                "\"absolute_offset 2\": the offset is given already",
            ),
            (
                "double_overflow,relative_offset -1",
                "-1 is out of range for the offset: 0 to 65535",
            ),
            (
                "oversize_length 1,oversize_length 2",
                "\"oversize_length 2\": the length is given already",
            ),
            (
                "double_overflow,double_overflow",
                "\"double_overflow\" is given twice",
            ),
            ("print", "\"print\" is no part of asn1"),
        ] {
            assert_eq!(
                Asn1::read(text)
                    .err()
                    .as_ref()
                    .map(crate::refusal::Error::why),
                Some(why),
                "{text}"
            );
        }
    }

    /// Verifies: REQ-IDS-8. Technique: combinatorial. Oracle: relation.
    /// Every value of each type, over every member of its closed sets, is
    /// written in its one spelling and reads back as itself.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "a table of the values, one case each"
    )]
    fn every_value_of_each_type_is_written_in_its_one_spelling_and_read_back() {
        let operators = [
            Operator::Less,
            Operator::Greater,
            Operator::Equal,
            Operator::LessOrEqual,
            Operator::GreaterOrEqual,
            Operator::And,
            Operator::Or,
        ];
        for (operator, negated, byte_order, string) in operators.into_iter().flat_map(|operator| {
            [
                (false, Some(ByteOrder::Big), None),
                (true, Some(ByteOrder::Little), None),
                (false, Some(ByteOrder::Dce), None),
                (true, None, Some(Base::Hexadecimal)),
                (false, None, Some(Base::Octal)),
                (true, None, None),
            ]
            .map(|(negated, byte_order, string)| (operator, negated, byte_order, string))
        }) {
            let test = ByteTest {
                bytes: if string.is_some() {
                    Operand::Number(10)
                } else {
                    Operand::Variable("n".to_owned())
                },
                negated,
                operator,
                value: if negated {
                    Operand::Number(9_223_372_036_854_775_807)
                } else {
                    Operand::Variable("SSL.Client_Hello.length".to_owned())
                },
                offset: Operand::Number(-65_535),
                relative: true,
                byte_order,
                string,
                bitmask: if negated { Some(u32::MAX) } else { None },
            };
            assert_eq!(
                ByteTest::read(&test.to_string()),
                Ok(test.clone()),
                "{test}"
            );
            let math = ByteMath {
                bytes: Operand::Number(8),
                offset: 65_535,
                operator: Arithmetic::Add,
                rvalue: Operand::Number(4_294_967_295),
                result: "r".to_owned(),
                relative: negated,
                byte_order,
                string,
                bitmask: test.bitmask,
            };
            assert_eq!(
                ByteMath::read(&math.to_string()),
                Ok(math.clone()),
                "{math}"
            );
            let extract = ByteExtract {
                bytes: 8,
                offset: 0,
                name: "v".to_owned(),
                relative: negated,
                byte_order,
                string,
                multiplier: Some(65_535),
                align: Some(Boundary::Two),
            };
            assert_eq!(
                ByteExtract::read(&extract.to_string()),
                Ok(extract.clone()),
                "{extract}"
            );
        }
        for operator in [
            Arithmetic::Add,
            Arithmetic::Subtract,
            Arithmetic::Multiply,
            Arithmetic::Divide,
            Arithmetic::ShiftLeft,
            Arithmetic::ShiftRight,
        ] {
            let math = ByteMath {
                bytes: Operand::Number(1),
                offset: 0,
                operator,
                rvalue: Operand::Variable("v".to_owned()),
                result: "r".to_owned(),
                relative: false,
                byte_order: None,
                string: None,
                bitmask: None,
            };
            assert_eq!(
                ByteMath::read(&math.to_string()),
                Ok(math.clone()),
                "{math}"
            );
        }
        for (start, align, string) in [
            (JumpStart::Cursor, true, None),
            (JumpStart::Beginning, false, Some(Base::Decimal)),
            (JumpStart::End, true, Some(Base::Hexadecimal)),
        ] {
            let jump = ByteJump {
                bytes: Operand::Number(0),
                offset: Operand::Variable("at".to_owned()),
                relative: align,
                multiplier: Some(1),
                byte_order: Some(ByteOrder::Little),
                string,
                align,
                start,
                post_offset: Some(-65_535),
                bitmask: Some(0xf0),
            };
            assert_eq!(
                ByteJump::read(&jump.to_string()),
                Ok(jump.clone()),
                "{jump}"
            );
        }
        for at in [
            DataAt {
                negated: true,
                position: Operand::Number(65_535),
                relative: true,
            },
            DataAt {
                negated: false,
                position: Operand::Variable("v".to_owned()),
                relative: false,
            },
        ] {
            assert_eq!(DataAt::read(&at.to_string()), Ok(at.clone()), "{at}");
        }
        for decode in [
            Base64Decode {
                bytes: Some(1),
                offset: 65_535,
                relative: true,
            },
            Base64Decode {
                bytes: None,
                offset: 0,
                relative: false,
            },
        ] {
            assert_eq!(
                Base64Decode::read(&decode.to_string()),
                Ok(decode),
                "{decode}"
            );
        }
        for asn1 in [
            Asn1 {
                bitstring_overflow: true,
                double_overflow: true,
                oversize_length: Some(u32::MAX),
                offset: Some(Asn1Offset::Absolute(65_535)),
            },
            Asn1 {
                bitstring_overflow: false,
                double_overflow: true,
                oversize_length: None,
                offset: Some(Asn1Offset::Relative(0)),
            },
            Asn1 {
                bitstring_overflow: false,
                double_overflow: false,
                oversize_length: Some(0),
                offset: None,
            },
        ] {
            assert_eq!(Asn1::read(&asn1.to_string()), Ok(asn1), "{asn1}");
        }
    }
}
