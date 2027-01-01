// SPDX-License-Identifier: Apache-2.0

//! D-Bus's types and the signatures that write them ("Type System" of the
//! D-Bus Specification 0.43): a signature is a run of complete types, one
//! code each for the basic types and the variant, `a` before an array's
//! element, `(` and `)` around a struct's fields, `{` and `}` around a
//! dictionary entry's key and value.
//!
//! What the grammar refuses, as the reference implementation refuses it
//! (`dbus-marshal-validate.c`, `_dbus_validate_signature_with_reason`):
//!
//! - a signature longer than 255 bytes;
//! - a code no type has, the reserved ones among them (`m`, `*`, `?`, `@`,
//!   `&`, `^`, `r`, `e`), which name types only inside a binding;
//! - an array with no element, and a struct with no field;
//! - a dictionary entry anywhere but as an array's element, without
//!   exactly two types inside, or with a key that is no basic type;
//! - more than 32 arrays, or 32 structs and entries, inside one another.

use std::fmt;

/// The longest a signature is, in bytes.
pub const LONGEST: usize = 255;

/// The most arrays one type may hold inside one another, and the most
/// structs and dictionary entries.
pub const DEEPEST: usize = 32;

atomos_error::error! {
    /// Why a text is no signature.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// It is longer than a signature may be.
        #[error("a signature of {length} bytes is longer than the 255 one may have")]
        TooLong {
            /// How long it is.
            length: usize,
        },
        /// A code no type has.
        #[error("the signature {signature:?} holds {code:?}, which is no type's code")]
        UnknownCode {
            /// The signature.
            signature: String,
            /// The code.
            code: char,
        },
        /// It ends inside a type.
        #[error("the signature {signature:?} ends inside a type")]
        Unfinished {
            /// The signature.
            signature: String,
        },
        /// A struct with no field.
        #[error("the signature {signature:?} holds a struct with no field")]
        EmptyStruct {
            /// The signature.
            signature: String,
        },
        /// A dictionary entry out of its place or of the wrong shape.
        #[error("the signature {signature:?} holds a dictionary entry {why}")]
        Entry {
            /// The signature.
            signature: String,
            /// What is wrong with it.
            why: &'static str,
        },
        /// A `)` or `}` that closes nothing open, or the other one.
        #[error("the signature {signature:?} closes what it did not open")]
        Unbalanced {
            /// The signature.
            signature: String,
        },
        /// Too many containers inside one another.
        #[error("the signature {signature:?} nests more than 32 arrays, or 32 structs")]
        TooDeep {
            /// The signature.
            signature: String,
        },
        /// Where exactly one complete type goes -- a variant's -- none or
        /// several.
        #[error("the signature {signature:?} is not one complete type")]
        NotSingle {
            /// The signature.
            signature: String,
        },
    }
}

/// A D-Bus type.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Type {
    /// `y`, an unsigned byte.
    Byte,
    /// `b`, a truth: 0 or 1 in 32 bits.
    Boolean,
    /// `n`, a signed 16-bit integer.
    Int16,
    /// `q`, an unsigned 16-bit integer.
    Uint16,
    /// `i`, a signed 32-bit integer.
    Int32,
    /// `u`, an unsigned 32-bit integer.
    Uint32,
    /// `x`, a signed 64-bit integer.
    Int64,
    /// `t`, an unsigned 64-bit integer.
    Uint64,
    /// `d`, an IEEE 754 double.
    Double,
    /// `s`, UTF-8 text without a NUL.
    String,
    /// `o`, an object path.
    ObjectPath,
    /// `g`, a signature.
    Signature,
    /// `h`, an index into the descriptors the message carries.
    UnixFd,
    /// `v`, a value that carries its own type.
    Variant,
    /// `a`, an array of one element type.
    Array(Box<Type>),
    /// `(...)`, a struct of one field or more.
    Struct(Vec<Type>),
    /// `{..}`, a dictionary entry: a basic key and a value, only ever an
    /// array's element.
    DictEntry(Box<Type>, Box<Type>),
}

impl Type {
    /// The boundary a value of the type begins at, in bytes from the start
    /// of the message.
    #[must_use]
    pub const fn alignment(&self) -> usize {
        match self {
            Self::Byte | Self::Signature | Self::Variant => 1,
            Self::Int16 | Self::Uint16 => 2,
            Self::Boolean
            | Self::Int32
            | Self::Uint32
            | Self::String
            | Self::ObjectPath
            | Self::UnixFd
            | Self::Array(_) => 4,
            Self::Int64 | Self::Uint64 | Self::Double | Self::Struct(_) | Self::DictEntry(..) => 8,
        }
    }

    /// Whether it is a basic type: one a dictionary's key may be.
    #[must_use]
    pub const fn is_basic(&self) -> bool {
        !matches!(
            self,
            Self::Variant | Self::Array(_) | Self::Struct(_) | Self::DictEntry(..)
        )
    }

    /// The type of the basic code `code`, or `None` for every other byte.
    const fn basic(code: u8) -> Option<Self> {
        Some(match code {
            b'y' => Self::Byte,
            b'b' => Self::Boolean,
            b'n' => Self::Int16,
            b'q' => Self::Uint16,
            b'i' => Self::Int32,
            b'u' => Self::Uint32,
            b'x' => Self::Int64,
            b't' => Self::Uint64,
            b'd' => Self::Double,
            b's' => Self::String,
            b'o' => Self::ObjectPath,
            b'g' => Self::Signature,
            b'h' => Self::UnixFd,
            b'v' => Self::Variant,
            _ => return None,
        })
    }
}

impl fmt::Display for Type {
    /// The type's signature.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = match self {
            Self::Byte => "y",
            Self::Boolean => "b",
            Self::Int16 => "n",
            Self::Uint16 => "q",
            Self::Int32 => "i",
            Self::Uint32 => "u",
            Self::Int64 => "x",
            Self::Uint64 => "t",
            Self::Double => "d",
            Self::String => "s",
            Self::ObjectPath => "o",
            Self::Signature => "g",
            Self::UnixFd => "h",
            Self::Variant => "v",
            Self::Array(element) => return write!(formatter, "a{element}"),
            Self::Struct(fields) => {
                formatter.write_str("(")?;
                for field in fields {
                    write!(formatter, "{field}")?;
                }
                return formatter.write_str(")");
            }
            Self::DictEntry(key, value) => return write!(formatter, "{{{key}{value}}}"),
        };
        formatter.write_str(code)
    }
}

/// A signature: a run of complete types, held with the text that writes
/// them.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Signature {
    text: String,
    types: Vec<Type>,
}

impl Signature {
    /// The signature of no type: a body's that has none.
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            text: String::new(),
            types: Vec::new(),
        }
    }

    /// The signature `text` is.
    ///
    /// # Errors
    ///
    /// [`Error`] where it breaks the grammar.
    pub fn read(text: &str) -> Result<Self, Error> {
        if text.len() > LONGEST {
            return Err(Error::TooLong { length: text.len() });
        }
        let mut reader = Reader::new(text);
        let mut types = Vec::new();
        while reader.at < reader.bytes.len() {
            types.push(reader.complete::<Types>(0, 0)?);
        }
        Ok(Self {
            text: text.to_owned(),
            types,
        })
    }

    /// The signature of `types`, held to the grammar: a length, a
    /// dictionary entry's place and shape, a struct's fields and the
    /// depths, as [`Signature::read`] holds a text.
    ///
    /// # Errors
    ///
    /// [`Error`] where they break it.
    pub fn of(types: &[Type]) -> Result<Self, Error> {
        let text: String = types.iter().map(ToString::to_string).collect();
        Self::read(&text)
    }

    /// The one complete type `text` is: a variant's signature.
    ///
    /// # Errors
    ///
    /// [`Error`] where it breaks the grammar or is not one complete type.
    pub fn single(text: &str) -> Result<Type, Error> {
        let mut read = Self::read(text)?;
        match read.types.len() {
            1 => Ok(read.types.remove(0)),
            _ => Err(Error::NotSingle {
                signature: text.to_owned(),
            }),
        }
    }

    /// Its types, in order.
    #[must_use]
    pub fn types(&self) -> &[Type] {
        &self.types
    }

    /// Whether it has no type: a message without a body.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.types.is_empty()
    }
}

impl AsRef<str> for Signature {
    fn as_ref(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for Signature {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.text)
    }
}

/// What the grammar makes of a complete type: [`Type`]s for a signature
/// kept, or nothing but whether it is basic for one only checked -- the
/// one grammar, which a check walks without allocating.
trait Build {
    /// A complete type made.
    type Out;
    /// A struct's fields, gathered.
    type Fields;

    /// The basic type, or the variant, of `kind`.
    fn basic(kind: Type) -> Self::Out;
    /// Whether `made` is a basic type: what a dictionary's key is.
    fn is_basic(made: &Self::Out) -> bool;
    /// An array of `element`.
    fn array(element: Self::Out) -> Self::Out;
    /// A dictionary entry of `key` and `value`.
    fn entry(key: Self::Out, value: Self::Out) -> Self::Out;
    /// No field yet.
    fn fields() -> Self::Fields;
    /// `field` gathered into `fields`.
    fn push(fields: &mut Self::Fields, field: Self::Out);
    /// Whether no field was gathered.
    fn none(fields: &Self::Fields) -> bool;
    /// A struct of `fields`.
    fn structure(fields: Self::Fields) -> Self::Out;
}

/// The grammar making [`Type`]s.
struct Types;

impl Build for Types {
    type Out = Type;
    type Fields = Vec<Type>;

    fn basic(kind: Type) -> Type {
        kind
    }

    fn is_basic(made: &Type) -> bool {
        made.is_basic()
    }

    fn array(element: Type) -> Type {
        Type::Array(Box::new(element))
    }

    fn entry(key: Type, value: Type) -> Type {
        Type::DictEntry(Box::new(key), Box::new(value))
    }

    fn fields() -> Vec<Type> {
        Vec::new()
    }

    fn push(fields: &mut Vec<Type>, field: Type) {
        fields.push(field);
    }

    fn none(fields: &Vec<Type>) -> bool {
        fields.is_empty()
    }

    fn structure(fields: Vec<Type>) -> Type {
        Type::Struct(fields)
    }
}

/// The grammar checking alone: each complete type is whether it is
/// basic, a struct's fields their count.
struct Check;

impl Build for Check {
    type Out = bool;
    type Fields = usize;

    fn basic(kind: Type) -> bool {
        kind.is_basic()
    }

    fn is_basic(made: &bool) -> bool {
        *made
    }

    fn array(_: bool) -> bool {
        false
    }

    fn entry(_: bool, _: bool) -> bool {
        false
    }

    fn fields() -> usize {
        0
    }

    fn push(fields: &mut usize, _: bool) {
        *fields += 1;
    }

    fn none(fields: &usize) -> bool {
        *fields == 0
    }

    fn structure(_: usize) -> bool {
        false
    }
}

/// How many complete types the signature `text` holds, held to the
/// grammar as [`Signature::read`] holds it, nothing allocated unless it
/// breaks it: what a body read in place checks a signature value and a
/// variant's by.
///
/// # Errors
///
/// [`Error`] where it breaks the grammar.
pub(crate) fn check(text: &str) -> Result<usize, Error> {
    if text.len() > LONGEST {
        return Err(Error::TooLong { length: text.len() });
    }
    let mut reader = Reader::new(text);
    let mut count = 0;
    while reader.at < reader.bytes.len() {
        reader.complete::<Check>(0, 0)?;
        count += 1;
    }
    Ok(count)
}

/// The signature `text`, held to be one complete type: a variant's.
///
/// # Errors
///
/// As [`Signature::single`].
pub(crate) fn check_single(text: &str) -> Result<(), Error> {
    match check(text)? {
        1 => Ok(()),
        _ => Err(Error::NotSingle {
            signature: text.to_owned(),
        }),
    }
}

/// A signature's text read from the front, one complete type at a time.
struct Reader<'a> {
    text: &'a str,
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    /// A reader of `text` from its start.
    const fn new(text: &'a str) -> Self {
        Self {
            text,
            bytes: text.as_bytes(),
            at: 0,
        }
    }

    /// The signature, for an error.
    fn signature(&self) -> String {
        self.text.to_owned()
    }

    /// The complete type at the front, inside `arrays` arrays and
    /// `structs` structs and entries, made as `B` makes it.
    fn complete<B: Build>(&mut self, arrays: usize, structs: usize) -> Result<B::Out, Error> {
        let Some(&code) = self.bytes.get(self.at) else {
            return Err(Error::Unfinished {
                signature: self.signature(),
            });
        };
        self.at += 1;
        if let Some(basic) = Type::basic(code) {
            return Ok(B::basic(basic));
        }
        match code {
            b'a' => {
                if arrays >= DEEPEST {
                    return Err(Error::TooDeep {
                        signature: self.signature(),
                    });
                }
                if self.bytes.get(self.at) == Some(&b'{') {
                    self.at += 1;
                    let entry = self.entry::<B>(arrays + 1, structs)?;
                    return Ok(B::array(entry));
                }
                Ok(B::array(self.complete::<B>(arrays + 1, structs)?))
            }
            b'(' => {
                let structs = self.deeper(structs)?;
                let mut fields = B::fields();
                loop {
                    match self.bytes.get(self.at) {
                        Some(b')') => break,
                        None => {
                            return Err(Error::Unfinished {
                                signature: self.signature(),
                            });
                        }
                        Some(_) => B::push(&mut fields, self.complete::<B>(arrays, structs)?),
                    }
                }
                self.at += 1;
                if B::none(&fields) {
                    return Err(Error::EmptyStruct {
                        signature: self.signature(),
                    });
                }
                Ok(B::structure(fields))
            }
            b'{' => Err(Error::Entry {
                signature: self.signature(),
                why: "outside an array",
            }),
            b')' | b'}' => Err(Error::Unbalanced {
                signature: self.signature(),
            }),
            _ => Err(Error::UnknownCode {
                signature: self.signature(),
                code: char::from(code),
            }),
        }
    }

    /// One level of structs more, refused past [`DEEPEST`].
    fn deeper(&self, structs: usize) -> Result<usize, Error> {
        if structs >= DEEPEST {
            return Err(Error::TooDeep {
                signature: self.signature(),
            });
        }
        Ok(structs + 1)
    }

    /// A dictionary entry's key and value after its `{`, and its `}`.
    fn entry<B: Build>(&mut self, arrays: usize, structs: usize) -> Result<B::Out, Error> {
        let structs = self.deeper(structs)?;
        let key = self.complete::<B>(arrays, structs)?;
        if !B::is_basic(&key) {
            return Err(Error::Entry {
                signature: self.signature(),
                why: "whose key is no basic type",
            });
        }
        if self.bytes.get(self.at) == Some(&b'}') {
            return Err(Error::Entry {
                signature: self.signature(),
                why: "without a value",
            });
        }
        let value = self.complete::<B>(arrays, structs)?;
        match self.bytes.get(self.at) {
            Some(b'}') => {
                self.at += 1;
                Ok(B::entry(key, value))
            }
            Some(_) => Err(Error::Entry {
                signature: self.signature(),
                why: "of more than a key and a value",
            }),
            None => Err(Error::Unfinished {
                signature: self.signature(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert_eq, proptest};

    use super::{Error, Signature, Type, check, check_single};

    #[test]
    fn every_type_is_read_and_written_as_its_code() {
        let read = Signature::read("ybnqiuxtdsoghva{sv}(ias)").expect("good");
        assert_eq!(
            read.types(),
            [
                Type::Byte,
                Type::Boolean,
                Type::Int16,
                Type::Uint16,
                Type::Int32,
                Type::Uint32,
                Type::Int64,
                Type::Uint64,
                Type::Double,
                Type::String,
                Type::ObjectPath,
                Type::Signature,
                Type::UnixFd,
                Type::Variant,
                Type::Array(Box::new(Type::DictEntry(
                    Box::new(Type::String),
                    Box::new(Type::Variant)
                ))),
                Type::Struct(vec![Type::Int32, Type::Array(Box::new(Type::String))]),
            ]
        );
        assert_eq!(read.to_string(), "ybnqiuxtdsoghva{sv}(ias)");
        assert_eq!(read.as_ref(), "ybnqiuxtdsoghva{sv}(ias)");
        assert_eq!(Signature::of(read.types()), Ok(read.clone()));
        assert!(!read.is_empty());
        assert!(Signature::read("").expect("empty").is_empty());
        assert_eq!(Signature::empty(), Signature::read("").expect("empty"));
    }

    #[test]
    fn alignments_and_basic_types_are_the_spec_s() {
        // A dictionary entry is read only inside an array: its own
        // alignment is the last row.
        let mut types = Signature::read("ybnqiuxtdsoghvai(i)")
            .expect("good")
            .types()
            .to_vec();
        types.push(Type::DictEntry(Box::new(Type::Byte), Box::new(Type::Byte)));
        let alignments: Vec<(String, usize, bool)> = types
            .iter()
            .map(|kind| (kind.to_string(), kind.alignment(), kind.is_basic()))
            .collect();
        let expected: Vec<(String, usize, bool)> = [
            ("y", 1, true),
            ("b", 4, true),
            ("n", 2, true),
            ("q", 2, true),
            ("i", 4, true),
            ("u", 4, true),
            ("x", 8, true),
            ("t", 8, true),
            ("d", 8, true),
            ("s", 4, true),
            ("o", 4, true),
            ("g", 1, true),
            ("h", 4, true),
            ("v", 1, false),
            ("ai", 4, false),
            ("(i)", 8, false),
            ("{yy}", 8, false),
        ]
        .iter()
        .map(|&(code, alignment, basic)| (code.to_owned(), alignment, basic))
        .collect();
        assert_eq!(alignments, expected);
    }

    #[test]
    fn what_the_grammar_refuses_is_said_with_its_reason() {
        let signature = |text: &str| text.to_owned();
        for (text, error) in [
            (
                "m",
                Error::UnknownCode {
                    signature: signature("m"),
                    code: 'm',
                },
            ),
            (
                "ia",
                Error::Unfinished {
                    signature: signature("ia"),
                },
            ),
            (
                "(i",
                Error::Unfinished {
                    signature: signature("(i"),
                },
            ),
            (
                "()",
                Error::EmptyStruct {
                    signature: signature("()"),
                },
            ),
            (
                ")",
                Error::Unbalanced {
                    signature: signature(")"),
                },
            ),
            (
                "(i}",
                Error::Unbalanced {
                    signature: signature("(i}"),
                },
            ),
            (
                "{sv}",
                Error::Entry {
                    signature: signature("{sv}"),
                    why: "outside an array",
                },
            ),
            (
                "a{vs}",
                Error::Entry {
                    signature: signature("a{vs}"),
                    why: "whose key is no basic type",
                },
            ),
            (
                "a{s}",
                Error::Entry {
                    signature: signature("a{s}"),
                    why: "without a value",
                },
            ),
            (
                "a{sss}",
                Error::Entry {
                    signature: signature("a{sss}"),
                    why: "of more than a key and a value",
                },
            ),
            (
                "a{ss",
                Error::Unfinished {
                    signature: signature("a{ss"),
                },
            ),
            (
                "a{",
                Error::Unfinished {
                    signature: signature("a{"),
                },
            ),
        ] {
            assert_eq!(Signature::read(text), Err(error), "{text}");
        }
        assert_eq!(
            Signature::read(&"y".repeat(256)),
            Err(Error::TooLong { length: 256 })
        );
        assert!(Signature::read(&"y".repeat(255)).is_ok());
    }

    #[test]
    fn thirty_two_arrays_and_thirty_two_structs_are_the_most() {
        let arrays = |depth: usize| format!("{}y", "a".repeat(depth));
        let structs = |depth: usize| format!("{}y{}", "(".repeat(depth), ")".repeat(depth));
        assert!(Signature::read(&arrays(32)).is_ok());
        assert_eq!(
            Signature::read(&arrays(33)),
            Err(Error::TooDeep {
                signature: arrays(33)
            })
        );
        assert!(Signature::read(&structs(32)).is_ok());
        assert_eq!(
            Signature::read(&structs(33)),
            Err(Error::TooDeep {
                signature: structs(33)
            })
        );
        // An entry counts as a struct, and the two limits apart: 32 of
        // each, inside one another, is a signature.
        let entries = format!("{}{{yy}}", "a".repeat(32));
        assert!(Signature::read(&entries).is_ok());
        let both = format!("{}{}y{}", "a".repeat(32), "(".repeat(32), ")".repeat(32));
        assert!(Signature::read(&both).is_ok());
        let past = format!("{}a{{yy}}{}", "(".repeat(32), ")".repeat(32));
        assert_eq!(
            Signature::read(&past),
            Err(Error::TooDeep {
                signature: past.clone()
            })
        );
    }

    #[test]
    fn a_variant_s_signature_is_one_complete_type() {
        assert_eq!(
            Signature::single("as"),
            Ok(Type::Array(Box::new(Type::String)))
        );
        for text in ["", "ss"] {
            assert_eq!(
                Signature::single(text),
                Err(Error::NotSingle {
                    signature: text.to_owned()
                })
            );
        }
        assert!(Signature::single("m").is_err());
    }

    #[test]
    fn each_error_says_its_signature() {
        let said: Vec<String> = ["m", "ia", "()", ")", "{sv}"]
            .iter()
            .map(|text| Signature::read(text).expect_err("refused").to_string())
            .collect();
        assert_eq!(
            said,
            [
                "the signature \"m\" holds 'm', which is no type's code",
                "the signature \"ia\" ends inside a type",
                "the signature \"()\" holds a struct with no field",
                "the signature \")\" closes what it did not open",
                "the signature \"{sv}\" holds a dictionary entry outside an array",
            ]
        );
        assert_eq!(
            Signature::read(&"a".repeat(33))
                .expect_err("deep")
                .to_string(),
            format!(
                "the signature {:?} nests more than 32 arrays, or 32 structs",
                "a".repeat(33)
            )
        );
        assert_eq!(
            Signature::read(&"y".repeat(300))
                .expect_err("long")
                .to_string(),
            "a signature of 300 bytes is longer than the 255 one may have"
        );
        assert_eq!(
            Signature::single("ss").expect_err("two").to_string(),
            "the signature \"ss\" is not one complete type"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_signature_read_is_written_back_as_its_text(text in "[ybnqiuxtdsoghva(){}]{0,40}") {
            if let Ok(read) = Signature::read(&text) {
                prop_assert_eq!(read.to_string(), text.clone());
                prop_assert_eq!(Signature::of(read.types()), Ok(read));
            }
        }

        #[test]
        fn the_check_is_the_grammar_read(text in "[ybnqiuxtdsoghva(){}m]{0,80}") {
            // The one grammar, checked or read: the same count and the same
            // refusal for every text.
            prop_assert_eq!(
                check(&text),
                Signature::read(&text).map(|read| read.types().len())
            );
            prop_assert_eq!(check_single(&text), Signature::single(&text).map(drop));
        }
    }

    #[test]
    fn the_check_holds_the_limits_the_read_holds() {
        for text in [
            "y".repeat(256),
            "a".repeat(33) + "y",
            "(".repeat(33) + "y" + &")".repeat(33),
            "a{vs}".to_owned(),
            "a{(i)s}".to_owned(),
            "a{ss".to_owned(),
            "a{sss}".to_owned(),
            "a{s}".to_owned(),
        ] {
            assert_eq!(
                check(&text),
                Signature::read(&text).map(|read| read.types().len()),
                "{text}"
            );
        }
        assert_eq!(check("a{sv}(ias)y"), Ok(3));
        assert_eq!(check_single("a{sv}"), Ok(()));
        assert_eq!(check_single("ss"), Signature::single("ss").map(drop));
    }
}
