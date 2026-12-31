// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-30 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `crates/printf/src/arg.rs`; the wide-string arguments
//! always built; the standard `matches!` in place of the `assert_matches`
//! crate; its items documented, each integer widened by `From` where it can
//! be, and its tests named as the sentences they prove.
//!
//! The arguments printf formats: each value a caller hands it made an
//! [`Arg`] by [`ToArg`], and read back as the conversion asks.

use widestring::{Utf32Str as wstr, Utf32String as WString};

use super::printf_impl::Error;

/// Printf argument types.
/// Note no implementation of `ToArg` constructs the owned variants (`String` and `WString`);
/// callers can do so explicitly.
#[derive(Debug, PartialEq)]
pub enum Arg<'a> {
    /// A borrowed string, for `%s`.
    Str(&'a str),
    /// A borrowed wide string, for `%s`.
    WStr(&'a wstr),
    /// An owned string, for `%s`.
    String(String),
    /// An owned wide string, for `%s`.
    WString(WString),
    /// An unsigned integer, for the integer conversions, `%c` and `%p`.
    UInt(u64),
    /// A signed integer, for the integer conversions and `%c`.
    SInt(i64),
    /// A floating number, for the floating conversions.
    Float(f64),
    /// Where `%n` stores the count of characters written so far.
    USizeRef(&'a mut usize),
}

impl<'a> Arg<'a> {
    /// Stores `count` where a `%n` argument points.
    ///
    /// # Errors
    ///
    /// [`Error::BadArgType`] where the argument is no [`Arg::USizeRef`].
    pub fn set_count(&mut self, count: usize) -> Result<(), Error> {
        match self {
            Arg::USizeRef(p) => **p = count,
            _ => return Err(Error::BadArgType),
        }
        Ok(())
    }

    /// This argument as a narrow string, a wide one converted into
    /// `storage`.
    ///
    /// # Errors
    ///
    /// [`Error::BadArgType`] where the argument is no string.
    pub fn as_str<'s>(&'s self, storage: &'s mut String) -> Result<&'s str, Error>
    where
        'a: 's,
    {
        match self {
            Arg::Str(s) => Ok(s),
            Arg::String(s) => Ok(s),
            Arg::WStr(s) => {
                storage.clear();
                storage.extend(s.chars());
                Ok(storage)
            }
            Arg::WString(s) => {
                storage.clear();
                storage.extend(s.chars());
                Ok(storage)
            }
            _ => Err(Error::BadArgType),
        }
    }

    /// This argument as an unsigned integer.
    ///
    /// # Errors
    ///
    /// [`Error::Overflow`] for a negative signed value, and
    /// [`Error::BadArgType`] where the argument is no integer.
    pub fn as_uint(&self) -> Result<u64, Error> {
        match *self {
            Arg::UInt(u) => Ok(u),
            Arg::SInt(i) => i.try_into().map_err(|_| Error::Overflow),
            _ => Err(Error::BadArgType),
        }
    }

    /// This argument as a signed integer.
    ///
    /// # Errors
    ///
    /// [`Error::Overflow`] for an unsigned value above `i64::MAX`, and
    /// [`Error::BadArgType`] where the argument is no integer.
    pub fn as_sint(&self) -> Result<i64, Error> {
        match *self {
            Arg::UInt(u) => u.try_into().map_err(|_| Error::Overflow),
            Arg::SInt(i) => Ok(i),
            _ => Err(Error::BadArgType),
        }
    }

    /// Unwraps [`Arg::UInt`] to [`u64`].
    /// Unwraps [`Arg::SInt`] and casts the [`i64`] to [`u64`].
    /// Calling this on other variants of `[Arg]` is an error.
    ///
    /// # Errors
    ///
    /// [`Error::BadArgType`] where the argument is no integer.
    pub fn as_wrapping_sint(&self) -> Result<u64, Error> {
        match *self {
            Arg::UInt(u) => Ok(u),
            Arg::SInt(i) => Ok(i.cast_unsigned()),
            _ => Err(Error::BadArgType),
        }
    }

    /// This argument as a floating number; an integer is taken too, as C
    /// converts one, to the nearest double, even where that loses
    /// precision.
    ///
    /// # Errors
    ///
    /// [`Error::BadArgType`] where the argument is no number.
    #[expect(
        clippy::cast_precision_loss,
        reason = "an integer handed to a floating conversion becomes the nearest double, as in C"
    )]
    pub fn as_float(&self) -> Result<f64, Error> {
        match *self {
            Arg::Float(f) => Ok(f),
            Arg::UInt(u) => Ok(u as f64),
            Arg::SInt(i) => Ok(i as f64),
            _ => Err(Error::BadArgType),
        }
    }

    /// This argument as a character: an integer taken as its code point.
    ///
    /// # Errors
    ///
    /// [`Error::Overflow`] for an integer that is no code point (a
    /// negative one, one beyond Unicode, a surrogate), and
    /// [`Error::BadArgType`] where the argument is no integer.
    pub fn as_char(&self) -> Result<char, Error> {
        let v: u32 = self.as_uint()?.try_into().map_err(|_| Error::Overflow)?;
        v.try_into().map_err(|_| Error::Overflow)
    }
}

/// Conversion from a raw value to a printf argument.
pub trait ToArg<'a> {
    /// This value as the argument printf formats.
    fn to_arg(self) -> Arg<'a>;
}

impl<'a> ToArg<'a> for &'a str {
    fn to_arg(self) -> Arg<'a> {
        Arg::Str(self)
    }
}

impl<'a> ToArg<'a> for &'a String {
    fn to_arg(self) -> Arg<'a> {
        Arg::Str(self)
    }
}

impl<'a> ToArg<'a> for &'a wstr {
    fn to_arg(self) -> Arg<'a> {
        Arg::WStr(self)
    }
}

impl<'a> ToArg<'a> for &'a WString {
    fn to_arg(self) -> Arg<'a> {
        Arg::WStr(self)
    }
}

impl<'a> ToArg<'a> for &'a std::io::Error {
    fn to_arg(self) -> Arg<'a> {
        Arg::String(self.to_string())
    }
}

impl<'a> ToArg<'a> for f32 {
    fn to_arg(self) -> Arg<'a> {
        Arg::Float(self.into())
    }
}

impl<'a> ToArg<'a> for f64 {
    fn to_arg(self) -> Arg<'a> {
        Arg::Float(self)
    }
}

impl<'a> ToArg<'a> for char {
    fn to_arg(self) -> Arg<'a> {
        Arg::UInt(u32::from(self).into())
    }
}

impl<'a> ToArg<'a> for &'a mut usize {
    fn to_arg(self) -> Arg<'a> {
        Arg::USizeRef(self)
    }
}

impl<'a, T> ToArg<'a> for &'a *const T {
    fn to_arg(self) -> Arg<'a> {
        Arg::UInt((*self) as usize as u64)
    }
}

/// `ToArg` for each integer type `From` widens into the argument's 64
/// bits: the signed ones as [`Arg::SInt`], the unsigned as [`Arg::UInt`].
macro_rules! integer_to_arg {
    ($variant:ident, $wide:ty: $($t:ty),*) => {
        $(
            impl<'a> ToArg<'a> for $t {
                fn to_arg(self) -> Arg<'a> {
                    Arg::$variant(<$wide>::from(self))
                }
            }
        )*
    };
}
integer_to_arg!(SInt, i64: i8, i16, i32, i64);
integer_to_arg!(UInt, u64: u8, u16, u32, u64);

// The pointer-sized integers, which `From` does not widen into 64 bits:
// `as` widens them losslessly, a pointer being 64 bits wide at most.
impl<'a> ToArg<'a> for isize {
    fn to_arg(self) -> Arg<'a> {
        Arg::SInt(self as i64)
    }
}

impl<'a> ToArg<'a> for usize {
    fn to_arg(self) -> Arg<'a> {
        Arg::UInt(self as u64)
    }
}

#[cfg(test)]
mod tests {
    use widestring::utf32str;

    use super::{Arg, Error, ToArg, WString};

    /// Verifies: REQ-SHELL-224. Technique: partition (each type a caller
    /// hands printf). Oracle: specification (ISO C 7.21.6.1p8: a signed
    /// integer for `d`, an unsigned one for `u`, a double for the floating
    /// conversions, a string for `s`, a count's place for `n`).
    #[test]
    fn each_value_becomes_the_argument_of_its_kind() {
        assert!(matches!("test".to_arg(), Arg::Str("test")));
        assert!(matches!(String::from("test").to_arg(), Arg::Str(_)));
        assert!(matches!(utf32str!("test").to_arg(), Arg::WStr(_)));
        assert!(matches!(WString::from("test").to_arg(), Arg::WStr(_)));
        assert!(matches!(42f32.to_arg(), Arg::Float(_)));
        assert!(matches!(42f64.to_arg(), Arg::Float(_)));
        assert!(matches!('x'.to_arg(), Arg::UInt(120)));
        let mut usize_val: usize = 0;
        assert!(matches!((&mut usize_val).to_arg(), Arg::USizeRef(_)));
        assert!(matches!(42i8.to_arg(), Arg::SInt(42)));
        assert!(matches!(42i16.to_arg(), Arg::SInt(42)));
        assert!(matches!(42i32.to_arg(), Arg::SInt(42)));
        assert!(matches!(42i64.to_arg(), Arg::SInt(42)));
        assert!(matches!(42isize.to_arg(), Arg::SInt(42)));

        assert_eq!((-42i8).to_arg(), Arg::SInt(-42));
        assert_eq!((-42i16).to_arg(), Arg::SInt(-42));
        assert_eq!((-42i32).to_arg(), Arg::SInt(-42));
        assert_eq!((-42i64).to_arg(), Arg::SInt(-42));
        assert_eq!((-42isize).to_arg(), Arg::SInt(-42));

        assert!(matches!(42u8.to_arg(), Arg::UInt(42)));
        assert!(matches!(42u16.to_arg(), Arg::UInt(42)));
        assert!(matches!(42u32.to_arg(), Arg::UInt(42)));
        assert!(matches!(42u64.to_arg(), Arg::UInt(42)));
        assert!(matches!(42usize.to_arg(), Arg::UInt(42)));

        let ptr = std::ptr::from_ref(&42f32);
        assert!(matches!(ptr.to_arg(), Arg::UInt(_)));
    }

    /// Verifies: REQ-SHELL-224, REQ-SHELL-227. Technique: boundary (-1 of
    /// each signed width, and `u64::MAX`, beyond `i64`). Oracle:
    /// invariant (a signed value read as signed is itself; a value beyond
    /// the type is refused, never wrapped).
    #[test]
    fn negative_integers_stay_negative_and_an_unsigned_beyond_i64_overflows() {
        assert_eq!((-1_i8).to_arg().as_sint(), Ok(-1));
        assert_eq!((-1_i16).to_arg().as_sint(), Ok(-1));
        assert_eq!((-1_i32).to_arg().as_sint(), Ok(-1));
        assert_eq!((-1_i64).to_arg().as_sint(), Ok(-1));

        assert_eq!((u64::MAX).to_arg().as_sint(), Err(Error::Overflow));
    }
}
