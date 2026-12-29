// SPDX-License-Identifier: Apache-2.0
//
// From jaq-std 3.0.4's `src/lib.rs` by Michael Faerber, under the MIT
// licence, whose notice is in this crate's ATTRIBUTION.md; adopted and
// changed for atomos as roadmap M24.46 records.

//! Follows `jaq-std`: `src/defs.jq`, `src/lib.rs`; no regular expressions;
//! `@uri` and `@base64` by atomos's own encoders; its definitions compiled in
//! from `data/library.jq`, with `@csv`, `@tsv`, `IN`, `INDEX` and the streams
//! written from jq's manual.
//!
//! The standard library of the jq language: the filters every program may
//! call without defining them.
//!
//! A filter of the library is either a definition in the jq language, such
//! as `map(f)`, which is `[.[] | f]` ([`defs`], from this crate's
//! `data/library.jq`), or a native filter written here in Rust, such as
//! `length`, `keys` or `now` ([`funs`]). A program is compiled with both.
//!
//! What jaq-std holds beyond jq 1.7's functions stays where it is not about
//! byte strings, which atomos's values do not have: a string is always
//! text. Left out are the regular expressions, as atomos has one engine of
//! them and it is not yet in the workspace (`test`, `match`, `capture`,
//! `scan`, `split/2`, `splits`, `sub`, `gsub`), and the mathematical
//! functions the standard library of Rust cannot compute exactly (`erf`,
//! `erfc`, `exp10`, `gamma`, `lgamma`, `tgamma`, `j0`, `j1`, `jn`, `y0`,
//! `y1`, `yn`). `debug` and `stderr` hand what they show to the program's
//! global data ([`HasMessages`]), which writes it where the command writes
//! its messages.

pub(crate) mod input;
mod math;
mod time;

use std::borrow::Cow;
use std::time::{SystemTime, UNIX_EPOCH};

use atomos_cryptography::base64;
use atomos_uri::percent;
use jiff::tz::TimeZone;

use crate::language::box_iter::{BoxIter, box_once};
use crate::language::native::{Filter, Fun, bome, run, unary, unbound_argument, v};
use crate::language::{Bind, DataT, Error, Exn, RunPtr, ValR, ValX, ValXs, load};

/// The definitions of the library in the jq language.
const DEFINITIONS: &str = include_str!("../../data/library.jq");

/// The characters HTML escapes, in the order of [`HTML_REPS`].
const HTML_PATS: [&str; 5] = ["<", ">", "&", "'", "\""];

/// The entities HTML escapes [`HTML_PATS`] by.
const HTML_REPS: [&str; 5] = ["&lt;", "&gt;", "&amp;", "&apos;", "&quot;"];

/// The definitions of the library.
pub(crate) fn defs() -> impl Iterator<Item = load::parse::Def<&'static str>> {
    load::read(DEFINITIONS, |parser| parser.defs())
        .into_iter()
        .flatten()
}

/// The native filters of the library, such as `length`, `keys`, ...,
/// but also `now`, `debug`, `fromdateiso8601`, ...
///
/// This is the combination of [`base_funs`] and [`extra_funs`].
/// It does not include filters implemented by definition, such as `map`,
/// nor `input` and `inputs` ([`input::funs`]).
pub(crate) fn funs<D: DataT>() -> impl Iterator<Item = Fun<D>>
where
    for<'a> D::V<'a>: ValT,
    for<'a> D::Data<'a>: HasMessages<D::V<'a>>,
{
    base_funs().chain(extra_funs())
}

/// The minimal set of native filters, such as `length`, `keys`, ...,
/// but not `now`, `debug`, `fromdateiso8601`, ...
///
/// Does not return filters implemented by definition, such as `map`.
pub(crate) fn base_funs<D: DataT>() -> impl Iterator<Item = Fun<D>>
where
    for<'a> D::V<'a>: ValT,
{
    base_run()
        .into_vec()
        .into_iter()
        .chain(string_run().into_vec())
        .map(run)
}

/// The native filters beyond [`base_funs`]: the clock,
/// formats, mathematics, time, and the messages of `debug` and `stderr`.
pub(crate) fn extra_funs<D: DataT>() -> impl Iterator<Item = Fun<D>>
where
    for<'a> D::V<'a>: ValT,
    for<'a> D::Data<'a>: HasMessages<D::V<'a>>,
{
    [environment(), format(), math(), time(), log()]
        .into_iter()
        .flat_map(|fs| fs.into_vec().into_iter().map(run))
}

/// Values that the standard library can operate on.
pub(crate) trait ValT: crate::language::ValT + Ord + From<f64> + From<usize> {
    /// Convert an array into a sequence.
    ///
    /// This returns the original value as `Err` if it is not an array.
    fn into_seq<S: FromIterator<Self>>(self) -> Result<S, Self>;

    /// True if the value is integer.
    fn is_int(&self) -> bool;

    /// Use the value as machine-sized integer.
    ///
    /// If this function returns `Some(_)`, then [`Self::is_int`] must return true.
    /// However, the other direction must not necessarily be the case, because
    /// there may be integer values that are not representable by `isize`.
    fn as_isize(&self) -> Option<isize>;

    /// Use the value as floating-point number.
    ///
    /// This succeeds for all numeric values,
    /// rounding too large/small ones to +/- Infinity.
    fn as_f64(&self) -> Option<f64>;

    /// True if the value is interpreted as UTF-8 string.
    fn is_utf8_str(&self) -> bool;

    /// If the value is a string (whatever its interpretation), return its bytes.
    fn as_bytes(&self) -> Option<&[u8]>;

    /// If the value is interpreted as UTF-8 string, return its bytes.
    fn as_utf8_bytes(&self) -> Option<&[u8]> {
        self.is_utf8_str().then(|| self.as_bytes()).flatten()
    }

    /// If the value is a string (whatever its interpretation), return its bytes, else fail.
    fn try_as_bytes(&self) -> Result<&[u8], Error<Self>> {
        self.as_bytes().ok_or_else(|| self.fail_str())
    }

    /// If the value is interpreted as UTF-8 string, return its bytes, else fail.
    fn try_as_utf8_bytes(&self) -> Result<&[u8], Error<Self>> {
        self.as_utf8_bytes().ok_or_else(|| self.fail_str())
    }

    /// If the value is a string and `sub` is a slice of its bytes, the
    /// string shortened to `sub`. The library passes no other `sub`.
    fn as_sub_str(&self, sub: &[u8]) -> Self;

    /// Interpret bytes as UTF-8 string value.
    fn from_utf8_bytes(bytes: impl AsRef<[u8]> + Send + 'static) -> Self;
}

/// Global data that takes what `debug` and `stderr` show, for the command
/// to write where it writes its messages, as jq writes them to its
/// standard error.
pub(crate) trait HasMessages<V> {
    /// Show a value `debug` is given, as jq shows `["DEBUG:",value]`.
    fn debug(&self, value: &V);

    /// Write the text `stderr` writes of a value: a string's own
    /// characters, any other value as JSON, with no line's end after it.
    fn stderr(&self, text: &str);
}

/// Convenience trait for implementing the core functions.
trait ValTx: ValT + Sized {
    /// The elements of an array, else a type error.
    fn into_vec(self) -> Result<Vec<Self>, Error<Self>> {
        self.into_seq().map_err(|value| Error::typ(value, "array"))
    }

    /// The value as machine-sized integer, else a type error.
    fn try_as_isize(&self) -> Result<isize, Error<Self>> {
        self.as_isize()
            .ok_or_else(|| Error::typ(self.clone(), "integer"))
    }

    /// The value as 32-bit integer, else an error.
    fn try_as_i32(&self) -> Result<i32, Error<Self>> {
        self.try_as_isize()?.try_into().map_err(Error::str)
    }

    /// The value as floating-point number, else a type error.
    fn try_as_f64(&self) -> Result<f64, Error<Self>> {
        self.as_f64()
            .ok_or_else(|| Error::typ(self.clone(), "number"))
    }

    /// Apply a function to an array.
    fn mutate_arr(self, f: impl FnOnce(&mut Vec<Self>)) -> ValR<Self> {
        let mut a = self.into_vec()?;
        f(&mut a);
        Ok(Self::from_iter(a))
    }

    /// Apply a function to an array.
    fn try_mutate_arr<'a, F>(self, f: F) -> ValX<'a, Self>
    where
        F: FnOnce(&mut Vec<Self>) -> Result<(), Exn<'a, Self>>,
    {
        let mut a = self.into_vec()?;
        f(&mut a)?;
        Ok(Self::from_iter(a))
    }

    /// Round a number by `f`: an integer stays as it is, and a rounded
    /// float beyond the machine's integers is written without decimal
    /// places, like an integer.
    fn round(self, f: impl FnOnce(f64) -> f64) -> ValR<Self> {
        if self.is_int() {
            return Ok(self);
        }
        let rounded = f(self.try_as_f64()?);
        if !rounded.is_finite() {
            return Ok(Self::from(rounded));
        }
        match integer_of(rounded).and_then(|integer| isize::try_from(integer).ok()) {
            Some(integer) => Ok(Self::from(integer)),
            None => Self::from_num(&format!("{rounded:.0}")),
        }
    }

    /// If the value is interpreted as UTF-8 string,
    /// return its `str` representation.
    fn try_as_str(&self) -> Result<&str, Error<Self>> {
        self.try_as_utf8_bytes()
            .and_then(|bytes| std::str::from_utf8(bytes).map_err(Error::str))
    }

    /// A string made by `f` of the bytes of this string, else a type error.
    fn map_utf8_str<B>(self, f: impl FnOnce(&[u8]) -> B) -> ValR<Self>
    where
        B: AsRef<[u8]> + Send + 'static,
    {
        Ok(Self::from_utf8_bytes(f(self.try_as_utf8_bytes()?)))
    }

    /// This string shortened to the part `f` leaves of it, else a type
    /// error.
    fn trim_utf8_with(&self, f: impl FnOnce(&str) -> &str) -> ValR<Self> {
        Ok(self.as_sub_str(f(self.try_as_str()?).as_bytes()))
    }

    /// Helper function to strip away the prefix or suffix of a string.
    fn strip_fix<F>(self, fix: &Self, f: F) -> Result<Self, Error<Self>>
    where
        F: for<'a> FnOnce(&'a [u8], &[u8]) -> Option<&'a [u8]>,
    {
        // As jq does, an input or a fix that is no string leaves the input
        // as it is.
        let (Ok(text), Ok(fix)) = (self.try_as_bytes(), fix.try_as_bytes()) else {
            return Ok(self);
        };
        Ok(match f(text, fix) {
            Some(sub) => self.as_sub_str(sub),
            None => self,
        })
    }

    /// The type error of a value that is not a string.
    fn fail_str(&self) -> Error<Self> {
        Error::typ(self.clone(), "string")
    }
}
impl<T: ValT> ValTx for T {}

/// The integer part of `float`, where it is within the range of `i64`:
/// never for an infinity or NaN.
#[expect(
    clippy::cast_possible_truncation,
    reason = "the float is integral and within the range of i64, so the cast is exact"
)]
fn integer_of(float: f64) -> Option<i64> {
    /// 2 to the power 63, the first float beyond `i64::MAX`.
    const TWO_TO_63: f64 = 9_223_372_036_854_775_808.0;
    let integral = float.trunc();
    (-TWO_TO_63..TWO_TO_63)
        .contains(&integral)
        .then_some(integral as i64)
}

/// Sort array by the given function.
fn sort_by<'a, V: ValT>(xs: &mut [V], f: impl Fn(V) -> ValXs<'a, V>) -> Result<(), Exn<'a, V>> {
    // Some(exception) iff an exception has previously occurred
    let mut failure = None;
    xs.sort_by_cached_key(|x| {
        if failure.is_some() {
            return Vec::new();
        }
        match f(x.clone()).collect() {
            Ok(keys) => keys,
            Err(exception) => {
                failure = Some(exception);
                Vec::new()
            }
        }
    });
    failure.map_or(Ok(()), Err)
}

/// Group an array by the given function.
fn group_by<'a, V: ValT>(xs: Vec<V>, f: impl Fn(V) -> ValXs<'a, V>) -> ValX<'a, V> {
    let mut yx: Vec<(Vec<V>, V)> = xs
        .into_iter()
        .map(|x| Ok((f(x.clone()).collect::<Result<_, _>>()?, x)))
        .collect::<Result<_, Exn<_>>>()?;

    yx.sort_by(|(left, _), (right, _)| left.cmp(right));

    let mut grouped = Vec::new();
    let mut yx = yx.into_iter();
    if let Some((mut group_y, first_x)) = yx.next() {
        let mut group = Vec::from([first_x]);
        for (y, x) in yx {
            if group_y != y {
                grouped.push(V::from_iter(std::mem::take(&mut group)));
                group_y = y;
            }
            group.push(x);
        }
        // the last group, never empty: it holds at least its first element
        grouped.push(V::from_iter(group));
    }

    Ok(V::from_iter(grouped))
}

/// Get the minimum or maximum element from an array according to the given function.
fn cmp_by<'a, V: Clone, F, R>(xs: Vec<V>, f: F, replace: R) -> Result<Option<V>, Exn<'a, V>>
where
    F: Fn(V) -> ValXs<'a, V>,
    R: Fn(&[V], &[V]) -> bool,
{
    let iter = xs.into_iter();
    let mut iter = iter.map(|x| (x.clone(), f(x).collect::<Result<Vec<_>, _>>()));
    let Some((mut mx, my)) = iter.next() else {
        return Ok(None);
    };
    let mut my = my?;
    for (x, y) in iter {
        let y = y?;
        if replace(&my, &y) {
            (mx, my) = (x, y);
        }
    }
    Ok(Some(mx))
}

/// Convert a string into an array of its Unicode codepoints. A string is
/// text, always valid UTF-8, so that no negative integer of an invalid
/// byte, as jaq's byte strings give, is met.
fn explode<V: ValT>(s: &str) -> impl Iterator<Item = ValR<V>> {
    // conversion from u32 to isize may fail on 32-bit systems for high characters
    s.chars().map(|character| {
        isize::try_from(u32::from(character))
            .map(V::from)
            .map_err(Error::str)
    })
}

/// Convert an array of Unicode codepoints
/// (with negative integers representing UTF-8 errors) into a string.
fn implode<V: ValT>(xs: &[V]) -> Result<Vec<u8>, Error<V>> {
    let mut bytes = Vec::with_capacity(xs.len());
    for x in xs {
        // on 32-bit systems, some high u32 values cannot be represented as isize
        let i = x.try_as_isize()?;
        if let Some(byte) = i
            .checked_neg()
            .and_then(|negated| u8::try_from(negated).ok())
        {
            bytes.push(byte);
        } else {
            // may fail e.g. on `[1114112] | implode`
            let character = u32::try_from(i).ok().and_then(char::from_u32);
            let character =
                character.ok_or_else(|| Error::str(format_args!("cannot use {i} as character")))?;
            bytes.extend(character.encode_utf8(&mut [0; 4]).as_bytes());
        }
    }
    Ok(bytes)
}

/// The one output of `r`, if it holds one, or its error.
fn once_or_empty<'a, T: 'a, E: 'a>(r: Result<Option<T>, E>) -> BoxIter<'a, Result<T, E>> {
    Box::new(r.transpose().into_iter())
}

/// The native filters on numbers and arrays, and `halt`.
fn base_run<D: DataT>() -> Box<[Filter<RunPtr<D>>]>
where
    for<'a> D::V<'a>: ValT,
{
    let filter_argument = || [Bind::Fun(())].into();
    Box::new([
        ("floor", v(0), |cv| bome(cv.1.round(f64::floor))),
        ("round", v(0), |cv| bome(cv.1.round(f64::round))),
        ("ceil", v(0), |cv| bome(cv.1.round(f64::ceil))),
        ("reverse", v(0), |cv| bome(cv.1.mutate_arr(|a| a.reverse()))),
        ("sort", v(0), |cv| bome(cv.1.mutate_arr(|a| a.sort()))),
        // Each argument is bound as the signature says in every compiled
        // program; `unbound_argument` answers only a context that is not.
        ("sort_by", filter_argument(), |mut cv| {
            cv.0.pop_fun().map_or_else(unbound_argument, |(f, fc)| {
                let f = move |v| f.run((fc.clone(), v));
                box_once(cv.1.try_mutate_arr(|a| sort_by(a, f)))
            })
        }),
        ("group_by", filter_argument(), |mut cv| {
            cv.0.pop_fun().map_or_else(unbound_argument, |(f, fc)| {
                let f = move |v| f.run((fc.clone(), v));
                box_once(
                    cv.1.into_vec()
                        .map_err(Exn::from)
                        .and_then(|xs| group_by(xs, f)),
                )
            })
        }),
        ("min_by_or_empty", filter_argument(), |mut cv| {
            cv.0.pop_fun().map_or_else(unbound_argument, |(f, fc)| {
                let f = move |a| cmp_by(a, |v| f.run((fc.clone(), v)), |my, y| y < my);
                once_or_empty(cv.1.into_vec().map_err(Exn::from).and_then(f))
            })
        }),
        ("max_by_or_empty", filter_argument(), |mut cv| {
            cv.0.pop_fun().map_or_else(unbound_argument, |(f, fc)| {
                let f = move |a| cmp_by(a, |v| f.run((fc.clone(), v)), |my, y| y >= my);
                once_or_empty(cv.1.into_vec().map_err(Exn::from).and_then(f))
            })
        }),
        ("halt", v(1), |mut cv| {
            cv.0.pop_var().map_or_else(unbound_argument, |exit_code| {
                let exit_code = exit_code.try_as_i32().map_err(Exn::from);
                box_once(exit_code.and_then(|exit_code| Err(Exn::halt(exit_code))))
            })
        }),
    ])
}

/// The native filters on strings.
fn string_run<D: DataT>() -> Box<[Filter<RunPtr<D>>]>
where
    for<'a> D::V<'a>: ValT,
{
    Box::new([
        ("utf8bytelength", v(0), |cv| {
            bome(
                cv.1.try_as_utf8_bytes()
                    .and_then(|s| isize::try_from(s.len()).map(D::V::from).map_err(Error::str)),
            )
        }),
        ("explode", v(0), |cv| {
            bome(cv.1.try_as_str().and_then(|s| explode(s).collect()))
        }),
        ("implode", v(0), |cv| {
            bome(
                cv.1.into_vec()
                    .and_then(|xs| implode(&xs))
                    .map(D::V::from_utf8_bytes),
            )
        }),
        ("ascii_downcase", v(0), |cv| {
            bome(cv.1.map_utf8_str(<[u8]>::to_ascii_lowercase))
        }),
        ("ascii_upcase", v(0), |cv| {
            bome(cv.1.map_utf8_str(<[u8]>::to_ascii_uppercase))
        }),
        ("startswith", v(1), |cv| {
            unary(cv, |v, s| {
                Ok(v.try_as_bytes()?.starts_with(s.try_as_bytes()?).into())
            })
        }),
        ("endswith", v(1), |cv| {
            unary(cv, |v, s| {
                Ok(v.try_as_bytes()?.ends_with(s.try_as_bytes()?).into())
            })
        }),
        ("ltrimstr", v(1), |cv| {
            unary(cv, |v, pre| v.strip_fix(&pre, <[u8]>::strip_prefix))
        }),
        ("rtrimstr", v(1), |cv| {
            unary(cv, |v, suf| v.strip_fix(&suf, <[u8]>::strip_suffix))
        }),
        ("trim", v(0), |cv| bome(cv.1.trim_utf8_with(str::trim))),
        ("ltrim", v(0), |cv| {
            bome(cv.1.trim_utf8_with(str::trim_start))
        }),
        ("rtrim", v(0), |cv| bome(cv.1.trim_utf8_with(str::trim_end))),
        ("escape_sh", v(0), |cv| {
            bome(cv.1.map_utf8_str(|s| replace(s, &["'"], &["'\\''"])))
        }),
    ])
}

/// The seconds since the Unix epoch, now.
fn now<V: From<String>>() -> Result<f64, Error<V>> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs_f64())
        .map_err(Error::str)
}

/// The native filter of the clock. The environment, `env` and `$ENV`, is
/// the command's, which holds it in its context rather than reading the
/// process's.
fn environment<D: DataT>() -> Box<[Filter<RunPtr<D>>]>
where
    for<'a> D::V<'a>: ValT,
{
    Box::new([("now", v(0), |_| bome(now().map(D::V::from)))])
}

/// `text` with every one of `patterns` replaced by the replacement at its
/// place in `replacements`: at each byte the first pattern that begins
/// there, and the text after a replaced pattern searched again.
fn replace(text: &[u8], patterns: &[&str], replacements: &[&str]) -> Vec<u8> {
    let mut replaced = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some((&byte, after)) = rest.split_first() {
        let found = patterns
            .iter()
            .zip(replacements)
            .filter(|(pattern, _)| !pattern.is_empty())
            .find_map(|(pattern, replacement)| {
                Some((rest.strip_prefix(pattern.as_bytes())?, replacement))
            });
        if let Some((after_pattern, replacement)) = found {
            replaced.extend_from_slice(replacement.as_bytes());
            rest = after_pattern;
        } else {
            replaced.push(byte);
            rest = after;
        }
    }
    replaced
}

/// The native filters of the formats `@html`, `@uri` and `@base64` and
/// their reverses.
fn format<D: DataT>() -> Box<[Filter<RunPtr<D>>]>
where
    for<'a> D::V<'a>: ValT,
{
    Box::new([
        ("escape_html", v(0), |cv| {
            bome(cv.1.map_utf8_str(|s| replace(s, &HTML_PATS, &HTML_REPS)))
        }),
        ("unescape_html", v(0), |cv| {
            bome(cv.1.map_utf8_str(|s| replace(s, &HTML_REPS, &HTML_PATS)))
        }),
        ("encode_uri", v(0), |cv| {
            bome(cv.1.map_utf8_str(|s| percent::write(s, percent::UNRESERVED)))
        }),
        ("decode_uri", v(0), |cv| {
            bome(
                cv.1.try_as_utf8_bytes()
                    .and_then(|s| percent::read(s).map_err(Error::str))
                    .map(D::V::from_utf8_bytes),
            )
        }),
        ("encode_base64", v(0), |cv| {
            bome(cv.1.map_utf8_str(base64::encode))
        }),
        ("decode_base64", v(0), |cv| {
            bome(
                cv.1.try_as_str()
                    .and_then(|text| base64::decode(text).map_err(Error::str))
                    .map(D::V::from_utf8_bytes),
            )
        }),
    ])
}

/// The native filters of mathematics, each of a function of C's `math.h`
/// as jq names it.
fn math<D: DataT>() -> Box<[Filter<RunPtr<D>>]>
where
    for<'a> D::V<'a>: ValT,
{
    Box::new([
        ("acos", v(0), |cv| bome(math::f_f(&cv.1, f64::acos))),
        ("acosh", v(0), |cv| bome(math::f_f(&cv.1, f64::acosh))),
        ("asin", v(0), |cv| bome(math::f_f(&cv.1, f64::asin))),
        ("asinh", v(0), |cv| bome(math::f_f(&cv.1, f64::asinh))),
        ("atan", v(0), |cv| bome(math::f_f(&cv.1, f64::atan))),
        ("atanh", v(0), |cv| bome(math::f_f(&cv.1, f64::atanh))),
        ("cbrt", v(0), |cv| bome(math::f_f(&cv.1, f64::cbrt))),
        ("cos", v(0), |cv| bome(math::f_f(&cv.1, f64::cos))),
        ("cosh", v(0), |cv| bome(math::f_f(&cv.1, f64::cosh))),
        ("exp", v(0), |cv| bome(math::f_f(&cv.1, f64::exp))),
        ("exp2", v(0), |cv| bome(math::f_f(&cv.1, f64::exp2))),
        ("expm1", v(0), |cv| bome(math::f_f(&cv.1, f64::exp_m1))),
        ("fabs", v(0), |cv| bome(math::f_f(&cv.1, f64::abs))),
        ("frexp", v(0), |cv| bome(math::f_fi(&cv.1, math::frexp))),
        ("ilogb", v(0), |cv| bome(math::f_i(&cv.1, math::ilogb))),
        ("log", v(0), |cv| bome(math::f_f(&cv.1, f64::ln))),
        ("log10", v(0), |cv| bome(math::f_f(&cv.1, f64::log10))),
        ("log1p", v(0), |cv| bome(math::f_f(&cv.1, f64::ln_1p))),
        ("log2", v(0), |cv| bome(math::f_f(&cv.1, f64::log2))),
        // logb is a definition of the library
        ("modf", v(0), |cv| bome(math::f_ff(&cv.1, math::modf))),
        ("nearbyint", v(0), |cv| {
            bome(math::f_f(&cv.1, f64::round_ties_even))
        }),
        // pow10 is a definition of the library
        ("rint", v(0), |cv| {
            bome(math::f_f(&cv.1, f64::round_ties_even))
        }),
        // significand is a definition of the library
        ("sin", v(0), |cv| bome(math::f_f(&cv.1, f64::sin))),
        ("sinh", v(0), |cv| bome(math::f_f(&cv.1, f64::sinh))),
        ("sqrt", v(0), |cv| bome(math::f_f(&cv.1, f64::sqrt))),
        ("tan", v(0), |cv| bome(math::f_f(&cv.1, f64::tan))),
        ("tanh", v(0), |cv| bome(math::f_f(&cv.1, f64::tanh))),
        ("trunc", v(0), |cv| bome(math::f_f(&cv.1, f64::trunc))),
        ("atan2", v(2), |cv| bome(math::ff_f(cv, f64::atan2))),
        ("copysign", v(2), |cv| bome(math::ff_f(cv, f64::copysign))),
        // drem is a definition of the library
        ("fdim", v(2), |cv| bome(math::ff_f(cv, math::fdim))),
        ("fmax", v(2), |cv| bome(math::ff_f(cv, f64::max))),
        ("fmin", v(2), |cv| bome(math::ff_f(cv, f64::min))),
        ("fmod", v(2), |cv| bome(math::ff_f(cv, math::fmod))),
        ("hypot", v(2), |cv| bome(math::ff_f(cv, f64::hypot))),
        ("ldexp", v(2), |cv| bome(math::fi_f(cv, math::scalbn))),
        ("nextafter", v(2), |cv| {
            bome(math::ff_f(cv, math::nextafter))
        }),
        // nexttoward is a definition of the library
        ("pow", v(2), |cv| bome(math::ff_f(cv, f64::powf))),
        ("remainder", v(2), |cv| {
            bome(math::ff_f(cv, math::remainder))
        }),
        // scalb is a definition of the library
        ("scalbln", v(2), |cv| bome(math::fi_f(cv, math::scalbn))),
        ("fma", v(3), |cv| bome(math::fff_f(cv, f64::mul_add))),
    ])
}

/// The native filters of dates and times.
fn time<D: DataT>() -> Box<[Filter<RunPtr<D>>]>
where
    for<'a> D::V<'a>: ValT,
{
    Box::new([
        ("fromdateiso8601", v(0), |cv| {
            bome(cv.1.try_as_str().and_then(time::from_iso8601))
        }),
        ("todateiso8601", v(0), |cv| {
            bome(time::to_iso8601(&cv.1).map(D::V::from))
        }),
        ("strftime", v(1), |cv| {
            unary(cv, |value, layout| {
                time::strftime(&value, layout.try_as_str()?, TimeZone::UTC)
            })
        }),
        ("strflocaltime", v(1), |cv| {
            unary(cv, |value, layout| {
                time::strftime(&value, layout.try_as_str()?, TimeZone::system())
            })
        }),
        ("gmtime", v(0), |cv| {
            bome(time::gmtime(&cv.1, TimeZone::UTC))
        }),
        ("localtime", v(0), |cv| {
            bome(time::gmtime(&cv.1, TimeZone::system()))
        }),
        ("strptime", v(1), |cv| {
            unary(cv, |value, layout| {
                time::strptime(value.try_as_str()?, layout.try_as_str()?)
            })
        }),
        ("mktime", v(0), |cv| bome(time::mktime(&cv.1))),
    ])
}

/// The text `stderr` writes of a value: a string's own characters, any
/// other value as JSON.
fn raw_text<V: ValT>(value: &V) -> Cow<'_, str> {
    match value.as_utf8_bytes() {
        Some(bytes) => String::from_utf8_lossy(bytes),
        None => Cow::Owned(value.to_string()),
    }
}

/// The native filters that hand a message to the global data and return
/// nothing: `debug_empty` and `stderr_empty`, of which the library defines
/// `debug` and `stderr`.
fn log<D: DataT>() -> Box<[Filter<RunPtr<D>>]>
where
    for<'a> D::V<'a>: ValT,
    for<'a> D::Data<'a>: HasMessages<D::V<'a>>,
{
    Box::new([
        ("debug_empty", v(0), |cv| {
            cv.0.data().debug(&cv.1);
            Box::new(std::iter::empty())
        }),
        ("stderr_empty", v(0), |cv| {
            cv.0.data().stderr(&raw_text(&cv.1));
            Box::new(std::iter::empty())
        }),
    ])
}

#[cfg(test)]
mod tests {
    mod definitions {
        use crate::language::load;
        use crate::library::{DEFINITIONS, defs};

        /// Verifies: REQ-JQ-1. Technique: exhaustive, every definition.
        /// Oracle: specification, the text's own `def` lines.
        #[test]
        fn the_library_parses_whole_into_one_definition_per_def_line() {
            let written = DEFINITIONS
                .lines()
                .filter(|line| line.starts_with("def "))
                .count();
            let parsed = load::read(DEFINITIONS, |parser| parser.defs());
            assert_eq!(parsed.as_ref().map(Vec::len), Some(written));
            assert_eq!(defs().count(), written);
        }

        /// Verifies: REQ-JQ-1. Technique: partition, each kind of function
        /// left out. Oracle: specification, the functions this library does
        /// not have (`ATTRIBUTION.md`'s differences: the regular expressions
        /// and the math functions missing).
        #[test]
        fn the_library_calls_no_function_it_leaves_out() {
            for name in [
                "matches", "split_", "tgamma", "lgamma", "erf", "exp10", "j0", "j1", "y0", "y1",
            ] {
                assert!(!DEFINITIONS.contains(name), "{name}");
            }
        }
    }

    mod escaping {
        use crate::library::{HTML_PATS, HTML_REPS, replace};

        /// Verifies: REQ-JQ-1. Technique: partition, each character HTML
        /// escapes. Oracle: specification, jq 1.7's manual on `@html`.
        #[test]
        fn html_s_five_characters_are_escaped_and_unescaped_once() {
            let text = b"<a title='x'>\"&\"</a>";
            let escaped = replace(text, &HTML_PATS, &HTML_REPS);
            assert_eq!(
                escaped,
                b"&lt;a title=&apos;x&apos;&gt;&quot;&amp;&quot;&lt;/a&gt;"
            );
            assert_eq!(replace(&escaped, &HTML_REPS, &HTML_PATS), text);
            assert_eq!(replace(b"&amp;lt;", &HTML_REPS, &HTML_PATS), b"&lt;");
            assert_eq!(replace(b"", &HTML_PATS, &HTML_REPS), b"");
        }

        /// Verifies: REQ-JQ-1. Technique: boundary, a quote at either end.
        /// Oracle: specification, jq 1.7's manual on `@sh`.
        #[test]
        fn a_quote_in_a_shell_word_is_closed_escaped_and_reopened() {
            assert_eq!(replace(b"it's", &["'"], &["'\\''"]), b"it'\\''s");
            assert_eq!(replace(b"''", &["'"], &["'\\''"]), b"'\\'''\\''");
        }
    }

    mod formats {
        use std::ffi::OsString;

        /// The status of `jq -c FILTER` on the JSON text `input`, and what
        /// it writes.
        fn ran(filter: &str, input: &str) -> (u8, String) {
            let words: Vec<OsString> = ["-c", "--", filter]
                .into_iter()
                .map(OsString::from)
                .collect();
            let mut output = Vec::new();
            let mut error = Vec::new();
            let status = crate::run(
                &words,
                &mut crate::Context {
                    input: &mut input.as_bytes(),
                    output: &mut output,
                    error: &mut error,
                    terminal: false,
                    environment: &[],
                },
            );
            (status, String::from_utf8_lossy(&output).into_owned())
        }

        /// Verifies: REQ-JQ-1. Technique: partition, an entity and one
        /// escaped twice. Oracle: specification, `ATTRIBUTION.md`'s
        /// differences (`@htmld` exists, jaq's reverse of `@html`).
        #[test]
        fn htmld_turns_each_of_html_s_entities_back_into_its_character_once() {
            let (status, output) = ran("@htmld", r#""&lt;b&gt; &amp;amp;""#);
            assert_eq!((status, output.as_str()), (0, "\"<b> &amp;\"\n"));
        }
    }

    mod rounding {
        use crate::library::integer_of;

        /// Verifies: REQ-JQ-5. Technique: boundary, the values upstream's
        /// rounding was proved on and the ends of `i64`. Oracle:
        /// specification, truncation toward zero (IEEE 754's
        /// roundToIntegralTowardZero) within `i64`'s range, -2^63 to 2^63
        /// less one.
        #[test]
        fn a_float_s_integer_part_is_taken_where_it_fits_in_i64() {
            let two_to_53 = 9_007_199_254_740_992.0;
            let two_to_63 = 9_223_372_036_854_775_808.0;
            for (float, integer) in [
                (f64::NEG_INFINITY, None),
                (-two_to_53, Some(-9_007_199_254_740_992)),
                (-1.5, Some(-1)),
                (-0.5, Some(0)),
                (-f64::from_bits(1), Some(0)),
                (-0.0, Some(0)),
                (0.0, Some(0)),
                (f64::from_bits(1), Some(0)),
                (0.5, Some(0)),
                (1.5, Some(1)),
                (two_to_53, Some(9_007_199_254_740_992)),
                (f64::INFINITY, None),
                (f64::NAN, None),
                (-two_to_63, Some(i64::MIN)),
                (f64::next_down(two_to_63), Some(i64::MAX - 1023)),
                (two_to_63, None),
            ] {
                assert_eq!(integer_of(float), integer, "{float}");
            }
        }
    }
}
