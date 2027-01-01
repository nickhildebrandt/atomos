// SPDX-License-Identifier: MIT OR Apache-2.0

//! An error's type made whole: its `Display`, its `Error` and its `From`,
//! written by [`error!`](crate::error) from the type as it is declared, so
//! that every error of the workspace says its message and its cause one
//! way (§5d rule 22, §6).
//!
//! It is a declarative macro, since the workspace writes no procedural
//! one (§5d rule 46): the same three impls written for each error type,
//! which only a macro can take from the type's declaration. Its marks are
//! the ones every Rust programmer knows from `thiserror` -- `#[error(...)]`
//! on a variant or a struct, `#[source]` and `#[from]` on a field,
//! `#[error(transparent)]` -- and a declaration inside it is Rust as it is
//! written anywhere else, read by the conformance rules as an item.
//!
//! What a message may name, and what it may not, follows from a macro's
//! hygiene: a named field is bound by its own name, and the literal names
//! it (`{path}`), as `format!`'s implicit arguments do; a tuple's fields
//! are the literal's positional arguments (`{0}`), each field that is no
//! cause in its place; arguments after the literal are `format!`'s, Rust
//! expressions of the named fields and of what the module holds. A text
//! computed from a tuple's fields, or from the value as a whole, is a
//! `Display` written out beside the type, which the macro then leaves
//! alone: it writes `Error` and `From` alone for a type whose variants
//! carry no message.

/// The one way a field is returned as an error's `source()`, whatever its
/// type: an error of a sized type -- an `Arc` of any error among them --
/// and the trait object behind a box, `Box<dyn Error + Send + Sync>` or
/// `Box<dyn Error>`, as `&dyn Error`. Public
/// because [`error!`](crate::error) expands to it in its caller's crate.
#[doc(hidden)]
pub trait Cause {
    /// The cause as an error of its own.
    fn as_cause(&self) -> &(dyn std::error::Error + 'static);
}

impl<T: std::error::Error + 'static> Cause for T {
    fn as_cause(&self) -> &(dyn std::error::Error + 'static) {
        self
    }
}

impl Cause for dyn std::error::Error + 'static {
    fn as_cause(&self) -> &(dyn std::error::Error + 'static) {
        self
    }
}

impl Cause for dyn std::error::Error + Send + Sync + 'static {
    fn as_cause(&self) -> &(dyn std::error::Error + 'static) {
        self
    }
}

/// The cause beneath a field an `#[error(transparent)]` variant hands on:
/// the field's own `source()`, of an error of any lifetime -- a borrowed
/// one among them -- and of one behind a box, reached as a method is.
/// Public because [`error!`](crate::error) expands to it in its caller's
/// crate.
#[doc(hidden)]
pub trait Beneath {
    /// The field's own cause.
    fn source_beneath(&self) -> Option<&(dyn std::error::Error + 'static)>;
}

impl<T: std::error::Error + ?Sized> Beneath for T {
    fn source_beneath(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source()
    }
}

/// A field returned as `source()`, held so that the way it is returned is
/// chosen by its type: `(&&&&Held(field)).into_source()` asks the four traits
/// below in their order, each one reference further from the call's, and
/// the first whose type matches answers -- an optional box of a trait
/// object ([`OptionalBox`]), an optional error ([`Optional`]), an error
/// ([`Present`]), a box of a trait object ([`Boxed`]). A macro
/// sees a field's type only whole, so the compiler's choice of a method is
/// what tells an `Option` from the error it holds. Public because
/// [`error!`](crate::error) expands to it in its caller's crate.
#[doc(hidden)]
#[derive(Debug)]
pub struct Held<'a, T: ?Sized>(pub &'a T);

/// The cause of an optional box of a trait object: what the box holds,
/// where there is one.
#[doc(hidden)]
pub trait OptionalBox<'a> {
    /// The cause, where there is one.
    fn into_source(self) -> Option<&'a (dyn std::error::Error + 'static)>;
}

impl<'a> OptionalBox<'a>
    for &&&&Held<'a, Option<Box<dyn std::error::Error + Send + Sync + 'static>>>
{
    fn into_source(self) -> Option<&'a (dyn std::error::Error + 'static)> {
        self.0.as_deref().map(Cause::as_cause)
    }
}

/// The cause of an optional error: the error, where there is one.
#[doc(hidden)]
pub trait Optional<'a> {
    /// The cause, where there is one.
    fn into_source(self) -> Option<&'a (dyn std::error::Error + 'static)>;
}

impl<'a, T: Cause> Optional<'a> for &&&Held<'a, Option<T>> {
    fn into_source(self) -> Option<&'a (dyn std::error::Error + 'static)> {
        self.0.as_ref().map(Cause::as_cause)
    }
}

/// The cause that is an error itself.
#[doc(hidden)]
pub trait Present<'a> {
    /// The cause.
    fn into_source(self) -> Option<&'a (dyn std::error::Error + 'static)>;
}

impl<'a, T: Cause + ?Sized> Present<'a> for &&Held<'a, T> {
    fn into_source(self) -> Option<&'a (dyn std::error::Error + 'static)> {
        Some(Cause::as_cause(self.0))
    }
}

/// The cause behind a box of a trait object, which is no error itself:
/// what it holds.
#[doc(hidden)]
pub trait Boxed<'a> {
    /// The cause.
    fn into_source(self) -> Option<&'a (dyn std::error::Error + 'static)>;
}

impl<'a, T: Cause + ?Sized> Boxed<'a> for &Held<'a, Box<T>> {
    fn into_source(self) -> Option<&'a (dyn std::error::Error + 'static)> {
        Some(Cause::as_cause(&**self.0))
    }
}

/// An error's type, declared inside it, and its `Display`, its
/// `std::error::Error` and its `From` conversions, written from the
/// declaration.
///
/// Each variant of an enum, or the struct itself, says its message in
/// `#[error(...)]`, after its documentation: a literal as `format!` takes
/// it, a named field by its name in it, a tuple's fields that are no cause
/// by their place, `{0}`, and `format!`'s arguments after it, Rust
/// expressions of the named fields. `#[error(transparent)]` says the one
/// field's message and hands on its cause. A field marked `#[source]` is
/// the error's `source()` and is never named in its message (§6); one
/// marked `#[from]` is its source too, and the error is made from it by
/// `From`, which the variant then holds alone.
///
/// ```
/// atomos_error::error! {
///     /// Why a setting could not be read.
///     #[derive(Debug)]
///     pub enum Unread {
///         /// Its file could not be opened.
///         #[error("the settings at {path} could not be opened")]
///         Opened {
///             /// Where the file was looked for.
///             path: String,
///             /// Why it could not be opened.
///             #[source]
///             cause: std::io::Error,
///         },
///         /// A line holds no key.
///         #[error("line {0} holds no key")]
///         Keyless(usize),
///         /// The file's text is no UTF-8.
///         #[error(transparent)]
///         Text(#[from] std::str::Utf8Error),
///     }
/// }
///
/// let unread = Unread::Keyless(3);
/// assert_eq!(unread.to_string(), "line 3 holds no key");
/// ```
///
/// A type whose text is computed -- from a tuple's fields, or from the
/// value as a whole -- carries no message: its `Display` is written out
/// beside it, and the macro writes `Error` and `From` alone. Such a type
/// may be generic; its parameters' bounds are written in its declaration.
///
/// A variant made from its cause by `From` holds that cause alone: a
/// conversion would have to make every other field up.
///
/// ```compile_fail
/// atomos_error::error! {
///     #[derive(Debug)]
///     pub enum Unread {
///         #[error("line {0} could not be read")]
///         Line(usize, #[from] std::io::Error),
///     }
/// }
/// ```
#[macro_export]
macro_rules! error {
    // An enum whose every variant says its message.
    (
        $(#[$($attribute:tt)*])*
        $visibility:vis enum $name:ident {
            $(
                $(#[doc = $variant_doc:literal])*
                #[error($($message:tt)+)]
                $variant:ident
                $((
                    $(
                        $(#[$tuple_mark:ident $(= $tuple_doc:literal)? $(($($tuple_argument:tt)*))?])*
                        $tuple_type:ty
                    ),* $(,)?
                ))?
                $({
                    $(
                        $(#[$named_mark:ident $(= $named_doc:literal)? $(($($named_argument:tt)*))?])*
                        $named:ident : $named_type:ty
                    ),* $(,)?
                })?
            ),* $(,)?
        }
    ) => {
        $(#[$($attribute)*])*
        $visibility enum $name {
            $(
                $(#[doc = $variant_doc])*
                $variant
                $((
                    $(
                        $($(#[doc = $tuple_doc])?)*
                        $($(#[$tuple_mark($($tuple_argument)*)])?)*
                        $tuple_type
                    ),*
                ))?
                $({
                    $(
                        $($(#[doc = $named_doc])?)*
                        $($(#[$named_mark($($named_argument)*)])?)*
                        $named: $named_type
                    ),*
                })?
            ),*
        }

        impl ::core::fmt::Display for $name {
            fn fmt(&self, formatter: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                match self {
                    $(
                        $crate::__bound!(
                            [Self::$variant] [_0 _1 _2 _3 _4 _5 _6 _7]
                            $(($([$($tuple_mark)*])*))?
                            $({$($named)*})?
                        ) => $crate::__said!(
                            formatter [_0 _1 _2 _3 _4 _5 _6 _7]
                            $(($([$($tuple_mark)*])*))?
                            $({$($named)*})?
                            [$($message)+]
                        ),
                    )*
                }
            }
        }

        $crate::__caused!(
            [] [] [] $name
            $([
                [Self::$variant] [$($message)+]
                $(($([$($tuple_mark)*] $tuple_type),*))?
                $({$([$($named_mark)*] $named $named_type),*})?
            ])*
        );
    };

    // An enum whose `Display` is written out: `Error` and `From` alone. A
    // variant may hand its one field's message and cause on,
    // `#[error(transparent)]`, which its `Display` says too.
    (
        $(#[$($attribute:tt)*])*
        $visibility:vis enum $name:ident
        $(<
            $($lifetime:lifetime),* $(,)?
            $(
                $parameter:ident
                $(: $bound:ident $(:: $bound_path:ident)* $(+ $bound_lifetime:lifetime)*)?
            ),* $(,)?
        >)?
        $(where $($constrained:ident : $constraint:ident $(:: $constraint_path:ident)*),+ $(,)?)?
        {
            $(
                $(#[doc = $variant_doc:literal])*
                $(#[error($transparent:ident)])?
                $variant:ident
                $((
                    $(
                        $(#[$tuple_mark:ident $(= $tuple_doc:literal)? $(($($tuple_argument:tt)*))?])*
                        $tuple_type:ty
                    ),* $(,)?
                ))?
                $({
                    $(
                        $(#[$named_mark:ident $(= $named_doc:literal)? $(($($named_argument:tt)*))?])*
                        $named:ident : $named_type:ty
                    ),* $(,)?
                })?
            ),* $(,)?
        }
    ) => {
        $(#[$($attribute)*])*
        $visibility enum $name
        $(<
            $($lifetime,)*
            $($parameter $(: $bound $(:: $bound_path)* $(+ $bound_lifetime)*)?),*
        >)?
        $(where $($constrained: $constraint $(:: $constraint_path)*),+)?
        {
            $(
                $(#[doc = $variant_doc])*
                $variant
                $((
                    $(
                        $($(#[doc = $tuple_doc])?)*
                        $($(#[$tuple_mark($($tuple_argument)*)])?)*
                        $tuple_type
                    ),*
                ))?
                $({
                    $(
                        $($(#[doc = $named_doc])?)*
                        $($(#[$named_mark($($named_argument)*)])?)*
                        $named: $named_type
                    ),*
                })?
            ),*
        }

        $crate::__caused!(
            @generic [$(<$($lifetime,)* $($parameter),*>)?]
            [
                [$(<
                    $($lifetime,)*
                    $($parameter $(: $bound $(:: $bound_path)* $(+ $bound_lifetime)*)?),*
                >)?]
                [$(<$($lifetime,)* $($parameter),*>)?]
                [$($(, $constrained: $constraint $(:: $constraint_path)*)+)?]
                $name
            ]
            $([
                [Self::$variant] [$($transparent)?]
                $(($([$($tuple_mark)*] $tuple_type),*))?
                $({$([$($named_mark)*] $named $named_type),*})?
            ])*
        );
    };

    // A struct of named fields that says its message.
    (
        $(#[doc = $doc:literal])*
        #[error($($message:tt)+)]
        $(#[$($attribute:tt)*])*
        $visibility:vis struct $name:ident {
            $(
                $(#[$mark:ident $(= $field_doc:literal)? $(($($argument:tt)*))?])*
                $field_visibility:vis $field:ident : $field_type:ty
            ),* $(,)?
        }
    ) => {
        $(#[doc = $doc])*
        $(#[$($attribute)*])*
        $visibility struct $name {
            $(
                $($(#[doc = $field_doc])?)*
                $($(#[$mark($($argument)*)])?)*
                $field_visibility $field: $field_type
            ),*
        }

        impl ::core::fmt::Display for $name {
            fn fmt(&self, formatter: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                match self {
                    $crate::__bound!([Self] [] {$($field)*}) => $crate::__said!(
                        formatter [] {$($field)*} [$($message)+]
                    ),
                }
            }
        }

        $crate::__caused!(
            [] [] [] $name
            [[Self] [$($message)+] {$([$($mark)*] $field $field_type),*}]
        );
    };

    // A tuple struct that says its message.
    (
        $(#[doc = $doc:literal])*
        #[error($($message:tt)+)]
        $(#[$($attribute:tt)*])*
        $visibility:vis struct $name:ident (
            $(
                $(#[$mark:ident $(= $field_doc:literal)? $(($($argument:tt)*))?])*
                $field_visibility:vis $field_type:ty
            ),* $(,)?
        );
    ) => {
        $(#[doc = $doc])*
        $(#[$($attribute)*])*
        $visibility struct $name (
            $(
                $($(#[doc = $field_doc])?)*
                $($(#[$mark($($argument)*)])?)*
                $field_visibility $field_type
            ),*
        );

        impl ::core::fmt::Display for $name {
            fn fmt(&self, formatter: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                match self {
                    $crate::__bound!(
                        [Self] [_0 _1 _2 _3 _4 _5 _6 _7] ($([$($mark)*])*)
                    ) => $crate::__said!(
                        formatter [_0 _1 _2 _3 _4 _5 _6 _7] ($([$($mark)*])*) [$($message)+]
                    ),
                }
            }
        }

        $crate::__caused!(
            [] [] [] $name
            [[Self] [$($message)+] ($([$($mark)*] $field_type),*)]
        );
    };

    // A unit struct that says its message.
    (
        $(#[doc = $doc:literal])*
        #[error($($message:tt)+)]
        $(#[$($attribute:tt)*])*
        $visibility:vis struct $name:ident;
    ) => {
        $(#[doc = $doc])*
        $(#[$($attribute)*])*
        $visibility struct $name;

        impl ::core::fmt::Display for $name {
            fn fmt(&self, formatter: &mut ::core::fmt::Formatter<'_>) -> ::core::fmt::Result {
                $crate::__said!(formatter [] [$($message)+])
            }
        }

        $crate::__caused!([] [] [] $name [[Self] [$($message)+]]);
    };

    // A struct of named fields whose `Display` is written out.
    (
        $(#[$($attribute:tt)*])*
        $visibility:vis struct $name:ident
        $(<
            $($lifetime:lifetime),* $(,)?
            $(
                $parameter:ident
                $(: $bound:ident $(:: $bound_path:ident)* $(+ $bound_lifetime:lifetime)*)?
            ),* $(,)?
        >)?
        $(where $($constrained:ident : $constraint:ident $(:: $constraint_path:ident)*),+ $(,)?)?
        {
            $(
                $(#[$mark:ident $(= $field_doc:literal)? $(($($argument:tt)*))?])*
                $field_visibility:vis $field:ident : $field_type:ty
            ),* $(,)?
        }
    ) => {
        $(#[$($attribute)*])*
        $visibility struct $name
        $(<
            $($lifetime,)*
            $($parameter $(: $bound $(:: $bound_path)* $(+ $bound_lifetime)*)?),*
        >)?
        $(where $($constrained: $constraint $(:: $constraint_path)*),+)?
        {
            $(
                $($(#[doc = $field_doc])?)*
                $($(#[$mark($($argument)*)])?)*
                $field_visibility $field: $field_type
            ),*
        }

        $crate::__caused!(
            @generic [$(<$($lifetime,)* $($parameter),*>)?]
            [
                [$(<
                    $($lifetime,)*
                    $($parameter $(: $bound $(:: $bound_path)* $(+ $bound_lifetime)*)?),*
                >)?]
                [$(<$($lifetime,)* $($parameter),*>)?]
                [$($(, $constrained: $constraint $(:: $constraint_path)*)+)?]
                $name
            ]
            [[Self] [] {$([$($mark)*] $field $field_type),*}]
        );
    };

    // A tuple struct whose `Display` is written out.
    (
        $(#[$($attribute:tt)*])*
        $visibility:vis struct $name:ident
        $(<
            $($lifetime:lifetime),* $(,)?
            $(
                $parameter:ident
                $(: $bound:ident $(:: $bound_path:ident)* $(+ $bound_lifetime:lifetime)*)?
            ),* $(,)?
        >)?
        (
            $(
                $(#[$mark:ident $(= $field_doc:literal)? $(($($argument:tt)*))?])*
                $field_visibility:vis $field_type:ty
            ),* $(,)?
        )
        $(where $($constrained:ident : $constraint:ident $(:: $constraint_path:ident)*),+ $(,)?)?;
    ) => {
        $(#[$($attribute)*])*
        $visibility struct $name
        $(<
            $($lifetime,)*
            $($parameter $(: $bound $(:: $bound_path)* $(+ $bound_lifetime)*)?),*
        >)?
        (
            $(
                $($(#[doc = $field_doc])?)*
                $($(#[$mark($($argument)*)])?)*
                $field_visibility $field_type
            ),*
        )
        $(where $($constrained: $constraint $(:: $constraint_path)*),+)?;

        $crate::__caused!(
            @generic [$(<$($lifetime,)* $($parameter),*>)?]
            [
                [$(<
                    $($lifetime,)*
                    $($parameter $(: $bound $(:: $bound_path)* $(+ $bound_lifetime)*)?),*
                >)?]
                [$(<$($lifetime,)* $($parameter),*>)?]
                [$($(, $constrained: $constraint $(:: $constraint_path)*)+)?]
                $name
            ]
            [[Self] [] ($([$($mark)*] $field_type),*)]
        );
    };

    // A unit struct whose `Display` is written out.
    (
        $(#[$($attribute:tt)*])*
        $visibility:vis struct $name:ident;
    ) => {
        $(#[$($attribute)*])*
        $visibility struct $name;

        $crate::__caused!([] [] [] $name [[Self] []]);
    };
}

/// The pattern that binds a variant's or a struct's fields for its
/// message: a named field by its name, a tuple's fields by the names the
/// caller hands it, in their order. Public because
/// [`error!`](crate::error) expands to it in its caller's crate.
#[doc(hidden)]
#[macro_export]
macro_rules! __bound {
    ([$($path:tt)*] [$($pool:ident)*]) => {
        $($path)*
    };
    ([$($path:tt)*] [$($pool:ident)*] {$($field:ident)*}) => {
        $($path)* { $($field),* }
    };
    ([$($path:tt)*] [$($pool:ident)*] ()) => {
        $($path)*()
    };
    (
        [$($path:tt)*]
        [$one:ident $($pool:ident)*]
        ($ma:tt)
    ) => {
        $($path)*($one)
    };
    (
        [$($path:tt)*]
        [$one:ident $two:ident $($pool:ident)*]
        ($ma:tt $mb:tt)
    ) => {
        $($path)*($one, $two)
    };
    (
        [$($path:tt)*]
        [$one:ident $two:ident $three:ident $($pool:ident)*]
        ($ma:tt $mb:tt $mc:tt)
    ) => {
        $($path)*($one, $two, $three)
    };
    (
        [$($path:tt)*]
        [$one:ident $two:ident $three:ident $four:ident $($pool:ident)*]
        ($ma:tt $mb:tt $mc:tt $md:tt)
    ) => {
        $($path)*($one, $two, $three, $four)
    };
    (
        [$($path:tt)*]
        [$one:ident $two:ident $three:ident $four:ident $five:ident $($pool:ident)*]
        ($ma:tt $mb:tt $mc:tt $md:tt $me:tt)
    ) => {
        $($path)*($one, $two, $three, $four, $five)
    };
    (
        [$($path:tt)*]
        [$one:ident $two:ident $three:ident $four:ident $five:ident $six:ident $($pool:ident)*]
        ($ma:tt $mb:tt $mc:tt $md:tt $me:tt $mf:tt)
    ) => {
        $($path)*($one, $two, $three, $four, $five, $six)
    };
    (
        [$($path:tt)*]
        [$one:ident $two:ident $three:ident $four:ident
         $five:ident $six:ident $seven:ident $($pool:ident)*]
        ($ma:tt $mb:tt $mc:tt $md:tt $me:tt $mf:tt $mg:tt)
    ) => {
        $($path)*($one, $two, $three, $four, $five, $six, $seven)
    };
    (
        [$($path:tt)*]
        [$one:ident $two:ident $three:ident $four:ident
         $five:ident $six:ident $seven:ident $eight:ident]
        ($ma:tt $mb:tt $mc:tt $md:tt $me:tt $mf:tt $mg:tt $mh:tt)
    ) => {
        $($path)*($one, $two, $three, $four, $five, $six, $seven, $eight)
    };
}

/// A variant's or a struct's message written to `formatter`, its fields
/// bound as [`__bound!`](crate::__bound) binds them: a tuple's fields that
/// are no cause are the literal's positional arguments, in their order.
/// Public because [`error!`](crate::error) expands to it in its caller's
/// crate.
#[doc(hidden)]
#[macro_export]
macro_rules! __said {
    ($formatter:ident [$first:ident $($pool:ident)*] ($mark:tt) [transparent]) => {
        ::core::fmt::Display::fmt($first, $formatter)
    };
    ($formatter:ident [$($pool:ident)*] {$field:ident} [transparent]) => {
        ::core::fmt::Display::fmt($field, $formatter)
    };
    ($formatter:ident [$($pool:ident)*] [$message:literal $($argument:tt)*]) => {
        ::core::write!($formatter, $message $($argument)*)
    };
    (
        $formatter:ident [$($pool:ident)*] {$($field:ident)*}
        [$message:literal $($argument:tt)*]
    ) => {{
        let _ = ($($field,)*);
        ::core::write!($formatter, $message $($argument)*)
    }};
    (
        $formatter:ident [$($pool:ident)*] ($($marks:tt)*) [$message:literal]
    ) => {
        $crate::__said!(@shown $formatter [] [$($pool)*] [$($marks)*] [$message])
    };
    (
        $formatter:ident [$($pool:ident)*] ($($marks:tt)*)
        [$message:literal, $($argument:tt)+]
    ) => {
        $crate::__arguments!(@next [$formatter $message] [$($pool)*] [] [] start $($argument)+)
    };
    (
        @shown $formatter:ident [$($shown:ident)*] [$next:ident $($pool:ident)*]
        [[$($mark:ident)*] $($marks:tt)*] $message:tt
    ) => {
        $crate::__said!(
            @mark $formatter [$($shown)*] $next [$($mark)*] [$($pool)*] [$($marks)*] $message
        )
    };
    (@shown $formatter:ident [$($shown:ident)*] [$($pool:ident)*] [] [$message:literal]) => {
        ::core::write!($formatter, $message $(, $shown)*)
    };
    (
        @mark $formatter:ident [$($shown:ident)*] $field:ident [source $($mark:ident)*]
        $pool:tt $marks:tt $message:tt
    ) => {
        $crate::__said!(@shown $formatter [$($shown)*] $pool $marks $message)
    };
    (
        @mark $formatter:ident [$($shown:ident)*] $field:ident [from $($mark:ident)*]
        $pool:tt $marks:tt $message:tt
    ) => {
        $crate::__said!(@shown $formatter [$($shown)*] $pool $marks $message)
    };
    (
        @mark $formatter:ident [$($shown:ident)*] $field:ident [$other:ident $($mark:ident)*]
        $pool:tt $marks:tt $message:tt
    ) => {
        $crate::__said!(@mark $formatter [$($shown)*] $field [$($mark)*] $pool $marks $message)
    };
    (
        @mark $formatter:ident [$($shown:ident)*] $field:ident []
        $pool:tt $marks:tt $message:tt
    ) => {
        $crate::__said!(@shown $formatter [$($shown)* $field] $pool $marks $message)
    };
}

/// A tuple's message whose arguments name its fields as `thiserror` names
/// them, `.0` for the first: each such name, where an expression starts,
/// replaced by the name its field is bound to, and the message written. It
/// reads the arguments one token at a time, as a declarative macro must,
/// and a group's tokens as a level of their own, its outer levels kept on
/// a stack. Public because [`error!`](crate::error) expands to it in its
/// caller's crate.
#[doc(hidden)]
#[macro_export]
macro_rules! __arguments {
    // The end of the arguments.
    (@next [$formatter:ident $message:literal] $pool:tt [$($out:tt)*] [] $state:ident) => {
        ::core::write!($formatter, $message, $($out)*)
    };
    // The end of a group: its tokens wrapped, and the level around it read on.
    (
        @next $head:tt $pool:tt [$($inner:tt)*]
        [[parenthesis [$($out:tt)*] [$($rest:tt)*]] $($stack:tt)*] $state:ident
    ) => {
        $crate::__arguments!(@next $head $pool [$($out)* ($($inner)*)] [$($stack)*] after $($rest)*)
    };
    (
        @next $head:tt $pool:tt [$($inner:tt)*]
        [[bracket [$($out:tt)*] [$($rest:tt)*]] $($stack:tt)*] $state:ident
    ) => {
        $crate::__arguments!(@next $head $pool [$($out)* [$($inner)*]] [$($stack)*] after $($rest)*)
    };
    (
        @next $head:tt $pool:tt [$($inner:tt)*]
        [[brace [$($out:tt)*] [$($rest:tt)*]] $($stack:tt)*] $state:ident
    ) => {
        $crate::__arguments!(@next $head $pool [$($out)* {$($inner)*}] [$($stack)*] after $($rest)*)
    };
    // A field named where an expression starts.
    (
        @next $head:tt [$a:ident $($pool:ident)*] [$($out:tt)*] $stack:tt start . 0
        $($rest:tt)*
    ) => {
        $crate::__arguments!(@next $head [$a $($pool)*] [$($out)* $a] $stack after $($rest)*)
    };
    (
        @next $head:tt [$a:ident $b:ident $($pool:ident)*] [$($out:tt)*] $stack:tt start . 1
        $($rest:tt)*
    ) => {
        $crate::__arguments!(@next $head [$a $b $($pool)*] [$($out)* $b] $stack after $($rest)*)
    };
    (
        @next $head:tt [$a:ident $b:ident $c:ident $($pool:ident)*] [$($out:tt)*] $stack:tt
        start . 2 $($rest:tt)*
    ) => {
        $crate::__arguments!(
            @next $head [$a $b $c $($pool)*] [$($out)* $c] $stack after $($rest)*
        )
    };
    (
        @next $head:tt [$a:ident $b:ident $c:ident $d:ident $($pool:ident)*] [$($out:tt)*]
        $stack:tt start . 3 $($rest:tt)*
    ) => {
        $crate::__arguments!(
            @next $head [$a $b $c $d $($pool)*] [$($out)* $d] $stack after $($rest)*
        )
    };
    // `.0.0`, which Rust reads as `.` and the number `0.0`: the first
    // field's own first.
    (
        @next $head:tt [$a:ident $($pool:ident)*] [$($out:tt)*] $stack:tt start . 0.0
        $($rest:tt)*
    ) => {
        $crate::__arguments!(@next $head [$a $($pool)*] [$($out)* $a.0] $stack after $($rest)*)
    };
    (
        @next $head:tt [$a:ident $b:ident $($pool:ident)*] [$($out:tt)*] $stack:tt start . 1.0
        $($rest:tt)*
    ) => {
        $crate::__arguments!(@next $head [$a $b $($pool)*] [$($out)* $b.0] $stack after $($rest)*)
    };
    // A group: its tokens read as a level of their own.
    (@next $head:tt $pool:tt [$($out:tt)*] [$($stack:tt)*] $state:ident ($($inner:tt)*) $($rest:tt)*) => {
        $crate::__arguments!(
            @next $head $pool [] [[parenthesis [$($out)*] [$($rest)*]] $($stack)*] start $($inner)*
        )
    };
    (@next $head:tt $pool:tt [$($out:tt)*] [$($stack:tt)*] $state:ident [$($inner:tt)*] $($rest:tt)*) => {
        $crate::__arguments!(
            @next $head $pool [] [[bracket [$($out)*] [$($rest)*]] $($stack)*] start $($inner)*
        )
    };
    (@next $head:tt $pool:tt [$($out:tt)*] [$($stack:tt)*] $state:ident {$($inner:tt)*} $($rest:tt)*) => {
        $crate::__arguments!(
            @next $head $pool [] [[brace [$($out)*] [$($rest)*]] $($stack)*] start $($inner)*
        )
    };
    // Words after which an expression starts.
    (@next $head:tt $pool:tt [$($out:tt)*] $stack:tt $state:ident if $($rest:tt)*) => {
        $crate::__arguments!(@next $head $pool [$($out)* if] $stack start $($rest)*)
    };
    (@next $head:tt $pool:tt [$($out:tt)*] $stack:tt $state:ident else $($rest:tt)*) => {
        $crate::__arguments!(@next $head $pool [$($out)* else] $stack start $($rest)*)
    };
    (@next $head:tt $pool:tt [$($out:tt)*] $stack:tt $state:ident match $($rest:tt)*) => {
        $crate::__arguments!(@next $head $pool [$($out)* match] $stack start $($rest)*)
    };
    (@next $head:tt $pool:tt [$($out:tt)*] $stack:tt $state:ident in $($rest:tt)*) => {
        $crate::__arguments!(@next $head $pool [$($out)* in] $stack start $($rest)*)
    };
    // A name or a literal ends an expression; a dot after it is a method's
    // or a field's.
    (@next $head:tt $pool:tt [$($out:tt)*] $stack:tt $state:ident $word:ident $($rest:tt)*) => {
        $crate::__arguments!(@next $head $pool [$($out)* $word] $stack after $($rest)*)
    };
    (@next $head:tt $pool:tt [$($out:tt)*] $stack:tt $state:ident $value:literal $($rest:tt)*) => {
        $crate::__arguments!(@next $head $pool [$($out)* $value] $stack after $($rest)*)
    };
    (@next $head:tt $pool:tt [$($out:tt)*] $stack:tt after . $($rest:tt)*) => {
        $crate::__arguments!(@next $head $pool [$($out)* .] $stack after $($rest)*)
    };
    (@next $head:tt $pool:tt [$($out:tt)*] $stack:tt after ? $($rest:tt)*) => {
        $crate::__arguments!(@next $head $pool [$($out)* ?] $stack after $($rest)*)
    };
    // Any other mark starts an expression after it.
    (@next $head:tt $pool:tt [$($out:tt)*] $stack:tt $state:ident $mark:tt $($rest:tt)*) => {
        $crate::__arguments!(@next $head $pool [$($out)* $mark] $stack start $($rest)*)
    };
}

/// An error type's `std::error::Error`, whose `source()` is the field
/// marked `#[source]` or `#[from]` of each variant, or the cause of the
/// one field an `#[error(transparent)]` variant hands on; and its `From`
/// for each field marked `#[from]`. It takes the impl's generics, the
/// type's arguments, the bounds of its `where` clause, the type's name,
/// and each variant: its path, its message, and its fields' marks, names
/// and types. Public because [`error!`](crate::error) expands to it in
/// its caller's crate.
#[doc(hidden)]
#[macro_export]
macro_rules! __caused {
    // A type without generics: its impls as they are.
    (@generic [] [$($head:tt)*] $($variant:tt)*) => {
        $crate::__caused!($($head)* $($variant)*);
    };
    // A generic type: each field it returns as `source()` bound to be an
    // error of its own, and each field a transparent variant hands on to
    // be an error, as the impls need -- on the impls alone, never on the
    // type -- gathered from the variants one at a time.
    (@generic [$($generic:tt)+] $head:tt $($variant:tt)*) => {
        $crate::__caused!(@gather $head [] [$($variant)*]);
    };
    (@gather [$($head:tt)*] [$($done:tt)*] []) => {
        $crate::__caused!($($head)* $($done)*);
    };
    (@gather $head:tt [$($done:tt)*] [$variant:tt $($rest:tt)*]) => {
        $crate::__caused!(@variant $head [$($done)* $variant] $variant [$($rest)*]);
    };
    (
        @variant [$generics:tt $arguments:tt [$($bound:tt)*] $name:ident] $done:tt
        [$path:tt [transparent] ($marks:tt $type:ty)] $rest:tt
    ) => {
        $crate::__caused!(
            @gather [$generics $arguments [$($bound)*, $type: ::core::error::Error] $name]
            $done $rest
        );
    };
    (
        @variant [$generics:tt $arguments:tt [$($bound:tt)*] $name:ident] $done:tt
        [$path:tt [transparent] {$marks:tt $field:ident $type:ty}] $rest:tt
    ) => {
        $crate::__caused!(
            @gather [$generics $arguments [$($bound)*, $type: ::core::error::Error] $name]
            $done $rest
        );
    };
    (@variant $head:tt $done:tt [$path:tt $message:tt ($($fields:tt)*)] $rest:tt) => {
        $crate::__caused!(@tuple $head $done [$($fields)*] $rest);
    };
    (@variant $head:tt $done:tt [$path:tt $message:tt {$($fields:tt)*}] $rest:tt) => {
        $crate::__caused!(@named $head $done [$($fields)*] $rest);
    };
    (@variant $head:tt $done:tt [$path:tt $message:tt] $rest:tt) => {
        $crate::__caused!(@gather $head $done $rest);
    };
    (@tuple $head:tt $done:tt [] $rest:tt) => {
        $crate::__caused!(@gather $head $done $rest);
    };
    (
        @tuple $head:tt $done:tt [[$($mark:ident)*] $type:ty $(, $($more:tt)*)?] $rest:tt
    ) => {
        $crate::__caused!(@mark tuple $head $done [$($mark)*] [$type] [$($($more)*)?] $rest);
    };
    (@named $head:tt $done:tt [] $rest:tt) => {
        $crate::__caused!(@gather $head $done $rest);
    };
    (
        @named $head:tt $done:tt
        [[$($mark:ident)*] $field:ident $type:ty $(, $($more:tt)*)?] $rest:tt
    ) => {
        $crate::__caused!(@mark named $head $done [$($mark)*] [$type] [$($($more)*)?] $rest);
    };
    (
        @mark $kind:ident [$generics:tt $arguments:tt [$($bound:tt)*] $name:ident] $done:tt
        [source $($mark:ident)*] [$type:ty] $more:tt $rest:tt
    ) => {
        $crate::__caused!(
            @$kind [$generics $arguments [$($bound)*, $type: $crate::Cause] $name] $done $more $rest
        );
    };
    (
        @mark $kind:ident [$generics:tt $arguments:tt [$($bound:tt)*] $name:ident] $done:tt
        [from $($mark:ident)*] [$type:ty] $more:tt $rest:tt
    ) => {
        $crate::__caused!(
            @$kind [$generics $arguments [$($bound)*, $type: $crate::Cause] $name] $done $more $rest
        );
    };
    (
        @mark $kind:ident $head:tt $done:tt [$other:ident $($mark:ident)*] $type:tt
        $more:tt $rest:tt
    ) => {
        $crate::__caused!(@mark $kind $head $done [$($mark)*] $type $more $rest);
    };
    (@mark $kind:ident $head:tt $done:tt [] $type:tt $more:tt $rest:tt) => {
        $crate::__caused!(@$kind $head $done $more $rest);
    };
    (
        [$($generics:tt)*] [$($arguments:tt)*] [$($bounds:tt)*] $name:ident
        $([[$($path:tt)*] [$($message:tt)*] $($fields:tt)?])*
    ) => {
        impl $($generics)* ::core::error::Error for $name $($arguments)*
        where
            Self: ::core::fmt::Debug + ::core::fmt::Display $($bounds)*
        {
            fn source(&self) -> ::core::option::Option<&(dyn ::core::error::Error + 'static)> {
                match self {
                    $(
                        $crate::__cause!(
                            @pattern [$($path)*] [$($message)*] [_0 _1 _2 _3 _4 _5 _6 _7] $($fields)?
                        ) => $crate::__cause!(
                            @body [$($message)*] [_0 _1 _2 _3 _4 _5 _6 _7] $($fields)?
                        ),
                    )*
                }
            }
        }

        $crate::__caused!(
            @from [[$($generics)*] [$($arguments)*] [$($bounds)*] $name]
            $([[$($path)*] $($fields)?])*
        );
    };
    // The `From`s, the head handed to each variant whole: a repetition of
    // the variants cannot hold the head's own repetitions.
    (@from $head:tt $($variant:tt)*) => {
        $($crate::__caused!(@each $head $variant);)*
    };
    (
        @each [$generics:tt $arguments:tt $bounds:tt $name:ident]
        [[$($path:tt)*] $($fields:tt)?]
    ) => {
        $crate::__from!($generics $arguments $bounds $name [$($path)*] $($fields)?);
    };
}

/// The pattern and the value of one arm of `source()`: the field a variant
/// returns as its cause bound, and returned. A tuple's fields are bound to
/// the names the caller hands it, the same names for the pattern and the
/// value. Public because [`error!`](crate::error) expands to it in its
/// caller's crate.
#[doc(hidden)]
#[macro_export]
macro_rules! __cause {
    // Patterns.
    (@pattern [$($path:tt)*] [$($message:tt)*] [$($pool:ident)*]) => {
        $($path)*
    };
    (@pattern [$($path:tt)*] [$($message:tt)*] [$($pool:ident)*] ($($fields:tt)*)) => {
        $crate::__cause!(@tuple [$($path)*] [] [$($pool)*] [$($fields)*])
    };
    (
        @pattern [$($path:tt)*] [transparent] [$($pool:ident)*]
        {[$($mark:ident)*] $field:ident $type:ty}
    ) => {
        $($path)* { $field }
    };
    (@pattern [$($path:tt)*] [$($message:tt)*] [$($pool:ident)*] {$($fields:tt)*}) => {
        $crate::__cause!(@named [$($path)*] [$($fields)*])
    };
    (
        @tuple [$($path:tt)*] [$($bound:ident)*] [$next:ident $($pool:ident)*]
        [[$($mark:ident)*] $type:ty $(, $($rest:tt)*)?]
    ) => {
        $crate::__cause!(@tuple [$($path)*] [$($bound)* $next] [$($pool)*] [$($($rest)*)?])
    };
    (@tuple [$($path:tt)*] [$($bound:ident)*] [$($pool:ident)*] []) => {
        $($path)*($($bound),*)
    };
    (@named [$($path:tt)*] [[$($mark:ident)*] $field:ident $type:ty $(, $($rest:tt)*)?]) => {
        $crate::__cause!(@named_mark [$($path)*] $field [$($mark)*] [$($($rest)*)?])
    };
    (@named [$($path:tt)*] []) => {
        $($path)* { .. }
    };
    (@named_mark [$($path:tt)*] $field:ident [source $($mark:ident)*] $rest:tt) => {
        $($path)* { $field, .. }
    };
    (@named_mark [$($path:tt)*] $field:ident [from $($mark:ident)*] $rest:tt) => {
        $($path)* { $field, .. }
    };
    (@named_mark [$($path:tt)*] $field:ident [$other:ident $($mark:ident)*] $rest:tt) => {
        $crate::__cause!(@named_mark [$($path)*] $field [$($mark)*] $rest)
    };
    (@named_mark [$($path:tt)*] $field:ident [] [$($rest:tt)*]) => {
        $crate::__cause!(@named [$($path)*] [$($rest)*])
    };

    // Values.
    (@body [$($message:tt)*] [$($pool:ident)*]) => {
        ::core::option::Option::None
    };
    (@body [transparent] [$first:ident $($pool:ident)*] ([$($mark:ident)*] $type:ty)) => {{
        use $crate::Beneath as _;
        $first.source_beneath()
    }};
    (@body [transparent] [$($pool:ident)*] {[$($mark:ident)*] $field:ident $type:ty}) => {{
        use $crate::Beneath as _;
        $field.source_beneath()
    }};
    (@body [$($message:tt)*] [$($pool:ident)*] ($($fields:tt)*)) => {
        $crate::__cause!(@tuple_body [$($pool)*] [$($fields)*])
    };
    (@body [$($message:tt)*] [$($pool:ident)*] {$($fields:tt)*}) => {
        $crate::__cause!(@named_body [$($fields)*])
    };
    (@tuple_body [$next:ident $($pool:ident)*] [[$($mark:ident)*] $type:ty $(, $($rest:tt)*)?]) => {
        $crate::__cause!(@tuple_mark $next [$($mark)*] [$($pool)*] [$($($rest)*)?])
    };
    (@tuple_body [$($pool:ident)*] []) => {
        ::core::option::Option::None
    };
    (@tuple_mark $field:ident [source $($mark:ident)*] $pool:tt $rest:tt) => {{
        use $crate::sources::*;
        (&&&&$crate::Held($field)).into_source()
    }};
    (@tuple_mark $field:ident [from $($mark:ident)*] $pool:tt $rest:tt) => {{
        use $crate::sources::*;
        (&&&&$crate::Held($field)).into_source()
    }};
    (@tuple_mark $field:ident [$other:ident $($mark:ident)*] $pool:tt $rest:tt) => {
        $crate::__cause!(@tuple_mark $field [$($mark)*] $pool $rest)
    };
    (@tuple_mark $field:ident [] $pool:tt $rest:tt) => {
        $crate::__cause!(@tuple_body $pool $rest)
    };
    (@named_body [[$($mark:ident)*] $field:ident $type:ty $(, $($rest:tt)*)?]) => {
        $crate::__cause!(@named_body_mark $field [$($mark)*] [$($($rest)*)?])
    };
    (@named_body []) => {
        ::core::option::Option::None
    };
    (@named_body_mark $field:ident [source $($mark:ident)*] $rest:tt) => {{
        use $crate::sources::*;
        (&&&&$crate::Held($field)).into_source()
    }};
    (@named_body_mark $field:ident [from $($mark:ident)*] $rest:tt) => {{
        use $crate::sources::*;
        (&&&&$crate::Held($field)).into_source()
    }};
    (@named_body_mark $field:ident [$other:ident $($mark:ident)*] $rest:tt) => {
        $crate::__cause!(@named_body_mark $field [$($mark)*] $rest)
    };
    (@named_body_mark $field:ident [] [$($rest:tt)*]) => {
        $crate::__cause!(@named_body [$($rest)*])
    };
}

/// The `From` of a variant or a struct whose one field is marked
/// `#[from]`, and nothing for any other. Public because
/// [`error!`](crate::error) expands to it in its caller's crate.
#[doc(hidden)]
#[macro_export]
macro_rules! __from {
    (
        @one [$($generics:tt)*] [$($arguments:tt)*] [$(, $($bound:tt)+)?] $name:ident
        [$($path:tt)*] [from $($mark:ident)*] $type:ty, ()
    ) => {
        impl $($generics)* ::core::convert::From<$type> for $name $($arguments)*
        $(where $($bound)+)?
        {
            fn from(cause: $type) -> Self {
                $($path)*(cause)
            }
        }
    };
    (
        @one [$($generics:tt)*] [$($arguments:tt)*] [$(, $($bound:tt)+)?] $name:ident
        [$($path:tt)*] [from $($mark:ident)*] $type:ty, {$field:ident}
    ) => {
        impl $($generics)* ::core::convert::From<$type> for $name $($arguments)*
        $(where $($bound)+)?
        {
            fn from(cause: $type) -> Self {
                $($path)* { $field: cause }
            }
        }
    };
    (
        @one $generics:tt $arguments:tt $bounds:tt $name:ident [$($path:tt)*]
        [$other:ident $($mark:ident)*] $type:ty, $shape:tt
    ) => {
        $crate::__from!(@one $generics $arguments $bounds $name [$($path)*] [$($mark)*] $type, $shape);
    };
    (@one $generics:tt $arguments:tt $bounds:tt $name:ident [$($path:tt)*] [] $type:ty, $shape:tt) => {};
    // A field marked `#[from]` beside others: the conversion would have
    // to make the others up.
    (@none [from $($mark:ident)*]) => {
        ::core::compile_error!("a variant made from its cause by From holds that cause alone");
    };
    (@none [$other:ident $($mark:ident)*]) => {
        $crate::__from!(@none [$($mark)*]);
    };
    (@none []) => {};
    ($generics:tt $arguments:tt $bounds:tt $name:ident [$($path:tt)*]) => {};
    (
        $generics:tt $arguments:tt $bounds:tt $name:ident [$($path:tt)*]
        ([$($mark:ident)*] $type:ty)
    ) => {
        $crate::__from!(@one $generics $arguments $bounds $name [$($path)*] [$($mark)*] $type, ());
    };
    (
        $generics:tt $arguments:tt $bounds:tt $name:ident [$($path:tt)*]
        {[$($mark:ident)*] $field:ident $type:ty}
    ) => {
        $crate::__from!(
            @one $generics $arguments $bounds $name [$($path)*] [$($mark)*] $type, {$field}
        );
    };
    (
        $generics:tt $arguments:tt $bounds:tt $name:ident [$($path:tt)*]
        ($([$($mark:ident)*] $type:ty),*)
    ) => {
        $($crate::__from!(@none [$($mark)*]);)*
    };
    (
        $generics:tt $arguments:tt $bounds:tt $name:ident [$($path:tt)*]
        {$([$($mark:ident)*] $field:ident $type:ty),*}
    ) => {
        $($crate::__from!(@none [$($mark)*]);)*
    };
}
