// SPDX-License-Identifier: Apache-2.0
//
// From wayland-scanner 0.31.11 (`src/common.rs`: the message constants,
// the message enumerations and the bodies that read and write them) by
// Elinor Berger and the wayland-rs contributors, under the MIT licence,
// whose notice is in this crate's ATTRIBUTION.md; restructured for atomos.

//! An interface's messages: each one's opcode and version as constants,
//! the enumeration of what is received and of what is sent, and the bodies
//! that read a received message from the wire's arguments and write a sent
//! one to them.
//!
//! What is received is read without a panic: an argument that is not what
//! the interface's table says -- which the backend has already held every
//! message to -- and an object that is not of its interface are the
//! protocol's `BadMessage`. What is sent is written as it was given: a
//! string with a NUL byte in it, which the wire cannot carry, is not sent,
//! and the send fails as one to an object that is gone ([`InvalidId`] is
//! the one failure the trait has) -- where wayland-scanner panics.
//!
//! An enumeration of sent messages has a lifetime only where one of them
//! carries a file descriptor, which it borrows; where wayland-scanner gives
//! every such enumeration one, and a hidden variant that cannot be made to
//! hold it, which every `match` has to answer.
//!
//! An enumeration derives its `Debug` but where an argument of its messages
//! is named as a secret and holds text or bytes -- xdg-activation's
//! `token`, which lets whoever holds it take the focus: its `Debug` is
//! written out, the argument withheld (CONTRIBUTING §5d rule 48, which the
//! derived one would break).

use proc_macro2::{Ident, Literal, TokenStream};
use quote::{format_ident, quote};

use crate::documentation::{documented, outer};
use crate::enumerations::since_notes;
use crate::naming::{camel, ident, snake, upper};
use crate::protocol::{Argument, Interface, Kind, Message};
use crate::scope::Scope;
use crate::{Error, Side};

/// The words that name a secret, as rule 48 of CONTRIBUTING §5d reads a
/// name split at `_` (`atomos-conformance`'s `secrets`), in the singular
/// or the plural.
const SECRET_WORDS: &[&str] = &[
    "authorization",
    "passphrase",
    "password",
    "private",
    "psk",
    "secret",
    "token",
];

/// The words that name a secret only as bytes and as the whole name, in the
/// singular, as rule 48 reads them.
const MATERIAL_WORDS: &[&str] = &["credential", "key"];

/// The words that say a name holds no secret though a secret's word is in
/// it, as rule 48 reads them.
const CLEARING_WORDS: &[&str] = &["handle", "name", "no", "public", "reference"];

/// Whether `argument` holds a secret as text or bytes by rule 48's words:
/// one its message's `Debug` withholds.
fn is_secret(argument: &Argument) -> bool {
    if !matches!(argument.kind, Kind::String | Kind::Array) {
        return false;
    }
    let words: Vec<&str> = argument.name.split('_').collect();
    if words.iter().any(|word| CLEARING_WORDS.contains(word)) {
        return false;
    }
    let names = |word: &str, secret: &str| word == secret || word.strip_suffix('s') == Some(secret);
    words
        .iter()
        .any(|word| SECRET_WORDS.iter().any(|secret| names(word, secret)))
        || (argument.kind == Kind::Array && MATERIAL_WORDS.contains(&argument.name.as_str()))
}

/// Which way a message goes, seen from the side whose code it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Direction {
    /// The side receives it: a server its requests, a client its events.
    Received,
    /// The side sends it.
    Sent,
}

/// The constants of each message: its opcode, and the version it came in.
pub(crate) fn constants(interface: &Interface) -> TokenStream {
    let of = |messages: &[Message], prefix: &str, kind: &str| -> TokenStream {
        messages
            .iter()
            .enumerate()
            .map(|(opcode, message)| {
                let since_name = format_ident!("{prefix}_{}_SINCE", upper(&message.name));
                let opcode_name = format_ident!("{prefix}_{}_OPCODE", upper(&message.name));
                let since = Literal::u32_unsuffixed(message.since);
                let opcode = opcode_literal(opcode);
                let since_documentation = outer(&format!(
                    "The first version of the interface with this {kind}."
                ));
                let opcode_documentation = outer(&format!("This {kind}'s opcode on the wire."));
                quote! {
                    #since_documentation
                    pub const #since_name: u32 = #since;
                    #opcode_documentation
                    pub const #opcode_name: u16 = #opcode;
                }
            })
            .collect()
    };
    let requests = of(&interface.requests, "REQUEST", "request");
    let events = of(&interface.events, "EVENT", "event");
    quote!(#requests #events)
}

/// An opcode as a literal: a message's index among its interface's
/// requests or events, which the reader bounds by the XML's size.
pub(crate) fn opcode_literal(opcode: usize) -> Literal {
    Literal::usize_unsuffixed(opcode)
}

/// Whether any of `messages` carries a file descriptor.
pub(crate) fn carries_descriptor(messages: &[Message]) -> bool {
    messages
        .iter()
        .flat_map(|message| &message.arguments)
        .any(|argument| argument.kind == Kind::Fd)
}

/// The enumeration of the messages going one way, `Request` or `Event`,
/// with the method that says each one's opcode.
pub(crate) fn enumeration(
    scope: &Scope<'_>,
    name: &str,
    direction: Direction,
    messages: &[Message],
) -> Result<TokenStream, Error> {
    let name = ident(name);
    let (lifetime, elided) = if direction == Direction::Sent && carries_descriptor(messages) {
        (quote!(<'a>), quote!(<'_>))
    } else {
        (quote!(), quote!())
    };
    let mut variants = Vec::new();
    for message in messages {
        let mut notes = Vec::new();
        if message.destructor {
            notes.push(match direction {
                Direction::Received => {
                    "A destructor: once it is received, the object is gone.".to_owned()
                }
                Direction::Sent => "A destructor: once it is sent, the object is gone.".to_owned(),
            });
        }
        notes.extend(since_notes(message.since, message.deprecated_since));
        let mut documentation = documented(message.description.as_ref(), None, &notes);
        if message.description.is_none() {
            documentation.insert_str(0, &format!("`{}`\n\n", message.name));
        }
        let documentation = outer(documentation.trim_end());
        let variant = ident(&camel(&message.name));
        let mut fields = Vec::new();
        for argument in &message.arguments {
            if let Some(field) = field(scope, direction, message, argument)? {
                fields.push(field);
            }
        }
        variants.push(if fields.is_empty() {
            quote! {
                #documentation
                #variant
            }
        } else {
            quote! {
                #documentation
                #variant {
                    #(#fields,)*
                }
            }
        });
    }
    let opcodes = messages.iter().enumerate().map(|(opcode, message)| {
        let variant = ident(&camel(&message.name));
        let opcode = opcode_literal(opcode);
        if message
            .arguments
            .iter()
            .any(|argument| has_field(scope.side, direction, argument))
        {
            quote!(Self::#variant { .. } => #opcode)
        } else {
            quote!(Self::#variant => #opcode)
        }
    });
    let opcode_body = if messages.is_empty() {
        quote!(match *self {})
    } else {
        quote! {
            match self {
                #(#opcodes,)*
            }
        }
    };
    let documentation = outer(match direction {
        Direction::Received if scope.side == Side::Server => "What a client asks of the object.",
        Direction::Received => "What the server tells of the object.",
        Direction::Sent if scope.side == Side::Server => {
            "What the server tells a client of the object."
        }
        Direction::Sent => "What the client asks of the object.",
    });
    let (derived, written) = debugging(scope.side, direction, &name, &elided, messages);
    Ok(quote! {
        #documentation
        #derived
        pub enum #name #lifetime {
            #(#variants,)*
        }

        #written

        impl #name #elided {
            /// The message's opcode on the wire.
            #[must_use]
            pub fn opcode(&self) -> u16 {
                #opcode_body
            }
        }
    })
}

/// How the enumeration `name` of `messages`, `elided` its lifetime where it
/// has one, is debugged: its attribute and the impl after it -- derived, or
/// written out where an argument is named as a secret.
fn debugging(
    side: Side,
    direction: Direction,
    name: &Ident,
    elided: &TokenStream,
    messages: &[Message],
) -> (TokenStream, TokenStream) {
    let withholds = messages.iter().any(|message| {
        message
            .arguments
            .iter()
            .any(|argument| has_field(side, direction, argument) && is_secret(argument))
    });
    if withholds {
        (quote!(), debug(side, direction, name, elided, messages))
    } else {
        (quote!(#[derive(Debug)]), quote!())
    }
}

/// The `Debug` of the enumeration `name` of `messages`, written out: each
/// message as the derived one shows it, but an argument named as a secret,
/// which it shows as `withheld`.
fn debug(
    side: Side,
    direction: Direction,
    name: &Ident,
    elided: &TokenStream,
    messages: &[Message],
) -> TokenStream {
    let arms = messages.iter().map(|message| {
        let label = camel(&message.name);
        let variant = ident(&label);
        let fields: Vec<&Argument> = message
            .arguments
            .iter()
            .filter(|argument| has_field(side, direction, argument))
            .collect();
        if fields.is_empty() {
            return quote!(Self::#variant => formatter.write_str(#label));
        }
        let shown = fields
            .iter()
            .filter(|argument| !is_secret(argument))
            .map(|argument| ident(&snake(&argument.name)));
        let rest = if fields.iter().any(|argument| is_secret(argument)) {
            quote!(..)
        } else {
            quote!()
        };
        let calls = fields.iter().map(|argument| {
            let field = snake(&argument.name);
            if is_secret(argument) {
                quote!(.field(#field, &"withheld"))
            } else {
                let bound = ident(&field);
                quote!(.field(#field, #bound))
            }
        });
        quote! {
            Self::#variant { #(#shown,)* #rest } => formatter
                .debug_struct(#label)
                #(#calls)*
                .finish()
        }
    });
    quote! {
        impl std::fmt::Debug for #name #elided {
            fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                match self {
                    #(#arms,)*
                }
            }
        }
    }
}

/// Whether `argument` is a field of its message's variant: all are, but a
/// new object a client asks for, which it does not hold until it is sent.
fn has_field(side: Side, direction: Direction, argument: &Argument) -> bool {
    !(side == Side::Client
        && direction == Direction::Sent
        && argument.kind == Kind::NewId
        && argument.interface.is_some())
}

/// The field `argument` is in its message's variant; none for a new object
/// a client asks for.
fn field(
    scope: &Scope<'_>,
    direction: Direction,
    message: &Message,
    argument: &Argument,
) -> Result<Option<TokenStream>, Error> {
    if !has_field(scope.side, direction, argument) {
        return Ok(None);
    }
    let by = format!("{}.{}", scope.interface.name, message.name);
    let inner = if let Some(reference) = &argument.enumeration {
        let enumeration = scope.enumeration(reference, &by)?;
        quote!(WEnum<#enumeration>)
    } else {
        match argument.kind {
            Kind::Int => quote!(i32),
            Kind::Uint => quote!(u32),
            Kind::Fixed => quote!(f64),
            Kind::String => quote!(String),
            Kind::Array => quote!(Vec<u8>),
            Kind::Fd => match direction {
                Direction::Received => quote!(OwnedFd),
                Direction::Sent => quote!(BorrowedFd<'a>),
            },
            Kind::Object => {
                if let Some(interface) = &argument.interface {
                    scope.object(interface, &by)?
                } else {
                    quote!(ObjectId)
                }
            }
            Kind::NewId => match &argument.interface {
                Some(interface) => {
                    let object = scope.object(interface, &by)?;
                    if scope.side == Side::Server && direction == Direction::Received {
                        quote!(New<#object>)
                    } else {
                        object
                    }
                }
                // A new object of an interface the message names, the
                // registry's bind: a client says the interface and the
                // version; the other side hears the interface's name, the
                // version and the new object, three values for one
                // argument.
                None if direction == Direction::Sent && scope.side == Side::Client => {
                    quote!((&'static Interface, u32))
                }
                None => quote!((String, u32, ObjectId)),
            },
        }
    };
    let field_type = if argument.nullable {
        quote!(Option<#inner>)
    } else {
        inner
    };
    let mut documentation = documented(
        argument.description.as_ref(),
        argument.summary.as_deref(),
        &[],
    );
    if documentation.is_empty() {
        documentation = match (argument.kind, &argument.interface) {
            (Kind::NewId, Some(interface)) => format!("The new `{interface}`."),
            (Kind::Object, Some(interface)) => format!("The `{interface}`."),
            _ => format!("`{}`.", argument.name),
        };
    }
    let documentation = outer(&documentation);
    let name = ident(&snake(&argument.name));
    Ok(Some(quote! {
        #documentation
        #name: #field_type
    }))
}

/// The reading of received messages: the body of `parse_request` (a
/// server's) or `parse_event` (a client's), and a function for each
/// message with arguments, which reads it from them.
pub(crate) struct Reading {
    /// The body of the trait's function.
    pub(crate) body: TokenStream,
    /// The functions, one a message with arguments.
    pub(crate) functions: TokenStream,
}

/// The reading of `messages`, received.
pub(crate) fn reading(scope: &Scope<'_>, messages: &[Message]) -> Result<Reading, Error> {
    if messages.is_empty() {
        return Ok(Reading {
            body: quote!(Err(malformed(message.sender_id, message.opcode))),
            functions: quote!(),
        });
    }
    let enumeration = match scope.side {
        Side::Server => quote!(Request),
        Side::Client => quote!(Event),
    };
    let connection = connection(scope.side);
    let mut arms = Vec::new();
    let mut functions = Vec::new();
    for (opcode, message) in messages.iter().enumerate() {
        let opcode = opcode_literal(opcode);
        let variant = ident(&camel(&message.name));
        if message.arguments.is_empty() {
            arms.push(quote!(#opcode => Some(#enumeration::#variant),));
            continue;
        }
        let function = format_ident!("read_{}", message.name);
        let (reader, needs_connection) = reader(scope, message, &function, &enumeration)?;
        functions.push(reader);
        arms.push(if needs_connection {
            quote!(#opcode => #function(#connection, arguments),)
        } else {
            quote!(#opcode => #function(arguments),)
        });
    }
    let arguments = if messages.iter().all(|message| message.arguments.is_empty()) {
        quote!()
    } else {
        quote!(let arguments = message.args.into_iter();)
    };
    Ok(Reading {
        body: quote! {
            let sender_id = message.sender_id;
            let opcode = message.opcode;
            let Ok(me) = Self::from_id(#connection, sender_id.clone()) else {
                return Err(malformed(sender_id, opcode));
            };
            #arguments
            let message = match opcode {
                #(#arms)*
                _ => None,
            };
            message
                .map(|message| (me, message))
                .ok_or_else(|| malformed(sender_id, opcode))
        },
        functions: quote!(#(#functions)*),
    })
}

/// The name a side's code gives the connection it reads from: a server's
/// display, a client's connection.
fn connection(side: Side) -> TokenStream {
    match side {
        Side::Server => quote!(display),
        Side::Client => quote!(connection),
    }
}

/// The function that reads `message` from its arguments: none where they
/// are not what its table says, or an object is not of its interface;
/// and whether it asks the connection, for the objects it names.
fn reader(
    scope: &Scope<'_>,
    message: &Message,
    function: &proc_macro2::Ident,
    enumeration: &TokenStream,
) -> Result<(TokenStream, bool), Error> {
    let by = format!("{}.{}", scope.interface.name, message.name);
    let variant = ident(&camel(&message.name));
    let names: Vec<_> = message
        .arguments
        .iter()
        .map(|argument| ident(&snake(&argument.name)))
        .collect();
    let patterns: Vec<TokenStream> = message
        .arguments
        .iter()
        .zip(&names)
        .flat_map(|(argument, name)| pattern(argument, name))
        .collect();
    let mut conversions = Vec::new();
    for (argument, name) in message.arguments.iter().zip(&names) {
        if let Some(conversion) = conversion(scope, argument, name, &by)? {
            conversions.push(conversion);
        }
    }
    let needs_connection = message.arguments.iter().any(|argument| {
        matches!(argument.kind, Kind::Object | Kind::NewId) && argument.interface.is_some()
    });
    let destructure = if let [pattern] = patterns.as_slice() {
        quote!(let #pattern = arguments.next() else { return None; };)
    } else {
        let nexts = patterns.iter().map(|_| quote!(arguments.next()));
        quote!(let (#(#patterns),*) = (#(#nexts),*) else { return None; };)
    };
    let (connection, received) = match scope.side {
        Side::Server => (
            quote!(display: &DisplayHandle,),
            quote!(Argument<ObjectId, OwnedFd>),
        ),
        Side::Client => (
            quote!(connection: &Connection,),
            quote!(Argument<ObjectId, OwnedFd>),
        ),
    };
    let connection = if needs_connection {
        connection
    } else {
        quote!()
    };
    let documentation = outer(&format!(
        "`{}`, read from its arguments; none where they are not what its table says.",
        message.name
    ));
    Ok((
        quote! {
            #documentation
            fn #function(#connection mut arguments: impl Iterator<Item = #received>) -> Option<#enumeration> {
                #destructure
                #(#conversions)*
                Some(#enumeration::#variant { #(#names),* })
            }
        },
        needs_connection,
    ))
}

/// The patterns the wire's values of a received argument are taken by:
/// one, or three for a new object of an interface the message names.
fn pattern(argument: &Argument, name: &proc_macro2::Ident) -> Vec<TokenStream> {
    let wire = wire_variant(argument.kind);
    match argument.kind {
        Kind::NewId if argument.interface.is_none() => {
            let interface = format_ident!("{name}_interface");
            let version = format_ident!("{name}_version");
            vec![
                quote!(Some(Argument::Str(Some(#interface)))),
                quote!(Some(Argument::Uint(#version))),
                quote!(Some(Argument::NewId(#name))),
            ]
        }
        // A string the interface does not let be null is refused where it
        // is: the pattern takes it only when it is there.
        Kind::String if !argument.nullable => vec![quote!(Some(Argument::#wire(Some(#name))))],
        _ => vec![quote!(Some(Argument::#wire(#name)))],
    }
}

/// The statement that makes a received argument its field's value, where
/// the wire's value is not already that.
fn conversion(
    scope: &Scope<'_>,
    argument: &Argument,
    name: &Ident,
    by: &str,
) -> Result<Option<TokenStream>, Error> {
    if argument.enumeration.is_some() {
        return Ok(Some(if argument.kind == Kind::Int {
            quote!(let #name = WEnum::from(#name.cast_unsigned());)
        } else {
            quote!(let #name = WEnum::from(#name);)
        }));
    }
    Ok(match (argument.kind, &argument.interface) {
        // Never null: the reader refuses `allow-null` on them.
        (Kind::Int | Kind::Uint | Kind::Fd, _) => None,
        (Kind::Object, None) if !argument.nullable => None,
        (Kind::Fixed, _) => Some(quote!(let #name = f64::from(#name) / 256.0;)),
        (Kind::Array, _) => Some(quote!(let #name = *#name;)),
        (Kind::String, _) if argument.nullable => Some(quote! {
            let #name = #name.map(|text| String::from_utf8_lossy(text.as_bytes()).into_owned());
        }),
        (Kind::String, _) => Some(quote! {
            let #name = String::from_utf8_lossy(#name.as_bytes()).into_owned();
        }),
        (Kind::NewId, None) => {
            let interface = format_ident!("{name}_interface");
            let version = format_ident!("{name}_version");
            Some(quote! {
                let #name = (
                    String::from_utf8_lossy(#interface.as_bytes()).into_owned(),
                    #version,
                    #name,
                );
            })
        }
        (Kind::Object, None) => Some(quote! {
            let #name = if #name.is_null() { None } else { Some(#name) };
        }),
        (Kind::Object | Kind::NewId, Some(interface)) => {
            let object = scope.object(interface, by)?;
            let connection = connection(scope.side);
            let made = quote!(#object::from_id(#connection, #name).ok()?);
            let made = if argument.kind == Kind::NewId && scope.side == Side::Server {
                quote!(New::wrap(#made))
            } else {
                made
            };
            Some(if argument.nullable {
                quote!(let #name = if #name.is_null() { None } else { Some(#made) };)
            } else {
                quote!(let #name = #made;)
            })
        }
    })
}

/// The variant of `wayland_backend::protocol::Argument` a kind is on the
/// wire.
fn wire_variant(kind: Kind) -> proc_macro2::Ident {
    ident(match kind {
        Kind::Int => "Int",
        Kind::Uint => "Uint",
        Kind::Fixed => "Fixed",
        Kind::String => "Str",
        Kind::Object => "Object",
        Kind::NewId => "NewId",
        Kind::Array => "Array",
        Kind::Fd => "Fd",
    })
}

/// The body of `write_event` (a server's) or `write_request` (a client's):
/// the message to send written to the wire's arguments.
pub(crate) fn write_body(scope: &Scope<'_>, messages: &[Message]) -> Result<TokenStream, Error> {
    if messages.is_empty() {
        return Ok(quote!(match message {}));
    }
    let (enumeration, object_trait) = match scope.side {
        Side::Server => (quote!(Event), quote!(Resource)),
        Side::Client => (quote!(Request), quote!(Proxy)),
    };
    let mut arms = Vec::new();
    for (opcode, message) in messages.iter().enumerate() {
        let by = format!("{}.{}", scope.interface.name, message.name);
        let opcode = opcode_literal(opcode);
        let variant = ident(&camel(&message.name));
        let mut bound = Vec::new();
        let mut values = Vec::new();
        let mut child = None;
        for argument in &message.arguments {
            let name = ident(&snake(&argument.name));
            if has_field(scope.side, Direction::Sent, argument) {
                bound.push(name.clone());
            }
            values.extend(written(
                scope,
                &object_trait,
                argument,
                &name,
                &by,
                &mut child,
            )?);
        }
        let pattern = if bound.is_empty() {
            quote!(#enumeration::#variant)
        } else {
            quote!(#enumeration::#variant { #(#bound),* })
        };
        let arguments = if values.is_empty() {
            quote!(SmallVec::new())
        } else {
            quote!([#(#values),*].into_iter().collect())
        };
        arms.push(match scope.side {
            Side::Server => quote!(#pattern => (#opcode, #arguments),),
            Side::Client => {
                let child = child.unwrap_or_else(|| quote!(None));
                quote!(#pattern => (#opcode, #arguments, #child),)
            }
        });
    }
    Ok(match scope.side {
        Side::Server => quote! {
            let (opcode, args) = match message {
                #(#arms)*
            };
            Ok(Message {
                sender_id: self.id.clone(),
                opcode,
                args,
            })
        },
        Side::Client => quote! {
            let (opcode, args, child) = match message {
                #(#arms)*
            };
            Ok((
                Message {
                    sender_id: self.id.clone(),
                    opcode,
                    args,
                },
                child,
            ))
        },
    })
}

/// The wire's values an argument to send is written as -- three for a new
/// object of an interface the message names -- and, for a client's new
/// object, the interface and version it is made with.
fn written(
    scope: &Scope<'_>,
    object_trait: &TokenStream,
    argument: &Argument,
    name: &Ident,
    by: &str,
    child: &mut Option<TokenStream>,
) -> Result<Vec<TokenStream>, Error> {
    let string = |text: TokenStream| quote!(Box::new(CString::new(#text).map_err(|_| InvalidId)?));
    Ok(match argument.kind {
        Kind::Int if argument.enumeration.is_some() => {
            vec![quote!(Argument::Int(u32::from(#name).cast_signed()))]
        }
        Kind::Uint if argument.enumeration.is_some() => {
            vec![quote!(Argument::Uint(u32::from(#name)))]
        }
        Kind::Int => vec![quote!(Argument::Int(#name))],
        Kind::Uint => vec![quote!(Argument::Uint(#name))],
        Kind::Fd => vec![quote!(Argument::Fd(#name))],
        Kind::Fixed => vec![quote!(Argument::Fixed((#name * 256.0) as i32))],
        Kind::Array => vec![quote!(Argument::Array(Box::new(#name)))],
        Kind::String if argument.nullable => {
            let text = string(quote!(text));
            vec![quote!(Argument::Str(#name.map(|text| Ok::<_, InvalidId>(#text)).transpose()?))]
        }
        Kind::String => {
            let text = string(quote!(#name));
            vec![quote!(Argument::Str(Some(#text)))]
        }
        // An object of no named interface is its id already.
        Kind::Object if argument.interface.is_none() && argument.nullable => {
            vec![quote!(Argument::Object(#name.unwrap_or_else(ObjectId::null)))]
        }
        Kind::Object if argument.interface.is_none() => vec![quote!(Argument::Object(#name))],
        Kind::Object if argument.nullable => vec![quote! {
            Argument::Object(#name.map_or_else(ObjectId::null, |object| #object_trait::id(&object)))
        }],
        Kind::Object => vec![quote!(Argument::Object(#object_trait::id(&#name)))],
        Kind::NewId => match (scope.side, &argument.interface) {
            (Side::Server, Some(_)) => vec![quote!(Argument::NewId(Resource::id(&#name)))],
            (Side::Server, None) => {
                let text = string(quote!(#name.0));
                vec![
                    quote!(Argument::Str(Some(#text))),
                    quote!(Argument::Uint(#name.1)),
                    quote!(Argument::NewId(#name.2)),
                ]
            }
            (Side::Client, Some(interface)) => {
                let object = scope.object(interface, by)?;
                *child = Some(quote! {
                    Some((#object::interface(), connection.object_info(self.id())?.version))
                });
                vec![quote!(Argument::NewId(ObjectId::null()))]
            }
            (Side::Client, None) => {
                *child = Some(quote!(Some((#name.0, #name.1))));
                let text = string(quote!(#name.0.name));
                vec![
                    quote!(Argument::Str(Some(#text))),
                    quote!(Argument::Uint(#name.1)),
                    quote!(Argument::NewId(ObjectId::null())),
                ]
            }
        },
    })
}

/// Whether any message to send has a fixed-point argument, which is cut to
/// the wire's 32 bits.
pub(crate) fn sends_fixed(messages: &[Message]) -> bool {
    messages
        .iter()
        .flat_map(|message| &message.arguments)
        .any(|argument| argument.kind == Kind::Fixed)
}
