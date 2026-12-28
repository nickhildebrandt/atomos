// SPDX-License-Identifier: Apache-2.0
//
// From wayland-scanner 0.31.11 (what `src/server_gen.rs` and
// `src/client_gen.rs` both write) by Elinor Berger and the wayland-rs
// contributors, under the MIT licence, whose notice is in this crate's
// ATTRIBUTION.md; restructured for atomos.

//! What the type an object is held by has on either side: its identity --
//! two values are the same object where their IDs are -- the parameters
//! of the methods that send its messages, and the error of a message that
//! is not what its table says.

use proc_macro2::{Ident, TokenStream};
use quote::quote;

use crate::Error;
use crate::documentation::documented;
use crate::messages::sends_fixed;
use crate::naming::{ident, snake};
use crate::protocol::{Argument, Interface, Kind, Message};
use crate::scope::Scope;

/// The implementations that make an object's type the object: equal, and
/// hashed, by its ID alone.
pub(crate) fn identity(name: &Ident) -> TokenStream {
    quote! {
        impl PartialEq for #name {
            #[inline]
            fn eq(&self, other: &Self) -> bool {
                self.id == other.id
            }
        }

        impl Eq for #name {}

        impl PartialEq<Weak<#name>> for #name {
            #[inline]
            fn eq(&self, other: &Weak<#name>) -> bool {
                self.id == other.id()
            }
        }

        impl std::borrow::Borrow<ObjectId> for #name {
            #[inline]
            fn borrow(&self) -> &ObjectId {
                &self.id
            }
        }

        impl std::hash::Hash for #name {
            #[inline]
            fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
                std::hash::Hash::hash(&self.id, state);
            }
        }
    }
}

/// What the documentation of the type an object of `interface` is held by
/// says beside the protocol's description: whose it is, and that the
/// interface is frozen where the XML says so -- no version after this one
/// is made.
pub(crate) fn interface_notes(interface: &Interface, holder: &str) -> Vec<String> {
    let mut notes = vec![format!(
        "An object of `{}`, as a {holder} holds it.",
        interface.name
    )];
    if interface.frozen {
        notes.push("Frozen: no version of the interface after this one is made.".to_owned());
    }
    notes
}

/// The function that says a received message is not what `table` says:
/// the protocol's `BadMessage`.
pub(crate) fn malformed(table: &TokenStream, received: &str) -> TokenStream {
    let documentation = format!(" A {received} that is not what the interface's table says it is.");
    // The server's error is atomos-wayland-server's `Unread`, the client's
    // wayland-client's `DispatchError`.
    let error = if received == "request" {
        quote!(Unread)
    } else {
        quote!(DispatchError)
    };
    quote! {
        #[doc = #documentation]
        fn malformed(sender_id: ObjectId, opcode: u16) -> #error {
            #error::BadMessage {
                sender_id,
                interface: #table.name,
                opcode,
            }
        }
    }
}

/// The expectation on the function that writes `messages` where one of
/// them has a fixed-point argument, which is cut to the wire's 32 bits.
pub(crate) fn cut(messages: &[Message]) -> TokenStream {
    if sends_fixed(messages) {
        quote! {
            #[expect(
                clippy::cast_possible_truncation,
                reason = "a fixed-point number on the wire is its value times 256 in 32 bits"
            )]
        }
    } else {
        quote!()
    }
}

/// The documentation of the method that sends `message`: the protocol's,
/// or its name where the protocol says nothing of it.
pub(crate) fn method_documentation(message: &Message) -> String {
    let documentation = documented(message.description.as_ref(), None, &[]);
    if documentation.is_empty() {
        format!("Sends `{}`.", message.name)
    } else {
        documentation
    }
}

/// The expectation of Clippy's `too_many_arguments` on a method of
/// `count` parameters, its receiver among them, where it is past Clippy's
/// bound of seven: the protocol says how many a message has.
pub(crate) fn too_many_arguments(count: usize) -> TokenStream {
    if count > 7 {
        quote! {
            #[expect(
                clippy::too_many_arguments,
                reason = "one parameter for each argument the protocol gives the message"
            )]
        }
    } else {
        quote!()
    }
}

/// The parameter a sending method takes `argument` by, and the field of the
/// message it makes of it. Not for a new object a client asks for, which
/// the method returns instead.
pub(crate) fn parameter(
    scope: &Scope<'_>,
    argument: &Argument,
    by: &str,
) -> Result<(TokenStream, TokenStream), Error> {
    let name = ident(&snake(&argument.name));
    if let Some(reference) = &argument.enumeration {
        let enumeration = scope.enumeration(reference, by)?;
        return Ok((
            quote!(#name: #enumeration),
            quote!(#name: WEnum::Value(#name)),
        ));
    }
    let kind = match (argument.kind, &argument.interface) {
        (Kind::Object, Some(_)) | (Kind::NewId, _) => {
            let object = scope.typed(argument, by)?;
            return Ok(if argument.nullable {
                (
                    quote!(#name: Option<&#object>),
                    quote!(#name: #name.cloned()),
                )
            } else {
                (quote!(#name: &#object), quote!(#name: #name.clone()))
            });
        }
        (Kind::Uint, _) => quote!(u32),
        (Kind::Int, _) => quote!(i32),
        (Kind::Fixed, _) => quote!(f64),
        (Kind::String, _) => scope.wire_string(),
        (Kind::Array, _) => quote!(Vec<u8>),
        (Kind::Fd, _) => quote!(BorrowedFd<'_>),
        (Kind::Object, None) => quote!(ObjectId),
    };
    Ok(if argument.nullable {
        (quote!(#name: Option<#kind>), quote!(#name))
    } else {
        (quote!(#name: #kind), quote!(#name))
    })
}
