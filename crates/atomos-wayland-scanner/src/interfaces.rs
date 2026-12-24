// SPDX-License-Identifier: Apache-2.0
//
// From wayland-scanner 0.31.11 (`src/interfaces.rs`) by Elinor Berger and
// the wayland-rs contributors, under the MIT licence, whose notice is in
// this crate's ATTRIBUTION.md; restructured for atomos.

//! Each interface's table: what `wayland-backend` reads and checks every
//! message by -- its name, its version, and for each request and event its
//! signature, the version it came in, whether it destroys the object, the
//! interface of the object it makes and of each object it names -- and the
//! list of them all, `INTERFACES`.
//!
//! The tables are the same for a server and a client. wayland-scanner adds
//! to each a table for libwayland's C library, through a raw pointer; the
//! atomos Desktop speaks Wayland through the pure-Rust backend alone
//! (decision 0112), so there is none, and nothing `unsafe`.

use proc_macro2::TokenStream;
use quote::quote;

use crate::documentation::outer;
use crate::naming::{ident, upper};
use crate::protocol::{Interface, Kind, Message, Protocol};
use crate::scope::Index;
use crate::{Error, Source};

/// The tables of every interface of `source`'s protocol, and the list of
/// them all, `INTERFACES`, in the XML's order: what walks every table at
/// run time -- a test holding each to the XML -- names them by it.
pub(crate) fn generated(index: &Index<'_>, source: &Source) -> Result<TokenStream, Error> {
    let mut tables = Vec::new();
    for interface in &source.protocol.interfaces {
        tables.push(table(index, &source.protocol, interface)?);
    }
    let constants = source
        .protocol
        .interfaces
        .iter()
        .map(|interface| ident(&format!("{}_INTERFACE", upper(&interface.name))));
    let count = proc_macro2::Literal::usize_unsuffixed(source.protocol.interfaces.len());
    // A doc attribute written here, after a space as `outer` writes one,
    // so that the static's doc stands beside it in this source.
    let documentation = format!(
        " Every table of `{}`, in the order its XML defines the interfaces.",
        source.protocol.name
    );
    Ok(quote! {
        #[doc = #documentation]
        pub static INTERFACES: [&Interface; #count] = [#(&#constants),*];

        #(#tables)*
    })
}

fn table(
    index: &Index<'_>,
    protocol: &Protocol,
    interface: &Interface,
) -> Result<TokenStream, Error> {
    let constant = ident(&format!("{}_INTERFACE", upper(&interface.name)));
    let name = &interface.name;
    let version = interface.version;
    let requests = descriptions(index, protocol, interface, &interface.requests)?;
    let events = descriptions(index, protocol, interface, &interface.events)?;
    let documentation = outer(&format!(
        "The table of `{name}`, which the backend reads its messages by."
    ));
    Ok(quote! {
        #documentation
        pub static #constant: Interface = Interface {
            name: #name,
            version: #version,
            requests: #requests,
            events: #events,
            c_ptr: None,
        };
    })
}

fn descriptions(
    index: &Index<'_>,
    protocol: &Protocol,
    interface: &Interface,
    messages: &[Message],
) -> Result<TokenStream, Error> {
    let mut list = Vec::new();
    for message in messages {
        let by = format!("{}.{}", interface.name, message.name);
        let name = &message.name;
        let since = message.since;
        let destructor = message.destructor;
        let signature = message.arguments.iter().map(|argument| {
            if argument.kind == Kind::NewId && argument.interface.is_none() {
                // The registry's bind: the interface's name, its version
                // and the new object, three values for one argument.
                quote! {
                    ArgumentType::Str(AllowNull::No),
                    ArgumentType::Uint,
                    ArgumentType::NewId
                }
            } else {
                let kind = ident(match argument.kind {
                    Kind::Int => "Int",
                    Kind::Uint => "Uint",
                    Kind::Fixed => "Fixed",
                    Kind::String => "Str",
                    Kind::Object => "Object",
                    Kind::NewId => "NewId",
                    Kind::Array => "Array",
                    Kind::Fd => "Fd",
                });
                if argument.kind.nullable() {
                    let null = ident(if argument.nullable { "Yes" } else { "No" });
                    quote!(ArgumentType::#kind(AllowNull::#null))
                } else {
                    quote!(ArgumentType::#kind)
                }
            }
        });
        let child = message
            .arguments
            .iter()
            .find(|argument| argument.kind == Kind::NewId)
            .and_then(|argument| argument.interface.as_deref());
        let child = if let Some(child) = child {
            let table = path(index, protocol, child, &by)?;
            quote!(Some(&#table))
        } else {
            quote!(None)
        };
        let mut objects = Vec::new();
        for argument in message
            .arguments
            .iter()
            .filter(|argument| argument.kind == Kind::Object)
        {
            objects.push(if let Some(object) = &argument.interface {
                let table = path(index, protocol, object, &by)?;
                quote!(&#table)
            } else {
                quote!(&ANONYMOUS_INTERFACE)
            });
        }
        list.push(quote! {
            MessageDesc {
                name: #name,
                signature: &[#(#signature),*],
                since: #since,
                is_destructor: #destructor,
                child_interface: #child,
                arg_interfaces: &[#(#objects),*],
            }
        });
    }
    Ok(quote!(&[#(#list),*]))
}

/// The path of `interface`'s table, from the tables of `protocol`: its
/// name where it is the same protocol's, its protocol's module's otherwise.
fn path(
    index: &Index<'_>,
    protocol: &Protocol,
    interface: &str,
    by: &str,
) -> Result<TokenStream, Error> {
    let module = index.module_of(interface, by)?;
    let constant = ident(&format!("{}_INTERFACE", upper(interface)));
    if protocol.interfaces.iter().any(|own| own.name == interface) {
        Ok(quote!(#constant))
    } else {
        let module = ident(module);
        Ok(quote!(crate::#module::interfaces::#constant))
    }
}
