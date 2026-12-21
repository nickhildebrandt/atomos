// SPDX-License-Identifier: Apache-2.0
//
// From wayland-scanner 0.31.11 (`src/server_gen.rs`) by Elinor Berger and
// the wayland-rs contributors, under the MIT licence, whose notice is in
// this crate's ATTRIBUTION.md; restructured for atomos.

//! An interface's server side: the type a compositor holds an object of the
//! interface by, which `wayland-server` reads each request into and writes
//! each event from, and a method for each event.
//!
//! `wl_display` has none: the backend serves it itself.

use proc_macro2::{Ident, TokenStream};
use quote::quote;

use crate::Error;
use crate::documentation::{documented, outer};
use crate::messages::{self, Direction};
use crate::naming::{camel, ident, snake};
use crate::object::{
    cut, identity, malformed, method_documentation, parameter, too_many_arguments,
};
use crate::protocol::Interface;
use crate::scope::Scope;

/// Whether the server has code for `interface`: not for `wl_display`,
/// which no other interface names and the backend serves itself.
pub(crate) fn has_code(interface: &Interface) -> bool {
    interface.name != "wl_display"
}

/// The items of `interface`'s server side.
pub(crate) fn generated(scope: &Scope<'_>) -> Result<TokenStream, Error> {
    let interface = scope.interface;
    let name = ident(&camel(&interface.name));
    let table = scope.table(&interface.name, &interface.name)?;
    let enumerations = crate::enumerations::generated(&interface.enumerations);
    let constants = messages::constants(interface);
    let requests =
        messages::enumeration(scope, "Request", Direction::Received, &interface.requests)?;
    let events = messages::enumeration(scope, "Event", Direction::Sent, &interface.events)?;
    let resource = resource(scope, &name, &table)?;
    let methods = methods(scope)?;
    let documentation = outer(&documented(
        interface.description.as_ref(),
        None,
        &[format!(
            "An object of `{}`, as a server holds it.",
            interface.name
        )],
    ));
    let identity = identity(&name);
    let malformed = malformed(&table, "request");
    Ok(quote! {
        #enumerations
        #constants
        #requests
        #events

        #documentation
        #[derive(Debug, Clone)]
        pub struct #name {
            id: ObjectId,
            version: u32,
            data: Option<Arc<dyn std::any::Any + Send + Sync + 'static>>,
            handle: WeakHandle,
        }

        #identity
        #resource

        impl #name {
            #methods
        }

        #malformed
    })
}

/// The implementation of `wayland_server::Resource`.
fn resource(scope: &Scope<'_>, name: &Ident, table: &TokenStream) -> Result<TokenStream, Error> {
    let interface = scope.interface;
    let messages::Reading { body, functions } = messages::reading(scope, &interface.requests)?;
    let write = messages::write_body(scope, &interface.events)?;
    let event = if messages::carries_descriptor(&interface.events) {
        quote!(Event<'event>)
    } else {
        quote!(Event)
    };
    let cut = cut(&interface.events);
    let display = if interface.requests.is_empty() {
        quote!(_display)
    } else {
        quote!(display)
    };
    Ok(quote! {
        impl Resource for #name {
            type Request = Request;
            type Event<'event> = #event;

            #[inline]
            fn interface() -> &'static Interface {
                &#table
            }

            #[inline]
            fn id(&self) -> ObjectId {
                self.id.clone()
            }

            #[inline]
            fn version(&self) -> u32 {
                self.version
            }

            #[inline]
            fn data<U: 'static>(&self) -> Option<&U> {
                self.data
                    .as_ref()
                    .and_then(|data| data.downcast_ref::<ResourceData<Self, U>>())
                    .map(|data| &data.udata)
            }

            #[inline]
            fn object_data(&self) -> Option<&Arc<dyn std::any::Any + Send + Sync>> {
                self.data.as_ref()
            }

            fn handle(&self) -> &WeakHandle {
                &self.handle
            }

            #[inline]
            fn from_id(display: &DisplayHandle, id: ObjectId) -> Result<Self, InvalidId> {
                if !same_interface(id.interface(), Self::interface()) && !id.is_null() {
                    return Err(InvalidId);
                }
                let version = display.object_info(id.clone()).map_or(0, |info| info.version);
                let data = display.get_object_data(id.clone()).ok();
                Ok(Self {
                    id,
                    version,
                    data,
                    handle: display.backend_handle().downgrade(),
                })
            }

            fn send_event(&self, event: Self::Event<'_>) -> Result<(), InvalidId> {
                let handle = DisplayHandle::from(self.handle.upgrade().ok_or(InvalidId)?);
                handle.send_event(self, event)
            }

            fn parse_request(
                #display: &DisplayHandle,
                message: Message<ObjectId, OwnedFd>,
            ) -> Result<(Self, Self::Request), DispatchError> {
                #body
            }

            #cut
            fn write_event<'a>(
                &self,
                _display: &DisplayHandle,
                message: Self::Event<'a>,
            ) -> Result<Message<ObjectId, BorrowedFd<'a>>, InvalidId> {
                #write
            }

            fn __set_object_data(&mut self, data: Arc<dyn std::any::Any + Send + Sync + 'static>) {
                self.data = Some(data);
            }
        }

        #functions
    })
}

/// A method for each event, which sends it; a failure to send -- the
/// object is gone -- is no failure of the caller's.
fn methods(scope: &Scope<'_>) -> Result<TokenStream, Error> {
    let mut methods = Vec::new();
    for event in &scope.interface.events {
        let by = format!("{}.{}", scope.interface.name, event.name);
        let method = ident(&snake(&event.name));
        let variant = ident(&camel(&event.name));
        let mut parameters = Vec::new();
        let mut fields = Vec::new();
        for argument in &event.arguments {
            let (parameter, field) = parameter(scope, argument, &by)?;
            parameters.push(parameter);
            fields.push(field);
        }
        let made = if fields.is_empty() {
            quote!(Event::#variant)
        } else {
            quote!(Event::#variant { #(#fields),* })
        };
        let documentation = outer(&method_documentation(event));
        let many = too_many_arguments(parameters.len() + 1);
        methods.push(quote! {
            #documentation
            #many
            pub fn #method(&self, #(#parameters),*) {
                let _ = self.send_event(#made);
            }
        });
    }
    Ok(quote!(#(#methods)*))
}
