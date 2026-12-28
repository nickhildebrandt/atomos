// SPDX-License-Identifier: Apache-2.0
//
// From wayland-scanner 0.31.11 (`src/server_gen.rs`) by Elinor Berger and
// the wayland-rs contributors, under the MIT licence, whose notice is in
// this crate's ATTRIBUTION.md; restructured for atomos.

//! An interface's server side: the type a compositor holds an object of the
//! interface by, which `atomos-wayland-server` reads each request into and
//! writes each event from, and a method for each event.

use proc_macro2::{Ident, TokenStream};
use quote::quote;

use crate::Error;
use crate::documentation::{documented, outer};
use crate::messages::{self, Direction, Part};
use crate::naming::{camel, ident, snake};
use crate::object::{
    cut, identity, interface_notes, malformed, method_documentation, parameter, too_many_arguments,
};
use crate::scope::Scope;

/// The items of `interface`'s server side.
pub(crate) fn generated(scope: &Scope<'_>) -> Result<TokenStream, Error> {
    let interface = scope.interface;
    let name = ident(&camel(&interface.name));
    let table = scope.table(&interface.name, &interface.name)?;
    let enumerations = crate::enumerations::generated(&interface.enumerations);
    let constants = messages::constants(interface);
    let requests = messages::enumeration(
        scope,
        "Request",
        Direction::Received,
        &interface.requests,
        Part::Plain,
    )?;
    let makings = messages::enumeration(
        scope,
        "Making",
        Direction::Received,
        &interface.requests,
        Part::Making,
    )?;
    let events = messages::enumeration(
        scope,
        "Event",
        Direction::Sent,
        &interface.events,
        Part::Every,
    )?;
    let resource = resource(scope, &name, &table)?;
    let served = served(scope, &name);
    let methods = methods(scope)?;
    let documentation = outer(&documented(
        interface.description.as_ref(),
        None,
        &interface_notes(interface, "server"),
    ));
    let identity = identity(&name);
    let malformed = malformed(&table, "request");
    Ok(quote! {
        #enumerations
        #constants
        #requests
        #makings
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
        #served

        impl #name {
            #methods
        }

        #malformed
    })
}

/// The implementation of `atomos_wayland_server::Resource`.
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
    let permit = if making(scope) {
        quote!(permit)
    } else {
        quote!(_permit)
    };
    Ok(quote! {
        impl Resource for #name {
            type Request = Request;
            type Making = Making;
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
                    .map(ResourceData::udata)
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
                let version = display.object_info(&id).map_or(0, |info| info.version);
                let data = display.get_object_data(&id).ok();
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
                message: Message<ObjectId, Kept<OwnedFd>>,
                #permit: Permit,
            ) -> Result<(Self, Parsed<Self::Request, Self::Making>), Unread> {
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

/// Whether the interface has a request that makes an object.
fn making(scope: &Scope<'_>) -> bool {
    scope
        .interface
        .requests
        .iter()
        .any(|request| messages::makes(scope.side, Direction::Received, request))
}

/// The implementation of `atomos_wayland_server::Served`: the requests
/// that make an object handed to the state's `Make`, which answers each
/// with the receipt of the object taken; of an interface with none, no
/// `Make` asked for.
fn served(scope: &Scope<'_>, name: &Ident) -> TokenStream {
    let (generics, body) = if making(scope) {
        (
            quote!(<U, D: Make<Self, U>>),
            quote!(<D as Make<Self, U>>::make(
                state, client, resource, making, data, display, data_init
            )),
        )
    } else {
        (quote!(<U, D>), quote!(match making {}))
    };
    let names = if making(scope) {
        quote!(state: &mut D, client: &Client, resource: &Self, making: Making, data: &U, display: &DisplayHandle, data_init: &mut DataInit<'_, D>)
    } else {
        quote!(_state: &mut D, _client: &Client, _resource: &Self, making: Making, _data: &U, _display: &DisplayHandle, _data_init: &mut DataInit<'_, D>)
    };
    quote! {
        impl #generics Served<U, D> for #name {
            fn make(#names) -> Taken {
                #body
            }
        }
    }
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
