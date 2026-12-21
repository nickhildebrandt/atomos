// SPDX-License-Identifier: Apache-2.0
//
// From wayland-scanner 0.31.11 (`src/client_gen.rs`) by Elinor Berger and
// the wayland-rs contributors, under the MIT licence, whose notice is in
// this crate's ATTRIBUTION.md; restructured for atomos.

//! An interface's client side: the type a client holds an object of the
//! interface by, which `wayland-client` reads each event into and writes
//! each request from, and a method for each request -- one that makes an
//! object returns it.

use proc_macro2::{Ident, TokenStream};
use quote::quote;

use crate::Error;
use crate::documentation::{documented, outer};
use crate::messages::{self, Direction};
use crate::naming::{camel, ident, snake};
use crate::object::{
    cut, identity, malformed, method_documentation, parameter, too_many_arguments,
};
use crate::protocol::{Interface, Kind, Message};
use crate::scope::Scope;

/// The items of `interface`'s client side.
pub(crate) fn generated(scope: &Scope<'_>) -> Result<TokenStream, Error> {
    let interface = scope.interface;
    let name = ident(&camel(&interface.name));
    let table = scope.table(&interface.name, &interface.name)?;
    let enumerations = crate::enumerations::generated(&interface.enumerations);
    let constants = messages::constants(interface);
    let requests = messages::enumeration(scope, "Request", Direction::Sent, &interface.requests)?;
    let events = messages::enumeration(scope, "Event", Direction::Received, &interface.events)?;
    let proxy = proxy(scope, &name, &table)?;
    let mut methods = Vec::new();
    for request in &interface.requests {
        methods.push(method(scope, request)?);
    }
    let documentation = outer(&documented(
        interface.description.as_ref(),
        None,
        &[format!(
            "An object of `{}`, as a client holds it.",
            interface.name
        )],
    ));
    let identity = identity(&name);
    let malformed = malformed(&table, "event");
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
            data: Option<Arc<dyn ObjectData>>,
            backend: WeakBackend,
        }

        #identity
        #proxy

        impl #name {
            #(#methods)*
        }

        #malformed
    })
}

/// The names of the connection the requests are written for and the one
/// the events are read from: `_connection` where it is not asked for. Writing
/// asks it for the version of an object a request makes, which is its
/// maker's; reading asks it of every event.
fn connections(interface: &Interface) -> (TokenStream, TokenStream) {
    let makes = interface
        .requests
        .iter()
        .flat_map(|request| &request.arguments)
        .any(|argument| argument.kind == Kind::NewId && argument.interface.is_some());
    let written = if makes {
        quote!(connection)
    } else {
        quote!(_connection)
    };
    let read = if interface.events.is_empty() {
        quote!(_connection)
    } else {
        quote!(connection)
    };
    (written, read)
}

/// The implementation of `wayland_client::Proxy`.
fn proxy(scope: &Scope<'_>, name: &Ident, table: &TokenStream) -> Result<TokenStream, Error> {
    let interface = scope.interface;
    let messages::Reading { body, functions } = messages::reading(scope, &interface.events)?;
    let write = messages::write_body(scope, &interface.requests)?;
    let request = if messages::carries_descriptor(&interface.requests) {
        quote!(Request<'request>)
    } else {
        quote!(Request)
    };
    let cut = cut(&interface.requests);
    let (written, receiving) = connections(interface);
    Ok(quote! {
        impl Proxy for #name {
            type Request<'request> = #request;
            type Event = Event;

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
            fn data<U: Send + Sync + 'static>(&self) -> Option<&U> {
                self.data
                    .as_ref()
                    .and_then(|data| data.data_as_any().downcast_ref::<U>())
            }

            fn object_data(&self) -> Option<&Arc<dyn ObjectData>> {
                self.data.as_ref()
            }

            fn backend(&self) -> &WeakBackend {
                &self.backend
            }

            fn send_request(&self, request: Self::Request<'_>) -> Result<(), InvalidId> {
                let connection = Connection::from_backend(self.backend.upgrade().ok_or(InvalidId)?);
                let id = connection.send_request(self, request, None)?;
                debug_assert!(id.is_null(), "a request that makes no object made one");
                Ok(())
            }

            fn send_constructor<I: Proxy>(
                &self,
                request: Self::Request<'_>,
                data: Arc<dyn ObjectData>,
            ) -> Result<I, InvalidId> {
                let connection = Connection::from_backend(self.backend.upgrade().ok_or(InvalidId)?);
                let id = connection.send_request(self, request, Some(data))?;
                Proxy::from_id(&connection, id)
            }

            #[inline]
            fn from_id(connection: &Connection, id: ObjectId) -> Result<Self, InvalidId> {
                if !same_interface(id.interface(), Self::interface()) && !id.is_null() {
                    return Err(InvalidId);
                }
                let version = connection.object_info(id.clone()).map_or(0, |info| info.version);
                let data = connection.get_object_data(id.clone()).ok();
                let backend = connection.backend().downgrade();
                Ok(Self {
                    id,
                    version,
                    data,
                    backend,
                })
            }

            #[inline]
            fn inert(backend: WeakBackend) -> Self {
                Self {
                    id: ObjectId::null(),
                    version: 0,
                    data: None,
                    backend,
                }
            }

            fn parse_event(
                #receiving: &Connection,
                message: Message<ObjectId, OwnedFd>,
            ) -> Result<(Self, Self::Event), DispatchError> {
                #body
            }

            #cut
            fn write_request<'a>(
                &self,
                #written: &Connection,
                message: Self::Request<'a>,
            ) -> Result<(Message<ObjectId, BorrowedFd<'a>>, Option<(&'static Interface, u32)>), InvalidId> {
                #write
            }
        }

        #functions
    })
}

/// The method that sends `request`: one that makes an object returns it,
/// inert where the connection is gone; another's failure to send -- the
/// connection is gone -- is no failure of the caller's.
fn method(scope: &Scope<'_>, request: &Message) -> Result<TokenStream, Error> {
    let by = format!("{}.{}", scope.interface.name, request.name);
    let method = ident(&snake(&request.name));
    let variant = ident(&camel(&request.name));
    let mut parameters = Vec::new();
    let mut fields = Vec::new();
    let mut made = None;
    for argument in &request.arguments {
        if argument.kind == Kind::NewId {
            made = Some(argument.interface.as_deref());
            if argument.interface.is_none() {
                let name = ident(&snake(&argument.name));
                parameters.push(quote!(version: u32));
                fields.push(quote!(#name: (I::interface(), version)));
            }
            continue;
        }
        let (parameter, field) = parameter(scope, argument, &by)?;
        parameters.push(parameter);
        fields.push(field);
    }
    let message = if fields.is_empty() {
        quote!(Request::#variant)
    } else {
        quote!(Request::#variant { #(#fields),* })
    };
    let documentation = outer(&method_documentation(request));
    Ok(match made {
        Some(Some(interface)) => {
            let object = scope.object(interface, &by)?;
            let many = too_many_arguments(parameters.len() + 3);
            quote! {
                #documentation
                #many
                pub fn #method<U: Send + Sync + 'static, D: Dispatch<#object, U> + 'static>(
                    &self,
                    #(#parameters,)*
                    queue: &QueueHandle<D>,
                    data: U,
                ) -> #object {
                    self.send_constructor(#message, queue.make_data::<#object, U>(data))
                        .unwrap_or_else(|_| Proxy::inert(self.backend.clone()))
                }
            }
        }
        Some(None) => {
            let many = too_many_arguments(parameters.len() + 3);
            quote! {
                #documentation
                #many
                pub fn #method<I: Proxy + 'static, U: Send + Sync + 'static, D: Dispatch<I, U> + 'static>(
                    &self,
                    #(#parameters,)*
                    queue: &QueueHandle<D>,
                    data: U,
                ) -> I {
                    self.send_constructor(#message, queue.make_data::<I, U>(data))
                        .unwrap_or_else(|_| Proxy::inert(self.backend.clone()))
                }
            }
        }
        None => {
            let many = too_many_arguments(parameters.len() + 1);
            quote! {
                #documentation
                #many
                pub fn #method(&self, #(#parameters),*) {
                    let Some(backend) = self.backend.upgrade() else {
                        return;
                    };
                    let connection = Connection::from_backend(backend);
                    let _ = connection.send_request(self, #message, None);
                }
            }
        }
    })
}
