// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! What a name in a protocol refers to, as a path in the generated code.
//!
//! wayland-scanner leaves a reference to another interface as `super::name`
//! and the caller to bring every protocol it may name into scope by a glob.
//! Here every protocol generated together is known at once, so each
//! reference is resolved to the one path it has -- `crate::xdg_shell::
//! server::xdg_surface::XdgSurface` -- and one that names nothing is an
//! error when the code is made, not when it is compiled.
//!
//! The one interface not generated is a client's core: `wayland-client`
//! holds the core protocol's client side itself, for the display and the
//! registry its connection hands out, so a client's reference to the core
//! protocol is to `wayland_client::protocol`.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use proc_macro2::TokenStream;
use quote::quote;

use crate::naming::{camel, ident, upper};
use crate::protocol::{Argument, Enumeration, Interface};
use crate::tree::STRING;
use crate::{CORE, Error, Side, Source};

/// Where each interface of the protocols generated together is defined.
#[derive(Debug)]
pub(crate) struct Index<'a> {
    interfaces: BTreeMap<&'a str, (&'a Source, &'a Interface)>,
}

impl<'a> Index<'a> {
    /// The index of `sources`; an interface two of them define is an
    /// error.
    pub(crate) fn of(sources: &'a [Source]) -> Result<Self, Error> {
        let mut interfaces = BTreeMap::new();
        for source in sources {
            for interface in &source.protocol.interfaces {
                if interfaces
                    .insert(interface.name.as_str(), (source, interface))
                    .is_some()
                {
                    return Err(Error::Defined {
                        interface: interface.name.clone(),
                    });
                }
            }
        }
        Ok(Self { interfaces })
    }

    /// The module of the protocol that defines `interface`, named by `by`.
    pub(crate) fn module_of(&self, interface: &str, by: &str) -> Result<&'a str, Error> {
        self.find(interface, by)
            .map(|(source, _)| source.module.as_str())
    }

    fn find(&self, interface: &str, by: &str) -> Result<(&'a Source, &'a Interface), Error> {
        self.interfaces
            .get(interface)
            .copied()
            .ok_or_else(|| Error::Unresolved {
                name: interface.to_owned(),
                by: by.to_owned(),
            })
    }
}

/// The references of one interface's generated code, on one side, and the
/// modules and tables they import.
#[derive(Debug)]
pub(crate) struct Scope<'a> {
    pub(crate) index: &'a Index<'a>,
    pub(crate) side: Side,
    /// The interface whose code it is.
    pub(crate) interface: &'a Interface,
    /// What the code names by its own name, to be imported: each
    /// module's path, and the name in it.
    imported: RefCell<BTreeSet<(Vec<String>, String)>>,
}

impl<'a> Scope<'a> {
    /// The scope of `interface`'s code on `side`.
    pub(crate) fn of(index: &'a Index<'a>, side: Side, interface: &'a Interface) -> Self {
        Self {
            index,
            side,
            interface,
            imported: RefCell::new(BTreeSet::new()),
        }
    }

    /// The paths of what the code named, each to be imported: those of
    /// another crate, then those of this one.
    pub(crate) fn imported(&self) -> Vec<(Vec<String>, String)> {
        self.imported.borrow().iter().cloned().collect()
    }

    fn import(&self, module: &[&str], name: &str) {
        self.imported.borrow_mut().insert((
            module.iter().map(|part| (*part).to_owned()).collect(),
            name.to_owned(),
        ));
    }

    /// The module of `interface`'s side, imported, as the name the code
    /// says it by.
    fn module(&self, interface: &str, by: &str) -> Result<TokenStream, Error> {
        let (source, _) = self.index.find(interface, by)?;
        if source.generates(self.side, interface) {
            self.import(&["crate", &source.module, self.side.word()], interface);
        } else if source.module == CORE && self.side == Side::Client {
            self.import(&["wayland_client", "protocol"], interface);
        } else {
            return Err(Error::Ungenerated {
                interface: interface.to_owned(),
                side: self.side,
                by: by.to_owned(),
            });
        }
        let name = ident(interface);
        Ok(quote!(#name))
    }

    /// The type of an object of `interface`, named by `by`.
    pub(crate) fn object(&self, interface: &str, by: &str) -> Result<TokenStream, Error> {
        let name = ident(&camel(interface));
        if interface == self.interface.name {
            return Ok(quote!(#name));
        }
        let module = self.module(interface, by)?;
        Ok(quote!(#module::#name))
    }

    /// The type of the object an `object` argument of a named interface
    /// is, or the one a `new_id` argument makes; a `new_id` of an interface
    /// named only on the wire -- the registry's bind -- is generated on no
    /// side.
    pub(crate) fn typed(&self, argument: &Argument, by: &str) -> Result<TokenStream, Error> {
        let interface = named(argument, by)?;
        self.object(interface, by)
    }

    /// The type a string is held in, sent or received: `WireString`, UTF-8
    /// with no NUL, imported from the protocols' crate.
    pub(crate) fn wire_string(&self) -> TokenStream {
        self.import(&["crate"], STRING);
        let name = ident(STRING);
        quote!(#name)
    }

    /// The table of `interface` (the `wayland_backend::protocol::Interface`
    /// the backend reads messages by), imported, named by `by`.
    pub(crate) fn table(&self, interface: &str, by: &str) -> Result<TokenStream, Error> {
        let (source, _) = self.index.find(interface, by)?;
        let constant = format!("{}_INTERFACE", upper(interface));
        self.import(&["crate", &source.module, "interfaces"], &constant);
        let name = ident(&constant);
        Ok(quote!(#name))
    }

    /// The type of the enumeration an argument names: `format`, the
    /// interface's own, or `wl_shm.format`, another's.
    pub(crate) fn enumeration(&self, reference: &str, by: &str) -> Result<TokenStream, Error> {
        let (owner, name) = reference
            .split_once('.')
            .unwrap_or((self.interface.name.as_str(), reference));
        let (_, interface) = self.index.find(owner, by)?;
        if !interface
            .enumerations
            .iter()
            .any(|enumeration: &Enumeration| enumeration.name == name)
        {
            return Err(Error::Unresolved {
                name: reference.to_owned(),
                by: by.to_owned(),
            });
        }
        let type_name = ident(&camel(name));
        if owner == self.interface.name {
            return Ok(quote!(#type_name));
        }
        let module = self.module(owner, by)?;
        Ok(quote!(#module::#type_name))
    }
}

/// The interface `argument`, named by `by`, is of or makes; for a `new_id`
/// of an interface named only on the wire, [`Error::Untyped`].
pub(crate) fn named<'a>(argument: &'a Argument, by: &str) -> Result<&'a str, Error> {
    argument
        .interface
        .as_deref()
        .ok_or_else(|| Error::Untyped { by: by.to_owned() })
}
