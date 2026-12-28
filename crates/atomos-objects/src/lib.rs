// SPDX-License-Identifier: Apache-2.0

//! The owned objects of decision 0275 (points 1, 4 and 5 (a)) and the words
//! they are spelled in: the one vocabulary in which a resource of an image
//! claims what it decides and in which a booted machine's sockets and bus
//! names are said (roadmap M3.165, M3.170).
//!
//! The build and the machine speak of the same objects: a module declares
//! that its unit listens on `listen:inet:host:tcp/22:[::]`, and the test
//! daemon finds that socket on the booted machine and says it in the same
//! key. Two spellings of one object would be two vocabularies, and a
//! conflict seen on one side would be missed on the other; so the words
//! sit in a leaf of their own, which both sides link -- the composition
//! (`atomos-composition`), and the test daemon (`atomos-testd`), a program
//! of the image that depends on nothing from the build side (CONTRIBUTING.md
//! §5).
//!
//! - [`Name`], [`UnitName`], [`BusName`], [`DeviceName`] and the rest: the
//!   validated texts of the vocabulary, each refusing what it may not hold.
//! - [`TreePath`] and [`NormalPath`]: a path in its one spelling.
//! - [`SocketKey`]: a socket keyed as the kernel decides whether two binds
//!   overlap; [`SocketKey::overlaps`]: whether two sockets can both be
//!   bound, by the kernel's own rule and held to it (roadmap M3.163).
//! - [`Namespace`] and [`Role`]: the one table of namespaces of keys.
//! - [`Object`]: every owned object in one spelling, with its aggregates
//!   and the locked core's mark.
//!
//! # Example
//!
//! ```
//! use atomos_objects::{Namespace, Object, SocketKey};
//!
//! let ssh = Object::read("listen:inet:host:tcp/22:[::]")?;
//! assert_eq!(ssh.namespace(), Namespace::Listen);
//! assert_eq!(ssh.to_string(), "listen:inet:host:tcp/22:[::]");
//! // `::` without v6only takes IPv4's traffic too: the kernel refuses the
//! // later of the two binds.
//! let every = SocketKey::read("inet:host:tcp/22:[::]")?;
//! let ipv4 = SocketKey::read("inet:host:tcp/22:0.0.0.0")?;
//! assert!(every.overlaps(&ipv4));
//!
//! // A subtree's claim is a claim on every path below it, `/lib` held
//! // below `/usr` as Debian's merged `/usr` has it.
//! let modules = Object::read("path:/usr/lib/modules/")?;
//! assert!(modules.includes(&Object::read("path:/lib/modules/6.12")?));
//! # Ok::<(), atomos_objects::Invalid>(())
//! ```
//!
//! Pure: no file is read here, no program run.

#![forbid(unsafe_code)]

mod name;
mod namespace;
mod number;
mod object;
mod path;
mod socket;

pub use name::{
    BusName, DeviceName, DirectiveName, HttpsUrl, Invalid, Line, ModuleName, Name, PackageName,
    ParameterName, ProjectPath, SectionName, SysctlKey, UnitName, UnitType, Variable, Word,
    debian_name,
};
pub use namespace::{Namespace, NoNamespace, Role};
pub use number::decimal;
pub use object::{Aggregate, Aspect, Bus, Core, DbusName, DropInTarget, Lock, Object};
pub use path::{NormalPath, TreePath, Unspelled};
pub use socket::{
    AbstractName, Endpoint, InetSocket, NetworkNamespace, Port, Sharing, SocketKey, SocketPath,
    Transport, UnixType,
};
