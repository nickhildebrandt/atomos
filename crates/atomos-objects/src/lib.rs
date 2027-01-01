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
//! - [`TreePath`] and [`NormalPath`]: a path in its one spelling, through
//!   the root's links, [`ROOT_LINKS`], the one table of them.
//! - [`SocketKey`]: a socket keyed as the kernel decides whether two binds
//!   overlap; [`SocketKey::overlaps`]: whether two sockets can both be
//!   bound, by the kernel's own rule and held to it (roadmap M3.163).
//! - [`Namespace`] and [`Role`]: the one table of namespaces of keys.
//! - [`KernelDirectory`]: the directories whose files set the kernel at
//!   boot, each with its reader's search path.
//! - [`Object`]: every owned object in one spelling, with its aggregates
//!   and the locked core's mark.
//! - The validated texts, the paths, a D-Bus name on its bus, a drop-in's
//!   target, an aggregate, an object, a port and a socket key in serde's
//!   data model, the workspace's one interface of serialisation (decision
//!   0007): each written as its text and read by its own reader, so that
//!   any format refuses what the reader refuses.
//!
//! # Example
//!
//! ```
//! use atomos_objects::SocketKey;
//!
//! // A unit's listener, as a module declares it and the test daemon finds it.
//! let ssh = SocketKey::read("inet:host:tcp/22:10.0.0.1")?;
//! let web = SocketKey::read("inet:host:tcp/80:10.0.0.1")?;
//! // The kernel refuses a second bind of one key, never one of another port.
//! assert!(ssh.overlaps(&ssh));
//! assert!(!ssh.overlaps(&web));
//! # Ok::<(), atomos_objects::Invalid>(())
//! ```
//!
//! Pure: no file is read here, no program run. What it links is pure
//! too, a leaf without input or output (decision 0275 as amended
//! 2026-12-28): the D-Bus specification's grammar of a bus name,
//! `atomos-namespace`'s, and Debian Policy's of a package's name,
//! `atomos-debian`'s, each held once where every reader asks it.

#![forbid(unsafe_code)]

mod kernel_directory;
mod name;
mod namespace;
mod number;
mod object;
mod path;
mod serial;
mod socket;
mod systemd_directory;

pub use kernel_directory::KernelDirectory;
pub use name::{
    BusName, DeviceName, DirectiveName, HttpsUrl, Invalid, Line, ModuleName, Name, PackageName,
    ParameterName, ProjectPath, RecipeName, RecipeVersion, SectionName, SysctlKey, UnitName,
    UnitType, Variable, Word, recipe_name, recipe_version,
};
pub use namespace::{Namespace, NoNamespace, Role};
pub use number::decimal;
pub use object::{
    Aggregate, Aspect, Bus, Core, DbusName, DropInTarget, Lock, NetworkControl, Object,
};
pub use path::{NormalPath, ROOT_LINKS, RootLink, TreePath, Unspelled};
pub use socket::{
    AbstractName, Endpoint, InetSocket, NetworkNamespace, Port, Sharing, SocketKey, SocketPath,
    Transport, UnixType,
};
pub use systemd_directory::{
    GENERATOR_DIRECTORIES, PRESET_DIRECTORIES, SHUTDOWN_AND_SLEEP_DIRECTORIES, UNIT_DIRECTORIES,
    in_systemd_s_directories, leads_into_systemd_s_directories,
};
