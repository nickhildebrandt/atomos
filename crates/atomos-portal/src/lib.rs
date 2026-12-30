// SPDX-License-Identifier: Apache-2.0

//! The library of `atomos-portal`, atomos's own portal front end (decision
//! 0227; the owner, 2026-12-20, Q-592: "our own portal front end and
//! document store in Rust", identity from the broker): what its program,
//! its integration tests and its fuzz targets link.
//!
//! ## What a portal is, and why atomos has its own
//!
//! A portal is a D-Bus interface on the session's bus,
//! `org.freedesktop.portal.Desktop`, through which an app reaches what its
//! confinement keeps from it -- a setting of the desktop's, a file the
//! person picks, the trash -- on the person's terms. Toolkits speak it
//! unchanged (GTK, Qt, Chromium, Firefox); the front end decides who asks
//! and what they may, and the desktop's own back ends do the work.
//! xdg-desktop-portal, the front end every distribution ships, identifies a
//! confined app by the files Flatpak and Snap lay into their sandboxes;
//! atomos's sandbox is its own, and the front end identifies an app by the
//! unit it runs in, as the bus and the kernel say it ([`caller`]).
//!
//! ## What this slice serves
//!
//! - [`settings`], `org.freedesktop.portal.Settings` 2: the person's
//!   desktop settings as GSettings holds them in dconf, read without GLib
//!   ([`dconf`], [`schemas`], [`gvdb`], [`gvariant`]).
//! - [`trash`], `org.freedesktop.portal.Trash` 1: a file moved to the
//!   person's trash by its descriptor.
//! - [`network`], `org.freedesktop.portal.NetworkMonitor` 3: whether the
//!   machine has a way out, from the kernel's links and routes, and
//!   whether it reaches a host.
//! - [`proxy`], `org.freedesktop.portal.ProxyResolver` 1: the proxy a URI
//!   is reached through -- none, until a machine is given one.
//! - [`memory`], `org.freedesktop.portal.MemoryMonitor` 1: a warning when
//!   the machine runs short of memory, from the kernel's pressure stall
//!   information.
//! - [`power`], `org.freedesktop.portal.PowerProfileMonitor` 1: whether
//!   the machine saves power, from atomos's power service.
//!
//! The last four are those GLib takes from the portal under
//! `GIO_USE_PORTALS=1`, which every development environment sets
//! (decision 0298): served so that an environment's GLib programs are
//! answered, where a portal that serves none of them leaves them offline.
//!
//! The portals that wait for a person -- the file chooser, opening a link
//! or a file, a location allowed, a screen picked -- answer through request
//! objects ([`request`]), and those that serve a caller over time keep
//! session objects ([`session`]): one module each, which every asking
//! portal calls, its owner and its count [`handle`]'s. What the portal and
//! its callers share -- its name and object, a handle's path and token, a
//! request's `Response` and its codes, a session's `Closed` and its
//! signals, the Settings' and the Trash's answers -- is the protocol's,
//! written once in `atomos-portal-interface` beside the one client every
//! library program calls the portal by (§5d rule 4). No asking portal
//! is served yet: the file chooser and opening a link or a file need the
//! desktop's dialogs, its launcher and the document store (roadmap M22.98
//! and M22.43), the others the permission service (M22.175); until one is,
//! no request or session lives, and a call of a request's or a session's
//! own methods at its path finds no object.
//!
//! ## The process
//!
//! One thread on one connection ([`service`]), through atomos's own D-Bus
//! client (`atomos-dbus`, decision 0150), waiting in atomos's one event
//! loop (`atomos-event-loop`) on the bus and on what it follows of the
//! machine: no GLib, no executor. It runs as
//! the person's `atomos-portal.service` in `session.slice`, the unit the
//! compositor's privileged interfaces (roadmap M22.10) let ask for a
//! picture of the screen.
//! What it says that more than one place says, it says through
//! [`journal`].
//!
//! Its command line's tree, by which `main` reads its words, is
//! [`command_line`].

#![forbid(unsafe_code)]

pub mod call;
pub mod caller;
pub mod command_line;
pub mod dconf;
pub mod gvariant;
pub mod gvdb;
pub mod handle;
pub mod journal;
pub mod memory;
pub mod network;
pub mod power;
pub mod proxy;
pub mod request;
pub mod schemas;
pub mod service;
pub mod session;
pub mod settings;
pub mod trash;
