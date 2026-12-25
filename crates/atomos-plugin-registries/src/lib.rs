// SPDX-License-Identifier: Apache-2.0

//! The plugin registries of the libraries an image ships, each read by one
//! pure reader (decision 0264, its derivation `registry`; roadmap M15.63).
//!
//! A library that loads plugins at run time finds them through a registry:
//! a file that names them, or a file it reads to learn what a directory
//! holds. What an image needs and what it may leave out is decided by the
//! composition (decision 0264), and these files are where the plugins it
//! loads are said: each entry names a plugin and whether the program that
//! reads the file bears the plugin's absence, as that program does.
//!
//! - [`pam`]: PAM's stacks, `/etc/pam.d/<service>` (Linux-PAM's pam.d(5)).
//! - [`nss`]: the name service switch, `nsswitch.conf` (glibc).
//! - [`gconv`]: glibc's converters of character sets, `gconv-modules`.
//! - [`egl`]: glvnd's EGL vendors, `egl_vendor.d/*.json`.
//! - [`vulkan`]: Vulkan's drivers and layers, `icd.d/*.json` and the layer
//!   directories.
//! - [`gio`]: GIO's modules by the extension points they implement,
//!   `giomodule.cache`.
//! - [`pixbuf`]: gdk-pixbuf's image loaders, `loaders.cache`.
//! - [`p11`]: p11-kit's modules, `*.module`.
//! - [`json`]: the JSON of glvnd's and Vulkan's manifests, as the cJSON
//!   both bundle reads it.
//! - [`spa_json`]: SPA's JSON, the relaxed JSON PipeWire and WirePlumber
//!   write their configuration in; [`pipewire`] and [`wireplumber`]: what
//!   that configuration loads.
//!
//! Each format is read as the program that reads it reads it, and refused
//! where that program refuses it; each reader is a pure function
//! `read(input) -> Result<T, Error>` (CONTRIBUTING §7), and a fuzz target
//! `read_<format>` feeds it. This crate depends on nothing of the project
//! but the error said whole: the build draws the composition's edges from
//! what it reads and the audit reads `pam_exec`'s programs by it, and the
//! modules are to compose PAM's stacks and the switch from contributions
//! (roadmap M3.141) through the same readers.
//!
//! ```
//! use atomos_plugin_registries::pam;
//!
//! let stack = pam::read("session optional pam_systemd.so\n-session required pam_keyring.so\n")
//!     .expect("a stack");
//! let modules: Vec<_> = stack
//!     .rules
//!     .iter()
//!     .filter_map(|rule| rule.module().map(|module| (module, rule.absence_borne())))
//!     .collect();
//! // The `-` only keeps PAM from logging a module it cannot load: the
//! // control alone decides whether the stack goes on without it.
//! assert_eq!(
//!     modules,
//!     [("pam_systemd.so", true), ("pam_keyring.so", false)]
//! );
//! ```

#![forbid(unsafe_code)]

pub mod egl;
pub mod gconv;
pub mod gio;
pub mod json;
pub mod nss;
pub mod p11;
pub mod pam;
pub mod pipewire;
pub mod pixbuf;
pub mod spa_json;
pub mod vulkan;
pub mod wireplumber;
