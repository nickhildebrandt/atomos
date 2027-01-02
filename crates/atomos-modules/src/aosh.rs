// SPDX-License-Identifier: Apache-2.0

//! `aosh` -- the atomos Shell on every image.
//!
//! The atomos Shell is the standard interactive shell of every machine
//! atomos builds, whatever its configuration (D-20261223-0301, roadmap
//! M24.47): an administrator at the console or over SSH finds one command
//! line, the same on a router, a kiosk, a server and a desktop. So this
//! module runs on every machine and names the program, [`AOSH`], with the
//! mode every account may run it with.
//!
//! ## What it decides, and what it leaves to others
//!
//! - **The program and its trees are laid by the build**, where atomos's
//!   one table of programs places them ([`AOSH`]): the program at
//!   `/usr/bin/aosh`, the language's data -- its functions, completions and
//!   themes -- at `/usr/share/aosh`, and the system's configuration at
//!   `/etc/aosh`. The engine lays each program a module runs, and the
//!   trees it carries below their places, as it lays every program of
//!   atomos's own; this module writes no file of them itself, and nothing
//!   else.
//! - **Who logs in with the Shell is the account module's**, and so is the
//!   list of login shells, `/etc/shells` (D-20261230-0857-12): this module
//!   names no account and writes no line of that list.
//! - **The libraries the program links are not installed here yet.** The
//!   Shell links PCRE2's 32-bit library for its regular expressions; how an
//!   image is given it -- the base line's recipe and the binding that
//!   links it -- is decided by 03-aoshu4b (D-20261231-0550), and until then
//!   this module plans no step and asks for no package.
//!
//! The Shell reads its language's data from `/usr/share/aosh` and the
//! system's configuration from `/etc/aosh` (REQ-SHELL-291), and names the
//! vendor directories of functions, completions and configuration
//! snippets by the absolute entries of `XDG_DATA_DIRS` alone -- by
//! `/usr/local/share/aosh` and `/usr/share/aosh` where no entry is
//! absolute or the variable is empty (REQ-SHELL-498). The claims of
//! `atomos-config` (`aosh:`) ask the running machine for the Shell's
//! version, its data and its places; what a login's `XDG_DATA_DIRS`
//! names is the login's, which no claim of the machine asks.

use atomos_config::schema::Config;
use atomos_modulekit::module::{Module, ModuleId, Runs};
use atomos_programs::AOSH;

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("aosh");

/// The module.
#[derive(Debug)]
pub struct Aosh;

impl Module for Aosh {
    fn id(&self) -> ModuleId {
        ID
    }

    /// The atomos Shell, which every account may run: a person's command
    /// line and an administrator's.
    fn programs(&self) -> &'static [Runs] {
        &[Runs {
            program: &AOSH,
            mode: 0o755,
        }]
    }

    /// On every machine, whatever its configuration (D-20261223-0301).
    fn runs(&self, _: &Config, _: &atomos_programs::Program) -> bool {
        true
    }
}
