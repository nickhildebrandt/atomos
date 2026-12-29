// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! The sandboxes' own sockets (`wp_security_context_v1`): the launcher's
//! role makes one for each sandboxed app (desktop-quality SE-12), and the
//! compositor accepts on it until the sandbox hangs up its close
//! descriptor, each client it accepts sandboxed -- the public globals
//! alone, with the app's identity -- by the session's event loop
//! (`crate::session::listen_on_sandboxes`).

use atomos_wayland::security_context::{
    SecurityContext, SecurityContextHandler, SecurityContextState,
};

use super::Desktop;

impl SecurityContextHandler for Desktop {
    fn security_context_state(&mut self) -> &mut SecurityContextState {
        &mut self.security_context
    }

    fn context_committed(&mut self, context: SecurityContext) {
        self.security_contexts.push(context);
    }
}
