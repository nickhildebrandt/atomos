// SPDX-License-Identifier: Apache-2.0

//! The program's one revocation source (decision 0415): made the first
//! time a command of the invocation verifies a TLS peer, and judged by
//! every client of the invocation after it -- a registry's, an archive's, a
//! feed's, a telemetry receiver's. A command that verifies no peer makes
//! none, and reads no list.

use std::sync::{Arc, Mutex, PoisonError};

use anyhow::{Error, anyhow};
use atomos_cryptography::tls::revocation::Checked;
use atomos_revocation_reader::machine::Machine;

/// The one source, once a command made it: made under the lock, so that
/// two threads asking at once make one.
static SOURCE: Mutex<Option<Arc<Machine>>> = Mutex::new(None);

/// How a client of this invocation judges its peer's chain: by the
/// machine's revocation source, made the first time one is asked for.
///
/// # Errors
///
/// The source could not be made: its thread did not start.
pub(crate) fn checked() -> Result<Checked, Error> {
    let mut source = SOURCE.lock().unwrap_or_else(PoisonError::into_inner);
    let machine = if let Some(machine) = &*source {
        Arc::clone(machine)
    } else {
        let machine = Machine::open(atomos_revocation::journaled).map_err(|error| {
            anyhow!(
                "the machine's revocation source: {}",
                atomos_error::said(&error)
            )
        })?;
        *source = Some(Arc::clone(&machine));
        machine
    };
    Ok(Checked::By(machine))
}
