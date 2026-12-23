// SPDX-License-Identifier: Apache-2.0

//! The time service (decision 0207), as a library its program runs and its
//! fuzz targets and integration tests link.
//!
//! - [`configuration`]: what the build tells the service, `/etc/atomos/time.yaml`.
//! - [`kernel`]: the machine's clock, as the steerer changes it.
//! - [`key_exchange`]: NTS's key exchange, made over TLS.
//! - [`steering`]: the clock set by one process that holds `CAP_SYS_TIME`
//!   alone, and the bounds it holds every request to.
//! - [`status`]: what the service knows, the record it writes after every
//!   poll for `atomos-time status` to read.
//! - [`lookup`]: a time server's addresses, asked with checking disabled.
//! - [`waiting`]: whether the kernel says the clock is synchronised.
//! - [`hypervisor`]: the hypervisor's clock, read on a virtual machine.
//! - [`steered`]: the synchronising process's side of the steerer's socket.
//! - [`synchronise`]: the clock kept, the process with the network.
//! - [`program`]: the roles the units run, their journal lines and exit
//!   codes.
//! - [`record`]: what the steerer records of the clock in the journal.
//! - [`retention`]: the journal kept for `journal.keep` days by the clock
//!   as the service set it, judged across the boot's step.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod configuration;
pub mod hypervisor;
pub mod kernel;
pub mod key_exchange;
pub mod lookup;
pub mod program;
pub mod record;
pub mod retention;
pub mod status;
pub mod steered;
pub mod steering;
pub mod synchronise;
pub mod waiting;
