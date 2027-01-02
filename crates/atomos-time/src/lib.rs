// SPDX-License-Identifier: Apache-2.0

//! The time service (decision 0207), as a library its program runs and its
//! fuzz targets and integration tests link.
//!
//! - [`command_line`]: its command line's tree, by which it reads its
//!   words, and the role they name.
//! - [`configuration`]: what the build tells the service, `/etc/atomos/time.yaml`.
//! - [`kernel`]: the machine's clock, as the steerer changes it.
//! - [`key_exchange`]: NTS's key exchange, made over TLS.
//! - [`steering`]: the clock set by one process that holds `CAP_SYS_TIME`
//!   alone, and the bounds it holds every request to.
//! - [`granted`]: what the steerer granted this boot, kept where a crash of
//!   its process leaves it.
//! - [`saved`]: the time the clock was last saved at, systemd's clock file,
//!   which the clock is raised to as the service starts.
//! - [`vouched`]: the latest time the machine vouches for, kept in the
//!   TPM, below which no step of an unset clock lands.
//! - [`lookup`]: a time server's addresses, asked with checking disabled.
//! - [`hypervisor`]: the hypervisor's clock, read on a virtual machine.
//! - [`journal`]: the messages more than one place says.
//! - [`steered`]: the synchronising process's side of the steerer's socket.
//! - [`synchronise`]: the clock kept, the process with the network.
//! - [`serve`]: the network's NTS and NTP server, answering with the clock
//!   the time service's interface says.
//! - [`program`]: the roles the units run, their journal lines and exit
//!   codes.
//! - [`record`]: what the steerer records of the clock in the journal.
//! - [`retention`]: the journal kept for `retention.security_evidence` days by the clock
//!   as the service set it, judged across the boot's step.
//! - [`trust`]: the one rule by which the synchronisation's clock keeps
//!   time, and the time trusted -- nothing where it keeps none, said as
//!   jumped where it ran ahead of the time service's own steering in this
//!   boot.

#![forbid(unsafe_code)]

pub mod command_line;
pub mod configuration;
pub mod granted;
pub mod hypervisor;
pub mod journal;
pub mod kernel;
pub mod key_exchange;
pub mod lookup;
pub mod program;
pub mod record;
pub mod retention;
pub mod saved;
pub mod serve;
pub mod steered;
pub mod steering;
pub mod synchronise;
pub mod trust;
pub mod vouched;
