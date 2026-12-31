// SPDX-License-Identifier: Apache-2.0

//! The buses and sessions of a test's own, built on the test kit's one way
//! of running a program (`atomos_testkit::run`), which gives every program
//! it starts no bus of the machine's.
//!
//! A D-Bus [`bus`] of a test's own -- atomos's own broker, listening once
//! it is started -- and the stand-ins a test serves on it; logind of a
//! test's own, a service on the test's system bus that answers as
//! systemd's does: [`logind`]; the files that say who a process is, which a
//! service that judges its callers by their pidfds stands the machine in
//! by: [`peers`]; and a change a stand-in tells each time it has done
//! something, a test's wait looked at again as each is told: [`changed`].
//!
//! A change told, and the wait for it ended by it:
//!
//! ```
//! use atomos_testkit::timeout::Timeout;
//! use atomos_testkit_bus::changed::Changed;
//!
//! let changed = Changed::new();
//! changed.tell();
//! changed.awaited("the change", Timeout::Answer.duration(), || true);
//! ```

#![forbid(unsafe_code)]

pub mod bus;
pub mod changed;
pub mod logind;
pub mod peers;
