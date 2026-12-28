// SPDX-License-Identifier: Apache-2.0

//! atomos's power service (decision 0202, Q-631): the power profiles a
//! person chooses in the quick settings -- `power-saver`, `balanced`,
//! `performance` -- written to what the machine's hardware has, a low
//! battery's hold of `power-saver`, the machine powered off at an empty
//! battery (roadmap M22.73), and the interface `de.ts13.atomos.Power`
//! the shell, Settings and programs ask over. The program is
//! `src/main.rs`; this library is what its tests and the fuzz targets
//! `read_power_supply`, `read_power_call` and `read_power_profile` link.
//!
//! - [`profile`]: the three profiles, and the one the service remembers;
//! - [`machine`]: what the hardware lets them change, found under sysfs;
//! - [`row`]: a profile's value of every knob, written and read back;
//! - [`supply`]: the power supplies, read, and taken together;
//! - [`gauge`]: the batteries' fuel gauge -- their charge limit, and the
//!   time until they are empty and until full -- estimated from the
//!   supplies' readings;
//! - [`policy`]: which profile is in force -- choices, holds and the low
//!   battery -- decided, nothing done;
//! - [`critical`]: the empty battery's power-off -- held a moment, then
//!   done -- decided, nothing done;
//! - [`poweroff`]: the machine powered off, by systemd's manager over the
//!   system bus;
//! - [`interface`]: the calls of `de.ts13.atomos.Power`, read, and the state
//!   it carries;
//! - [`server`]: the socket and its connections;
//! - [`program`]: the service's loop;
//! - [`command_line`]: its command line's tree, by which `main` reads its
//!   words.
//!
//! It is one writer of the knobs it writes (location-and-power §5.1): the
//! one place atomos sets a processor's governor, energy-performance
//! preference and bias, boost and lowest frequency, and the platform
//! profile.

#![forbid(unsafe_code)]

pub mod command_line;
pub mod critical;
pub mod gauge;
pub mod interface;
pub mod machine;
pub mod policy;
pub mod poweroff;
pub mod profile;
pub mod program;
pub mod row;
pub mod server;
pub mod supply;
