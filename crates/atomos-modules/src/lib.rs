// SPDX-License-Identifier: Apache-2.0

//! The module standard library.
//!
//! One module per thing the configuration can ask for, plus the **base
//! modules** that several of them share. Nothing here is a helper: shared
//! logic is a module, addressable from the configuration, with the project's
//! standards built into it so that they apply without anybody remembering them
//! ([§5a](../../CONTRIBUTING.md)).
//!
//! [`registry`] is how a build gets all of them. A module that is written and
//! not registered there does nothing, which is why registering is one place
//! rather than an `init` somewhere in each module.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod account;
pub mod apt;
pub mod dnsmasq;
pub mod files;
pub mod firewall;
pub mod hardening;
pub mod hostname;
pub mod identity;
pub mod kernel;
pub mod keyboard;
pub mod locale;
pub mod networks;
pub mod packages;
pub mod services;
pub mod ssh;
pub mod systemd;
pub mod systemfile;
pub mod time;
pub mod timezone;
pub mod users;

use atomos_modulekit::Registry;

/// Every module, ready to build with.
///
/// # Errors
///
/// [`atomos_modulekit::registry::Error`] if two modules claim one name, which
/// is a mistake in this function rather than in a configuration.
pub fn registry() -> Result<Registry, atomos_modulekit::registry::Error> {
    let mut registry = Registry::new();
    registry.add(Box::new(systemfile::SystemFileModule))?;
    registry.add(Box::new(account::AccountModule))?;
    registry.add(Box::new(apt::Apt))?;
    registry.add(Box::new(dnsmasq::Dnsmasq))?;
    registry.add(Box::new(systemd::SystemdUnit))?;
    registry.add(Box::new(hostname::Hostname))?;
    registry.add(Box::new(identity::Identity))?;
    registry.add(Box::new(kernel::Kernel))?;
    registry.add(Box::new(timezone::Timezone))?;
    registry.add(Box::new(keyboard::Keyboard))?;
    registry.add(Box::new(locale::Locale))?;
    registry.add(Box::new(hardening::Hardening))?;
    registry.add(Box::new(services::Services))?;
    registry.add(Box::new(users::Users))?;
    registry.add(Box::new(packages::Packages))?;
    registry.add(Box::new(networks::Networks))?;
    registry.add(Box::new(firewall::Firewall))?;
    registry.add(Box::new(ssh::Ssh))?;
    registry.add(Box::new(time::Time))?;
    registry.add(Box::new(files::Files))?;
    Ok(registry)
}
