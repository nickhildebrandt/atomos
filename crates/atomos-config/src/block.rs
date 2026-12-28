// SPDX-License-Identifier: Apache-2.0

//! The blocks of a machine's configuration, each a module's own
//! (D-20261223-0652-5; decision 0275 point 4; roadmap M3.137).
//!
//! A module that declares its work reads the configuration through its
//! input, and the input hands it a block: never the whole configuration,
//! so that no module branches on another module's block. Which block is
//! whose is said here, once, beside the schema: one type a block, each
//! naming the key it is read from and the module it is that of. The trait
//! is sealed -- no code outside this crate implements it -- so a module
//! cannot write a block of its own over another module's key: the compiler
//! refuses it (below), and the input refuses a block whose module is
//! another's.
//!
//! A module of the standard library owns the key that bears its name. A
//! key that is no single module's -- the machine's name, its target, its
//! country -- is no block, and a module converted to declare (roadmap
//! M3.207 on) that reads a key of another name adds its block here, with
//! its module.
//!
//! What no module outside this crate can write, the module that owns no
//! `networks` reading that block as its own:
//!
//! ```compile_fail
//! struct Stolen<'config>(&'config atomos_config::schema::Config);
//!
//! impl<'config> atomos_config::block::Block<'config> for Stolen<'config> {
//!     const MODULE: &'static str = "ssh";
//!     const KEY: &'static str = "networks";
//!     fn of(config: &'config atomos_config::schema::Config) -> Option<Self> {
//!         Some(Self(config))
//!     }
//! }
//! ```
//!
//! The same text compiles where the seal is in reach -- in this crate's
//! tests, which hold the two texts equal -- so the block above fails for
//! the seal and nothing else.

use atomos_yaml::Spanned;

use crate::schema::Config;

/// The seal: a trait no code outside this crate can name, so none can
/// implement [`Block`].
mod sealed {
    /// Implemented by each block of this module, and by nothing else.
    pub trait Sealed {}
}

/// A module's own block of a machine's configuration.
pub trait Block<'config>: sealed::Sealed + Sized {
    /// The module whose block it is, by its name: a module of the standard
    /// library.
    const MODULE: &'static str;

    /// The key it is read from in a machine's file.
    const KEY: &'static str;

    /// The block of `config`, or none where the configuration has none.
    fn of(config: &'config Config) -> Option<Self>;
}

/// Each block's type, its key, its module and how it is read: a block's
/// value is the schema's own, behind a type of its own.
macro_rules! blocks {
    ($(
        $(#[$doc:meta])*
        $name:ident: $key:literal of $module:literal, $value:ty, |$config:ident| $of:expr;
    )*) => {
        $(
            $(#[$doc])*
            #[derive(Debug, Clone, Copy)]
            pub struct $name<'config>(&'config $value);

            impl<'config> $name<'config> {
                /// The block, as the schema reads it.
                #[must_use]
                pub fn value(self) -> &'config $value {
                    self.0
                }
            }

            impl sealed::Sealed for $name<'_> {}

            impl<'config> Block<'config> for $name<'config> {
                const MODULE: &'static str = $module;
                const KEY: &'static str = $key;

                fn of($config: &'config Config) -> Option<Self> {
                    $of.map(Self)
                }
            }
        )*

        /// Every block's key and module, in the schema's order.
        pub const EVERY: &[(&str, &str)] = &[$(($key, $module)),*];

        /// Every block's key, and whether `config` has the block: each
        /// block read as a module reads it.
        #[must_use]
        pub fn present(config: &Config) -> Vec<(&'static str, bool)> {
            vec![$(($key, $name::of(config).is_some())),*]
        }
    };
}

blocks! {
    /// The machine's host name.
    Hostname: "hostname" of "hostname", Spanned<String>, |config| config.hostname.as_ref();
    /// The machine's time zone.
    Timezone: "timezone" of "timezone", Spanned<String>, |config| Some(&config.timezone);
    /// The machine's keyboard layout.
    Keyboard: "keyboard" of "keyboard", Spanned<String>, |config| Some(&config.keyboard);
    /// The machine's locale.
    Locale: "locale" of "locale", Spanned<String>, |config| Some(&config.locale);
    /// When the machine sleeps.
    Sleep: "sleep" of "sleep", Spanned<crate::schema::Sleep>, |config| config.sleep.as_ref();
    /// The packages the machine adds.
    Packages: "packages" of "packages", Vec<Spanned<String>>, |config| Some(&config.packages);
    /// The files the machine copies in.
    Files: "files" of "files", Vec<crate::schema::FileCopy>, |config| Some(&config.files);
    /// The machine's people.
    Users: "users" of "users", Vec<crate::schema::User>, |config| Some(&config.users);
    /// The machine's networks.
    Networks: "networks" of "networks", Vec<crate::schema::networks::Network>,
        |config| Some(&config.networks);
    /// The machine's firewall.
    Firewall: "firewall" of "firewall", crate::schema::firewall::Firewall,
        |config| Some(&config.firewall);
    /// The kiosk the machine shows.
    Kiosk: "kiosk" of "kiosk", Spanned<crate::schema::kiosk::Kiosk>, |config| config.kiosk.as_ref();
    /// The machine's desktop.
    Desktop: "desktop" of "desktop", Spanned<crate::schema::desktop::Desktop>,
        |config| config.desktop.as_ref();
    /// Who logs in over SSH, and how.
    Ssh: "ssh" of "ssh", crate::schema::Ssh, |config| config.ssh.as_ref();
    /// Whose detail the machine raises.
    Diagnostics: "diagnostics" of "journal",
        Spanned<crate::schema::diagnostics::Diagnostics>, |config| config.diagnostics.as_ref();
    /// The machine's `WireGuard` networks.
    Wireguard: "wireguard" of "wireguard", Vec<crate::schema::wireguard::WireGuard>,
        |config| Some(&config.wireguard);
    /// The domain the machine keeps current.
    Dyndns: "dyndns" of "dyndns", crate::schema::dyndns::Dyndns, |config| config.dyndns.as_ref();
    /// What the machine backs up.
    Backup: "backup" of "backup", crate::schema::backup::Backup, |config| config.backup.as_ref();
    /// The services the machine runs.
    Services: "services" of "services", Vec<crate::schema::services::Service>,
        |config| Some(&config.services);
    /// Where the machine keeps its clock from.
    Time: "time" of "time", Spanned<crate::schema::time::Time>, |config| config.time.as_ref();
    /// How the machine updates.
    Updates: "updates" of "updates", Spanned<crate::schema::update::Updates>,
        |config| config.updates.as_ref();
    /// The threats the machine is held against.
    Threats: "threats" of "threats", Spanned<Vec<crate::schema::threats::Threat>>,
        |config| config.threats.as_ref();
    /// What the machine tells its operator about itself.
    Telemetry: "telemetry" of "telemetry", Spanned<crate::schema::telemetry::Telemetry>,
        |config| config.telemetry.as_ref();
    /// Whom the machine trusts in its project.
    Trust: "trust" of "trust", crate::project::Trust, |config| config.trust.as_ref();
}

#[cfg(test)]
mod tests {
    use super::{Block, EVERY, Keyboard, Ssh, present};
    use crate::schema::Config;

    // twin: begin
    struct Stolen<'config>(&'config crate::schema::Config);

    impl<'config> super::Block<'config> for Stolen<'config> {
        const MODULE: &'static str = "ssh";
        const KEY: &'static str = "networks";
        fn of(config: &'config crate::schema::Config) -> Option<Self> {
            Some(Self(config))
        }
    }
    // twin: end

    impl super::sealed::Sealed for Stolen<'_> {}

    /// The machine `gw` of a project of one machine whose file is `source`.
    fn config(source: &str) -> Config {
        crate::recommended::alone("gw.atomos.yaml", "gw", source)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    }

    /// The module's text of the compile-fail example, and the twin's text,
    /// each as it is written: the lines of the one in the documentation
    /// above, the lines of the other between its marks.
    fn texts() -> (String, String) {
        let source = include_str!("block.rs");
        let example: Vec<&str> = source
            .lines()
            .skip_while(|line| *line != "//! ```compile_fail")
            .skip(1)
            .take_while(|line| *line != "//! ```")
            .map(|line| line.strip_prefix("//!").unwrap_or(line).trim_start())
            .collect();
        let twin: Vec<&str> = source
            .lines()
            .skip_while(|line| line.trim() != "// twin: begin")
            .skip(1)
            .take_while(|line| line.trim() != "// twin: end")
            .map(str::trim_start)
            .collect();
        (
            example
                .join("\n")
                .replace("atomos_config::block::Block", "super::Block")
                .replace("atomos_config::", "crate::"),
            twin.join("\n"),
        )
    }

    /// Verifies: REQ-RESOURCE-40. Technique: syntax -- the refused example
    /// against its twin. Oracle: the review of M3.137, finding 1, and the
    /// coordinator's ruling (a): the example the compiler refuses outside
    /// this crate is the text that compiles inside it, the seal the one
    /// difference -- so it fails for the seal, never for a slip of its own.
    #[test]
    fn the_refused_block_is_the_twin_that_compiles_where_the_seal_is_in_reach() {
        let (example, twin) = texts();
        assert_eq!(example, twin);
        assert_eq!(twin.lines().count(), 9);
        let config = config("");
        let stolen = Stolen::of(&config).map(|stolen| std::ptr::eq(stolen.0, &raw const config));
        assert_eq!(stolen, Some(true));
        assert_eq!((Stolen::MODULE, Stolen::KEY), ("ssh", "networks"));
    }

    /// Verifies: REQ-RESOURCE-40. Technique: partition -- a block the
    /// file writes, one it leaves out, and every block of a configuration
    /// that writes none. Oracle: the schema (each key read as the schema
    /// reads it) and D-20261223-0652-5 (one module's block, by its key).
    #[test]
    fn each_block_is_its_key_read_as_the_schema_reads_it_and_names_its_module() {
        let config = config("keyboard: de\n");
        let keyboard = Keyboard::of(&config).map(|block| block.value().value.as_str());
        assert_eq!(keyboard, Some("de"));
        assert_eq!((Keyboard::KEY, Keyboard::MODULE), ("keyboard", "keyboard"));
        assert_eq!(Ssh::of(&config).map(|_| Ssh::KEY), None);

        let read = present(&config);
        let keys: Vec<&str> = read.iter().map(|&(key, _)| key).collect();
        let every: Vec<&str> = EVERY.iter().map(|&(key, _)| key).collect();
        assert_eq!(keys, every);
        let written: Vec<&str> = read
            .iter()
            .filter(|&&(_, present)| present)
            .map(|&(key, _)| key)
            .collect();
        assert_eq!(
            written,
            [
                "timezone",
                "keyboard",
                "locale",
                "sleep",
                "packages",
                "files",
                "users",
                "networks",
                "firewall",
                "wireguard",
                "services"
            ]
        );
    }
}
