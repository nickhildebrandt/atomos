// SPDX-License-Identifier: Apache-2.0

//! Where Caddy keeps what it is given for the sites (Q-202): on a machine
//! with a pool, the certificates of Let's Encrypt's and the account it asks
//! with, in a subvolume of their own on the first pool, so that a boot finds
//! what the last was given -- Let's Encrypt gives the same name five
//! certificates a week. Nothing here is a field: whether it is kept follows
//! from the pool and the sites. And how long before the internal CA's root
//! ends the machine says so.

/// The subvolume Caddy keeps it in, on the first pool.
pub const SUBVOLUME: &str = "atomos-caddy";

/// Where it is mounted: Caddy's home, which its unit has it write.
pub const DIRECTORY: &str = "/var/lib/caddy";

/// The credentials an app that issues what a site's clients show holds its
/// client intermediate as (Q-181): its certificate, and the key it signs
/// with -- under `/run/credentials/<app>.service/` while it runs.
pub const ISSUER_CERTIFICATE: &str = "clients.pem";
/// Its key.
pub const ISSUER_KEY: &str = "clients.key";

/// How many days before the internal CA's root ends a machine says so
/// (Q-162): the keyring's watch, every day, and the claim `sites:root_lasts`.
pub const ROOT_WARNED_DAYS: i64 = 60;
