// SPDX-License-Identifier: Apache-2.0

//! Where Caddy keeps what it is given for the sites (Q-202): on a machine
//! with a pool, the certificates of Let's Encrypt's and the account it asks
//! with, in a subvolume of their own on the first pool, so that a boot finds
//! what the last was given -- Let's Encrypt gives the same name five
//! certificates a week. Nothing here is a field: whether it is kept follows
//! from the pool and the sites.

/// The subvolume Caddy keeps it in, on the first pool.
pub const SUBVOLUME: &str = "atomos-caddy";

/// Where it is mounted: Caddy's home, which its unit has it write.
pub const DIRECTORY: &str = "/var/lib/caddy";
