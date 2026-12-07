// SPDX-License-Identifier: Apache-2.0

//! Containers (Q-142, Q-175, Q-215, Q-219, Q-259): images from a registry,
//! run by root's Podman, alone or several in a pod (master prompt §16).
//!
//! A container joins a container network the `networks` block declares --
//! or its pod does -- at an address derived from its name or written by
//! hand, and is reached as an app is: on a port, through Caddy as a site or
//! opened as it is to the networks that may reach it. Its ids are a range of
//! the machine's of its own, derived from its name, or its pod's (Q-259):
//! the files of its image are written into the store already in it.
//!
//! ```yaml
//! networks:
//!   - name: pods
//!     role: provider
//!     address: 10.88.0.1/24
//! containers:
//!   - name: whoami
//!     image: docker.io/traefik/whoami:v1.10
//!     network: pods
//!     port: 80
//!     reachable_from: [lan]
//! ```

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::apps::{Certificate, UsedDatabase};
use super::at;
use crate::error::ConfigError;

/// How many ids a container has: every id a file or a process of an image
/// may have, 0 to 65535.
pub const IDS: u32 = 65_536;

/// Where the images a build bakes are in the image: where
/// `containers-storage.conf(5)` puts its example of a store Podman reads
/// beside its own. The containers module writes it; the build says what it
/// costs.
pub const STORE: &str = "/usr/lib/containers/storage";

/// The first block of [`IDS`] ids a container may be given: the range
/// systemd leaves to containers begins at `0x00080000`.
const FIRST_BLOCK: u32 = 0x0008;

/// One past the last: that range ends at `0x6FFFFFFF`.
const BLOCKS_END: u32 = 0x7000;

/// Every id of the machine's a container's own may be moved to: the range
/// systemd leaves to containers, `0x00080000` to `0x6FFFFFFF`.
pub const MOVED_TO: std::ops::Range<u32> = FIRST_BLOCK * IDS..BLOCKS_END * IDS;

/// One container.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Container {
    /// What it is called: its unit, its journal identifier and its name on
    /// its network.
    pub name: Spanned<String>,
    /// Its image, by reference: a tag, asked on every build, or a digest
    /// (Q-260).
    pub image: Spanned<String>,
    /// The container network it joins. Exactly one of this and `pod`.
    #[serde(default)]
    pub network: Option<Spanned<String>>,
    /// The pod it is in, which joins a network for it.
    #[serde(default)]
    pub pod: Option<Spanned<String>>,
    /// Its address on its network; derived from its name where left out.
    #[serde(default)]
    pub address: Option<Spanned<String>>,
    /// The port it listens on, as an app's (Q-161).
    #[serde(default)]
    pub port: Option<Spanned<u16>>,
    /// `false`: its port is opened as it is. As an app's.
    #[serde(default)]
    pub proxied: Option<Spanned<bool>>,
    /// Whose certificate its site is served with. As an app's.
    #[serde(default)]
    pub certificate: Option<Spanned<Certificate>>,
    /// The app whose client intermediate signs its site's clients'
    /// certificates. As an app's.
    #[serde(default)]
    pub clients: Option<Spanned<String>>,
    /// The networks that may reach it. As an app's.
    #[serde(default)]
    pub reachable_from: Vec<Spanned<String>>,
    /// The databases of the machine's PostgreSQL it uses, as an app's
    /// (Q-215, Q-262): through the server's socket, mounted into it, as the
    /// role of its name -- the account the machine has for the id it runs as.
    #[serde(default)]
    pub databases: Vec<UsedDatabase>,
    /// `true`: its root may be written (Q-261), for an image that writes
    /// somewhere of its own. Read-only where nothing says, with memory of
    /// its own at `/tmp`, `/run` and `/var/tmp`; written, it weakens the
    /// machine, and is acknowledged with a reason.
    #[serde(default)]
    pub writable: Option<Spanned<bool>>,
}

impl Container {
    /// Whether its root may be written: only where it says so (Q-261).
    #[must_use]
    pub fn writes_its_root(&self) -> bool {
        self.writable
            .as_ref()
            .is_some_and(|writable| writable.value)
    }
}

/// Several containers as one: one network namespace, so they reach each
/// other on the loopback; one address, one port, reached as one.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pod {
    /// What it is called.
    pub name: Spanned<String>,
    /// The container network it joins.
    pub network: Spanned<String>,
    /// Its address there; derived from its name where left out.
    #[serde(default)]
    pub address: Option<Spanned<String>>,
    /// The port one of its containers listens on.
    #[serde(default)]
    pub port: Option<Spanned<u16>>,
    /// As an app's.
    #[serde(default)]
    pub proxied: Option<Spanned<bool>>,
    /// As an app's.
    #[serde(default)]
    pub certificate: Option<Spanned<Certificate>>,
    /// As an app's.
    #[serde(default)]
    pub clients: Option<Spanned<String>>,
    /// As an app's.
    #[serde(default)]
    pub reachable_from: Vec<Spanned<String>>,
}

/// The first of the machine's ids a container's -- or a pod's containers'
/// -- own are: a block its name picks, in the range systemd leaves to
/// containers (Q-259). Two names that pick one block are refused by the
/// check.
#[must_use]
pub fn first_id(name: &str) -> u32 {
    (FIRST_BLOCK + fnv(name.as_bytes()) % (BLOCKS_END - FIRST_BLOCK)) * IDS
}

/// FNV-1a, 32 bits: a name spread over a range, the same on every machine.
#[must_use]
pub(crate) fn fnv(bytes: &[u8]) -> u32 {
    bytes.iter().fold(0x811c_9dc5_u32, |hash, byte| {
        (hash ^ u32::from(*byte)).wrapping_mul(0x0100_0193)
    })
}

/// Check every container and pod on its own terms.
///
/// # Errors
///
/// The first [`ConfigError::Invalid`] found.
pub(super) fn validate(
    path: &str,
    containers: &[Container],
    pods: &[Pod],
) -> Result<(), ConfigError> {
    for container in containers {
        super::apps::validate_unit_name(path, &container.name, "containers.name")?;
        validate_image(path, &container.image)?;
        if let Some(port) = &container.port {
            super::apps::validate_port(path, port, "containers.port")?;
        }
        if let Some(address) = &container.address {
            validate_address(path, address, "containers.address")?;
        }
        super::once(
            path,
            &container.reachable_from,
            "containers.reachable_from",
            "network",
        )?;
        let databases: Vec<Spanned<String>> = container
            .databases
            .iter()
            .map(|database| database.name.clone())
            .collect();
        super::once(path, &databases, "containers.databases.name", "database")?;
    }
    for pod in pods {
        super::apps::validate_unit_name(path, &pod.name, "pods.name")?;
        if let Some(port) = &pod.port {
            super::apps::validate_port(path, port, "pods.port")?;
        }
        if let Some(address) = &pod.address {
            validate_address(path, address, "pods.address")?;
        }
        super::once(path, &pod.reachable_from, "pods.reachable_from", "network")?;
    }
    Ok(())
}

/// An address: four dotted octets, the network it is on its container's.
fn validate_address(path: &str, address: &Spanned<String>, field: &str) -> Result<(), ConfigError> {
    if super::networks::parse_octets(&address.value).is_some() {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(address),
        field: field.to_owned(),
        problem: "not an address".to_owned(),
        expected: "four dotted octets, as 10.88.0.10".to_owned(),
        found: format!("{:?}", address.value),
        remedy: "an address on the container network it joins, without a prefix length: the \
                 network's own says that"
            .to_owned(),
    }
    .at())
}

/// An image's reference, as a registry names one: a repository -- a host
/// first where it is not Docker Hub -- and a tag or a digest.
fn validate_image(path: &str, image: &Spanned<String>) -> Result<(), ConfigError> {
    let Some(problem) = reference_problem(&image.value) else {
        return Ok(());
    };
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(image),
        field: "containers.image".to_owned(),
        problem: problem.to_owned(),
        expected: "an image's reference, as docker.io/library/redis:7-alpine or \
                   ghcr.io/owner/name@sha256:<64 hexadecimal digits>"
            .to_owned(),
        found: format!("{:?}", image.value),
        remedy: "write the image as its registry names it; a tag is asked what it names at \
                 every build, a digest names one image for good"
            .to_owned(),
    }
    .at())
}

/// What is wrong with a reference, by the grammar registries share: none for
/// one that is right.
#[must_use]
pub fn reference_problem(reference: &str) -> Option<&'static str> {
    if reference.is_empty() {
        return Some("an empty reference");
    }
    if reference.len() > 255 {
        return Some("a reference longer than 255 characters");
    }
    let (name, digest) = match reference.split_once('@') {
        Some((name, digest)) => (name, Some(digest)),
        None => (reference, None),
    };
    if let Some(digest) = digest {
        let hex = digest.strip_prefix("sha256:").unwrap_or_default();
        let good = hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
        if !good {
            return Some("a digest that is not sha256: and 64 lower-case hexadecimal digits");
        }
    }
    // A colon after the last slash is a tag; one before it is a host's port.
    let after_slash = name.rfind('/').map_or(0, |at| at + 1);
    let (repository, tag) = match name[after_slash..].rfind(':') {
        Some(at) => (
            &name[..after_slash + at],
            Some(&name[after_slash + at + 1..]),
        ),
        None => (name, None),
    };
    if let Some(tag) = tag {
        let good = !tag.is_empty()
            && tag.len() <= 128
            && tag
                .bytes()
                .next()
                .is_some_and(|first| first.is_ascii_alphanumeric() || first == b'_')
            && tag
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte));
        if !good {
            return Some("a tag of other characters than letters, digits, _, . and -");
        }
    }
    let mut parts = repository.split('/').peekable();
    let first = parts.next().unwrap_or_default();
    let host = repository.contains('/')
        && (first.contains('.') || first.contains(':') || first == "localhost");
    if host {
        let good = first
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-:".contains(&byte));
        if !good {
            return Some("a registry that is not a host name, with a port where it has one");
        }
    }
    let components: Vec<&str> = if host {
        parts.collect()
    } else {
        repository.split('/').collect()
    };
    let component = |part: &str| {
        !part.is_empty()
            && part
                .bytes()
                .next()
                .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
            && part
                .bytes()
                .last()
                .is_some_and(|last| last.is_ascii_lowercase() || last.is_ascii_digit())
            && part.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(&byte)
            })
    };
    if components.is_empty() || !components.iter().all(|part| component(part)) {
        return Some(
            "a repository whose parts are not lower-case letters and digits, joined by ., _ or -",
        );
    }
    None
}

/// Where a container in no pod, or a pod, is: the network it joins, its
/// address there, and the first of its ids.
#[derive(Debug, Clone, Copy)]
pub struct Placed<'a> {
    /// What it is, as it is reached.
    pub served: super::Served<'a>,
    /// The network it joins, by name as written.
    pub network: &'a Spanned<String>,
    /// Its address there, written.
    pub written: Option<&'a Spanned<String>>,
    /// Its address there: written, or derived from its name in the network's
    /// range. None where the network is not one the file declares with an
    /// address of the machine's, which the check refuses.
    pub address: Option<[u8; 4]>,
    /// The first of the machine's ids its own are (Q-259).
    pub first_id: u32,
}

impl Placed<'_> {
    /// Its address, written out.
    #[must_use]
    pub fn address_text(&self) -> Option<String> {
        self.address.map(|[a, b, c, d]| format!("{a}.{b}.{c}.{d}"))
    }

    /// Its hardware address on its network: locally administered, and its
    /// address in the last four octets -- so its own, as the address is, and
    /// the same at every start. The machine remembers the hardware address
    /// it last reached an address at; one made anew at each start left it
    /// sending to the old for up to a minute where it missed the new one's
    /// announcement, the site behind Caddy answering 502 meanwhile
    /// (measurement 0056).
    #[must_use]
    pub fn hardware_text(&self) -> Option<String> {
        self.address
            .map(|[a, b, c, d]| format!("02:00:{a:02x}:{b:02x}:{c:02x}:{d:02x}"))
    }
}

/// An address derived from a name, on a network whose machine's address and
/// prefix are `machine`: a host of the network the name picks, past the
/// network's own address and short of its broadcast address, and never the
/// machine's -- the one after it, where the name picks that. None for a
/// network with no room for one.
#[must_use]
pub fn derived_address(machine: &str, name: &str) -> Option<[u8; 4]> {
    let (octets, prefix) = super::networks::parse_cidr(machine)?;
    let mask = super::networks::mask(prefix);
    let base = u32::from_be_bytes(octets) & mask;
    let hosts = (!mask).checked_sub(1).filter(|hosts| *hosts >= 2)?;
    let own = u32::from_be_bytes(octets);
    let mut picked = base + 1 + fnv(name.as_bytes()) % hosts;
    if picked == own {
        picked = base + 1 + (picked - base) % hosts;
    }
    Some(picked.to_be_bytes())
}

impl super::Config {
    /// Every container in no pod, and every pod, where it is.
    #[must_use]
    pub fn placed(&self) -> Vec<Placed<'_>> {
        let at = |network: &Spanned<String>, name: &str, written: Option<&Spanned<String>>| {
            match written {
                Some(written) => super::networks::parse_octets(&written.value),
                None => self
                    .networks
                    .iter()
                    .find(|declared| declared.name.value == network.value)
                    .and_then(|declared| derived_address(&declared.address.value, name)),
            }
        };
        let alone = self.containers.iter().filter_map(|container| {
            let network = container.network.as_ref()?;
            Some(Placed {
                served: container.served(),
                network,
                written: container.address.as_ref(),
                address: at(network, &container.name.value, container.address.as_ref()),
                first_id: first_id(&container.name.value),
            })
        });
        let pods = self.pods.iter().map(|pod| Placed {
            served: pod.served(),
            network: &pod.network,
            written: pod.address.as_ref(),
            address: at(&pod.network, &pod.name.value, pod.address.as_ref()),
            first_id: first_id(&pod.name.value),
        });
        alone.chain(pods).collect()
    }

    /// Where something the machine runs is, when it is a container or a pod.
    #[must_use]
    pub fn place_of(&self, served: &super::Served<'_>) -> Option<Placed<'_>> {
        self.placed().into_iter().find(|placed| {
            placed.served.runs == served.runs && placed.served.name.value == served.name.value
        })
    }

    /// The units that run what is served, the one that runs it first: an
    /// app's or a container's own; a pod's, and each of its containers' --
    /// which a pod started again does not wait for.
    #[must_use]
    pub fn units_of(&self, served: &super::Served<'_>) -> Vec<String> {
        let mut out = vec![served.unit()];
        if served.runs == super::Runs::Pod {
            out.extend(
                self.containers
                    .iter()
                    .filter(|container| {
                        container
                            .pod
                            .as_ref()
                            .is_some_and(|pod| pod.value == served.name.value)
                    })
                    .map(|container| format!("{}.service", container.name.value)),
            );
        }
        out
    }

    /// The first of the machine's ids a container's own are: its pod's, for
    /// one in a pod.
    #[must_use]
    pub fn first_id_of(&self, container: &Container) -> u32 {
        first_id(
            container
                .pod
                .as_ref()
                .map_or(&container.name.value, |pod| &pod.value),
        )
    }
}

/// The registry a bare name means, as Podman and Docker write it.
const DOCKER_HUB: &str = "docker.io";

/// An image's whole name, as Podman lists it and a unit names it: the
/// registry -- Docker Hub's, `docker.io`, where none is written, and
/// `library/` before a name of one part there -- and the tag, `latest` where
/// none is written, or the digest. The same rule the build fetches by
/// (`atomos-oci`), which a test of the module holds this to.
#[must_use]
pub fn podman_name(reference: &str) -> String {
    let (name, version) = if let Some((name, digest)) = reference.split_once('@') {
        (name, format!("@{digest}"))
    } else {
        let after_slash = reference.rfind('/').map_or(0, |at| at + 1);
        match reference[after_slash..].rfind(':') {
            Some(at) => (
                &reference[..after_slash + at],
                format!(":{}", &reference[after_slash + at + 1..]),
            ),
            None => (reference, ":latest".to_owned()),
        }
    };
    let (registry, repository) = match name.split_once('/') {
        Some((head, rest)) if head.contains('.') || head.contains(':') || head == "localhost" => {
            let registry = if head == "index.docker.io" || head == "registry-1.docker.io" {
                DOCKER_HUB
            } else {
                head
            };
            (registry, rest.to_owned())
        }
        _ => (DOCKER_HUB, name.to_owned()),
    };
    let repository = if registry == DOCKER_HUB && !repository.contains('/') {
        format!("library/{repository}")
    } else {
        repository
    };
    format!("{registry}/{repository}{version}")
}

#[cfg(test)]
mod tests {
    use super::{IDS, MOVED_TO, derived_address, first_id, reference_problem};

    #[test]
    fn a_reference_registries_write_is_one_and_anything_else_says_what_is_wrong() {
        let digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        for good in [
            "redis".to_owned(),
            "redis:7-alpine".to_owned(),
            "docker.io/library/redis:7".to_owned(),
            "ghcr.io/owner/name_part-2:v1.2.3".to_owned(),
            "localhost:5000/base".to_owned(),
            format!("redis@{digest}"),
            format!("ghcr.io/owner/name:1.2@{digest}"),
        ] {
            assert_eq!(reference_problem(&good), None, "{good}");
        }
        for (bad, why) in [
            ("", "empty"),
            ("Redis", "lower-case"),
            ("redis:", "tag"),
            ("redis:-x", "tag"),
            ("redis@sha256:short", "digest"),
            ("redis@md5:0123", "digest"),
            ("ghcr.io/owner/", "repository"),
            ("ghcr.io//name", "repository"),
            ("ghcr.io/y z", "repository"),
            ("my_host.io/a", "registry"),
        ] {
            let said = reference_problem(bad).unwrap_or_else(|| panic!("{bad:?} taken"));
            assert!(said.contains(why), "{bad:?}: {said}");
        }
        assert!(reference_problem(&"a".repeat(256)).is_some());
    }

    #[test]
    fn a_derived_address_is_a_host_of_the_network_and_never_the_machine_s() {
        for name in ["whoami", "wiki", "cache", "x"] {
            let [a, b, c, d] = derived_address("10.88.0.1/24", name).expect("an address");
            assert_eq!([a, b, c], [10, 88, 0], "{name}");
            assert!((2..=254).contains(&d), "{name}: {d}");
        }
        // The same name, the same address, at every build.
        assert_eq!(
            derived_address("10.88.0.1/24", "whoami"),
            derived_address("10.88.0.1/24", "whoami")
        );
        // A network of two hosts has room for one beside the machine.
        assert_eq!(derived_address("10.88.0.1/30", "a"), Some([10, 88, 0, 2]));
        // And one with no room, none.
        assert_eq!(derived_address("10.88.0.1/31", "a"), None);
        assert_eq!(derived_address("not an address", "a"), None);
        // Where the name picks the machine's own, the one after it.
        let picked = (0..200)
            .map(|n| format!("n{n}"))
            .find(|name| derived_address("10.88.0.2/30", name) == Some([10, 88, 0, 1]))
            .expect("a name that picks the first host");
        assert_eq!(
            derived_address("10.88.0.1/30", &picked),
            Some([10, 88, 0, 2])
        );
    }

    #[test]
    fn a_range_of_ids_is_a_whole_block_where_systemd_leaves_containers() {
        for name in [
            "whoami",
            "wiki",
            "a",
            "a-very-long-name-of-sixty-characters-or-so-at-least",
        ] {
            let first = first_id(name);
            assert_eq!(first % IDS, 0, "{name}");
            assert!(MOVED_TO.contains(&first), "{name}: {first}");
        }
        assert_eq!(first_id("whoami"), first_id("whoami"));
    }
}
