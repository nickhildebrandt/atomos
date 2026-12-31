// SPDX-License-Identifier: Apache-2.0

//! The forks of Go's modules a program atomos downloads links in place of
//! their upstream's, each named with how its versions stand to its
//! upstream's and why it is one: the one way a fork's version is held to
//! OSV's records of its upstream module ([`FORKS`]).
//!
//! **A fork is no release of its upstream's.** A program may link, in place
//! of a module it requires, a fork of it by a path of its own -- k3s links
//! `github.com/k3s-io/containerd/v2 v2.3.8-k3s1` where it requires
//! `github.com/containerd/containerd/v2` -- and OSV's records of Go name
//! the upstream's path alone. A fork's version says nothing in the
//! upstream's order by itself: `2.3.8-k3s1` is a SemVer pre-release, which
//! comes before `2.3.8`, so a record that says `2.3.8` fixes a
//! vulnerability would call the fork affected, though it carries `2.3.8`
//! and its fix. So a fork is held to its upstream's records only as an
//! entry of this table maps it -- its path, the upstream's, and the rule by
//! which its version is the upstream's -- and a fork no entry names, or one
//! at a version its entry's rule does not map, is not matched at all,
//! never under the upstream's name by likeness: it is not assessed, and
//! said so (`crate::matching::Reason::Fork`).
//!
//! The entries are those of the forks k3s v1.37.4+k3s1 links, as its build
//! information names them (`dep` and `=>`, in
//! `crates/atomos-base-line/tests/fixtures/effective/go-build-information`).
//! k3s's forks tag each upstream release they carry as that release with
//! `-k3s<N>` appended -- `v2.3.8-k3s1` is containerd's `v2.3.8` and k3s's
//! patches to it -- and those of Kubernetes' staging modules carry
//! Kubernetes' version, `v1.37.4-k3s1`, the modules' own being `v0.37.4`
//! ([`Versions`]).

/// How a fork's versions stand to its upstream's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Versions {
    /// Each upstream release the fork carries is tagged as that release
    /// with `-k3s<N>` appended, `N` a number: the upstream's version is
    /// the fork's with it taken off -- `v2.3.8-k3s1` is `2.3.8`.
    Suffixed,
    /// A staging module of Kubernetes', tagged as Kubernetes' release it is
    /// of with `-k3s<N>` appended, `v1.<minor>.<patch>-k3s<N>`, where the
    /// module's own version is `v0.<minor>.<patch>`, as Kubernetes tags its
    /// staging modules: `v1.37.4-k3s1` is `0.37.4`.
    Staging,
}

impl Versions {
    /// The rule, as a reader of a report reads why a version was not
    /// mapped.
    #[must_use]
    pub fn said(self) -> &'static str {
        match self {
            Self::Suffixed => "its versions are its upstream's with `-k3s<N>` appended",
            Self::Staging => {
                "its versions are Kubernetes' `v1.<minor>.<patch>` with `-k3s<N>` appended, the \
                 module's own `v0.<minor>.<patch>`"
            }
        }
    }

    /// The upstream's version `version`, a fork's as Go writes it, is of,
    /// as OSV writes Go's versions -- no leading `v` -- where this rule maps
    /// it.
    fn mapped(self, version: &str) -> Option<String> {
        let version = version.strip_prefix('v').unwrap_or(version);
        let (release, number) = version.rsplit_once("-k3s")?;
        if release.is_empty()
            || number.is_empty()
            || !number.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        match self {
            Self::Suffixed => Some(release.to_owned()),
            Self::Staging => {
                let rest = release.strip_prefix("1.")?;
                let (minor, patch) = rest.split_once('.')?;
                let digits =
                    |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
                (digits(minor) && digits(patch)).then(|| format!("0.{minor}.{patch}"))
            }
        }
    }
}

/// A fork of a Go module, or of a family of them, that the table maps to
/// its upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Fork {
    /// The fork's module path, or for a family, the start of every one of
    /// its paths, ending in `/`.
    pub fork: &'static str,
    /// The upstream's module path, or for a family, the start every path
    /// of the family's is the rest of a fork's path after.
    pub upstream: &'static str,
    /// Whether it is a family: every module whose path begins with
    /// [`Fork::fork`] the fork of the module whose path is [`Fork::upstream`]
    /// and the rest.
    pub family: bool,
    /// How its versions stand to its upstream's.
    pub versions: Versions,
    /// Why it is a fork of that upstream, and whose.
    pub reason: &'static str,
}

/// Every fork whose versions are held to its upstream's, each with why: a
/// module no entry names is matched under no name but its own.
pub static FORKS: [Fork; 8] = [
    Fork {
        fork: "github.com/k3s-io/containerd/v2",
        upstream: "github.com/containerd/containerd/v2",
        family: false,
        versions: Versions::Suffixed,
        reason: "k3s's fork of containerd 2, which k3s links in place of containerd's own: \
                 containerd's releases with k3s's patches",
    },
    Fork {
        fork: "github.com/k3s-io/kubernetes",
        upstream: "k8s.io/kubernetes",
        family: false,
        versions: Versions::Suffixed,
        reason: "k3s's fork of Kubernetes, which k3s is built from: Kubernetes' releases with \
                 k3s's patches",
    },
    Fork {
        fork: "github.com/k3s-io/kubernetes/staging/src/k8s.io/",
        upstream: "k8s.io/",
        family: true,
        versions: Versions::Staging,
        reason: "the staging modules of k3s's fork of Kubernetes, each the module of `k8s.io` \
                 Kubernetes publishes from its staging directory, at the release of Kubernetes' \
                 it is of",
    },
    Fork {
        fork: "github.com/k3s-io/etcd/",
        upstream: "go.etcd.io/etcd/",
        family: true,
        versions: Versions::Suffixed,
        reason: "k3s's fork of etcd's modules, which k3s embeds as its datastore: etcd's \
                 releases with k3s's patches",
    },
    Fork {
        fork: "github.com/k3s-io/kube-router/v2",
        upstream: "github.com/cloudnativelabs/kube-router/v2",
        family: false,
        versions: Versions::Suffixed,
        reason: "k3s's fork of kube-router, its network policy controller: kube-router's \
                 releases with k3s's patches",
    },
    Fork {
        fork: "github.com/k3s-io/cri-tools",
        upstream: "sigs.k8s.io/cri-tools",
        family: false,
        versions: Versions::Suffixed,
        reason: "k3s's fork of cri-tools, whose crictl k3s carries: cri-tools' releases with \
                 k3s's patches",
    },
    Fork {
        fork: "github.com/k3s-io/klog/v2",
        upstream: "k8s.io/klog/v2",
        family: false,
        versions: Versions::Suffixed,
        reason: "k3s's fork of klog, Kubernetes' logging: klog's releases with k3s's patches",
    },
    Fork {
        fork: "github.com/k3s-io/cadvisor/lib",
        upstream: "github.com/google/cadvisor/lib",
        family: false,
        versions: Versions::Suffixed,
        reason: "k3s's fork of cAdvisor's library, which the kubelet measures containers by: \
                 cAdvisor's releases with k3s's patches",
    },
];

/// The upstream module a fork is held to, as an entry of [`FORKS`] maps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Upstream {
    /// The upstream module's path.
    pub path: String,
    /// The upstream's version the fork's is of, as OSV writes Go's
    /// versions: no leading `v`.
    pub version: String,
    /// The entry that maps it.
    pub fork: &'static Fork,
}

/// Why a module linked in place of another is held to no upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unmapped {
    /// No entry of [`FORKS`] names its path.
    Unlisted,
    /// An entry names it, and its version is none the entry's rule maps.
    Version(&'static Fork),
}

/// The upstream module the fork `path` at `version` -- as Go writes it,
/// `v2.3.8-k3s1` -- is held to, as the entry of [`FORKS`] that names it
/// maps it.
///
/// # Errors
///
/// [`Unmapped`], for a path no entry names, or a version its entry's rule
/// does not map.
pub fn upstream(path: &str, version: &str) -> Result<Upstream, Unmapped> {
    let (fork, upstream) = FORKS
        .iter()
        .find_map(|fork| {
            let upstream = if fork.family {
                path.strip_prefix(fork.fork)
                    .filter(|rest| !rest.is_empty())
                    .map(|rest| format!("{}{rest}", fork.upstream))
            } else {
                (path == fork.fork).then(|| fork.upstream.to_owned())
            };
            upstream.map(|upstream| (fork, upstream))
        })
        .ok_or(Unmapped::Unlisted)?;
    let version = fork
        .versions
        .mapped(version)
        .ok_or(Unmapped::Version(fork))?;
    Ok(Upstream {
        path: upstream,
        version,
        fork,
    })
}

#[cfg(test)]
mod tests {
    use super::{FORKS, Unmapped, Versions, upstream};

    /// The upstream's path and version `path` at `version` is held to.
    fn mapped(path: &str, version: &str) -> Result<(String, String), Unmapped> {
        upstream(path, version).map(|upstream| (upstream.path, upstream.version))
    }

    /// The upstream `path` at `version`, as [`mapped`] answers it.
    fn pair(path: &str, version: &str) -> (String, String) {
        (path.to_owned(), version.to_owned())
    }

    #[test]
    fn a_fork_s_version_is_its_upstream_s_as_its_entry_s_rule_says() {
        // Requirement: a fork's version is matched to its upstream's only
        // through a named table of forks, each with its reason -- `-k3s1`
        // being a SemVer pre-release that sorts below the release it
        // carries (roadmap M4.82). Technique: equivalence partitioning,
        // one fork of each entry's kind and each rule, as k3s v1.37.4+k3s1
        // links them. Oracle: k3s's build information (`dep` and `=>`) and
        // the upstreams' own tags, read by hand.
        assert_eq!(
            mapped("github.com/k3s-io/containerd/v2", "v2.3.8-k3s1"),
            Ok(pair("github.com/containerd/containerd/v2", "2.3.8"))
        );
        assert_eq!(
            mapped("github.com/k3s-io/kubernetes", "v1.37.4-k3s1"),
            Ok(pair("k8s.io/kubernetes", "1.37.4"))
        );
        // A staging module: Kubernetes' release, the module's own version.
        assert_eq!(
            mapped(
                "github.com/k3s-io/kubernetes/staging/src/k8s.io/api",
                "v1.37.4-k3s1"
            ),
            Ok(pair("k8s.io/api", "0.37.4"))
        );
        assert_eq!(
            mapped(
                "github.com/k3s-io/kubernetes/staging/src/k8s.io/client-go",
                "v1.37.4-k3s12"
            ),
            Ok(pair("k8s.io/client-go", "0.37.4"))
        );
        // A family of modules, each its upstream's of the same rest.
        assert_eq!(
            mapped("github.com/k3s-io/etcd/server/v3", "v3.7.4-k3s1"),
            Ok(pair("go.etcd.io/etcd/server/v3", "3.7.4"))
        );
        assert_eq!(
            mapped("github.com/k3s-io/cri-tools", "v1.37.0-k3s1"),
            Ok(pair("sigs.k8s.io/cri-tools", "1.37.0"))
        );
        assert_eq!(
            mapped("github.com/k3s-io/cadvisor/lib", "v0.60.5-k3s1"),
            Ok(pair("github.com/google/cadvisor/lib", "0.60.5"))
        );
    }

    #[test]
    fn a_fork_no_entry_names_or_at_a_version_its_rule_does_not_map_is_held_to_nothing() {
        // Requirement: a fork is never matched under its upstream's name by
        // likeness (roadmap M4.82). Technique: boundary values of the
        // version's suffix and of the paths. Oracle: the rules, by hand.
        let containerd = "github.com/k3s-io/containerd/v2";
        for version in [
            "v2.3.8",
            "v2.3.8-k3s",
            "v2.3.8-k3sx",
            "v2.3.8-k3s1a",
            "-k3s1",
            "v2.3.8-rc.1",
        ] {
            assert_eq!(
                mapped(containerd, version),
                Err(Unmapped::Version(&FORKS[0])),
                "{version}"
            );
        }
        // A pre-release of upstream's carried: the release as tagged.
        assert_eq!(
            mapped(containerd, "v2.4.0-rc.1-k3s2"),
            Ok(pair("github.com/containerd/containerd/v2", "2.4.0-rc.1"))
        );
        let staging = "github.com/k3s-io/kubernetes/staging/src/k8s.io/api";
        for version in ["v2.37.4-k3s1", "v1.37-k3s1", "v1.37.x-k3s1", "v0.37.4"] {
            let said = mapped(staging, version);
            assert!(
                matches!(said, Err(Unmapped::Version(fork)) if fork.versions == Versions::Staging),
                "{version}"
            );
        }
        for path in [
            // Another's fork, by a path no entry names.
            "github.com/someone/containerd/v2",
            // The family's start alone, and a path the start only begins.
            "github.com/k3s-io/etcd/",
            "github.com/k3s-io/etcdx/server/v3",
            // An exact entry's path with more after it.
            "github.com/k3s-io/containerd/v2/api",
            // The upstream itself.
            "github.com/containerd/containerd/v2",
        ] {
            assert_eq!(
                mapped(path, "v1.0.0-k3s1"),
                Err(Unmapped::Unlisted),
                "{path}"
            );
        }
    }

    #[test]
    fn every_entry_says_why_and_maps_to_a_path_of_its_own() {
        // Requirement: each entry of the table is named with its reason.
        // Technique: every entry. Oracle: the table's own form -- a family
        // ends in `/` on both sides, an exact entry on neither.
        for fork in &FORKS {
            assert!(!fork.reason.is_empty(), "{}", fork.fork);
            assert_ne!(fork.fork, fork.upstream);
            assert_eq!(fork.fork.ends_with('/'), fork.family, "{}", fork.fork);
            assert_eq!(fork.upstream.ends_with('/'), fork.family, "{}", fork.fork);
            assert_ne!(fork.versions.said(), "", "{}", fork.fork);
        }
    }
}
