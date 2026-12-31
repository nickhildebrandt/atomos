// SPDX-License-Identifier: Apache-2.0

//! A module of Go's, as an image's bill of materials names one: within a
//! program atomos downloads that is written in Go -- k3s -- the bill names
//! Go's standard library and every module the program links, as the
//! program's build information says (`pkg:golang/<path>@<version>`), each
//! component by the module the program requires and its package URL by the
//! code it links, at the version linked (roadmap M4.82, M15.69).
//!
//! What of it OSV's records of `Go` are held to is a [`Module`]: its path
//! as OSV names it, and the version compared, as OSV writes Go's versions
//! -- SemVer, no leading `v`. The standard library is held at the release
//! of Go's the program was built with ([`release`]); a module another
//! version of it replaces at the version linked; a fork linked in a
//! module's place at the upstream's release it carries, as the table of
//! forks maps it ([`crate::forks`]) and as nothing else. What no feed can be
//! held to -- a module named with no version, one a directory of the
//! program's own source replaces, a fork the table does not map -- is not
//! assessed, with why ([`crate::matching::Unassessed`]). The matching of a
//! module against OSV's records is [`crate::matching::modules`].

use std::collections::{BTreeMap, BTreeSet};

use atomos_security_documents::cyclonedx::{self, Component};
use atomos_security_documents::purl::Purl;

use crate::forks::{self, Unmapped};
use crate::matching::{Reason, Unassessed};

/// A module of Go's at a version, as an image holds it: linked into
/// programs atomos downloaded, as their bill names them.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Module {
    /// Its path, as OSV's records of `Go` name it: the module's own -- Go's
    /// standard library's [`STDLIB`] -- or, where the programs link a fork
    /// in its place, its upstream's, as the table of forks maps the fork.
    pub path: String,
    /// The version held to OSV's ranges, as OSV writes Go's: SemVer with no
    /// leading `v` -- `2.3.8` -- of the release of Go's for the standard
    /// library ([`release`]), and of the upstream's release the fork
    /// carries for a fork.
    pub version: String,
    /// The version the programs link, as Go writes it: `v2.3.8-k3s1`,
    /// `go1.26.12`.
    pub linked: String,
    /// The fork the programs link in its place, by its module path, where
    /// they link one: [`Module::linked`] is its version.
    pub fork: Option<String>,
    /// The image's programs that link it, as their bill names them.
    pub carried_by: BTreeSet<String>,
}

/// Go's standard library, as OSV's records of `Go` name it and a bill's
/// package URL names it: `pkg:golang/stdlib@go1.26.12`.
pub const STDLIB: &str = "stdlib";

/// The modules of Go's of a bill so far, by path, version linked and fork.
pub(crate) type Modules = BTreeMap<(String, String, Option<String>), Module>;

/// The module of Go's `purl` names, `component` of the bill, among
/// `modules`, carried by the program it is within: there already or added;
/// else why it is not assessed.
pub(crate) fn held(
    modules: &mut Modules,
    component: &Component,
    purl: &Purl,
) -> Option<Unassessed> {
    let module = match linked(component, purl) {
        Ok(module) => module,
        Err(not) => return Some(not),
    };
    modules
        .entry((
            module.path.clone(),
            module.linked.clone(),
            module.fork.clone(),
        ))
        .or_insert(module)
        .carried_by
        .extend(component.within.clone());
    None
}

/// The module of Go's `purl` names, `component` of the bill, as OSV's
/// records of `Go` are held to it -- carried by nothing yet -- where it is
/// one at a version a feed can be held to; else why it is not assessed.
///
/// The component is named by the module the program requires, its package
/// URL by the code the program links at the version linked
/// (`pkg:golang/<path>@<version>`, each segment of the path a segment of
/// the URL's). Where the program links another module in its place, the
/// bill says which it replaces ([`cyclonedx::REPLACES`]): a fork, held to
/// its upstream as the table of forks maps it ([`forks::upstream`]) -- the
/// upstream the table names being the one required -- or the same module
/// at another version, which is that module at the version linked. Where
/// a directory of the program's own source replaces it
/// ([`cyclonedx::DIRECTORY`]), and where the bill names no version -- the
/// main module of a program built from its own tree, `(devel)` -- no feed
/// can be held to it. The standard library is held at the release of Go's
/// its version names ([`release`]).
fn linked(component: &Component, purl: &Purl) -> Result<Module, Unassessed> {
    let unassessed = |reason, why: String| Unassessed {
        component: component.name.clone(),
        reason,
        why,
    };
    let property = |name: &str| {
        component
            .properties
            .iter()
            .find(|property| property.name == name)
            .and_then(|property| property.value.clone())
    };
    let path = if purl.namespace.is_empty() {
        purl.name.clone()
    } else {
        format!("{}/{}", purl.namespace.join("/"), purl.name)
    };
    if let Some(directory) = property(cyclonedx::DIRECTORY) {
        return Err(unassessed(
            Reason::NoVersion,
            format!(
                "a Go module replaced by the directory `{directory}` of the program's own \
                 source, of no version a feed can be held to"
            ),
        ));
    }
    let Some(linked) = purl.version.clone() else {
        return Err(unassessed(
            Reason::NoVersion,
            "a Go module named with no version, which no feed can be held to".to_owned(),
        ));
    };
    if path == STDLIB {
        return match release(&linked) {
            Some(version) => Ok(Module {
                path,
                version,
                linked,
                fork: None,
                carried_by: BTreeSet::new(),
            }),
            None => Err(unassessed(
                Reason::NoVersion,
                format!(
                    "Go's standard library of `{linked}`, which names no release of Go's a feed \
                     can be held to"
                ),
            )),
        };
    }
    let Some(required) = property(cyclonedx::REPLACES).filter(|required| *required != path) else {
        return Ok(Module {
            version: linked.strip_prefix('v').unwrap_or(&linked).to_owned(),
            path,
            linked,
            fork: None,
            carried_by: BTreeSet::new(),
        });
    };
    match forks::upstream(&path, &linked) {
        Ok(upstream) if upstream.path == required => Ok(Module {
            path: upstream.path,
            version: upstream.version,
            linked,
            fork: Some(path),
            carried_by: BTreeSet::new(),
        }),
        Ok(upstream) => Err(unassessed(
            Reason::Fork,
            format!(
                "a Go module the program links the fork `{path}` {linked} in place of, which \
                 the table of forks holds a fork of `{}`, not of the module required",
                upstream.path
            ),
        )),
        Err(Unmapped::Unlisted) => Err(unassessed(
            Reason::Fork,
            format!(
                "a Go module the program links the fork `{path}` {linked} in place of, which no \
                 table of forks maps to its upstream: it is never matched under the name of \
                 the module required by likeness"
            ),
        )),
        Err(Unmapped::Version(fork)) => Err(unassessed(
            Reason::Fork,
            format!(
                "a Go module the program links the fork `{path}` {linked} in place of, a \
                 version the table of forks does not map to its upstream's: {}",
                fork.versions.said()
            ),
        )),
    }
}

/// The version of Go's release the toolchain version `go` names, as OSV's
/// records of Go's standard library write it -- SemVer, with no leading `v`
/// -- where it names a release: `go1.26.12` is `1.26.12`, `go1.22` (a
/// release before 1.21's naming, of no third number) `1.22.0`, `go1.23rc1`
/// `1.23.0-rc.1`, `go1.21beta2` `1.21.0-beta.2`, and `go1` `1.0.0`. What
/// follows the version after a space is no part of it: the experiments a
/// toolchain was built with (`go1.26.12 X:boringcrypto`). Read as Go's own
/// vulnerability tooling reads a toolchain's tag
/// (`golang.org/x/vuln`'s `GoTagToSemver`); none for a toolchain of no
/// release, `devel go1.27-...`, or anything else.
#[must_use]
pub fn release(go: &str) -> Option<String> {
    let tag = go.split_whitespace().next()?.strip_prefix("go")?;
    if tag == "1" {
        return Some("1.0.0".to_owned());
    }
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    let core_end = tag
        .find(|one: char| !(one.is_ascii_digit() || one == '.'))
        .unwrap_or(tag.len());
    let (core, pre) = tag.split_at(core_end);
    let numbers: Vec<&str> = core.split('.').collect();
    // `go1.0` was never a release's tag: Go's first is `go1`.
    if !(2..=3).contains(&numbers.len()) || !numbers.iter().copied().all(digits) || core == "1.0" {
        return None;
    }
    let core = if numbers.len() == 2 {
        format!("{core}.0")
    } else {
        core.to_owned()
    };
    if pre.is_empty() {
        return Some(core);
    }
    ["beta", "rc", "-pre"].into_iter().find_map(|kind| {
        let number = pre.strip_prefix(kind).filter(|&number| digits(number))?;
        Some(format!("{core}-{}.{number}", kind.trim_start_matches('-')))
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use atomos_security_documents::cyclonedx::{self, Document};
    use atomos_security_documents::evidence::Writer;

    use super::release;
    use crate::matching::{Reason, subjects};

    /// A module as the scan holds it: its path, its version, the module
    /// linked, the fork it is held as, and the programs that carry it.
    type Held<'a> = (&'a str, &'a str, &'a str, Option<&'a str>, Vec<&'a str>);

    #[test]
    fn a_go_toolchain_s_version_is_the_release_osv_names_go_s_by() {
        // Requirement: Go's standard library is held to OSV's records of
        // `stdlib` at the release of Go's a program was built with (roadmap
        // M4.82). Technique: equivalence partitioning over the forms a
        // toolchain's version is embedded in -- a release of three numbers,
        // of two, a release candidate, a beta, experiments after it -- and
        // what names no release. Oracle: Go's own reading of a tag
        // (`golang.org/x/vuln`'s `GoTagToSemver`), and OSV's records of
        // `stdlib`, which write `1.23.0-rc.1`.
        for (embedded, named) in [
            ("go1.26.12", Some("1.26.12")),
            ("go1.22", Some("1.22.0")),
            ("go1.22.0", Some("1.22.0")),
            ("go1.23rc1", Some("1.23.0-rc.1")),
            ("go1.21beta2", Some("1.21.0-beta.2")),
            ("go1.26.12 X:boringcrypto", Some("1.26.12")),
            (
                "go1.26.12 X:nocoverageredesign,boringcrypto",
                Some("1.26.12"),
            ),
            ("go1.9.2rc2", Some("1.9.2-rc.2")),
            ("go1.8-pre3", Some("1.8.0-pre.3")),
            ("go1", Some("1.0.0")),
            ("go1.0", None),
            ("devel go1.27-4a4c2e0 Mon Dec 1 00:00:00 2026 +0000", None),
            ("go1.26.12.1", None),
            ("go1.26.x", None),
            ("go1.26rc", None),
            ("go1.26alpha1", None),
            ("1.26.12", None),
            ("go", None),
            ("", None),
        ] {
            assert_eq!(release(embedded).as_deref(), named, "{embedded:?}");
        }
    }

    /// A bill of k3s as `atomos build` names a downloaded Go program: the
    /// download, of no feed's ecosystem, and nested in it the modules its
    /// build information names -- the standard library, the main module of
    /// no version, forks k3s links in place of modules it requires, a
    /// module replaced by itself at another version, a directory, forks no
    /// table maps -- beside data downloaded and another program.
    pub(crate) fn k3s() -> Document {
        cyclonedx::read(br#"{"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [
          {"type": "application", "name": "k3s", "version": "v1.37.4+k3s1",
           "purl": "pkg:github/k3s-io/k3s@v1.37.4%2Bk3s1",
           "components": [
             {"type": "library", "name": "stdlib", "version": "go1.26.12",
              "purl": "pkg:golang/stdlib@go1.26.12"},
             {"type": "library", "name": "github.com/k3s-io/k3s", "version": "(devel)",
              "purl": "pkg:golang/github.com/k3s-io/k3s"},
             {"type": "library", "name": "github.com/containerd/containerd/v2",
              "version": "v2.3.8-k3s1",
              "purl": "pkg:golang/github.com/k3s-io/containerd/v2@v2.3.8-k3s1",
              "properties": [{"name": "atomos:replaces",
                              "value": "github.com/containerd/containerd/v2"}]},
             {"type": "library", "name": "k8s.io/api", "version": "v1.37.4-k3s1",
              "purl": "pkg:golang/github.com/k3s-io/kubernetes/staging/src/k8s.io/api@v1.37.4-k3s1",
              "properties": [{"name": "atomos:replaces", "value": "k8s.io/api"}]},
             {"type": "library", "name": "github.com/cilium/ebpf", "version": "v0.12.3",
              "purl": "pkg:golang/github.com/cilium/ebpf@v0.12.3",
              "properties": [{"name": "atomos:replaces", "value": "github.com/cilium/ebpf"}]},
             {"type": "library", "name": "github.com/docker/docker",
              "version": "v25.0.15-0.20260325154711-d2dbc0547253+incompatible",
              "purl": "pkg:golang/github.com/docker/docker@v25.0.15-0.20260325154711-d2dbc0547253%2Bincompatible"},
             {"type": "library", "name": "k8s.io/local",
              "purl": "pkg:golang/k8s.io/local",
              "properties": [{"name": "atomos:directory", "value": "./staging/src/k8s.io/local"}]},
             {"type": "library", "name": "github.com/other/thing", "version": "v1.0.0-x1",
              "purl": "pkg:golang/github.com/someone/thing@v1.0.0-x1",
              "properties": [{"name": "atomos:replaces", "value": "github.com/other/thing"}]},
             {"type": "library", "name": "go.etcd.io/etcd/server/v3", "version": "v3.7.4",
              "purl": "pkg:golang/github.com/k3s-io/etcd/server/v3@v3.7.4",
              "properties": [{"name": "atomos:replaces", "value": "go.etcd.io/etcd/server/v3"}]},
             {"type": "library", "name": "k8s.io/klog", "version": "v2.140.0-k3s1",
              "purl": "pkg:golang/github.com/k3s-io/klog/v2@v2.140.0-k3s1",
              "properties": [{"name": "atomos:replaces", "value": "k8s.io/klog"}]}]},
          {"type": "data", "name": "k3s-airgap-images-amd64",
           "purl": "pkg:generic/k3s-airgap-images-amd64@v1.37.4%2Bk3s1"},
          {"type": "application", "name": "helm", "purl": "pkg:generic/helm@3.19.0"}
        ]}"#)
        .and_then(|read| read.attributed(Writer::Atomos))
        .expect("a bill")
    }

    #[test]
    fn every_go_module_a_program_links_is_one_held_at_the_version_linked_or_said_unassessed() {
        // Requirement: the advisory step holds a Go module, a fork through
        // its named table, to OSV's Go records in SemVer order (roadmap
        // M4.82, M15.69): every module a downloaded program links is one
        // subject at the version linked, a fork its upstream's as the table
        // maps it, and what no feed can be held to is said, never guessed.
        // Technique: equivalence partitioning over the forms the bill names
        // a module in. Oracle: k3s's build information (`dep`, `=>`), the
        // table of forks, and purl's specification of `golang`.
        let found = subjects(&k3s()).expect("subjects");
        assert_eq!((found.release, found.subjects), (None, Vec::new()));
        let held: Vec<Held<'_>> = found
            .modules
            .iter()
            .map(|held| {
                (
                    held.path.as_str(),
                    held.version.as_str(),
                    held.linked.as_str(),
                    held.fork.as_deref(),
                    held.carried_by.iter().map(String::as_str).collect(),
                )
            })
            .collect();
        assert_eq!(
            held,
            [
                // Replaced by itself at another version: that version.
                (
                    "github.com/cilium/ebpf",
                    "0.12.3",
                    "v0.12.3",
                    None,
                    vec!["k3s"]
                ),
                // k3s's fork: containerd's release it carries.
                (
                    "github.com/containerd/containerd/v2",
                    "2.3.8",
                    "v2.3.8-k3s1",
                    Some("github.com/k3s-io/containerd/v2"),
                    vec!["k3s"]
                ),
                // A pseudo-version, `+incompatible` its build metadata.
                (
                    "github.com/docker/docker",
                    "25.0.15-0.20260325154711-d2dbc0547253+incompatible",
                    "v25.0.15-0.20260325154711-d2dbc0547253+incompatible",
                    None,
                    vec!["k3s"]
                ),
                // A staging module of Kubernetes': the module's own version.
                (
                    "k8s.io/api",
                    "0.37.4",
                    "v1.37.4-k3s1",
                    Some("github.com/k3s-io/kubernetes/staging/src/k8s.io/api"),
                    vec!["k3s"]
                ),
                ("stdlib", "1.26.12", "go1.26.12", None, vec!["k3s"]),
            ]
        );
    }

    #[test]
    fn a_go_module_no_feed_can_be_held_to_is_said_and_never_guessed_at() {
        // Requirement: what of a downloaded program no feed can be held to
        // is reported with why, never passed over and never guessed at
        // (decisions 0075 and 0162, roadmap M4.82): a module of no version,
        // one a directory replaces, a fork the table does not map -- by its
        // path, its version, or as another module's -- and the download
        // itself, of no feed's ecosystem; data downloaded is no software
        // of its own. Technique: equivalence partitioning, one of each.
        // Oracle: the table of forks and the bill's properties, by hand.
        let found = subjects(&k3s()).expect("subjects");
        let said: Vec<(&str, Reason, &str)> = found
            .unassessed
            .iter()
            .map(|unassessed| {
                (
                    unassessed.component.as_str(),
                    unassessed.reason,
                    unassessed.why.as_str(),
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                (
                    "github.com/k3s-io/k3s",
                    Reason::NoVersion,
                    "a Go module named with no version, which no feed can be held to"
                ),
                (
                    "github.com/other/thing",
                    Reason::Fork,
                    "a Go module the program links the fork `github.com/someone/thing` v1.0.0-x1 \
                     in place of, which no table of forks maps to its upstream: it is never \
                     matched under the name of the module required by likeness"
                ),
                (
                    "go.etcd.io/etcd/server/v3",
                    Reason::Fork,
                    "a Go module the program links the fork `github.com/k3s-io/etcd/server/v3` \
                     v3.7.4 in place of, a version the table of forks does not map to its \
                     upstream's: its versions are its upstream's with `-k3s<N>` appended"
                ),
                (
                    "helm",
                    Reason::NoFeed,
                    "a package of `generic`, for which a scan has no feed yet (roadmap M4.82)"
                ),
                (
                    "k8s.io/klog",
                    Reason::Fork,
                    "a Go module the program links the fork `github.com/k3s-io/klog/v2` \
                     v2.140.0-k3s1 in place of, which the table of forks holds a fork of \
                     `k8s.io/klog/v2`, not of the module required"
                ),
                (
                    "k8s.io/local",
                    Reason::NoVersion,
                    "a Go module replaced by the directory `./staging/src/k8s.io/local` of the \
                     program's own source, of no version a feed can be held to"
                ),
            ],
            "the data downloaded, no software of its own, not among them, nor k3s, \
             assessed through its modules"
        );
    }

    #[test]
    fn a_download_is_assessed_through_its_modules_and_what_it_carries_is_said() {
        // Requirement: a downloaded program whose Go modules the bill names
        // within it is assessed through them, and what it carries unread
        // is said as not assessed, by the bill's words; one with neither
        // is of no feed (REQ-SEC-282; attack-r12-4, open until M24.74).
        // Technique: partition, a download with modules, with modules and
        // what it carries, and with neither. Oracle: the bill's
        // `atomos:carried`, read by hand.
        let bill = cyclonedx::read(
            br#"{"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [
              {"type": "application", "name": "read", "purl": "pkg:github/a/read@v1",
               "components": [{"type": "library", "name": "stdlib", "version": "go1.26.12",
                               "purl": "pkg:golang/stdlib@go1.26.12"}]},
              {"type": "application", "name": "carrying", "purl": "pkg:github/a/carrying@v1",
               "properties": [{"name": "atomos:carried",
                               "value": "its server: carried, not inventoried (M24.74)"}],
               "components": [{"type": "library", "name": "golang.org/x/sys",
                               "version": "v0.47.0",
                               "purl": "pkg:golang/golang.org/x/sys@v0.47.0"}]},
              {"type": "application", "name": "unread", "purl": "pkg:github/a/unread@v1"}
            ]}"#,
        )
        .and_then(|read| read.attributed(Writer::Atomos))
        .expect("a bill");
        let found = subjects(&bill).expect("subjects");
        let said: Vec<(&str, Reason, &str)> = found
            .unassessed
            .iter()
            .map(|unassessed| {
                (
                    unassessed.component.as_str(),
                    unassessed.reason,
                    unassessed.why.as_str(),
                )
            })
            .collect();
        assert_eq!(
            said,
            [
                (
                    "carrying",
                    Reason::Carried,
                    "its server: carried, not inventoried (M24.74)"
                ),
                (
                    "unread",
                    Reason::NoFeed,
                    "a package of `github`, for which a scan has no feed yet (roadmap M4.82)"
                ),
            ]
        );
        assert_eq!(found.modules.len(), 2, "both programs' modules held");
    }

    #[test]
    fn go_s_standard_library_of_no_release_of_go_s_is_said_and_never_guessed_at() {
        // Requirement: Go's standard library is held at the release of Go's
        // its version names, and one whose version names none -- a
        // toolchain built from Go's own tree -- is said as not assessed,
        // never guessed at (roadmap M4.82). Technique: example of the
        // partition [`release`] names no release of. Oracle: Go's tags, by
        // hand: `devel` is none.
        let bill = cyclonedx::read(
            br#"{"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [
              {"type": "application", "name": "tool", "purl": "pkg:github/a/tool@v1",
               "components": [{"type": "library", "name": "stdlib",
                               "version": "devel go1.27-0123abcd",
                               "purl": "pkg:golang/stdlib@devel%20go1.27-0123abcd"}]}
            ]}"#,
        )
        .and_then(|read| read.attributed(Writer::Atomos))
        .expect("a bill");
        let found = subjects(&bill).expect("subjects");
        let said: Vec<(&str, Reason, &str)> = found
            .unassessed
            .iter()
            .map(|unassessed| {
                (
                    unassessed.component.as_str(),
                    unassessed.reason,
                    unassessed.why.as_str(),
                )
            })
            .collect();
        assert_eq!(
            said,
            [(
                "stdlib",
                Reason::NoVersion,
                "Go's standard library of `devel go1.27-0123abcd`, which names no release of \
                 Go's a feed can be held to"
            )]
        );
        assert_eq!(found.modules, [], "no module held");
    }

    #[test]
    fn a_third_party_s_bill_names_no_replacement_and_its_fork_is_matched_as_itself() {
        // Requirement: who wrote a bill is not its own word (decision 0281,
        // R2): what a module replaces is atomos's to say, and a third
        // party's fork is held to the records of its own path alone.
        // Technique: the property in a third party's bill. Oracle: the
        // reader strips atomos's namespace from a third party's document.
        let unattributed = cyclonedx::read(
            br#"{"bomFormat": "CycloneDX", "specVersion": "1.7", "components": [
              {"type": "library", "name": "github.com/containerd/containerd/v2",
               "purl": "pkg:golang/github.com/k3s-io/containerd/v2@v2.3.8-k3s1",
               "properties": [{"name": "atomos:replaces",
                               "value": "github.com/containerd/containerd/v2"}]}]}"#,
        )
        .and_then(|read| read.attributed(Writer::ThirdParty))
        .expect("a bill");
        let theirs = subjects(&unattributed).expect("subjects");
        assert_eq!(
            theirs
                .modules
                .iter()
                .map(|held| (held.path.as_str(), held.fork.as_deref()))
                .collect::<Vec<_>>(),
            [("github.com/k3s-io/containerd/v2", None)]
        );
    }
}
