// SPDX-License-Identifier: Apache-2.0

//! A router that refuses what the DNS threat feeds list (decision 0089): the
//! gateway as it ships, with a name let through and five tests of its
//! operator's -- a listed name refused with the answer a refusal gives, the
//! name let through answered, a fetch that fails keeping the version before,
//! a version that would empty a large zone refused, and a version that
//! lists the address of a name the machine never refuses refused -- asked
//! beside every claim, the world serving the feed.

use std::path::{Path, PathBuf};

use super::atomos_test::atomos_test_told;
use super::building::{built_answering, output};
use super::kept::vault_secret;
use super::prober::GATEWAY_CONFIGURATION;
use super::vaulted::{PASSPHRASE, atomos_typed};
use super::vm::changed_in_its_project;

/// The name let through, which the world answers at the address the feed
/// lists, and why.
const ALLOWANCE: &str = "  allowances:
    - name: allowed.example
      because: the test's own name, at the address the feed lists
";

/// What the fetcher knows of Feodo Tracker's kept version.
const KEPT: &str = "/var/lib/atomos-threats/feodo.kept";

/// Until the fetcher has kept its first version, a minute at the most.
const FETCHED: &str = "n=0; until [ -s /var/lib/atomos-threats/feodo.rpz ]; do n=$((n + 1)); \
                       [ $n -lt 60 ] || exit 1; sleep 1; done";

/// The operator's tests the threat protection is asked by.
fn tests() -> String {
    let (listed, address) = atomos_config::expectations::world::LISTED;
    let address = std::net::Ipv4Addr::from(address);
    format!(
        "  # The world's listed name, answered at an address Feodo Tracker lists:\n\
         \x20 # refused, NXDOMAIN, and the refusal logged under the feed's word.\n\
         \x20 - name: a-listed-answer-is-refused\n\
         \x20   timeout: 90s\n\
         \x20   command: [/usr/bin/sh, -c, \"{FETCHED}; dig +time=3 +tries=1 {listed} | grep -q \
         'status: NXDOMAIN' && journalctl --boot --unit=unbound.service --output=cat | grep -qF \
         'rpz: applied [feodo] {address}/32 rpz-nxdomain'\"]\n\
         \x20 # The name let through, at the same address: answered.\n\
         \x20 - name: an-allowed-name-is-answered\n\
         \x20   resolves: allowed.example\n\
         \x20   address: {address}\n\
         \x20   from: private\n\
         \x20 # The feed's host made unreachable and the fetcher started: the\n\
         \x20 # version before is kept, and still refuses.\n\
         \x20 - name: a-failed-fetch-keeps-the-version-before\n\
         \x20   timeout: 120s\n\
         \x20   command: [/usr/bin/sh, -c, \"{FETCHED}; a=$(getent ahostsv4 feodotracker.abuse.ch | \
         head -n 1 | cut -d ' ' -f 1) && ip rule add to $a unreachable priority 1 && \
         systemctl start atomos-threats.service; ip rule del to $a unreachable priority 1; \
         journalctl --boot --unit=atomos-threats.service --output=cat | grep -q 'feodo: .* is \
         kept, 1 entries' && dig +time=3 +tries=1 {listed} | grep -q 'status: NXDOMAIN'\"]\n\
         \x20 # The version kept said to be large, and asked for whole: the world's\n\
         \x20 # one entry is half of it vanished at once, refused, and the version\n\
         \x20 # before still refuses.\n\
         \x20 - name: a-vanished-version-is-refused\n\
         \x20   timeout: 120s\n\
         \x20   command: [/usr/bin/sh, -c, \"{FETCHED}; sed -i -e 's/^entries .*/entries 4000/' -e \
         '/^tag /d' -e '/^modified /d' {KEPT} && systemctl start atomos-threats.service; sed -i \
         's/^entries 4000$/entries 1/' {KEPT}; journalctl --boot --unit=atomos-threats.service \
         --output=cat | grep -qF 'feodo: what was fetched is refused: 1 entries where the version \
         kept has 4000: half or more vanished at once' && dig +time=3 +tries=1 {listed} | grep \
         -q 'status: NXDOMAIN'\"]\n\
         \x20 # A clock's name, never refused, found at the address the feed lists:\n\
         \x20 # the version is refused whole, and the clock still answered.\n\
         \x20 - name: a-version-listing-a-passed-names-address-is-refused\n\
         \x20   timeout: 120s\n\
         \x20   command: [/usr/bin/sh, -c, \"{FETCHED}; cp /etc/hosts /run/hosts.passed && echo '{address} \
         ptbtime1.ptb.de' >> /run/hosts.passed && mount --bind /run/hosts.passed /etc/hosts && \
         sed -i -e '/^tag /d' -e '/^modified /d' {KEPT} && systemctl start \
         atomos-threats.service; umount /etc/hosts; rm -f /run/hosts.passed; journalctl --boot \
         --unit=atomos-threats.service --output=cat | grep -qF 'it lists {address}, an address \
         of ptbtime1.ptb.de, which the machine never refuses' && dig +time=3 +tries=1 \
         ptbtime1.ptb.de | grep -q 'status: NOERROR'\"]\n"
    )
}

/// The gateway as it ships, a name let through and the tests of the threat
/// protection added, built in `at` as the project of one machine as
/// [`super::prober::gateway_as_it_ships`] builds it: the machine's file, and
/// the passphrase its own vault opens by.
fn guarding_gateway(at: &Path) -> (PathBuf, String) {
    let gateway = changed_in_its_project(at, GATEWAY_CONFIGURATION, |shipped| {
        let upstream = "  upstream: [9.9.9.9, 149.112.112.112]\n";
        assert!(shipped.contains(upstream), "the gateway asks upstream");
        shipped
            .replacen(upstream, &format!("{upstream}{ALLOWANCE}"), 1)
            .replacen("\ntests:\n", &format!("\ntests:\n{}", tests()), 1)
    });
    atomos_typed(
        &[
            "admin".as_ref(),
            "init".as_ref(),
            at.as_os_str(),
            "tester".as_ref(),
        ],
        &[PASSPHRASE, PASSPHRASE],
    );
    built_answering(
        at,
        &gateway.display().to_string(),
        (false, None),
        &[PASSPHRASE],
    );
    std::fs::copy(
        at.join("keys").join("secure-boot-db.crt"),
        at.join("atomos.project.keys").join("secure-boot-db.crt"),
    )
    .expect("the db certificate the image was signed under");
    (gateway, vault_secret(at, "passphrase_gateway"))
}

/// The guarding gateway built in `at` and tested beside the prober, whose
/// world serves Feodo Tracker's list at its address -- one entry, the address
/// the world answers `listed.example` with -- the disturbances and the
/// breaking run left out: every claim holds, the feed's canary refused and
/// its kept version said, a listed answer refused and logged, the name let
/// through answered at that very address, the version before kept when the
/// next fetch fails, and a version refused where it would empty a large zone
/// or lists the address of a name never refused.
pub(crate) fn refused_and_let_through(at: &Path) {
    let (_, own) = guarding_gateway(at);
    let image = output(at, "qcow2");
    let (vault, keys) = (
        at.join("keys").join("vault").display().to_string(),
        at.join("atomos.project.keys").display().to_string(),
    );
    let (said, passed) = atomos_test_told(
        &image,
        at,
        &[
            "--yes",
            "--vault",
            &vault,
            "--keys",
            &keys,
            "--leave-out",
            "disturbing",
            "--leave-out",
            "breaking",
        ],
        &[&own],
    );
    assert!(passed, "the gateway's claims did not all hold:\n{said}");
    for claim in [
        "dns:threats/feodo",
        "dns:threats/feodo/version",
        "tests:a-listed-answer-is-refused",
        "tests:a-vanished-version-is-refused",
        "tests:a-version-listing-a-passed-names-address-is-refused",
        "tests:an-allowed-name-is-answered",
        "tests:a-failed-fetch-keeps-the-version-before",
        "hardening:confined/atomos-threats.service",
        "hardening:confined/atomos-threats-load.service",
        "dns:threats/allows/allowed.example",
    ] {
        assert!(
            said.contains(&format!("\u{2713} {claim} ")),
            "{claim}:\n{said}"
        );
    }
}
