// SPDX-License-Identifier: Apache-2.0

//! The machine that provides its site's print service, built and booted
//! from its project's YAML (roadmap M12.103; decision 0249): its devices as
//! the configuration names them, under the service's own profile,
//! enforced -- and real print jobs, sent through the service's socket,
//! reaching the simulated printers the test stands behind the machine
//! (`atomos-testd serve-printers`), one named by its address and one by
//! its name, never a printer of the house; the scan-only device beside
//! them listed as no printer.

use std::path::Path;

use atomos_config::expectations::reading::TESTD;
use atomos_journal::message::printd::PRINT_JOB_OVER;
use atomos_json::Value;
use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};
use atomos_testkit::timeout::Timeout;

use crate::acceptance::atomos_test::{atomos_test_told, held_when_first_told, prober, the_plane};
use crate::acceptance::booted::every_claim_it_makes_about_itself;
use crate::acceptance::pooled::{ORDINARY, as_root, started_on_its_pool_as};
use crate::acceptance::projects::{PRINTED, with_its_vault};
use crate::acceptance::vaulted::PASSPHRASE;
use crate::common::fixtures::{COLOUR, PRINTING};

/// The printers' namespace, behind the machine.
const NAMESPACE: &str = "printers";

/// The wire's end on the machine, and its end in the namespace.
const NEAR: &str = "print0";
const FAR: &str = "print1";

/// The machine's own address on the wire to the printers' network: one of
/// `serve-printers`' network, 10.231.0.0/24, at which no device stands and
/// which is not the first, the address of the network's router in
/// [`PRINTING`]'s project.
const OWN: &str = "10.231.0.2/24";

/// The office printer's address, as `serve-printers` stands it and the
/// form [`PRINTING`] names it.
const OFFICE: &str = "10.231.0.20";

/// The address of the second printer `serve-printers` stands -- its
/// `impostor`, whose key this test confirms, so that it is the colour
/// printer [`PRINTING`] names by its name ([`COLOUR`]) -- as the machine's
/// resolver is told to answer that name.
const COLOUR_AT: &str = "10.231.0.21";

/// The scan-only device's address, as `serve-printers` stands it and the
/// form [`PRINTING`] names it.
const SCANNER: &str = "10.231.0.22";

/// Where the test keeps what it lays on the machine, gone with its next
/// start: the printers' log, the directory it hands the service in place
/// of the build's -- each device by the key it showed, and root's right to
/// print to each -- and the page it prints.
const KEPT: &str = "/run/atomos-test-print";

/// The service's directory, where the build laid its devices.
const DIRECTORY: &str = atomos_config::printing::PRINTD_DIRECTORY;

/// The page printed: a PDF of one empty page, as a program hands one to
/// the service. The form in which a job reaches its printer is not held
/// here: that is the raster's (07-printraster; D-20261227-2100).
const PAGE: &str = "%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n\
                    2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n\
                    3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] >> endobj\n\
                    trailer << /Root 1 0 R >>\n%%EOF\n";

#[test]
fn the_machine_that_provides_the_print_service_holds_its_devices_as_its_yaml_names_them() {
    // Roadmap M12.103 and the coordinator's rulings of 2026-12-31 on
    // printdevices (decision 2: the claim stands on the machine that
    // provides the print service, its devices from its YAML) and on
    // coretech-r116 B116-2 (the service's unit comes with its own enforced
    // AppArmor profile). Built and booted from the project's files, with
    // the breaking run: the devices' file is the one the build rendered of
    // `hardcopy_devices`, the key confirmed for the office printer in it,
    // the unit's `IPAddressAllow=` exactly the two devices -- and a
    // connection the service's own account opens anywhere else is refused,
    // counted at the firewall's wall -- the profile enforced and loaded
    // before the unit, each claim broken and mended by the breaking run,
    // and held again. What waits, the router's rule, the build says.
    // Oracle: the configuration's devices, as written. The machine runs
    // its project's plane, tested beside the prober.
    let _machines = qemu::declared(the_plane().and(prober()));
    let at = workspace();
    let project = with_its_vault(
        PRINTED,
        &["atomos.project.yaml", "files.atomos.yaml"],
        &at.join("printed"),
    );
    let (said, passed) = atomos_test_told(
        &project,
        &at,
        &["--yes", "--leave-out", "disturbing", "--leave-out", "disk"],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    for claim in [
        "printing:devices",
        "printing:key/office",
        "printing:reach",
        "printing:walled",
        "hardening:confined/atomos-printd.service",
        "hardening:apparmor/enforced/atomos-printd",
        "hardening:apparmor/loaded_before/atomos-printd.service",
    ] {
        assert_eq!(held_when_first_told(&said, claim), 1, "{claim}:\n{said}");
    }
    // What waits is said by the build, never silently left.
    assert!(said.contains("warning[printers-not-routed]"), "{said}");
}

/// Verifies: REQ-PRINT-147, M12.103. Technique: scenario. Oracle:
/// specification -- each simulated printer's own record of the documents
/// it took, the service's journal entry of each job's end, its listing of
/// its printers, and the kernel's record of what `AppArmor` denied.
///
/// The machine that provides its site's print service ([`PRINTING`]),
/// booted with its every claim held, the service's profile enforced: a
/// real print job, sent by root through the service's socket, reaches the
/// office printer, named at its address, and another the colour printer,
/// named by its name, which the machine's own resolver answers -- each
/// printer taking one document, each job completed as the service's
/// journal records it -- the scan-only device beside them is listed as no
/// printer, and the kernel records no access of the service's that its
/// profile denied.
#[test]
fn a_print_job_reaches_the_test_printer_under_the_service_s_enforced_profile() {
    // The pooled machine runs its project's plane: its memory raised to
    // the plane's floor its image carries.
    let _machines = qemu::declared(Machines::of(
        1,
        ORDINARY.memory.max(crate::plane_at_most()),
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let (mut machine, port, root, said) = started_on_its_pool_as(&at, None, Some(&PRINTING));
    every_claim_it_makes_about_itself(&said, &[], 20);
    let enforced = as_root(port, &root, "cat /sys/kernel/security/apparmor/profiles");
    assert!(
        enforced
            .lines()
            .any(|line| line == "atomos-printd (enforce)"),
        "the service's profile is not enforced:\n{enforced}"
    );
    jobs_reach_the_printers(port, &root);
    let denied = as_root(
        port,
        &root,
        "journalctl --dmesg --boot --output=cat | grep -F 'apparmor=\"DENIED\"' || true",
    );
    let its: Vec<&str> = denied
        .lines()
        .filter(|line| line.contains("profile=\"atomos-printd\""))
        .collect();
    assert!(
        its.is_empty(),
        "the profile denied the service:\n{}",
        its.join("\n")
    );
    machine
        .power_off(Timeout::Boot.duration())
        .unwrap_or_else(|why| panic!("{why}"));
}

/// Real print jobs on the machine reached through `port` as root by
/// `root`'s key, a machine that provides the print service with its
/// devices named as [`PRINTING`] names them: the devices stood up behind
/// it on a wire of the test's (`atomos-testd serve-printers`); the colour
/// printer's name ([`COLOUR`]) answered by the machine's own resolver, as
/// the printers' network's own resolver would; each device confirmed by
/// the key it showed and root given the right to print to each, in a
/// directory the test hands the service in place of the build's; and
/// [`PAGE`] printed through the service's socket as an app prints
/// (`atomos-testd print`) to the office printer, by its address, and to
/// the colour printer, by its name. Held to: each printer taking one
/// document; each job's end on the service's journal, completed, for root;
/// and the service's listing (`atomos-testd printers`) holding both
/// printers and not the scan-only device, which answers no IPP. Each wait
/// on the machine is for the devices' own line or the journal's, within a
/// deadline. What the devices said, each line.
///
/// # Panics
///
/// Where a step did not run, a printer took no document or more than one,
/// a job did not end completed, or the listing is not the printers'.
pub(crate) fn jobs_reach_the_printers(port: u16, root: &Path) -> Vec<Value> {
    let log = format!("{KEPT}/printers.log");
    let patience = Timeout::Boot.duration().as_secs();
    let stood = as_root(
        port,
        root,
        &format!(
            "set -e; mkdir -p {KEPT}/directory; ip netns add {NAMESPACE}; ip link add {NEAR} \
             type veth peer name {FAR} netns {NAMESPACE}; ip address add {OWN} dev {NEAR}; ip \
             link set dev {NEAR} up; systemd-run --quiet --unit=atomos-test-printers \
             --property=Type=exec /bin/sh -c 'tail -f /dev/null | exec ip netns exec {NAMESPACE} \
             {TESTD} serve-printers {FAR} > {log} 2>&1'; timeout {patience} sh -c 'tail -n +1 \
             -F {log} | grep -m1 -q -F listening'; cat {log}"
        ),
    );
    let stood_lines = said_lines(&stood);
    let key = |kind: &str, name: &str| {
        stood_lines
            .iter()
            .find(|line| line[kind] == name && line["fingerprint"].is_string())
            .and_then(|line| line["fingerprint"].as_str().map(str::to_owned))
            .unwrap_or_else(|| panic!("the {kind} {name} did not stand:\n{stood}"))
    };
    let (office, colour, scanner) = (
        key("printer", "office"),
        key("printer", "impostor"),
        key("scanner", "scanner"),
    );
    let path = atomos_config::printing::IPP_PATH;
    let printed = as_root(
        port,
        root,
        &format!(
            "set -e; unbound-control local_data '{COLOUR}. 300 IN A {COLOUR_AT}'; getent \
             ahostsv4 {COLOUR}; printf '%s\\n' 'office ipps://{OFFICE}{path} {office}' \
             'colour ipps://{COLOUR}{path} {colour}' 'scanner ipps://{SCANNER}{path} {scanner}' \
             > {KEPT}/directory/printers; printf '%s root\\n' office colour scanner > \
             {KEPT}/directory/rights; systemctl stop {unit}; mount --bind {KEPT}/directory \
             {DIRECTORY}; printf '%s' '{PAGE}' > {KEPT}/page.pdf; {TESTD} print office \
             {KEPT}/page.pdf; {TESTD} print colour {KEPT}/page.pdf; for printer in office \
             colour; do {TESTD} journal-says --within {patience} --contains \
             \"\\\"ATOMOS_PRINTER\\\":\\\"$printer\\\"\" -- MESSAGE_ID={over} --output=json; done; \
             timeout {patience} sh -c 'until [ \"$(grep -c -F sha256 {log})\" -ge 2 ]; do sleep \
             1; done'; {TESTD} read-journal MESSAGE_ID={over} --output=json; {TESTD} printers; \
             cat {log}",
            unit = atomos_config::printing::PRINTD_UNIT,
            over = atomos_journal::message::id(&PRINT_JOB_OVER),
        ),
    );
    let lines = said_lines(&printed);
    for (printer, as_stood) in [("office", "office"), ("colour", "impostor")] {
        let taken = lines
            .iter()
            .filter(|line| line["printer"] == as_stood && line["document"].is_object())
            .count();
        assert_eq!(
            taken, 1,
            "the {printer} printer did not take one document:\n{printed}"
        );
        let ended: Vec<&Value> = lines
            .iter()
            .filter(|line| {
                line["MESSAGE_ID"] == atomos_journal::message::id(&PRINT_JOB_OVER).as_str()
            })
            .filter(|line| line["ATOMOS_PRINTER"] == printer)
            .collect();
        assert_eq!(
            ended
                .iter()
                .map(|line| (
                    line["ATOMOS_PRINT_STATE"].as_str(),
                    line["ATOMOS_PRINT_USER"].as_str()
                ))
                .collect::<Vec<_>>(),
            [(Some("completed"), Some("root"))],
            "the job to the {printer} printer did not end completed, once:\n{printed}"
        );
    }
    let listed: Vec<&str> = lines
        .iter()
        .find_map(|line| line["listed"].as_array())
        .unwrap_or_else(|| panic!("the service listed nothing:\n{printed}"))
        .iter()
        .filter_map(|listed| listed["printer"].as_str())
        .collect();
    assert_eq!(
        listed,
        ["office", "colour"],
        "the service's printers are not the two printers, without the scan-only device:\n{printed}"
    );
    stood_lines.into_iter().chain(lines).collect()
}

/// The lines of `said` that read as JSON objects: what `serve-printers`,
/// `atomos-testd print` and `printers` and the journal's entries say, one
/// object a line.
fn said_lines(said: &str) -> Vec<Value> {
    said.lines()
        .filter(|line| line.starts_with('{'))
        .filter_map(|line| atomos_json::from_str::<Value>(line).ok())
        .collect()
}
