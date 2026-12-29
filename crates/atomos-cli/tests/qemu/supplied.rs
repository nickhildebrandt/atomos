// SPDX-License-Identifier: Apache-2.0

//! Roadmap M4.105's acceptance, on the router of the `applied` project: the
//! document its sensor's nginx serves, copied by `files:`, comes with what
//! its supplier says of it -- a bill of materials naming the document's
//! SHA-256, of an npm package no feed of the scan's covers and a Debian
//! package atomos inventories itself, and OpenVEX statements of the same
//! bytes (decision 0281, R3, R4 and R7). Built as an operator builds it,
//! the image's bill refers to both by their SHA-256 and the record names
//! the bill; the software-advisory step reads them where the machine's file
//! names them, holds the image by the supplier's bill -- a finding of the
//! document's own, never the image's "no verdict" -- read back from what
//! the step said and acknowledged in the machine's file; and the router
//! boots and holds its claims of the copy and of the service that serves
//! it, each broken and mended (Q-230). No claim is new (Q-566). The content
//! of the copy is not asked: `atomos test` hands no prober the sources of a
//! `files:` block yet (roadmap M3.227).

use std::path::Path;

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};

use crate::acceptance::atomos_test::{
    FIREWALL_ANSWERS, atomos_test_told, broken_and_mended, held_when_first_told, image_at_most,
    prober,
};
use crate::acceptance::building::built_answering;
use crate::acceptance::projects::APPLIED;
use crate::acceptance::record::{feeds_kept, read_as_built};
use crate::acceptance::vaulted::{PASSPHRASE, admitted};

/// The copy the documents are attached to, as the router's file names it.
const COPY: &str = "  - from: ./state.json\n    to: /etc/sensor/state.json\n";

/// The claims of the copy and of the service that serves it, each asked and
/// broken.
const CLAIMS: [&str; 3] = [
    "files:present/etc/sensor/state.json",
    "services:command/sensor",
    "services:reachable/sensor/lan/tcp/8080",
];

/// The supplier's bill of `state.json` and its statements, written beside
/// it in `project`, and attached to its copy in the router's file.
fn attached_beside(project: &Path) {
    let subject = atomos_security_documents::evidence::Digest::of(
        &std::fs::read(project.join("state.json")).expect("the copy's source"),
    )
    .to_string();
    let bill = atomos_json::json!({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {"type": "data", "name": "sensor state",
            "hashes": [{"alg": "SHA-256", "content": subject}]}},
        "components": [
            {"type": "library", "name": "left-pad", "version": "1.3.0",
             "purl": "pkg:npm/left-pad@1.3.0"},
            {"type": "library", "name": "libc6", "version": "2.41-12",
             "purl": "pkg:deb/debian/libc6@2.41-12"}
        ]
    });
    let statements = atomos_json::json!({
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://supplier.example/vex/sensor-state", "author": "Supplier",
        "timestamp": "2026-12-01T09:00:00Z", "version": 1,
        "statements": [{
            "vulnerability": {"name": "CVE-2025-1"},
            "products": [{"@id": "sensor-state", "hashes": {"sha-256": subject}}],
            "status": "under_investigation"
        }]
    });
    std::fs::write(project.join("state.cdx.json"), bill.to_string()).expect("the bill");
    std::fs::write(project.join("state.vex.json"), statements.to_string()).expect("the statements");
    let router = project.join("router.atomos.yaml");
    let written = std::fs::read_to_string(&router).expect("the router");
    let attached = written.replacen(
        COPY,
        &format!(
            "{COPY}    security_documents:\n      - ./state.cdx.json\n      - ./state.vex.json\n"
        ),
        1,
    );
    assert_ne!(attached, written, "the router copies its state");
    std::fs::write(&router, attached).expect("the router, with its documents");
}

/// The lines of the `acknowledge:` item the step's stop `said` asks of the
/// finding `id`, its reason `because`.
fn acknowledgement_item(said: &str, id: &str, because: &str) -> String {
    let at = said
        .find(&format!("- warning: {id}"))
        .unwrap_or_else(|| panic!("no acknowledgement of {id} asked:\n{said}"));
    let field = |name: &str| -> String {
        said[at..]
            .lines()
            .map(str::trim)
            .find_map(|line| line.strip_prefix(&format!("{name}: ")))
            .unwrap_or_else(|| panic!("no {name} asked:\n{said}"))
            .to_owned()
    };
    format!(
        "  - warning: {id}\n    subject: {}\n    digest: {}\n    because: {because}\n",
        field("subject"),
        field("digest")
    )
}

/// The software-advisory step, `atomos scan --machine router`, run in
/// `project` on the image's bill `bill` against the feeds `report` names
/// as `cache` keeps them: what it exits with, and what it says.
fn step(project: &Path, (report, cache): (&Path, &Path), bill: &Path) -> (Option<i32>, String) {
    let out = crate::common::atomos()
        .current_dir(project)
        .args(["scan".as_ref(), "--feeds".as_ref(), report.as_os_str()])
        .args(["--cache".as_ref(), cache.as_os_str()])
        .args(["--machine", "router"])
        .args(["--bill-of-materials".as_ref(), bill.as_os_str()])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        out.status.code(),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

#[test]
fn a_copy_s_supplier_documents_hold_its_image_until_acknowledged_and_it_boots() {
    // The router, which runs the plane, and the desk, held to no floor,
    // tested beside it, and the prober.
    let _machines = qemu::declared(
        super::the_plane()
            .and(Machines::of(1, image_at_most(), Display::OF_A_MACHINE))
            .and(prober()),
    );
    let at = workspace();
    let project = at.join("applied");
    std::fs::create_dir_all(&project).expect("a directory for the project");
    for file in [
        "atomos.project.yaml",
        "router.atomos.yaml",
        "desk.atomos.yaml",
        "sensor-nginx.conf",
        "state.json",
        "reading.json",
    ] {
        std::fs::copy(Path::new(APPLIED).join(file), project.join(file)).expect("the fixture");
    }
    attached_beside(&project);
    admitted(project.as_os_str());
    let router = project.join("router.atomos.yaml");
    // Built as an operator builds it: the record, the bill and its copy
    // held to each other as every build's are.
    built_answering(
        &at,
        &router.display().to_string(),
        (false, None),
        &[PASSPHRASE],
    );

    // The step, on the router's file: the supplier's bill holds the image.
    let scanned = read_as_built(&at);
    assert_eq!(
        scanned
            .copies()
            .iter()
            .map(|copy| (copy.place.as_str(), copy.documents.len()))
            .collect::<Vec<_>>(),
        [("/etc/sensor/state.json", 2)],
        "the copy refers to both documents"
    );
    let (report, cache) = feeds_kept(&at, &scanned);
    let bill = at.join("image.cdx.json");
    let run_the_step = || step(&project, (&report, &cache), &bill);
    let (code, said) = run_the_step();
    assert_eq!(code, Some(4), "{said}");
    assert!(
        said.contains(
            "router.atomos.yaml: warning[supplier-document-unassessed] holds the image back \
             until it is acknowledged"
        ) && said.contains("left-pad")
            && said.contains("names the Debian package libc6, passed over"),
        "{said}"
    );
    let item = acknowledgement_item(
        &said,
        "supplier-document-unassessed",
        "the sensor's state is data, tended with the sensor",
    );
    assert!(
        item.contains("subject: /etc/sensor/state.json ./state.cdx.json\n"),
        "{item}"
    );
    let written = std::fs::read_to_string(&router).expect("the router");
    let acknowledged = written.replacen("\nacknowledge:\n", &format!("\nacknowledge:\n{item}"), 1);
    assert_ne!(acknowledged, written, "the router acknowledges already");
    std::fs::write(&router, acknowledged).expect("acknowledged");
    let (code, said) = run_the_step();
    assert!(matches!(code, Some(0 | 4)), "{said}");
    assert!(
        said.contains(
            "warning[supplier-document-unassessed] acknowledged: the sensor's state is data"
        ),
        "{said}"
    );
    assert!(
        !said.contains("warning[supplier-document-unassessed] holds the image back"),
        "acknowledged, it holds nothing back:\n{said}"
    );

    // The router boots, holding its claims of the copy and its service --
    // under the keys directory its build above kept: its vault and the
    // passphrase the project's vault keeps for it are one pair, and a build
    // without the vault is refused.
    let keys = at.join("keys");
    let keys = keys.to_str().expect("a workspace's path in UTF-8");
    let (said, passed) = atomos_test_told(
        &router,
        &at,
        &[
            "--yes",
            "--keys",
            keys,
            "--leave-out",
            "disturbing",
            "--unbroken",
            FIREWALL_ANSWERS,
        ],
        &[PASSPHRASE],
    );
    assert!(passed, "the claims did not all hold:\n{said}");
    for claim in CLAIMS {
        assert_eq!(held_when_first_told(&said, claim), 1, "{claim}:\n{said}");
    }
    broken_and_mended(&said, &CLAIMS);
}
