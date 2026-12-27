// SPDX-License-Identifier: Apache-2.0

//! What reading an image's bill costs (measurement 0238): the one reader of
//! CycloneDX, held to the budget the measurement set.

use std::time::{Duration, Instant};

use atomos_security_documents::cyclonedx;
use atomos_security_documents::evidence::Writer;

/// A bill as `atomos build` writes one, of `packages` Debian packages, each
/// with its hash, its supplier, its source package and one it is built
/// using, and `programs` programs atomos laid, each of `crates` crates.
fn bill(packages: usize, programs: usize, crates: usize) -> String {
    let hash = |byte: &str| {
        format!(
            r#"[{{"alg": "SHA-256", "content": "{}"}}]"#,
            byte.repeat(32)
        )
    };
    let mut components = Vec::with_capacity(packages + programs);
    for index in 0..packages {
        components.push(format!(
            r#"{{"type": "library", "name": "p{index}", "version": "1.{index}-1",
                "purl": "pkg:deb/debian/p{index}@1.{index}-1?arch=amd64&distro=trixie",
                "hashes": {hashes}, "supplier": {{"name": "Debian"}},
                "pedigree": {{"ancestors": [
                  {{"type": "library", "name": "s{index}", "version": "1.{index}-1",
                    "purl": "pkg:deb/debian/s{index}@1.{index}-1?arch=source&distro=trixie",
                    "properties": [{{"name": "atomos:relation", "value": "source"}}]}},
                  {{"type": "library", "name": "glibc", "version": "2.41-12",
                    "purl": "pkg:deb/debian/glibc@2.41-12?arch=source&distro=trixie",
                    "properties": [{{"name": "atomos:relation", "value": "built-using"}}]}}]}}}}"#,
            hashes = hash("ab"),
        ));
    }
    for program in 0..programs {
        let within = (0..crates)
            .map(|index| {
                format!(
                    r#"{{"type": "library", "name": "c{index}", "version": "0.{index}.1",
                        "scope": "required", "purl": "pkg:cargo/c{index}@0.{index}.1",
                        "hashes": {hashes}}}"#,
                    hashes = hash("cd"),
                )
            })
            .collect::<Vec<_>>()
            .join(",");
        components.push(format!(
            r#"{{"type": "application", "name": "atomos-p{program}",
                "properties": [{{"name": "atomos:part", "value": "initramfs"}}],
                "components": [{within}]}}"#
        ));
    }
    format!(
        r#"{{"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "metadata": {{"timestamp": "2026-12-22T10:00:00Z",
              "component": {{"type": "operating-system", "name": "gw", "bom-ref": "image"}}}},
            "components": [{}]}}"#,
        components.join(",")
    )
}

#[test]
#[ignore = "a measurement: run it with --ignored when the reader of CycloneDX changes, in a release build"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn an_image_s_bill_is_read_within_its_budget() {
    // Requirement: reading the largest bill an image makes stays within a
    // measured budget (decision 0281, R2; measurement 0238). Technique:
    // measurement, the fastest of 21 rounds on the wall clock, on a quiet
    // machine. Oracle: the budget measurement 0238 set, twice what it
    // measured.
    for (packages, programs, crates, budget) in [
        (1600, 40, 250, Duration::from_millis(30)),
        (3000, 80, 400, Duration::from_millis(80)),
    ] {
        let bill = bill(packages, programs, crates);
        let mut fastest = Duration::MAX;
        for _ in 0..21 {
            let began = Instant::now();
            let read = cyclonedx::read(bill.as_bytes())
                .and_then(|read| read.attributed(Writer::Atomos))
                .expect("a bill");
            fastest = fastest.min(began.elapsed());
            assert_eq!(read.components.len(), packages + programs * (1 + crates));
        }
        eprintln!("a bill of {} bytes: read in {fastest:?}", bill.len());
        assert!(fastest <= budget, "{fastest:?} past {budget:?}");
    }
}
