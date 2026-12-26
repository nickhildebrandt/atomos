// SPDX-License-Identifier: Apache-2.0

//! The record's places: where each form of a claim's origin points -- its
//! file, field, line and column -- what a machine tested as an image
//! names, and a moment as a run's clock says it.

use std::path::Path;

use super::super::{Place, Subject, milliseconds};
use super::subject;

#[test]
fn every_form_of_an_origin_is_a_place_with_its_file() {
    let subject = subject(Path::new("/run/x"));
    let place = |file: Option<&str>, field: &str, line, column| Place {
        file: file.map(str::to_owned),
        field: field.to_owned(),
        line,
        column,
    };
    let machine = Some("/srv/gw config.yaml");
    let project = Some("/srv/atomos.project.yaml");
    for (origin, expected) in [
        // The project's own tests: line and column.
        (
            "tests.portal:20:7",
            place(machine, "tests.portal", Some(20), Some(7)),
        ),
        // A derived claim's field: its line.
        ("hostname:4", place(machine, "hostname", Some(4), None)),
        // A default nobody wrote.
        ("vault.unlock:-", place(machine, "vault.unlock", None, None)),
        // What a machine takes from its project's file.
        (
            "atomos.project.yaml: time.servers:3:5",
            place(project, "time.servers", Some(3), Some(5)),
        ),
        (
            "atomos.project.yaml: networks.lan:9",
            place(project, "networks.lan", Some(9), None),
        ),
        // A field with colons of its own, and what has no line.
        (
            "networks.lan.hosts.a:b:12",
            place(machine, "networks.lan.hosts.a:b", Some(12), None),
        ),
        ("odd:x", place(machine, "odd:x", None, None)),
        ("-", place(machine, "-", None, None)),
        ("a::", place(machine, "a::", None, None)),
    ] {
        assert_eq!(subject.place(origin), expected, "{origin}");
    }
    // A machine tested as an image has no file of its own to name.
    let image = Subject::new("gw", (Path::new("gw.qcow2"), None, None), Path::new("run"));
    assert_eq!(image.place("hostname:4").file, None);
    assert_eq!(image.rerun, "atomos test 'gw.qcow2'");
    assert!(image.run.is_absolute(), "{}", image.run.display());
    // Moments before the epoch, which no clock of a run's says.
    assert_eq!(
        milliseconds(std::time::UNIX_EPOCH - std::time::Duration::from_secs(1)),
        0
    );
    assert_eq!(
        milliseconds(std::time::UNIX_EPOCH + std::time::Duration::from_millis(1500)),
        1500
    );
}
