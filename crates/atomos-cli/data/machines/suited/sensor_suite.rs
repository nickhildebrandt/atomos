// SPDX-License-Identifier: Apache-2.0

//! A program that stands for a suite of the sensor's people: it asks the
//! sensor's service on the router as a client of the network does, and
//! writes its outcome as a TAP 14 report -- one case that holds, and one
//! that asks a page the sensor has not, failing on purpose. It exits 1
//! where a case failed, as a suite's runner does.
//!
//! The QEMU test `suited` compiles it with the workspace's `rustc` and
//! hands it to the client as the test's file, to test the readers of a
//! test's `report` and the record's cases on a booted machine; no image
//! carries it. A person's own suite does not come this way: it comes as its
//! own finished container image, run as a workload of the test world
//! (Q-709, roadmap M3.302, not built yet).

use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::time::Duration;

/// The sensor's service, as the client names it.
const SENSOR: &str = "router.suited.example.com:8080";

/// Where the report is written, the test's `report`.
const REPORT: &str = "/var/tmp/report.tap";

/// Each case: its name and the page it asks, which is to be there.
const CASES: [(&str, &str); 2] = [
    ("the sensor answers its state", "/state.json"),
    (
        "the sensor answers a page it has not, failing on purpose",
        "/missing.json",
    ),
];

fn main() {
    let mut report = format!("TAP version 14\n1..{}\n", CASES.len());
    let mut failed = 0;
    for (number, (name, page)) in CASES.iter().enumerate() {
        match status(page) {
            Ok(200) => report.push_str(&format!("ok {} - {name}\n", number + 1)),
            outcome => {
                failed += 1;
                let said = match outcome {
                    Ok(status) => format!("{page} answered {status}"),
                    Err(error) => format!("{page} was not answered: {}", error.kind()),
                };
                report.push_str(&format!(
                    "not ok {} - {name}\n  ---\n  message: \"{said}\"\n  ...\n",
                    number + 1
                ));
            }
        }
    }
    if let Err(error) = std::fs::write(REPORT, report) {
        eprintln!("{REPORT}: {}", error.kind());
        std::process::exit(2);
    }
    std::process::exit(i32::from(failed > 0));
}

/// The status line's code the sensor answers `page` with.
fn status(page: &str) -> std::io::Result<u16> {
    let mut stream = TcpStream::connect(SENSOR)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    let host = SENSOR.split(':').next().unwrap_or(SENSOR);
    write!(
        stream,
        "GET {page} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    )?;
    let mut answer = String::new();
    stream.read_to_string(&mut answer)?;
    answer
        .split(' ')
        .nth(1)
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| std::io::Error::other("no status line"))
}
