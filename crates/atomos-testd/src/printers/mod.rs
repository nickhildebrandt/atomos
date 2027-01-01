// SPDX-License-Identifier: Apache-2.0

//! The network printers a test stands behind a machine (decision 0249), as
//! `serve-printers`, and the app that prints through the machine's print
//! service to them, as `print`, and asks once after a job it printed, as
//! `job` ([`asking`]).
//!
//! `serve-printers CARD` runs in a network namespace of the test's, on the
//! far end of a virtual wire whose near end is the machine's, as
//! `serve-scanners` does ([`crate::behind`]): `CARD` is its end there, as
//! its tree reads it ([`atomos_testd::command_line::SERVE_PRINTERS`]).
//! It stands two printers at fixed addresses of the local network
//! [`NETWORK`]: `office`, at [`OFFICE`], and `impostor`, at [`IMPOSTOR`] --
//! each the IPP Everywhere printer the print service's own tests are held
//! to (`atomos-ipp-simulator`), taking PDF, over TLS at port [`PORT`] under
//! a key of its own. Which key is confirmed for which printer is the
//! test's to write; the impostor is the printer whose key it does not. And
//! beside them it stands a scan-only device, [`SCAN_ONLY`] at [`SCANNER`]:
//! the eSCL scanner the scan service's tests are held to
//! (`atomos-escl-simulator`), over TLS at HTTPS's port [`ESCL_PORT`] under
//! a key of its own, which answers no IPP -- a device of the site the
//! print service is told of and lists as no printer. No device is
//! published: the print service is told each device's address, never
//! searches for one.
//!
//! What it says is one JSON object a line on its standard output, `at`
//! beside each as [`crate::behind`] has it: each printer as it stands (its
//! name, its `ipps://<address>:<port>/ipp/print` URI and its key's
//! fingerprints as a person compares them), the scan-only device as it
//! stands (its name, its eSCL base URI and its key's fingerprints), then
//! -- once every device stands -- `"printers": "listening"`; then every request each printer
//! hears (`heard`), as it hears it, and each job it takes after the request
//! that brought it (`job`: its number, its document's length and SHA-256,
//! and every operation and job attribute it was sent, as text). It takes no
//! orders: it ends at the end of its standard input, every printer
//! stopped, and a line of its input that is not blank ends it as a
//! refusal.

use std::io::BufRead;
use std::net::{Ipv4Addr, SocketAddr};

use atomos_cryptography::tls::Fingerprint;
use atomos_ipp_simulator::{Device, Job};
use atomos_json::{Map, Value, json};

pub(crate) use self::standing::serve;

pub(crate) mod asking;
mod standing;

/// The port of a printer's IPP, as RFC 8011 and IPP Everywhere give it:
/// atomos-config's `schema::hardcopy::IPP_PORT`, which this program does not
/// link (a dev-dependency alone), held equal by its tests.
pub(crate) const PORT: u16 = 631;

/// The printers' network: a private one (RFC 1918).
pub(crate) const NETWORK: (Ipv4Addr, u8) = (Ipv4Addr::new(10, 231, 0, 0), 24);

/// The office printer's address.
pub(crate) const OFFICE: Ipv4Addr = Ipv4Addr::new(10, 231, 0, 20);

/// The impostor's address.
pub(crate) const IMPOSTOR: Ipv4Addr = Ipv4Addr::new(10, 231, 0, 21);

/// The scan-only device's address.
pub(crate) const SCANNER: Ipv4Addr = Ipv4Addr::new(10, 231, 0, 22);

/// The scan-only device's name, as the test's directory names it: the
/// name of its host, and of its certificate, under `.local`.
pub(crate) const SCAN_ONLY: &str = "scanner";

/// The port the scan-only device answers eSCL on, over TLS: HTTPS's, as
/// Mopria's eSCL has a scanner answer, and no printer's.
pub(crate) const ESCL_PORT: u16 = 443;

/// A printer `serve-printers` stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Stood {
    /// Its name, as the test's directory names it.
    pub(crate) name: &'static str,
    /// Its address.
    pub(crate) address: Ipv4Addr,
    /// The UUID it answers as.
    pub(crate) uuid: &'static str,
}

/// The printers `serve-printers` stands, in the order it says them.
pub(crate) const PRINTERS: [Stood; 2] = [
    Stood {
        name: "office",
        address: OFFICE,
        uuid: atomos_ipp_simulator::UUID,
    },
    Stood {
        name: "impostor",
        address: IMPOSTOR,
        uuid: "00000000-0000-4000-8000-000000000021",
    },
];

impl Stood {
    /// Its address as `ip` takes it: `<address>/<prefix>`.
    pub(crate) fn on_card(self) -> String {
        format!("{}/{}", self.address, NETWORK.1)
    }

    /// Where it listens: its address, at [`PORT`].
    pub(crate) fn at(self) -> SocketAddr {
        SocketAddr::from((self.address, PORT))
    }

    /// The name its certificate is made for: its host's.
    pub(crate) fn host(self) -> String {
        format!("{}.local", self.name)
    }

    /// The printer it is: an office's, taking PDF, answering as its UUID.
    pub(crate) fn device(self) -> Device {
        Device::office().with_uuid(self.uuid)
    }
}

/// Where the scan-only device listens: its address, at [`ESCL_PORT`].
pub(crate) fn scan_only_at() -> SocketAddr {
    SocketAddr::from((SCANNER, ESCL_PORT))
}

/// The addresses `serve-printers` puts on its card, as `ip` takes them:
/// each printer's, then the scan-only device's.
pub(crate) fn on_card() -> Vec<String> {
    PRINTERS
        .iter()
        .map(|printer| printer.on_card())
        .chain([format!("{SCANNER}/{}", NETWORK.1)])
        .collect()
}

/// What is said of the scan-only device `name` once it stands at the eSCL
/// base `uri` under the key `fingerprint`: its name, its URI, and its key
/// as a person compares it.
pub(crate) fn scanning(name: &str, uri: &str, fingerprint: Option<Fingerprint>) -> Value {
    json!({
        "scanner": name,
        "uri": uri,
        "fingerprint": fingerprint.map(|key| key.to_string()),
        "keySha256": fingerprint.map(|key| key.hex()),
    })
}

/// What is said of the printer `name` once it stands at `uri` under the
/// key `fingerprint`: its name, its URI, and its key as a person compares
/// it.
pub(crate) fn standing(name: &str, uri: &str, fingerprint: Option<Fingerprint>) -> Value {
    json!({
        "printer": name,
        "uri": uri,
        "fingerprint": fingerprint.map(|key| key.to_string()),
        "keySha256": fingerprint.map(|key| key.hex()),
    })
}

/// What is said of the printer `name` once it heard `requests`, and took
/// `jobs` with them: each request as it heard it, then each job.
pub(crate) fn news(name: &str, requests: &[String], jobs: &[Job]) -> Vec<Value> {
    requests
        .iter()
        .map(|request| json!({ "printer": name, "heard": request }))
        .chain(jobs.iter().map(|job| taken(name, job)))
        .collect()
}

/// What is said of `job`, which the printer `name` took: its number, its
/// state as IPP numbers it, its document's length and SHA-256, and every
/// attribute it was sent, each by its name with its values as text.
pub(crate) fn taken(name: &str, job: &Job) -> Value {
    let attributes = |sent: &[(String, Vec<String>)]| -> Map<String, Value> {
        sent.iter()
            .map(|(name, values)| (name.clone(), json!(values)))
            .collect()
    };
    json!({
        "printer": name,
        "job": job.id,
        "state": job.state,
        "document": {
            "bytes": job.document.len(),
            "sha256": atomos_hexadecimal::encode(atomos_cryptography::digest::content(&job.document)),
        },
        "operation": attributes(&job.operation),
        "attributes": attributes(&job.attributes),
    })
}

/// `input` read to its end, as `serve-printers` takes it: a line of blanks
/// passed over.
///
/// # Errors
///
/// Where it could not be read, or a line is not blank: `serve-printers`
/// takes no orders.
pub(crate) fn ended(input: impl BufRead) -> Result<(), String> {
    for line in input.lines() {
        let line = line.map_err(crate::behind::failed("the input"))?;
        if !line.trim().is_empty() {
            return Err(format!(
                "{line:?} is no order: serve-printers takes none, and ends with its input"
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io::{BufReader, Read};
    use std::net::Ipv4Addr;

    use atomos_ipp_simulator::Job;
    use atomos_json::json;

    use super::{
        ESCL_PORT, IMPOSTOR, NETWORK, OFFICE, PORT, PRINTERS, SCAN_ONLY, SCANNER, ended, news,
        on_card, scan_only_at, scanning, standing, taken,
    };

    // Requirement: `serve-printers` stands `office` and `impostor` at fixed
    // addresses of a private network, each at IPP's port and on the card
    // with the network's prefix, each a printer taking PDF that answers as
    // a UUID of its own, under a certificate for its host. Technique:
    // partition -- each printer. Oracle: specification -- the module's
    // addresses, RFC 1918 and RFC 8011's port 631.
    #[test]
    fn office_and_the_impostor_stand_at_fixed_private_addresses_taking_pdf() {
        let [office, impostor] = PRINTERS;
        assert_eq!((office.name, impostor.name), ("office", "impostor"));
        assert_eq!(office.address, Ipv4Addr::new(10, 231, 0, 20));
        assert_eq!(office.address, OFFICE);
        assert_eq!(impostor.address, IMPOSTOR);
        assert_eq!(office.on_card(), "10.231.0.20/24");
        assert_eq!(impostor.on_card(), "10.231.0.21/24");
        assert_eq!(office.at().to_string(), "10.231.0.20:631");
        assert_eq!(impostor.at().to_string(), "10.231.0.21:631");
        // IPP's port is the build's one (`hardcopy::IPP_PORT`): the program
        // links no atomos-config, its tests alone read it.
        assert_eq!(super::PORT, atomos_config::schema::hardcopy::IPP_PORT);
        assert_eq!(office.host(), "office.local");
        assert!(office.address.is_private() && impostor.address.is_private());
        assert_eq!(office.device().uuid(), atomos_ipp_simulator::UUID);
        assert_eq!(
            impostor.device().uuid(),
            "00000000-0000-4000-8000-000000000021"
        );
        assert_ne!(office.device(), impostor.device());
    }

    // Requirement: beside its printers, `serve-printers` stands a
    // scan-only device at a fixed address of the same private network --
    // one no printer stands at, on the card with the network's prefix --
    // answering eSCL at HTTPS's port alone, never IPP's, under a
    // certificate for its host; its card holds every printer's address and
    // then the scanner's. Technique: partition -- the scanner beside each
    // printer. Oracle: specification -- RFC 1918, RFC 8011's port 631 and
    // Mopria eSCL's HTTPS (443).
    #[test]
    fn a_scan_only_device_stands_beside_the_printers_answering_escl_alone() {
        assert_eq!(SCANNER, Ipv4Addr::new(10, 231, 0, 22));
        assert!(SCANNER.is_private());
        assert_eq!(
            u32::from(SCANNER) >> (32 - NETWORK.1),
            u32::from(NETWORK.0) >> (32 - NETWORK.1)
        );
        assert!(PRINTERS.iter().all(|printer| printer.address != SCANNER));
        assert_eq!((ESCL_PORT, SCAN_ONLY), (443, "scanner"));
        assert_ne!(ESCL_PORT, PORT);
        assert_eq!(scan_only_at().to_string(), "10.231.0.22:443");
        assert_eq!(
            on_card(),
            ["10.231.0.20/24", "10.231.0.21/24", "10.231.0.22/24"]
        );
        let key = atomos_cryptography::tls::Fingerprint::of(b"a scanner's key");
        let uri = "https://10.231.0.22:443/eSCL";
        assert_eq!(
            scanning(SCAN_ONLY, uri, Some(key)),
            json!({
                "scanner": "scanner",
                "uri": uri,
                "fingerprint": key.to_string(),
                "keySha256": key.hex(),
            })
        );
        assert_eq!(scanning(SCAN_ONLY, uri, None)["fingerprint"], json!(null));
    }

    // Requirement: each printer standing is said with its name, its URI
    // and its key -- in the forms a person compares -- so that the test
    // writes its directory from them. Technique: partition -- a printer with
    // a key and one without. Oracle: specification -- the forms
    // atomos-cryptography writes a key in.
    #[test]
    fn a_printer_standing_is_said_with_its_uri_and_its_key() {
        let key = atomos_cryptography::tls::Fingerprint::of(b"a key");
        let uri = "ipps://10.231.0.20:631/ipp/print";
        assert_eq!(
            standing("office", uri, Some(key)),
            json!({
                "printer": "office",
                "uri": uri,
                "fingerprint": key.to_string(),
                "keySha256": key.hex(),
            })
        );
        let plain = standing("office", uri, None);
        assert_eq!(plain["fingerprint"], json!(null));
        assert_eq!(plain["keySha256"], json!(null));
    }

    /// A job as the printer took it, its document `document`.
    fn job(document: &[u8]) -> Job {
        Job {
            id: 1,
            operation: vec![
                (
                    "document-format".to_owned(),
                    vec!["application/pdf".to_owned()],
                ),
                ("job-name".to_owned(), vec!["a page".to_owned()]),
            ],
            attributes: vec![("copies".to_owned(), vec!["1".to_owned()])],
            document: document.to_vec(),
            state: 9,
            taken: 3,
            processing: Some(3),
            ended: Some(3),
            interrupted: false,
            at_device: false,
            forgotten: false,
        }
    }

    // Requirement: what a printer hears is said as it hears it -- each
    // request, then each job it took with them, with its document's
    // length and SHA-256 and every attribute it was sent -- so that the
    // test holds the document printed to the one it sent, and a printer
    // that heard nothing to having heard nothing. Technique: partition --
    // requests with a job, requests alone, nothing. Oracle: specification
    // -- FIPS 180-4's digest of "abc".
    #[test]
    fn each_request_heard_and_each_job_taken_is_said_with_its_document_s_digest() {
        let heard = vec!["POST /ipp/print".to_owned(), "POST /ipp/print".to_owned()];
        let said = news("office", &heard, &[job(b"abc")]);
        assert_eq!(
            said,
            vec![
                json!({ "printer": "office", "heard": "POST /ipp/print" }),
                json!({ "printer": "office", "heard": "POST /ipp/print" }),
                json!({
                    "printer": "office",
                    "job": 1,
                    "state": 9,
                    "document": {
                        "bytes": 3,
                        "sha256": "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                    },
                    "operation": {
                        "document-format": ["application/pdf"],
                        "job-name": ["a page"],
                    },
                    "attributes": { "copies": ["1"] },
                }),
            ]
        );
        assert_eq!(news("impostor", &heard[..1], &[]).len(), 1);
        assert_eq!(news("impostor", &[], &[]), Vec::<atomos_json::Value>::new());
        assert_eq!(taken("office", &job(b""))["document"]["bytes"], json!(0));
    }

    // Requirement: `serve-printers` ends at the end of its input, and
    // takes no orders: a line of blanks is passed over, any other ends it
    // as a refusal that says so, and input that cannot be read is said.
    // Technique: partition -- nothing; blank lines; a word; bytes that are
    // no UTF-8. Oracle: specification, the module's grammar.
    #[test]
    fn it_ends_with_its_input_and_takes_no_orders() {
        assert_eq!(ended(&b""[..]), Ok(()));
        assert_eq!(ended(&b"\n \t\n\n"[..]), Ok(()));
        let why = ended(&b"\nlink down\n"[..]).expect_err("an order");
        assert!(why.contains("\"link down\" is no order"), "{why}");
        let why =
            ended(BufReader::new((&b"\xff\xfe\n"[..]).chain(&b""[..]))).expect_err("no UTF-8");
        assert!(why.starts_with("the input: "), "{why}");
    }
}
