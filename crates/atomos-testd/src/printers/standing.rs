// SPDX-License-Identifier: Apache-2.0

//! What `serve-printers` does on the machine it runs in: each printer and
//! the scan-only device put on the card ([`crate::behind::card`]) and
//! stood up at its address, each printer logged as it hears, until the
//! input ends. The card is the machine's own (the network namespace
//! behind a guest, `ip`), which the printers' QEMU acceptance runs; the
//! devices stand wherever they are placed, which a test moves to the
//! loopback -- so every line here runs on a host as well.

use std::io::BufRead;
use std::net::SocketAddr;
use std::thread::JoinHandle;

use atomos_device_simulator::PATIENCE;
use atomos_ipp_simulator::{Faults, Log, Printer};
use atomos_json::{Value, json};

use super::{PRINTERS, SCAN_ONLY, ended, news, on_card, scan_only_at, scanning, standing};
use crate::behind::card::{self, say};
use crate::behind::failed;

/// `serve-printers CARD`: the printers and the scan-only device stood up on
/// `card`, said -- each printer logged -- until `input` ends; and then
/// every device stopped and the thread that logged it waited for, so that
/// it ends as one program, whatever it did.
///
/// # Errors
///
/// A card that could not be changed, a device that could not be stood up,
/// or input that is not blank.
pub(crate) fn serve(card: &str, input: impl BufRead) -> Result<(), String> {
    card::addressed(card, &on_card()).and_then(|()| stand(card, input, |at| at))
}

/// [`serve`]'s devices for the card `on`, each stood up at the address
/// `placed` makes of its own -- on a machine its own, the one seam a test
/// moves to the loopback -- and said until `input` ends.
///
/// # Errors
///
/// A device that could not be stood up, or input that is not blank.
fn stand(
    on: &str,
    input: impl BufRead,
    placed: impl Fn(SocketAddr) -> SocketAddr,
) -> Result<(), String> {
    let mut stood: Vec<Printer> = Vec::new();
    let mut logs = Vec::new();
    for printer in PRINTERS {
        let standing_up = Printer::start_at(
            placed(printer.at()),
            printer.device(),
            Faults::default(),
            Some(&printer.host()),
        )
        .map_err(failed(format!("printer {}", printer.name)))?;
        say(&standing(
            printer.name,
            &standing_up.uri(),
            standing_up.fingerprint(),
        ));
        logs.push(logged(printer.name, standing_up.log(), say));
        stood.push(standing_up);
    }
    // The scan-only device: eSCL over TLS, and nothing at IPP's port.
    let scanner = atomos_escl_simulator::Scanner::start_tls_at(
        placed(scan_only_at()),
        atomos_escl_simulator::Device::lide_400(),
        atomos_escl_simulator::Faults::default(),
        &format!("{SCAN_ONLY}.local"),
    )
    .map_err(failed(format!("scanner {SCAN_ONLY}")))?;
    say(&scanning(SCAN_ONLY, &scanner.base(), scanner.fingerprint()));
    say(&json!({ "printers": "listening", "card": on }));
    let done = ended(input);
    // Each printer's log ends with its printer gone; a thread that
    // panicked has said so.
    drop(stood);
    drop(scanner);
    for log in logs {
        let _ = log.join();
    }
    done?;
    say(&json!({ "ended": "the input ended" }));
    Ok(())
}

/// Every request the printer `name` hears, and each job it takes, read
/// from its `log` and handed to `said` as it hears it -- on a machine
/// [`say`], a test's its own -- on a thread of its own for as long as the
/// printer stands: the thread waits for the printer's word, each wait
/// bounded by [`PATIENCE`], and ends when the printer is gone. A wait that
/// ends unanswered is a printer nobody asked meanwhile, which a standing
/// printer may well be: the thread waits again.
fn logged(name: &'static str, log: Log, said: impl Fn(&Value) + Send + 'static) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let (mut heard, mut taken) = (0, 0);
        loop {
            match log.after(heard, PATIENCE) {
                Ok(Some(new)) => {
                    heard += new.len();
                    let jobs = log.jobs();
                    for line in news(name, &new, jobs.get(taken..).unwrap_or_default()) {
                        said(&line);
                    }
                    taken = jobs.len();
                }
                Ok(None) => break,
                Err(_quiet) => {}
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::net::{Ipv4Addr, SocketAddr, TcpStream};
    use std::sync::mpsc;

    use atomos_device_simulator::PATIENCE;
    use atomos_ipp_simulator::{Faults, Printer};
    use atomos_json::json;

    use super::{logged, serve, stand};
    use crate::printers::PRINTERS;

    /// Where a test stands a device: the loopback, at a port of the
    /// kernel's choosing.
    fn loopback(_: SocketAddr) -> SocketAddr {
        SocketAddr::from((Ipv4Addr::LOCALHOST, 0))
    }

    // Requirement: `serve-printers` stands each printer and the scan-only
    // device and ends with its input, every device stopped -- on a blank
    // input; one that is not blank ends it failed, all stopped as well;
    // and a card the machine cannot change ends it before any stands.
    // Technique: partition -- blank input, an order, a card no machine
    // has. Oracle: the input's reading (`ended`) and `ip`'s refusal.
    #[test]
    fn every_device_stands_until_the_input_ends_and_a_card_not_changed_stands_none() {
        assert_eq!(stand("behind", &b"\n"[..], loopback), Ok(()));
        let why = stand("behind", &b"stop\n"[..], loopback).expect_err("no order");
        assert!(why.starts_with("\"stop\" is no order"), "{why}");
        let why = serve("atomos-nocard", &b""[..]).expect_err("a card no machine has");
        assert!(
            why.starts_with(&format!(
                "ip address add {} dev atomos-nocard",
                PRINTERS[0].on_card()
            )),
            "{why}"
        );
    }

    // Requirement: what a standing printer hears is said as it hears it,
    // and the thread that says it ends once the printer is gone.
    // Technique: use case -- one request heard. Oracle: the printer's own
    // record of its requests, each said as `serve-printers`' reader takes
    // it, and the thread's end.
    #[test]
    fn what_a_printer_hears_is_said_until_it_is_gone() {
        let printer = Printer::start_at(
            loopback(PRINTERS[0].at()),
            PRINTERS[0].device(),
            Faults::default(),
            None,
        )
        .expect("a printer");
        let (saying, lines) = mpsc::channel();
        let logging = logged(PRINTERS[0].name, printer.log(), move |line| {
            let _ = saying.send(line.clone());
        });
        let address = printer
            .uri()
            .trim_start_matches("ipp://")
            .split('/')
            .next()
            .expect("its host and port")
            .to_owned();
        let mut asking = TcpStream::connect(&address).expect("connected");
        asking
            .write_all(b"POST /ipp/print HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")
            .expect("a request");
        let heard = printer
            .log()
            .after(0, PATIENCE)
            .expect("a request heard in time")
            .expect("a request heard");
        assert_eq!(heard.len(), 1, "{heard:?}");
        drop(asking);
        drop(printer);
        assert!(logging.join().is_ok());
        // What was heard before the printer went is said before its
        // thread ends.
        assert_eq!(
            lines.try_iter().collect::<Vec<_>>(),
            vec![json!({ "printer": PRINTERS[0].name, "heard": heard[0] })]
        );
    }
}
