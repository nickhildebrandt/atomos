// SPDX-License-Identifier: Apache-2.0

//! What `serve-printers` does on the machine it runs in: each printer put
//! on the card ([`crate::behind::card`]), stood up at its address and
//! logged as it hears, until the input ends -- the machine's own work,
//! which a booted machine alone has (the network namespace behind a guest,
//! `ip`), and which the printers' QEMU acceptance runs; what decides -- the
//! arguments and the input read, each printer's address and device, and
//! every line said of them -- is [`super`], covered whole by its tests.

use std::io::BufRead;
use std::thread::JoinHandle;

use atomos_device_simulator::PATIENCE;
use atomos_ipp_simulator::{Faults, Log, Printer};
use atomos_json::json;

use super::{PRINTERS, ended, news, standing, told};
use crate::behind::card::{self, say};
use crate::behind::failed;

/// `serve-printers`: the printers stood up on the card `arguments` name,
/// said and logged, until `input` ends -- and then every printer stopped
/// and the thread that logged it waited for, so that it ends as one
/// program, whatever it did.
///
/// # Errors
///
/// Other arguments, a card that could not be changed, a printer that could
/// not be stood up, or input that is not blank.
pub(crate) fn serve(arguments: &[String], input: impl BufRead) -> Result<(), String> {
    let on = told(arguments)?;
    let addresses: Vec<String> = PRINTERS.iter().map(|printer| printer.on_card()).collect();
    card::addressed(on, &addresses)?;
    let mut stood: Vec<Printer> = Vec::new();
    let mut logs = Vec::new();
    for printer in PRINTERS {
        let standing_up = Printer::start_at(
            printer.at(),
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
        logs.push(logged(printer.name, standing_up.log()));
        stood.push(standing_up);
    }
    say(&json!({ "printers": "listening", "card": on }));
    let done = ended(input);
    // Each printer's log ends with its printer gone; a thread that
    // panicked has said so.
    drop(stood);
    for log in logs {
        let _ = log.join();
    }
    done?;
    say(&json!({ "ended": "the input ended" }));
    Ok(())
}

/// Every request the printer `name` hears, and each job it takes, read
/// from its `log` and said as it hears it, on a thread of its own for as
/// long as the printer stands: the thread waits for the printer's word,
/// each wait bounded by [`PATIENCE`], and ends when the printer is gone. A
/// wait that ends unanswered is a printer nobody asked meanwhile, which a
/// standing printer may well be: the thread waits again.
fn logged(name: &'static str, log: Log) -> JoinHandle<()> {
    std::thread::spawn(move || {
        let (mut heard, mut taken) = (0, 0);
        loop {
            match log.after(heard, PATIENCE) {
                Ok(Some(new)) => {
                    heard += new.len();
                    let jobs = log.jobs();
                    for line in news(name, &new, jobs.get(taken..).unwrap_or_default()) {
                        say(&line);
                    }
                    taken = jobs.len();
                }
                Ok(None) => break,
                Err(_quiet) => {}
            }
        }
    })
}
