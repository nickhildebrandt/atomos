// SPDX-License-Identifier: Apache-2.0

//! The print service's devices, claimed on the machine that provides it
//! (roadmap M12.103; decision 0249): the file the build renders of the
//! configuration's devices, as the service reads it, each device's key
//! where one is confirmed, and the unit's reach over IP -- exactly its
//! devices, and the machine's own resolver where a device is written by
//! its name -- from the one derivation the firewall's set is written from
//! ([`crate::printing::reach`]).

use super::{Breaker, Check, Expectation, Level, Origin, quoted};
use crate::printing::{PRINTD_ACCOUNT, PRINTERS, reach, rendered};
use crate::schema::Config;

/// Where the print service's unit lies in the image, as the unit module
/// writes every unit of atomos's own.
const UNIT_FILE: &str = "/etc/systemd/system/atomos-printd.service";

/// The claims of `config`'s print service: the devices' file, each
/// confirmed key, the unit's reach and the wall -- none where the machine
/// provides no print service.
#[must_use]
pub fn print_service_claims(config: &Config) -> Vec<Expectation> {
    let Some(first) = config.hardcopy_devices.first() else {
        return Vec::new();
    };
    let mut out = vec![Expectation {
        id: "printing:devices".to_owned(),
        level: Level::One,
        origin: Origin::placed("hardcopy_devices.name", &first.name),
        check: Check::FileEquals {
            path: PRINTERS.to_owned(),
            content: rendered(config).trim().to_owned(),
        },
        breaker: Breaker::OfItsKind,
    }];
    for device in &config.hardcopy_devices {
        let Some(fingerprint) = &device.fingerprint else {
            continue;
        };
        out.push(Expectation {
            id: format!("printing:key/{}", device.name.value),
            level: Level::One,
            origin: Origin::placed("hardcopy_devices.fingerprint", fingerprint),
            check: Check::FileContains {
                path: PRINTERS.to_owned(),
                needle: format!(" {}\n", fingerprint.value),
            },
            breaker: Breaker::OfItsKind,
        });
    }
    let reach = reach(config);
    let allowed: Vec<String> = reach
        .devices
        .iter()
        .chain(&reach.resolvers)
        .map(|(address, length)| format!("{address}/{length}"))
        .collect();
    if !allowed.is_empty() {
        let origin = match (&first.address, &first.hostname) {
            (Some(address), _) => Origin::placed("hardcopy_devices.address", address),
            (None, Some(hostname)) => Origin::placed("hardcopy_devices.hostname", hostname),
            (None, None) => Origin::placed("hardcopy_devices.name", &first.name),
        };
        out.push(Expectation {
            id: "printing:reach".to_owned(),
            level: Level::One,
            origin,
            check: Check::FileContains {
                path: UNIT_FILE.to_owned(),
                needle: format!("\nIPAddressAllow={}\n", allowed.join(" ")),
            },
            breaker: Breaker::OfItsKind,
        });
    }
    out.push(walled(Origin::placed("hardcopy_devices.name", &first.name)));
    out
}

/// The counter of what the service's account sent past its devices, in
/// atomos's table (`atomos_modules::firewall`'s `printing.refused`).
const REFUSED: &str = "printing.refused";

/// The address the claim of the wall sends to as the service's account:
/// one of the loopback's, which no device is and no reach holds, on IPP's
/// port -- a packet the machine sends itself, so that no route nor any
/// other machine decides it.
const NOWHERE: &str = "127.0.0.2";

/// The claim of the second wall, `printing:walled`: a connection the
/// service's own account opens to an address that is no device of its
/// ([`NOWHERE`]) is refused, and the firewall's counter of what its
/// account sent elsewhere grows -- the wall behind the unit's own, by the
/// account. Broken by the wall's rule taken out, as the resolver's wall is.
fn walled(origin: Origin) -> Expectation {
    let wall = format!("counter name \"{REFUSED}\" drop");
    Expectation {
        breaker: super::firewall::without_rules("output", &wall),
        id: "printing:walled".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: [
                "timeout",
                "--kill-after=10",
                "60",
                "sh",
                "-c",
                &format!(
                    "counted() {{ nft list counter inet atomos {REFUSED} | sed -n \
                     's/.*packets \\([0-9]*\\).*/\\1/p'; }}; nft list chain inet atomos output \
                     | grep -qF -- {} || {{ echo 'the wall of the print service is not in the \
                     output chain' >&2; exit 1; }}; before=$(counted) && [ -n \"$before\" ] && if \
                     runuser -u {PRINTD_ACCOUNT} -- timeout 10 bash -c 'exec 3<>/dev/tcp/{NOWHERE}/631' \
                     2>/dev/null; then echo 'the service reached {NOWHERE}' >&2; exit 1; fi; \
                     after=$(counted) && printf 'counted at the wall: %s before, %s after\\n' \
                     \"$before\" \"$after\" >&2 && [ \"$after\" -gt \"$before\" ]",
                    quoted(&wall)
                ),
            ]
            .map(str::to_owned)
            .into(),
        },
    }
}
