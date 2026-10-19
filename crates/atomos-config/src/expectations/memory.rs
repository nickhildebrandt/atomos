// SPDX-License-Identifier: Apache-2.0

//! The claims about what every image does with its memory: half of it is
//! compressed swap, zRAM with zstd, which the running kernel is asked about
//! -- not the file that asks for it (round 14, the system's defaults).

use super::{Breaker, Check, Expectation, Level, Origin};

/// The device the generator makes.
const DEVICE: &str = "/dev/zram0";

/// What every image claims about its memory.
pub(super) fn derive() -> Vec<Expectation> {
    vec![
        Expectation {
            // systemd's own unit for it, stopped and started: what swaps to
            // the device is the unit's to say.
            breaker: Breaker::Commands {
                breaks: "systemctl stop dev-zram0.swap".to_owned(),
                mends: "systemctl start dev-zram0.swap".to_owned(),
            },
            id: "memory:zram/swap".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("memory"),
            // The device whole, as the kernel lists what it swaps to.
            check: Check::CommandSucceeds {
                argv: shell(&format!(
                    "swapon --noheadings --raw --show=NAME | grep -qx {DEVICE}"
                )),
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(MADE_AT_BOOT),
            id: "memory:zram/zstd".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("memory"),
            // The kernel brackets the algorithm the device was made with.
            check: Check::FileContains {
                path: "/sys/block/zram0/comp_algorithm".to_owned(),
                needle: "[zstd]".to_owned(),
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(MADE_AT_BOOT),
            id: "memory:zram/half".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("memory"),
            // Half of what the kernel says the machine has, within a percent
            // either way: the generator counts in mebibytes.
            check: Check::CommandSucceeds {
                argv: shell(
                    "size=$(cat /sys/block/zram0/disksize) && total=$(awk '/^MemTotal:/ { print \
                     $2 * 1024 }' /proc/meminfo) && share=$((size * 100 / total)) && [ \"$share\" \
                     -ge 49 ] && [ \"$share\" -le 51 ]",
                ),
            },
        },
    ]
}

/// Why what the device was made with is not broken.
const MADE_AT_BOOT: &str = "what the device was made with at boot, which only making it again \
                            changes: neither the generator's own service nor the kernel's \
                            reset made it again on a running machine, and all that was \
                            swapped to it would have to come back first";

fn shell(script: &str) -> Vec<String> {
    vec!["sh".to_owned(), "-c".to_owned(), script.to_owned()]
}
