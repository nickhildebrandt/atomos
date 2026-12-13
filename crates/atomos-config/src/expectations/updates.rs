// SPDX-License-Identifier: Apache-2.0

//! The claims of a machine on a disk about the slot it runs from and the
//! version in it (decision 0061): what an update needs of the running
//! machine, and whether the version it booted is the one that stays.
//!
//! - `updates:slot`: the version the machine says it runs, `IMAGE_VERSION`
//!   in `/etc/os-release`, is the name of the slot's partition the command
//!   line reads the system from, and systemd is told that partition is the
//!   disk the root was laid over (`/run/systemd/volatile-root`) -- the two
//!   an update reads to leave the running slot alone and find the other.
//! - `updates:blessed`: the version booted is marked good. A version an
//!   update wrote starts with its boots counted in its UKI's name;
//!   `systemd-bless-boot` takes the count off once the boot completed with
//!   no unit failed, and the claim waits for that, up to two minutes. One
//!   installed, which nothing counted, is good as it is.
//!
//! Nothing of a machine booted over the network, which has no slot.

use super::delivery::THE_COMMAND_LINE;
use super::{Breaker, Check, Expectation, Level, Origin};
use crate::schema::{Config, Target};

/// The claims, for a machine on a disk.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    if config.target_or_default() == Target::NetworkBoot {
        return Vec::new();
    }
    let origin = config.target.as_ref().map_or_else(
        || Origin::defaulted("target"),
        |target| Origin::declared("target", target.defined.line()),
    );
    vec![
        Expectation {
            breaker: Breaker::Commands {
                breaks: "mv /run/systemd/volatile-root /run/atomos-broken-volatile-root".to_owned(),
                mends: "mv /run/atomos-broken-volatile-root /run/systemd/volatile-root".to_owned(),
            },
            id: "updates:slot".to_owned(),
            level: Level::Two,
            origin: origin.clone(),
            check: bash(
                ". /etc/os-release && [ -n \"$IMAGE_VERSION\" ] && \
                 slot=$(basename \"$(readlink -f /dev/disk/by-partuuid/$data)\") && \
                 grep -qx \"PARTNAME=atomos_$IMAGE_VERSION\" /sys/class/block/$slot/uevent && \
                 [ \"$(readlink /run/systemd/volatile-root)\" = \
                 \"/dev/block/$(cat /sys/class/block/$slot/dev)\" ]",
            ),
        },
        Expectation {
            breaker: Breaker::Commands {
                breaks: ". /etc/os-release && mv /efi/EFI/Linux/atomos_$IMAGE_VERSION.efi \
                         /efi/EFI/Linux/atomos_$IMAGE_VERSION+0-3.efi"
                    .to_owned(),
                mends: ". /etc/os-release && mv /efi/EFI/Linux/atomos_$IMAGE_VERSION+0-3.efi \
                        /efi/EFI/Linux/atomos_$IMAGE_VERSION.efi"
                    .to_owned(),
            },
            id: "updates:blessed".to_owned(),
            level: Level::Three,
            origin,
            check: bash(
                ". /etc/os-release && [ -n \"$IMAGE_VERSION\" ] && \
                 for try in $(seq 120); do \
                 state=$(/usr/lib/systemd/systemd-bless-boot status); \
                 [ \"$state\" = indeterminate ] || break; sleep 1; done; \
                 { [ \"$state\" = good ] || [ \"$state\" = clean ]; } && \
                 [ -f \"/efi/EFI/Linux/atomos_$IMAGE_VERSION.efi\" ]",
            ),
        },
    ]
}

/// `script` run by `bash` after the words of the command line are read
/// ([`THE_COMMAND_LINE`]).
fn bash(script: &str) -> Check {
    Check::CommandSucceeds {
        argv: vec![
            "bash".to_owned(),
            "-c".to_owned(),
            format!("{THE_COMMAND_LINE}{script}"),
        ],
    }
}
