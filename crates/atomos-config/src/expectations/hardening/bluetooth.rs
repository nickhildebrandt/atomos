// SPDX-License-Identifier: Apache-2.0

//! No Bluetooth on the running machine (decision 0406): the claims that the
//! kernel gives no Bluetooth socket and drives no controller, whatever
//! adapter the machine has.

use super::{Breaker, Check, Expectation, Level, Origin, Why};

/// Bluetooth's address family, `AF_BLUETOOTH`, 31 in Linux's
/// `include/linux/socket.h`: the family atomos 1.0 has none of (decision
/// 0406), which the kernel answers `EAFNOSUPPORT` for while no module has
/// registered it. A number of the kernel's, held to it where the kernel
/// is asked (`atomos-testkit`'s Bluetooth guest), not a link to the
/// system call crate the configuration does not depend on.
pub const BLUETOOTH_FAMILY: u16 = 31;

/// Where the kernel lists the Bluetooth controllers it drives: the class
/// the Bluetooth stack registers as it loads, each controller a device of
/// it once its driver has bound -- not there at all while the stack is not
/// loaded.
pub const BLUETOOTH_CONTROLLERS: &str = "/sys/class/bluetooth";

/// Why neither Bluetooth claim has a breaker of its own on a running
/// machine, and where each is shown able to fail.
const BLUETOOTH_SHOWN_ELSEWHERE: &str = "no module that would make it untrue is in the image, the \
     kernel refuses each by its name, and only a signed one loads: it is shown able to fail by \
     the testkit's guest booted without the blocklist's word, where Debian's bluetooth module \
     loads, the family opens and the kernel's virtual controller is driven";

/// No Bluetooth on the running machine (decision 0406): the kernel gives no
/// Bluetooth socket, whoever asks it, and drives no controller, whatever
/// adapter the machine has -- the stack, every controller's driver and
/// every module built on them neither shipped nor loadable (the
/// blocklist's Bluetooth category). On a machine with an adapter, its
/// device is there and no driver is bound to it; on one without, the same
/// holds of nothing.
///
/// Neither can be broken on a running machine ([`BLUETOOTH_SHOWN_ELSEWHERE`]);
/// `atomos-testkit`'s guest shows both turned round.
pub(super) fn no_bluetooth() -> Vec<Expectation> {
    vec![
        Expectation {
            breaker: Breaker::Unbreakable(Why::Elsewhere, BLUETOOTH_SHOWN_ELSEWHERE),
            id: "hardening:bluetooth/no_socket".to_owned(),
            level: Level::Two,
            origin: Origin::defaulted("hardening"),
            check: Check::AddressFamilyUnsupported {
                family: BLUETOOTH_FAMILY,
            },
        },
        Expectation {
            breaker: Breaker::Unbreakable(Why::Elsewhere, BLUETOOTH_SHOWN_ELSEWHERE),
            id: "hardening:bluetooth/no_controller".to_owned(),
            level: Level::Two,
            origin: Origin::defaulted("hardening"),
            check: Check::PathAbsent {
                path: BLUETOOTH_CONTROLLERS.to_owned(),
            },
        },
    ]
}
