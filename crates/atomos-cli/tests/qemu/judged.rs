// SPDX-License-Identifier: Apache-2.0

//! The hardware's rules on a real guest (D-20261224-0220, decision 0099 as
//! amended 2026-12-24): a virtual machine started from its disk judges
//! itself one, and holds no finding only its host can have. A fixture's
//! root cannot show it -- nothing there is the processor's own hypervisor
//! bit or the kernel's own lines of the processor's flaws -- so a guest
//! that runs the image says it.

use atomos_qemu::machine::Display;
use atomos_testkit::qemu::{self, Machines, workspace};

use crate::acceptance::atomos_test::image_at_most;
use crate::acceptance::booted::{claim_held, reported, tail};
use crate::acceptance::pooled::{ORDINARY, started_on_its_pool};

/// Verifies: D-20261224-0220, M4.202. Technique: scenario. Oracle: specification.
///
/// No false alarm, by construction (the review of 2026-12-25): the
/// processor's flaws a guest's kernel says are its host's, and so is
/// whether its memory is encrypted, so a virtual machine's judgement names
/// it a virtual one and raises nothing of them. Inputs: the pooled machine
/// booted under QEMU with KVM, its hardware reader's claim asked by its
/// daemon, which reads the machine as the reader does and judges it by the
/// rules as the image that runs and takes the processors' microcode, the
/// strictest reading. Decided by: the rule table's `processor-vulnerable`
/// and `memory-readable-after-reset` -- a KVM guest has no SME, and its
/// memory is the host's to encrypt -- and the guest's signs of a
/// hypervisor -- the processor's bit KVM sets, the firmware's name QEMU
/// writes; the claim's breaker, a reader blind to them, is the daemon's
/// unit test
/// (`a_virtual_machine_is_named_so_and_holds_no_finding_only_its_host_can_have`).
#[test]
fn a_virtual_machine_judges_itself_one_and_holds_no_finding_only_its_host_can_have() {
    // The pooled machine's shape, which its build's record raises
    // (`on_what_it_needs`): declared at no less than `atomos test` gives an
    // image.
    let _machines = qemu::declared(Machines::of(
        1,
        ORDINARY.memory.max(image_at_most()),
        Display::OF_A_MACHINE,
    ));
    let at = workspace();
    let (_machine, _port, _root, said) = started_on_its_pool(&at, None);
    assert!(
        claim_held(&said, "updates:hardware"),
        "the hardware reader's claim did not hold:\n{}",
        tail(&said)
    );
    let answered = reported(&said)
        .into_iter()
        .find(|line| line.starts_with("TESTD ok updates:hardware "))
        .unwrap_or_else(|| panic!("updates:hardware was not answered:\n{}", tail(&said)));
    assert!(
        answered.contains("judged a virtual machine (")
            && answered.contains("): found nothing; not judged ")
            && answered.contains(
                "the processor's flaws, for processor-vulnerable: a virtual machine: its host \
                 has it"
            )
            && answered.contains(
                "whether the processor encrypts memory, for memory-readable-after-reset: a \
                 virtual machine: its host has it"
            ),
        "the guest was not judged a virtual machine with no finding: {answered}"
    );
}
