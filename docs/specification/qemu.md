# Specification: the machines the tests boot

The requirements of `atomos-qemu`, the one description of a machine QEMU
starts for a test, `atomos test` and the acceptance tests alike (decision
0259, the test strategy's specification, a page per area). A test names the
requirement it verifies in the first line of its doc comment, as
`Verifies: REQ-QEMU-<n>`.

| Id | Requirement | Source | Status | Characteristic | Integrity | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-QEMU-1 | Where a machine stands on QEMU's user-mode network at an address of its own -- a network it provides on that card -- the description shall tell QEMU that address's network and forward each port to that address; and shall refuse a prefix shorter than 8 or longer than 27 bits, and an address that is the network's first or last or one QEMU takes for itself (its gateway, the host part 0.0.2.2, and its resolver, 0.0.2.3, masked to the network's host bits). | Derived from REQ-VAULT-132 (the vaulted machine's journal read over SSH from the network it provides); roadmap M4.161 | In force | Functional suitability: correctness | Major | Tests: `a_static_address_is_one_qemu_can_stand_for_its_network_beside`, `every_network_a_card_is_plugged_into_is_told_with_its_paths_quoted` (atomos-qemu) |
