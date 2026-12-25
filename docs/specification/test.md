# Specification: the test tooling

The requirements of the test tooling -- the test kit, testd, the machines
the tests boot -- among them those of `atomos-qemu`, the one description of
a machine QEMU starts for a test, `atomos test` and the acceptance tests
alike (decision 0259, the test strategy's specification, a page per area).
A test names the requirement it verifies in the first line of its doc
comment, as `Verifies: REQ-TEST-<n>`.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-TEST-652 | When a test waits for a machine whose guest ends by saying a marker and then waiting for a line on its console, the test kit shall type that line only once the marker stands on a whole line of what the machine said, shall then wait for the machine's end within what remains of the one patience given, and shall return at once, typing nothing, where the marker never came whole; a line the machine's QEMU closed as the guest powered off by itself shall take the word without failing. | CONTRIBUTING §7 "A fully testable build, and the simulators that make it one" | in force | reliability.faultlessness | minor | test: partition |
