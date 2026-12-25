# Specification: the test tooling

The requirements of the test tooling -- the test kit, testd, the machines
the tests boot -- among them those of `atomos-qemu`, the one description of
a machine QEMU starts for a test, `atomos test` and the acceptance tests
alike (decision 0259, the test strategy's specification, a page per area).
A test names the requirement it verifies in the first line of its doc
comment, as `Verifies: REQ-TEST-<n>`.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-TEST-2 | The test daemon shall say each line it says to the harness -- each answer, each summary, what came of what it was asked -- as one record on its virtio port `de.ts13.atomos.testd`, a record separator, the line's length, its CRC-32 and the line, and on no serial console; its first line each time it starts names the boot it runs in. | roadmap M0.390; `docs/boot/testd.md` ("Said on its line") | in force | reliability.fault-tolerance | major | test: partition, boundary, fault-injection |
| REQ-TEST-3 | When the harness reads what a machine's test daemon said, it shall read it only from the records of the daemon's port, each whole record a line, and the reading shall fail on any stretch of octets that is no record -- naming where it lies and why -- and on a record left unfinished by a machine that has ended, except for the one stretch a reset the test declared as it caused it has cut. | roadmap M0.390; `docs/boot/testd.md` ("Said on its line") | in force | reliability.fault-tolerance | major | test: partition, boundary, fault-injection, property, scenario |
| REQ-TEST-652 | When a test waits for a machine whose guest ends by saying a marker and then waiting for a line on its console, the test kit shall type that line only once the marker stands on a whole line of what the machine said, shall then wait for the machine's end within what remains of the one patience given, and shall return at once, typing nothing, where the marker never came whole; a line the machine's QEMU closed as the guest powered off by itself shall take the word without failing. | CONTRIBUTING §7 "A fully testable build, and the simulators that make it one" | in force | reliability.faultlessness | minor | test: partition |
