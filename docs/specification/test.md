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
| REQ-TEST-851 | When `atomos test` asks a backup hub to pull a machine booted with it, it shall have one ask under way at a time, said only while the hub's daemon reads its line and the next not before a pause after the last was answered, short of systemd's start limit for the pull; where the machine under test is the hub, it shall ask on the machine's own line only while the run lends it -- from the run's reading of its round until the prober's asking and the operators' tests are over and each machine it pulls has said its round on its own line, within a round's time, or until the run's next word or act on the machine, which waits for the one ask under way, or its stop, which does not -- and every wait of the asking shall end on the event it waits for or on its bound, a hub's or a pulled machine's stop or halt failing the run, named. | roadmap M10.50; `docs/boot/testd.md` ("The backup hub of the machine"); Q-454 | in force | reliability.fault-tolerance | major | test: partition, boundary, state-transition, fault-injection, scenario |
