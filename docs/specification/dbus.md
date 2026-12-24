# Specification: D-Bus as atomos speaks it

DBUS is the D-Bus client every atomos program without GLib speaks through,
`atomos-dbus` ([decision 0150](../decisions/0150-atomos-dbus.md)): its
codec, its connection and, here first, its one follower of a well-known
name's owner (`crates/atomos-dbus/src/owner.rs`), on which the compositor,
the settings daemon, notifications, the portal, the keyring and the network
manager's Wi-Fi client believe a service. Each id is given once (decision
0259: the test strategy's specification, a page per area); a test names
the requirement it verifies in the first line of its doc comment, as
`Verifies: REQ-DBUS-<n>`. A follower that believes the wrong sender hands
a program's next calls -- a Wi-Fi passphrase, a network's secrets, the
session's devices -- to whom a stranger chose, so each row is critical
(decision 0259, section 6).

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-DBUS-1 | The follower of a name's owner shall take who owns the name from the bus's own `NameOwnerChanged` of that name alone -- sent by `org.freedesktop.DBus`, of the bus's object and interface --, and from no other sender, the owner itself among them. | [0150](../decisions/0150-atomos-dbus.md), amended 2026-12-23; the D-Bus Specification 0.43, message bus messages; archreview-r17 R17-21 | in force | security.authenticity | critical | test: syntax, partition, property, scenario (`crates/atomos-dbus/src/owner.rs`, `crates/atomos-dbus/tests/owner.rs`) |
| REQ-DBUS-2 | The follower shall count a message as the followed name's only where its sender is the unique name that owns the name at the moment the message comes, and no message while nobody owns it. | [0150](../decisions/0150-atomos-dbus.md), amended 2026-12-23; archreview-r17 R17-21 | in force | security.authenticity | critical | test: partition, property, scenario (`crates/atomos-dbus/src/owner.rs`, `crates/atomos-dbus/tests/owner.rs`) |
| REQ-DBUS-3 | When the follower starts, or asks again who owns the name, it shall ask the bus for the name's changes before it asks the owner, take the answer as the owner from then on, judge each message that came before the answer by the owner it came under -- by the answer once the last change queued before it is heard --, believe of nobody what came before a message the connection let go, and say each change of the owner once. | [0150](../decisions/0150-atomos-dbus.md), amended 2026-12-23; archreview-r17 R17-21 | in force | security.authenticity | critical | test: state-transition, property, fault-injection (`crates/atomos-dbus/src/owner.rs`, `crates/atomos-dbus/tests/owner.rs`, the fuzz target `drive_name_follower`) |
