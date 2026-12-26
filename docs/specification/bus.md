# Specification: D-Bus and Varlink

This area holds atomos's interprocess buses: the D-Bus codec and synchronous client `atomos-dbus` (signatures, marshalling, messages, names, match rules, SASL authentication, the client connection and the name-owner follower), atomos's own D-Bus broker `atomos-bus` (its event loop, names, routing, replies, matches, driver, policy and per-connection budgets) with its launcher and its place in every image (`atomos-modules`' bus units), the synchronous Varlink of `atomos-varlink`, the app launcher `atomos-activation`, and the D-Bus conversations of the keyring and the network manager. Its levels run from minor (a crate's internal form, the event loop's wait) to critical. The codec's message validation and the broker's routing are critical because every local process, of every user, reaches them across a trust boundary: a fault in the wire grammar, the `SENDER` the broker writes, the binding of a reply to its call, name ownership and its policy, a peer's credentials or the match rules that decide who sees a signal would let one process impersonate another, read another's messages or pass descriptors it should not. Availability under load (budgets, outboxes, deadlines) and interoperability with the reference buses are major.

Each requirement is written once, with an identifier never given twice
(decision 0259 section 1; CONTRIBUTING §7a rule 1), its source and that
source's newest amendment, its status, its quality key, its integrity level
and the techniques that verify it. A test names the requirement it verifies
in the first line of its doc comment, `Verifies: REQ-BUS-<n>`. The page is
read by the repository's rules §7a.1 and §7a.2 (`atomos-conformance`); the
levels of the modules that implement it are the README's.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-BUS-149 | While a connection of `atomos-dbus` holds a whole message read already, or what ends its stream, a wait on it shall return at once with the connection ready, and shall tell in the same wait the readiness of every other descriptor waited on beside it. | [0150](../decisions/0150-atomos-dbus.md), amended 2026-12-26 | in force | reliability.availability | major | test: fault-injection, partition |
| REQ-BUS-150 | While a connection that is a source of the event loop holds a whole message read already, the loop shall not wait, and shall hand the source its events in that dispatch, once. | [0150](../decisions/0150-atomos-dbus.md), amended 2026-12-26; [0149](../decisions/0149-the-event-loop-adopted-from-calloop.md) | in force | reliability.availability | major | test: fault-injection, state-transition |
| REQ-BUS-151 | If a connection of `atomos-dbus` has read the start of a message header that breaks the protocol (an order no byte names; header fields longer than an array may be; a message longer than a message may be), then it shall count as holding a message, and its next receive shall report the breach and end the stream. | [0150](../decisions/0150-atomos-dbus.md), amended 2026-12-26 | in force | reliability.fault-tolerance | major | test: fault-injection, partition |
