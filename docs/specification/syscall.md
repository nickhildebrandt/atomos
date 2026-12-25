# Specification: the kernel's interface

The requirements of `atomos-syscall`, the kernel's interface as atomos
calls it (decision 0125), each once, with a stable identifier that is never
reused (decision 0259, proposed: the test strategy's specification, a page
per area). A test names the requirement it verifies in the first line of
its doc comment, as `Verifies: REQ-SYSCALL-<n>`. The crate is the kernel
boundary of every program, PID 1's among them, so its integrity level is
critical (decision 0259, section 6).

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-SYSCALL-1 | When a socket is bound to a network card by its name (`SO_BINDTODEVICE`), it shall be bound to the card of that whole name; where the name is empty, longer than fifteen bytes or holds a NUL -- which the kernel would cut short or end early, and so read as another card's -- the call shall be refused with `ENODEV` before the kernel is asked; a socket shall broadcast once it is set to (`SO_BROADCAST`), and not after it is set not to. | Roadmap M21.7; the owner's A-2 (2026-12-18); [0125](../decisions/0125-atomos-syscall.md), which supersedes 0090 | in force | security.integrity | critical | test: partition, boundary, state-transition, differential |
| REQ-SYSCALL-2 | A socket's classic BPF filter shall be attached only together with its lock (`SO_LOCK_FILTER`), so that no later call of any holder of the socket replaces or removes it; a program shall be a filter exactly where the kernel takes it -- one to 4,096 instructions of the kinds `net::filter::Instruction` makes, no jump past its end, an answer last -- and refused when it is made otherwise. | Roadmap M21.7 and M21.6 (the engines' sockets); CONTRIBUTING §12b | in force | security.integrity | critical | test: partition, boundary, state-transition, property, differential |
| REQ-SYSCALL-3 | A packet socket made for a network card (`net::packet_socket`) shall hear no frame of another card at any time of its life until it is bound again, and of its own card only the frames of its protocol its filter keeps; what it sends with `send` shall leave by its card whole (that nothing rebinds it, or sends by another card's address, is its holder's confinement: roadmap M21.6). | Roadmap M21.7 and M21.6 ("a packet socket can no longer reach another link"); CONTRIBUTING §12b | in force | security.confidentiality | critical | test: partition, scenario |
| REQ-SYSCALL-4 | A PPPoE session connected on an `AF_PPPOX` socket shall be a channel of the kernel's PPP that `/dev/ppp` attaches to and connects to a unit, carrying the unit's packets as the session's frames, with the session's number, to the concentrator's address on the session's card, and the session's frames to the channel; its idle times shall say each way's time since a data packet passed, or none where none has; each call shall fail with the error the kernel answers where its precondition is violated -- `ENODEV`, `EBUSY`, `ENOTCONN`, `ENXIO`, `EINVAL`, and `EPERM` without `CAP_NET_ADMIN` -- and a number no `int` holds shall be refused before the call. | Roadmap M21.7, M21.9; [0145](../decisions/0145-the-pppoe-client.md) (the driver's part) | in force | functional.correctness | critical | test: partition, boundary, scenario |
| REQ-SYSCALL-104 | The netlink module shall set and read a netlink socket's switches -- `NETLINK_EXT_ACK` and `NETLINK_GET_STRICT_CHK` -- each as the kernel says it back, and make a socket a member of a multicast group by its number, above 32 too (`NETLINK_ADD_MEMBERSHIP`), refusing a number no `int` holds with `EINVAL` before any call, and fail each call with the errno the kernel answers. | netlink(7); [0360](../decisions/0360-generic-netlink-ethtool-nl80211-and-nf-tables-read-by-atomos-netlink.md) | in force | functional.correctness | major | test: partition, boundary, scenario, state-transition |

The rest of the crate's requirements -- each precondition SC-1 to SC-14 and
each call family's contract -- join this page with the specification of
roadmap M4.77.
