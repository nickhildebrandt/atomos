# Specification: DHCP

The requirements of atomos's DHCPv4 codec -- `atomos-dhcp` (decision 0137):
its messages and options, the IPv4 and UDP around them on a packet socket,
and ARP's packets, which the Network Manager's client, the test harness's
server and the installer's probe share -- each once, with a stable
identifier that is never reused (decision 0259, proposed: the test
strategy's specification, a page per area). A test names the requirement
it verifies in the first line of its doc comment, as
`Verifies: REQ-DHCP-<n>`. A machine's first untrusted packet is a DHCP
message from anybody on its link, read here, and what is written here is
what the machine sends before it has an address: a writer that stops on
a length is a client that stops, so its bounds are major.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-DHCP-1 | If a payload is longer than an IPv4 UDP datagram carries behind a header without options (65,507 bytes, RFC 791's sixteen-bit total length less 28), then `atomos-dhcp` shall refuse it as an error value that names its length, and it shall write every payload up to that length as one datagram whose total and UDP lengths say it. | RFC 791 §3.1, RFC 768; CONTRIBUTING §6 (a writer of a wire format is total); [0137](../decisions/0137-dhcpv4-a-state-machine-of-atomos-s-own.md) | in force | reliability.fault-tolerance | major | test: boundary; analysis: fuzz target `read_dhcp4_datagram` |
| REQ-DHCP-2 | When `atomos-dhcp` has read a datagram, it shall write it again as a datagram that reads back as the same addresses and payload. | [0137](../decisions/0137-dhcpv4-a-state-machine-of-atomos-s-own.md) (one codec, both sides) | in force | functional.correctness | major | test: property; analysis: fuzz target `read_dhcp4_datagram` |
| REQ-DHCP-3 | If bytes are no IPv4 UDP datagram a stack would deliver (shorter than their headers or the length they say, not IPv4 or a header under 20 bytes, a header checksum that does not hold, a fragment, not UDP, a UDP length that disagrees with the packet's, or a UDP checksum that does not hold where the kernel says it is ready), then `atomos-dhcp`'s reader shall refuse them, naming which. | RFC 791, RFC 768, packet(7); [0137](../decisions/0137-dhcpv4-a-state-machine-of-atomos-s-own.md) | in force | security.integrity | major | test: partition, boundary, decision-table, property; analysis: fuzz target `read_dhcp4_datagram` |
| REQ-DHCP-4 | `atomos-dhcp` shall write a datagram as n-dhcp4 and systemd-networkd do: a header without options, DSCP's class selector 6, Don't Fragment, a time to live of 64, the header's and UDP's checksums computed, and a UDP checksum that computes to nought sent as all ones. | RFC 791, RFC 768, RFC 2474, RFC 6864; [0137](../decisions/0137-dhcpv4-a-state-machine-of-atomos-s-own.md) | in force | compatibility | minor | test: partition, boundary |
