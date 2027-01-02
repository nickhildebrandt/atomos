# Specification: Wi-Fi

The requirements of atomos's Wi-Fi client -- the Network Manager's
`supplicant` module, which speaks to each card's own `wpa_supplicant` over
its control socket ([decision
0243](../decisions/0243-wi-fi-personal-over-wpa-supplicant.md), points 1 and
9 as amended 2027-01-02; over the system bus until then) -- each
once, with a stable identifier that is never reused (decision 0259: the test
strategy's specification, a page per area). Each row is written as [the
specification's README](README.md) says; this page's ids are `REQ-WIFI-<n>`.
The client hands `wpa_supplicant` every network block it joins, the
passphrase among its fields, and believes what the supplicant says of the
air: a client that heeds another process hands it the passphrase or takes
its word for a join, so whom it heeds is critical (decision 0259, section
6).

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-WIFI-1 | If a message reaches the Wi-Fi client from a sender other than the bus and the connection holding `fi.w1.wpa_supplicant1` as it arrives (a stranger's or a former holder's, broadcast, sent to the client by name, or saying in its sender field that it is the bus's or the holder's), then the client shall pass it over unread. | [0243](../decisions/0243-wi-fi-personal-over-wpa-supplicant.md) point 1 | superseded by [0243](../decisions/0243-wi-fi-personal-over-wpa-supplicant.md), amended 2027-01-02, REQ-WIFI-4 | security.authenticity | critical | test: partition, state-transition, property |
| REQ-WIFI-2 | The Wi-Fi client shall send each call -- a network block and its passphrase among them -- to the connection the bus last named as the holder of `fi.w1.wpa_supplicant1`, whoever else, the holder itself among them, says the name changed hands. | [0243](../decisions/0243-wi-fi-personal-over-wpa-supplicant.md) point 1 | superseded by [0243](../decisions/0243-wi-fi-personal-over-wpa-supplicant.md), amended 2027-01-02, REQ-WIFI-4 | security.confidentiality | critical | test: partition, state-transition, property |
| REQ-WIFI-3 | The Wi-Fi client shall hand on every signal of the holder of `fi.w1.wpa_supplicant1` that its reader of signals reads (`event::read`, which passes over what decision 0243 leaves unread, the deprecated per-interface `PropertiesChanged` among it), broadcast or sent to it by name, and every change of the holder the bus says, in the order they came. | [0243](../decisions/0243-wi-fi-personal-over-wpa-supplicant.md) points 1 and 2 | superseded by [0243](../decisions/0243-wi-fi-personal-over-wpa-supplicant.md), amended 2027-01-02, REQ-WIFI-7 | functional.correctness | major | test: state-transition, property |
| REQ-WIFI-4 | The Wi-Fi client shall hear `wpa_supplicant` only on datagram sockets connected to its card's control socket, which take datagrams from that peer alone, so that no other process can hand it an answer or an event. | [0243](../decisions/0243-wi-fi-personal-over-wpa-supplicant.md) point 1, amended 2027-01-02; M21.12 | in force | security.authenticity | critical | test: partition, fault-injection |
| REQ-WIFI-5 | If a value of a request carries a control character or a request passes 8,192 bytes, then the Wi-Fi client shall refuse the request before it is sent. | [0243](../decisions/0243-wi-fi-personal-over-wpa-supplicant.md) point 1, amended 2027-01-02; M21.12 | in force | security.integrity | critical | test: partition, boundary, syntax |
| REQ-WIFI-6 | The Wi-Fi client shall read each answer and each event of `wpa_supplicant` by one reader each, holding an answer and an event to 4,096 bytes and a word to 64 bytes. | [0243](../decisions/0243-wi-fi-personal-over-wpa-supplicant.md) points 1 and 2, amended 2027-01-02; M21.12 | in force | reliability.fault-tolerance | major | test: boundary, syntax, property; analysis: fuzz targets `read_supplicant_answer`, `read_supplicant_event` |
| REQ-WIFI-7 | The Wi-Fi client shall hand on every event of its card's `wpa_supplicant` that its reader reads, in the order the events came. | [0243](../decisions/0243-wi-fi-personal-over-wpa-supplicant.md) point 1, amended 2027-01-02; M21.12 | in force | functional.correctness | major | test: state-transition, property |
| REQ-WIFI-8 | If `wpa_supplicant` answers a request `FAIL`, `FAIL-BUSY` or `UNKNOWN COMMAND`, then the Wi-Fi client shall answer it as one refusal naming the request. | [0243](../decisions/0243-wi-fi-personal-over-wpa-supplicant.md) point 1, amended 2027-01-02; M21.12 | in force | maintainability.analysability | minor | test: partition |
| REQ-WIFI-9 | If a request of the Wi-Fi client is not answered in time, then the client shall take no answer that comes later for another request's and wait for no `PONG` that `wpa_supplicant` dropped (a `PING` before its next request, what comes before the first `PONG` passed over, and any `PONG` passed over where an answer is waited for). | [0243](../decisions/0243-wi-fi-personal-over-wpa-supplicant.md) points 1 and 6, amended 2027-01-02; M21.12 | in force | reliability.fault-tolerance | major | test: state-transition, fault-injection |
