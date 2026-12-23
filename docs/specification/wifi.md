# Specification: Wi-Fi

The requirements of atomos's Wi-Fi client -- the Network Manager's
`supplicant` module, which speaks to `wpa_supplicant` over the system bus
([decision 0243](../decisions/0243-wi-fi-personal-over-wpa-supplicant.md),
over atomos-dbus, [decision 0150](../decisions/0150-atomos-dbus.md)) --
each once, with a stable identifier that is never reused (decision 0259:
the test strategy's specification, a page per area). A test
names the requirement it verifies in the first line of its doc comment, as
`Verifies: REQ-WIFI-<n>`. The client hands `wpa_supplicant` every network
block it joins, the passphrase among its fields, and believes what the
supplicant says of the air: a client that heeds another connection on the
bus hands that connection the passphrase or takes its word for a join, so
whom it heeds is critical (decision 0259, section 6).

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-WIFI-1 | If a message reaches the Wi-Fi client from a sender other than the bus and the connection holding `fi.w1.wpa_supplicant1` as it arrives (a stranger's or a former holder's, broadcast, sent to the client by name, or saying in its sender field that it is the bus's or the holder's), then the client shall pass it over unread. | [0243](../decisions/0243-wi-fi-personal-over-wpa-supplicant.md) point 1 | in force | security.authenticity | critical | test: partition, state-transition, property |
| REQ-WIFI-2 | The Wi-Fi client shall send each call -- a network block and its passphrase among them -- to the connection the bus last named as the holder of `fi.w1.wpa_supplicant1`, whoever else, the holder itself among them, says the name changed hands. | [0243](../decisions/0243-wi-fi-personal-over-wpa-supplicant.md) point 1 | in force | security.confidentiality | critical | test: partition, state-transition, property |
| REQ-WIFI-3 | The Wi-Fi client shall hand on every signal of the holder of `fi.w1.wpa_supplicant1` that its reader of signals reads (`event::read`, which passes over what decision 0243 leaves unread, the deprecated per-interface `PropertiesChanged` among it), broadcast or sent to it by name, and every change of the holder the bus says, in the order they came. | [0243](../decisions/0243-wi-fi-personal-over-wpa-supplicant.md) points 1 and 2 | in force | functional.correctness | major | test: state-transition, property |
