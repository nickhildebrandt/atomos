# Specification: the Kubernetes client

The requirements of the one client of Kubernetes' API ([decision
0389](../decisions/0389-one-client-of-kubernetes-api.md), the crate
`atomos-kubernetes`), each once, with a stable identifier that is never
reused (decision 0259: the test strategy's specification, a page per area).
A test names the requirement it verifies in the first line of its doc
comment, as `Verifies: REQ-KUBERNETES-<n>`. Every program of atomos's that
asks a cluster's API server asks through it: a misread object is written
back over a change it did not see, and a client that trusts another server
hands it the program's certificate, so each is critical (decision 0259,
section 6). REQ-KUBERNETES-5, a gated pod released to one node, was
claimed for the node agent the owner's decision of 2026-12-26 took away
(D-20261226-1644); it is never reused.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-KUBERNETES-1 | The client shall ask the API server over TLS with the cluster's servers' authority as its only anchor and its own client certificate, follow no redirect, and give a request up whose answer is not whole within its bound or is larger than 4 MiB. | [0389](../decisions/0389-one-client-of-kubernetes-api.md), point 1 | in force | security.authenticity | critical | test: partition, boundary |
| REQ-KUBERNETES-2 | When the API server refuses a request, the client shall say the refusal as its `Status` says it, and a conflict as a compare-and-swap lost. | [0389](../decisions/0389-one-client-of-kubernetes-api.md), point 1 | in force | reliability.fault-tolerance | critical | test: partition; analysis: fuzz target `read_kubernetes_status` |
| REQ-KUBERNETES-3 | The client shall read an object, or a list of them, by one reader, refuse one that is no object of the API's or whose name or namespace the API does not admit, and build no path of a name or namespace the API does not admit. | [0389](../decisions/0389-one-client-of-kubernetes-api.md), point 1 | in force | security.integrity | critical | test: partition, boundary, property; analysis: fuzz target `read_kubernetes_object` |
| REQ-KUBERNETES-4 | A write of an object shall carry every member it was read with, change only what the writer changes, and name the version it read, whatever the writer changed; a write of a Lease to another holder shall count one transition more than it read. | [0389](../decisions/0389-one-client-of-kubernetes-api.md), point 1 | in force | security.integrity | critical | test: property, partition |
| REQ-KUBERNETES-6 | The client shall read a node's readiness from its `Ready` condition: ready where it is `True`, not ready where it is `False`, and unknown where it is `Unknown`, of another value, or absent. | [0389](../decisions/0389-one-client-of-kubernetes-api.md), point 1 | in force | reliability.fault-tolerance | critical | test: partition |
| REQ-KUBERNETES-7 | A program of a cluster's member shall ask the API server as a user of its own, by a client certificate the cluster's clients' authority issued it, named as the program within atomos's namespace and never otherwise. | [0389](../decisions/0389-one-client-of-kubernetes-api.md), point 1; [0319](../decisions/0319-every-name-atomos-coins-is-built-from-one-namespace.md) | in force | security.authenticity | critical | test: partition |
| REQ-KUBERNETES-8 | The client shall write a Secret by server-side apply as atomos's field manager and never by force, in one form that is the same bytes for the same Secret, with keys and values within the API's bounds; delete a Secret by its name; read what the API answers of a Secret, and the body of every refusal, in place in a buffer wiped as it grows and when it goes, at most 2 MiB so that the memory it locks stays within its unit's, and a Secret's answer without its values or the copy of them `kubectl`'s client-side apply keeps in an annotation; and refuse an answer that is no JSON, or none of the form read, by where it stops being so, never by a value it holds. | [0389](../decisions/0389-one-client-of-kubernetes-api.md), point 1; roadmap M5.37; C-ERROR-8 | in force | security.confidentiality | critical | test: partition, boundary, property, scenario; analysis: fuzz target `read_kubernetes_secret` |
| REQ-KUBERNETES-9 | When the API server refuses with a wait before the next request (a `Retry-After` of seconds or an HTTP date, read by atomos-http's one reader of it, or a `Status`'s `retryAfterSeconds`), the client shall say that wait with the refusal, the header's first, and no wait beyond the API's own `int32` of seconds. | [0389](../decisions/0389-one-client-of-kubernetes-api.md), point 1; Kubernetes' API conventions; RFC 9110 10.2.3 | in force | reliability.fault-tolerance | critical | test: partition, boundary |
