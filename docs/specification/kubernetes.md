# Specification: the Kubernetes client

The requirements of the one client of Kubernetes' API ([decision
0389](../decisions/0389-one-kubernetes-client-and-the-holder-s-own-name.md),
the crate `atomos-kubernetes`), each once, with a stable identifier that is
never reused (decision 0259: the test strategy's specification, a page per
area). A test names the requirement it verifies in the first line of its
doc comment, as `Verifies: REQ-KUBERNETES-<n>`. The client carries the
node agent's every read and write of a guard Lease (decision 0127): a
failure can hand a volume to two holders, so each is critical (decision
0259, section 6).

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-KUBERNETES-1 | The client shall ask the API server over TLS with the cluster's servers' authority as its only anchor and its own client certificate, follow no redirect, and give a request up whose answer is not whole within its bound or is larger than 4 MiB. | [0389](../decisions/0389-one-kubernetes-client-and-the-holder-s-own-name.md), point 1 | in force | security.authenticity | critical | test: partition, boundary |
| REQ-KUBERNETES-2 | When the API server refuses a request, the client shall say the refusal as its `Status` says it, and a conflict as a compare-and-swap lost. | [0389](../decisions/0389-one-kubernetes-client-and-the-holder-s-own-name.md), point 1 | in force | reliability.fault-tolerance | critical | test: partition; analysis: fuzz target `read_kubernetes_status` |
| REQ-KUBERNETES-3 | The client shall read an object, or a list of them, by one reader, and refuse one that is no object of the API's or whose name or namespace the API does not admit. | [0389](../decisions/0389-one-kubernetes-client-and-the-holder-s-own-name.md), point 1 | in force | security.integrity | critical | test: partition, boundary, property; analysis: fuzz target `read_kubernetes_object` |
| REQ-KUBERNETES-4 | A write of an object shall carry every member it was read with, change only what the writer changes, and name the version it read. | [0389](../decisions/0389-one-kubernetes-client-and-the-holder-s-own-name.md), point 1; [0127](../decisions/0127-volumes-replicated-by-atomos.md), rule 1 | in force | security.integrity | critical | test: property, partition |
| REQ-KUBERNETES-5 | A pod released to a node shall lose its scheduling gate and require that node in every term of its node affinity, in one write. | [0127](../decisions/0127-volumes-replicated-by-atomos.md), Consequences (KEP-3838) | in force | security.integrity | critical | test: partition |
