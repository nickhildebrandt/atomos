# Specification: every workload observed by its declaration

The requirements of each workload's observation (decision 0278, roadmap
M5.167 to M5.171): the folder, the generated dashboard and the data sources
every workload gets from its declaration, the people's dashboards kept as
files of the repository and checked as hostile input, the scrape of a
workload's own metrics, and the workload's row on the Service page, each
once, with a stable identifier that is never reused (decision 0259: the
test strategy's specification, a page per area). A test names the
requirement it verifies in the first line of its doc comment, as
`Verifies: REQ-APPOBS-<n>`. A dashboard file is input from a person, read
by every viewer's browser through Grafana, and a workload's data source is
the one wall between two workloads' series, so the requirements on what a
file may name and what a data source answers for are critical.

| ID | Requirement | Source | Status | Quality | Level | Verified by |
| --- | --- | --- | --- | --- | --- | --- |
| REQ-APPOBS-1 | When a project declares a workload, atomos shall provision one folder, one generated dashboard and a data source per signal the workload has, and shall remove each when its source is removed. | [0278](../decisions/0278-every-workload-observed-by-declaration.md) | in force; not met until M5.168 | functional.completeness | major | test: property, partition, boundary |
| REQ-APPOBS-2 | The generated dashboard shall contain a section only where its producer exists, and every query of it shall name only the workload's own data sources. | [0278](../decisions/0278-every-workload-observed-by-declaration.md) | in force | functional.correctness | major | test: property, partition |
| REQ-APPOBS-3 | If a query through a workload's data source asks for another workload's series, metric names, metadata, log lines, traces or query text, by any filter, endpoint or tenant header, then the plane shall return none of them. | [0278](../decisions/0278-every-workload-observed-by-declaration.md) | in force; not met until M5.168 | security.confidentiality | critical | test: decision-table, scenario |
| REQ-APPOBS-4 | When a workload declares `metrics`, the plane shall scrape its endpoint with the attribution labels the collector sets, and a workload at its series limit shall raise `metrics-series-limit`. | [0278](../decisions/0278-every-workload-observed-by-declaration.md) | in force; not met until M5.168 | functional.correctness | major | test: partition, boundary, scenario |
| REQ-APPOBS-5 | When a workload declares `dashboards`, atomos shall provision every file that passes the checks read-only in the workload's folder, its uid atomos's own. | [0278](../decisions/0278-every-workload-observed-by-declaration.md) | in force; not met until M5.168 | functional.correctness | major | test: partition, scenario |
| REQ-APPOBS-6 | If a dashboard file names a data source not the workload's, a data source variable, an action, a refused panel type, an outside URL, a `${__user...}` variable, a duplicate title or more than 4 MiB, then `validate` shall refuse it at its line and JSON path. | [0278](../decisions/0278-every-workload-observed-by-declaration.md) | in force | security.integrity | critical | test: decision-table, partition, boundary, property |
| REQ-APPOBS-7 | The section "Exposed metrics" shall show every family the workload serves, up to 48, each by its type's rule and in its unit -- a family of atomos's own by the type and measure the one table of atomos's metric names gives it, a foreign workload's by its name's suffix -- and shall change only when a family has been present or absent past its hysteresis. | [0278](../decisions/0278-every-workload-observed-by-declaration.md) | in force; not met until M5.169 | functional.correctness | major | test: property, metamorphic |
| REQ-APPOBS-8 | If a `metrics.port` is the `http` port of a `forward_auth` workload, or a `bearer_token` is written, then `validate` shall raise the held finding until it is acknowledged. | [0278](../decisions/0278-every-workload-observed-by-declaration.md) | in force; not met until M5.95 | security.confidentiality | critical | test: decision-table |
| REQ-APPOBS-9 | If a scrape target's address is link-local, a plane address or on the internet, or its bearer token would cross plain HTTP, then `validate` shall refuse it. | [0278](../decisions/0278-every-workload-observed-by-declaration.md) | in force; not met until M5.170 | security.confidentiality | critical | test: partition, decision-table |
| REQ-APPOBS-10 | The plane shall probe every workload reachable over HTTP, and a failing probe shall raise `probe-failing`. | [0278](../decisions/0278-every-workload-observed-by-declaration.md) | in force; not met until M5.171 | reliability.availability | major | test: scenario, fault-injection |
| REQ-APPOBS-11 | The Service page shall show of each workload only its verdict, its findings' count and a link. | [0278](../decisions/0278-every-workload-observed-by-declaration.md) | in force; not met until M5.168 | functional.correctness | minor | test: scenario |
| REQ-APPOBS-12 | The generated dashboard of a workload whose copies an autoscaler holds shall have a row of its copies: how many run and how many its load asks for, between the fewest and the most, "At its most" while the load asks for more than `maximum_replicas`, and "Copies without room", the copies the scheduler cannot place, each with its not-assessable companion. | [0431](../decisions/0431-an-application-s-copies-follow-its-load.md) point 7 | in force | functional.completeness | major | test: partition |
