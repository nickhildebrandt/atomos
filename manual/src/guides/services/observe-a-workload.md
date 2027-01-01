---
type: how-to
area: services
---

# Observing a workload

See how a workload does its job: its own dashboard in Grafana, made from
what its declaration says.

## Before you begin

- A project with a `domain`: the platform's telemetry answers under
  `telemetry.<domain>`, and without a domain nothing is derived.
- A native service in a machine's `services`. Every workload is observed;
  you write nothing for the floor.

## What every workload gets

Each workload gets a folder of its own in Grafana, `Workloads / <name>`,
and data sources that answer for its series alone: `<name> metrics` and
`<name> logs`. They reach the telemetry front at
`https://telemetry.<domain>/workloads/<name>/metrics/` and `.../logs/`,
where vmauth fixes the workload's filter on every request. A query that
asks for another workload's series gets none: the filter is set by the
route, not by the query, and both of its spellings are set, so that
neither can be passed in from the page.

Its generated dashboard follows one skeleton. A section appears only where
something produces it: the verdict, saturation, restarts and logs today.
The traffic, objectives, probes, references, traces and backups sections
wait for their producers, and `validate` names each with the reason. A
metrics panel whose series do not arrive says "unknown" and names what
sends nothing, instead of showing an empty graph: unknown is the verdict a
source that sends nothing has everywhere in atomos. The verdict panel shows
the workload's verdict by the same words, from fine to fault, each in its
colour: a warning in orange.

## An example

A house whose machine runs Home Assistant writes its service, and its
floor is derived from that alone:

```yaml
{{#include ../../../listings/observing/smart-home/gw.atomos.yaml}}
```

## Verify

Run `atomos validate` in the project's directory. Under "Observation of the
workloads" it prints, for every workload, each derived part and the line it
follows from: the folder, the data sources, the routes, each section and
whether it is present, the generated dashboard, and the workload's row on
the Service page.

## Related

- [Expose a service](expose-a-service.md)
- [Choose where a program of your own runs](choose-where-a-program-runs.md)
