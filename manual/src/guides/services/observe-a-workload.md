---
type: how-to
area: services
---

# Observing a workload

See how a workload does its job: its own dashboard in Grafana, made from
what its declaration says, and the dashboards you made for it, kept in the
repository and checked before anything is built.

## Before you begin

- A project with a `domain`: the platform's telemetry answers under
  `telemetry.<domain>`, and without a domain nothing is derived.
- A native service in a machine's `services`, or a workload of the cluster
  in the project's `workloads`. Every workload is observed; you write
  nothing for the floor.
- The observation plane that runs all of it is roadmap M5.168. Until it is
  in the images, a machine that writes `metrics` or `dashboards` raises the
  held finding `unbuilt-observation`, and `validate` shows what the plane
  is to be given.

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

## Let the platform read the workload's own metrics

Where the program serves metrics in Prometheus's format, say where, under
`metrics`. A house whose machine runs Home Assistant writes:

```yaml
{{#include ../../../listings/observing/smart-home/gw.atomos.yaml}}
```

- `port` is required. A native service's endpoint is read on the machine's
  own loopback, so the port needs no network of its own.
- `path` is assumed `/metrics` when you leave it out.
- `bearer_token` is the vault's entry of a token, where the endpoint asks
  for one. It raises the held finding `metrics-bearer-token`: give the
  token to an account with the fewest rights the app offers.
- `series_limit` is how many series one scrape keeps, 20000 unless you
  write more. More raises `metrics-series-limit-raised`. Series past the
  limit are dropped; the scrape itself never fails.

Every series carries the labels `workload`, `job`, `machine` and
`instance`, with `site` on a machine of a site and `namespace`, `pod` and
`container` on a workload of the cluster. The collector sets them over any
the endpoint serves, and keeps a served label of one of those names as
`exported_<name>`. The dashboard then gains its place for
the exposed metrics, which roadmap M5.169 fills.

## Keep your own dashboards in the repository

Make a dashboard in Grafana, take its JSON from the Save dialog or its
export, and put the file in the repository. Name it in the workload's `dashboards`, by its path from the
file that declares the workload, as the listing names two.

Both of Grafana's formats are read: the classic export, with its
`__inputs`, and the v2 resource. Each file is checked as input from a
person before anything is built, and refused at the line that names it and
at the JSON path inside it. A dashboard may read the workload's own data
sources and nothing else. It is refused when it:

- names another data source, a variable that chooses one, or no data
  source at all, which Grafana would read from its default one;
- holds a panel of a type outside the list, a library panel, actions,
  HTML text, a table cell that fetches or renders its value (an image,
  Markdown), or the field lookup;
- links to or loads anything outside the project's domain;
- puts the viewer's identity into a request with `__user`;
- is larger than 4 MiB, or writes a member twice;
- has the title of another dashboard of the workload, its generated one
  included.

atomos gives each file the workload's folder and a uid of its own, so two
workloads' dashboards never collide. Grafana keeps them read-only. To change
one, edit the dashboard on its page, which Grafana lets you change but not
save, take the JSON its Save dialog offers into the file, and publish.

## Verify

Run `atomos validate` in the project's directory. Under "Observation of the
workloads" it prints, for every workload, each derived part and the line it
follows from: the folder, the data sources, the routes, the scrape, each
section and whether it is present, the dashboards, and the workload's row
on the Service page.

## Related

- [Expose a service](expose-a-service.md)
- [Workloads and the entries that keep their data](../../concepts/workloads.md)
- [Choose where a program of your own runs](choose-where-a-program-runs.md)
