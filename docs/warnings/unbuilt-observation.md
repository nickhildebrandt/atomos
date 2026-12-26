# unbuilt-observation

**A service's metrics and dashboards are not observed yet.** · Category:
not built yet · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding).

## What it says

A native service writes `metrics` or `dashboards`, and nothing scrapes
the endpoint or provisions the dashboards yet. `atomos validate` reads
them, holds them to the rules -- each dashboard file read as hostile and
checked -- and prints the observation plan they derive, with the line
each part follows from ([Observing a workload](../../manual/src/guides/services/observe-a-workload.md)),
but no image lays the plane's stores and Grafana that run it. It is
raised once per machine, at the first of the service's lines.

## Why it is held

A line accepted and not acted on is a decision made silently: the file
would say a service's metrics are read and its people's dashboards shown,
and nothing would. Scraping, the stores' routes and Grafana's
provisioning are roadmap M5.168, with the plane's stores (M7.6).

## What to do

Acknowledge it in the machine's file: the lines and the dashboard files
are checked now, and observed from the release that builds the plane's
stores.
