# retention-outlived

**A consumer reads data further back than its class keeps it.** · Category:
configuration sense · Kind: [refused](README.md#four-kinds) -- an error,
never acknowledged.

## What it says

Something the configuration declares reads a kind of data over a window --
a dashboard over thirty days of flows, a search over a quarter of DNS
refusals -- and the window reaches further back than the project keeps
that kind. It is refused at the line that writes the window, naming the
consumer, the kind, its class and the class's period (decision 0160).
No field writes such a window yet: `atomos validate` applies the check to
each consumer as it arrives (the telemetry stores, roadmap M7.6; flow
records, M7.53).

Every kind of data atomos keeps belongs to exactly one class of the
project's `retention` block -- personal detail, security evidence or
anonymous aggregates -- and each class has one period. A consumer of a
kind whose class the project keeps no period for is refused the same way.

## Why it is refused

A consumer that outlives its class either reads what is no longer there,
and shows a gap as if nothing had happened, or would need the data kept
longer than the project agreed -- with a works council, say -- and so
keeps it in a second place under a second period. Decision 0160 allows one
period per class and no second source: even a copy of the journal in a
backup is journal, to be aged by the evidence's period (roadmap M3.180).

## What to do

Shorten the consumer's window to the class's period, or keep the class
longer in the project's `retention`, where the period of every kind of
that class changes with it. The manual's page on retention gives each
period's sources.
