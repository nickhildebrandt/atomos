---
type: overview
---

# Data and availability

How a machine keeps its data and stays available: backups pulled by a hub, journals and who can read or change them, services that stay up through their own copies, volumes copied to several machines, and routers that act as one.

| Page | What it explains |
| --- | --- |
| [Backups](backups.md) | how pools are backed up, and how they come back |
| [Journal integrity](journal-integrity.md) | who reads a journal, why it is not yet tamper-evident, and which copy of it root cannot reach |
| [High availability in the app](high-availability-in-the-app.md) | why services stay up through their own copies rather than a replicated disk, and how virtual machines are treated like pods |
| [Data classes and the workload-state rule](data-classes.md) | the one way each kind of data is copied, and where a workload may keep data at all |
| [Replication and failover](replication-and-failover.md) | how atomos copies a volume that does not copy itself, what a failover does in each topology, and how much each kind of data can lose |
| [Leases, self-fencing and generations](leases-and-self-fencing.md) | how atomos keeps two machines from writing one volume, through partitions, pauses and clock faults, and what is proved of it |
| [Planned operations and outages](planned-operations-and-outages.md) | updates and drains without errors, the pause of a service that runs once, a lost majority, and a smaller cluster by a move |
| [Router pairs](router-pairs.md) | two routers that act as one on the networks they serve |
