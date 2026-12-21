---
type: overview
---

# Availability and replication

How a service stays up when a part of it fails, and how its data survives a
lost machine or a lost site: the arithmetic of availability and the
domains failures share, virtual addresses that move between machines,
replicas written synchronously or asynchronously, the majority that keeps
two machines from both believing they are in charge, the objectives a
business sets for continuity, and the containers and virtual machines that
services run in. These pages teach the principles; how atomos applies them
is in the concept pages each one links.

| Page | What it explains |
| --- | --- |
| [Availability and failure domains](availability-and-failure-domains.md) | what an availability figure means in minutes, and why redundancy helps only across independent failures |
| [Virtual addresses and VRRP](virtual-addresses-and-vrrp.md) | how two routers share one address that clients keep using when one of them fails |
| [Synchronous and asynchronous replication](replication.md) | when a write counts as done, what each answer costs, and what a failover loses |
| [Quorum, consensus and split brain](quorum-and-consensus.md) | how a group of servers agrees on one leader and one history, and why it takes three |
| [Continuity objectives](continuity-objectives.md) | MTPD, RTO, RPO and MBCO, the terms in which a business says how much outage and loss it can bear |
| [Containers and Kubernetes](containers-and-kubernetes.md) | what a container is made of, what an image holds, and how Kubernetes keeps what is declared running |
| [Virtual machines](virtual-machines.md) | how KVM and QEMU run a whole system on shared hardware, with its own firmware and its own TPM |
