---
type: overview
---

# Network services

The services every network runs on, each explained from its protocol up:
how a machine gets its address and finds names, how it proves that an
answer is genuine, how clocks agree, how administrators reach a machine,
how web services prove who they are, how apps are given tokens
in place of passwords, and how a database keeps what it
promised to keep.

| Page | What it explains |
| --- | --- |
| [DHCP](dhcp.md) | how a client and a server agree on an address, and how a lease lives and ends |
| [DNS: names, resolvers and zones](dns.md) | how names form a tree, and how a resolver finds and caches an answer |
| [DNSSEC](dnssec.md) | how a resolver proves that an answer is the zone owner's |
| [Time, NTP and NTS](time.md) | how a clock is measured against a server, and why an unproven clock undoes every other check |
| [SSH and its keys](ssh.md) | how an encrypted shell proves the server and the user, and why certificates scale |
| [HTTPS, reverse proxies and ACME](https-and-acme.md) | how a web service ends TLS in one place and renews its certificates without a person |
| [OAuth 2.0 and OpenID Connect](oauth-and-openid-connect.md) | how an app obtains a token without a person's password, and which parts of the protocols atomos speaks and refuses |
| [PostgreSQL and the write-ahead log](postgresql.md) | how a database keeps a commit through a crash, and how the same log feeds its standbys |
| [Discovery across networks: mDNS and SSDP](discovery.md) | how devices are found on a link, why that stops at a router, and how atomos passes announcements on only as far as they can be reached |
