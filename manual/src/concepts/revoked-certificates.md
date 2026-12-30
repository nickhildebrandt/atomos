---
type: explanation
area: security
---

# Revoked certificates

A certificate whose key was stolen stays valid until it expires, unless
whoever checks it learns that it was revoked. Every atomos machine keeps
one list of revoked certificates, and every program of atomos asks it each
time it opens a TLS connection. This page explains where the list comes
from, what the check does with its answer, and which programs do not ask
it.

This page builds on [Certificates and TLS](../foundations/cryptography/certificates-and-tls.md)
and [Trust and keys](trust-and-keys.md).

## Where the list comes from

The list has two parts, each from its own authority:

- **The public web's revocations**, from Mozilla, in two parts. CRLite
  holds every revocation of every logged, unexpired server certificate that
  an authority in Mozilla's root program issued; OneCRL holds the revoked
  intermediate authorities. Mozilla signs both, and every machine
  checks Mozilla's signature itself, whoever served the files. A
  project's router fetches them twice a day and serves them to the
  project's machines, so that those machines never contact Mozilla for
  them; a machine outside any project fetches them from Mozilla itself.
  Every image is to carry the list of the day it was built, so that a new
  machine refuses revoked certificates from its first start.
- **The project's own certificates**, from the project's admission
  register: a table of the keys the register holds admitted and unlocked.
  A certificate of the project's authority whose key the table does not
  hold is refused, whether the register revoked it, locked its device or
  never admitted it. The table holds the keys of the project's
  administrators and the update receivers' keys too.

The fetching, the image's copy and the register's table are not built yet.
Until they are, a machine has no list and no table, and the check answers
every chain *not known*: it refuses nothing, and so locks no administrator
out.

Each program says so once in the journal -- `revocation-list-missing`
where the machine has no list, `revocation-list-late` where its list is
late, `revocation-list-unreadable` where the list's file was cut short or
written over in place after the program read it -- with what to do, and
`revocation-list-current` once a current list arrives. A program never
refuses the server it fetches newer lists from for want of a list, and
never takes an answer from a file it can no longer trust: a certificate it
can no longer look up is taken as not known, not as not revoked. A part
that does not read when it changes -- a list, the register's table, the
project's root -- is said by `revocation-part-unread`, the part read before
it answering on; a program whose source can no longer wait for new lists
says `revocation-source-ended`, and takes them again once restarted.

Nothing is asked over the network while a connection is opened: the check
reads the list on the machine. When a new list or table arrives, the
programs take it at their next connection. A connection that is already
open is not judged again yet: it keeps the answer of its handshake until it
closes. Judging open connections again, and closing those that are then
refused, is not built yet.

## What the check answers

Every TLS connection of atomos asks once the certificate chain is found
valid. The answer is one of three:

| Answer | What happens |
| --- | --- |
| Revoked | The connection is refused. The other end hears TLS's `certificate_revoked` alert, and the error names the certificate, who said it is revoked and as of when. |
| Not revoked | The connection is made. The answer says as of which list or table. |
| Not known | The connection is made, and the answer says why: the certificate is newer than the list, it was not logged, its issuer is not in the list, it ends at an organisation's own root, or the machine has no list yet. |

A list that is late -- its newest part more than 36 hours old -- and a
table that has not been confirmed for fifteen minutes are said by the
answer that rests on them, which names which of the two is late. Neither
is enforced: a late list is still right
about everything it lists, and refusing every connection would cut off a
machine that was offline.

## A server's own certificate

A server's clients refuse its certificate once it is revoked, so a server
asks the list about its own certificate too, to say so before its clients
fail. The time service's NTS server does this when it starts and at each
new list or table. It says each change in the journal:
`time-server-certificate-revoked` when its certificate is revoked,
`time-server-certificate-standing` when it stands again, and
`time-server-certificate-unfollowed` when it cannot follow the list. It
goes on serving a revoked certificate: refusing would take the time from
every client at once, and its clients refuse it by themselves. The
machine's status does not show these yet, and the other servers of atomos
do not ask about their own certificates yet.

## What does not ask the list

The check is in atomos's own TLS code, so it covers every program of
atomos and nothing else. These verify certificates with their own code and
do not ask it:

- **Programs in containers**: the makers' images a project runs, such as
  KubeVirt and PostgreSQL, and every workload. atomos's own programs in a
  container ask the list only where the container is given the machine's
  list, which no container is yet.
- **The cluster itself**: k3s and containerd verify the cluster's and the
  registries' certificates with their own code.
- **Chromium**, the browser engine: it asks the same list through a seam of
  its own, which is built separately.
- **Kea's link between a router pair**, which checks no revocation at all;
  the pair is protected by its firewall rule and by rotating the pair's
  secret.
- **Unbound**, where it forwards queries over TLS, and **NetworkManager**,
  where a network asks a device for its certificate.
- **A computer that is not atomos**, such as an administrator's laptop
  running the command line: it has no list, so its connections are
  answered *not known*.

Two connections of atomos's own are not asked either, each for its
reason: a device on the local network that a person confirmed by its key,
whose certificate no authority issued and so no list can name; and the
security check's handshake that asks a server which versions and
algorithms it still accepts, which verifies nothing.

Two kinds of certificate are outside the list's reach even for atomos's
programs: client certificates of public authorities, and certificates of
an organisation's own authority until that authority's revocation lists
are configured. Both are answered *not known*, with the reason.

## Related

- [Certificates and TLS](../foundations/cryptography/certificates-and-tls.md)
- [Trust and keys](trust-and-keys.md)
- [Trust, keys and updates](trust-keys-and-updates.md)
