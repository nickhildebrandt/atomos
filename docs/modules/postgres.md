# postgres

## Summary

The machine's PostgreSQL ([Q-141](../planning/decided.md#q-141--postgresql),
[Q-257](../QUESTIONS.md#settled)):
Debian's server and its programs, run by units of atomos's own, serving the
databases the `postgres` block declares -- through its socket, to the
account a client runs as, by `peer`, and over a network to the clients the
block names alone, each by a certificate and nothing else
([Q-264](#a-client-over-a-network)). Each database is owned by a role of its
own that logs in as nobody (Q-216), and open to no other role. The major moves
with the Debian release: Debian 13 brings 17.

What the build writes for it:

- **Debian's `postgresql`**, installed, and its own unit, `postgresql.service`,
  which runs every cluster through `pg_ctlcluster`, left disabled: that tool
  writes the server's log to `/var/log/postgresql/`, a log file the journal
  rule forbids ([§12](../../CONTRIBUTING.md)). The link its script makes
  [`apt`](apt.md#a-plain-package-brings-programs) takes back, as it takes
  back every unit a package's script enables (Q-398); the module declares
  the unit its own decision, so a build that lists `postgresql-17` as a
  plain package names this module in its
  [notice](../warnings/package-unit-disabled.md).
- **What the package's maintainer scripts made in the build sandbox, taken
  out again**: the cluster `pg_createcluster` made -- `/etc/postgresql/17`,
  `/var/lib/postgresql/17`, `/var/log/postgresql` -- which would be the same
  in every image built from the configuration, and which the server here
  makes its own of at the first boot that finds none
  ([§12a](../../CONTRIBUTING.md#12a-debians-packages-stay-debians)). The
  snakeoil key and certificate `ssl-cert` made beside it, with the link
  naming the certificate by its hash, the package facility takes out after
  every install, whoever asked for the package, and the machine makes its own
  pair at its start ([apt](apt.md#what-a-package-makes-for-one-machine)):
  the server here reads neither -- it serves TLS with the keyring's
  certificate, or not at all.
- **The server's configuration**, whole, under `/etc/atomos/postgresql/`:
  `postgresql.conf`, the access file `pg_hba.conf` and the ident file
  `pg_ident.conf`. The server reads them where the build wrote them; the files
  `initdb` writes into the data area are not read.
- **`/usr/lib/atomos/postgresql-cluster`**, which the server's unit runs
  before it: the data area of 17, `/var/lib/postgresql/17/main`, made by
  `initdb` where none is -- the one thing a first boot makes that belongs
  nowhere else (master prompt §14) -- and refused, with the server left
  unstarted, where the data area of another major is there, naming both
  (Q-141). The upgrade is designed when a Debian release brings one.
- **`atomos-postgresql.service`**: `postgres` itself, as the account
  `postgres` Debian's package makes, `Type=notify` -- up when the server says
  so -- and stopped as PostgreSQL's own documentation writes its unit: its
  fast shutdown, `SIGINT`, sent to the server alone, with as long as a
  recovery takes to start and to stop. Every line it says goes to its
  standard error, which the journal keeps.
- **`atomos-postgresql-databases.service`**, a oneshot after it, and
  `/usr/lib/atomos/postgresql-databases.sql`, which it runs as the server's
  superuser over the socket: for each declared database, the role
  `<database>_owner`, which logs in as nobody, and the database, owned by it
  -- each made where it is missing, at every boot, and nothing ever dropped --
  and every right of `PUBLIC` on the database taken away.

Where the machine has a pool, the data area is a subvolume of its own on the
first one, `atomos-postgresql`, mounted at `/var/lib/postgresql`
([`storage`](storage.md)), which the server waits for. Where it has none, the
data area is in memory, as the rest of the machine's state is, and every
build says so: `databases-in-memory` (Q-172).

## Parameters

| Field | What it decides |
| --- | --- |
| `postgres.databases[].name` | A database, and its owner, `<name>_owner`. Letters, digits and `_`, a letter first, 57 characters at most -- what PostgreSQL takes without quoting, its owner's name too -- and not `postgres`, `template0` or `template1`, which PostgreSQL makes itself |
| `postgres.memory` | Its shared buffers (Q-258): a size, `512MiB`, 16MiB at least, or a share of the machine's memory, `25%`, at most 80%. 12% where nothing says, worked out at every start by `/usr/lib/atomos/postgresql-memory` from what the kernel says the machine has -- through `getconf`, as `/proc` is hidden from the server -- in whole pages of PostgreSQL's eight kibibytes |
| `postgres.connections.concurrent` | How many may be connected at once, said as a firewall group's connections are (Q-331): `connections: {concurrent: 40}`, 1 to 10000, 100 -- PostgreSQL's own -- where nothing says. Each is a process |
| `postgres.timeout` | How long a statement may run before it is stopped: a duration, or `unlimited`, which it is where nothing says -- a migration may run long |
| `postgres.slow` | How long a statement runs before it is written to the journal with its text: a duration, or `unlimited` -- none is, where nothing says, as a statement's text may carry what a person wrote |
| `postgres.clients[].name` | A client over a network (Q-264): the role it connects as, and the name its certificate is for. A name, as every name of the configuration is, and not `postgres` -- nor any account the machine has: one declared or one Debian makes, each of which reaches the server through its socket as the role of its own name |
| `postgres.clients[].reachable_from` | The networks of the machine's it connects from, one at least: each declared, inward -- never the public one -- and with a range the image says, which the access file lets it in from |
| `postgres.clients[].databases` | What it uses: `database`, a declared database, and `access`, `write` -- the default -- or `read` |

A client's role is given `LOGIN`, the right to connect to what it uses, and:

- **as a writer** (`access: write`, the default), membership of the
  database's owner, working as it from the moment it logs in -- `ALTER ROLE
  ... IN DATABASE ... SET role` -- so what one writing client makes, another
  can change (Q-216);
- **as a reader** (`access: read`), `SELECT` on what is there and, by the
  owner's default privileges, on whatever the owner makes there after; it
  works as itself.

## A client over a network

What goes over a network goes encrypted and with a certificate alone
([Q-264](../QUESTIONS.md#settled)): a client the block names connects over
TLS 1.3 and shows a certificate for its name, and nothing else lets it in --
no password, ever.

```yaml
# notes.atomos.yaml
target: vm
vault:
  unlock: hypervisor
networks:
  - network: lab
    role: provider
postgres:
  databases:
    - name: notes
  clients:
    - name: reporting
      reachable_from: [lab]
      databases:
        - database: notes
          access: read
storage:
  pools:
    - name: data
      disks: 1
      mirrored: false
      subvolumes:
        - name: srv
          path: /srv
vm:
  pools:
    - pool: data
      size: 4GiB
acknowledge:
  - warning: pool-without-integrity
    because: the hypervisor keeps the virtual disk on redundant storage
```

What the build writes for it, beside the rest:

- **The server on the network, TLS 1.3 alone**: `listen_addresses = '*'` on
  5432, `ssl = on`, `ssl_min_protocol_version = 'TLSv1.3'`, `ssl_ecdh_curve
  = 'secp384r1'`. Its key is agreed in P-384 alone: PostgreSQL 17's
  `ssl_ecdh_curve` names one curve, which it sets as the only group, so
  neither X25519 nor the post-quantum hybrid X25519MLKEM768 can be said --
  and of the curves it can, P-384 is the strongest every client has (libpq,
  JDBC, pgx, rustls); its default, P-256, is weaker. PostgreSQL 18's
  `ssl_groups` takes the hybrid, and is set to it first when it comes
  ([decision 0066](../decisions/0066-post-quantum-key-exchange.md)). Every address,
  as one the machine is given at boot is not there to bind to before it is;
  the firewall opens 5432 on the clients' networks alone, and nowhere else.
- **A certificate for the machine's names, from the internal CA**: the
  keyring issues it at every start of the server, from the servers'
  intermediate, for `<host>.<domain>` -- as the project's resolvers answer the
  machine -- and `<host>.<subdomain>.<domain>` on each client's network it runs
  under a subdomain; its table, `/etc/atomos/credentials.d/postgres`, lets the
  server have it, which systemd puts in the server's own credential
  directory as `server.pem` and `server.key`. A year on, as every certificate
  the keyring issues, it issues another and restarts the server.
- **The authority its clients' certificates are of**, as `clients.pem`: its
  own root, beside the instance's -- PostgreSQL takes no chain short of a root
  as an anchor, and the instance's root would let in whatever any of its
  intermediates vouches for -- its key derived from the instance's root's for
  it alone, and never on the machine
  ([Q-285](../QUESTIONS.md#settled)).
- **An access file line for each of its networks**: `hostssl`, the databases
  it uses, its role, the network's range, `cert` -- its certificate verified
  and its name the role's. A client is let in from its own networks' ranges,
  and the role is given what it uses.
- **The server reaching the network**: `AF_INET` and `AF_INET6` beside
  `AF_UNIX`, and the keyring started before it.

`atomos vault postgres <client>` issues a client its certificate on the
build machine ([the command line](../cli.md#atomos-vault-verb-config)), with
its key and the instance's root, as libpq looks for them: it connects with
`host=<the machine's name> user=<client> sslmode=verify-full
sslnegotiation=direct`, from where its network lets it.

A client needs the machine to have a domain, and a vault it opens at boot
with the internal CA in it, which the build makes where it lacks it; a
network whose address the
machine is given as it joins has no range when the image is built, and is
refused -- a WireGuard access is the way in from elsewhere.

## Prerequisites

- **A database at least**: a block with none is refused.
- **A pool, to keep the data**: without one the databases are made empty at
  every boot ([`databases-in-memory`](../warnings/databases-in-memory.md)).
- **Debian 13**: the module knows each release's major, and refuses a release
  it does not know rather than guess at its paths.
- It declares [`system-file`](system-file.md), [`systemd-unit`](systemd-unit.md)
  and [`apt`](apt.md), the conventions it writes through.

## Declared ports

None, without a client. The server listens on no address --
`listen_addresses = ''` -- and is reached through `/run/postgresql` alone
(master prompt §20). The firewall opens nothing for it, and a claim from
every network holds that 5432 answers nowhere.

With a client (Q-264): 5432/tcp on each network a client connects from, and
on no other, where a claim holds that it answers nowhere still.

## Hardening

**Both units are atomos's own, under the baseline** every unit of atomos's
carries ([`systemd-unit`](systemd-unit.md)): no capability, `AF_UNIX` alone,
`ProtectSystem=strict` with the data area as the service's state directory and
`/run/postgresql` as its runtime directory, and `MemoryDenyWriteExecute`. For
that the server compiles no query at run time -- `jit = off`, since compiling
makes memory writable and then executable -- and looks for no huge pages,
which the unit's view of `/proc` does not show. The superuser is `postgres`,
by `peer`, which only the account `postgres` is: root reaches the server as
nobody, and the claims ask it as `postgres`, through `runuser`. The server's
unit scores 0.9 with `systemd-analyze security`, under a ceiling of 1.2: room
for a systemd update moving a weight. It runs in a network namespace of its
own -- a socket bound to a path is reached across one -- unless a client
connects over a network (Q-264), when it reaches the network, `AF_INET` and
`AF_INET6` beside `AF_UNIX`, and scores 1.6, under a ceiling of 2.0 of its
own. An oracle holds both units the build writes to theirs offline, and the
running machine is asked the same.

## Cut to atomos

**Checked:** 2026-10-21

What was read: [PostgreSQL 17's documentation](https://www.postgresql.org/docs/17/)
-- the server's start under systemd
([its unit](https://www.postgresql.org/docs/17/server-start.html)), its
connections and authentication, `peer` and `pg_hba.conf`
([client authentication](https://www.postgresql.org/docs/17/client-authentication.html)),
its resource settings and the JIT
([resource consumption](https://www.postgresql.org/docs/17/runtime-config-resource.html),
[JIT](https://www.postgresql.org/docs/17/jit-decision.html)), and default
privileges ([`ALTER DEFAULT PRIVILEGES`](https://www.postgresql.org/docs/17/sql-alterdefaultprivileges.html));
and Debian's packages, `postgresql-17` and `postgresql-common` 278, their
maintainer scripts and units.

- **Security**: no address listened on, the socket by `peer` alone, no
  `trust`, no password over a socket; every database closed to `PUBLIC`;
  an owner per database that logs in as nobody; each client a role of its
  own, given what it uses; the server under the baseline in a network
  namespace of its own, scoring 0.9; no key the package's scripts made left
  in the image; TLS 1.3 alone, its key agreed in P-384 because PostgreSQL 17
  can name one curve and no more -- not the post-quantum hybrid, which waits
  for PostgreSQL 18's `ssl_groups` (decision 0066).
- **Stability**: the data area made once, at the first boot that finds it
  empty, and one of another major left alone; the declarations made where
  missing at every boot and nothing dropped; the server stopped by its fast
  shutdown, given as long as a recovery takes.
- **Speed**: its shared buffers are 12% of the machine's memory where
  nothing says -- an eighth, near enough, as atomos's databases run beside
  the rest of the machine -- worked out at every start on the machine it
  starts on, from what the kernel says it has (Q-258). Four times
  PostgreSQL's own 128 MB bought a tenth more of a write load and a fifth
  more of a read load that fitted in them, for 245 MB of a 2 GiB machine
  ([measurement 0055](../measurements/0055-what-postgresql-costs.md)); the
  share is that, on that machine. No JIT, ever, and no field for one: it
  would need memory written and then run, which every unit here forbids. No
  huge pages.

What it costs: 93 MB of image and 112 MB of memory at rest, 150 MiB of the
package's installed size LLVM and Z3 for the JIT that is off -- kept, as
Debian ships them (Q-258): a package a build changes is no longer the one
Debian tested.

## Tests

| Claim | Level | What is asked |
| --- | --- | --- |
| `postgres:installed` | L1 | `/usr/lib/postgresql/17/bin/postgres` is there: the major the module took from the release is the one the image has |
| `postgres:socket_only` | L1 | The configuration says `listen_addresses = ''`. Broken by its content replaced |
| `postgres:peer_only` | L1 | Every line of the access file that is not a comment is `local all all peer`. Broken by a line that lets every host in by `trust` |
| `postgres:tls_only` | L1 | With a client, in place of `socket_only` (Q-264): the configuration says `ssl = on`, TLS 1.3 at least and its key agreed in P-384 (`ssl_ecdh_curve = 'secp384r1'`, decision 0066). Broken by its content replaced |
| `postgres:certificate_only` | L1 | With a client, in place of `peer_only`: every line of the access file that is not a comment or empty is `local all all peer`, or `hostssl` from a range by `cert`. Broken as `peer_only` is |
| `postgres:audited/<network>` | L4 | With a client from the network: the server there, met over PostgreSQL's direct TLS (ALPN `postgresql`) by the prober's TLS checker, holds as every TLS server of the machine's does (Q-249) -- TLS 1.3 alone, the key agreed in P-384 with a client that offers the post-quantum hybrid, the one curve PostgreSQL 17 is told (decision 0066), no short tag nor weak group, a certificate for the machine's name there, chained to the instance's root. Broken by 5432 dropped there |
| `postgres:reached/<client>/<network>` | L4 | From the client's network, as the client: met over PostgreSQL's direct TLS with a certificate `atomos test` issues it as `atomos vault postgres` does, the server's certificate verified for the machine's name there against the instance's root, the client is let into the first database it uses and is who it says: `session_user` is its role. Broken by the role told it may not log in |
| `postgres:strangers_refused/<network>` | L4 | With a client from the network: a stranger that says it is that client and shows no certificate makes its handshake and is refused at its start, by an error of PostgreSQL's class 28 that names its certificate. Broken by `trust` in place of `cert`, and the access file read again |
| `postgres:answers` | L3 | The server answers over its socket, asked by its superuser. Broken by stopping it |
| `postgres:database/<name>` | L3 | The database is there, owned by `<name>_owner`. Broken by renaming it |
| `postgres:closed/<name>` | L3 | `PUBLIC` has no right on the database. Broken by giving it the right to connect |
| `postgres:memory` | L3 | The server's shared buffers are what the configuration gives, in its pages: a size, or its share of what the kernel says the machine has, worked out as its start works it out. Both are said where they differ. Broken by another set where the server keeps its own, and the server started anew |
| `postgres:connections` | L3 | The server takes as many connections as the configuration gives. Broken as `memory` is |
| `postgres:timeout` | L3 | A statement may run as long as the configuration gives, in milliseconds, 0 for no limit. Broken by another set, and the configuration read again |
| `postgres:slow` | L3 | A statement is logged after as long as the configuration gives, -1 for never. Broken as `timeout` is |
| `postgres:no_port/<network>` | L4 | 5432 does not answer from the network, asked by the prober. Broken by a listener there, ahead of atomos's rules |
| `postgres:writes/<client>/<database>` | L3 | A writer's role is a member of the database's owner (Q-264). Broken by taking the membership away |
| `postgres:reads/<client>/<database>` | L3 | The owner's default privileges give a reader `SELECT` on what it makes. Broken by taking them away |
| `postgres:kept` | L3 | Where the machine has a pool: the data area's subvolume is mounted at `/var/lib/postgresql`. Not broken: the server holds it open |
| `hardening:confined/atomos-postgresql.service`, `hardening:running/atomos-postgresql.service` | L3 | The server runs, under its ceiling |

The module's tests, `crates/atomos-modules/tests/postgres.rs`:

- **The oracle**, `postgresql_reads_what_the_build_writes_and_declares_each_database`:
  the configuration, the access file and the declarations an in-process build
  writes, given to Debian's own `initdb`, `postgres` and `psql` in a directory
  of the test's own, as the account that runs the test. The server starts on
  the configuration and listens on no address; the declarations run twice,
  the second time changing nothing; each database is owned by its owner, no
  owner logs in, and a role nobody granted anything has no right to connect.
  The `mechanism` stage runs it. It found that the files every module writes
  begin with a `#` comment, which SQL does not read: the declarations carry a
  header of their own. And `each_client_works_in_its_database_as_it_is_given`: the
  declarations for a writing and a reading client, run by the server, and
  each client's role logged in -- by `trust` over the socket in the test's
  copy of the access file, as the certificate would need the test to be
  each client: the writer works as the owner and makes a table; the reader
  reads it, as itself, and may not write it. And `systemd_analyze_scores_the_server_under_its_ceiling`: the server's
  unit as the build writes it, scored offline.

The golden copies are `tests/golden/postgres/`. On a booted machine, the kept
machine of `atomos_test_opens_a_copy_of_the_vault_and_never_the_operator_s`
declares a database on its pool: every claim above held, broken and mended
-- and held again after the machine lost its power with the server running,
its reset button pressed, which the server's own recovery brings the data
back from. And the machine of `a_machine_serves_its_database_to_the_office_by_a_certificate_alone`
names a client from the office (Q-264): the server audited there over its
direct TLS, a stranger refused and the client let in with its certificate,
held, broken and mended, with the rest.

## Pitfalls

**A database is made, never dropped**: one taken out of the block stays in the
data area, with its owner, until somebody drops it by hand. The block says
what must be there, not what must not -- and so does a client's list: a
database it no longer names keeps the rights it was given until they are
taken away by hand.

**Root is nobody to the server**: `psql` as root is refused, by `peer`, as no
role is called `root`. `runuser -u postgres -- psql` is the superuser.

**A client's certificate is not taken back** (Q-264): the server keeps no
list of the ones it refuses. A client taken out of the block is let in no
more -- its role keeps no line of the access file -- and one whose key is
lost is renamed, which a certificate for the old name does not answer to.
Each certificate lasts as long as `atomos vault postgres` said, a year
unless it said otherwise.

**A client's server restarts once a year**: the keyring issues the server's
certificate again a month before it ends, and restarts the server to take
it, which ends the connections there are.

**The data of another major is left alone**: an image of a later Debian
release, booted on a pool with 17's data area, does not start the server and
says so in the journal; nothing converts it.

## Example

```yaml
# notes.atomos.yaml
target: vm

postgres:
  databases:
    - name: notes
    - name: archive

storage:
  pools:
    - name: data
      disks: 1
      mirrored: false
      subvolumes:
        - name: srv
          path: /srv

vm:
  pools:
    - pool: data
      size: 4GiB
acknowledge:
  - warning: pool-without-integrity
    because: the hypervisor keeps the virtual disk on redundant storage
```

## See also

- [The plan](../planning/postgresql.md), and what round 14 settles there.
- [`storage`](storage.md), which mounts the data area's subvolume.
- [`databases-in-memory`](../warnings/databases-in-memory.md).
