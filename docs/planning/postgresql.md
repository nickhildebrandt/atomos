# PostgreSQL — how it is built

What is decided: **Debian's PostgreSQL, and no `version` field** — the major
moves with the Debian release; an image whose major differs from the cluster's
does not start PostgreSQL, names both, and leaves the data as it is
([Q-141](decided.md#q-141--postgresql)). And from the master prompt (§20): a
Unix socket only, the service listening on no port; network access only
explicitly, on a named network and with TLS; `scram-sha-256` and never `trust`;
unneeded extensions and procedural languages removed; restrictive privileges
instead of an open default schema; cut to atomos — security, and above all
performance, measured (§12e). Two things are open: what the block says
(Q-171), and what a machine without a pool does with it (Q-172).

## What Debian 13 brings

Read from the packages themselves (`postgresql-17` 17.11-0+deb13u1,
`postgresql-common` 278):

- **One major, 17**, and the layout every Debian cluster has: the
  configuration in `/etc/postgresql/17/main`, the data in
  `/var/lib/postgresql/17/main`, the socket in `/var/run/postgresql`, run by
  `postgresql@17-main.service` through `pg_ctlcluster`.
- **A cluster made at install.** The package's `configure` step runs
  `pg_createcluster 17 main` unless `create_main_cluster = off` is in
  `/etc/postgresql-common/createcluster.conf` — a file `ucf` keeps — or another
  cluster already exists. In the build sandbox that is a cluster in the image:
  made by the package's script, identical in every image built from the
  configuration, and under the pool's subvolume once that is mounted over it.
- **Access, as `pg_createcluster` writes it:** `peer` for the socket and
  `scram-sha-256` for TCP — no `trust` anywhere; `listen_addresses` is
  `localhost`, and `ssl = on` with the snakeoil certificate.
- **The unit is unconfined**: no sandboxing directive at all, `Type=forking`,
  `OOMScoreAdjust=-900`, `TimeoutStartSec=0` while recovery runs.

## What round 14 settles

The block is the machine's -- `postgres: { databases: [...] }` -- and an app
names the databases it uses, read and write or read (Q-257 a). The server is
run by units of atomos's own, Debian's programs inside them (Q-257 d):
`initdb` on the first boot that finds the data area empty, `postgres` under
`Type=notify`, its configuration and its access file written by the build
under `/etc/atomos/postgresql/`, and every line it says in the journal --
Debian's `pg_ctlcluster` writes a log file, which the journal rule forbids.
The data area is a subvolume of atomos's on the first pool, mounted at
`/var/lib/postgresql`, as Caddy's is at `/var/lib/caddy`; without a pool it
is in memory, and the build warns (Q-172).

## The order it is built in

1. **The block and its check** — Q-171 and Q-172 answered; Q-257.
2. **The module**: Debian's packages; no cluster in the image — the one the
   package's script makes is taken out again, as `ssh` takes out the host keys
   its script makes (§12a: generated, not shipped); the cluster's
   configuration written by the build — `listen_addresses = ''`, so no port
   at all, `ssl = off` until a network asks for it, the access file with
   `peer` over the socket and nothing else; the unit confined by a drop-in
   (§12), with its ceiling measured.
3. **The data, at boot**: the cluster made on the pool's subvolume when it is
   empty — the one thing a first boot does that belongs nowhere else (master
   prompt §14) — and refused, naming both majors, when a cluster of another
   major is there (Q-141). Then each declared database and its owner made
   where they are missing, every boot, and nothing ever dropped.
4. **The claims**: no port open from any network (L4, the prober); the
   socket answers; the access file has no `trust` and nothing but `peer`
   locally; each database exists with its owner; its owner connects and
   nobody else does (L3); the unit under its ceiling.
5. **Cut to atomos, measured**: `pgbench` on a booted machine before and
   after each setting — `shared_buffers`, `effective_cache_size`,
   `max_connections` against what the machine has, with the root file system
   held in memory beside it (§17) — and the extensions and procedural
   languages no declared database needs, taken out.
6. **The apps**: a connector role per app with the databases it lists, read
   or read and write, `DATABASE_URL` and libpq's variables (Q-214), each
   writing app working as the database's owner (Q-216).

Steps 1 to 6 are *built* ([the module](../modules/postgres.md)) -- step 5
measured as [0055](../measurements/0055-what-postgresql-costs.md), which kept
PostgreSQL's own memory settings -- with these
differences from the plan above: the server is run by a unit of atomos's own,
under the baseline rather than a drop-in over Debian's, and its configuration
is the build's under `/etc/atomos/postgresql/` (Q-257 d); an owner logs in as
nobody, so step 4's "its owner connects" is the apps', each as the account it
runs as -- which has to be one of its own, as the server names it.
Debian's `postgresql-17` depends on `libllvm19` for compiling queries at run
time, which `jit = off` never uses and the package cannot leave out.

## Not here

Network access — a named network, TLS from the internal CA's servers
intermediate (Q-134), `scram-sha-256` — comes after the socket-only database
works, with its own claims, as the master prompt has it "only explicitly":
how a client from outside is written is Q-264, and its certificate W5's
step 5.
Upgrading a cluster to a new major is designed when a Debian release brings
one (Q-141).
