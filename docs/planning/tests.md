# The operator's tests — how they are built

What is decided ([the test foundation](decided.md#the-test-foundation)): a
`tests:` block of typed kinds and `command`, run on the machine with no shell
(Q-147, Q-186). The catalogue, growing as needed: network -- `port`, `route`,
`ping`, `resolves` with `dnssec`, `http`, `tls`, `ntp`, `dhcp`, `mtu`,
`latency`, `throughput`; services -- `unit`, `process`, `socket`,
`journal`; files -- `file`, `directory`, `mount`; system -- `sysctl`,
`kernel`, `user`, `time`, `memory`, `disk`, `hardware`; security --
`reachable`, `encrypted`, `audit`; data -- `container`, and a kind
asking the project's CloudNativePG database (M5.9). Every kind
negatable, with a time limit, never retried, documented with an example; any
test case coverable with what is built in. How an entry is written is Q-254.

## The order it is built in

1. **The block, and what a machine answers of itself**: `command`, `file`
   (there, or holding a line), `directory`, `mount`, `unit` (running),
   `process`, `sysctl`, `kernel` (a module loaded), `user` -- each a claim
   `tests:<name>` the image carries beside the configuration's own, answered
   by the daemon once, never asked again until it holds; `not` turning it
   round; `timeout` its time limit.
2. **What is asked from outside**, by the prober from the network `from`
   names: `port`, `route`, `ping`, `resolves` (and `dnssec`), `http` (a
   status, a body that holds a line), `tls` (a certificate the world or the
   instance trusts, for the name), `ntp`, `dhcp`.
3. **What is measured**: `mtu`, `latency`, `throughput`, `memory`, `disk`,
   `time` -- each a bound the operator writes.
4. **Security**: `reachable` (what the internet reaches, nothing else),
   `encrypted` (a port speaks TLS), `audit` (the daemon's TLS checker since
   Q-249, and its SSH auditor since roadmap M4.182, which replaced
   `ssh-audit`).
5. **Data**: `postgres` (dropped 2026-12-16, below) and `container`, with W9 and W10.

Each kind is a row and an example in [the schema's page](../schema/README.md#where-your-own-assertions-fit),
whose examples are held to the schema as every page's are.

**Built:** step 1; all of step 2 -- `port` (with `network`, the network whose
address is asked), `route` (with `port`), `ping`, `resolves` (with `address`
and `dnssec`, the world's zone holding every name a test asks for), `http`
(with `status`, `contains` and `timeout`), `tls`, `ntp` and `dhcp`; and step
4 -- `reachable`, `encrypted` and `audit` (`ssh`, or a site by its name). What
is asked from outside is the prober's, which `atomos test` asks on its line
once the machine's own daemon has answered: the prober's round asks again
while the machine settles, and a test is asked once. `ping` crosses a route
that names no family, which carries an echo beside TCP and UDP (Q-255). Of
step 5, `postgres` was built -- a query as the server's superuser, answering
true or holding a text -- and is removed with the native PostgreSQL module
(**Dropped 2026-12-16**, owner, voice: PostgreSQL runs only through
CloudNativePG in k3s, Q-362, roadmap M5.9); its successor, a kind that asks
the project's CloudNativePG database, comes with M5.9. `container` waits on
W10. Step 3, what is measured, waits on how a bound is written (Q-256).

## Not here

The disturbed world (Q-187), the long run (Q-188) and the release tier
(Q-326, which took the nightly tier's place): the operator's tests run in
them, and are not them.
