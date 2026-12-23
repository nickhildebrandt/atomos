# database-password

**A database takes a password from an outside system.** · Category:
security · Kind: [held until acknowledged](README.md#four-kinds) --
[acknowledged in the configuration](README.md#acknowledging-a-finding).

## What it says

A database writes `password_authentication: scram-sha-256`: an outside
system -- one that is no workload of the project -- reaches it with a
password, SCRAM-SHA-256 inside TLS, from the networks its `reachable_from`
names (DAS-206, [database access](../database/access.md)). It is raised at
that line, about the database, which the acknowledgement names as its
`subject`. A workload of the project never takes this way: it reaches its
database by its certificate, and a database a workload refers to refuses a
password.

## Why it is held

A certificate proves who connects with a key that never leaves its machine,
and is renewed and revoked by the project's authority. A password is a
secret the outside system keeps somewhere, which may be copied, phished or
leaked from that system's configuration, and is valid wherever it is
presented until it is changed.

## What to do

Give the outside system a client certificate where it can present one; or
acknowledge it in the project's file with the reason:

```yaml
acknowledge:
  - warning: database-password
    subject: reports
    digest: <the digest its refusal says>
    because: the accounting suite connects with a password alone; its vendor offers no client certificate
```
