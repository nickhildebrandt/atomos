# account-id-held-by-the-image

**An account's id is held by one the image already had.** · Category:
configuration sense · Kind: [held until acknowledged](README.md#four-kinds)
-- [acknowledged in the configuration](README.md#acknowledging-a-finding),
naming the account as its subject.

## What it says

A declared account has another id than its name leads to, because an account
the image already had -- the root's, or one a package made -- holds it
([Q-125](../QUESTIONS.md#settled)). It is said once for that account, naming
it. Only the image's tree shows it, so the build raises it, before anything
is packed.

## Where it is raised

Only on a machine with a pool, where the files an account owns outlive the
image. On a machine without one, nothing an account owns is kept from one
version to the next, and an id that changes leaves nothing behind: it is not
raised there.

## Why it is held

It keeps the id it was given only while that is so: files it owns on a pool
would belong to another number if it changes.

## What to do

Rename the account, or acknowledge the warning with the reason it is fine,
naming the account as its subject:

```yaml
acknowledge:
  - warning: account-id-held-by-the-image
    subject: scanner
    digest: <the digest its refusal says>
    because: the scanner account writes nothing to the pool, only to memory
```
