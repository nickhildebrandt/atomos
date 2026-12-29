# service-as-root

**A service of the project's runs as root, an administrator of the
machine.** · Category: security · Kind: [held until
acknowledged](README.md#four-kinds) -- [acknowledged in the
configuration](README.md#acknowledging-a-finding), one for each service
(`subject: tunnel`).

## What it says

A service in `services` writes `root: true`, and runs as root rather than
as an account of its own. Said once for the service, naming the line, on
every machine whose file writes it.

## Why it is held

Root is the machine's administrator, whatever capabilities it holds: a
process of root's that reaches systemd's socket or the system bus is
obeyed as one, and starts what it asks for outside every confinement. So
a service that runs as root is full root, and its unit says so. Its
capabilities stay those it is granted and the rest of the baseline holds
-- a read-only system, no new privileges, its system calls filtered, its
code run from the image alone, a process namespace of its own -- which
keeps what it does by mistake narrower than what it may do on purpose.
The owner's rule (F2, 2026-12-22): full root only where narrower rights
provably do not do, as a finding acknowledged with its reason. atomos's
own services never run as a project's root: each of theirs is a case
argued one by one (CONTRIBUTING §12b, Q-220).

## What to do

Grant the capabilities, families and devices the program needs instead
([`service-granted`](service-granted.md)), and give it the files it
writes through its state directory: what it keeps is its account's. Only
where a program will not run as anybody but root, and nothing narrower
does, acknowledge it, saying what needs root and why no grant does. The
acknowledgement binds the service and its program: another program run as
the same service is said again.
