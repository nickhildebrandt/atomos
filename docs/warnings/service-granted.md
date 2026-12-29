# service-granted

**A service of the project's is granted more than the baseline.** ·
Category: security · Kind: [held until acknowledged](README.md#four-kinds)
-- [acknowledged in the configuration](README.md#acknowledging-a-finding),
one for each service and grant (`subject: tunnel CAP_NET_ADMIN`).

## What it says

A service in `services` is granted one thing the baseline every service
runs under leaves out: a capability by the kernel's name under
`capabilities` (`CAP_NET_ADMIN`), an address family beside its network's
under `families` (`AF_NETLINK`), or a device by its word under `devices`
(`serial`, `kvm`, `tun`). Said once for each grant, naming the line, on every machine
whose file writes it -- the owner's rule for a project's own services
(F2, 2026-12-22): exactly the rights it needs, whoever wrote it, and
every one pointed out.

## Why it is held

Each grant is power the program has whatever it does with it. A
capability lets it do what only root may -- `CAP_NET_ADMIN` reconfigures
every interface and route of the machine, `CAP_SYS_ADMIN` nearly anything
--, a family lets it reach the kernel or an interface's frames, a device
lets it speak to hardware through its driver, and `kvm` and `tun` open the
kernel's own hypervisor and network stack -- the tunnel's device carries
the machine's traffic where it likes. What
the program does with it by mistake, or by the hand of whoever takes it
over, it does with that power. The rest of the baseline holds: an account
of its own, a read-only system, no new privileges, its system calls
filtered, its native code run from the image alone.

## What to do

Grant the service what it needs and nothing more: one capability rather
than root, the device it opens rather than every device. Acknowledge each
grant with why the service needs it and why nothing narrower does -- the
digest the refusal names binds the acknowledgement to that grant and the
program it is granted to, so a grant added or changed, or the same grant
to another program, is said again. It weighs medium, and high for a
capability that comes close to root's power: `CAP_SYS_ADMIN`,
`CAP_SYS_RAWIO`, `CAP_DAC_OVERRIDE`, `CAP_DAC_READ_SEARCH`, `CAP_CHOWN` and
`CAP_BPF`, and for `kvm` and `tun`; a device that opens hardware through
its driver weighs low. Where a program asks for more than
it needs, configure it to ask less, or run it in a virtual machine.
