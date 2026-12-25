# Security policy

atomos builds the systems people run their networks, servers and desktops
on, so a weakness in it is a weakness in every machine it built. This page
says how to report one, what happens after you have, which versions are
supported, and how the weakness is disclosed.

## Reporting a vulnerability

Report a vulnerability privately, by email to the project's one contact
address:

**[info@ts13.de](mailto:info@ts13.de)**

Report it there and nowhere public. The repository on GitHub carries the
project's Git and nothing else: an issue, a pull request, a discussion or
GitHub's advisory form is not where a report is received, and one made
public there discloses the weakness before it is fixed.

What helps us act on a report:

- **The version:** the commit the weakness is in, or what
  `atomos --version` says, and for an image the version of atomos that
  built it.
- **Where it is:** the command, program, module or part of a configuration
  it is in, and the configuration that shows it, cut to the least that
  does.
- **What it allows:** who can do what they should not be able to, from
  where, and with what access to begin with.
- **How to reproduce it:** the steps, and what you saw happen.
- **Whether it is exploited:** whether you know it to be used against
  machines already.
- **Credit:** the name you want to be credited under, or that you want to
  remain anonymous.

Reports go by ordinary email; we publish no key to encrypt them with. Send
what is needed to understand and reproduce the weakness and no more: no
working exploit beyond what shows it, and no credentials, keys or personal
data of anyone.

## What happens next

1. **Acknowledgement within 7 days.** You receive an answer to your report
   within seven days of its arrival, from the same address.
2. **Assessment.** We reproduce the weakness, determine the versions and
   the machines it affects and how severe it is, and tell you what we
   found. If we judge that it is not a vulnerability of atomos, we say why.
3. **A fix and an advisory.** The fix is made in the supported versions
   below. With it, an advisory is published: what the weakness is, the
   versions it affects, its impact and severity, and what to do about it.
4. **Credit.** The advisory credits you by the name you gave, if you wish
   to be credited, and names nobody if you do not.

We keep you informed at every step until the advisory is published.

## Supported versions

atomos has not reached 1.0. Until it does, the supported versions are the
branches `develop` and `main`: a fix is made on `develop` and carried to
`main`. An image built from an older commit receives no fix of its own;
it is built again from a supported branch.

With atomos 1.0, this policy is revised.

## Coordinated disclosure

We agree with you on the date the weakness is disclosed, and until that
date neither of us publishes its details. The advisory is published on that
date, or earlier if you agree.

We handle vulnerabilities by these frameworks:

- **The Cyber Resilience Act**, Regulation (EU) 2024/2847 of the European
  Parliament and of the Council of 23 October 2024 on horizontal
  cybersecurity requirements for products with digital elements and
  amending Regulations (EU) No 168/2013 and (EU) 2019/1020 and Directive
  (EU) 2020/1828 (Cyber Resilience Act): a single point of contact for
  reporting vulnerabilities (Article 13(17)), a policy on coordinated
  vulnerability disclosure (Annex I, Part II, point (5)), and the
  reporting obligations of manufacturers (Article 14). Where a reported
  vulnerability is actively exploited, we notify it as Article 14 sets
  out -- to the CSIRT designated as coordinator and to ENISA through the
  single reporting platform: an early warning within 24 hours of becoming
  aware of it, a vulnerability notification within 72 hours, and a final
  report no later than 14 days after a corrective or mitigating measure is
  available. That notification is no publication
  and leaves the agreed date as it is. Article 14(8) asks too that the
  users the exploited vulnerability affects are informed of it and of
  what they can do to limit its impact; that notice, which gives the risk
  and its remedy and not the weakness's details, can come before the
  agreed date, and you hear of it first.
- **IEC 62443-4-1:2018**, Security for industrial automation and control
  systems -- Part 4-1: Secure product development lifecycle requirements:
  its management of security-related issues and of security updates.
