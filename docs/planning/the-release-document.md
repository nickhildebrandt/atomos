# The release document

> **2026-12-23:** this design takes the place of the one of 2026-12-16
> (Q-504; a research of that date, not in this repository),
> whose typesetter, archival PDF form and print profile the owner withdrew
> on 2026-12-23 07:42 ([decision
> 0314](../decisions/0314-the-release-document-a-signed-archive-of-json-and-html.md)).
> What of it still stands is carried here: the split by kind of data, the
> model as the one source with its collectors, the two digests, "never an
> empty field", pseudonymous by default, the failure policy, the verdict
> ladder, the compliance mappings as tested data, the emergency procedures
> tied to fault-catalogue lanes, the issue kinds, the evidence package and
> the semantic diff. Its table of contents and its form are replaced by
> §3 and §5 to §8 below. The roadmap rows' sources that read
> "release-document §6.2" with a block (D5 to D13) name that research's
> block plan, not a section of this page.

23 December 2026 · design, written before it is built · roadmap M14.1,
M14.3, M14.25 to M14.34, M14.52 to M14.54, M7.25, M17.10 · every roadmap
row's place in the document: [the placement](the-release-document-placement.md)

The owner's decision (voice, 2026-12-23 07:42): "Typst goes completely.
Every release's project document is JSON and HTML, signed, interactive,
complete in content -- what standards demand and what is planned, each
thing only once it is built; printing does not matter." Q-504 (2026-12-16)
stands for the rest: one document per release, generated and signed
automatically, complete, its diagrams automatic, Grafana and the document
split by kind of data, project metadata mandatory, emergency contacts
optional, no right to confirm it inside atomos, the full scope before 1.0.
*Complete in content* names the whole: the stored document and, for what
Q-489 keeps out of it, the names annex of an export (M14.33) -- decision
0314, point 1, amended 2026-12-26.

## 1. What the document is, and what it is not

| It is | It is not |
| --- | --- |
| The **signed planned state of one published version**: what the configuration says, what the build derived and analysed, and what the ledger records at a named checkpoint | A copy of Grafana. Time series, history, logs and the live topology stay there |
| **Verdicts observed when it was issued**, each with its time and its source (the plane, or the publishing command line's attested read-out) | A second monitoring system. A verdict is evidence at one time, never a series |
| **Self-contained**: legible with no server, no network and no atomos, from one file | A manual. Concepts link to the manual of the same atomos version; only the project's own facts are written out |
| **Derived**: every sentence comes from the model | Hand-written. Nobody edits the page; the only free text is the project's metadata |
| **Verifiable by anyone**: signature, ledger inclusion, byte-exact reproduction | Trusted because of where it was found |

**Issues.** Every issue is signed and recorded in the ledger:

| Issue | When | Who renders and signs | Observed part |
| --- | --- | --- | --- |
| `release` | At every `atomos publish`, the plane's security rebuilds of a version included | The command line with the publisher's key (image projects); the plane (managed projects, Q-511) | The state at publication |
| `periodic` | On the plane only; at a cadence written on the plane, `atomos init` recommending monthly (decision 0100: no implicit choice) | The plane | The state on that date: what an auditor samples, evidence of operation between releases (ISO/IEC 27001 9.1) |
| on demand | `atomos doc --at <checkpoint>` | Whoever runs it; signed only if stored | The state at that checkpoint |

The document history (Appendix G) is read from the ledger's acts.

**Draft.** The design part of a proposed version is rendered for the
reviewer, marked as a draft, never signed or stored, so that the administrator's
review before publishing is a review of the document the release will
carry.

## 2. Sources

| Code | Source | Without the plane |
| --- | --- | --- |
| **CFG** | The configuration at the version, resolved and derived | yes |
| **ANA** | The build's analyses: the risk analysis and its findings with their acknowledgements (0154), the protection matrix, the capability catalogue's triggers, derived defaults | yes |
| **KEY** | The key register: every key's class, holder, algorithm, lifetime, rotation, revocation and loss path; public fingerprints only | yes |
| **SBOM** | The build's CycloneDX bill per image and its vulnerability step | yes |
| **TST** | The build's test evidence: every claim and breaker run, with its lane and result | yes |
| **LED** | The project ledger at the checkpoint: versions, approvals, publishes, administrators' acts and rights, recovery acts, vault writes by name, directory acts (pseudonymous), incidents, brake blocks, erasures by count and reason class | yes |
| **DIR** | The device directory, as pseudonymous counts and classes | yes |
| **OBS** | Verdicts observed at the checkpoint: attestation, drift, versions running, last backup and its last integrity verification (no restore drill runs in operation, Q-386), certificate expiry, pending security updates; from the plane's stores, or from the command line's attested read-out of the machines it reaches; the unreached listed as "not observed" | partly |
| **PREV** | The previous `release` issue's model | yes |
| **MAN** | The manual of the same atomos version: the glossary from `manual/terminology.yaml`, version-pinned links | yes |
| **DOC** | The project's metadata: the organisation, classification label, contacts by role, locations | yes |
| **MAP** | atomos's own mapping tables, mechanism to control, per framework, tested against the pinned catalogues | yes |

**Never an empty field** (Q-461): every field holds a value or a stated
reason ("not observed: no plane, machine unreachable at <time>"). A chapter
that does not apply is one row of the "not applicable" table with its
reason, never an empty chapter. **A section is rendered only once its
feature is built**: the document never states as present what is not
built, and it carries no list of what is planned.

## 3. The table of contents

Four readings of the roadmap of 2026-12-23 read all of its 1,398 row ids
and placed the 672 that belong in a project's document, each once per
chapter, rows merged into or superseded by another left out (1,157
placements; with the rows M14.52 and M14.54 added since, 1,162: [the
placement](the-release-document-placement.md)),
and a fifth read what each standard asks of documented information. The
gaps both found are chapters 5, 7, 18, 19, 24 and 32 and Appendices I and
J.

**The reader's way.** The first page leads to verdict boxes, the boxes to
chapters, the chapters to the full tables (Appendix C). Every chapter
opens with its verdict (word and drawn shape), then its overview figure,
then the details, then its sources. Every number on the first page is a
link. A chapter that describes and judges nothing carries "Stated", and
no chapter with a judgement may.

### 3.1 Front matter

| Part | Contents | Source | Norm |
| --- | --- | --- | --- |
| **First page** (the organisation's language) | Overall verdict; key figures, each a link; the changes in five lines; the next deadlines; the largest risks; the emergency entry; "is this document genuine?" (key fingerprint, model digest, short code, how to check); the reading path | ANA, OBS, KEY, PREV, LED, DOC | ISO/IEC 27001 7.5.3 a); BSI 200-4 (emergency entry) |
| **Document control** | Identification, model, design and observation digests, renderer, author, approval, signature, classification, distribution, personal data; the "not applicable" table with reasons; how to read; the atomos release in use (version, signature, independent rebuild); companion reports (M17.10) | LED, CFG, DOC | ISO/IEC 27001 7.5.2, 7.5.3; BSI 300-1 §2.9 (Dokumentenlenkung); (EU) 2024/2690 1.1.1(h), 12.4.1; CRA Annex VII (retention) |

### 3.2 The chapters

The rows named are examples; every row is in the placement.

| # | Chapter | States | Source | Rows | Norms |
| --- | --- | --- | --- | --- | --- |
| | **Part I: Summary** | | | | |
| 1 | Overall verdict and key figures | The ladder *Sound · Sound with acknowledged weaknesses · Attention needed · Not verifiable*; a verdict per area | ANA, OBS, KEY | M14.3, M17.6, M17.17, M17.29, M21.24 | ISO/IEC 27001 9.1; NIS2 21(2)(f) |
| 2 | Changes since the previous release | Semantic diff by chapter; migrations applied | PREV, LED | M3.23, M3.126, M9.16, M14.32, M16.1, M16.2 | ISO/IEC 27001 A.8.32, A.8.9; (EU) 2024/2690 6.3, 6.4; IEC 62443-2-1 CM 1.3-1.4; Grundschutz++ configuration history |
| 3 | Approvals, change record, operational events | Author, approvers, plan digest, publish act; velocity brake; recovery-key uses; refused lossy changes; the release chain | LED | M3.113, M4.20, M4.56, M9.16, M9.39, M19.23 | ISO/IEC 27001 A.8.32; NIS2 Art. 20; IEC 62443-3-2 ZCR 7 (input) |
| | **Part II: Architecture** | | | | |
| 4 | System context and operating model | Scope and boundary; central facilities (plane, CA, Identity, Grafana, hubs, S3); external interfaces; project kind; update and alert paths | CFG, ANA | M3.38, M9.23, M9.56, M7.6, M21.14 | ISO/IEC 27001 4.3; IEC 62443-3-2 ZCR 1; BSI 300-1 §3.1; BSI 200-2 A.1 |
| 5 | Sites, rooms, physical security, interfaces a person can reach | Rooms per machine, power; the rooms' physical security as the site's own documentation says it; USB and DMA admission, the firmware setup lock | CFG, DOC | M9.31, M12.64, M12.68, M4.98, M4.99, M21.40 | ISO/IEC 27001 A.7 (input), A.7.10, A.8.1; (EU) 2024/2690 13; Grundschutz++ target objects (rooms) |
| 6 | Machines and hardware | Hardware binding, requirements, firmware and drivers, attestation state, lifecycle and warranty, power profile and energy | CFG, LED, OBS | M3.14, M3.51, M17.3, M17.13, M17.39, M19.16 | ISO/IEC 27001 A.5.9; IEC 62443-3-3 SR 7.8; (EU) 2024/2690 12.4; BSI 200-2 A.1 |
| 7 | Storage and data at rest | Pools, layouts, what each survives, encryption, headroom, state register, S3 durability | CFG, OBS | M19.7-M19.34, M23.6, M23.8 | ISO/IEC 27001 A.8.24, A.8.13 (input); (EU) 2024/2690 6.7 |
| 8 | Network topology | Per site the layer-3 plan (bus figure), layer 2, WAN lines and failover, site links, VPN, wireless | CFG, ANA, DIR | M21.1, M21.10, M21.11, M5.5-M5.8 | ISO/IEC 27001 A.8.20; (EU) 2024/2690 6.7.2(a); IEC 62443-2-1 NET 1.2; Grundschutz++ network plan; BSI 200-2 A.1 |
| 9 | Networks, addressing, names, time | VLANs, prefixes, IPv6, admission (802.1X, MAB), DHCP, DNS (zones, DoT upstreams), NTP and NTS, public names and ACME | CFG, OBS | M3.11, M3.26, M3.55, M21.8, M21.13 | ISO/IEC 27001 A.8.22, A.8.17; IEC 62443-3-3 SR 5.1 |
| 10 | Protection matrix | Machine × network × flow class × layer, each present cell naming the test that proved it | ANA, TST | M5.69, M3.47, M21.24, M21.29 | IEC 62443-3-3 SR 5.1-5.2; ISO/IEC 27001 A.8.20-A.8.22 |
| 11 | Firewall: zones and conduits | The zones-and-conduits figure (IEC 62443-3-2), every allowed flow, exposure to the internet, SYN proxy and limits, NAT, threat feeds, IDS and IPS, DNS allowances | CFG, ANA | M3.28, M4.55, M5.45-M5.79, M21.19, M21.20 | IEC 62443-3-2 ZCR 3, ZCR 6; ISO/IEC 27001 A.8.20-A.8.23; Grundschutz++ firewall rules; (EU) 2024/2690 6.8 |
| 12 | Services, applications, dependencies | Every service: where, exposed to whom, certificate, data, backup; modules and why present; Kubernetes, VMs, databases, mail, printing; the impact table; the chain application → system → network → room | CFG, ANA | M3.60, M3.107, M3.125 | BSI 300-1 §3.2; BSI 200-2 A.1; (EU) 2024/2690 2.1.2(d) |
| 13 | Identity, access and rights | Administrators as `Admin #n` (rights, scope, key kind, expiry, fingerprint); recovery key; the owners against the project's scale; brake; roles; elevation; SSH; Identity (pseudonymous counts, single sign-on, passkeys); device directory | LED, CFG, DIR | M3.34-M3.36, M4.19 | ISO/IEC 27001 A.5.15-A.5.18, A.8.2, A.8.5; NIS2 21(2)(i)(j); IEC 62443 FR 1-2; Grundschutz++ rights inventory |
| 14 | User endpoints and workplaces | Images and apps per workplace; disk encryption; screen lock; login and password policy; passkeys; removable media; portals and confinement; kiosk | CFG, SBOM | M6.27-M6.30 | ISO/IEC 27001 A.8.1, A.8.7; (EU) 2024/2690 6.7.2(f) |
| | **Part III: Trust** | | | | |
| 15 | Cryptography: policy, keys and certificates | The policy in force and declared exceptions; the key and certificate register (class, holder, algorithm with its post-quantum status, lifetime, rotation, revocation, loss path); the CA hierarchy; Secure Boot keys; update signing; the expiry timeline | KEY, CFG, LED, OBS | M4.12-M4.31, M20.5 | ISO/IEC 27001 A.8.24; (EU) 2024/2690 9.2; NIS2 21(2)(h); IEC 62443-3-3 SR 1.8, 1.9, 4.3; Grundschutz++ public-key directory |
| 16 | Vault (never a secret) | Compartments and entries by name and kind; recipients; seals; escrow; stated limits | KEY, LED | M4.18, M4.46, M4.57, M20.4 | ISO/IEC 27001 A.5.17, A.8.24 |
| 17 | Platform integrity | Secure Boot, measured boot and attestation, dm-verity, A/B slots, reproducible images, PCR policy, dbx level | TST, OBS | M2.7-M2.14, M4.26-M4.32 | ISO/IEC 27001 A.8.7, A.8.19; IEC 62443-3-3 SR 3.4, 3.14; CRA Annex I |
| 18 | Hardening and attack surface | What listens from outside each machine; confinement and service classes; kernel hardening; the hardening claims | ANA, TST | M4.9, M4.33, M4.76, M4.97, M5.88, M19.44 | IEC 62443-3-3 SR 7.7; IEC 62443-2-1 COMP 1.1; CRA Annex I Part I; (EU) 2024/2690 6.7.2(f) |
| 19 | Build provenance and supply chain | Sources and their pinned keys, the build environment, provenance, double builds | SBOM, TST | M4.10, M9.36, M15.4-M15.46 | ISO/IEC 27001 A.5.19-A.5.22; NIS2 21(2)(d); (EU) 2024/2690 5.2, 6.1 |
| | **Part IV: Operations** | | | | |
| 20 | Backup and restore | Per dataset: need, generations, targets, Object Lock, encryption; the last good backup; the last restore test before publish, its measured duration, and the newest restorable point | CFG, ANA, OBS, TST, LED | M19.4-M19.7, M23.15 | ISO/IEC 27001 A.8.13, A.5.30; (EU) 2024/2690 4.2; IEC 62443-3-3 SR 7.3-7.4; Grundschutz++ backup concept |
| 21 | Updates, migrations, rollback | Paths, waves, automatic security updates, A/B with boot assessment, migrations applied, support periods; observed versions and lag | CFG, OBS, LED | M4.41 | ISO/IEC 27001 A.8.8, A.8.32; (EU) 2024/2690 6.6; CRA Annex II (7)(8) |
| 22 | Resilience, degradation, single points of failure | Fault classes and reactions; degraded modes; cut sets of order 1 and 2 from atomos-graph; HA and quorum; power | ANA, CFG, TST | M3.107, M21.11, M23.10-M23.17 | ISO/IEC 27001 A.5.29-A.5.30, A.8.14; (EU) 2024/2690 2.1.2(d), 4.1 |
| 23 | Monitoring, logging, alerting | Stores and retention; the logging matrix per asset ((EU) 2024/2690 3.2.3 a-l); sealed journals; alert paths; silence detection; time sources | CFG | M4.46 | ISO/IEC 27001 A.8.15-A.8.17; (EU) 2024/2690 3.2; IEC 62443-3-3 SR 2.8-2.11, 6.1-6.2; Grundschutz++ detection concept |
| 24 | Observed state at the checkpoint | Attestation, drift, versions running, presence, the sealed journals' verification; the unreached as "not observed" | OBS | M14.3, M17.6, M17.17, M17.18, M17.31 | ISO/IEC 27001 9.1 |
| | **Part V: Risk and evidence** | | | | |
| 25 | Risk analysis, choices, acknowledged weaknesses | Size and risk class with inputs; protection need per machine; every acknowledgement (who, as `Admin #n`; until when; what it opens; its why in an export's names annex, M14.33, as decision 0314 point 1 amended 2026-12-26 has it); written choices beside recommendations; stated residuals | ANA, LED | M3.6, M3.52, M3.54, M5.69 | ISO/IEC 27001 6.1.2, 8.2-8.3; BSI 200-3 (inputs); IEC 62443-3-2 ZCR 5 |
| 26 | Compliance mappings | ISO/IEC 27001 Annex A as input to the Statement of Applicability, with ISO/IEC 27002's attributes as filters; IEC 62443-3-3 SL-C per zone, 3-2's ZCRs; IEC 62443-2-1's elements not mapped, as no data set of atomos maps them and the standard is not had; Grundschutz++ by requirement (OSCAL, pinned), with its document types and target-object categories; BSI 200-2's structure analysis (A.1) and the protection needs atomos models (part of A.2), its modelling (A.3) and IT-Grundschutz check (A.4) waiting for the compendium's modules (the block kompendium, roadmap M4.8); NIS2 21(2), (EU) 2024/2690, § 30 BSIG; the GDPR's Article 32 measures; the CRA's Annexes II and VII as an index | MAP, ANA, TST, LED | M14.30, M4.8, M17.30 | all of them; each row: applicability, implementation, evidence, status |
| 27 | Data protection | Stores of personal data, recipients, retention, pseudonymisation, erasures; the inputs to Art. 30(1)(d)-(g) and Art. 35(7)(a)(d) | CFG, LED | M3.120, M7.5, M12.63-M12.67, M21.8 | GDPR 5(2), 25, 30, 32, 35 |
| 28 | Software inventory, SBOM, vulnerabilities | Per image a summary; the bills in `sbom/` (TR-03183-2 v2.1.0's fields); vulnerabilities against the bill, VEX; end-of-support dates | SBOM, OBS | M2.6-M2.11, M4.1-M4.6, M17.28 | TR-03183-2; CRA Annex I Part II, Annex VII 2(b); ISO/IEC 27001 A.8.8; Grundschutz++ vulnerability register |
| 29 | Licences and notices | SPDX summaries; non-free firmware and why; feed terms; the full notices | SBOM, CFG | M3.76, M3.77, M12.81 | ISO/IEC 27001 A.5.32; CRA Annex VII |
| 30 | Test evidence | Every claim and breaker of the build by requirement; the project's own tests | TST | M0.128-M0.129, M3.16, M21.24 | ISO/IEC 27001 9.1, A.8.29; (EU) 2024/2690 6.5.2(c); CRA Annex VII (6) |
| | **Part VI: Procedures** | | | | |
| 31 | Operating procedures | The project's half of every routine procedure; the generic half links the manual | CFG, MAN | M19.22-M19.38 | ISO/IEC 27001 A.5.37; Grundschutz++ operating manual; CRA Annex II (8) |
| 32 | Incident readiness and incident record | NIS2 entity, reporting clocks, contacts by role, incidents opened and closed, exercises, evidence capture | LED, DOC | M4.42-M4.45, M4.51, M4.53 | NIS2 21(2)(b), Art. 23; § 32 BSIG; CRA Art. 14; GDPR 33 |
| 33 | Emergency | The first hour; scenarios (plane, CA, Identity, WAN, administrator key, vault, router, site, compromise, power); restart plans per machine with their order, dependencies and measured durations; the survival clock; decision trees | CFG, ANA, KEY, DOC, TST | M4.47-M4.50, M10.22, M14.31 | BSI 200-4 (restart plans, immediate measures); (EU) 2024/2690 4.1.2; ISO/IEC 27001 A.5.29-A.5.30; Grundschutz++ emergency manual |

**The survival clock** (chapter 33) is a table derived from the
configuration and the key register, sorted by the shortest deadline: what
runs out, and when, without the plane (update manifests, checkpoint
freshness, renewals), the CA issuer (certificates by their lifetime), the
WAN (NTS cookies, threat feeds at the end of their belief period, public
ACME renewals, replication backlog), the administrators (their keys'
expiry), DHCP state (lease times) and time (the checks that need a sane
clock).

### 3.3 Appendices

| | Appendix | Contents |
| --- | --- | --- |
| A | Glossary | From `manual/terminology.yaml`, only the terms the document uses |
| B | Legend | Verdict marks and diagram classes in words |
| C | Full tables | Every address, reservation, flow, register row, dataset and mapping row |
| D | Evidence index | Every claim, ledger position, build id and digest cited |
| E | The model and its schema | `atomos.doc/1`, `urn:atomos:schema:doc:1`, how to read `model.json` |
| F | Verification | With atomos and without: the four OpenSSL 3.5 steps, the same text as `README.txt` (§5.3) |
| G | Document history | Every issue so far, from the ledger's acts |
| H | Names annex | In an export only, never stored |
| I | Where a standard's document is | Grundschutz++'s document types (network plan, firewall rules, configuration history, inventories, public-key directory, operating manual, backup concept, detection concept, vulnerability register, emergency manual), BSI 200-2's reference documents A.1 (the structure analysis: machines, networks, workloads, rooms) and in part A.2 (the protection needs atomos models), A.3 and A.4 once the compendium's modules are mapped (the block kompendium, roadmap M4.8), the ISO Statement of Applicability, IEC 62443-3-2 ZCR 6 (this document is the cybersecurity requirements specification), CRA Annex VII -- each to its chapter |
| J | Approval sheet | Approval stays outside atomos (Q-504): the sheet names the document by digest and code for the organisation's own approval (NIS2 Art. 20, § 38 BSIG, ISO/IEC 27001 5.1, IEC 62443-3-2 ZCR 7) |

### 3.4 What stays the organisation's

The document names these as the organisation's and supplies their inputs:
its policies, business processes and business impact analysis (the RTO
and MTA targets); the protection-need decision and the acceptance of
risk; training, personnel, supplier contracts, the crisis staff and
contact persons; the management's approval. atomos never writes them, and
never leaves a gap unexplained.

## 4. Views and companions

### 4.1 Views: filters of one page

| View | Shows | For |
| --- | --- | --- |
| Technical | everything | administrators, the integrator |
| Management | the first page, 1-4, 12-13 as counts, 20-22 as verdicts, the top risks of 25, the coverage of 26, 27; no address, prefix, port, fingerprint or host name (a property test) | management (§ 38 BSIG), insurers, boards |
| Audit | everything, with D, I, J and the mapping tables in full | ISO/IEC 27001, IEC 62443 and Grundschutz++ auditors |
| Emergency | the first page, 5, 6, 8, 9, 11-13, 15-16, 20, 22, 32, 33, F | incident responders (BSI 200-4) |
| Handover | everything, with J and the acceptance record | the customer at handover |

Without scripts every part is shown. The views are fixed by atomos; there
are no user templates. Whoever wants another format has the model, which
`atomos doc show` answers (a noun and its verb, the command line's standard
CLI-001), and the OSCAL export.

**Handover** (M14.33) adds the acceptance record -- what is handed over,
the open acknowledged weaknesses the customer accepts -- and a checklist
whose items are ledger acts: the recovery key rotated, the integrator's
administrators removed or given an end date, the customer's admitted, four
eyes in force where there are two, a backup target's credentials re-keyed.
The next release's chapter 2 shows them as changes since the handover.

### 4.2 Companions, written by the same renderer

- **The evidence package** (M14.26): the archive format of §5 holding
  every document in force in a window, the ledger excerpt with its
  inclusion and consistency proofs, the M17.10 reports and OSCAL's system
  security plan. "In force" comes from the publish acts and, where known,
  rollout completion.
- **The diff** (M14.32): from two archives' `model.json`, never from
  text. Every kind of model path has a sentence; a property test holds
  that none says "unknown change". Changed figures are drawn from the
  union graph, so added, removed and changed elements keep their place.
- **The M17.10 reports.**

**Further uses.** `--at <checkpoint before an incident>` gives the state
an attacker found, signed; the technical view is a new administrator's
orientation; ISO/IEC 27001 7.5.2 and 7.5.3 (identification, review,
the publishing administrator's signed approval of the plan (M9.16), distribution, protection
against change, retention) are properties of the pipeline, not a
procedure someone must follow; the organisation's own approval of the
document stays outside atomos (Appendix J).

## 5. The form: one signed archive

### 5.1 The choice

| Option | A double click | Years later | Signed how | Verdict |
| --- | --- | --- | --- | --- |
| **A ZIP of one folder: manifest, signature, self-contained `index.html`, `model.json`, `schema.json`, `README.txt`, keys, bills, ledger proof** | Opens in every system's archive viewer; `index.html` works even as the lone temporary copy Windows makes | ZIP (ISO/IEC 21320-1), HTML with its font inside, JSON with its schema | `manifest.json` alone (the SHA-512 of every member) is signed; it survives unpacking and repacking | **Chosen** |
| One HTML file with an embedded signature | One click | Good | A signature cannot cover the bytes that hold it without an HTML canonicalisation, which any editor or mail gateway breaks | Rejected |
| One HTML file and a detached signature | One click | Good | The signature is lost by the first mail | Rejected |
| ETSI ASiC-E | Opens only after a rename | Good | No ASiC profile carries a composite signature yet | Later: the archive is ASiC-shaped, and moving means wrapping the same bytes in CMS |
| WACZ, EPUB, MHTML, tar | Poor to none | Mixed | Schemes of their own, none composite | Rejected |

Windows 11's Explorer opens a ZIP as a folder and extracts only the file
a person opens, so relative links, style sheets and scripts beside it
break; macOS's Archive Utility and GNOME Files extract the whole archive.
Hence the page must work alone, and the separate members are for machines
and the signature; the page links none of them.

### 5.2 Members, in order

1. `manifest.json`: canonical JSON with `type` (`atomos-release-document`),
   `formatVersion`, the project, the version, the checkpoint's time, the
   renderer version, the signer's fingerprint, and `files` (path, size,
   SHA-512) for every member but the signature and the ledger proof;
2. `manifest.sig`: the raw RFC 10073 MLDSA87-ECDSA-P384-SHA512 value (the
   4,627-byte ML-DSA-87 half, then the DER ECDSA value), no envelope -- the
   `.sig` form of decision 0353 --, with the application context
   `atomos/release-document/v1`;
3. `index.html`;
4. `model.json`;
5. `schema.json`;
6. `README.txt`;
7. `release-key.pem`: the composite SubjectPublicKeyInfo in one PEM
   block (decision 0353) -- RFC 10073 forbids using a component key
   outside the composite, and two files would invite it;
8. `sbom/<image>.cdx.json`;
9. `ledger-proof.json`, last: added after signing, it authenticates
   through the ledger's checkpoint.

The archive is `<project>-<version>-release-document.zip`, written by
`atomos-archive` (decision 0135): times from the checkpoint, fixed modes,
no extra fields. The document's identity is the manifest's SHA-512, the
value the ledger records. One application context per kind of signed
object keeps a signature from being replayed as another kind; the one
table of them for all of atomos is `atomos_cryptography::signature::Namespace`
(decision 0353).

### 5.3 What a person does

1. Double-click the ZIP, then `index.html`. The page reads offline and
   without scripts.
2. To check it, with atomos: `atomos doc verify <archive>` reads the
   manifest and its signature, takes algorithm and context from policy,
   never from the files, and checks the signature against the trusted
   key; checks every member's size and SHA-512 and that no other member
   exists but the ledger proof; validates `model.json` against
   `schema.json` and its canonical form; re-renders `index.html` with the
   renderer the manifest names and compares bytes; checks the ledger proof
   (and, online, consistency with the newest checkpoint and whether a newer
   release supersedes it); prints the fingerprint, the digest and the code
   for the person to compare. The exit is atomos's one enum (M3.42, as
   decisions 0075 and 0095 use it): 0 valid, 4 invalid, 3 incomplete,
   1 not read (a different atomos version reports reproduction as
   incomplete, never as a pass).
3. Without atomos, the four OpenSSL 3.5 steps of `README.txt` and
   Appendix F: compare the key's fingerprint with the one received out of
   band -- `openssl dgst -sha512` over the DER of the one `release-key.pem`
   (the DER from `openssl base64 -d` of the PEM's body; OpenSSL 3.5's
   `openssl pkey` cannot read the composite), whose two keys
   `openssl asn1parse` gives at their fixed offsets: the ML-DSA-87 key,
   2592 bytes, then the point, 97 bytes; build the message representative
   of RFC 10073 (its prefix, the algorithm's label, the context's length
   and the context -- the 26 bytes `atomos/release-document/v1`, so the
   length byte `0x1a` --, then the manifest's SHA-512); split the signature and verify both halves, the
   ML-DSA half with the label as its context; compare each member's
   SHA-512 with the manifest. One changed byte makes both halves fail. The
   recipe is run against every release (M14.34).
4. The page shows what to compare out of band: the signer key's
   fingerprint (SHA-512 over the composite SubjectPublicKeyInfo, hex), the
   model's SHA-512 and
   the short code (eight Crockford Base32 characters), which is for lookup
   and never a check by itself. It says plainly that it cannot vouch for
   itself; it shows no "verified" badge and runs no cryptography.

### 5.4 The model

- Canonical JSON per RFC 8785. The model holds **integers and strings
  only**, so its canonical form is exact by construction, with no
  floating-point formatting.
- The schema is JSON Schema 2020-12, generated from the Rust types, with
  the identifier `urn:atomos:schema:doc:1`; a URN keeps it independent of
  any domain. It is in every archive and in the manual.
- **Two digests** (Q-358): the design part is known before approval, so
  its digest goes into the plan the publishing administrator signs
  (M9.16); the observed
  part exists only after publication, and its digest is the checkpoint's.

### 5.5 Long-term readability

ZIP, UTF-8 HTML with its font and licence inside, and JSON with its schema
are all on the Library of Congress's recommended format lists. The
signature's lasting proof is the ledger's inclusion: when an algorithm
weakens, the ledger's tree heads are signed again under newer ones (RFC
4998's evidence-record renewal, as TR-ESOR does for archives).

## 6. The page

- **Self-contained and locked down.** One file holds the style sheet, the
  scripts, the figures as inline SVG, the model as a JSON data block and
  the fonts: Liberation Sans (with Arial's widths) and Liberation Mono
  (with Courier New's; it tells 0 from O and 1 from l and I, which
  matters for addresses and fingerprints), both SIL OFL 1.1, as WOFF2
  subsets inside; the diagrams measure each label in the family it is
  drawn in. The first `<meta>` after the character set is the
  Content Security Policy: `default-src 'none'`, style and script allowed
  only by their SHA-256, `img-src` and `font-src` `data:` alone,
  `base-uri` and `form-action` `'none'`. No `style=` and no event
  attribute. Measured in Chromium on `file://` by the research of
  2026-12-23: the policy in a `<meta>` is enforced, and reads of sibling
  files are refused anyway.
- **Readable without scripts.** Every part is HTML; `<details>` gives the
  drill-down. Scripts add only the views, search, the tables' filters, the
  light and dark switch, the figures' highlighting and the contents' "you
  are here".
- **The house style.** mdBook's stock variables (light and coal, Q-503)
  and the manual's diagram classes, so the document and the manual are one
  family; verdicts by word and drawn shape, never by colour alone; tables
  with numbers right-aligned and a caption that says what the table
  proves; every chapter opens with its verdict box.
- **Structure.** Headings nest, tables have header cells, the language
  is set, the reading order is the source order. A figure has its visible
  `<figcaption>`, its links real ones with a visible focus. *Amended
  2026-12-27* (roadmap M22.630; decision 0314, amended 2026-12-27): the
  accessibility this item planned -- WCAG 2.2 AA, a figure's ARIA naming
  and the diagram in words for screen readers (M14.39) -- is withdrawn:
  nothing for blind, deaf or otherwise disabled people is built, planned
  or tested (the owner, 2026-12-26, D-20261226-1638).
- **Language.** The first page follows the organisation's language
  (German or English, from the project's metadata); the chapters are in
  English. Whether the management and emergency views follow the
  organisation's language too is the owner's question (§11).
- **Size.** The research's sample, 33 chapters with four font faces
  subset and five figures, was about 260 KB; M14.54 measures and M14.34
  holds the budgets per corpus class (time, memory, size).

## 7. Diagrams: atomos's own engine

### 7.1 Why not Graphviz

CONTRIBUTING §3 closes every way of shipping it: run at `atomos publish`
on the administrator's computer or the plane, it is an external command
(everything the tool does, it does inside its own binary); linked, it
needs `unsafe`, which only the owner grants; built by atomos itself, it
contradicts the rule that every C library is Debian's, linked
dynamically. WebAssembly leaves atomos (decision 0311, proposed by the
lane noplugins, superseding 0049). The manual's use of
Graphviz (M14.23) is the CI's scripting, not the product, and stays until
the owner's word on M14.53.

### 7.2 The measurement

A spike of the research of 2026-12-23 laid out the office example grown
to 30 machines with layouts of atomos's own in Rust over `atomos-graph`,
and drew the same graphs with Graphviz 2.42.4 (Debian 13's) as a skilled
person writes DOT; both were judged by one geometric check, the labels
measured with the font files for both.

| Figure | Engine | Findings | Crossings | Size px | Layout ms |
| --- | --- | --- | --- | --- | --- |
| Network plan, 30 machines | own (bus) | **0** | 1 (the minimum: the plan holds a K3,3; drawn as a jump) | 1089 × 950 | 0.08 |
| Network plan, 30 machines | dot 2.42.4 | 35 (6 labels on labels, 6 address lines out of their box, 23 lines running together) | 17 | 2787 × 331, scrolls | 33 (the whole process) |
| Network plan, aggregated (11 nodes) | own / dot | 0 / 26 | 1 / 16 | 1082 × 927 / 1799 × 331 | 0.08 / 27 |
| Zones and conduits | own (layered) / dot | 0 / 7 | 0 / 1 | 1041 × 556 / 748 × 355 | 0.26 / 23 |
| Zones and conduits with cycles | own / dot | 1 (two opposite edges together) / 7 | 2 / 0 | 1405 × 604 / 757 × 436 | 0.44 / 23 |
| Trust tree | own (tidy tree) / dot | 0 / 0 | 0 / 0 | 686 × 232 / 592 × 165 | 0.007 / 23 |
| Publishing sequence | own | 0 | 2 (inherent) | 942 × 433 | 0.01 |

What it shows:
- **The network plan is decisively better in the bus form.** dot has no
  notion of a bus: networks become boxes, routers fan out to them, lines
  run together, and its short width estimate puts address lines outside
  their boxes. The bus form makes most of the check's rules true by
  construction.
- **For layered graphs dot is better today**: about half the area,
  smoother edges. Closing that gap alone is 12 to 15 days, which is why
  the layered layout is adopted from the Rust port of dagre.js (`dagre`,
  Apache-2.0, network simplex and Brandes-Koepf as dot has them) under the
  adopted-code rule (decision 0149), with `atomos-graph` doing the cycle
  removal. If the adoption fails (output that is not deterministic, or
  `unsafe`), the 12 to 15 days of an own layered engine are the owner's
  choice. The crate's publisher changed between its versions, so the
  adopting block compares both sources first.
- **Risks:** layered quality (above); plans beyond about 100 machines per
  site (aggregation carries them; the engine is to be tested to 300); a machine on three or
  more networks, drawn by a feeder line.

### 7.3 One engine: `atomos-diagram` (M14.52)

- **Layouts:** layered with clusters and labelled edges; the network
  plan's buses; tidy trees; sequences.
- **Text** measured from the document's fonts, each label in the family
  it is drawn in.
- **The geometric check**, run on every drawing as it is laid out:
  L1 no label on another label; L2 no label on a node not its own; L3 no
  edge through a node other than its ends; L4 no edge through a cluster's
  title; L5 no edge through a label that is neither its own nor its ends';
  L6 every label inside its box; L7 no two edges within 3 px of each
  other for 15 px or more; L8 the drawing within its width; L9 crossings
  within the bound, the next layout tried first.
- **SVG** with semantic classes only -- the manual's eight (`accent`,
  `atomos`, `check`, `external`, `good`, `planned`, `refused`, `store`,
  M14.38) and, for diffs, `added`, `removed` and `changed`, which the
  manual's style sheet gains with them -- never a colour, coordinate or font of its own;
  ids that link to the document's sections.
- **Deterministic to the byte**: the same input gives the same SVG on
  every machine.
- **Who uses it:** the release document (M14.27's generators), Grafana's
  structure views on the plane (M7.25: SVG served by the plane) and, with
  the owner's word, the manual (M14.53), whose sources would then move
  from DOT to a form atomos reads -- YAML through atomos-yaml is the
  recommendation, M14.53 decides.
- **Size:** 25 days with `dagre` adopted, in five parts of 5 days each:
  the core and the check; the bus layout; the layered layout by
  adoption; the layered layout's routing, clusters and width; trees,
  sequences and the corpus. Without the adoption, 36 to 43 days.

### 7.4 The figures

| Id | Figure | Built from | Granularity |
| --- | --- | --- | --- |
| G1 | System context | CFG | One per project: sites as clusters, central facilities, external services |
| G2 | Network plan, layer 3 (bus) | CFG | One per site; networks as buses, machines, WAN lines, links |
| G3 | Switching, layer 2 | CFG, DIR | One per site; port roles by identity |
| G4 | Zones and conduits | CFG, ANA | One per site and one across sites; weakenings marked on the conduit |
| G5 | Protection path | ANA | One per class of machines with identical layers |
| G6 | Services and dependencies | CFG | Per machine or cluster |
| G7 | Access paths | LED, CFG | Rights → principals → machine groups |
| G8 | Trust hierarchy | KEY | Root, issuers, leaf classes; Secure Boot; update signing |
| G9 | Secret flow | KEY, CFG | Compartments → seals and Secrets, one per site |
| G10 | Backup topology | CFG | Machines → hubs → S3 |
| G11 | Update flow | CFG | Source → waves → machines grouped by wave |
| G12 | Failure domains | CFG, ANA | Sites, power, quorum groups; single points marked |
| G13 | Diff overlays | PREV, CFG | Union graphs of G1-G4, G6, G10 |
| G14 | Emergency decision trees | ANA | One per scenario |
| G15 | Sequences | the engine's sequence layout | Publishing, enrolment, restore |

**Aggregation, so that nothing is overloaded.** Figures are hierarchical,
project → site → network → machine; runtime devices are never single nodes
("≈ 140 devices (directory)"); machines with an identical role in a figure
collapse into one node ("web01-web06 (6)"); exhaustive detail goes to
Appendix C, which the caption cites. Expiry timelines and utilisation are
tables with an inline bar column, not a second diagram tool.

**When the check fails** (M14.28), a fixed, deterministic chain is tried,
stopping at the first layout that passes: aggregate one level; the other
direction; the wide drawing scrolled; and as the last step the figure's
table with a visible note, recorded as a document defect -- an atomos bug,
reported and counted, never blocking; the corpus test requires zero.
**By eye:** one HTML contact sheet of every figure of the corpus (the
examples, the topology classes, generated projects of 1 to 300 machines,
every fallback step forced once), looked at on every change of a layout or
of the theme.

## 8. One renderer

| Output | Renderer | Archive | Signature context |
| --- | --- | --- | --- |
| Release document (M14.1, M14.54) | the HTML writer of `atomos doc` | §5 | `atomos/release-document/v1` |
| Evidence package (M14.26) | the same (its `index.html`) | the same format, more members | `atomos/evidence-package/v1`, added to `Namespace` by the block that builds it |
| Diff (M14.32) | the same | an archive of its own, or JSON on standard output | `atomos/release-document-diff/v1` for the archive, added to `Namespace` by the block that builds it; JSON on standard output is unsigned |
| M17.10 reports | the same | the same | one per kind of report |
| Manual | mdBook (Q-503) | -- | -- |

The manual shares the diagram engine and its classes, nothing more; a
second HTML writer for it would be a relocation. The renderer is linked
into the command line and the plane only, never a consumer image (M9.61,
M14.44); the plane's own image carries it, as the periodic issue is
rendered there.

## 9. Generation

```
 CFG  ANA  KEY  SBOM  TST  LED  DIR  OBS  PREV  DOC  MAP
   \___________________|___________________/
                       v
   1  collect  ->  model (atomos.doc/1), canonical JSON, SHA-512
                   design part   -> design digest (into the plan the approvers sign)
                   observed part -> observation digest
   2  figures: atomos-diagram lays out each from the model, checks it, writes SVG
   3  render: index.html from the model alone
   4  pack and sign: manifest.json, manifest.sig, the archive
   5  store: the project store, ledger act with the issue kind, both digests,
      the manifest's digest and the renderer; ledger-proof.json added
   6  replicate with the store to the backup target
```

- **Failure policy.** A render failure never blocks a release, least of
  all a security update, and is never silent: the publish proceeds, a
  ledger act records the failure and its reason (a finding, decision
  0154), the alert path reports it, and the document is rendered again
  for that version once mended.
- **Who may read the stored documents:** full administrators. Anyone else
  receives an export, and every export is a ledger act.
- **Personal data** (Q-489): administrators appear as `Admin #n` with a
  key fingerprint, devices by pseudonymous identifiers. Names exist only
  in the names annex of an export, rendered on demand and never stored, so
  a retained, signed document never needs editing when a former
  administrator's data is erased.
- **Reproducibility:** the same model and the same atomos release give the
  same bytes on every machine. Time is the checkpoint's, never the clock;
  no locale, time zone or environment is read; no system font is loaded;
  figures and tables are written in a stable order; the archive is
  sorted, with fixed times. Byte-exact reproduction needs the atomos
  release that rendered the document; a later one verifies the signature
  and the inclusion forever and reports reproduction as incomplete.

## 10. Tests: claims and breakers

| Claim | Proof | Breaker |
| --- | --- | --- |
| Reproducible | The same model renders the same bytes twice, and on a second machine with other locales and time zone | Read the clock in the renderer → differs |
| Self-reproducing | `atomos doc verify` re-renders every corpus document byte for byte | A stale model in the archive → differs |
| Conformant | Every corpus page parses as HTML without error, meets atomos's structure rules, and opens in Chromium headless in light and dark with no policy violation and no request, readable with scripts off and as a lone copy (M14.34); no WCAG criteria are checked (D-20261226-1638, decision 0314 amended 2026-12-28) | Drop a table's header row → fails |
| Signed and anchored | `verify` passes; one flipped byte fails; a signer without the right at that position fails; a missing inclusion proof gives exit 3 (incomplete); an archive that cannot be read gives exit 1 | each named |
| Verifiable without atomos | The OpenSSL 3.5 recipe verifies every release's archive | A wrong public key → fails |
| Complete (M14.25) | Every built feature has its section; every register row, matrix cell and acknowledgement appears; every mapped identifier exists in its pinned catalogue | Remove a section → fails |
| No secret, ever | Canary secrets in the corpus vaults are found nowhere in the archive | A renderer printing a vault value → found |
| No personal data by default | Canary names appear only in an export's names annex | Name an administrator in a chapter → found |
| The management view holds no technical detail | No address, prefix, port, fingerprint or host name (a property over the corpus) | -- |
| Diagrams hold the check | L1-L9: zero findings and zero document defects over the corpus, forced fallbacks included; the contact sheet looked at on every change | A layout that puts labels on labels → L1 |
| The diff is total | `diff(A, A)` is empty; every changed model path has a sentence (a property) | A path kind without a sentence → fails |
| The emergency procedures are true | Every scenario has a fault-catalogue lane that follows its written steps in QEMU | Change a step → the lane fails |
| Budget | Time, memory and size per corpus class | -- |

## 11. Open for the owner

1. **The language of the management and emergency views.** Built: the
   first page in the organisation's language, the chapters in English.
   Their readers (management, a responder at three in the morning) may
   not read English. About two days for German, and a translation duty
   for every later section; the recommendation is yes for the first page,
   the management view and the emergency view, no for the technical
   chapters.
2. **The manual's diagrams on atomos's own engine** (M14.53, held). Q-502
   named Graphviz and forbade a second tool; once the document's diagrams
   are atomos's own, the manual must follow for one tool to be true
   again. Four days, and every diagram of the manual looked at again; the
   recommendation is yes.

## 12. What it costs

The release document's rows (M14.1, M14.3, M14.25 to M14.34, M14.54) are
57.5 days, against 56 for the design of 2026-12-16: the six new chapters
(+3), the norms' indices (+1), the HTML renderer (+5), the HTML
conformance (+0.5) and the periodic issue with the document history
(+0.5) outweigh the typesetter, the PDF and the print profile (-8.5).
With the diagram engine (M14.52, 25) and the manual's move (M14.53, 4)
it is 86.5 days, 82.5 without the move; M7.25 falls by one day, its
spike gone.

## 13. How others do it

- **NetBox and Nautobot** are live sources of truth, with no signed
  record of a version's state.
- **terraform-docs and Ansible's documentation tools** document modules,
  not systems.
- **Vanta and Drata** freeze evidence packages and map one control to many
  frameworks, but write no architecture; atomos takes the evidence
  package and the cross-mapping, and proves each control by a test run in
  the same build.
- **A FedRAMP system security plan, now in OSCAL**, and IEC 62443-3-2's
  cybersecurity requirements specification are written by hand and drift
  from the system. atomos generates its document from the system that
  enforces it, proves each claim by a test, signs it and lets anyone
  reproduce it.
