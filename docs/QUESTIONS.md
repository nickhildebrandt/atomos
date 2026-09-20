# Offene Fragen

Protokoll, kein Regelwerk. Wer beim Bauen auf etwas stößt, das fehlt, unklar ist
oder sich widerspricht, trägt es hier ein und arbeitet an anderer Stelle weiter —
niemand wartet auf eine Antwort.

Diese Datei wird auf Deutsch geführt (CONTRIBUTING.md §1): Sie dient der
Abstimmung mit dem Eigner und wird nicht ausgeliefert.

Beantwortete Fragen bleiben stehen, mit der Antwort darunter. Wird aus einer
Antwort eine dauerhafte Regel, wandert sie zusätzlich in `CONTRIBUTING.md` oder
in die Dokumentation.

Nummern sind fortlaufend und werden nie wiederverwendet.

---

## Q-001 — Sprachgrenze im Repository

| Feld | Inhalt |
| --- | --- |
| **Datum** | 2026-09-20 |
| **Bereich** | CONTRIBUTING.md §1 |
| **Status** | offen |

**Frage:** Gilt die Sprachtrennung so, wie sie in §1 steht — Repository
vollständig englisch, Planung mit dir auf Deutsch?

**Kontext:** Der Master-Prompt legt sie fest, merkt aber selbst an, dass du sie
noch nicht ausdrücklich bestätigt hast. Sie betrifft jede Datei, die ab jetzt
entsteht, und lässt sich später nur noch mit einem großflächigen Umbau ändern —
Bezeichner, Fehlermeldungen und CLI-Ausgaben eingeschlossen.

**Optionen:**

| Option | Vorteil | Nachteil |
| --- | --- | --- |
| Englisch im Repo, Deutsch in der Planung (so umgesetzt) | Öffnung für Dritte bleibt möglich; kein gemischter Quelltext | Du liest Fehlermeldungen und Doku in einer Fremdsprache |
| Alles Deutsch | Für dich am bequemsten | Öffnung für Dritte praktisch ausgeschlossen; Rust-Ökosystem ist englisch |
| Code englisch, Doku deutsch | Doku bequem lesbar | Doku und Code driften sprachlich auseinander; Doku ist laut §8 Teil des Produkts |

**Meine Empfehlung:** Die erste Option, so wie in §1 umgesetzt. Der Grund ist
nicht Geschmack: Die CLI-Ausgabe ist Teil der Fehlermeldungen (§6), und die
sehen später auch Dritte.

**Vorläufiges Vorgehen:** Ich arbeite nach §1.

---

## Q-002 — Deutschsprachige Pfade unterhalb von `docs/`

| Feld | Inhalt |
| --- | --- |
| **Datum** | 2026-09-20 |
| **Bereich** | CONTRIBUTING.md §1, Master-Prompt Abschnitt 4 und Teil V |
| **Status** | offen |

**Frage:** Heißt das Verzeichnis für Entscheidungsdokumente `docs/decisions/`
oder `docs/entscheidungen/`, und ist `docs/planning/` als deutschsprachige
Ausnahme neben `docs/QUESTIONS.md` in Ordnung?

**Kontext:** Der Master-Prompt nennt an mehreren Stellen ausdrücklich
`docs/entscheidungen/`. §1 verlangt aber, dass alles unter `docs/` englisch ist,
und §1 gehört zu Teil II, der unverhandelbar ist. Das ist ein echter Widerspruch
im Dokument, kein Auslegungsspielraum. Dazu kommt: Der Master-Prompt selbst ist
deutsch und muss irgendwo im Repo liegen, sonst kennt ihn der nächste Agent
nicht.

**Optionen:**

| Option | Vorteil | Nachteil |
| --- | --- | --- |
| `docs/decisions/`, `docs/planning/` deutsch-exempt (so umgesetzt) | §1 bleibt sauber; die zwei Ausnahmen sind benannt und begründet | Weicht wörtlich vom Master-Prompt ab |
| `docs/entscheidungen/` wie im Master-Prompt | Wörtlich regelkonform zum Master-Prompt | Ein deutscher Pfad mitten in einem englischen Baum; §1 wird an genau einer Stelle durchlöchert |

**Meine Empfehlung:** So umgesetzt. Ich habe §1 (Teil II, unverhandelbar) über
die Pfadangabe in Teil I gestellt und die Ausnahme in §1 ausdrücklich benannt,
statt sie stillschweigend zu machen.

**Vorläufiges Vorgehen:** `docs/decisions/` ist angelegt, der Master-Prompt liegt
unter `docs/planning/master-prompt.md`.

---

## Q-003 — Fuzzing verlangt Nightly, §2 verbietet Nightly

| Feld | Inhalt |
| --- | --- |
| **Datum** | 2026-09-20 |
| **Bereich** | CONTRIBUTING.md §2, §7, §10 |
| **Status** | offen |

**Frage:** Wie fuzzen wir, ohne Nightly zu benutzen?

**Kontext:** §7 und §10 verlangen Fuzzing an allen Parsergrenzen, mit
aufbewahrtem Korpus. Das übliche Werkzeug dafür ist `cargo-fuzz`, und das setzt
libFuzzer über `-Z sanitizer` voraus — also Nightly. §2 verbietet Nightly ohne
Einschränkung. Beides steht in Teil II und beides ist damit verbindlich; das ist
der zweite echte Widerspruch im Dokument.

**Optionen:**

| Option | Vorteil | Nachteil |
| --- | --- | --- |
| `proptest` plus `arbitrary` auf Stable | Kein Nightly; läuft in der normalen Testsuite mit | Property-based, nicht coverage-geführt — findet weniger tiefe Parserfehler |
| `afl.rs` | Coverage-geführt, läuft auf Stable | Zieht die AFL++-Werkzeugkette (C) in die Testumgebung; nach §3 zulässig, aber erklärungsbedürftig |
| `cargo-fuzz` in einem isolierten CI-Job auf Nightly | Das beste Fuzzing | Bricht §2, auch wenn kein ausgeliefertes Artefakt davon abhängt |
| Kein Fuzzing | — | Bricht §7 und §10 |

**Meine Empfehlung:** `afl.rs`. Es ist coverage-geführt, läuft auf Stable, und
die C-Werkzeugkette steckt ausschließlich in der Testumgebung — genau die
Abgrenzung, die §3 und Abschnitt 22 bereits ziehen („die No-C-Regel betrifft
unseren Rust-Code, nicht Werkzeuge, die in der Testumgebung laufen"). Ergänzend
`proptest` für die schnellen Eigenschaften, die in jedem `cargo test` mitlaufen
sollen.

**Vorläufiges Vorgehen:** Der Fuzzing-Schritt steht in der Pipeline und ist als
eigener, planmäßig laufender Job angelegt. Welches Werkzeug darunter liegt,
entscheidet sich mit deiner Antwort; bis dahin entstehen die Parser so, dass sie
für beide Wege vorbereitet sind (reine Funktion von `&[u8]` auf `Result`).

---

## Q-004 — `forbid(unsafe_code)` lässt sich nicht lokal aufheben

| Feld | Inhalt |
| --- | --- |
| **Datum** | 2026-09-20 |
| **Bereich** | CONTRIBUTING.md §3, §5, §15 |
| **Status** | offen |

**Frage:** Wie sieht die `unsafe`-Ausnahme in `atomos-init` technisch aus?

**Kontext:** §3 verlangt `#![forbid(unsafe_code)]` in jeder Crate und erlaubt
genau ein Syscall-Modul in `atomos-init`. `forbid` ist aber stärker als `deny`:
Es lässt sich innerhalb der Crate durch kein `#[allow]` aufheben — genau das ist
sein Zweck. Eine Crate kann also nicht gleichzeitig `forbid` tragen und ein
`unsafe`-Modul enthalten. Es braucht eine bewusste Entscheidung, welche der
beiden Regeln an dieser einen Stelle nachgibt.

**Optionen:**

| Option | Vorteil | Nachteil |
| --- | --- | --- |
| `atomos-init` trägt `deny(unsafe_code)`, das Syscall-Modul ein begründetes `#[allow(unsafe_code)]` (so vorgesehen) | Elf Crates behalten `forbid`; die Ausnahme ist genau ein sichtbarer, begründeter Diff | `deny` ist theoretisch durch ein weiteres `#[allow]` aufweichbar — deshalb prüft `ci/check-unsafe.sh` genau diesen Modulpfad |
| Dreizehnte Crate `atomos-init-sys`, die allein `unsafe` enthält | `atomos-init` behält `forbid`; die Syscalls sind separat auditierbar | Weicht von der in §5 festgeschriebenen Zwölfer-Liste ab, und die ist unverhandelbar |

**Meine Empfehlung:** Die erste Option, abgesichert durch die Prüfung statt
durch das Attribut. Die zweite wäre technisch sauberer, würde aber §5 aufmachen,
und dafür ist die Ersparnis zu klein.

**Vorläufiges Vorgehen:** `ci/check-unsafe.sh` ist so geschrieben: `forbid` in
jeder Crate-Wurzel, ein einziger allowlisteter Modulpfad in `atomos-init`, und
dort jeder `unsafe`-Block nur mit vorangehendem `// SAFETY:`-Kommentar.

---

## Q-005 — Wo lebt das Repository, und wo läuft die CI?

| Feld | Inhalt |
| --- | --- |
| **Datum** | 2026-09-20 |
| **Bereich** | CONTRIBUTING.md §10, Master-Prompt Phase 0 |
| **Status** | offen |

**Frage:** Welches Remote bekommt v2, und läuft die CI auf GitHub Actions?

**Kontext:** Phase 0 gilt erst als fertig, wenn ein leerer Commit die gesamte
Pipeline grün durchläuft. Lokal kann ich das über `ci/run-all.sh` nachweisen,
aber „die Pipeline" heißt in der Praxis ein Dienst, der bei jedem Push läuft. v1
liegt unter `git@github.com:nickhildebrandt/atomicos.git`; v2 hat noch kein
Remote, und ich lege von mir aus keines an.

**Optionen:**

| Option | Vorteil | Nachteil |
| --- | --- | --- |
| Neues GitHub-Repository, GitHub Actions | Gleiche Umgebung wie v1; der Workflow liegt schon vor | Öffentlich oder privat ist noch zu entscheiden |
| Selbst gehostet (Forgejo, GitLab) | Volle Kontrolle, passt zum Sicherheitsanspruch | Runner müssen gepflegt werden; QEMU-Tests brauchen Nested Virtualization |
| Vorerst nur lokal über `ci/run-all.sh` | Kein Aufwand | §9 („jeder Commit lässt die Pipeline grün") verlässt sich auf Disziplin statt auf eine Prüfung |

**Meine Empfehlung:** GitHub Actions, privates Repository, bis v2 trägt. Der
Workflow liegt unter `.github/workflows/ci.yml` und ruft dieselben Skripte auf
wie `ci/run-all.sh`, ist also austauschbar — ein Wechsel auf einen anderen
Dienst kostet später eine Datei.

**Vorläufiges Vorgehen:** Kein Remote angelegt. `ci/run-all.sh` läuft lokal und
ist die Prüfung, an der ich mich messe.
