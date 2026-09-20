# atomos v2 — Master-Prompt und CONTRIBUTING-Vorgaben

20. Sept. 2026 · @Nick

---

## 0. Vorbemerkung — wie du dieses Dokument benutzt

Dieses Dokument ist die vollständige und verbindliche Vorgabe für den Rewrite von
atomos nach Rust. Alles darin ist bereits entschieden; nichts davon ist ein
Vorschlag.

Deine erste Handlung im leeren Repository ist das Anlegen der `CONTRIBUTING.md`
aus Teil II dieses Dokuments. Erst danach entsteht Code. Die Paragraphen in
Teil II sind der Kern; du schreibst sie mit weiteren Nuancen zu Ende, aber du
streichst oder entschärfst keinen davon.

### Was verbindlich ist

- **Teil II** (die Paragraphen) ist unverhandelbar. Wo ein Paragraph maschinell
  prüfbar ist, muss er in CI erzwungen werden — was nicht in CI steht, gilt als
  nicht existent.
- **Teil III** (die fachlichen Anforderungen) beschreibt das Zielsystem.
  Abweichungen brauchen eine Entscheidung des Eigners.
- **Teil IV** ist das Entscheidungsregister. Es erklärt, warum etwas so ist.
  Nutze es, wenn dir eine Vorgabe unsinnig erscheint, bevor du fragst.

### Fragen sammeln statt raten

Du arbeitest weitgehend eigenständig. Wenn dir etwas fehlt, unklar ist oder sich
widerspricht, rate nicht und baue nicht auf Verdacht. Lege im Repository
`docs/QUESTIONS.md` an und trage die Frage dort ein. Arbeite an anderer Stelle
weiter und warte nicht auf Antwort.

Jeder Eintrag hat diese Form:

| Feld | Inhalt |
| --- | --- |
| Nummer | `Q-001`, fortlaufend, nie wiederverwendet |
| Datum | Tag des Eintrags |
| Bereich | Crate, Modul oder Abschnitt dieses Dokuments |
| Frage | Eine Frage, konkret, beantwortbar |
| Kontext | Was du gebaut hast, worauf du gestoßen bist, welche Stelle betroffen ist |
| Optionen | Die Möglichkeiten, die du siehst, mit Vor- und Nachteilen |
| Deine Empfehlung | Welche du nehmen würdest und warum |
| Vorläufiges Vorgehen | Was du bis zur Antwort tust, damit die Arbeit nicht steht |
| Status | offen / beantwortet / hinfällig |

Beantwortete Fragen bleiben in der Datei stehen, mit der Antwort darunter. Führt
eine Antwort zu einer dauerhaften Regel, wandert sie zusätzlich in die
`CONTRIBUTING.md` oder in die Dokumentation — `QUESTIONS.md` ist ein Protokoll,
kein Regelwerk.

### Wenn dieses Dokument schweigt

Dann entscheidest du selbst, nach dieser Rangfolge: die sieben Grundsätze
(Abschnitt 2), dann die Härtungsmaxime (§12), dann der einfachere Weg. Die
Entscheidung kommt als Absatz in die Dokumentation und als Frage nach
`QUESTIONS.md`, damit sie nachträglich bestätigt oder gekippt werden kann.

---

# Teil I — Master-Prompt

## 1. Auftrag, Ziel, Abgrenzung

Schreibe atomos von Grund auf neu in Rust. Die bestehende Go-Fassung war ein
Proof of Concept; sie wird nicht portiert, sondern abgelöst. Zielqualität ist
Produktionsreife im Unternehmensumfeld: ein System, das man ohne Vorbehalt in ein
Firmennetz stellt.

Das Ergebnis ist ein frisches, leeres Git-Repository. Die Historie von v1 ist
ohne Belang. v1 bleibt als Referenz lesbar und wird dort zitiert, wo eine Lösung
übernommen wird — aber v1 ist nie der Maßstab für Umfang oder Qualität.

### Was zum Projekt gehört

- Die CLI `atomos`: bauen, prüfen, installieren, verwalten.
- Die Build-Engine: YAML einlesen, Module ausführen, Rootfs erzeugen, UKI packen.
- Die Modul-Standardbibliothek: die vorgefertigten Bausteine, aus denen ein
  System beschrieben wird.
- `atomos-init` als PID 1 im Image, `atomos-testd` als Prüf-Daemon in der VM,
  `atomos-vault` für Geheimnisse.
- Der Installer und das Live-System.
- Die Testinfrastruktur samt QEMU-Harness.
- Die Dokumentation.

### Was ausdrücklich nicht dazugehört

- **ts-auth ist aus dem Projekt entfernt.** Es wird ein eigenes, getrenntes
  Projekt. Alles, was in v1 davon wusste, fällt ersatzlos weg:
  `internal/config/apps.go` und die Schemateile `apps`, `domains`, `dyndns`.
- **atomos liefert keine eigenen Anwendungen.** Die Grenze ist scharf: atomos
  stellt Konfigurationshelfer für fremde Software bereit — Caddy, PostgreSQL,
  dnsmasq, NetworkManager, nftables, Podman. Es schreibt selbst keine Dienste für
  das Zielsystem, außer `atomos-init`, `atomos-testd` und `atomos-vault`.
- **Kein Plugin-ABI.** Module werden einkompiliert. Dritte sollen irgendwann
  eigene Module schreiben können, aber das ist Fernziel und darf die Architektur
  heute nicht verbiegen.
- **Kein Windows.** Linux auf x86-64 ist das Ziel, sonst nichts.
- **Kein eigener Log-Daemon.** journald genügt; siehe Abschnitt 16.

### Wer baut

Gebaut wird überwiegend von KI-Agenten. Der Eigner überwacht und berät, er liest
nicht jede Zeile. Daraus folgt die wichtigste Eigenschaft dieses Regelwerks: **Es
muss ein maschinell prüfbarer Vertrag sein.** Eine Regel, die nur in Prosa steht
und nicht in CI erzwungen wird, wird früher oder später gebrochen, ohne dass es
jemand merkt. Schreibe deshalb zu jedem Paragraphen die Prüfung mit, die ihn
durchsetzt.

## 2. Was atomos ist, und die sieben Grundsätze

atomos macht aus einer kurzen YAML-Datei ein einziges Unified Kernel Image
(`.efi`), das Kernel, Initramfs, vollständiges Rootfs, Kommandozeile und
OS-Metadaten enthält. UEFI startet diese Datei direkt. Es gibt keinen GRUB, keine
Installation im klassischen Sinn, keine Paketverwaltung auf dem laufenden System.

### Die sieben Grundsätze

Sie gelten für v2 unverändert. Bei jedem Zweifelsfall sind sie die oberste
Instanz.

1. **Die YAML beschreibt einen Zustand, nicht ein Vorgehen.** Der Nutzer sagt,
   was das System sein soll, nie in welchen Schritten es dorthin kommt.
2. **Module sind vorgefertigte Bausteine.** Wer ein System beschreibt, wählt aus;
   er programmiert nicht.
3. **Sicher von Haus aus, und nicht abschaltbar.** Es gibt keinen Schalter, der
   die Härtung ausmacht.
4. **Module komponieren.** Ein Modul kann andere Module einziehen; das Ergebnis
   bleibt ein flacher, nachvollziehbarer Plan.
5. **Tests vererben sich.** Wer ein Modul benutzt, erbt dessen Zusicherungen,
   ohne sie abschreiben zu müssen.
6. **`atomos build --test` ist die Prüfschleife.** Gebaut wird gegen QEMU mit
   einem Daemon im Gastsystem, nicht gegen Hoffnung.
7. **Standardbibliothek zuerst.** Was viele brauchen, gehört in die
   Standardbibliothek, nicht in jedes Projekt.

### v1 als Referenz

Zum Vergleich, damit du die Größenordnung kennst — **nicht als Zielwert**:

| Kennzahl | v1 (Go) |
| --- | --- |
| Codezeilen | 23.367 |
| Testfunktionen | 531 |
| Module | 23 |
| QEMU-Akzeptanztests | 6 |
| Direkte Abhängigkeiten | 9 |
| TODO / FIXME | 0 |

v2 wird an mehreren Stellen deutlich mehr leisten (Installer, Live-System,
Netzwerk, Firewall, Speichermodell, Web-Apps). Erwarte entsprechend mehr Code —
aber keine Zeile ohne Test und ohne Dokumentation.

## 3. Arbeitsreihenfolge

Arbeite in dieser Reihenfolge. Jede Phase hat ein Abnahmekriterium; eine Phase
gilt erst als fertig, wenn CI grün ist und die Dokumentation dazu steht.

**Phase 0 — Fundament, vor der ersten Zeile Rust.** Leeres Repository.
`CONTRIBUTING.md` aus Teil II. `rust-toolchain.toml`. CI-Pipeline mit allen
Prüfungen aus §10, auch wenn sie noch auf leerem Code laufen. `docs/`-Grundgerüst.
`QUESTIONS.md`. Apache-2.0-Lizenz. *Fertig, wenn ein leerer Commit die gesamte
Pipeline grün durchläuft.*

**Phase 1 — Messaufgaben.** Abschnitt 4 abarbeiten. Ergebnisse als Dokumente in
`docs/entscheidungen/`. *Fertig, wenn squashfs-Weg, `.efi`-Größengrenze und
YAML-Bibliothek belegt entschieden sind.*

**Phase 2 — Workspace.** Alle zwölf Crates anlegen, leer, mit der erzwungenen
Abhängigkeitsrichtung (§5). *Fertig, wenn eine absichtlich falsche Abhängigkeit
die CI bricht.*

**Phase 3 — Schema 2 und `atomos-config`.** Das YAML neu entwerfen (Abschnitt 8),
Einlesen, Validierung, Fehlermeldungen mit Zeilenbezug. *Fertig, wenn die
Validierung erschöpfend getestet ist, Fehleingaben eingeschlossen.*

**Phase 4 — Engine-Kern.** Planner, Composer-Expansion, Cache-Key-Ableitung,
Sandbox, Cache-Backends. *Fertig, wenn der Kern zu 100 % abgedeckt ist (§7) und
ein Plan aus einer YAML reproduzierbar entsteht.*

**Phase 5 — Erstes bootfähiges Image.** `atomos-image` (squashfs, UKI),
`atomos-init`, ein Minimalsystem, das in QEMU bis zur Konsole kommt. *Fertig,
wenn der Bootpfad ohne Handgriff durchläuft.*

**Phase 6 — Testinfrastruktur.** `atomos-testkit`, `atomos-testd`, QEMU-Harness,
Level-Hierarchie, Mehr-Boot-Tests von Anfang an. *Fertig, wenn `atomos build
--test` alle vier Level fahren kann.*

**Phase 7 — Modul-Standardbibliothek.** In Wellen: erst Basis (Hostname,
Zeitzone, Tastatur, Locale, Paketinstallation, Dateien, Benutzer, systemd), dann
Speicher, dann Dienste. *Fertig, wenn jedes Modul Tests auf Level 3 oder 4 und
eine eigene Dokumentationsseite hat.*

**Phase 8 — Netzwerk und Firewall.** Abschnitte 11 und 12. Dies ist der
umfangreichste fachliche Block; plane ihn nicht als Nebensache. *Fertig, wenn die
in Abschnitt 11 genannte Messlatte mit Tests belegt ist.*

**Phase 9 — Speicher, Installer, Live-System.** Abschnitte 9, 10, 18. *Fertig,
wenn eine Installation in QEMU vollständig durchläuft, inklusive Neustart ins
installierte System.*

**Phase 10 — Update, Slots, Rückfall.** Abschnitt 19. *Fertig, wenn ein
absichtlich kaputtes Update automatisch zurückfällt, im Test nachgewiesen.*

**Phase 11 — Web-App-Adapter.** Abschnitt 15, nach der Recherche. *Fertig, wenn
jeder der sieben Adapter mit einem echten Beispielprojekt gebaut und erreicht
wurde.*

**Phase 12 — Sicherheitsprüfung und Feinschliff.** Abschnitt 22,
Paketdisziplin, Dokumentation vollständig, Fehlermeldungen durchgesehen.

Innerhalb einer Phase darfst du umsortieren. Phasen überspringen darfst du nicht.

## 4. Messaufgaben vor dem ersten Rust-Commit

Vier Dinge sind bewusst nicht am Schreibtisch entschieden worden, weil sie
gemessen gehören. Miss sie, schreibe das Ergebnis als Entscheidungsdokument nach
`docs/entscheidungen/`, und baue danach.

### 4.1 squashfs: backhand gegen mksquashfs

Vergleiche die reine Rust-Bibliothek `backhand` mit dem externen Werkzeug
`mksquashfs` an einem echten Rootfs. Gemessen wird:

| Kriterium | Warum es zählt |
| --- | --- |
| Größe des Ergebnisses | Geht direkt in die `.efi`-Größe ein |
| Dauer | Steht in jeder Bauschleife |
| Bit-Identität bei gleicher Eingabe | Voraussetzung für den Cache |
| Treue der erweiterten Attribute | Capabilities und Sicherheitskontexte dürfen nicht verloren gehen |
| Hardlinks | Ein Debian-Rootfs enthält viele |
| Sparse-Dateien | Größenunterschiede von Belang |

Die Rust-Bibliothek gewinnt, wenn sie in allen Kriterien mindestens gleichauf
liegt. Verliert sie irgendwo deutlich, nimm `mksquashfs` und kapsle es hinter
demselben Trait, damit der Wechsel später eine Zeile ist.

### 4.2 Größengrenze der `.efi`-Datei bei realer UEFI-Firmware

Das gesamte Rootfs liegt im UKI. Miss, wie groß eine `.efi` werden darf, bevor
reale Firmware aussteigt — nicht nur OVMF in QEMU, sondern **mindestens zwei
physische Maschinen**. Ergebnis ist eine Zahl, die als harte Warnschwelle in den
Bau eingebaut wird: Überschreitung bricht den Bau mit einer klaren Meldung, statt
ein unbootbares Image auszuliefern.

### 4.3 Abnahmetest der YAML-Bibliothek

`serde_yaml` ist tot (0.9.34, Repository archiviert), `serde_yml` ebenfalls
aufgegeben. Gesetzt ist **serde-saphyr**. Bevor du darauf aufbaust: nimm den
Entwurf des Schema-2-YAML aus Abschnitt 8 und prüfe, ob die Bibliothek ihn
vollständig, typisiert und mit brauchbaren Fehlermeldungen samt Zeilenangabe
einliest. Fällt sie durch, ist `noyalib` der Ausweichkandidat; die Entscheidung
kommt dann nach `QUESTIONS.md`.

### 4.4 Recherche der Web-Frameworks

Für jedes der sieben Frameworks in Abschnitt 15: den offiziellen Bau- und
Betriebsweg ermitteln, nicht den, den du zu kennen glaubst. Ergebnis ist pro
Framework eine Seite mit Baubefehl, Ausgabeverzeichnis, Laufzeitanforderung,
Umgebungsvariablen und der Frage, ob ein Prozess laufen muss oder statische
Dateien genügen. Erst danach entstehen die Adapter.

---

# Teil II — CONTRIBUTING.md: die unverhandelbaren Paragraphen

Diese Paragraphen bilden den Kern der `CONTRIBUTING.md`. Schreibe sie aus,
ergänze Nuancen und Beispiele, aber ändere keinen Inhalt. Zu jedem Paragraphen
gehört die Prüfung, die ihn erzwingt; steht dort keine, ist es dein Auftrag, eine
zu bauen.

## §1 Sprache

Alles im Repository ist **englisch**: Bezeichner, Kommentare, Fehlermeldungen,
CLI-Ausgaben, Commit-Nachrichten, Dokumentation in `docs/`. Grund: Das Projekt
soll später für Dritte offen sein, und gemischtsprachige Quelltexte altern
schlecht.

Die Planung mit dem Eigner findet auf **Deutsch** statt. `QUESTIONS.md` darf
deutsch geführt werden, weil sie nur der Abstimmung dient und nicht ausgeliefert
wird.

> Diese Festlegung ist vom Eigner noch nicht ausdrücklich bestätigt. Trage sie
> als erste Frage in `QUESTIONS.md` ein (Q-001) und arbeite bis zur Antwort nach
> dieser Regel.

## §2 Toolchain und Edition

Rust hat kein LTS. Nur die jeweils letzte stabile Fassung bekommt Korrekturen.
Daraus folgt:

- MSRV ist die **aktuelle stabile** Rust-Version, festgeschrieben in
  `rust-toolchain.toml`.
- **Edition 2024.**
- Vor Arbeitsbeginn prüfst du die installierte Toolchain. Ist sie älter als die
  aktuelle Stable, installierst du diese per `rustup` und trägst sie ein.
- Niemals Beta, niemals Nightly. Keine Funktion des Projekts darf von einem
  instabilen Merkmal abhängen.
- Das Anheben der Toolchain ist ein eigener Commit mit eigener Begründung, nie
  eine Beifuhr.

Stand bei Abfassung: Rust 1.98.1 (3. September 2026). Prüfe selbst, ob es
inzwischen eine neuere Stable gibt.

## §3 `unsafe` und die No-C-Politik

Jede Crate trägt `#![forbid(unsafe_code)]`.

Die einzige Ausnahme ist ein klar abgegrenztes **Syscall-Modul in `atomos-init`**,
das ohne `unsafe` nicht auskommt: `finit_module`, `mount`, `MS_MOVE`, `chroot`,
`exec`. Dort gilt:

- Das Modul ist die einzige Stelle im gesamten Workspace mit `unsafe`.
- Jeder einzelne `unsafe`-Block trägt im Quelltext eine Sicherheitsbegründung:
  welche Vorbedingung gilt, warum sie gilt, was passiert, wenn sie verletzt wird.
- Kein `unsafe` ohne Test, der die Vorbedingung absichert.

**Kein C.** Keine Crate mit C-Anteil, keine `*-sys`-Abhängigkeit, kein
`cc`-Buildschritt. `cargo-deny` führt eine Deny-Liste, die das maschinell
durchsetzt.

Diese Regel gilt für **unseren Rust-Code**, nicht für Software im Image.
dnsmasq, Caddy, PostgreSQL, systemd, der Kernel — all das ist C und völlig in
Ordnung. Wir schreiben kein C; wir verbieten es nicht der Welt.

## §4 Abhängigkeiten

Das Kriterium lautet: **gepflegt, verbreitet, erprobt → nehmen. Sonst selbst
bauen.**

Eine Abhängigkeit wird aufgenommen, wenn sie aktiv gepflegt wird, breit
eingesetzt ist, keinen C-Anteil hat und eine verträgliche Lizenz trägt. Eine
tote, exotische oder nur halb passende Bibliothek ist schlechter als eigener
Code.

Wenn du selbst baust, gilt eine hohe Schwelle: Der Eigenbau muss mindestens so
gut sein wie die Referenz, idealerweise besser. Nachzuweisen durch

- Differenztests gegen eine Referenzimplementierung,
- Fuzzing an allen Parsergrenzen,
- Messung, wo Geschwindigkeit oder Größe eine Rolle spielt.

Jede neue direkte Abhängigkeit braucht einen Absatz in `docs/entscheidungen/`:
was sie tut, warum sie, was die Alternative war. `cargo-udeps` entfernt
ungenutzte, `cargo-audit` und `cargo-deny` prüfen Verwundbarkeiten und Lizenzen
bei jedem Lauf.

## §5 Workspace und Abhängigkeitsrichtung

Alle zwölf Crates entstehen an Tag eins, auch wenn sie zunächst leer sind.
Nachträgliches Zerschneiden eines gewachsenen Monolithen funktioniert nicht.

| Crate | Aufgabe |
| --- | --- |
| `atomos-cli` | Befehle, Argumente, Ausgabe; einziger Ort für `anyhow` |
| `atomos-config` | Schema, Einlesen, Validierung |
| `atomos-engine` | Planner, Composer, Ausführung, Sandbox |
| `atomos-modulekit` | Traits und Werkzeuge, die Module benutzen |
| `atomos-modules` | Die Standardbibliothek der Module |
| `atomos-cache` | Cache-Key, Backends (btrfs und tar) |
| `atomos-oci` | Container-Abbilder holen und auspacken |
| `atomos-image` | squashfs, Initramfs, UKI |
| `atomos-testkit` | Testharness, QEMU, Level-Hierarchie |
| `atomos-init` | PID 1 im Image |
| `atomos-testd` | Prüf-Daemon im Gastsystem |
| `atomos-vault` | Geheimnisse, Schlüssel, TPM |

Die Richtung der Abhängigkeiten ist eine Regel, die CI erzwingt, nicht eine
Absicht:

- `atomos-config` kennt `atomos-engine` nicht.
- `atomos-modulekit` kennt kein einziges konkretes Modul.
- `atomos-modules` hängt von `atomos-modulekit` ab, nie umgekehrt.
- `atomos-init`, `atomos-testd` und `atomos-vault` hängen von nichts aus dem
  Bauteil ab; sie laufen im Zielsystem.

Ein Pull Request, der diese Richtung verletzt, wird von der Pipeline abgelehnt —
nicht von einem Reviewer.

**Auslieferung:** eine einzige, statisch gegen musl gebaute Binärdatei.
`atomos-init`, `atomos-testd` und `atomos-vault` werden per `include_bytes!`
eingebettet. Installation über `cargo install`; ein Debian-Paket ist nicht nötig.

## §6 Fehlerbehandlung

`thiserror` für Bibliotheksfehler, `anyhow` ausschließlich an der CLI-Grenze.
Kein `unwrap()`, kein `expect()`, kein `panic!` außerhalb von Tests und außerhalb
von Stellen, an denen ein Fehlschlag ein Programmierfehler ist — und dort mit
einer Meldung, die sagt, welche Annahme verletzt wurde.

**Fehlermeldungen sind ein Produktmerkmal, kein Nebenprodukt.** Jeder Fehler beim
Bauen nennt:

- wo es geschehen ist: welches Modul, welcher Schritt im Plan,
- was erwartet wurde und was vorgefunden wurde,
- welche Stelle in der YAML schuld ist, mit Datei, Zeile und Spalte,
- was der Nutzer tun kann, wenn das ableitbar ist.

Das ist keine Höflichkeit. Es wird überwiegend von Agenten gebaut, und eine
Meldung der Art »build failed« kostet eine halbe Sitzung. Die Zeilenangabe aus
der YAML muss durch den gesamten Weg durchgereicht werden: Parser → Validierung →
Planner → Modul. Verliert eine Schicht die Herkunft, ist das ein Fehler, kein
Schönheitsmangel.

## §7 Tests

**Kein Modul ohne Tests. Kein Merge ohne grüne Pipeline. Ausnahmslos.**

Die Level-Hierarchie aus v1 wird übernommen:

| Level | Was geprüft wird |
| --- | --- |
| L1 | Der Mechanismus funktioniert (Einheitstest, reine Logik) |
| L2 | Das Betriebssystem hat die Einstellung übernommen |
| L3 | Die Einstellung ist wirksam — der Dienst verhält sich tatsächlich so |
| L4 | Der ganze Stapel tut, was er soll, in der laufenden VM |

Level 1 zählt niemals als alleiniger Nachweis. Für alles, was Ports, Benutzer
oder Dateien nach außen exponiert, ist Level 3 oder 4 zwingend.

Weitere Pflichten:

- **Paarweises Testen** von Konfigurationskombinationen statt echter
  Permutationen. Das vermeidet die kombinatorische Explosion und findet in der
  Praxis fast alle Wechselwirkungen.
- **Erschöpfende Validierungstests.** Fehleingaben sind Pflichtfälle, nicht Kür:
  fehlende Felder, falsche Typen, widersprüchliche Angaben, Grenzwerte.
- **Mehr-Boot-Tests** sind von Anfang an im Harness, nicht später nachgerüstet.
- **Fuzzing** an allen Parsergrenzen.
- **Der Kern ist zu 100 % abgedeckt.** Kern heißt: Planner, Cache-Key-Ableitung,
  Composer-Expansion, Konfigurationsvalidierung, Unit-Rendering,
  UKI-Sektionslayout.
- **Zeitlimits werden in Kategorien vergeben**, nicht als eine Zahl. Ein
  Einheitstest hat Sekunden; `apt-get` und `mksquashfs` laufen legitim Minuten.
  Ein Test ohne Kategorie bekommt die strengste.

## §8 Dokumentation

Die Dokumentation liegt vollständig in `docs/` und ist ein **durchverlinktes
Markdown-Gehirn nach Art von Obsidian**: dicht verwoben, von vorn bis hinten
begehbar, extrem detailliert. Sie ist kein Anhang, sondern Teil des Produkts.

- Jedes Modul hat eine eigene, menschenlesbare Seite: was es tut, welche Felder
  es kennt, was es voraussetzt, welche Ports es anmeldet, welche Tests es
  mitbringt, welche Fallstricke es gibt, ein vollständiges Beispiel.
- **CI erzwingt das.** Ein Modul ohne Dokumentationsseite bricht den Bau. Ein
  Feld im Schema ohne Erwähnung in der Doku bricht den Bau.
- Zusätzlich vollständige Code-Dokumentation: jedes öffentliche Element trägt
  einen Doc-Kommentar. `#![warn(missing_docs)]` ist in CI ein Fehler.
- Tote Verweise brechen den Bau.
- Die Dokumentation ist über die CLI aufrufbar.

## §9 Commits und Git

**Conventional Commits, maschinell geprüft.** Der Grund ist nicht Geschmack: Bei
Agenten als Autoren ist ein prüfbares Format die einzige Möglichkeit, Ordnung zu
halten.

- Ein Commit, ein Gedanke. Keine Sammel-Commits.
- Der Text sagt, **warum**, nicht nur was — das Was steht im Diff.
- **Niemals `Co-Authored-By` mit einem Modell- oder Assistentennamen. Niemals ein
  Hinweis auf KI-Autorenschaft in Commit, Pull Request oder Quelltext. Ohne
  Ausnahme.**
- Jeder Commit lässt die Pipeline grün. Es gibt kein Nachbessern im nächsten
  Commit.
- Das Repository beginnt leer. Es wird nichts aus v1 importiert.

## §10 CI und Qualitätswerkzeuge

**CI ab Commit 1.** Nicht ab einem Zeitpunkt, an dem es sich lohnt — ab dem
ersten Commit.

Die Pipeline führt mindestens aus:

| Werkzeug | Anforderung |
| --- | --- |
| `cargo fmt` | Abweichung ist ein Fehler |
| `cargo clippy` | `clippy::pedantic` als Fehler, keine pauschalen Ausnahmen |
| `cargo test` | Alle Level, die ohne VM laufen |
| QEMU-Harness | Die Level-3- und Level-4-Tests |
| `cargo-deny` | Lizenzen, Doppelungen, die No-C-Liste |
| `cargo-audit` | Bekannte Verwundbarkeiten |
| `cargo-udeps` | Ungenutzte Abhängigkeiten |
| Abdeckung | Harte Schwellen, Kern 100 % |
| Abhängigkeitsrichtung | Die Regeln aus §5 |
| Dokumentationsprüfung | §8, inklusive toter Verweise |
| Commit-Format | §9 |
| Fuzzing | Regelmäßig, mit aufbewahrtem Korpus |

Eine unterdrückte Warnung braucht eine Begründung in derselben Zeile.
`#[allow(...)]` ohne Kommentar ist ein Fehler.

## §11 Lizenz

**Apache 2.0** für alles. Einheitlich, ohne zweigeteilte Konstruktion.

Der Weg dorthin war: GPLv3 schied aus, weil die Anti-Tivoisierungs-Klausel mit
Secure Boot und gesiegelten Geräten kollidiert. MIT schied aus, weil ihm die
Patentklausel fehlt, die im Unternehmensumfeld zählt. Apache 2.0 hat beides
gelöst.

Jede Datei trägt den Lizenzhinweis. `cargo-deny` prüft, dass keine eingezogene
Abhängigkeit damit unverträglich ist.

## §12 Die Härtungsmaxime

Dies ist der wichtigste inhaltliche Paragraph. Er lautet:

> **Überall so sicher, wie es sinnvoll möglich ist — Kernel, Betriebssystem,
> Dienste, Netzwerk — aber niemals so weit, dass legitime Funktion oder
> Entwicklungsarbeit bricht.**

Daraus folgt:

- Härtung ist **nicht abschaltbar**. Es gibt keinen Schalter, keine
  Umgebungsvariable, kein Feld in der YAML, das sie lockert.
- Härtung ist **Voreinstellung**, nicht Option. Wer etwas öffnen will, muss es
  ausdrücklich und benannt tun.
- Wo Härtung eine legitime Funktion bricht, wird **dokumentiert abgewogen**,
  nicht blind zugedreht. Die Abwägung kommt als Absatz in die Dokumentation, mit
  Begründung.
- Jede bewusste Lockerung ist eine **benannte Ausnahme nach §15**, nie ein
  stilles Weglassen.

Der Hintergrund: Cybersicherheit ist inzwischen hartes Gesetz, nicht Empfehlung.
Die Orientierung ist **ISO 27001** — als Managementnorm ist sie kein
Produktstandard, aber ihre technische Ableitung ist verbindlich:

- Härtung nicht abschaltbar,
- **SBOM Pflicht** für jedes Artefakt,
- **signierte Artefakte**,
- **Secure Boot, dm-verity und TPM bereits in der ersten Ausbaustufe.**

## §13 Reproduzierbarkeit und Cache

**Es gibt kein Snapshot-Pinning.** Gebaut wird gegen schnelle Debian-Spiegel, mit
den Paketen, die es heute gibt. Das ist gewollt: Sicherheitsaktualisierungen
sollen nachziehen, ohne dass jemand eine Datei pflegen muss.

Der Preis ist, dass dieselbe YAML an einem anderen Tag ein anderes Ergebnis
liefern kann. Das wird nicht versteckt, sondern ausdrücklich dokumentiert und
durch **Protokollpflicht** beherrschbar gemacht:

- Jedes installierte Paket landet mit Version und Prüfsumme in
  `build.manifest.json` und in der SBOM.
- Der Zeitpunkt des Baus wird festgehalten.
- Damit ist jedes ausgelieferte Image im Nachhinein exakt erklärbar, auch wenn es
  nicht Bit für Bit nachbaubar ist.

**Cache-Key:** `SHA256(parent || version || module_id || canonical_yaml || aux)`,
wie in v1 — mit einer Änderung. Statt einer globalen atomos-Version geht eine
**`CACHE_EPOCH` pro Modul** ein. Jede Verhaltensänderung eines Moduls muss dessen
Epoche erhöhen. Das ist review-pflichtig: Wer ein Modul ändert, ohne die Epoche
anzufassen, muss begründen, warum das Verhalten identisch bleibt.

Beide Cache-Backends existieren (btrfs-Snapshots und tar), die Wahl trifft die
Engine selbst nach dem vorgefundenen Dateisystem.

## §14 Laufzeitmodell

**Synchron, mit Threads. Kein async, kein tokio im Engine-Baum.** Die Engine
wartet auf Prozesse, nicht auf Netzwerk-Ein-/Ausgabe; asynchrone
Laufzeitumgebungen kaufen hier nichts und kosten Lesbarkeit und
Fehlersuchbarkeit.

Die einzige Stelle mit Netzwerklast ist das Holen von Container-Abbildern. Sie
wird in `atomos-oci` gekapselt — entweder mit `ureq` oder mit einer lokal
gekapselten Laufzeitumgebung, die nach außen synchron aussieht.

Der Bau läuft zunächst **linear**. Parallelität kommt erst, wenn eine Messung
zeigt, dass sie sich lohnt, und dann als eigener, belegter Schritt.

Die Build-Sandbox ist ein Shell-Out an `unshare`, `newuidmap` und `newgidmap`.
Das ist die bewusste Wahl gegen eine eigene Namespace-Implementierung, weil
letztere `unsafe` erfordert hätte.

## §15 Ausnahmen

Es gibt genau **drei** bewilligte Ausnahmen, und sie stehen alle in diesem
Dokument:

1. Das Syscall-Modul in `atomos-init` darf `unsafe` benutzen (§3).
2. Das Live-Installer-System startet ohne Passwort automatisch an und führt die
   TUI als Nutzlast von PID 1 aus (Abschnitt 18).
3. Die Rescue-Shell existiert, ist aber nur über einen ausdrücklichen
   Kernel-Parameter erreichbar (Abschnitt 17).

Eine weitere Ausnahme entsteht nur so: Du beschreibst sie in `QUESTIONS.md` mit
Anlass, Umfang, Risiko und Alternative, und der Eigner bewilligt sie. Bis dahin
gilt die Regel. **Eine Ausnahme, die du dir selbst gibst, ist ein Regelbruch.**

## §16 Geltung

Diese Paragraphen gelten für jeden Beitrag, unabhängig davon, ob ihn ein Mensch
oder ein Agent schreibt, und unabhängig davon, wie eilig etwas ist. Sie werden
nicht für einen Sonderfall ausgesetzt.

Wer eine Regel für falsch hält, **ändert sie** — durch eine Frage in
`QUESTIONS.md` und eine Entscheidung des Eigners. Nicht durch Umgehen.

---

# Teil III — Fachliche Anforderungen

## 8. Das YAML: Schema 2

**Harter Schnitt auf `schema: 2`.** v1 läuft nirgends produktiv; es gibt
niemanden, auf den Rücksicht zu nehmen wäre. Das Schema wird neu entworfen und
vereinfacht, nicht übernommen.

### Der Leitsatz

> **Man muss auf einen Blick sehen, was gebaut wird.**

Daraus folgen die Gestaltungsregeln:

- **Flach, wo es geht.** Verschachtelung nur, wo sie eine echte Zugehörigkeit
  abbildet.
- **Sinnvolle Vorgaben.** Was fast immer gleich ist, steht nicht in der Datei.
- **Kein zweiter Weg für dieselbe Sache.** Jede Angabe hat genau eine
  Schreibweise. Bequemlichkeitsvarianten sind verboten, auch wenn sie freundlich
  wirken.
- **Keine Altlasten.** `apps`, `domains` und `dyndns` fallen ersatzlos weg
  (ts-auth ist ein eigenes Projekt).
- Jede Fehlermeldung nennt Datei, Zeile und Spalte (§6).

### YAML bleibt

Die Alternativen wurden geprüft und verworfen: TOML verliert die sichtbare
Verschachtelung (ein Pool-Beispiel braucht dort 34 statt 18 Zeilen, mit
positionsabhängigen Abschnittsüberschriften), JSON kennt keine Kommentare, HCL,
Dhall, CUE und KDL bringen eine Lernhürde ohne Gegenwert.

Bibliothek: **serde-saphyr**, typisiert, ohne generischen `Value`-Umweg.
Abnahmetest vor dem Aufbau (Abschnitt 4.3).

### Was das Schema mindestens abdecken muss

| Block | Inhalt |
| --- | --- |
| Grunddaten | Schema-Version, Name, Beschreibung |
| System | Hostname, Zeitzone, Tastatur, Locale (wird automatisch eingezogen) |
| Pakete und Dateien | Was installiert und was hineinkopiert wird |
| Benutzer | Konten, Gruppen, Schlüssel |
| Speicher | Pools und Subvolumes (Abschnitt 9) |
| Netzwerk | Logische Netze und ihre Rollen (Abschnitt 11) |
| Firewall | Regeln je Netzwerkpaar (Abschnitt 12) |
| Dienste | Caddy, PostgreSQL, Container, Web-Apps |
| Domains | DynDNS, ACME, Zertifikate (Abschnitt 13) |
| Ziel | Installation oder Netzwerkboot (bestimmt das FirstBoot-Verhalten) |
| Ausgabe | Am Ende der Datei: nur UKI, nur Live-Image, oder beides |

### Der Ausgabe-Block

Neu gegenüber v1 und bewusst ans Ende der Datei gesetzt, weil er das Letzte ist,
was man beim Lesen wissen will. Er legt fest, was ein Bau-Lauf produziert:

- nur das UKI,
- nur das Live-Installer-Image,
- beides.

**Ein Bau-Lauf, ein Cache-Baum.** Das UKI, das im Live-Image eingebacken ist, ist
bitgleich mit dem einzeln ausgelieferten. Es wird nicht zweimal gebaut.

### Entwurfsauftrag

Entwirf das Schema als erste inhaltliche Arbeit in Phase 3 und lege es dem Eigner
als **Beispieldatei** vor, nicht als Typdefinition. Eine realistische,
vollständige YAML für einen Router mit zwei Netzen, einer Web-App und einer
Datenbank ist die beste Prüfung des Leitsatzes: Wenn man sie nicht in einem
Durchgang versteht, ist das Schema falsch.

## 9. Das Speichermodell

**Nur btrfs.** Kein anderes Dateisystem zur Auswahl. **Kein Swap.**

Das Root-Dateisystem bleibt ein RAM-Overlay aus dem UKI (Abschnitt 17). btrfs
betrifft ausschließlich die **Datenpartitionen**. Dadurch ist alles im UKI
zustandslos und darf jederzeit ausgetauscht werden.

### Pools und Subvolumes

Die YAML beschreibt **Pools** mit Mindestanforderungen — insbesondere der Zahl
der Platten — und darunter **Subvolumes** mit ihren Einhängepunkten. Mehrere
Pools sind möglich, etwa `system` und `backup`.

Der Nutzer ordnet im Installer nur reale Platten zu. **In der YAML steht kein
Gerätepfad und keine Seriennummer.**

### `enforce_integrity` statt RAID-Level

Im YAML steht kein RAID-Level. Stattdessen gibt es je Pool den Schalter
`enforce_integrity`.

Ist er gesetzt, verlangt der Pool mindestens eine Spiegelung über zwei Platten —
denn btrfs kann einen Prüfsummenfehler nur dann heilen, wenn es eine zweite gute
Kopie gibt. **Erkennen ohne Reparieren ist kein Integritätsschutz.**

Das konkrete Profil (RAID1, RAID10, je nach Plattenzahl) leitet der Installer ab.
Bekommt ein Pool mit `enforce_integrity` nur eine Platte zugeordnet, **verweigert
der Installer die Installation**. Er warnt nicht; er macht es nicht.

### Die Layout-Prüfsumme

Aus der kanonischen Form des Layouts — Pools, Plattenzahl, Profil, Subvolumes,
Einhängepunkte — wird automatisch eine Prüfsumme gebildet.

Sie geht **nicht** über Seriennummern oder Gerätepfade. Das ist Absicht: Eine
getauschte Platte darf kein inkompatibles Layout ergeben.

Der Installer schreibt die Prüfsumme zusammen mit der Plattenzuordnung in ein
Manifest auf die Platte.

### Was ein Breaking Change ist

Nur eine Änderung am **Speicher-Layout**. Alles andere ist zustandslos.

| Zeitpunkt | Verhalten |
| --- | --- |
| Bauzeit | Hinweis, wenn das Layout von einem bekannten Vorgänger abweicht (gegen Lockfile beziehungsweise Cache geprüft) |
| Installation / Update | Harte Schranke. Weicht die Prüfsumme ab, gibt es eine ausdrückliche Warnung mit Hinweis auf Datenverlust. Niemals stillschweigend |

### Verschlüsselung

Wird unterstützt, getestet und ausgeliefert — aber sie ist **ausdrücklich zu
aktivieren**, nicht Voreinstellung.

Sie sitzt auf **Pool-Ebene, unterhalb von btrfs**. Anders herum gingen
Prüfsummen und Selbstheilung verloren, und genau die sind der Grund für btrfs.

Der Schlüssel liegt im TPM. Ein Ersatzschlüssel liegt im Vault (Abschnitt 20).

## 10. Die Settings-YAML

Es gibt **zwei getrennte Beschreibungen**, und die Trennung ist das ganze
Konzept:

| Datei | Antwortet auf | Gilt für |
| --- | --- | --- |
| Image-YAML | Was ist dieses System? | Alle Maschinen gleich |
| Settings-YAML | Auf welcher Maschine läuft es? | Genau dieses Gerät |

Die Image-YAML wird gebaut. Die Settings-YAML entsteht bei der Installation und
liegt auf der Platte.

### Inhalt der Settings-YAML

- Zuordnung Pool → reale Platten
- Zuordnung logisches Netzwerk → reale Schnittstelle
- PPPoE-Zugangsdaten
- Die Layout-Prüfsumme aus Abschnitt 9

Alle Geheimnisse laufen über `atomos-vault`, niemals im Klartext in dieser Datei.

### Lebenszyklus

- Sie **überlebt Updates**. Ein Update tauscht das UKI, nicht die
  Maschinenbindung.
- Beim Update wird sie automatisch erkannt; der Nutzer muss nichts erneut
  eingeben.
- Im Live-Installer ist sie über die TUI auswählbar, falls mehrere vorliegen.
- **Die TUI kommt auch beim normalen ersten Start hoch**, nicht nur im
  Live-System. Ein Gerät, das ohne Installer direkt sein UKI bootet, braucht
  denselben Weg, seine Maschinenbindung zu setzen.

### Export

Es gibt einen **Export-Befehl**, der die Settings-YAML herausschreibt.

Der Grund ist praktisch: Geht die Platte kaputt, ist sonst die gesamte Zuordnung
von Pools, Schnittstellen und Zugangsdaten verloren, und jemand sitzt vor Ort und
rekonstruiert sie. Der Export kostet fast nichts und rettet einen ganzen
Arbeitstag.

Der Export enthält **keine Klartextgeheimnisse**. Wo Geheimnisse gebraucht
werden, exportiert er die Verweise und, auf ausdrückliche Anforderung, eine
gesondert verschlüsselte Ablage aus dem Vault.

## 11. Netzwerk

### Das mentale Modell

Ein Netzwerk hat genau **eine Rolle**, und die Rolle bestimmt alles Weitere:

| Rolle | Bedeutung | Was konfiguriert wird |
| --- | --- | --- |
| Teilnehmer | Wir hängen an einem fremden Netz | DHCP-Client, statische Adresse oder PPPoE |
| Versorger | Wir sind das Netz | Eigener DHCP-Server über dnsmasq, mit Bereich und allen Optionen |

Netzwerke tragen **logische Namen** — `privat`, `extern`, `gast`. Niemals `eth0`.
Der Nutzer beschreibt Netze; welche Buchse das ist, entscheidet der Installer.

### Technischer Unterbau

- Backend ist **NetworkManager**.
- Darunter abbildbar: Link Aggregation (LACP), VLAN, PPPoE.
- Die Zuordnung realer Schnittstellen zu logischen Netzen erfolgt im Installer
  und landet in der Settings-YAML.
- **Nur IPv4.** IPv6 wird als Stack vollständig deaktiviert — im Kernel, in
  NetworkManager, in jedem Dienst. Kein halb abgeschalteter Zustand, in dem noch
  etwas auf `::1` lauscht.

### NTP

Modern und sicher konfiguriert, ohne dass der Nutzer etwas dafür tun muss.

Ist auf einem Netz ein DHCP-Server aktiv, wird **automatisch** auch ein
NTP-Server bereitgestellt und per DHCP-Option bekanntgegeben. Das braucht keine
Zusatzkonfiguration in der YAML.

### Die Messlatte

> Alles, was ein Unifi-Gateway oder eine gängige Cisco-Konfiguration im
> Kleinunternehmen kann, muss über die atomos-YAML abbildbar sein —
> einschließlich der komplexen Fälle, und zu 100 % mit Tests belegt.

Das ist der umfangreichste fachliche Block des Projekts. Plane ihn nicht als
Nebensache neben den Modulen, sondern als eigene Phase mit eigenem Entwurf.

### Abgrenzung

Die No-C-Regel aus §3 gilt für **unseren Rust-Code**. dnsmasq und NetworkManager
sind in C geschrieben und werden ganz normal benutzt. Wir konfigurieren sie, wir
schreiben sie nicht neu.

## 12. Firewall

**Nur nftables.** Kein iptables, keine Kompatibilitätsschicht, kein
`iptables-nft`-Wrapper. Ein Weg.

### Regeln je Netzwerkpaar

Die YAML beschreibt, **wer wohin darf** — als Beziehung zwischen zwei benannten
Netzen. Daraus leitet das Modul den Router-Modus, die Weiterleitungsregeln und
die Adressumsetzung ab. Der Nutzer schreibt keine Ketten.

### Portanmeldung durch Module

Das `PortDeclarer`-Prinzip aus v1 bleibt: Ein Modul meldet an, welche Ports es
braucht. Aber:

> **Eine Öffnung muss immer ein Netzwerk benennen.**

Es gibt kein pauschales Öffnen und keine Kurzschreibweise dafür. Wer einen Dienst
erreichbar machen will, sagt **aus welchem Netz**. Der Standard ist geschlossen.

### Harte Schemagrenzen

Drei Dienste können nach außen **gar nicht** geöffnet werden. Der Versuch ist ein
Validierungsfehler beim Bauen, keine Warnung:

- DNS
- DHCP
- NTP

Das ist Selbstschussverhinderung. Ein offener DNS- oder NTP-Dienst ist ein
Verstärker für Angriffe auf Dritte, und niemand tut das absichtlich. Deshalb wird
es nicht erlaubt und dann bedauert, sondern von vornherein unmöglich gemacht.

### Ratenbegrenzung als Voreinstellung

Jeder mitgelieferte, erreichbare Dienst bekommt von Haus aus eine
Ratenbegrenzung — ohne dass jemand daran denken muss:

| Dienst | Wogegen |
| --- | --- |
| DHCP | Anfrageschwemmen im eigenen Netz |
| DNS | Verstärkung und Erschöpfung |
| NTP | Verstärkung |
| SSH | Anmeldeversuche |

Dazu kommt ein Schutz gegen Verbindungsfluten auf der Ebene der Zustandstabelle.

### Was daraus folgt

**Fail2ban wird nicht gebraucht.** SSH erlaubt ausschließlich Schlüsselanmeldung
(Abschnitt 20); die eingebaute Drosselung von sshd plus die nftables-Rate
genügen. Ein zusätzlicher Dienst, der Logdateien liest und Regeln schreibt, wäre
nur zusätzliche Angriffsfläche.

## 13. Reverse Proxy, Domains, Zertifikate

### Erreichbarkeit läuft immer über den Proxy

Wenn die YAML sagt, eine Anwendung sei aus Netz X erreichbar, bedeutet das: **der
Reverse Proxy ist aus X erreichbar und leitet dorthin weiter.**

Die Anwendung selbst bekommt niemals einen eigenen offenen Port — es sei denn,
das steht ausdrücklich und zusätzlich in der YAML. Ohne jede Angabe ist sie gar
nicht von außen erreichbar.

Das ist eine der wichtigsten Vereinfachungen des Schemas: Ein Feld beschreibt
Erreichbarkeit, und es gibt keinen zweiten Weg, versehentlich einen Port
aufzumachen.

### Das Domain-Modul

Ein Modul deckt beides ab: **dynamisches DNS** und **ACME über Caddy**.

Die Art der Challenge ist eine eigene Einstellung, unabhängig von der
Erreichbarkeit. Das ist bewusst entkoppelt, weil daraus der wichtigste Normalfall
entsteht:

> Eine öffentliche Domäne mit gültigem Zertifikat, **ohne dass irgendein Port
> nach außen offen steht** — per DNS-Challenge.

Wenn nichts nach außen offen ist, ist DNS-Challenge der Regelfall, nicht die
Ausnahme.

### Interne CA

Eine interne Zertifizierungsstelle wird **zur Bauzeit** erzeugt.

- Das Stammzertifikat ist aus dem Bauergebnis herausziehbar, damit man es auf
  Klienten verteilen kann.
- Der private CA-Schlüssel kommt in den **Vault** und niemals ins Image. Ein
  Image ist zustandslos und austauschbar; ein CA-Schlüssel darf das nicht sein.

### mTLS und Zugangszertifikate

Ein Klient-Zertifikat als Zugangsvoraussetzung muss in der YAML abbildbar sein.
Caddy kann das; das Modul macht es aussprechbar.

### Caddy-Härtung

Jede von atomos erzeugte Caddy-Konfiguration bringt von Haus aus mit:

- Ratenbegrenzung,
- Größenbeschränkung für Anfragen,
- Zeitlimits gegen langsame Angriffe,
- moderne TLS-Einstellungen,
- Sicherheitskopfzeilen,
- keine Verzeichnisauflistung,
- keine Versionsanzeige.

## 14. Der Modulkatalog

### Bestand aus v1 (23 Module)

`kernel-install` · `hostname` · `timezone` · `keyboard` · `locale` (wird
automatisch eingezogen) · `apt-install` · `file-copy` · `btrfsmount` ·
`persistent-volume` · `postgres` · `secret-vault` · `caddy` · `reverse-proxy` ·
`static-web` · `users` · `systemd-units` · `systemd-service` · `systemd-timer` ·
`podman-base` · `container-image` · `podman-pod` · `podman-container` · `tests`

### Was sich ändert

| Modul | Änderung |
| --- | --- |
| `reverse-proxy`, `static-web`, `postgres` | Bleiben, aber ohne jedes Wissen über ts-auth |
| `podman-base`, `container-image` | Lösen sich weitgehend auf (siehe Abschnitt 16) |
| Alle Dienstmodule | Melden Ports an, aber eine Öffnung benennt immer ein Netz (Abschnitt 12) |

### Neue Module

- **Firewall** (nftables) — Abschnitt 12
- **Netzwerk** (NetworkManager) — Abschnitt 11
- **Domain** (DynDNS + ACME) — Abschnitt 13
- **Journal** — Abschnitt 16
- **Web-App** mit Framework-Adaptern — Abschnitt 15

### Der Modul-Trait

In v1 gab es **55 ungeprüfte Type-Assertions** an der Modulgrenze. Das
verschwindet: **typisierter Trait plus generierter Erasure-Adapter.** Der Adapter
wird erzeugt, nicht von Hand geschrieben, damit die Typisierung nicht an einer
vergessenen Stelle durchlöchert wird.

### Der FirstBoot-Trait

Ersetzt die vier handgeschriebenen Oneshot-Units aus v1. Die Regel dahinter ist
wichtiger als der Mechanismus:

> **So viel wie möglich zur Bauzeit. Alles Hardwarebezogene im Installer. Für den
> ersten Start bleibt nur das, was nirgendwo anders hingehört.**

Für den ersten Start bleibt genau zweierlei:

1. Das einmalige Anlegen leerer Datenbereiche — etwa das PostgreSQL-Datenverzeichnis
   auf der Datenpartition.
2. Maschineneigene Schlüssel, die niemals aus einem Image stammen dürfen:
   Maschinen-ID, SSH-Wirtsschlüssel.

Alles andere ist ein Zeichen dafür, dass etwas zur Bauzeit versäumt wurde.

**Verhalten beim Netzwerkboot:** Dort gibt es keinen Installer. Deshalb steht in
der YAML das **Ziel** — Installation oder Netzwerkboot — und der Trait richtet
sich danach:

| Ziel | Verhalten |
| --- | --- |
| Installation | Einmalig, mit Markierung auf der Platte |
| Netzwerkboot | Bei jedem Start, weil es keinen dauerhaften Zustand gibt |

## 15. Das Web-App-Modul

Ein Modul mit Adaptern für **sieben Frameworks**: Svelte, SvelteKit, Vue, Nuxt,
React, Angular, Next.js.

### Grundzüge

- **Node in aktueller LTS**, systemweit installiert.
- Der Bau findet **zur Bauzeit** statt, nicht auf dem laufenden Gerät. Das
  Zielsystem hat kein npm-Verzeichnis und keine Werkzeugkette.
- Läuft ein Prozess, dann in einer gehärteten systemd-Unit nach den Regeln aus
  Abschnitt 16.
- Die Anwendung meldet sich beim Reverse Proxy an und bekommt **keinen eigenen
  offenen Port** (Abschnitt 13).

### Grobe Zweiteilung

| Gruppe | Frameworks | Betrieb |
| --- | --- | --- |
| Statisch | Svelte, Vue, React, Angular | Caddy liefert die gebauten Dateien direkt aus. Kein Prozess |
| Serverseitig | SvelteKit, Nuxt, Next.js | Node-Unit hinter dem Proxy |

Diese Einteilung ist die **Erwartung, nicht das Ergebnis**. Sie kann sich durch
die Recherche verschieben — etwa wenn ein Framework je nach Adapter beides kann.

### Der Recherchauftrag

Bevor ein Adapter entsteht, ermittelst du für jedes der sieben Frameworks den
offiziellen Weg. Nicht den, den du zu kennen glaubst — die Frameworks haben sich
in diesem Bereich mehrfach geändert.

Ergebnis ist pro Framework eine Seite in `docs/` mit:

- dem offiziellen Baubefehl,
- dem Ausgabeverzeichnis,
- der Laufzeitanforderung (Prozess oder nicht),
- den nötigen Umgebungsvariablen,
- dem empfohlenen Adapter beziehungsweise Ausgabemodus, wo das Framework mehrere
  kennt,
- Besonderheiten beim Betrieb hinter einem Reverse Proxy.

### Abnahme

Jeder Adapter wird mit einem **echten Beispielprojekt** gebaut und im QEMU-Test
tatsächlich aufgerufen. Ein Adapter, der nur in der Theorie funktioniert, gilt
als nicht vorhanden.

## 16. Container, Journal, systemd-Units

### Container werden schlanker

Das Containermodell aus v1 wird stark vereinfacht:

- Entweder **ein einzelner Container**, oder **mehrere Container in einem Pod**
  mit eigenem Netzwerk. Mehr Fälle gibt es nicht.
- Abbilder kommen **ausschließlich aus einer normalen Registry**. Es wird nichts
  lokal gebaut.
- **Podman erzeugt über Quadlet die systemd-Units.** Wir schreiben sie nicht
  selbst.

Damit lösen sich `podman-base` und `container-image` weitgehend auf.

> **Hinweis für die Umsetzung:** Ein Container erreicht den
> PostgreSQL-Unix-Socket des Wirts nur, wenn dieser per Podman ausdrücklich
> hineingereicht wird. Das muss das Modul können, sonst ist die
> Socket-only-Regel aus Abschnitt 20 in Container-Aufbauten nicht benutzbar.

### Das Journal-Modul

Ein eigener Rust-Log-Daemon war angedacht und wurde **verworfen**. journald kann
das, und es gibt keinen Grund, ihn nachzubauen.

Stattdessen gibt es ein Modul, das automatisch eingespielt wird und journald
richtig einstellt:

- Persistenz über Neustarts hinweg,
- Größengrenzen,
- Aufbewahrungsdauer,
- sicherstellen, dass alles dort landet: Kernel, Dienste, Container,
- ein Weiterleiter für Software, die stur in Dateien schreibt.

**Kein logrotate.** Ein zweiter Mechanismus für dieselbe Aufgabe ist genau die
Art von Doppelweg, die das Projekt vermeidet.

Die später geplante Auswertungs-Web-App setzt direkt am Journal an. Es entsteht
keine eigene Rust-Komponente im Kern dafür.

### systemd-Units

Hier gilt eine scharfe Zweiteilung, und sie ist wichtig:

| Unit-Art | Behandlung |
| --- | --- |
| Von Debian mitgeliefert | **Unangetastet lassen.** Wer sie überschreibt, bricht Paketaktualisierungen |
| Von atomos selbst erzeugt | **Hart härten** |

Für selbst erzeugte Units (Web-Apps, Container, eigene Dienste) gilt mindestens:

- kein Schreibzugriff auf das System,
- private Verzeichnisse,
- keine neuen Rechte erwerbbar,
- eingeschränkte Systemaufrufe,
- ein eigener Benutzer je Dienst.

Wo eine Härtung einen Dienst tatsächlich bricht, gilt §12: dokumentiert abwägen,
nicht stillschweigend weglassen.

## 17. Boot und Init

### Das RAM-Overlay bleibt

Das Rootfs liegt als zstd-komprimiertes squashfs im Arbeitsspeicher. Der Kernel
entpackt nur die Blöcke, die tatsächlich angefragt werden — in der Praxis ein
Drittel bis ein Viertel des Gesamtumfangs. Darüber liegt ein tmpfs als
Schreibschicht.

Beim Bauen wird mit **hoher Kompressionsstufe** gearbeitet. Bauzeit ist billig,
`.efi`-Größe ist teuer.

Das Modell hat zwei Vorteile, die über die Eleganz hinausgehen:

1. **Ein Plattenausfall legt das System nicht lahm.** Ein Router läuft weiter,
   auch wenn die Datenplatte stirbt.
2. **Netzwerkboot funktioniert ohne Sonderweg**, weil ohnehin alles im Image
   steckt.

Die Größengrenze wird gemessen (Abschnitt 4.2) und danach als harte Schranke
eingebaut.

### atomos-init

PID 1 im Image. Die einzige Komponente mit `unsafe`, streng gekapselt (§3):
`finit_module`, `mount`, `MS_MOVE`, `chroot`, `exec`.

### Fehlerverhalten: keine Shell

Das Verhalten aus v1 wird **umgedreht**. Wenn der Start scheitert:

1. Eine klare Fehlermeldung auf der Konsole — was fehlgeschlagen ist, in Worten,
   nicht als Fehlernummer.
2. Ein Eintrag im Journal, soweit das schon läuft.
3. **Anhalten.**

Keine Rescue-Shell. Eine automatisch erscheinende Root-Shell auf einer physischen
Konsole ist eine Hintertür, kein Komfortmerkmal.

Die Rescue-Shell existiert, aber nur über einen ausdrücklichen Kernel-Parameter.
In `--test`-Läufen wird sie automatisch aktiviert, damit die Fehlersuche im
Entwicklungsalltag nicht leidet.

### Kein /etc/fstab

Die Einhängepunkte ergeben sich aus dem Pool- und Subvolume-Modell (Abschnitt 9).
Eine zweite, handgepflegte Wahrheit über dieselbe Sache entsteht nicht.

### Secure Boot, dm-verity, TPM

Alle drei gehören in die **erste Ausbaustufe**, nicht in eine spätere (§12).
`atomos install` setzt die Secure-Boot-Einträge für die konkrete Maschine
(Abschnitt 18).

## 18. Installer, Live-System, Netzwerkboot

### Die vier Auslieferungswege

| Weg | Beschreibung |
| --- | --- |
| Netzwerkboot | Für große Flotten, etwa Kassensysteme im Einzelhandel |
| VM-Image | Der Hypervisor führt das Werkzeug selbst aus |
| Lokale Installation | Über `atomos install` |
| Live-Installer | Ein eigenes Bootmedium mit TUI |

Dazu kommt ein **eingebauter Updater** gegen einen Update-Server. Der wird
architektonisch mitgedacht, aber später gebaut — heute darf nichts entstehen, was
ihn nachträglich unmöglich macht.

### atomos install

Ein Verb der normalen CLI. Es installiert das System auf eine lokale Platte und
setzt die Secure-Boot-Einträge für die konkrete Maschine.

### Das Live-System

Eigenes Verb, etwa `atomos build live-install`. Es erzeugt ein minimales
Live-System, in dem atomos selbst enthalten ist.

- Bedienung über eine **TUI**; `ratatui` ist die empfohlene Grundlage.
- Das **Ziel-UKI wird mit eingebacken**. Das Live-Image ist also nicht generisch,
  sondern wird je Ziel-Image gebaut.
- **Ein Bau-Lauf, ein Cache-Baum:** Das eingebackene UKI ist bitgleich mit dem
  einzeln ausgelieferten.
- Welche Artefakte entstehen, steht im Ausgabe-Block der YAML (Abschnitt 8).

### Die Härtungsausnahme

Das Live-System meldet sich **ohne Passwort automatisch an** und führt die TUI
als Nutzlast von PID 1 aus.

Das ist eine bewusste, begründete Ausnahme von der Härtungsmaxime, und sie gehört
ausdrücklich in die `CONTRIBUTING.md` — nicht als stilles Zugeständnis, sondern
als benannter Sonderfall nach §15. Die Begründung: Das Live-System hat keinen
Zustand, keine Geheimnisse und keine Netzdienste; sein einziger Zweck ist, den
Installer zu zeigen. Ein Anmeldeschirm davor schützt nichts und verhindert nur,
dass jemand mit einem USB-Stick arbeiten kann.

### Was der Installer tut

1. Reale Platten den Pools zuordnen (Abschnitt 9).
2. Reale Schnittstellen den logischen Netzen zuordnen (Abschnitt 11).
3. Zugangsdaten erfassen, etwa PPPoE — alles über den Vault.
4. Das RAID-Profil aus `enforce_integrity` und der Plattenzahl ableiten, und bei
   zu wenigen Platten verweigern.
5. Die Layout-Prüfsumme und die Zuordnung ins Manifest auf der Platte schreiben.
6. Alles Hardwarebezogene hier erledigen, damit für den ersten Start nichts übrig
   bleibt (Abschnitt 14).

### Update-Modus des Installers

Der Installer erkennt ein vorhandenes atomos-System und vergleicht die
Layout-Prüfsumme:

| Fall | Verhalten |
| --- | --- |
| Prüfsumme deckungsgleich | Nur das UKI tauschen. Daten bleiben unberührt |
| Prüfsumme abweichend | Ausdrückliche Warnung mit Hinweis auf Datenverlust. Niemals stillschweigend |

### Netzwerkboot

Dort gibt es keinen Installer. Das Ziel steht in der YAML, und das
FirstBoot-Verhalten richtet sich danach (Abschnitt 14).

## 19. Update, Slots, Rückfall

Das Problem, das dieser Abschnitt löst: **Ohne Rückweg steht eine Maschine, deren
Update nicht startet.** Bei einem Router im Feld heißt das ein Vor-Ort-Einsatz.

### Mehrere Versionen auf der Platte

- Ein Update wird aufgespielt und als die zu startende Version gesetzt.
- Ältere Versionen bleiben liegen. Sie werden **nicht** automatisch entfernt.

### Verwaltung der Versionen

Ein Verwaltungsbefehl zeigt die vorhandenen Versionen und erlaubt das Löschen,
mit zwei Schranken:

| Fall | Verhalten |
| --- | --- |
| Löschen, sodass nur noch eine Version bliebe | Warnung, bevor die vorletzte verschwindet |
| Löschen der letzten verbliebenen Version | Nicht möglich |

### Automatischer Rückfall

Startet die neu gesetzte Version nicht durch, nimmt die Firmware nach **zwei bis
drei Fehlversuchen** automatisch die vorherige.

systemd-boot bringt den dafür nötigen Zähler von Haus aus mit. Das kostet also
kaum Aufwand und erspart im Ernstfall die Fahrt zum Gerät.

**Ein Start gilt erst dann als geglückt, wenn das System einen definierten Punkt
erreicht hat** — nicht schon, wenn der Kernel angelaufen ist. Lege diesen Punkt
bewusst fest und dokumentiere ihn.

### Abnahme

Der Rückfall wird im Test nachgewiesen, mit einem absichtlich kaputten Update.
Ein Rückfallmechanismus, der nie ausgelöst wurde, ist kein Rückfallmechanismus.

### Verhältnis zum Update-Server

Der eingebaute Updater (Abschnitt 18) wird später gebaut, aber das Slot-Modell
ist seine Grundlage. Entwirf die Slots deshalb so, dass ein ferngesteuertes
Update sie ohne Umbau benutzen kann.

## 20. Vault, Geheimnisse, Zugang

### Der Vault hat ein eigenes Geheimnis

Getrennt vom Root-Passwort und getrennt vom Anwendungs-Administratorpasswort.
**Drei Dinge, drei Geheimnisse.**

Auf Maschinen mit TPM wird das Vault-Geheimnis an die Firmware gesiegelt, sodass
beim Start nichts eingegeben werden muss.

### Kryptografische Parameter

- **Argon2-Parameter anheben.** Die Werte aus v1 sind für 2026 zu niedrig. Wähle
  sie nach aktueller Empfehlung, dokumentiere die Wahl und das Datum.
- `zeroize` und `secrecy` für alle Schlüssel im Arbeitsspeicher.

### Weitere Korrekturen aus v1

- `/dev/net/tun` mit Rechten `0666` wird durch eine **Gruppenlösung** ersetzt.

### SSH

SSH ist **nicht standardmäßig an.** Es muss ausdrücklich aktiviert werden. Ist es
aktiviert, gilt:

- Nur Schlüsselpaare. Passwortanmeldung existiert nicht.
- Kein Root-Login.
- Gehärtete Konfiguration, Altlasten aus, X11-Weiterleitung aus.
- SFTP nur auf ausdrücklichen Wunsch.
- Die erlaubten Schlüssel müssen **zur Bauzeit** ins Image, weil das Rootfs
  unveränderlich ist. Das ist kein Mangel, sondern die Konsequenz des Modells —
  und es macht das nachträgliche Unterschieben eines Schlüssels unmöglich.

### PostgreSQL

- **Nur über Unix-Socket.** Der Dienst lauscht auf keinem Port.
- Netzwerkzugriff nur ausdrücklich, und dann mit benanntem Netz und TLS.
- `scram-sha-256`, keine `trust`-Authentifizierung.
- Unnötige Erweiterungen und prozedurale Sprachen entfernt.
- Restriktive Rechte statt eines offenen Standardschemas.

### Paketdisziplin

- **Kein Paket ohne Begründung.**
- Empfohlene Pakete werden nicht automatisch mitinstalliert.
- Regelmäßig prüfen, was tatsächlich gebraucht wird. Jedes überflüssige Paket ist
  Angriffsfläche und Arbeitsspeicher — und beim RAM-Overlay-Modell ist
  Arbeitsspeicher unmittelbar teuer.

## 21. Der Teststandard

Die Regeln stehen in §7. Dieser Abschnitt sagt, **wie** sie umgesetzt werden.

### Die Prüfschleife

`atomos build --test` baut das Image und fährt es in QEMU hoch. Im Gastsystem
läuft `atomos-testd`, der die Zusicherungen ausführt und das Ergebnis
zurückmeldet. Das testd-Protokoll aus v1 wird übernommen, ebenso die
Level-Hierarchie.

### Vererbung

Wer ein Modul benutzt, erbt dessen Zusicherungen. Das ist Grundsatz 5 und der
eigentliche Hebel: Ein Nutzer, der `reverse-proxy` einsetzt, bekommt dessen
Level-3-Prüfungen, ohne eine Zeile zu schreiben.

### Kombinationen

**Paarweises Testen, nicht Permutationen.** Bei einem Modul mit acht Schaltern
sind echte Permutationen 256 Läufe; paarweise sind es eine Handvoll, und sie
finden in der Praxis nahezu alle Wechselwirkungen. Baue das als Werkzeug ins
Testkit, nicht als Handarbeit je Modul.

### Validierung

Erschöpfend. Fehleingaben sind Pflichtfälle:

- fehlende Pflichtfelder,
- falsche Typen,
- widersprüchliche Angaben (etwa `enforce_integrity` mit einer Platte),
- Grenzwerte,
- die harten Schemagrenzen aus Abschnitt 12 — DNS, DHCP und NTP nach außen zu
  öffnen muss einen Validierungsfehler auslösen, und dieser Fall ist ein Test.

### Mehr-Boot-Tests

Von Anfang an im Harness. Sie prüfen, was v1 nicht prüfen konnte:

- FirstBoot läuft genau einmal (bei Installation) beziehungsweise bei jedem Start
  (bei Netzwerkboot),
- Daten überleben einen Neustart,
- ein Update tauscht das UKI, ohne die Settings-YAML zu verlieren,
- der Rückfall aus Abschnitt 19 löst aus.

### Was ohne Test nicht existiert

- Kein Modul ohne Tests durch die CI.
- Alles, was Ports, Benutzer oder Dateien nach außen exponiert: Level 3 oder 4,
  zwingend.
- Level 1 allein ist nie ein Nachweis.

## 22. Sicherheitsprüfung des fertigen Images

Das Sicherheitsmodell dieses Projekts ist hart. Was bisher fehlte, ist der
**Nachweis, dass es hält.**

### Ein Testmodul, das von außen prüft

Es entsteht ein Testmodul, das das fertige Image **von außen scannt** — nicht die
Konfiguration liest, sondern das laufende System befragt, so wie es ein Angreifer
täte.

Geprüft wird mindestens:

| Prüfung | Erwartung |
| --- | --- |
| Offene Ports je Netz | Exakt die, die die YAML benennt. Jeder zusätzliche Port ist ein Fehlschlag |
| DNS, DHCP, NTP nach außen | Nicht erreichbar |
| TLS-Einstellungen | Keine veralteten Protokolle, keine schwachen Verfahren |
| HTTP-Kopfzeilen | Die Sicherheitskopfzeilen sind gesetzt |
| Verzeichnisauflistung, Versionsanzeige | Aus |
| SSH | Nur Schlüssel, kein Root, keine Altlasten |
| Ratenbegrenzungen | Greifen tatsächlich |

### Harte Schranke, keine Empfehlung

Der Scan läuft gegen das Image in QEMU, als Teil von `atomos build --test`.

**Scheitert der Scan, scheitert der Bau.** Kein Bericht, den jemand lesen könnte;
kein Warnhinweis, den jemand überspringt.

### Prüfen, nicht nachbauen

Wo ein etabliertes Prüfwerkzeug existiert und gepflegt wird, benutze es, statt
die Prüfung selbst zu schreiben — die No-C-Regel aus §3 betrifft unseren
Rust-Code, nicht Werkzeuge, die in der Testumgebung laufen. Die Auswertung und
die Erwartungswerte gehören aber ins Testkit, damit ein Fehlschlag eine Aussage
ist und kein Textblock.

### Wozu es dient

Dieses Modul ist der Unterschied zwischen einer Sicherheitszusage und einer
**überprüfbaren** Sicherheitszusage. Bei einem System, das für Firmennetze
gedacht ist, ist das kein Beiwerk.

---

# Teil IV — Entscheidungsregister

Die Nummern folgen `open-questions.md` aus der Vorbereitung. Dieses Register ist
die verbindliche Auflösung; wo eine Entscheidung ausführlicher begründet ist,
steht der Abschnitt dabei.

## Eignerfragen

| ID | Frage | Antwort |
| --- | --- | --- |
| F-01 | Regulatorischer Rahmen | Cybersicherheit ist hartes Gesetz. Orientierung an ISO 27001, technisch abgeleitet: Härtung nicht abschaltbar, SBOM Pflicht, signierte Artefakte, Secure Boot + dm-verity + TPM in der ersten Ausbaustufe (§12). Die ursprüngliche Frage nach »CTSC« war gegenstandslos — der Begriff stammte nicht aus dem Projekt |
| F-02 | Wer benutzt v2 | Zuerst nur intern, Dritte als Fernziel. Kein Plugin-ABI |
| F-03 | Deployment | Vier Wege: Netzwerkboot, VM-Image, `atomos install`, Live-Installer. Update-Server architektonisch mitdenken, später bauen (Abschnitt 18) |
| F-04 | Bleibt ts-auth | Nein. Eigenes Projekt. `internal/config/apps.go` und `apps`/`domains`/`dyndns` fallen weg |
| F-05 | Besetzung | Überwiegend KI-Agenten, Eigner überwacht. Die CONTRIBUTING muss maschinell prüfbar sein |
| F-06 | Parität mit v1 | Nein. v1 war Proof of Concept |
| F-07 | v1 produktiv | Nein. Harter Schnitt auf `schema: 2` |

## Produkt und Vision

| ID | Thema | Entscheidung |
| --- | --- | --- |
| D-01 | Produktzuschnitt | Ein generisches Produkt. atomos ist Image-Bauer, Installer und später Updater — keine App-Plattform (Abschnitt 1) |
| D-02 | Umfang einer YAML | Config-only. Die YAML beschreibt das Betriebssystem; Container-Abbilder kommen aus einer Registry, es wird nichts lokal gebaut (Abschnitt 16) |
| D-03 | Weg auf die Maschine | Über die vier Wege aus Abschnitt 18. Ein Push in eine OCI-Registry ist nicht Teil der ersten Ausbaustufe, darf aber nicht verbaut werden |
| D-04 | Update und Rückfall | Mehrere Versionen auf der Platte, gesetzte Startversion, Verwaltungsbefehl mit Löschschranken, automatischer Rückfall über den systemd-boot-Zähler (Abschnitt 19) |
| D-05 | App-Registry | Entfällt ersatzlos mit ts-auth |
| D-06 | Zielarchitekturen | Von Anfang an arch-parametrisiert bauen, ausgeliefert wird nur x86-64. Kein Windows |
| D-07 | Basis-Distribution | Debian-only, ausdrücklich dokumentiert. Keine Paketmanager-Abstraktion |

## Rust-Baukasten

| ID | Thema | Entscheidung |
| --- | --- | --- |
| D-08 | No-C-Politik | Kein C, `#![forbid(unsafe_code)]`, einzige Ausnahme das Syscall-Modul in `atomos-init`. `cargo-deny` erzwingt es. Abhängigkeitskriterium und Eigenbau-Schwelle in §3 und §4 |
| D-09 | zstd | Hinter einem Trait gekapselt |
| D-10 | squashfs | Messaufgabe vor dem ersten Commit: `backhand` gegen `mksquashfs` (Abschnitt 4.1) |
| D-11 | async | Nein. Synchron mit Threads (§14) |
| D-12 | Workspace | Alle zwölf Crates ab Tag eins, Abhängigkeitsrichtung CI-erzwungen (§5). Edition 2024, MSRV = aktuelle Stable (§2) |
| D-13 | Fehlerbehandlung | `thiserror` in Bibliotheken, `anyhow` nur an der CLI-Grenze (§6) |
| D-14 | YAML-Bibliothek | `serde-saphyr`, mit Abnahmetest (Abschnitt 4.3) |
| D-15 | Fortschrittsanzeige | `indicatif` statt 912 Zeilen Eigenbau; in CI schlichte Zeilenausgabe |
| D-16 | Auslieferung | Eine statisch gegen musl gebaute Binärdatei, Hilfsprogramme per `include_bytes!` eingebettet |

## Engine

| ID | Thema | Entscheidung |
| --- | --- | --- |
| D-17 | Cache-Key | `CACHE_EPOCH` pro Modul statt globaler Version, Erhöhung review-pflichtig (§13) |
| D-18 | Sequenziell oder DAG | Linear. Parallelität erst nach Messung |
| D-19 | Cache-Backends | Beide (btrfs und tar), automatische Wahl |
| D-20 | Build-Sandbox | Shell-Out an `unshare`, `newuidmap`, `newgidmap` — vermeidet `unsafe` |
| D-21 | Reproduzierbarkeit | Kein Snapshot-Pinning, schnelle Spiegel, dafür Protokollpflicht mit Version und Prüfsumme je Paket (§13) |
| D-22 | Rootfs-Handling | Der traversal-sichere Rootfs-Handle aus v1 wird übernommen |

## Module

| ID | Thema | Entscheidung |
| --- | --- | --- |
| D-23 | Erweiterbarkeit | Module bleiben einkompiliert. Kein Plugin-ABI |
| D-24 | Modul-Vertrag | Typisierter Trait plus generierter Erasure-Adapter; die 55 Type-Assertions verschwinden |
| D-25 | Provisioning-Phasen | FirstBoot-Trait statt vier handgeschriebener Oneshots. So viel wie möglich zur Bauzeit, Hardware in den Installer (Abschnitt 14) |
| D-26 | Komposition | Composer-Rekursion, Parent-als-Marker und Test-Vererbung 1:1 übernehmen. Zusätzlich: Zyklenerkennung, Tiefenbegrenzung, Determinismus per Test statt per Regel |
| D-27 | Härtung / Escape-Hatch | Härtung bleibt nicht abschaltbar. Ein Low-Level-Quadlet-Modul als Escape-Hatch wird vorgesehen, damit kein Container zum Fork zwingt |

## Boot und Laufzeit

| ID | Thema | Entscheidung |
| --- | --- | --- |
| D-28 | RAM-Overlay | Bleibt. zstd, hohe Kompressionsstufe, tmpfs darüber. Größengrenze wird gemessen (Abschnitt 17) |
| D-29 | Layout für Daten | Abgelöst durch das Pool- und Subvolume-Modell (Abschnitt 9) |
| D-30 | /etc/fstab | Entfällt. Einhängepunkte kommen aus dem Layout |
| D-31 | Netzwerk-Backend | NetworkManager, nicht networkd (Abschnitt 11) |
| D-32 | Verhalten bei Fehler | Umgedreht: klare Meldung, Journal-Eintrag, anhalten. Keine Rescue-Shell außer über Kernel-Parameter (Abschnitt 17) |

## Sicherheit

| ID | Thema | Entscheidung |
| --- | --- | --- |
| D-33 | Secure Boot | Erste Ausbaustufe. Shim mit Microsoft-Signatur; `atomos install` setzt die Einträge für die konkrete Maschine |
| D-34 | dm-verity | Erste Ausbaustufe |
| D-35 | TPM | Erste Ausbaustufe. Siegelung des Vault-Geheimnisses und des Speicherschlüssels |
| D-36 | Vault-Schlüssel im Speicher | Argon2-Parameter anheben, `zeroize` und `secrecy` einsetzen (Abschnitt 20) |
| D-37 | /dev/net/tun 0666 | Gruppenlösung statt Weltlösung |
| D-38 | DynDNS-Passwort | Über den Vault, niemals im Klartext in der YAML |
| D-39 | Vault-Passphrase = Root-Passwort | Getrennt. Drei Geheimnisse, auf TPM-Maschinen gesiegelt (Abschnitt 20) |
| D-40 | SBOM und Lieferkette | Pflicht. Jedes Paket mit Version und Prüfsumme, signierte Artefakte (§12, §13) |

## Tests

| ID | Thema | Entscheidung |
| --- | --- | --- |
| D-41 | testd-Protokoll | Übernehmen. Erweiterung um Schreibzugriff für Mehr-Boot-Szenarien vorsehen |
| D-42 | Level-Hierarchie | Übernehmen, samt Dokumentationspflicht für jeden bewussten Halt unterhalb des erreichbaren Levels |
| D-43 | Mehr-Boot-Tests | Von Anfang an Grundfunktion des Harness, nicht Parameter |
| D-44 | CI | Ab Commit 1, mit allen Prüfungen aus §10 |

## Konfiguration und Schema

| ID | Thema | Entscheidung |
| --- | --- | --- |
| D-45 | Bleibt es YAML | Ja. Alternativen geprüft und verworfen (Abschnitt 8) |
| D-46 | Schema v1 → v2 | Harter Schnitt auf `schema: 2`, neu entworfen. Lesbarer Fehler bei v1-Dateien |
| D-47 | apps / domains / dyndns | Fallen weg. `domains` kehrt als eigenständiges Domain-Modul zurück (Abschnitt 13) |
| D-48 | Geheimnisse zur Bauzeit | Über den Vault. Ein Geheimnis gehört nie in die YAML |

## Projekt und Prozess

| ID | Thema | Entscheidung |
| --- | --- | --- |
| D-49 | Lizenz | Apache 2.0 für alles (§11) |
| D-50 | Repo-Strategie | Frisches, leeres Repository. v1-Historie wird nicht übernommen |
| D-51 | Dokumentationspflicht | Übernehmen und per CI erzwingen. Durchverlinktes Markdown-Gehirn, Seite je Modul (§8) |
| D-52 | Commit-Konventionen | Umgedreht gegenüber v1: Conventional Commits, maschinell geprüft. Niemals KI-Trailer (§9) |

---

# Teil V — Arbeitsaufträge und offene Punkte

## Die ersten Schritte, in dieser Reihenfolge

1. Leeres Repository anlegen, Apache-2.0-Lizenz.
2. `CONTRIBUTING.md` aus Teil II schreiben, mit deinen Nuancen ergänzt, ohne
   inhaltliche Abstriche.
3. `docs/QUESTIONS.md` anlegen und Q-001 eintragen (die Sprachgrenze aus §1).
4. `rust-toolchain.toml` mit der aktuellen stabilen Rust-Version.
5. CI-Pipeline mit allen Prüfungen aus §10.
6. Die vier Messaufgaben aus Abschnitt 4.
7. Erst dann Code.

## Aufträge mit eigener Vorarbeit

| Auftrag | Wann | Abschnitt |
| --- | --- | --- |
| Messung `backhand` gegen `mksquashfs` | Vor dem ersten Rust-Commit | 4.1 |
| Messung der `.efi`-Größengrenze an realer Firmware | Vor dem ersten Rust-Commit | 4.2 |
| Abnahmetest `serde-saphyr` gegen das neue Schema | Vor Phase 3 | 4.3 |
| Recherche der sieben Web-Frameworks | Vor Phase 11 | 4.4 |
| Neuentwurf des `schema: 2`-YAML, als Beispieldatei vorgelegt | Phase 3 | 8 |
| Festlegen, was als geglückter Start gilt (für den Rückfall) | Phase 10 | 19 |

## Was ausdrücklich noch offen ist

- **Die Sprachgrenze (§1).** Vorgeschlagen ist: Repository vollständig englisch,
  Planung deutsch. Bestätigung des Eigners steht aus — bis dahin gilt der
  Vorschlag.
- **Der Update-Server.** Architektonisch mitgedacht, noch nicht entworfen. Heute
  darf nur nichts entstehen, was ihn später verbaut.
- **Der Push in eine OCI-Registry** als fünfter Auslieferungsweg. Nicht Teil der
  ersten Ausbaustufe.
- **Die Auswertungs-Web-App fürs Journal.** Setzt später direkt am Journal an; im
  Kern entsteht dafür nichts.

## Der Maßstab

Wenn du an einer Stelle abwägen musst und dieses Dokument dir nicht weiterhilft,
ist die Rangfolge:

1. Die sieben Grundsätze (Abschnitt 2).
2. Die Härtungsmaxime (§12).
3. Der Leitsatz des Schemas: man muss auf einen Blick sehen, was gebaut wird.
4. Der einfachere Weg.

Und dann: Entscheidung dokumentieren, Frage nach `QUESTIONS.md`, weiterarbeiten.
