# 0413 -- The person's language, region and keyboard; the machine's time zone, automatic or fixed; an English command line

**Date:** 2026-12-27 · **Status:** accepted 2026-12-27: the time zone
the owner's (dictated, 15:55, D-20261227-1555-3), the automatic zone's
source the coordinator's by the owner's earlier words (16:27,
D-20261227-1627-4), the command line English throughout the owner's
(voice, 19:36, D-20261227-1936-3, which replaces the study's translated
command line); who holds the language, the region and the keyboard
(points 1, 2 and 4) are the study languagestudy's and this record's, on
the owner's delegation of 15:26 ("you would have to settle that too"),
with no register row of their own yet; the command line's means (point
6) the coordinator's (2026-12-27 21:18, R89-11, and his note to this
record's review round of the same night for a window started from a
terminal), its formats English as its messages since his settlement of
dr10-1 as (a) (2026-12-29 21:00, D-20261229-2100-4, reading
D-20261227-1936-3; written into points 1, 2 and 6 on 2026-12-31 by
04-commandlinelocale); the languages the
owner's (written, 20:16, D-20261227-2016); the language of mails the
coordinator's (2026-12-27 20:28, no register row); the study's two
questions answered by the owner (dictated, 22:53): a person changes their
own language, the project may preset or lock it (D-20261227-2253-6, point
2), and the zone borders from OpenStreetMap may ship if that is the
technically best way (D-20261227-2253-7, point 5) · **Amends:**
[0340](0340-the-settings-hold-what-a-person-changes-at-run-time.md)
(point 3's Region & Language row and point 1's "the language and region"),
[0282](0282-the-configuration-language-general-words-closed-shapes-rules-held-by-checks.md)
(L5: a person's own choice decided; `timezones` may hold `automatic`),
[0100](0100-no-implicit-choices.md) (the zone's recommended value),
[0201](0201-the-location-service.md) (the time zone follower, a use the
person grants), [0060](0060-the-administrators-keys.md) (2026-12-31: a
recovery code's words named in English alone, `Words: English`) ·
**Reads:** Q-001, CLI-074 and CONTRIBUTING §1 and §6
confirmed with a dated line each; [0302](0302-what-a-machine-says-of-itself.md)'s
"in English for the command line" confirmed; Q-055, Q-088, Q-421 read
with it · **Answers:** cl6-1; 0282 L5's open question · **Rows:**
M3.321 (this record); the carriers' rows are their blocks' ·
**Paragraphs:** §1, §6, §11b

## Context

On 2026-12-27 at 15:26 the owner asked whether atomos's command-line
programs can be made fully multilingual and whether we would recommend
it, what holds when two people on one machine have different languages
and keyboards, whether the time zone can set itself from the network,
whether such things are set per person or atomos-wide and through the
central settings, and what the professional way on servers is; he left
the answer to us ("you would have to settle that too, how it looks with
several users, several languages, keyboard layouts"). At 15:55 he
decided: "The time zone is set in the YAML, either dynamic or fixed; where
a machine provides services, atomos recommends a fixed one"
(D-20261227-1555-3). At 16:27 the coordinator ruled that the automatic
zone takes the place from the public address alone (D-20261227-1627-4).
The study languagestudy recommended a command line translated like
GNU's; at 19:36 the owner decided otherwise: "the CLI is completely
English, because that actually makes sense ... the computer language
number one ... at most one sets the keyboard differently, but otherwise
it is always English ... and how the programs behave there is always
English ... that is the cleanest, since anything else makes no sense:
then you have a mixture. Only the desktop is truly multilingual ... and
the documentation stays English" (D-20261227-1936-3).

Before this record everything was the machine's: the image's `locale`
and `keyboard`, the site's `timezone`, one compiled locale per image,
0340's "the language, region and formats are the machine's ... never
changed in the Settings", the command line English by Q-001 and CLI-074.
0282 L5 left "a person's own choice" to the owner; 0340 point 7 made the
keyboard layouts the person's and had no carrier.

Every large system with accounts keeps the language, the formats and the
keyboards with the person and one time zone with the machine; servers keep
UTC (Fedora CoreOS, Flatcar, EC2, GCE, NixOS); no system takes the zone
from DHCP by default, and the automatic zone is gated by the person's
location consent everywhere (macOS, GNOME, ChromeOS). Of command lines,
GNU's, git's and apt's translate their sentences; systemd translates
almost nothing; PowerShell's help is en-US only; rustc removed its
translation files for the friction they caused its contributors (MCP
#959, 2026-01-19). Sources: the study's report and its strands W1 and W2
(`~/tcc/offload-logs/languagestudy-report.md` section 1).

## Decision

1. **The person's language and region.** A person's language (`LANG`,
   `LANGUAGE`) and region (`LC_TIME`, `LC_NUMERIC`, `LC_MONETARY`,
   `LC_MEASUREMENT`, `LC_PAPER`) are attributes of the person: `language:`
   and `region:` on a person the YAML fixes, two attributes of Identity's
   person for a person Identity holds, each a value of the project's lists
   (0282 L5). A person without them takes the machine's. They reach every
   session of the person's, the desktop session and a command-line session
   alike, but for a command-line session, which speaks English in its
   messages and its formats whatever the person's language (point 6;
   D-20261229-2100-4, written 2026-12-31 in place of "the messages alone
   are English, `LANG` and the region's `LC_*` the person's").

2. **Delivery.** The one writer of user records (0317, carried by
   05-personrecords, not yet on develop) keeps a person's own values in the
   person's record; the login daemon reads them through the one reader and
   hands the session's `LANG`, `LANGUAGE` and the five `LC_*` to the units
   of the person's desktop session as values given at the session's start,
   and every unit the session starts carries them on. A command-line
   session of the person's -- an SSH login, `run0`'s session, the shell the
   Console starts -- takes neither the person's values nor the machine's:
   it speaks English, its messages and its formats (point 6;
   D-20261229-2100-4, written 2026-12-31 in place of "keeps the person's
   formats and takes English messages alone"). pam_systemd sets `LANG`
   from a JSON user record's `preferredLanguage`, and imports its
   `environment`, for every session it opens, an SSH login's included
   (pam_systemd(8), systemd 257): the command line's locale is set after
   it (point 6). Each value is set once, where the session arises, by the
   facility's own means: no shell start file, no second writer of one
   variable. Debian's `/etc/pam.d/sshd` is a second writer as shipped: its
   session stack reads the machine's `/etc/default/locale` (`pam_env.so
   envfile=/etc/default/locale`) after pam_systemd. Since the command
   line's locale is the last writer of every locale variable in that
   stack, the read serves nothing there, and atomos's sshd stack, which
   the ssh module writes whole, leaves it out (04-commandlinelocale,
   2026-12-31; the earlier text placed it before pam_systemd, for the
   person's formats this point no longer gives a command line).
   **A person's own change** (the owner, 2026-12-27 22:53, D-20261227-2253-6, answering the study's
   question 1: "may every person change their own language? Yes; the
   project can preset it ... all user-space settings can be preset or
   locked, and then the person cannot change them"): a person changes their
   own language and region in the Settings; the choice is stored in their
   account (Identity's self-service where Identity holds the person, else
   the machine's record writer), and the project's YAML may preset it or
   lock it, as every setting of a person (configcore, D-20261227-1526-26).
   Built by 05-languagesetting.

3. **The machine's language** is 0282 L5's: `/etc/locale.conf` holds the
   installation's language and region; services, the login screen, the
   kiosk, the boot prompts and persons without their own speak it (Q-055,
   Q-519). Every language and region of the project's lists is compiled
   into the image. A foreign daemon whose log a program reads in English
   gets `C.UTF-8` for its messages from its module. `root` and `run0` at a
   command line speak the command line's English (point 6).

4. **Keyboard layouts.** A person's layouts are the desktop's `Person`
   setting `keyboard.layouts` (it travels; presettable and lockable by the
   image file), chosen in the Settings among the project's `keyboards`,
   switched with Super+Space, in every window the terminal's included. The
   machine keeps one layout for the console, the early prompts, the login
   screen's start and persons who chose none (Q-088 for the
   configuration's `keyboard`). The login screen takes, for the person
   chosen, the layout that person last used on this machine, kept by the
   login daemon from that person's own session.

5. **The time zone** is the machine's, one per machine; no person has their
   own. Its value is `automatic` or a zone of the IANA database, offered by
   the project's `timezones` and chosen at installation. `automatic` is
   valid only where the image has a desktop session (the project's
   `location.lookup` always names a service: `none` is refused at its line
   since 0201's amendment of 2026-12-28), and the machine follows its place only
   while a person signed in at it has allowed that use of their place (the
   permission service, [0274](0274-one-permission-model-one-store-two-ways-to-grant.md); the owner's
   rule of 2026-12-22 ~22:29, 0201's amendment); it takes the approximate
   position from the public address (D-20261227-1627-4), finds the zone
   in the zone borders shipped in the image -- OpenStreetMap's, as
   timezone-boundary-builder draws them, under ODbL with its attribution,
   if that is the technically best way (the owner, 2026-12-27 22:53,
   D-20261227-2253-7, answering the study's question 2: "a vital system
   component ... it must be absolutely reliable ... look at how iOS,
   Android and other systems do it and take the technically best way";
   04-zoneautomatic compares them first, integrates the lookup cleanly and
   builds no makeshift) --, keeps the current zone where the
   position's uncertainty crosses a boundary, sets it through timedated by
   the authority's grant of that one call, and says a change in a
   notification. atomos recommends, so every machine has a recommended
   line (the coordinator's ruling of 2026-12-28 02:47 on this record's
   review: "A person's clock is not a log"):
   - `automatic` where it is valid -- the image has a desktop session --
     and the machine provides nothing
     others depend on (atomos-config's `provided`);
   - the computer's own zone (0100's "the computer's zone") where the image
     has a desktop session, `automatic` is not valid and the machine
     provides nothing;
   - the zone of its site for a machine with a desktop session that also
     provides something, which `validate` says with both reasons: a
     person's clock is not a log, and a machine that provides services
     keeps a fixed zone (D-20261227-1555-3);
   - `UTC` for a machine without a desktop session.

   A value against the recommendation is advised, never refused; on a
   machine on UTC a schedule written in local time runs in UTC, and people
   read its times in UTC. The time zone is never taken from DHCP (RFC
   4833: rarely sent, and off by default in every system that reads it).
   The zone is shown and never changed in the Settings (0340): Date & Time
   says "automatic", with its state, or "set by the project"; the person's
   grant to follow the place is a privacy grant, on Privacy & Security.

6. **The command line is English, throughout** (the owner,
   D-20261227-1936-3). Commands and options, `--help`, prompts, messages,
   warnings and errors -- of `atomos` and of every program in a terminal:
   resmon, the atomos Shell, the core commands, and every foreign program --
   are English, whatever the person's or the machine's language. The
   desktop is multilingual (R1.3, [0105](0105-the-message-catalogues-are-ours.md));
   the documentation is English and on the web alone, there are no manual
   pages, and `--help` is the only help in the terminal (Q-421;
   D-20261223-0311; the owner, 2026-12-27 19:12, D-20261227-1912-7). The
   language of the command line is its messages and its formats: dates,
   numbers, money and sorting are English too, the character set UTF-8,
   and only the keyboard is the person's (the coordinator's settlement of
   dr10-1 as (a), 2026-12-29 21:00, D-20261229-2100-4, by the owner's
   "at most one sets the keyboard differently, but otherwise it is always
   English"; written 2026-12-31 in place of "its messages alone: dates,
   numbers, money, sorting and the character set stay the person's").
   - **Why** (his reasons, and ours): English is the first language of
     computing; one language is the cleanest, and a translated command line
     is a mixture -- translated sentences beside English names, options,
     values and the foreign programs that translate nothing; an English
     sentence is searched as it is printed, scripts and logs read the same
     on every machine, and no catalogue of some 1,850 sentences around
     `atomos` waits to be translated with every new one.
   What follows is the means to his rule, the coordinator's (2026-12-27
   21:18, R89-11; his note to this record's review round for a window;
   his settlement of 2026-12-29 21:00, D-20261229-2100-4, for the
   formats), not his words.
   - **atomos's own commands** carry no catalogue and no lookup: the text
     is the source (CLI-074, CONTRIBUTING §1), errors said in English by
     their `Display` (§6). A warning or finding keeps the catalogue's
     identifier ([0042](0042-the-warnings-catalogue.md)) and names its
     page's web address; no command explains (the coordinator's
     D-20261227-2120-2, reading D-20261227-1912-7). This record adds no
     identifier to errors for searching, since no block gives one (the
     typed references of the block messagereferences name decisions,
     questions, rows and catalogue entries, not errors); CLI-091's code,
     once errors have codes, is its own rule and stands.
   - **Every program in a terminal:** a command-line session -- an SSH
     login, `run0`'s session, the shell the Console starts -- runs with
     `LANG=C.UTF-8` and no `LC_*` and no `LANGUAGE`, of the person's or of
     the machine's: its messages are the source text, English, and its
     dates, numbers, money and sorting are English too, the character set
     UTF-8. Never a locale without UTF-8 (`LANG=C`, `LC_ALL=C`). It is set
     once where that session arises, after every other writer of the
     session's environment -- pam_systemd's values from a person's record,
     the machine's file, the service manager's environment --, by the
     facility's own means, never by a shell start file and never at each
     command: for an SSH login and `run0`'s session the last line of their
     PAM session stacks, pam_env with a file of atomos's
     (`/etc/security/command-line-locale.conf`) that sets `LANG` and takes
     every other locale variable away; for the Console's shell the
     transient unit its host starts, with `LANG=C.UTF-8` in its
     `Environment=` and every other locale variable in its
     `UnsetEnvironment=`, which systemd applies last. `run0`'s command
     inherits the service manager's environment (run0(1)), the machine's
     `/etc/locale.conf`, and takes the command line's locale by the same
     line. (Written 2026-12-31, D-20261229-2100-4, in place of "sets
     `LC_MESSAGES=C.UTF-8` and clears `LANGUAGE`, and sets nothing else ...
     its `LANG` and the region's `LC_*` stay the person's".)
   - **A window started from a terminal** speaks the person's language: a
     desktop program run from the Console's shell is started by the
     session's one launcher as the program's own unit (D-20261223-0802; an
     application a user of its own, 0393 F6 (a)), which carries the
     session's values of point 2, never the shell's environment. Built by
     04-personlanguage, with a person's own language (the coordinator's
     decisions-r10, 2026-12-29). Until then such a window opens English:
     a program the Console's shell starts, not yet running, takes the
     shell's `C.UTF-8`. On a machine whose language is German, before the
     command line's locale, it took the service manager's `LANG` and
     opened German. That step back is accepted until 04-personlanguage,
     a condition of 1.0, whose start covers the machine's language for a
     person without one too; nothing interim is built (written
     2026-12-31, the review of commandlinelocale, finding 1; the
     coordinator's ruling of 2027-01-01).
   - **The builders:** `04-commandlinelocale` built the command line's
     locale of all three sessions (roadmap M3.402), with claims on a
     running machine whose language is German: English messages and
     English formats, for root and for a person, while its services and
     its desktop speak German; 04-personlanguage builds the window's start
     from a terminal, a condition of 1.0 (the coordinator's ruling of
     2027-01-01).
   - **Not here:** what a foreign or adopted program's catalogues are kept
     for (the desktop and the services, Q-055 and Q-519), the atomos
     Shell's (fish's) among them, is their carriers'; in a command-line
     session none is read.

7. **Mails to a person** (invitations, administrators' alerts) are written
   by services, not by the desktop, and are English, as the command line
   is (the coordinator, 2026-12-27 20:28, reading D-20261227-1936-3), until
   something else is decided.

8. **The languages and regions atomos offers** are the one table below (the
   owner, written, 2026-12-27 20:16, D-20261227-2016: "we take these
   languages ... this rule is fixed"): the desktop speaks exactly its 25
   languages, each complete in every atomos program, an atomos program's
   catalogue holds exactly the 25, and every other script is still shown
   right. The bound is atomos's own: Debian's packages keep their
   catalogues (Q-055, Q-519 stand). A **language** is a catalogue messages are said in; a
   **region** is the locale dates, numbers and money are written in, and is
   a row of its own: Spanish is a language, Mexico's formats
   (`es_MX.UTF-8`) a region. Language and region are chosen apart, so a
   person in the United States can read Spanish with that country's
   formats: the language `es_ES.UTF-8` (the row `es`), the region
   `en_US.UTF-8`. The regions are,
   for each language, the territories where CLDR's territory data gives it
   an official or de facto official status and the C library has a locale
   in UTF-8 (CLDR as Debian's python3-babel 2.17.0 carries it; glibc 2.41's
   list of supported locales, both its forms, `de_DE.UTF-8 UTF-8` and
   `es_CU UTF-8`; read 2026-12-27): so `es_US` is no row, as CLDR calls
   Spanish official only regionally in the United States, and a territory
   without a glibc locale is none either. The project's `languages` and
   `regions` (0282 L5) take their values from the table: a language's value
   a C library locale whose messages are a row's catalogue, a region's a
   region row; every row is compiled into the image (point 3). The source
   text, British English, is the catalogue `en`. A language row changes
   only by the owner's word; the region rows follow the rule above.

   | Kind | Code | Name | Script |
   | --- | --- | --- | --- |
   | language | `en` | English | Latin |
   | language | `de` | German | Latin |
   | language | `fr` | French | Latin |
   | language | `es` | Spanish | Latin |
   | language | `pt` | Portuguese | Latin |
   | language | `pt_BR` | Brazilian Portuguese | Latin |
   | language | `it` | Italian | Latin |
   | language | `nl` | Dutch | Latin |
   | language | `da` | Danish | Latin |
   | language | `sv` | Swedish | Latin |
   | language | `nb` | Norwegian Bokmal | Latin |
   | language | `fi` | Finnish | Latin |
   | language | `pl` | Polish | Latin |
   | language | `cs` | Czech | Latin |
   | language | `hu` | Hungarian | Latin |
   | language | `ro` | Romanian | Latin |
   | language | `sl` | Slovenian | Latin |
   | language | `sk` | Slovak | Latin |
   | language | `uk` | Ukrainian | Cyrillic |
   | language | `el` | Greek | Greek |
   | language | `bg` | Bulgarian | Cyrillic |
   | language | `lt` | Lithuanian | Latin |
   | language | `lv` | Latvian | Latin |
   | language | `hr` | Croatian | Latin |
   | language | `et` | Estonian | Latin |
   | region | `en_AG.UTF-8` | English, Antigua & Barbuda | Latin |
   | region | `en_AU.UTF-8` | English, Australia | Latin |
   | region | `en_BW.UTF-8` | English, Botswana | Latin |
   | region | `en_CA.UTF-8` | English, Canada | Latin |
   | region | `en_GB.UTF-8` | English, United Kingdom | Latin |
   | region | `en_HK.UTF-8` | English, Hong Kong SAR China | Latin |
   | region | `en_IE.UTF-8` | English, Ireland | Latin |
   | region | `en_IN.UTF-8` | English, India | Latin |
   | region | `en_NG.UTF-8` | English, Nigeria | Latin |
   | region | `en_NZ.UTF-8` | English, New Zealand | Latin |
   | region | `en_PH.UTF-8` | English, Philippines | Latin |
   | region | `en_SC.UTF-8` | English, Seychelles | Latin |
   | region | `en_SG.UTF-8` | English, Singapore | Latin |
   | region | `en_US.UTF-8` | English, United States | Latin |
   | region | `en_ZA.UTF-8` | English, South Africa | Latin |
   | region | `en_ZM.UTF-8` | English, Zambia | Latin |
   | region | `en_ZW.UTF-8` | English, Zimbabwe | Latin |
   | region | `de_AT.UTF-8` | German, Austria | Latin |
   | region | `de_BE.UTF-8` | German, Belgium | Latin |
   | region | `de_CH.UTF-8` | German, Switzerland | Latin |
   | region | `de_DE.UTF-8` | German, Germany | Latin |
   | region | `de_LI.UTF-8` | German, Liechtenstein | Latin |
   | region | `de_LU.UTF-8` | German, Luxembourg | Latin |
   | region | `fr_BE.UTF-8` | French, Belgium | Latin |
   | region | `fr_CA.UTF-8` | French, Canada | Latin |
   | region | `fr_CH.UTF-8` | French, Switzerland | Latin |
   | region | `fr_FR.UTF-8` | French, France | Latin |
   | region | `fr_LU.UTF-8` | French, Luxembourg | Latin |
   | region | `es_AR.UTF-8` | Spanish, Argentina | Latin |
   | region | `es_BO.UTF-8` | Spanish, Bolivia | Latin |
   | region | `es_CL.UTF-8` | Spanish, Chile | Latin |
   | region | `es_CO.UTF-8` | Spanish, Colombia | Latin |
   | region | `es_CR.UTF-8` | Spanish, Costa Rica | Latin |
   | region | `es_CU.UTF-8` | Spanish, Cuba | Latin |
   | region | `es_DO.UTF-8` | Spanish, Dominican Republic | Latin |
   | region | `es_EC.UTF-8` | Spanish, Ecuador | Latin |
   | region | `es_ES.UTF-8` | Spanish, Spain | Latin |
   | region | `es_GT.UTF-8` | Spanish, Guatemala | Latin |
   | region | `es_HN.UTF-8` | Spanish, Honduras | Latin |
   | region | `es_MX.UTF-8` | Spanish, Mexico | Latin |
   | region | `es_NI.UTF-8` | Spanish, Nicaragua | Latin |
   | region | `es_PA.UTF-8` | Spanish, Panama | Latin |
   | region | `es_PE.UTF-8` | Spanish, Peru | Latin |
   | region | `es_PR.UTF-8` | Spanish, Puerto Rico | Latin |
   | region | `es_PY.UTF-8` | Spanish, Paraguay | Latin |
   | region | `es_SV.UTF-8` | Spanish, El Salvador | Latin |
   | region | `es_UY.UTF-8` | Spanish, Uruguay | Latin |
   | region | `es_VE.UTF-8` | Spanish, Venezuela | Latin |
   | region | `pt_BR.UTF-8` | Portuguese, Brazil | Latin |
   | region | `pt_PT.UTF-8` | Portuguese, Portugal | Latin |
   | region | `it_CH.UTF-8` | Italian, Switzerland | Latin |
   | region | `it_IT.UTF-8` | Italian, Italy | Latin |
   | region | `nl_AW.UTF-8` | Dutch, Aruba | Latin |
   | region | `nl_BE.UTF-8` | Dutch, Belgium | Latin |
   | region | `nl_NL.UTF-8` | Dutch, Netherlands | Latin |
   | region | `da_DK.UTF-8` | Danish, Denmark | Latin |
   | region | `sv_FI.UTF-8` | Swedish, Finland | Latin |
   | region | `sv_SE.UTF-8` | Swedish, Sweden | Latin |
   | region | `nb_NO.UTF-8` | Norwegian Bokmal, Norway | Latin |
   | region | `fi_FI.UTF-8` | Finnish, Finland | Latin |
   | region | `pl_PL.UTF-8` | Polish, Poland | Latin |
   | region | `cs_CZ.UTF-8` | Czech, Czechia | Latin |
   | region | `hu_HU.UTF-8` | Hungarian, Hungary | Latin |
   | region | `ro_RO.UTF-8` | Romanian, Romania | Latin |
   | region | `sl_SI.UTF-8` | Slovenian, Slovenia | Latin |
   | region | `sk_SK.UTF-8` | Slovak, Slovakia | Latin |
   | region | `uk_UA.UTF-8` | Ukrainian, Ukraine | Cyrillic |
   | region | `el_CY.UTF-8` | Greek, Cyprus | Greek |
   | region | `el_GR.UTF-8` | Greek, Greece | Greek |
   | region | `bg_BG.UTF-8` | Bulgarian, Bulgaria | Cyrillic |
   | region | `lt_LT.UTF-8` | Lithuanian, Lithuania | Latin |
   | region | `lv_LV.UTF-8` | Latvian, Latvia | Latin |
   | region | `hr_HR.UTF-8` | Croatian, Croatia | Latin |
   | region | `et_EE.UTF-8` | Estonian, Estonia | Latin |

## Consequences

- 0340's Region & Language row reads: "the language, region and formats are
  the person's, set where the person is defined, the machine's for
  everything else (0413); the person changes them in the Settings, the
  project may preset or lock them (D-20261227-2253-6)".
- 0282 L5's "A person's own choice ... is not decided here" is answered by
  points 1, 2 and 4; `timezones` may hold `automatic`.
- 0100's `sites`/`timezone` recommendation becomes point 5's.
- CONTRIBUTING §1 ("CLI output ... English") and §6 (errors' sentences)
  stand as they are, confirmed by a dated line; the catalogues stay the
  desktop's (§1's two path patterns), as no command of atomos has one.
- docs/cli/standard.md's CLI-074 stands, confirmed by a dated line; no new
  rule, since what holds the rule in atomos's commands is that they have no
  catalogue, and the terminal's messages category is the sessions' (point
  6), proved by claims on a running machine.
- The table of point 8 replaces the count the study left open (37 or 75
  languages, 05-desktoplanguages): an atomos program's catalogue holds
  exactly the 25, each complete in every atomos program, and an atomos
  program's catalogue of any other language goes, which
  05-desktoplanguages carries out (D-20261227-2016; the coordinator's
  ruling of 2026-12-28 02:47 on this record's review); Debian's packages
  keep their catalogues, as Q-055 and Q-519 have it, and no per-language
  dpkg `path-exclude` comes back. 0282 L5's "every image ships every
  language whose translation covers every message" is amended so.
- [0302](0302-what-a-machine-says-of-itself.md)'s "in English for the
  command line and translated for Settings" stands as written.
- The briefs written for the translated command line (05-clitranslated,
  06-clitranslations) are withdrawn by the coordinator; the person's
  language, the person's keyboards and the automatic zone are their own
  briefs' (04-personlanguage, 04-personkeyboard, 04-zoneautomatic), the
  command line's locale of point 6 is 04-commandlinelocale's, and a
  window's start from a terminal 04-personlanguage's, a condition of 1.0
  (the coordinator's ruling of 2027-01-01).

## Alternatives refused

- **The language stays the machine's:** two people on one device cannot
  read their own language in the desktop.
- **The language as a configcore preference in the home only:** unknown
  before the home is opened, at the login screen.
- **`/etc/locale.conf` = `C.UTF-8` for services, the machine's language
  elsewhere:** a second home for the machine's language beside 0282 L5's;
  services speak the machine's language as Q-055 has it.
- **A per-person time zone:** beyond GNOME, our upper bound (D-20261223-0251-3).
- **The zone from DHCP (RFC 4833):** rarely sent, off by default
  everywhere.
- **The zone on the project's say-so without the person's grant:** against
  the owner's 2026-12-22 rule.
- **A translated command line** (the study's recommendation, sentences and
  `--help` in the session's language like GNU's): refused by the owner at
  19:36 for the mixture it makes; it also cost a catalogue of every
  sentence, an error type rendered at the edge, and a translation of every
  new sentence before it lands.
- **The person's language in the terminal by the person's environment, the
  foreign programs' catalogues left out of the image:** glibc's own
  catalogue (`libc.mo`, an errno's text) serves the desktop's programs too,
  so a terminal would still speak the person's language in part, or the
  desktop lose words; the messages category alone holds every program.
- **The messages alone in `C.UTF-8` (`LC_MESSAGES=C.UTF-8`, the person's
  `LANG` and `LC_*` kept):** the coordinator's first means (2026-12-27
  21:18, R89-11), replaced by his settlement of dr10-1 as (a) (2026-12-29
  21:00, D-20261229-2100-4): a terminal that writes the person's dates and
  decimal commas is not "always English", and a script's `printf '%.1f'
  3.5` is refused under a decimal comma (clarity round 39, T39-9). The
  whole session in `C.UTF-8` is the means since; a window run from the
  terminal keeps the person's language by the launcher's start, not the
  shell's environment.
