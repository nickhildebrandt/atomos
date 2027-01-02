```text
Usage: atomos install [OPTION]... [CONFIG] MACHINE
```

Install a machine onto its disks

Writes the machine\'s image onto the disks its settings name, after checking them all.

More is said in the manual\'s page \'Installing a machine\'.

## Options

Mandatory arguments to long options are mandatory for short options too.

`-s, --settings=FILE`
: the machine\'s settings file

`--format=FORMAT`
: how the answer is written; FORMAT is \'text\' or \'json\' (also \'javascript\')

`--cache-size=SIZE`
: how much the cache may hold, a size such as 80GiB (default: 80GiB) \[environment: ATOMOS\_CACHE\_SIZE\]

`--beside`
: install beside another system

`--disk=PATH`
: the disk to write

`-c[NUMBER]`
: compress, at the level NUMBER

`--help`
: display this help and exit

## Global options

`-v, --verbose`
: say everything, between the steps

`--yes[=NAME]`
: nobody is there: every confirmation given; what this command destroys is confirmed by the machine\'s name, typed when asked, or given as \-\-yes=NAME

`--json`
: the answer as one JSON document

## Development options

`--programs=DIRECTORY`
: where the image programs are

## Operands

`[CONFIG]`
: the project\'s file

`MACHINE`
: the machine

## Exit status

`0`
: if what was asked is done

`1`
: if it could not be done

`2`
: if the command line is wrong

## Examples

```text
$ atomos install --settings router.yaml router
```

Install the machine router with the settings the installer wrote

<https://atomos.example/reference/commands/atomos-install.html>
