```text
Usage: atomos run [OPTION]... [WORD]...
```

Run a command in the sandbox

## Options

`--help`
: display this help and exit

## Global options

`-v, --verbose`
: say everything, between the steps

`--yes[=NAME]`
: nobody is there: every confirmation given

`--json`
: the answer as one JSON document

## Operands

`[WORD]...`
: the command and its words

## Exit status

`0`
: if what was asked is done

`1`
: if it could not be done

`2`
: if the command line is wrong
