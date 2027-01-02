```text
Usage: atomos [OPTION]... COMMAND [ARGUMENT]...
```

Build, test and install machines

## Options

`-v, --verbose`
: say everything, between the steps

`--yes[=NAME]`
: nobody is there: every confirmation given

: Every question a command would ask a person is answered as its default answers it; where none can be, the command ends and says why.

`--json`
: the answer as one JSON document

`--help`
: display this help and exit

`--version`
: output version information and exit

## Machines

`install`
: Install a machine onto its disks

## People and commands

`admin`
: The project\'s administrators

`run`
: Run a command in the sandbox

## Exit status

`0`
: if what was asked is done

`1`
: if it could not be done

`2`
: if the command line is wrong
