```text
Usage: atomos admin add [OPTION]... NAME...
```

Add an administrator

## Options

`--right=RIGHT`
: a right the administrator is given; RIGHT is \'build\', \'publish\', or \'approve\'

`--mail=TEXT`
: the administrator\'s mail address

`--key=FILE`
: the administrator\'s public key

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

`NAME...`
: the administrators

## Exit status

`0`
: if what was asked is done

`2`
: if the command line is wrong

## Examples

```text
$ atomos admin add ada --mail ada@example.org --right build
```

Add ada, who may build
