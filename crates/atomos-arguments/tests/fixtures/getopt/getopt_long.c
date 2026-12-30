/* SPDX-License-Identifier: Apache-2.0
 *
 * glibc's getopt_long, asked case after case by the scanner's differential
 * (crates/atomos-arguments/tests/getopt.rs): one process for as many cases
 * as its standard input holds, each read whole, answered, and the answer
 * flushed before the next is read.
 *
 * Each number is four bytes in the machine's order, each string its
 * length then its bytes. A case: the option string; the count of long
 * options, then each one's name, its has_arg and its val; 1 where
 * POSIXLY_CORRECT is set for it, 0 where it is not; the count of words,
 * then each word -- the command line after its program's name, which is
 * `prog`. Before each case optind is set to 0, which has glibc read the
 * option string and POSIXLY_CORRECT anew, and opterr to 0: glibc writes no
 * diagnostic, the error is what it returned and optopt.
 *
 * The answer, each part of it a byte saying what it is and two numbers:
 * `o` for each option getopt_long returned -- the number it returned, and
 * 1 where optarg was set, optarg following, 0 where it was not; then `d`
 * where it returned -1 -- the count of words from optind on and 0, each
 * word following, the operands in the order glibc left them; or `e` where
 * it returned '?' or ':' -- that number and optopt -- after which the case
 * is read no further.
 *
 * It ends with 0 at the end of its input between cases, with 1 and a line
 * on standard error at a case cut short or a write that failed.
 */

#define _GNU_SOURCE
#include <getopt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void failed(const char *what)
{
	fprintf(stderr, "getopt_long: %s\n", what);
	exit(1);
}

static void take(void *into, size_t length)
{
	if (length > 0 && fread(into, 1, length, stdin) != length)
		failed("a case cut short");
}

static uint32_t number(void)
{
	uint32_t taken;
	take(&taken, sizeof taken);
	return taken;
}

static char *string(void)
{
	uint32_t length = number();
	char *taken = malloc((size_t)length + 1);
	if (taken == NULL)
		failed("no memory");
	take(taken, length);
	taken[length] = '\0';
	return taken;
}

static void give(const void *from, size_t length)
{
	if (length > 0 && fwrite(from, 1, length, stdout) != length)
		failed("an answer not written");
}

static void said(char kind, uint32_t first, uint32_t second)
{
	give(&kind, 1);
	give(&first, sizeof first);
	give(&second, sizeof second);
}

static void given(const char *text)
{
	uint32_t length = (uint32_t)strlen(text);
	give(&length, sizeof length);
	give(text, length);
}

int main(void)
{
	for (;;) {
		uint32_t first;
		size_t got = fread(&first, 1, sizeof first, stdin);
		if (got == 0 && feof(stdin))
			return 0;
		if (got != sizeof first)
			failed("a case cut short");
		char *letters = malloc((size_t)first + 1);
		if (letters == NULL)
			failed("no memory");
		take(letters, first);
		letters[first] = '\0';

		uint32_t count = number();
		struct option *longs = calloc((size_t)count + 1, sizeof *longs);
		if (longs == NULL)
			failed("no memory");
		for (uint32_t each = 0; each < count; each++) {
			longs[each].name = string();
			longs[each].has_arg = (int)number();
			longs[each].flag = NULL;
			longs[each].val = (int)number();
		}

		if (number() != 0)
			setenv("POSIXLY_CORRECT", "1", 1);
		else
			unsetenv("POSIXLY_CORRECT");

		uint32_t words = number();
		char **taken = calloc((size_t)words + 1, sizeof *taken);
		char **argv = calloc((size_t)words + 2, sizeof *argv);
		if (taken == NULL || argv == NULL)
			failed("no memory");
		argv[0] = "prog";
		for (uint32_t each = 0; each < words; each++) {
			taken[each] = string();
			argv[each + 1] = taken[each];
		}
		int argc = (int)words + 1;

		opterr = 0;
		optind = 0;
		for (;;) {
			int returned = getopt_long(argc, argv, letters, longs, NULL);
			if (returned == -1) {
				said('d', (uint32_t)(argc - optind), 0);
				for (int left = optind; left < argc; left++)
					given(argv[left]);
				break;
			}
			if (returned == '?' || returned == ':') {
				/* A letter refused is kept in optopt as glibc read
				 * it, a char, signed here: the byte it is. */
				int refused = optopt < 0 ? (unsigned char)optopt : optopt;
				said('e', (uint32_t)returned, (uint32_t)refused);
				break;
			}
			said('o', (uint32_t)returned, optarg != NULL);
			if (optarg != NULL)
				given(optarg);
		}
		if (fflush(stdout) != 0)
			failed("an answer not written");

		for (uint32_t each = 0; each < words; each++)
			free(taken[each]);
		free(taken);
		free(argv);
		for (uint32_t each = 0; each < count; each++)
			free((char *)longs[each].name);
		free(longs);
		free(letters);
	}
}
