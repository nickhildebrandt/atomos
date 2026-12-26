/* SPDX-License-Identifier: Apache-2.0
 *
 * A person at the keyboard, as `atomos init` asks them
 * (crates/atomos-cli/tests/qemu/ubuntu.rs): the answers they know before
 * it starts, then the recovery key's 27 words typed back from the paper
 * it wrote them on -- the file `--recovery-key-file` names -- as
 * crates/atomos-cli/tests/common/recovery.rs types them on the test's own
 * machine.
 *
 * `typist <file> <seconds> <answer>... -- <program> [<argument>...]`
 * starts the program with a pipe for its standard input, types each answer
 * and a newline into it, waits until <file> holds 27 words -- the numbers
 * written beside them left out -- for <seconds> at most, then types the
 * words in one line, a space between, and closes the pipe. It ends as the
 * program ends: its status, or 1 where it was killed by a signal; 124
 * where the words were not there in time, the program killed; 2 for a
 * command line it does not take, 1 where a system call failed, each said
 * on standard error.
 */

#define _GNU_SOURCE
#include <ctype.h>
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* The words a recovery key is written down as. */
#define WORDS 27

/* The longest file of words read. */
#define LONGEST 4096

/* Writes all of `text` to `fd`. 0, or -1 with errno. */
static int written(int fd, const char *text, size_t length)
{
    while (length > 0) {
        ssize_t wrote = write(fd, text, length);
        if (wrote < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        text += wrote;
        length -= (size_t)wrote;
    }
    return 0;
}

/* The words of `file`, numbers left out, a space between, in `line`: the
 * count of words, or -1 where it cannot be read yet. */
static int words_of(const char *file, char *line, size_t room)
{
    FILE *stream = fopen(file, "r");
    if (stream == NULL)
        return -1;
    char text[LONGEST];
    size_t length = fread(text, 1, sizeof text - 1, stream);
    fclose(stream);
    text[length] = '\0';
    int count = 0;
    size_t at = 0;
    line[0] = '\0';
    for (char *token = strtok(text, " \t\r\n"); token != NULL; token = strtok(NULL, " \t\r\n")) {
        int digits = 1;
        for (const char *c = token; *c != '\0'; c++)
            if (!isdigit((unsigned char)*c))
                digits = 0;
        if (digits)
            continue;
        size_t needed = strlen(token) + (count > 0 ? 1 : 0);
        if (at + needed + 2 > room)
            return -1;
        if (count > 0)
            line[at++] = ' ';
        strcpy(line + at, token);
        at += strlen(token);
        count++;
    }
    return count;
}

int main(int argc, char **argv)
{
    int separator = 0;
    for (int index = 3; index < argc; index++)
        if (strcmp(argv[index], "--") == 0) {
            separator = index;
            break;
        }
    if (argc < 5 || separator == 0 || separator + 1 >= argc) {
        fprintf(stderr, "typist: <file> <seconds> <answer>... -- <program> [<argument>...]\n");
        return 2;
    }
    const char *file = argv[1];
    char *end = NULL;
    long seconds = strtol(argv[2], &end, 10);
    if (end == argv[2] || *end != '\0' || seconds <= 0) {
        fprintf(stderr, "typist: %s is no number of seconds\n", argv[2]);
        return 2;
    }
    int pipe_ends[2];
    if (pipe(pipe_ends) != 0) {
        perror("typist: pipe");
        return 1;
    }
    pid_t child = fork();
    if (child < 0) {
        perror("typist: fork");
        return 1;
    }
    if (child == 0) {
        close(pipe_ends[1]);
        if (dup2(pipe_ends[0], STDIN_FILENO) < 0) {
            perror("typist: dup2");
            _exit(1);
        }
        close(pipe_ends[0]);
        execv(argv[separator + 1], argv + separator + 1);
        perror("typist: execv");
        _exit(127);
    }
    close(pipe_ends[0]);
    signal(SIGPIPE, SIG_IGN);
    for (int index = 3; index < separator; index++)
        if (written(pipe_ends[1], argv[index], strlen(argv[index])) != 0
            || written(pipe_ends[1], "\n", 1) != 0) {
            perror("typist: an answer");
            break;
        }
    char line[LONGEST];
    time_t deadline = time(NULL) + seconds;
    int status = 0;
    for (;;) {
        if (words_of(file, line, sizeof line) == WORDS) {
            if (written(pipe_ends[1], line, strlen(line)) != 0 || written(pipe_ends[1], "\n", 1) != 0)
                perror("typist: the words");
            break;
        }
        pid_t ended = waitpid(child, &status, WNOHANG);
        if (ended == child) {
            close(pipe_ends[1]);
            return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
        }
        if (time(NULL) >= deadline) {
            fprintf(stderr, "typist: %s held no %d words within %ld s\n", file, WORDS, seconds);
            kill(child, SIGKILL);
            waitpid(child, &status, 0);
            return 124;
        }
        struct timespec pause = {.tv_sec = 0, .tv_nsec = 100 * 1000 * 1000};
        nanosleep(&pause, NULL);
    }
    close(pipe_ends[1]);
    while (waitpid(child, &status, 0) < 0)
        if (errno != EINTR) {
            perror("typist: waitpid");
            return 1;
        }
    return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
