/* SPDX-License-Identifier: Apache-2.0
 *
 * A client of SSSD's NSS responder that records what the responder
 * answers (crates/atomos-cli/tests/qemu/sssd.rs, roadmap M15.115,
 * CONTRIBUTING section 7 rule 18): written from SSSD's own client,
 * sss_client/common.c and sss_cli.h, apart from atomos's reader of the
 * protocol (atomos_accounts::sssd), so that the recording is what the
 * responder did and not what atomos expects of it.
 *
 * `sssd-recorder <socket> <question>...` asks each question in a
 * conversation of its own, as SSSD's client opens one: the protocol's
 * version asked first, then the question. A question is
 *
 *   version             the version alone;
 *   passwd:<uid>        SSS_NSS_GETPWUID, a user's entry by the id;
 *   subid:<name>        SSS_NSS_GET_SUBID_RANGES, a user's ranges by name.
 *
 * For each packet sent and each received it writes one line on standard
 * output, `ATOMOS-SSSD <question> <sent|received> <hex>`, the whole packet,
 * header and body, in the bytes that went over the socket. It ends 0 when
 * every question was answered; 2 for a command line it does not take, 1
 * where a system call failed or a reply is longer than it reads, said on
 * standard error.
 */

#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

/* SSS_GET_VERSION, SSS_NSS_GETPWUID, SSS_NSS_GET_SUBID_RANGES. */
#define GET_VERSION 0x0001
#define GETPWUID 0x0012
#define GET_SUBID_RANGES 0x0130

/* The header: length, command, status, reserved (SSS_NSS_HEADER_SIZE). */
#define HEADER 16

/* The longest packet read. */
#define LONGEST 65536

/* Writes all of `bytes` to `fd`. 0, or -1 with errno. */
static int written(int fd, const unsigned char *bytes, size_t length)
{
    while (length > 0) {
        ssize_t wrote = write(fd, bytes, length);
        if (wrote < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        bytes += wrote;
        length -= (size_t)wrote;
    }
    return 0;
}

/* Reads exactly `length` bytes of `fd` into `bytes`. 0, or -1 with errno,
 * EPIPE where the responder ended first. */
static int read_whole(int fd, unsigned char *bytes, size_t length)
{
    while (length > 0) {
        ssize_t got = read(fd, bytes, length);
        if (got < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        if (got == 0) {
            errno = EPIPE;
            return -1;
        }
        bytes += got;
        length -= (size_t)got;
    }
    return 0;
}

/* One line of the record. */
static void said(const char *question, const char *way, const unsigned char *bytes,
                 size_t length)
{
    printf("ATOMOS-SSSD %s %s ", question, way);
    for (size_t at = 0; at < length; at++)
        printf("%02x", bytes[at]);
    printf("\n");
    fflush(stdout);
}

/* `command` with `body` sent on `fd` and the reply received, each said.
 * 0, or -1 with what failed said on standard error. */
static int asked(int fd, const char *question, uint32_t command, const unsigned char *body,
                 size_t body_length)
{
    static unsigned char packet[LONGEST];
    uint32_t words[4] = {(uint32_t)(HEADER + body_length), command, 0, 0};
    memcpy(packet, words, HEADER);
    memcpy(packet + HEADER, body, body_length);
    said(question, "sent", packet, HEADER + body_length);
    if (written(fd, packet, HEADER + body_length) != 0) {
        fprintf(stderr, "sssd-recorder: %s: sending: %s\n", question, strerror(errno));
        return -1;
    }
    if (read_whole(fd, packet, HEADER) != 0) {
        fprintf(stderr, "sssd-recorder: %s: its header: %s\n", question, strerror(errno));
        return -1;
    }
    uint32_t length;
    memcpy(&length, packet, sizeof length);
    if (length > LONGEST) {
        fprintf(stderr, "sssd-recorder: %s: a reply of %u bytes\n", question, length);
        return -1;
    }
    if (length > HEADER && read_whole(fd, packet + HEADER, length - HEADER) != 0) {
        fprintf(stderr, "sssd-recorder: %s: its body: %s\n", question, strerror(errno));
        return -1;
    }
    said(question, "received", packet, length > HEADER ? length : HEADER);
    return 0;
}

/* `question` asked of the responder at `socket_path`, in a conversation
 * of its own. 0, 1 where something failed, 2 for a question it does not
 * take. */
static int conversation(const char *socket_path, const char *question)
{
    uint32_t command;
    unsigned char body[512];
    size_t body_length;
    if (strcmp(question, "version") == 0) {
        command = 0;
        body_length = 0;
    } else if (strncmp(question, "passwd:", 7) == 0) {
        char *end;
        unsigned long uid = strtoul(question + 7, &end, 10);
        if (*end != '\0' || uid > UINT32_MAX)
            return 2;
        uint32_t id = (uint32_t)uid;
        command = GETPWUID;
        memcpy(body, &id, sizeof id);
        body_length = sizeof id;
    } else if (strncmp(question, "subid:", 6) == 0) {
        size_t name = strlen(question + 6);
        if (name == 0 || name >= sizeof body)
            return 2;
        command = GET_SUBID_RANGES;
        memcpy(body, question + 6, name + 1);
        body_length = name + 1;
    } else {
        return 2;
    }

    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        fprintf(stderr, "sssd-recorder: a socket: %s\n", strerror(errno));
        return 1;
    }
    struct sockaddr_un address = {.sun_family = AF_UNIX};
    if (strlen(socket_path) >= sizeof address.sun_path) {
        close(fd);
        return 2;
    }
    strcpy(address.sun_path, socket_path);
    if (connect(fd, (struct sockaddr *)&address, sizeof address) != 0) {
        fprintf(stderr, "sssd-recorder: %s: %s\n", socket_path, strerror(errno));
        close(fd);
        return 1;
    }
    uint32_t version = 1;
    int failed = asked(fd, question, GET_VERSION, (const unsigned char *)&version,
                       sizeof version) != 0;
    if (!failed && command != 0)
        failed = asked(fd, question, command, body, body_length) != 0;
    close(fd);
    return failed;
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: sssd-recorder <socket> <question>...\n");
        return 2;
    }
    int ended = 0;
    for (int at = 2; at < argc; at++) {
        int this = conversation(argv[1], argv[at]);
        if (this == 2) {
            fprintf(stderr, "sssd-recorder: %s is no question it asks\n", argv[at]);
            return 2;
        }
        if (this != 0)
            ended = 1;
    }
    return ended;
}
