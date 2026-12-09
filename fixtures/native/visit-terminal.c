#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

enum { OPEN = 1, GRANT, REVOKE, ARRIVE, VERIFY, DEPART, CLOSE, END };
enum { OFFICE = 1, TERMINAL, WITNESS };

struct action {
    uint8_t kind;
    uint32_t visit;
    uint32_t ticket;
    uint32_t tick;
    uint32_t detail;
};

struct control {
    pid_t pid;
    int out;
};

static void put_u32(uint8_t *dst, uint32_t value) {
    for (unsigned i = 0; i < 4; i++) dst[i] = (uint8_t)(value >> (i * 8));
}

static uint32_t crc(const uint8_t *bytes, size_t length) {
    uint32_t value = UINT32_MAX;
    for (size_t i = 0; i < length; i++) {
        value ^= bytes[i];
        for (unsigned b = 0; b < 8; b++)
            value = (value >> 1) ^ ((value & 1) ? UINT32_C(0xedb88320) : 0);
    }
    return ~value;
}

__attribute__((noinline))
static int emit_wire(uint8_t actor, uint32_t sequence, const struct action *event) {
    uint8_t record[32] = {'V', 'L', 'O', 'G', 1, event->kind, actor, 0};
    put_u32(record + 8, sequence);
    put_u32(record + 12, event->visit);
    put_u32(record + 16, event->ticket);
    put_u32(record + 20, event->tick);
    put_u32(record + 24, event->detail);
    put_u32(record + 28, crc(record, 28));
    ssize_t count;
    do { count = write(3, record, sizeof(record)); } while (count < 0 && errno == EINTR);
    return count == sizeof(record);
}

static int transfer(int fd, void *memory, size_t length, int write_mode) {
    char *bytes = memory;
    while (length) {
        ssize_t count = write_mode ? write(fd, bytes, length) : read(fd, bytes, length);
        if (count <= 0) {
            if (count < 0 && errno == EINTR) continue;
            return count == 0 ? 0 : -1;
        }
        bytes += count;
        length -= (size_t)count;
    }
    return 1;
}

static struct control worker(uint8_t actor, int inherited_out) {
    int channel[2];
    if (pipe(channel) != 0) return (struct control){ -1, -1 };
    pid_t child = fork();
    if (child == 0) {
        close(channel[1]);
        if (inherited_out >= 0) close(inherited_out);
        uint32_t sequence = 0;
        int status;
        struct action event;
        while ((status = transfer(channel[0], &event, sizeof(event), 0)) == 1)
            if (!emit_wire(actor, ++sequence, &event)) _exit(74);
        close(channel[0]);
        close(3);
        _exit(status < 0 ? 74 : 0);
    }
    close(channel[0]);
    if (child < 0) {
        close(channel[1]);
        return (struct control){ -1, -1 };
    }
    return (struct control){ child, channel[1] };
}

static int send_worker(struct control c, uint8_t kind, uint32_t visit, uint32_t ticket,
                       uint32_t tick, uint32_t detail) {
    struct action event = { kind, visit, ticket, tick, detail };
    return transfer(c.out, &event, sizeof(event), 1) == 1;
}

static int office(uint32_t *sequence, uint8_t kind, uint32_t visit, uint32_t ticket,
                  uint32_t tick, uint32_t detail) {
    struct action event = { kind, visit, ticket, tick, detail };
    return emit_wire(OFFICE, ++(*sequence), &event);
}

static int stop_worker(struct control control) {
    if (control.pid < 0) return 0;
    close(control.out);
    int status;
    pid_t result;
    do { result = waitpid(control.pid, &status, 0); } while (result < 0 && errno == EINTR);
    return result == control.pid && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

int main(int argc, char **argv) {
    if (argc != 2) return 64;
    const char *scenario = argv[1];
    int revoked = strcmp(scenario, "revoked") == 0;
    int missing = strcmp(scenario, "unconfirmed") == 0;
    int late = strcmp(scenario, "late") == 0;
    int parallel = strcmp(scenario, "parallel") == 0;
    if (!revoked && !missing && !late && !parallel && strcmp(scenario, "routine") != 0) return 64;
    if (signal(SIGPIPE, SIG_IGN) == SIG_ERR) return 74;
    struct control terminal = worker(TERMINAL, -1);
    struct control witness = worker(WITNESS, terminal.out);
    uint32_t seq = 0;
    uint32_t arrival = late ? 1700 : 400;
    uint32_t visits = parallel ? 2 : 1;
    int ok = terminal.pid > 0 && witness.pid > 0;
    if (ok) ok = office(&seq, OPEN, 41, 0, 100, 2000)
              && office(&seq, GRANT, 41, 91, 200, 1100);
    if (ok && parallel) ok = office(&seq, OPEN, 42, 0, 210, 2200)
                          && office(&seq, GRANT, 42, 92, 260, 1800);
    if (ok && revoked) ok = office(&seq, REVOKE, 41, 91, 300, 0);
    if (ok) ok = send_worker(terminal, ARRIVE, 41, 91, arrival, 0);
    if (ok && !missing) ok = send_worker(witness, VERIFY, 41, 91, arrival + 40, 0);
    if (ok && parallel) ok = send_worker(terminal, ARRIVE, 42, 92, 520, 0)
                          && send_worker(terminal, DEPART, 42, 92, 825, 0);
    if (ok) ok = send_worker(terminal, DEPART, 41, 91, arrival + 200, 0)
              && office(&seq, CLOSE, 41, 0, 2000, 0);
    if (ok && parallel) ok = office(&seq, CLOSE, 42, 0, 2200, 0);
    int terminal_ok = stop_worker(terminal);
    int witness_ok = stop_worker(witness);
    if (ok && terminal_ok && witness_ok) ok = office(&seq, END, 0, 0, 2300, visits);
    else ok = 0;
    if (!ok) fprintf(stderr, "terminal record delivery failed\n");
    return ok ? 0 : 74;
}
