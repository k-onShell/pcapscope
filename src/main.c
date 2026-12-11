#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "detect.h"
#include "pcap.h"

static const char USAGE[] =
    "Usage: pcapscope [-t PORTS] capture.pcap\n\n"
    "  -t PORTS   Distinct ports that count as a port scan (default: 15)\n"
    "  -h         Show this help\n\n"
    "Exit codes: 0 no alerts, 1 alerts, 2 error\n";

static void print_ip(uint32_t ip) {
    printf("%u.%u.%u.%u", (unsigned)(ip >> 24), (unsigned)(ip >> 16 & 255), (unsigned)(ip >> 8 & 255),
           (unsigned)(ip & 255));
}

static void print_alert(const alert *event, void *context) {
    ++*(size_t *)context;
    switch (event->kind) {
    case ALERT_PORT_SCAN:
        printf("[PORT SCAN]       ");
        print_ip(event->source);
        printf(" is probing many ports on ");
        print_ip(event->destination);
        break;
    case ALERT_ARP_CONFLICT:
        printf("[ARP CONFLICT]    ");
        print_ip(event->source);
        printf(" is claimed by more than one MAC address");
        break;
    case ALERT_CLEARTEXT_LOGIN:
        printf("[CLEARTEXT LOGIN] ");
        print_ip(event->source);
        printf(" sent a password unencrypted to ");
        print_ip(event->destination);
        printf(":%u", (unsigned)event->port);
        break;
    }
    putchar('\n');
}

/* Reads a whole file. Returns NULL and sets errno on failure. */
static uint8_t *read_file(const char *path, size_t *size) {
    FILE *file = fopen(path, "rb");
    if (!file)
        return NULL;
    size_t capacity = 1 << 16, used = 0;
    uint8_t *buffer = malloc(capacity);
    while (buffer) {
        used += fread(buffer + used, 1, capacity - used, file);
        if (used < capacity)
            break;
        uint8_t *larger = capacity <= SIZE_MAX / 2 ? realloc(buffer, capacity * 2) : NULL;
        if (!larger) {
            free(buffer);
            buffer = NULL;
            errno = ENOMEM;
        } else {
            buffer = larger;
            capacity *= 2;
        }
    }
    if (buffer && ferror(file)) {
        free(buffer);
        buffer = NULL;
        errno = EIO;
    }
    fclose(file);
    *size = used;
    return buffer;
}

int main(int argc, char **argv) {
    unsigned long threshold = 15;
    const char *path = NULL;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "-h") == 0) {
            fputs(USAGE, stdout);
            return 0;
        }
        if (strcmp(argv[i], "-t") == 0 && i + 1 < argc) {
            char *end;
            threshold = strtoul(argv[++i], &end, 10);
            if (*end != '\0' || threshold < 2 || threshold > 65535) {
                fputs("pcapscope: -t must be between 2 and 65535\n", stderr);
                return 2;
            }
        } else if (!path && argv[i][0] != '-') {
            path = argv[i];
        } else {
            fputs(USAGE, stderr);
            return 2;
        }
    }
    if (!path) {
        fputs(USAGE, stderr);
        return 2;
    }

    size_t size = 0;
    uint8_t *data = read_file(path, &size);
    if (!data) {
        fprintf(stderr, "pcapscope: %s: %s\n", path, strerror(errno));
        return 2;
    }
    int exit_code = 0;
    size_t alerts = 0, packets = 0;
    detector d = {.scan_threshold = (unsigned)threshold, .on_alert = print_alert, .context = &alerts};
    pcap_reader reader;
    if (!pcap_open(&reader, data, size)) {
        fputs("pcapscope: not a classic pcap file (convert pcapng with: editcap -F pcap in out)\n", stderr);
        exit_code = 2;
    } else if (reader.link_type != LINK_ETHERNET && reader.link_type != LINK_RAW_IP) {
        fprintf(stderr, "pcapscope: unsupported link type %u\n", (unsigned)reader.link_type);
        exit_code = 2;
    } else {
        pcap_packet packet;
        pcap_status status;
        while ((status = pcap_next(&reader, &packet)) == PCAP_OK) {
            packets++;
            if (!detector_feed(&d, reader.link_type, packet.data, packet.size)) {
                fputs("pcapscope: out of memory\n", stderr);
                exit_code = 2;
                break;
            }
        }
        if (status == PCAP_ERROR) {
            fputs("pcapscope: the capture is truncated, results are partial\n", stderr);
            exit_code = 2;
        }
        printf("%zu alert(s) in %zu packet(s)\n", alerts, packets);
        if (exit_code == 0 && alerts > 0)
            exit_code = 1;
    }
    detector_free(&d);
    free(data);
    return exit_code;
}
