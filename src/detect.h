#ifndef PCAPSCOPE_DETECT_H
#define PCAPSCOPE_DETECT_H

#include "table.h"

typedef enum { ALERT_PORT_SCAN, ALERT_ARP_CONFLICT, ALERT_CLEARTEXT_LOGIN } alert_kind;

typedef struct {
    alert_kind kind;
    uint32_t source;      /* IPv4 address in host byte order */
    uint32_t destination; /* IPv4 address in host byte order */
    uint16_t port;        /* destination port, for cleartext logins */
} alert;

typedef void (*alert_handler)(const alert *event, void *context);

typedef struct {
    unsigned scan_threshold; /* distinct ports before a port scan is reported */
    alert_handler on_alert;
    void *context;
    table probed_ports; /* (source, destination), port */
    table port_counts;  /* (source, destination) -> distinct ports */
    table arp_owners;   /* IPv4 address -> MAC address */
    table reported;     /* conflicts and logins that were already reported */
} detector;

/* Analyzes one packet. Malformed packets are ignored.
 * Returns false only when out of memory. */
bool detector_feed(detector *d, uint32_t link_type, const uint8_t *data, size_t size);

void detector_free(detector *d);

#endif
