#include "detect.h"

#include <string.h>

#include "pcap.h"

enum { TYPE_IPV4 = 0x0800, TYPE_ARP = 0x0806, TYPE_VLAN = 0x8100, TYPE_QINQ = 0x88a8 };
enum { PROTOCOL_TCP = 6, FLAG_SYN = 0x02, FLAG_ACK = 0x10 };

static uint16_t be16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }

static uint32_t be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static void emit(detector *d, alert event) { d->on_alert(&event, d->context); }

static bool feed_arp(detector *d, const uint8_t *p, size_t size) {
    /* Ethernet and IPv4 only: hardware type 1, address lengths 6 and 4. */
    if (size < 28 || be16(p) != 1 || be16(p + 2) != TYPE_IPV4 || p[4] != 6 || p[5] != 4)
        return true;
    uint32_t ip = be32(p + 14);
    if (ip == 0) /* an address probe does not claim ownership */
        return true;
    uint64_t mac = 0;
    for (int i = 0; i < 6; i++)
        mac = mac << 8 | p[8 + i];

    bool inserted;
    uint64_t *owner = table_get(&d->arp_owners, ip, 0, &inserted);
    if (!owner)
        return false;
    if (inserted) {
        *owner = mac;
    } else if (*owner != mac) {
        if (!table_get(&d->reported, (uint64_t)ALERT_ARP_CONFLICT << 32 | ip, mac, &inserted))
            return false;
        if (inserted)
            emit(d, (alert){.kind = ALERT_ARP_CONFLICT, .source = ip});
    }
    return true;
}

static bool contains(const uint8_t *data, size_t size, const char *text) {
    size_t length = strlen(text);
    for (size_t i = 0; i + length <= size; i++)
        if (memcmp(data + i, text, length) == 0)
            return true;
    return false;
}

static bool has_cleartext_login(uint16_t port, const uint8_t *payload, size_t size) {
    if (port == 21 || port == 110) /* FTP and POP3 */
        return size >= 5 && memcmp(payload, "PASS ", 5) == 0;
    if (port == 80 || port == 8080)
        return contains(payload, size, "\r\nAuthorization: Basic ");
    return false;
}

static bool feed_tcp(detector *d, uint32_t source, uint32_t destination, const uint8_t *p, size_t size) {
    if (size < 20)
        return true;
    uint16_t port = be16(p + 2);
    size_t header = (size_t)(p[12] >> 4) * 4;
    if (header < 20 || header > size)
        return true;
    uint64_t pair = (uint64_t)source << 32 | destination;
    bool inserted;

    if ((p[13] & (FLAG_SYN | FLAG_ACK)) == FLAG_SYN) {
        if (!table_get(&d->probed_ports, pair, port, &inserted))
            return false;
        if (inserted) {
            uint64_t *count = table_get(&d->port_counts, pair, 0, &inserted);
            if (!count)
                return false;
            if (++*count == d->scan_threshold) /* equality reports each pair once */
                emit(d, (alert){.kind = ALERT_PORT_SCAN, .source = source, .destination = destination});
        }
    }

    if (has_cleartext_login(port, p + header, size - header)) {
        /* The kind is kept above the port, so keys never collide with ARP ones. */
        if (!table_get(&d->reported, pair, (uint64_t)ALERT_CLEARTEXT_LOGIN << 60 | port, &inserted))
            return false;
        if (inserted)
            emit(d, (alert){ALERT_CLEARTEXT_LOGIN, source, destination, port});
    }
    return true;
}

static bool feed_ipv4(detector *d, const uint8_t *p, size_t size) {
    if (size < 20 || p[0] >> 4 != 4)
        return true;
    size_t header = (size_t)(p[0] & 0x0f) * 4;
    size_t total = be16(p + 2);
    if (header < 20 || total < header || header > size)
        return true;
    if (total < size) /* drop Ethernet padding */
        size = total;
    bool first_fragment = (be16(p + 6) & 0x1fff) == 0;
    if (p[9] != PROTOCOL_TCP || !first_fragment)
        return true;
    return feed_tcp(d, be32(p + 12), be32(p + 16), p + header, size - header);
}

bool detector_feed(detector *d, uint32_t link_type, const uint8_t *data, size_t size) {
    if (link_type == LINK_RAW_IP)
        return feed_ipv4(d, data, size);
    if (link_type != LINK_ETHERNET || size < 14)
        return true;
    uint16_t type = be16(data + 12);
    size_t offset = 14;
    while ((type == TYPE_VLAN || type == TYPE_QINQ) && size >= offset + 4) {
        type = be16(data + offset + 2);
        offset += 4;
    }
    if (type == TYPE_IPV4)
        return feed_ipv4(d, data + offset, size - offset);
    if (type == TYPE_ARP)
        return feed_arp(d, data + offset, size - offset);
    return true;
}

void detector_free(detector *d) {
    table_free(&d->probed_ports);
    table_free(&d->port_counts);
    table_free(&d->arp_owners);
    table_free(&d->reported);
}
