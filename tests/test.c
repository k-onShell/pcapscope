#include <stdio.h>
#include <string.h>

#include "../src/detect.h"
#include "../src/pcap.h"

static int failures;

#define CHECK(condition)                                               \
    do {                                                               \
        if (!(condition)) {                                            \
            printf("FAIL line %d: %s\n", __LINE__, #condition);        \
            failures++;                                                \
        }                                                              \
    } while (0)

static void count_alert(const alert *event, void *context) { ((int *)context)[event->kind]++; }

/* Builds an Ethernet frame with a TCP segment from 10.0.0.1 to 10.0.0.2. */
static size_t build_tcp(uint8_t *out, uint16_t port, uint8_t flags, const char *payload) {
    size_t length = strlen(payload), total = 40 + length;
    memset(out, 0, 54);
    out[12] = 0x08;
    uint8_t *ip = out + 14;
    ip[0] = 0x45;
    ip[2] = (uint8_t)(total >> 8);
    ip[3] = (uint8_t)total;
    ip[9] = 6;
    memcpy(ip + 12, "\x0a\x00\x00\x01\x0a\x00\x00\x02", 8);
    uint8_t *tcp = ip + 20;
    tcp[2] = (uint8_t)(port >> 8);
    tcp[3] = (uint8_t)port;
    tcp[12] = 0x50;
    tcp[13] = flags;
    memcpy(tcp + 20, payload, length);
    return 14 + total;
}

/* Builds an ARP reply that says 10.0.0.254 is at a MAC ending in mac_end. */
static size_t build_arp(uint8_t *out, uint8_t mac_end) {
    memset(out, 0, 42);
    memcpy(out + 12, "\x08\x06\x00\x01\x08\x00\x06\x04\x00\x02", 10);
    out[27] = mac_end;
    memcpy(out + 28, "\x0a\x00\x00\xfe", 4);
    return 42;
}

static void test_port_scan(void) {
    int alerts[3] = {0};
    uint8_t frame[256];
    detector d = {.scan_threshold = 15, .on_alert = count_alert, .context = alerts};
    for (int i = 0; i < 100; i++) /* one busy port is not a scan */
        CHECK(detector_feed(&d, LINK_ETHERNET, frame, build_tcp(frame, 443, 0x02, "")));
    for (uint16_t port = 1; port <= 100; port++) /* replies are not probes */
        CHECK(detector_feed(&d, LINK_ETHERNET, frame, build_tcp(frame, port, 0x12, "")));
    CHECK(alerts[ALERT_PORT_SCAN] == 0);
    for (uint16_t port = 1; port <= 100; port++)
        CHECK(detector_feed(&d, LINK_ETHERNET, frame, build_tcp(frame, port, 0x02, "")));
    CHECK(alerts[ALERT_PORT_SCAN] == 1);
    detector_free(&d);
}

static void test_arp_conflict(void) {
    int alerts[3] = {0};
    uint8_t frame[64];
    detector d = {.scan_threshold = 15, .on_alert = count_alert, .context = alerts};
    detector_feed(&d, LINK_ETHERNET, frame, build_arp(frame, 1));
    detector_feed(&d, LINK_ETHERNET, frame, build_arp(frame, 1));
    CHECK(alerts[ALERT_ARP_CONFLICT] == 0);
    detector_feed(&d, LINK_ETHERNET, frame, build_arp(frame, 2));
    detector_feed(&d, LINK_ETHERNET, frame, build_arp(frame, 2));
    CHECK(alerts[ALERT_ARP_CONFLICT] == 1);
    detector_free(&d);
}

static void test_cleartext_login(void) {
    int alerts[3] = {0};
    uint8_t frame[256];
    detector d = {.scan_threshold = 15, .on_alert = count_alert, .context = alerts};
    detector_feed(&d, LINK_ETHERNET, frame, build_tcp(frame, 21, 0x18, "PASS test\r\n"));
    detector_feed(&d, LINK_ETHERNET, frame, build_tcp(frame, 443, 0x18, "PASS test\r\n"));
    detector_feed(&d, LINK_ETHERNET, frame,
                  build_tcp(frame, 80, 0x18, "GET / HTTP/1.1\r\nAuthorization: Basic dGVzdA==\r\n\r\n"));
    CHECK(alerts[ALERT_CLEARTEXT_LOGIN] == 2);
    detector_free(&d);
}

/* Every truncated prefix must be handled without reading out of bounds.
 * Run with -fsanitize=address to make such a read fail loudly. */
static void test_truncated_packets(void) {
    int alerts[3] = {0};
    uint8_t frame[256];
    detector d = {.scan_threshold = 15, .on_alert = count_alert, .context = alerts};
    size_t size = build_tcp(frame, 21, 0x02, "PASS test\r\n");
    for (size_t length = 0; length <= size; length++) {
        CHECK(detector_feed(&d, LINK_ETHERNET, frame, length));
        CHECK(detector_feed(&d, LINK_RAW_IP, frame + 14, length < 14 ? 0 : length - 14));
    }
    detector_free(&d);
}

static void test_reader(void) {
    uint8_t file[24 + 16 + 4] = {0xd4, 0xc3, 0xb2, 0xa1};
    pcap_reader reader;
    pcap_packet packet;
    file[20] = 1;     /* link type */
    file[24 + 8] = 4; /* captured length */
    CHECK(pcap_open(&reader, file, sizeof file));
    CHECK(reader.link_type == LINK_ETHERNET);
    CHECK(pcap_next(&reader, &packet) == PCAP_OK && packet.size == 4);
    CHECK(pcap_next(&reader, &packet) == PCAP_END);

    file[24 + 8] = 5; /* claims more data than the file holds */
    CHECK(pcap_open(&reader, file, sizeof file));
    CHECK(pcap_next(&reader, &packet) == PCAP_ERROR);
    CHECK(!pcap_open(&reader, file, 10));
    file[0] = 0;
    CHECK(!pcap_open(&reader, file, sizeof file));
}

int main(void) {
    test_port_scan();
    test_arp_conflict();
    test_cleartext_login();
    test_truncated_packets();
    test_reader();
    printf("%s\n", failures ? "tests failed" : "all tests passed");
    return failures != 0;
}
