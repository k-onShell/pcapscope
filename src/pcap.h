#ifndef PCAPSCOPE_PCAP_H
#define PCAPSCOPE_PCAP_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* A cursor over a classic pcap capture held in memory. */
typedef struct {
    const uint8_t *data;
    size_t size;
    size_t offset;
    bool big_endian;
    uint32_t link_type;
} pcap_reader;

typedef struct {
    const uint8_t *data;
    size_t size;
} pcap_packet;

typedef enum { PCAP_OK, PCAP_END, PCAP_ERROR } pcap_status;

#define LINK_ETHERNET 1u
#define LINK_RAW_IP 101u

/* Returns false when the buffer is not a classic pcap file. */
bool pcap_open(pcap_reader *reader, const uint8_t *data, size_t size);

/* PCAP_ERROR means the file is truncated or corrupt at this point. */
pcap_status pcap_next(pcap_reader *reader, pcap_packet *packet);

#endif
