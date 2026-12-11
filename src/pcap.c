#include "pcap.h"

enum { FILE_HEADER = 24, RECORD_HEADER = 16, MAX_PACKET = 256 * 1024 };

static uint32_t read_u32(const uint8_t *p, bool big_endian) {
    if (big_endian)
        return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
    return (uint32_t)p[3] << 24 | (uint32_t)p[2] << 16 | (uint32_t)p[1] << 8 | p[0];
}

static bool is_magic(uint32_t value) {
    return value == 0xa1b2c3d4u     /* microsecond timestamps */
           || value == 0xa1b23c4du; /* nanosecond timestamps */
}

bool pcap_open(pcap_reader *reader, const uint8_t *data, size_t size) {
    if (size < FILE_HEADER)
        return false;
    bool big_endian = is_magic(read_u32(data, true));
    if (!big_endian && !is_magic(read_u32(data, false)))
        return false;
    *reader = (pcap_reader){
        .data = data,
        .size = size,
        .offset = FILE_HEADER,
        .big_endian = big_endian,
        /* The upper bits hold optional frame check sequence details. */
        .link_type = read_u32(data + 20, big_endian) & 0xffffu,
    };
    return true;
}

pcap_status pcap_next(pcap_reader *reader, pcap_packet *packet) {
    size_t left = reader->size - reader->offset;
    if (left == 0)
        return PCAP_END;
    if (left < RECORD_HEADER)
        return PCAP_ERROR;
    uint32_t captured = read_u32(reader->data + reader->offset + 8, reader->big_endian);
    if (captured > MAX_PACKET || captured > left - RECORD_HEADER)
        return PCAP_ERROR;
    packet->data = reader->data + reader->offset + RECORD_HEADER;
    packet->size = captured;
    reader->offset += RECORD_HEADER + (size_t)captured;
    return PCAP_OK;
}
