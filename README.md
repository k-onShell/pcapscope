# PcapScope

An offline network capture analyzer written in C11. It has no dependencies, not
even libpcap.

## Detections

| Alert | Trigger |
| --- | --- |
| Port scan | One host sends SYN packets to many distinct ports of another |
| ARP conflict | An IPv4 address is claimed by more than one MAC address |
| Cleartext login | A password is sent over FTP, POP3 or HTTP Basic authentication |

Passwords themselves are never printed.

## Usage

Requires a C11 compiler and make.

```sh
make
./pcapscope capture.pcap
./pcapscope -t 50 capture.pcap
```

Exit codes: `0` no alerts, `1` alerts, `2` error.

Captures in pcapng format must be converted first:
`editcap -F pcap in.pcapng out.pcap`

## Design notes

Captures are untrusted input, so every length field is checked against the
bytes that are really present. The tests feed in every truncated prefix of a
packet, with AddressSanitizer and UndefinedBehaviorSanitizer turned on.

- `pcap.c` reads the file format, in both byte orders
- `table.c` is a small open-addressing hash table
- `detect.c` parses packets and raises alerts

## Limitations

- IPv4 only, with Ethernet (including VLAN tags) or raw IP captures
- No TCP stream reassembly, so a login split across packets is missed
- The port scan count covers the whole capture, not a time window
- ARP conflicts can be harmless, for example after a network card is replaced

## Tests

```sh
make test
```

## License

MIT
