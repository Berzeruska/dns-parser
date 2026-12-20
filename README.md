# DNS Parser: DNS sniffer and protocol decoder in C

[🇧🇷 Leia em português](README.pt-BR.md)

![License](https://img.shields.io/badge/license-MIT-blue.svg)

A live DNS packet analyzer written in C on top of `libpcap`.
It decodes queries and responses straight from the wire, including **name compression pointers**. It prints a colored, readable trace in the terminal and appends every query and answer to a JSON log for other tools to consume.

## Features

- Captures UDP port 53 traffic on any interface (`libpcap`, BPF filter `udp port 53`)
- Decodes the 12-byte header (ID, QR, opcode, RCODE) plus the question and answer sections
- Name decompression with pointer-loop protection (at most 10 jumps)
- Record types: A, AAAA, CNAME, NS, MX, TXT, SOA, PTR, SRV
- Shows TTL and data (IPv4/IPv6 addresses, domain names, TXT strings)
- Human-readable RCODE: OK, NXDOMAIN, SERVFAIL, REFUSED, FORMAT_ERROR
- JSON Lines log at `logs/dns.log`

## How DNS names are encoded

```
\x03www\x06google\x03com\x00      →  "www.google.com"
0xC0 0x0C                         →  pointer: "the rest of the name is at offset 12"
```

A name is a list of length-prefixed labels. To save space, a label can be replaced by a 2-byte pointer, whose top two bits are set, to an earlier offset in the same packet. A malicious packet can point a name at itself. That is why the decoder caps the number of jumps and checks every read against the packet length.

## Build and run

Linux or WSL2, with `build-essential` and `libpcap-dev`:

```bash
sudo apt install build-essential libpcap-dev
make
sudo ./dns-parser -i eth0        # or: make run INTERFACE=eth0
```

Capturing packets needs root (or `CAP_NET_RAW`). In another terminal, `dig example.com` or `nslookup github.com` will show up in the trace.

## Project layout

```
include/sniffer.h   Packet struct, colors, prototypes
src/main.c          libpcap setup, BPF filter, Ethernet → IPv4 → UDP unwrapping
src/dns_parser.c    DNS header, name decompression, records, JSON log
Makefile            build/, -Wall -Wextra -O2
```

## Tests

```bash
make test    # no libpcap or network needed; built with AddressSanitizer + UBSan
```

- A malicious TXT record (quotes, newline, ESC) stays escaped text and cannot forge JSON log lines
- A self-referencing compression pointer terminates
- 20,000 random and truncated packets run without a single out-of-bounds read

## Known limits

- IPv4 over Ethernet only (no IPv6 transport, no VLAN tags)
- UDP only; DNS over TCP, used for responses above 512 bytes and zone transfers, is not reassembled
- Authority and additional sections are counted but not printed

## License

[MIT](LICENSE)
