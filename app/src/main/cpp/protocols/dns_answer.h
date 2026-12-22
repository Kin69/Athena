/*
    This file is part of Athena.

    Athena is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    Athena is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with Athena.  If not, see <http://www.gnu.org/licenses/>.
*/

// The answer Athena gives a blocked DNS query, shared by the VPN engine (dns.c) and root mode's DNS filter
// (dnsfilter/dnsfilter.c): NOERROR, no records, the SOA of the name, as UDPSoar.kt builds it.

#ifndef ATHENA_DNS_ANSWER_H
#define ATHENA_DNS_ANSWER_H

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define DNS_SOA_TTL 5 // seconds, UDPSoar.kt's NEGATIVE_CACHE_TTL_SECONDS
#define DNS_EDNS_SIZE 1232 // UDPSoar.kt's EDNS_PAYLOAD_SIZE

// Skips the name at off without following pointers. The offset after it, 0 if it runs past the message.
static inline size_t dns_skip(const uint8_t *msg, size_t len, size_t off) {
    while (off < len) {
        uint8_t l = msg[off];
        if (l == 0)
            return off + 1;
        if ((l & 0xC0) == 0xC0)
            return (off + 2 <= len ? off + 2 : 0);
        if (l & 0xC0)
            return 0;
        off += 1 + (size_t) l;
    }
    return 0;
}

// Writes over msg (len bytes, cap available) the blocked answer to its question, which ends at qend. Returns its
// length, 0 if there is no room or the question name is compressed (which no valid message has).
static inline size_t dns_block(uint8_t *msg, size_t len, size_t cap, size_t qend) {
    size_t q = 12;
    while (q < len && msg[q] != 0 && !(msg[q] & 0xC0))
        q += 1 + (size_t) msg[q];
    if (q + 5 != qend)
        return 0;
    // The OPT record, if the answer has one: the app's query had one, and its DO bit is echoed (RFC 6891 7, RFC 3225 3)
    int an = (msg[6] << 8) | msg[7], ns = (msg[8] << 8) | msg[9], ar = (msg[10] << 8) | msg[11];
    int opt = 0;
    uint8_t dnssec = 0;
    size_t off = qend;
    for (int i = 0; i < an + ns + ar; i++) {
        off = dns_skip(msg, len, off);
        if (off == 0 || off + 10 > len)
            break;
        uint16_t type = (uint16_t) ((msg[off] << 8) | msg[off + 1]);
        uint16_t rdlen = (uint16_t) ((msg[off + 8] << 8) | msg[off + 9]);
        if (i >= an + ns && type == 41) {
            opt = 1;
            dnssec = msg[off + 6] & 0x80;
        }
        off += 10 + (size_t) rdlen;
    }
    size_t total = qend + 36 + (opt ? 11 : 0);
    if (total > cap)
        return 0;
    // The id stays, the question stays where it is
    msg[2] = (uint8_t) (0x80 | (msg[2] & 0x79)); // QR, opcode, RD
    msg[3] = (uint8_t) (0x80 | (msg[3] & 0x10)); // RA, CD, NOERROR
    msg[4] = 0;
    msg[5] = 1;
    msg[6] = msg[7] = 0;
    msg[8] = 0;
    msg[9] = 1;
    msg[10] = 0;
    msg[11] = (uint8_t) opt;
    uint8_t *p = msg + qend;
    // The SOA of the queried name itself (pointer to it at 12): mname and rname too, the numbers 0, minimum DNS_SOA_TTL
    static const uint8_t soa[36] = {0xC0, 12, 0, 6, 0, 1, 0, 0, 0, DNS_SOA_TTL, 0, 24,
                                    0xC0, 12, 0xC0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, DNS_SOA_TTL};
    memcpy(p, soa, sizeof(soa));
    p += sizeof(soa);
    if (opt) {
        // Athena's own OPT: version 0, its payload size, the DO bit
        p[0] = 0;
        p[1] = 0;
        p[2] = 41;
        p[3] = (uint8_t) (DNS_EDNS_SIZE >> 8);
        p[4] = (uint8_t) DNS_EDNS_SIZE;
        p[5] = p[6] = 0;
        p[7] = dnssec;
        p[8] = p[9] = p[10] = 0;
    }
    return total;
}

#endif // ATHENA_DNS_ANSWER_H
