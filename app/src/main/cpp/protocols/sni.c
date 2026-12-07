/*
    This file is part of NetGuard.

    NetGuard is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    NetGuard is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with NetGuard.  If not, see <http://www.gnu.org/licenses/>.

    Copyright 2015-2024 by Marcel Bokhorst (M66B)
*/

// TLS server names: the host name in an app's ClientHello (RFC 8446 4.1.2, RFC 6066 3), which the DNS blocklists
// check as they check a DNS query, for apps that skip the VPN's DNS (their own DoH, Private DNS, cached or built-in
// addresses). The kernel TCP engine reads the ClientHello from the accepted socket, where the kernel has put its
// segments together already (tcp_nat.c).

#include "../athena.h"

static size_t be16(const uint8_t *p) {
    return ((size_t) p[0] << 8) | p[1];
}

// The host name of a ClientHello body (from legacy_version on, len bytes), SNI_NONE without a valid one
static int hello_server_name(const uint8_t *b, size_t len, char *name, size_t size) {
    size_t p = 2 + 32; // legacy_version, random
    if (p + 1 > len || b[p] > 32)
        return SNI_NONE;
    p += 1 + b[p]; // legacy_session_id
    if (p + 2 > len)
        return SNI_NONE;
    size_t suites = be16(b + p);
    if (suites < 2 || (suites & 1) || p + 2 + suites > len)
        return SNI_NONE;
    p += 2 + suites;
    if (p + 1 > len || b[p] < 1 || p + 1 + b[p] > len)
        return SNI_NONE;
    p += 1 + b[p]; // legacy_compression_methods
    if (p + 2 > len)
        return SNI_NONE; // no extensions
    size_t end = p + 2 + be16(b + p);
    if (end > len)
        return SNI_NONE;
    p += 2;
    while (p + 4 <= end) {
        size_t type = be16(b + p);
        size_t elen = be16(b + p + 2);
        p += 4;
        if (elen > end - p)
            return SNI_NONE;
        if (type == 0) {
            // server_name: a ServerNameList, the first host_name counts (RFC 6066 3: at most one of a type)
            if (elen < 2 || be16(b + p) != elen - 2)
                return SNI_NONE;
            size_t q = p + 2, qend = p + elen;
            while (q + 3 <= qend) {
                size_t nlen = be16(b + q + 1);
                if (nlen > qend - q - 3)
                    return SNI_NONE;
                if (b[q] == 0) {
                    const uint8_t *n = b + q + 3;
                    if (nlen > 0 && n[nlen - 1] == '.')
                        nlen--;
                    if (nlen == 0 || nlen > 253 || nlen >= size)
                        return SNI_NONE;
                    for (size_t i = 0; i < nlen; i++) {
                        uint8_t c = n[i];
                        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
                              c == '-' || c == '.' || c == '_'))
                            return SNI_NONE;
                        name[i] = (char) tolower(c);
                    }
                    name[nlen] = 0;
                    return SNI_NAME;
                }
                q += 3 + nlen;
            }
            return SNI_NONE;
        }
        p += elen;
    }
    return SNI_NONE;
}

// The host name of the ClientHello at the start of an app's TCP data (len bytes so far), which may come in several TLS
// records (RFC 8446 5.1). SNI_MORE: so far a ClientHello, more is needed. SNI_NONE: not a ClientHello, one without a
// valid host name, or one larger than SNI_HELLO_MAX. SNI_NAME: name (size bytes) holds the host name, in lowercase.
int tls_server_name(const uint8_t *data, size_t len, char *name, size_t size) {
    uint8_t hs[SNI_HELLO_MAX];
    size_t have = 0, need = 0, off = 0;
    for (;;) {
        if (off >= len)
            return SNI_MORE;
        // TLSPlaintext: ContentType handshake (22), legacy_record_version 3.x, length at most 2^14
        if (data[off] != 22 || (len - off >= 2 && data[off + 1] != 3) || (len - off >= 3 && data[off + 2] > 4))
            return SNI_NONE;
        if (len - off < 5)
            return SNI_MORE;
        size_t rlen = be16(data + off + 3);
        if (rlen == 0 || rlen > 16384)
            return SNI_NONE;
        off += 5;
        size_t avail = (len - off < rlen ? len - off : rlen);
        size_t take = avail;
        if (need > 0 && take > need - have)
            take = need - have;
        if (take > SNI_HELLO_MAX - have)
            take = SNI_HELLO_MAX - have;
        memcpy(hs + have, data + off, take);
        have += take;
        // The first handshake message of a client is its ClientHello (type 1), with a 24-bit length
        if (have >= 1 && hs[0] != 1)
            return SNI_NONE;
        if (need == 0 && have >= 4) {
            need = 4 + (((size_t) hs[1] << 16) | ((size_t) hs[2] << 8) | hs[3]);
            if (need < 4 + 2 + 32 + 1 + 2 + 2 + 1 + 1 || need > SNI_HELLO_MAX)
                return SNI_NONE;
        }
        if (need > 0 && have >= need)
            return hello_server_name(hs + 4, need - 4, name, size);
        if (avail < rlen)
            return SNI_MORE;
        off += rlen;
    }
}
