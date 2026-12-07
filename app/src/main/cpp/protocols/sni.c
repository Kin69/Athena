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
// segments together already (tcp_nat.c). The addresses of the DNS answers the VPN passed tell which connections a
// lookup explains; the others are the suspicious ones.

#include "../athena.h"

static size_t be16(const uint8_t *p) {
    return ((size_t) p[0] << 8) | p[1];
}

// The host name of a ClientHello body (from legacy_version on, len bytes), SNI_NONE without a valid one. Also of
// the ClientHello of a QUIC client (quic.c).
int tls_hello_server_name(const uint8_t *b, size_t len, char *name, size_t size) {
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
            return tls_hello_server_name(hs + 4, need - 4, name, size);
        if (avail < rlen)
            return SNI_MORE;
        off += rlen;
    }
}

// A QUIC client's Initial packet (RFC 9000 17.2.2, RFC 9369 3.2) of version 1, 2 or a draft, which starts a connection.
// Its datagram is at least 1200 bytes (RFC 9000 14.1), so STUN, DTLS and WireGuard on the same port are not one.
int quic_initial(const uint8_t *data, size_t len) {
    if (len < 1200 || !(data[0] & 0x80))
        return 0;
    uint32_t version = ((uint32_t) data[1] << 24) | ((uint32_t) data[2] << 16) | ((uint32_t) data[3] << 8) | data[4];
    int type = (data[0] >> 4) & 3;
    if (version == 0x6b3343cf)
        return type == 1;
    return (version == 1 || (version & 0xffffff00) == 0xff000000) && type == 0;
}

// Skips the DNS name at *off; copies its labels, dotted and in lowercase, into name (size bytes, cut short) when name is
// not NULL. A compression pointer ends the copy. -1 if it runs past the message.
static int sni_dns_name(const uint8_t *msg, size_t len, size_t *off, char *name, size_t size) {
    size_t at = 0;
    for (int labels = 0; labels < 128; labels++) {
        if (*off >= len)
            return -1;
        uint8_t l = msg[*off];
        if (l == 0 || (l & 0xC0) == 0xC0) {
            if (l != 0 && *off + 2 > len)
                return -1;
            *off += (l == 0 ? 1 : 2);
            if (name != NULL && size > 0)
                name[at] = 0;
            return 0;
        }
        if (l > 63 || *off + 1 + l > len)
            return -1;
        if (name != NULL) {
            if (at > 0 && at + 1 < size)
                name[at++] = '.';
            for (size_t i = 1; i <= l && at + 1 < size; i++)
                name[at++] = (char) tolower(msg[*off + i]);
        }
        *off += 1 + l;
    }
    return -1;
}

static uint32_t sni_hash(int version, const void *addr) {
    const uint8_t *a = (const uint8_t *) addr;
    uint32_t h = 2166136261u;
    for (int i = 0; i < (version == 4 ? 4 : 16); i++)
        h = (h ^ a[i]) * 16777619u;
    return h;
}

static void sni_remember(struct context *ctx, int version, const uint8_t *addr, uint32_t ttl, const char *name) {
    if (ctx->names == NULL)
        ctx->names = ng_calloc(1, sizeof(struct sni_names), "server names");
    if (ctx->names == NULL)
        return;
    time_t now = time(NULL);
    size_t alen = (version == 4 ? 4 : 16);
    uint32_t h = sni_hash(version, addr);
    // The address's own slot, else a free or expired one, else the one that expires first
    struct sni_name *use = NULL, *spare = NULL, *first = NULL;
    for (int i = 0; i < SNI_NAMES_PROBE && use == NULL; i++) {
        struct sni_name *s = &ctx->names->slot[(h + i) % SNI_NAMES];
        if (s->version == version && memcmp(s->addr, addr, alen) == 0)
            use = s;
        else if (s->version == 0 || s->expires < now) {
            if (spare == NULL)
                spare = s;
        } else if (first == NULL || s->expires < first->expires)
            first = s;
    }
    if (use == NULL)
        use = (spare != NULL ? spare : first);
    if (ttl < SNI_TTL_MIN)
        ttl = SNI_TTL_MIN;
    if (ttl > SNI_TTL_MAX)
        ttl = SNI_TTL_MAX;
    time_t expires = now + (time_t) ttl;
    if (use->version == version && memcmp(use->addr, addr, alen) == 0 && use->expires > expires)
        expires = use->expires;
    memset(use, 0, sizeof(*use));
    use->version = (uint8_t) version;
    memcpy(use->addr, addr, alen);
    use->expires = expires;
    strncpy(use->name, name, SNI_NAME_LEN - 1);
    // An address of a blocked name that an allowed name has too is not blocked (ipblock.c)
    ipb_allowed(ctx, version, addr);
}

// Event thread only, under ctx->lock: an answer of the DNS server to an app, on its way to the app. Its A and AAAA
// records explain the app's connections to their addresses.
void sni_dns_answer(struct context *ctx, const uint8_t *msg, size_t len) {
    if (__atomic_load_n(&ctx->server_names, __ATOMIC_ACQUIRE) == 0)
        return;
    // A response (QR), NOERROR, one question
    if (len < 12 || !(msg[2] & 0x80) || (msg[3] & 0x0F) != 0 || be16(msg + 4) != 1)
        return;
    size_t an = be16(msg + 6);
    size_t off = 12;
    char name[SNI_NAME_LEN];
    if (sni_dns_name(msg, len, &off, name, sizeof(name)) || off + 4 > len)
        return;
    off += 4;
    for (size_t i = 0; i < an; i++) {
        if (sni_dns_name(msg, len, &off, NULL, 0) || off + 10 > len)
            return;
        size_t type = be16(msg + off);
        size_t class = be16(msg + off + 2);
        uint32_t ttl = ((uint32_t) msg[off + 4] << 24) | ((uint32_t) msg[off + 5] << 16) | ((uint32_t) msg[off + 6] << 8) | msg[off + 7];
        size_t rdlen = be16(msg + off + 8);
        off += 10;
        if (off + rdlen > len)
            return;
        if (class == 1 && type == 1 && rdlen == 4)
            sni_remember(ctx, 4, msg + off, ttl, name);
        else if (class == 1 && type == 28 && rdlen == 16)
            sni_remember(ctx, 6, msg + off, ttl, name);
        off += rdlen;
    }
}

// Under ctx->lock: the name a recent DNS answer gave the address (network notation, 4 or 16 bytes) for, NULL if none
// did. Only the first SNI_NAME_LEN - 1 bytes of the name are kept.
const char *sni_explained(struct context *ctx, int version, const void *addr) {
    if (ctx->names == NULL)
        return NULL;
    time_t now = time(NULL);
    size_t alen = (version == 4 ? 4 : 16);
    uint32_t h = sni_hash(version, addr);
    for (int i = 0; i < SNI_NAMES_PROBE; i++) {
        struct sni_name *s = &ctx->names->slot[(h + i) % SNI_NAMES];
        if (s->version == version && s->expires >= now && memcmp(s->addr, addr, alen) == 0)
            return s->name;
    }
    return NULL;
}

void sni_names_free(struct context *ctx) {
    if (ctx->names != NULL) {
        ng_free(ctx->names, __FILE__, __LINE__);
        ctx->names = NULL;
    }
}
