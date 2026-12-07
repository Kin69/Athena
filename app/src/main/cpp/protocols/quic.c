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

// QUIC server names: the host name in the ClientHello of a QUIC client, which goes in CRYPTO frames of its Initial
// packets (RFC 9001 4.1.1). Initial packets are protected with keys that anyone can derive from the Destination
// Connection ID of the client's first Initial (RFC 9001 5.2, RFC 9369 3.3), so the UDP relay reads the name as the TCP
// engine reads a TLS one (sni.c), whatever address the app got from where. A ClientHello larger than one datagram
// (post-quantum key shares) comes in several Initials, its CRYPTO frames in any order (Chrome shuffles them): the
// relay puts them together per flow (app source port and server address). The AEAD tag is checked, so a datagram
// that is not a client Initial yields nothing. Only QUIC versions 1 and 2: others (drafts) give no name.

#include "../athena.h"

// ---- SHA-256 (FIPS 180-4), HMAC (RFC 2104), HKDF (RFC 5869) and HKDF-Expand-Label (RFC 8446 7.1)

static const uint32_t sha_k[64] = {
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

struct sha256 {
    uint32_t h[8];
    uint8_t block[64];
    size_t used;
    uint64_t total;
};

#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))

static void sha256_block(struct sha256 *s, const uint8_t *p) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++)
        w[i] = ((uint32_t) p[4 * i] << 24) | ((uint32_t) p[4 * i + 1] << 16) | ((uint32_t) p[4 * i + 2] << 8) | p[4 * i + 3];
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = s->h[0], b = s->h[1], c = s->h[2], d = s->h[3], e = s->h[4], f = s->h[5], g = s->h[6], h = s->h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t t1 = h + (ROR32(e, 6) ^ ROR32(e, 11) ^ ROR32(e, 25)) + ((e & f) ^ (~e & g)) + sha_k[i] + w[i];
        uint32_t t2 = (ROR32(a, 2) ^ ROR32(a, 13) ^ ROR32(a, 22)) + ((a & b) ^ (a & c) ^ (b & c));
        h = g;
        g = f;
        f = e;
        e = d + t1;
        d = c;
        c = b;
        b = a;
        a = t1 + t2;
    }
    s->h[0] += a;
    s->h[1] += b;
    s->h[2] += c;
    s->h[3] += d;
    s->h[4] += e;
    s->h[5] += f;
    s->h[6] += g;
    s->h[7] += h;
}

static void sha256_init(struct sha256 *s) {
    static const uint32_t h0[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
    memcpy(s->h, h0, sizeof(h0));
    s->used = 0;
    s->total = 0;
}

static void sha256_update(struct sha256 *s, const uint8_t *p, size_t len) {
    s->total += len;
    while (len > 0) {
        size_t n = 64 - s->used;
        if (n > len)
            n = len;
        memcpy(s->block + s->used, p, n);
        s->used += n;
        p += n;
        len -= n;
        if (s->used == 64) {
            sha256_block(s, s->block);
            s->used = 0;
        }
    }
}

static void sha256_final(struct sha256 *s, uint8_t out[32]) {
    uint64_t bits = s->total * 8;
    uint8_t pad = 0x80;
    sha256_update(s, &pad, 1);
    pad = 0;
    while (s->used != 56)
        sha256_update(s, &pad, 1);
    uint8_t len[8];
    for (int i = 0; i < 8; i++)
        len[i] = (uint8_t) (bits >> (56 - 8 * i));
    sha256_update(s, len, 8);
    for (int i = 0; i < 8; i++) {
        out[4 * i] = (uint8_t) (s->h[i] >> 24);
        out[4 * i + 1] = (uint8_t) (s->h[i] >> 16);
        out[4 * i + 2] = (uint8_t) (s->h[i] >> 8);
        out[4 * i + 3] = (uint8_t) s->h[i];
    }
}

// HMAC-SHA-256 of msg with a key of at most 64 bytes
static void hmac_sha256(const uint8_t *key, size_t klen, const uint8_t *msg, size_t mlen, uint8_t out[32]) {
    uint8_t pad[64], inner[32];
    struct sha256 s;
    memset(pad, 0x36, sizeof(pad));
    for (size_t i = 0; i < klen; i++)
        pad[i] ^= key[i];
    sha256_init(&s);
    sha256_update(&s, pad, 64);
    sha256_update(&s, msg, mlen);
    sha256_final(&s, inner);
    for (int i = 0; i < 64; i++)
        pad[i] ^= 0x36 ^ 0x5c;
    sha256_init(&s);
    sha256_update(&s, pad, 64);
    sha256_update(&s, inner, 32);
    sha256_final(&s, out);
}

// HKDF-Expand-Label(secret, label, "", len) of TLS 1.3 for len <= 32: one HMAC block
static void hkdf_label(const uint8_t secret[32], const char *label, uint8_t *out, size_t len) {
    uint8_t info[2 + 1 + 6 + 32 + 1 + 1], t[32];
    size_t llen = strlen(label), n = 0;
    info[n++] = (uint8_t) (len >> 8);
    info[n++] = (uint8_t) len;
    info[n++] = (uint8_t) (6 + llen);
    memcpy(info + n, "tls13 ", 6);
    n += 6;
    memcpy(info + n, label, llen);
    n += llen;
    info[n++] = 0; // no context
    info[n++] = 1; // the counter of T(1)
    hmac_sha256(secret, 32, info, n, t);
    memcpy(out, t, len);
}

// ---- AES-128 (FIPS 197), encryption only: the header protection mask, CTR and the GCM hash key all encrypt

static uint8_t aes_sbox[256];
static pthread_once_t aes_once = PTHREAD_ONCE_INIT;

// The S-box from its definition: the multiplicative inverse in GF(2^8), then the affine transformation
static void aes_init(void) {
    uint8_t p = 1, q = 1;
    do {
        p = (uint8_t) (p ^ (p << 1) ^ ((p & 0x80) ? 0x1B : 0)); // p * 3
        q ^= (uint8_t) (q << 1); // q / 3
        q ^= (uint8_t) (q << 2);
        q ^= (uint8_t) (q << 4);
        if (q & 0x80)
            q ^= 0x09;
        uint8_t x = (uint8_t) (q ^ ((q << 1) | (q >> 7)) ^ ((q << 2) | (q >> 6)) ^ ((q << 3) | (q >> 5)) ^ ((q << 4) | (q >> 4)));
        aes_sbox[p] = x ^ 0x63;
    } while (p != 1);
    aes_sbox[0] = 0x63;
}

struct aes128 {
    uint8_t rk[176];
};

static void aes128_key(struct aes128 *a, const uint8_t key[16]) {
    pthread_once(&aes_once, aes_init);
    memcpy(a->rk, key, 16);
    uint8_t rcon = 1;
    for (int i = 16; i < 176; i += 4) {
        uint8_t t[4] = {a->rk[i - 4], a->rk[i - 3], a->rk[i - 2], a->rk[i - 1]};
        if (i % 16 == 0) {
            uint8_t u = t[0];
            t[0] = aes_sbox[t[1]] ^ rcon;
            t[1] = aes_sbox[t[2]];
            t[2] = aes_sbox[t[3]];
            t[3] = aes_sbox[u];
            rcon = (uint8_t) ((rcon << 1) ^ ((rcon & 0x80) ? 0x1B : 0));
        }
        for (int j = 0; j < 4; j++)
            a->rk[i + j] = a->rk[i - 16 + j] ^ t[j];
    }
}

static uint8_t xtime(uint8_t x) {
    return (uint8_t) ((x << 1) ^ ((x & 0x80) ? 0x1B : 0));
}

static void aes128_encrypt(const struct aes128 *a, const uint8_t in[16], uint8_t out[16]) {
    uint8_t s[16], t[16];
    for (int i = 0; i < 16; i++)
        s[i] = in[i] ^ a->rk[i];
    for (int r = 1; r <= 10; r++) {
        // SubBytes and ShiftRows (the state is column-major: byte i is row i % 4 of column i / 4)
        for (int c = 0; c < 4; c++)
            for (int row = 0; row < 4; row++)
                t[4 * c + row] = aes_sbox[s[4 * ((c + row) % 4) + row]];
        if (r < 10)
            for (int c = 0; c < 4; c++) { // MixColumns
                uint8_t *col = t + 4 * c;
                uint8_t all = col[0] ^ col[1] ^ col[2] ^ col[3], c0 = col[0];
                col[0] ^= all ^ xtime(col[0] ^ col[1]);
                col[1] ^= all ^ xtime(col[1] ^ col[2]);
                col[2] ^= all ^ xtime(col[2] ^ col[3]);
                col[3] ^= all ^ xtime(col[3] ^ c0);
            }
        for (int i = 0; i < 16; i++)
            s[i] = t[i] ^ a->rk[16 * r + i];
    }
    memcpy(out, s, 16);
}

// ---- GHASH (NIST SP 800-38D 6.4), bit by bit: an Initial is about 75 blocks

static void gf128_mul(uint8_t x[16], const uint8_t h[16]) {
    uint8_t z[16] = {0}, v[16];
    memcpy(v, h, 16);
    for (int i = 0; i < 128; i++) {
        if (x[i / 8] & (0x80 >> (i % 8)))
            for (int j = 0; j < 16; j++)
                z[j] ^= v[j];
        int lsb = v[15] & 1;
        for (int j = 15; j > 0; j--)
            v[j] = (uint8_t) ((v[j] >> 1) | (v[j - 1] << 7));
        v[0] >>= 1;
        if (lsb)
            v[0] ^= 0xE1;
    }
    memcpy(x, z, 16);
}

static void ghash(uint8_t y[16], const uint8_t h[16], const uint8_t *p, size_t len) {
    while (len > 0) {
        size_t n = (len < 16 ? len : 16);
        for (size_t i = 0; i < n; i++)
            y[i] ^= p[i];
        gf128_mul(y, h);
        p += n;
        len -= n;
    }
}

// ---- Initial packets

struct quic_keys {
    struct aes128 key;
    uint8_t iv[12];
    struct aes128 hp;
};

// The client's Initial keys for the Destination Connection ID dcid of its first Initial
static void quic_initial_keys(uint32_t version, const uint8_t *dcid, size_t dlen, struct quic_keys *k) {
    static const uint8_t salt1[20] = {0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
                                      0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a}; // RFC 9001 5.2
    static const uint8_t salt2[20] = {0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93,
                                      0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb, 0xf9, 0xbd, 0x2e, 0xd9}; // RFC 9369 3.3.1
    int v2 = (version == QUIC_V2);
    uint8_t initial[32], client[32], key[16], hp[16];
    hmac_sha256(v2 ? salt2 : salt1, 20, dcid, dlen, initial); // HKDF-Extract
    hkdf_label(initial, "client in", client, 32);
    hkdf_label(client, v2 ? "quicv2 key" : "quic key", key, 16);
    hkdf_label(client, v2 ? "quicv2 iv" : "quic iv", k->iv, 12);
    hkdf_label(client, v2 ? "quicv2 hp" : "quic hp", hp, 16);
    aes128_key(&k->key, key);
    aes128_key(&k->hp, hp);
}

static int quic_varint(const uint8_t *p, size_t len, size_t *off, uint64_t *v) {
    if (*off >= len)
        return -1;
    size_t n = (size_t) 1 << (p[*off] >> 6);
    if (*off + n > len)
        return -1;
    uint64_t x = p[*off] & 0x3F;
    for (size_t i = 1; i < n; i++)
        x = (x << 8) | p[*off + i];
    *off += n;
    *v = x;
    return 0;
}

// The long header of the client Initial at the start of a datagram (RFC 9000 17.2.2)
struct quic_initial_hdr {
    uint32_t version;
    const uint8_t *dcid;
    size_t dlen;
    size_t pn_off; // of the protected packet number
    size_t end; // of the packet: a datagram may carry more packets after it (RFC 9000 12.2)
};

static int quic_parse_initial(const uint8_t *d, size_t len, struct quic_initial_hdr *h) {
    if (!quic_initial(d, len))
        return -1;
    h->version = ((uint32_t) d[1] << 24) | ((uint32_t) d[2] << 16) | ((uint32_t) d[3] << 8) | d[4];
    if (h->version != QUIC_V1 && h->version != QUIC_V2)
        return -1;
    size_t off = 5;
    h->dlen = d[off++];
    if (h->dlen > 20 || off + h->dlen + 1 > len)
        return -1;
    h->dcid = d + off;
    off += h->dlen;
    size_t slen = d[off++];
    if (slen > 20 || off + slen > len)
        return -1;
    off += slen;
    uint64_t token, plen;
    if (quic_varint(d, len, &off, &token) || token > len - off)
        return -1;
    off += (size_t) token;
    if (quic_varint(d, len, &off, &plen) || plen > len - off || plen < 4 + 16)
        return -1;
    h->pn_off = off;
    h->end = off + (size_t) plen;
    return 0;
}

// Removes the protection of the Initial (RFC 9001 5.3, 5.4) into out (its payload, at most cap bytes of it decrypted,
// *plen the size): 0 if its tag is right for these keys
static int quic_open(const uint8_t *d, const struct quic_initial_hdr *h, const struct quic_keys *k, uint8_t *out, size_t cap, size_t *plen) {
    uint8_t mask[16];
    aes128_encrypt(&k->hp, d + h->pn_off + 4, mask);
    uint8_t first = d[0] ^ (mask[0] & 0x0F);
    size_t pnlen = (first & 3) + 1;
    if (h->pn_off + pnlen + 16 > h->end)
        return -1;
    // The unprotected header is the associated data, put together in out (a token can make it long)
    uint8_t *aad = out;
    size_t alen = h->pn_off + pnlen;
    if (alen > cap)
        return -1;
    memcpy(aad, d, alen);
    aad[0] = first;
    uint8_t nonce[16];
    memcpy(nonce, k->iv, 12);
    for (size_t i = 0; i < pnlen; i++) {
        aad[h->pn_off + i] ^= mask[1 + i];
        nonce[12 - pnlen + i] ^= aad[h->pn_off + i];
    }
    const uint8_t *ct = d + alen;
    size_t clen = h->end - alen - 16;

    // The tag: GHASH of the header and the ciphertext, under H = E(0), masked with E(nonce || 1)
    uint8_t zero[16] = {0}, hkey[16], y[16] = {0}, lens[16], ek[16];
    aes128_encrypt(&k->key, zero, hkey);
    ghash(y, hkey, aad, alen);
    ghash(y, hkey, ct, clen);
    for (int i = 0; i < 8; i++) {
        lens[i] = (uint8_t) (((uint64_t) alen * 8) >> (56 - 8 * i));
        lens[8 + i] = (uint8_t) (((uint64_t) clen * 8) >> (56 - 8 * i));
    }
    ghash(y, hkey, lens, 16);
    nonce[12] = nonce[13] = nonce[14] = 0;
    nonce[15] = 1;
    aes128_encrypt(&k->key, nonce, ek);
    uint8_t diff = 0;
    for (int i = 0; i < 16; i++)
        diff |= (uint8_t) (y[i] ^ ek[i] ^ ct[clen + i]);
    if (diff != 0)
        return -1;

    // CTR from counter 2
    *plen = (clen < cap ? clen : cap);
    for (size_t off = 0; off < *plen; off += 16) {
        uint32_t ctr = (uint32_t) (2 + off / 16);
        nonce[12] = (uint8_t) (ctr >> 24);
        nonce[13] = (uint8_t) (ctr >> 16);
        nonce[14] = (uint8_t) (ctr >> 8);
        nonce[15] = (uint8_t) ctr;
        aes128_encrypt(&k->key, nonce, ek);
        for (size_t i = 0; i < 16 && off + i < *plen; i++)
            out[off + i] = ct[off + i] ^ ek[i];
    }
    return 0;
}

// ---- The ClientHello of a flow, put together from the CRYPTO frames of its Initials

static struct quic_hello *quic_find(struct nat_table *t, int version, const void *daddr, __be16 sport, int create) {
    time_t now = time(NULL);
    size_t alen = (version == 4 ? 4 : 16);
    struct quic_hello *free_slot = NULL, *oldest = NULL;
    for (int i = 0; i < QUIC_FLOWS; i++) {
        struct quic_hello *q = &t->quic[i];
        if (q->version != 0 && now - q->time > QUIC_FLOW_TIMEOUT) {
            ng_free(q->buf, __FILE__, __LINE__);
            memset(q, 0, sizeof(*q));
        }
        if (q->version == version && q->sport == sport && memcmp(q->daddr, daddr, alen) == 0) {
            q->time = now;
            return q;
        }
        if (q->version == 0) {
            if (free_slot == NULL)
                free_slot = q;
        } else if (oldest == NULL || q->time < oldest->time)
            oldest = q;
    }
    if (!create)
        return NULL;
    struct quic_hello *q = (free_slot != NULL ? free_slot : oldest);
    if (q->version != 0) {
        ng_free(q->buf, __FILE__, __LINE__);
        log_android(ANDROID_LOG_DEBUG, "UDP relay: QUIC ClientHello of :%u forgotten for a new one", ntohs(q->sport));
    }
    memset(q, 0, sizeof(*q));
    q->version = (uint8_t) version;
    memcpy(q->daddr, daddr, alen);
    q->sport = sport;
    q->time = now;
    return q;
}

// The CRYPTO frames of a decrypted Initial payload into q (RFC 9000 19.6); other frames of an Initial are skipped.
// -1 if a frame is malformed or does not belong in an Initial (RFC 9000 12.4)
static int quic_frames(struct quic_hello *q, const uint8_t *p, size_t len) {
    size_t off = 0;
    while (off < len) {
        uint64_t type, a, b, n;
        if (quic_varint(p, len, &off, &type))
            return -1;
        if (type == 0x00 || type == 0x01) // PADDING, PING
            continue;
        if (type == 0x02 || type == 0x03) { // ACK
            if (quic_varint(p, len, &off, &a) || quic_varint(p, len, &off, &a) || quic_varint(p, len, &off, &n) ||
                quic_varint(p, len, &off, &a))
                return -1;
            for (uint64_t i = 0; i < n; i++)
                if (quic_varint(p, len, &off, &a) || quic_varint(p, len, &off, &b))
                    return -1;
            if (type == 0x03 && (quic_varint(p, len, &off, &a) || quic_varint(p, len, &off, &a) || quic_varint(p, len, &off, &a)))
                return -1;
        } else if (type == 0x06) { // CRYPTO
            if (quic_varint(p, len, &off, &a) || quic_varint(p, len, &off, &n) || n > len - off)
                return -1;
            if (q->buf == NULL)
                q->buf = ng_calloc(1, QUIC_HELLO_MAX + QUIC_HELLO_MAX / 8, "quic hello");
            if (q->buf == NULL)
                return -1;
            uint8_t *got = q->buf + QUIC_HELLO_MAX;
            for (uint64_t i = 0; i < n && a + i < QUIC_HELLO_MAX; i++) {
                size_t at = (size_t) (a + i);
                q->buf[at] = p[off + i];
                got[at / 8] |= (uint8_t) (1 << (at % 8));
            }
            off += (size_t) n;
        } else if (type == 0x1C) // CONNECTION_CLOSE
            return 0;
        else
            return -1;
    }
    return 0;
}

// Whether the first n bytes of q's ClientHello are in
static int quic_have(const struct quic_hello *q, size_t n) {
    const uint8_t *got = q->buf + QUIC_HELLO_MAX;
    for (size_t i = 0; i < n; i++)
        if (!(got[i / 8] & (1 << (i % 8))))
            return 0;
    return 1;
}

// Event thread only: a client Initial datagram (quic_initial) of the app's flow from sport to daddr. SNI_NAME: the
// ClientHello is complete, name (size bytes) holds its host name, call quic_decided with the verdict. SNI_MORE: a part
// of a ClientHello whose rest comes in a later Initial. SNI_NONE: no name to be had from this flow (not a client Initial
// of version 1 or 2, a bad tag, no CRYPTO frames, a ClientHello without a name or larger than QUIC_HELLO_MAX).
// QUIC_ALLOWED, QUIC_BLOCKED: the flow's name was checked already.
int quic_server_name(struct nat_table *t, int version, const void *daddr, __be16 sport, const uint8_t *data, size_t len,
                     char *name, size_t size) {
    struct quic_hello *q = quic_find(t, version, daddr, sport, 0);
    if (q != NULL && q->verdict != 0)
        return q->verdict;
    struct quic_initial_hdr h;
    if (quic_parse_initial(data, len, &h))
        return (q != NULL ? SNI_MORE : SNI_NONE);
    uint8_t plain[QUIC_PLAIN_MAX];
    size_t plen;
    struct quic_keys k;
    // A client keeps the keys of its first Initial when its Destination Connection ID changes to the server's (RFC
    // 9001 5.2); after a Retry, or for a new connection from the same port, the Initial has keys of its own
    int opened = 0;
    if (q != NULL && q->dlen > 0) {
        quic_initial_keys(q->qversion, q->dcid, q->dlen, &k);
        opened = (q->qversion == h.version && quic_open(data, &h, &k, plain, sizeof(plain), &plen) == 0);
    }
    if (!opened) {
        quic_initial_keys(h.version, h.dcid, h.dlen, &k);
        if (quic_open(data, &h, &k, plain, sizeof(plain), &plen))
            return (q != NULL ? SNI_MORE : SNI_NONE);
        if (q == NULL)
            q = quic_find(t, version, daddr, sport, 1);
        else if (q->buf != NULL)
            memset(q->buf, 0, QUIC_HELLO_MAX + QUIC_HELLO_MAX / 8); // its ClientHello starts again
        q->qversion = h.version;
        q->dlen = (uint8_t) h.dlen;
        memcpy(q->dcid, h.dcid, h.dlen);
    }
    if (quic_frames(q, plain, plen) || q->buf == NULL)
        return (q->buf == NULL ? SNI_NONE : SNI_MORE);
    // A Handshake message of type ClientHello with a 24-bit length (RFC 8446 4)
    if (!quic_have(q, 4))
        return SNI_MORE;
    if (q->buf[0] != 1) {
        q->verdict = QUIC_UNREADABLE;
        return SNI_NONE;
    }
    size_t need = 4 + (((size_t) q->buf[1] << 16) | ((size_t) q->buf[2] << 8) | q->buf[3]);
    if (need > QUIC_HELLO_MAX) {
        q->verdict = QUIC_UNREADABLE;
        return SNI_NONE;
    }
    if (!quic_have(q, need))
        return SNI_MORE;
    int r = tls_hello_server_name(q->buf + 4, need - 4, name, size);
    ng_free(q->buf, __FILE__, __LINE__);
    q->buf = NULL;
    if (r != SNI_NAME) {
        q->verdict = QUIC_UNREADABLE;
        return SNI_NONE;
    }
    return SNI_NAME;
}

// Event thread only: the verdict on the name quic_server_name gave for the flow, for its later Initials
void quic_decided(struct nat_table *t, int version, const void *daddr, __be16 sport, int verdict) {
    struct quic_hello *q = quic_find(t, version, daddr, sport, 0);
    if (q != NULL)
        q->verdict = (uint8_t) verdict;
}

// Event thread only: the verdict kept for the flow from sport to daddr (quic_decided), 0 = none. Changes nothing, so the
// flow's later packets do not keep it from making room.
int quic_verdict(const struct nat_table *t, int version, const void *daddr, __be16 sport) {
    time_t now = time(NULL);
    size_t alen = (version == 4 ? 4 : 16);
    for (int i = 0; i < QUIC_FLOWS; i++) {
        const struct quic_hello *q = &t->quic[i];
        if (q->version == version && q->sport == sport && now - q->time <= QUIC_FLOW_TIMEOUT && memcmp(q->daddr, daddr, alen) == 0)
            return q->verdict;
    }
    return 0;
}

void quic_free(struct nat_table *t) {
    for (int i = 0; i < QUIC_FLOWS; i++) {
        if (t->quic[i].buf != NULL)
            ng_free(t->quic[i].buf, __FILE__, __LINE__);
        memset(&t->quic[i], 0, sizeof(t->quic[i]));
    }
}

#ifdef QUIC_SELFTEST
// For the harness: the primitives against their published test vectors
int quic_selftest(void) {
    uint8_t out[32];
    struct sha256 s;
    sha256_init(&s);
    sha256_update(&s, (const uint8_t *) "abc", 3);
    sha256_final(&s, out);
    static const uint8_t abc[4] = {0xba, 0x78, 0x16, 0xbf}; // FIPS 180-4 example
    if (memcmp(out, abc, 4))
        return 1;
    struct aes128 a;
    uint8_t key[16], pt[16], ct[16];
    for (int i = 0; i < 16; i++) {
        key[i] = (uint8_t) i;
        pt[i] = (uint8_t) (i * 0x11);
    }
    aes128_key(&a, key);
    aes128_encrypt(&a, pt, ct);
    static const uint8_t fips197[16] = {0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a};
    if (memcmp(ct, fips197, 16))
        return 2;
    // RFC 9001 A.1: client key, iv and hp for the Destination Connection ID 0x8394c8f03e515708
    static const uint8_t dcid[8] = {0x83, 0x94, 0xc8, 0xf0, 0x3e, 0x51, 0x57, 0x08};
    static const uint8_t iv[12] = {0xfa, 0x04, 0x4b, 0x2f, 0x42, 0xa3, 0xfd, 0x3b, 0x46, 0xfb, 0x25, 0x5c};
    struct quic_keys k;
    quic_initial_keys(QUIC_V1, dcid, 8, &k);
    if (memcmp(k.iv, iv, 12))
        return 3;
    // RFC 9001 A.2: the header protection mask of the sample d1b1c98dd7689fb8ec11d242b123dc9b is 437b9aec36
    static const uint8_t sample[16] = {0xd1, 0xb1, 0xc9, 0x8d, 0xd7, 0x68, 0x9f, 0xb8, 0xec, 0x11, 0xd2, 0x42, 0xb1, 0x23, 0xdc, 0x9b};
    static const uint8_t mask[5] = {0x43, 0x7b, 0x9a, 0xec, 0x36};
    aes128_encrypt(&k.hp, sample, ct);
    if (memcmp(ct, mask, 5))
        return 4;
    // RFC 9369 A.1: the QUIC v2 client iv for the same Destination Connection ID
    static const uint8_t iv2[12] = {0x91, 0xf7, 0x3e, 0x23, 0x51, 0xd8, 0xfa, 0x91, 0x66, 0x0e, 0x90, 0x9f};
    quic_initial_keys(QUIC_V2, dcid, 8, &k);
    if (memcmp(k.iv, iv2, 12))
        return 5;
    return 0;
}
#endif
