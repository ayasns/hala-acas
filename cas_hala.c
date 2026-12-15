/*
 * cas_hala.c — HALA ACAS (CAID 0x3A1A) ECM decoder, offline_local_ku class.
 *
 * Firmware-verified construction recovered from the NEW (2026-11-25) HALA
 * firmware and validated end-to-end against the live capture. The ECM payload
 * is ChaCha20-Poly1305 AEAD under a per-(kid,counter) key derived from the
 * provisioned key material via ecm_ak (HMAC-SHA256 chain over the device sec8
 * and a fixed domain slot). The decrypted 42-byte block is strictly validated
 * (type marker, even/odd linkage, CW framing 00 XX XX XX 00 XX XX XX, zero
 * padding) before the control words are accepted.
 *
 * All crypto is bundled here (SHA-256 / HMAC-SHA256 / HKDF-pair / ChaCha20-
 * Poly1305) so the class is fully offline and libc-only, matching the other
 * per-CAS modules. Wrong or missing keys are safe: they fail the AEAD tag or
 * the structural checks and never yield a CW.
 */

#include <string.h>

#include "../cas_common.h"
#include "cas_hala.h"
#include "hala_internal.h"

struct hala_device g_hala;

/* Fixed per-slot ECM domain constants (firmware integrity-schedule derived). */
static const uint8_t HALA_V3_DOM[2][32] = {
    { 0x01,0x9f,0x06,0x58,0x51,0xbb,0x25,0xa5,0xe7,0x7f,0x4e,0x2a,0xc4,0xfa,0xdc,0xb4,
      0x10,0xf2,0xef,0x5c,0xad,0x87,0x11,0x4a,0x6f,0xd1,0x7e,0xe4,0x5d,0xc6,0xf4,0xd4 },
    { 0xe3,0xb1,0x98,0x85,0xc5,0x64,0x54,0xef,0xfc,0xdb,0x15,0x01,0xfc,0xda,0x7c,0x5d,
      0x12,0x77,0xd1,0x05,0xf0,0x42,0x6f,0x1f,0x0c,0x10,0xc8,0x7d,0x92,0xa3,0x22,0x45 },
};

#define U8TO32LE(p) \
    ((uint32_t)(p)[0] | ((uint32_t)(p)[1] << 8) | \
     ((uint32_t)(p)[2] << 16) | ((uint32_t)(p)[3] << 24))
#define U32TO8LE(p, v) \
    do { (p)[0]=(uint8_t)(v); (p)[1]=(uint8_t)((v)>>8); \
         (p)[2]=(uint8_t)((v)>>16); (p)[3]=(uint8_t)((v)>>24); } while (0)

uint16_t hala_be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

/* ================= SHA-256 ================= */

struct hala_sha_ctx {
    uint32_t h[8];
    uint64_t len;
    uint8_t block[64];
    size_t used;
};

static const uint32_t sha_k[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static void sha256_block(struct hala_sha_ctx *ctx, const uint8_t *p)
{
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    int i;

    for (i = 0; i < 16; i++)
        w[i] = ((uint32_t)p[i*4] << 24) | ((uint32_t)p[i*4+1] << 16) |
               ((uint32_t)p[i*4+2] << 8) | p[i*4+3];
    for (i = 16; i < 64; i++) {
        uint32_t x = w[i-15], y = w[i-2];
        uint32_t s0 = ((x >> 7) | (x << 25)) ^ ((x >> 18) | (x << 14)) ^ (x >> 3);
        uint32_t s1 = ((y >> 17) | (y << 15)) ^ ((y >> 19) | (y << 13)) ^ (y >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    a=ctx->h[0]; b=ctx->h[1]; c=ctx->h[2]; d=ctx->h[3];
    e=ctx->h[4]; f=ctx->h[5]; g=ctx->h[6]; h=ctx->h[7];
    for (i = 0; i < 64; i++) {
        uint32_t s1 = ((e >> 6) | (e << 26)) ^ ((e >> 11) | (e << 21)) ^ ((e >> 25) | (e << 7));
        uint32_t t1 = h + s1 + ((e & f) ^ (~e & g)) + sha_k[i] + w[i];
        uint32_t s0 = ((a >> 2) | (a << 30)) ^ ((a >> 13) | (a << 19)) ^ ((a >> 22) | (a << 10));
        uint32_t t2 = s0 + ((a & b) ^ (a & c) ^ (b & c));
        h=g; g=f; f=e; e=d+t1; d=c; c=b; b=a; a=t1+t2;
    }
    ctx->h[0]+=a; ctx->h[1]+=b; ctx->h[2]+=c; ctx->h[3]+=d;
    ctx->h[4]+=e; ctx->h[5]+=f; ctx->h[6]+=g; ctx->h[7]+=h;
}

static void sha256_init(struct hala_sha_ctx *ctx)
{
    static const uint32_t initial[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    };
    memcpy(ctx->h, initial, sizeof initial);
    ctx->len = 0;
    ctx->used = 0;
}

static void sha256_update(struct hala_sha_ctx *ctx, const uint8_t *p, size_t len)
{
    ctx->len += len;
    while (len) {
        size_t take = 64 - ctx->used;
        if (take > len) take = len;
        memcpy(ctx->block + ctx->used, p, take);
        ctx->used += take;
        p += take;
        len -= take;
        if (ctx->used == 64) {
            sha256_block(ctx, ctx->block);
            ctx->used = 0;
        }
    }
}

static void sha256_final(struct hala_sha_ctx *ctx, uint8_t out[32])
{
    uint64_t bits = ctx->len * 8;
    uint8_t pad = 0x80, zero = 0, length[8];
    int i;

    sha256_update(ctx, &pad, 1);
    while (ctx->used != 56) sha256_update(ctx, &zero, 1);
    for (i = 0; i < 8; i++) length[i] = (uint8_t)(bits >> (56 - i*8));
    ctx->len = 0;
    sha256_update(ctx, length, 8);
    for (i = 0; i < 8; i++) {
        out[i*4] = (uint8_t)(ctx->h[i] >> 24);
        out[i*4+1] = (uint8_t)(ctx->h[i] >> 16);
        out[i*4+2] = (uint8_t)(ctx->h[i] >> 8);
        out[i*4+3] = (uint8_t)ctx->h[i];
    }
}

void hala_sha256(const uint8_t *msg, size_t len, uint8_t out[32])
{
    struct hala_sha_ctx ctx;
    sha256_init(&ctx);
    sha256_update(&ctx, msg, len);
    sha256_final(&ctx, out);
}

void hala_hmac_sha256(const uint8_t *key, size_t key_len,
                      const uint8_t *msg, size_t len, uint8_t out[32])
{
    uint8_t key_hash[32], inner[32], ipad[64], opad[64];
    struct hala_sha_ctx ctx;
    size_t i;

    if (key_len > 64) {
        hala_sha256(key, key_len, key_hash);
        key = key_hash;
        key_len = 32;
    }
    memset(ipad, 0x36, sizeof ipad);
    memset(opad, 0x5c, sizeof opad);
    for (i = 0; i < key_len; i++) {
        ipad[i] ^= key[i];
        opad[i] ^= key[i];
    }
    sha256_init(&ctx);
    sha256_update(&ctx, ipad, 64);
    sha256_update(&ctx, msg, len);
    sha256_final(&ctx, inner);
    sha256_init(&ctx);
    sha256_update(&ctx, opad, 64);
    sha256_update(&ctx, inner, 32);
    sha256_final(&ctx, out);
    memset(key_hash, 0, sizeof key_hash);
    memset(inner, 0, sizeof inner);
}

void hala_v3_kdf2(const uint8_t *ikm, size_t ikm_len,
                  const uint8_t *salt, size_t salt_len,
                  const char *label, uint8_t out0[32], uint8_t out1[32])
{
    uint8_t prk[32], buf[257];
    size_t ll = strlen(label);

    hala_hmac_sha256(salt, salt_len, ikm, ikm_len, prk);
    hala_hmac_sha256(prk, 32, (const uint8_t *)label, ll, out0);
    memcpy(buf, label, ll);
    buf[ll] = 0x01;
    hala_hmac_sha256(prk, 32, buf, ll + 1, out1);
    memset(prk, 0, sizeof prk);
    memset(buf, 0, sizeof buf);
}

/* ================= ChaCha20 ================= */

static uint32_t rotl32(uint32_t v, int n) { return (v << n) | (v >> (32 - n)); }

#define CHACHA_QR(a, b, c, d) \
    a += b; d ^= a; d = rotl32(d, 16); \
    c += d; b ^= c; b = rotl32(b, 12); \
    a += b; d ^= a; d = rotl32(d, 8); \
    c += d; b ^= c; b = rotl32(b, 7);

static void chacha20_state(uint32_t st[16], const uint8_t key[32],
                           const uint8_t nonce[12], uint32_t counter)
{
    int i;
    st[0] = 0x61707865; st[1] = 0x3320646e; st[2] = 0x79622d32; st[3] = 0x6b206574;
    for (i = 0; i < 8; i++) st[4 + i] = U8TO32LE(key + 4*i);
    st[12] = counter;
    st[13] = U8TO32LE(nonce + 0);
    st[14] = U8TO32LE(nonce + 4);
    st[15] = U8TO32LE(nonce + 8);
}

static void chacha20_block(const uint32_t st[16], uint8_t out[64])
{
    uint32_t w[16];
    int i;

    for (i = 0; i < 16; i++) w[i] = st[i];
    for (i = 0; i < 10; i++) {
        CHACHA_QR(w[0], w[4], w[8],  w[12]);
        CHACHA_QR(w[1], w[5], w[9],  w[13]);
        CHACHA_QR(w[2], w[6], w[10], w[14]);
        CHACHA_QR(w[3], w[7], w[11], w[15]);
        CHACHA_QR(w[0], w[5], w[10], w[15]);
        CHACHA_QR(w[1], w[6], w[11], w[12]);
        CHACHA_QR(w[2], w[7], w[8],  w[13]);
        CHACHA_QR(w[3], w[4], w[9],  w[14]);
    }
    for (i = 0; i < 16; i++) U32TO8LE(out + 4*i, w[i] + st[i]);
}

/* Raw ChaCha20 keystream XOR (RFC 8439): out = in XOR keystream, starting at
 * the given block counter. Used by the era-B two-stage ECM construction. */
static void chacha20_xor(const uint8_t key[32], const uint8_t nonce[12],
                         uint32_t counter, const uint8_t *in, uint8_t *out,
                         size_t len)
{
    uint32_t st[16];
    uint8_t block[64];
    size_t i;

    for (i = 0; i < len; i += 64) {
        size_t n = len - i, j;
        if (n > 64) n = 64;
        chacha20_state(st, key, nonce, counter++);
        chacha20_block(st, block);
        for (j = 0; j < n; j++) out[i + j] = in[i + j] ^ block[j];
    }
    memset(block, 0, sizeof block);
}

/* ================= Poly1305 (donna-32) ================= */

struct hala_poly_ctx {
    uint32_t r0, r1, r2, r3, r4;
    uint32_t s1, s2, s3, s4;
    uint32_t h0, h1, h2, h3, h4;
    uint32_t pad0, pad1, pad2, pad3;
    uint8_t buf[16];
    size_t buflen;
};

static void poly1305_init(struct hala_poly_ctx *c, const uint8_t key[32])
{
    c->r0 = U8TO32LE(key + 0) & 0x3ffffffu;
    c->r1 = (U8TO32LE(key + 3) >> 2) & 0x3ffff03u;
    c->r2 = (U8TO32LE(key + 6) >> 4) & 0x3ffc0ffu;
    c->r3 = (U8TO32LE(key + 9) >> 6) & 0x3f03fffu;
    c->r4 = (U8TO32LE(key + 12) >> 8) & 0x00fffffu;
    c->s1 = c->r1 * 5; c->s2 = c->r2 * 5; c->s3 = c->r3 * 5; c->s4 = c->r4 * 5;
    c->h0 = c->h1 = c->h2 = c->h3 = c->h4 = 0;
    c->pad0 = U8TO32LE(key + 16);
    c->pad1 = U8TO32LE(key + 20);
    c->pad2 = U8TO32LE(key + 24);
    c->pad3 = U8TO32LE(key + 28);
    c->buflen = 0;
}

static void poly1305_block(struct hala_poly_ctx *c, uint32_t hibit)
{
    uint64_t d0, d1, d2, d3, d4;
    uint32_t r0 = c->r0, r1 = c->r1, r2 = c->r2, r3 = c->r3, r4 = c->r4;
    uint32_t s1 = c->s1, s2 = c->s2, s3 = c->s3, s4 = c->s4;
    uint32_t h0 = c->h0, h1 = c->h1, h2 = c->h2, h3 = c->h3, h4 = c->h4;
    uint32_t cc;

    h0 += U8TO32LE(c->buf + 0) & 0x3ffffffu;
    h1 += (U8TO32LE(c->buf + 3) >> 2) & 0x3ffffffu;
    h2 += (U8TO32LE(c->buf + 6) >> 4) & 0x3ffffffu;
    h3 += (U8TO32LE(c->buf + 9) >> 6) & 0x3ffffffu;
    h4 += (U8TO32LE(c->buf + 12) >> 8) | hibit;

    d0 = (uint64_t)h0*r0 + (uint64_t)h1*s4 + (uint64_t)h2*s3 + (uint64_t)h3*s2 + (uint64_t)h4*s1;
    d1 = (uint64_t)h0*r1 + (uint64_t)h1*r0 + (uint64_t)h2*s4 + (uint64_t)h3*s3 + (uint64_t)h4*s2;
    d2 = (uint64_t)h0*r2 + (uint64_t)h1*r1 + (uint64_t)h2*r0 + (uint64_t)h3*s4 + (uint64_t)h4*s3;
    d3 = (uint64_t)h0*r3 + (uint64_t)h1*r2 + (uint64_t)h2*r1 + (uint64_t)h3*r0 + (uint64_t)h4*s4;
    d4 = (uint64_t)h0*r4 + (uint64_t)h1*r3 + (uint64_t)h2*r2 + (uint64_t)h3*r1 + (uint64_t)h4*r0;

    cc = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffffu;
    d1 += cc; cc = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffffu;
    d2 += cc; cc = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffffu;
    d3 += cc; cc = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffffu;
    d4 += cc; cc = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffffu;
    h0 += cc * 5; cc = h0 >> 26; h0 &= 0x3ffffffu;
    h1 += cc;

    c->h0 = h0; c->h1 = h1; c->h2 = h2; c->h3 = h3; c->h4 = h4;
}

static void poly1305_update(struct hala_poly_ctx *c, const uint8_t *m, size_t len)
{
    if (c->buflen) {
        size_t want = 16 - c->buflen;
        if (want > len) want = len;
        memcpy(c->buf + c->buflen, m, want);
        m += want;
        len -= want;
        c->buflen += want;
        if (c->buflen == 16) {
            poly1305_block(c, 1u << 24);
            c->buflen = 0;
        }
    }
    while (len >= 16) {
        memcpy(c->buf, m, 16);
        poly1305_block(c, 1u << 24);
        m += 16;
        len -= 16;
    }
    if (len) {
        memcpy(c->buf, m, len);
        c->buflen = len;
    }
}

static void poly1305_pad16(struct hala_poly_ctx *c, size_t len)
{
    static const uint8_t zeros[16] = {0};
    size_t rem = len & 15u;
    if (rem) poly1305_update(c, zeros, 16 - rem);
}

static void poly1305_final(struct hala_poly_ctx *c, uint8_t tag[16])
{
    uint32_t h0, h1, h2, h3, h4, cc;
    uint32_t g0, g1, g2, g3, g4, mask;
    uint64_t f;

    if (c->buflen) {
        size_t i = c->buflen;
        c->buf[i++] = 1;
        for (; i < 16; i++) c->buf[i] = 0;
        poly1305_block(c, 0);
    }

    h0 = c->h0; h1 = c->h1; h2 = c->h2; h3 = c->h3; h4 = c->h4;
    cc = h1 >> 26; h1 &= 0x3ffffffu; h2 += cc;
    cc = h2 >> 26; h2 &= 0x3ffffffu; h3 += cc;
    cc = h3 >> 26; h3 &= 0x3ffffffu; h4 += cc;
    cc = h4 >> 26; h4 &= 0x3ffffffu; h0 += cc * 5;
    cc = h0 >> 26; h0 &= 0x3ffffffu; h1 += cc;

    g0 = h0 + 5; cc = g0 >> 26; g0 &= 0x3ffffffu;
    g1 = h1 + cc; cc = g1 >> 26; g1 &= 0x3ffffffu;
    g2 = h2 + cc; cc = g2 >> 26; g2 &= 0x3ffffffu;
    g3 = h3 + cc; cc = g3 >> 26; g3 &= 0x3ffffffu;
    g4 = h4 + cc - (1u << 26);

    mask = (g4 >> 31) - 1;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1; h2 = (h2 & mask) | g2;
    h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;

    h0 = (h0 | (h1 << 26));
    h1 = ((h1 >> 6) | (h2 << 20));
    h2 = ((h2 >> 12) | (h3 << 14));
    h3 = ((h3 >> 18) | (h4 << 8));

    f = (uint64_t)h0 + c->pad0; h0 = (uint32_t)f;
    f = (uint64_t)h1 + c->pad1 + (f >> 32); h1 = (uint32_t)f;
    f = (uint64_t)h2 + c->pad2 + (f >> 32); h2 = (uint32_t)f;
    f = (uint64_t)h3 + c->pad3 + (f >> 32); h3 = (uint32_t)f;

    U32TO8LE(tag + 0, h0);
    U32TO8LE(tag + 4, h1);
    U32TO8LE(tag + 8, h2);
    U32TO8LE(tag + 12, h3);

    memset(c, 0, sizeof *c);
}

/* ================= ChaCha20-Poly1305 AEAD ================= */

int hala_aead_open(const uint8_t key[32], const uint8_t nonce[12],
                   const uint8_t *aad, size_t aad_len,
                   const uint8_t *ct, size_t ct_len, const uint8_t tag[16],
                   uint8_t *pt)
{
    uint32_t st[16];
    uint8_t block[64], poly_key[32], mac[16], lens[16];
    struct hala_poly_ctx pc;
    uint32_t diff = 0;
    size_t i;
    uint32_t counter;

    /* Poly1305 one-time key = first half of ChaCha20 block 0. */
    chacha20_state(st, key, nonce, 0);
    chacha20_block(st, block);
    memcpy(poly_key, block, 32);

    poly1305_init(&pc, poly_key);
    poly1305_update(&pc, aad, aad_len);
    poly1305_pad16(&pc, aad_len);
    poly1305_update(&pc, ct, ct_len);
    poly1305_pad16(&pc, ct_len);
    for (i = 0; i < 8; i++) lens[i] = (uint8_t)((uint64_t)aad_len >> (8 * i));
    for (i = 0; i < 8; i++) lens[8 + i] = (uint8_t)((uint64_t)ct_len >> (8 * i));
    poly1305_update(&pc, lens, 16);
    poly1305_final(&pc, mac);

    for (i = 0; i < 16; i++) diff |= (uint32_t)(mac[i] ^ tag[i]);
    memset(block, 0, sizeof block);
    memset(poly_key, 0, sizeof poly_key);
    memset(mac, 0, sizeof mac);
    if (diff) return -1;

    /* Decrypt with ChaCha20 starting at counter 1. */
    counter = 1;
    for (i = 0; i < ct_len; i += 64) {
        size_t n = ct_len - i, j;
        if (n > 64) n = 64;
        chacha20_state(st, key, nonce, counter++);
        chacha20_block(st, block);
        for (j = 0; j < n; j++) pt[i + j] = ct[i + j] ^ block[j];
    }
    memset(block, 0, sizeof block);
    return 0;
}

/* ================= ecm_ak ================= */

void hala_ecm_ak(const uint8_t sec8[8], const uint8_t key_material[32],
                 int slot, uint8_t kid, uint16_t counter, uint8_t ak[32])
{
    uint8_t unused[32], x[32], s[32], msg[64], info[15];

    if (slot < 0 || slot > 1) slot = 0;
    hala_v3_kdf2(HALA_V3_DOM[slot], 32, sec8, 8, "hala/v3/integ/dom", unused, x);
    memcpy(msg, key_material, 32);
    memcpy(msg + 32, x, 32);
    hala_hmac_sha256(sec8, 8, msg, 64, s);
    memcpy(info, "hala/v3/ecm", 11);
    info[11] = kid;
    info[12] = (uint8_t)(counter >> 8);
    info[13] = (uint8_t)(counter & 0xFF);
    info[14] = 0x01;
    hala_hmac_sha256(s, 32, info, 15, ak);
    memset(unused, 0, sizeof unused);
    memset(x, 0, sizeof x);
    memset(s, 0, sizeof s);
    memset(msg, 0, sizeof msg);
}

/* ================= key pool ================= */

int hala_pool_add(const uint8_t sec8[8], uint8_t kid, uint16_t counter,
                  int slot, const uint8_t key_material[32])
{
    int i;

    for (i = 0; i < HALA_MAX_KEYS; i++) {
        struct hala_key *k = &g_hala.keys[i];
        if (k->used && k->kid == kid && k->counter == counter &&
            k->slot == slot && memcmp(k->sec8, sec8, 8) == 0 &&
            memcmp(k->key_material, key_material, 32) == 0)
            return 0;   /* already present */
    }
    for (i = 0; i < HALA_MAX_KEYS; i++) {
        struct hala_key *k = &g_hala.keys[i];
        if (!k->used) {
            k->used = 1;
            memcpy(k->sec8, sec8, 8);
            k->kid = kid;
            k->counter = counter;
            k->slot = slot;
            memcpy(k->key_material, key_material, 32);
            return 0;
        }
    }
    return -1;   /* pool full */
}

/* ================= public state ================= */

void hala_reset(void)
{
    memset(&g_hala, 0, sizeof g_hala);
}

int hala_add_key(const uint8_t sec8[8], uint8_t kid, uint16_t counter,
                 int slot, const uint8_t key_material[32])
{
    if (!sec8 || !key_material) return -1;
    return hala_pool_add(sec8, kid, counter, slot, key_material);
}

int hala_key_count(void)
{
    int i, count = 0;
    for (i = 0; i < HALA_MAX_KEYS; i++)
        if (g_hala.keys[i].used) count++;
    return count;
}

int hala_add_erab_key(const uint8_t transport_a[32],
                      const uint8_t transport_b[32], const uint8_t cw_key[32])
{
    int i;
    struct hala_erab_set *s;

    if (!transport_a || !cw_key) return -1;
    /* dedupe on the CW key (the per-firmware rotating member) */
    for (i = 0; i < g_hala.erab_count; i++)
        if (memcmp(g_hala.erab[i].cw_key, cw_key, 32) == 0) return 0;
    if (g_hala.erab_count >= HALA_MAX_ERAB) return -1;
    s = &g_hala.erab[g_hala.erab_count++];
    memcpy(s->transport_a, transport_a, 32);
    if (transport_b) {
        memcpy(s->transport_b, transport_b, 32);
        s->have_b = 1;
    } else {
        memset(s->transport_b, 0, 32);
        s->have_b = 0;
    }
    memcpy(s->cw_key, cw_key, 32);
    return 0;
}

int hala_erab_configured(void)
{
    return g_hala.erab_count;
}

/* ================= ECM ================= */

/* Live-stream CW well-formedness (provider convention, verified over the live
 * capture): type marker 0x01, even/odd linkage, CW framing 00 XX XX XX 00 XX
 * XX XX, and zero padding. Enforced before any CW is accepted. */
static int cw_wellformed(const uint8_t pt[42])
{
    int i;

    if (pt[2] != 0 || pt[3] != 0) return 0;
    if (pt[10] != 0 || pt[14] != 0) return 0;   /* even CW framing */
    if (pt[26] != 0 || pt[30] != 0) return 0;   /* odd CW framing  */
    for (i = 18; i < 26; i++) if (pt[i] != 0) return 0;
    for (i = 34; i < 42; i++) if (pt[i] != 0) return 0;
    return 1;
}

/* era-B (SW117) ECM: two-stage raw ChaCha20, no AEAD and no per-ECM KDF.
 *   P = ChaCha20(transport, nonce=sec[3:15], ctr=0) XOR sec[15:78]   (63 bytes)
 *   S = ChaCha20(cw_key,    nonce=sec[3:15], ctr=1) XOR P[5:47]      (42 bytes)
 * S carries the same plaintext layout as era-A (S[0]=1, S[1]=table_id&1,
 * cw_even@[10:18], cw_odd@[26:34], CSA-framed, zero-padded). The transport and
 * CW-unwrap keys are device-provisioned constants derived once at provisioning,
 * so they do not appear on the per-ECM path. transport_b is the standby key
 * tried when transport_a yields no well-formed CWs (key rotation); NULL
 * disables it. Recovered from the live executed-ram trace, oracle-verified. */
int hala_ecm_eraB_decrypt(const uint8_t *sec, size_t len,
                          const uint8_t transport_a[32], const uint8_t transport_b[32],
                          const uint8_t cw_key[32],
                          uint8_t cw_even[8], uint8_t cw_odd[8])
{
    uint8_t P[63], S[42];
    const uint8_t *arms[2];
    int a, ok = 0;

    if (len != HALA_ECM_LEN) return -1;
    if (sec[0] != 0x80 && sec[0] != 0x81) return -1;
    if ((int)hala_declared_length(sec) != (int)len) return -1;

    arms[0] = transport_a;
    arms[1] = transport_b;
    for (a = 0; a < 2 && !ok; a++) {
        if (!arms[a]) continue;
        chacha20_xor(arms[a], sec + 3, 0, sec + 15, P, 63);
        chacha20_xor(cw_key, sec + 3, 1, P + 5, S, 42);
        ok = (S[0] == 0x01) && (S[1] == (sec[0] & 1)) && cw_wellformed(S);
    }
    if (ok) {
        memcpy(cw_even, S + 10, 8);
        memcpy(cw_odd, S + 26, 8);
    }
    memset(P, 0, sizeof P);
    memset(S, 0, sizeof S);
    return ok ? 0 : -1;
}

int hala_decode_ecm(uint16_t caid, const uint8_t *ecm, int ecmlen, uint8_t cw[16])
{
    uint8_t ak[32], pt[42];
    int ok;
    int i;

    if (caid != HALA_CAID) return CAS_NO_KEY;
    if (!ecm || !cw) return CAS_FAILED;
    memset(cw, 0, 16);

    if (ecmlen != HALA_ECM_LEN) goto fail;
    if (ecm[0] != 0x80 && ecm[0] != 0x81) goto fail;
    if ((int)hala_declared_length(ecm) != ecmlen) goto fail;
    /* SW117-era stream: ecm[3]/ecm[4] no longer carry the fixed 0x03 /
     * 0x01-0x02 markers on the wire, and the kid/counter are not in
     * plaintext either. Try every pooled key with its own (kid,counter) as
     * the KDF inputs; the AEAD tag is the only structural gate — the
     * construction stays fail-closed. */

    /* era-A: per-key AEAD ladder (requires the configured KDF slot). */
    if (g_hala.slot_set) {
        for (i = 0; i < HALA_MAX_KEYS; i++) {
            struct hala_key *key = &g_hala.keys[i];

            if (!key->used) continue;
            hala_ecm_ak(key->sec8, key->key_material, key->slot, key->kid,
                        key->counter, ak);
            if (hala_aead_open(ak, ecm + 8, ecm, 20, ecm + 20, 42, ecm + 62, pt) != 0) {
                memset(ak, 0, sizeof ak);
                continue;
            }
            memset(ak, 0, sizeof ak);
            ok = (pt[0] == 0x01) && (pt[1] == (ecm[0] & 1)) && cw_wellformed(pt);
            if (ok) {
                memcpy(cw, pt + 10, 8);
                memcpy(cw + 8, pt + 26, 8);
                g_hala.ecm_ok++;
            }
            memset(pt, 0, sizeof pt);
            if (!ok) goto fail;   /* AEAD tag verified but malformed plaintext */
            return CAS_DECODED;
        }
    }

    /* era-B (SW117/SW120) fallback: two-stage raw ChaCha20 with the provisioned
     * transport/CW-unwrap constants (no per-ECM AEAD). era-B ECMs carry no
     * Poly1305 tag, so they never open an era-A AEAD above; the plaintext
     * framing + CW well-formedness checks keep this fail-closed. The CW key
     * rotates per firmware, so each installed key set is tried in turn. */
    for (i = 0; i < g_hala.erab_count; i++) {
        struct hala_erab_set *s = &g_hala.erab[i];
        uint8_t ev[8], od[8];

        if (hala_ecm_eraB_decrypt(ecm, (size_t)ecmlen, s->transport_a,
                                  s->have_b ? s->transport_b : NULL,
                                  s->cw_key, ev, od) == 0) {
            memcpy(cw, ev, 8);
            memcpy(cw + 8, od, 8);
            g_hala.ecm_ok++;
            return CAS_DECODED;
        }
    }
    return CAS_NO_KEY;

fail:
    g_hala.ecm_rejected++;
    return CAS_FAILED;
}

const char *hala_rc_string(int rc)
{
    switch (rc) {
        case CAS_DECODED: return "ok";
        case CAS_FAILED:  return "format/auth";
        case CAS_NO_KEY:  return "no-key";
        default:          return "error";
    }
}
