#include "gnsp_crypto.h"
#include <string.h>

uint64_t gnsp_unpack_u64(const uint8_t *buf) {
    uint64_t value = 0;
    for (int i = 0; i < 8; i++) {
        value = (value << 8) | buf[i];
    }
    return value;
}

uint32_t gnsp_unpack_u32(const uint8_t *buf) {
    uint32_t value = 0;
    for (int i = 0; i < 4; i++) {
        value = (value << 8) | buf[i];
    }
    return value;
}

void gnsp_pack_u64(uint8_t *buf, uint64_t val) {
    for (int i = 7; i >= 0; i--) {
        buf[i] = (uint8_t)(val & 0xFF);
        val >>= 8;
    }
}

void gnsp_pack_u32(uint8_t *buf, uint32_t val) {
    for (int i = 3; i >= 0; i--) {
        buf[i] = (uint8_t)(val & 0xFF);
        val >>= 8;
    }
}

#define ROTL(x, b) (uint64_t)(((x) << (b)) | ((x) >> (64 - (b))))
#define SIPROUND do { \
    v0 += v1; v1 = ROTL(v1, 13); v1 ^= v0; v0 = ROTL(v0, 32); \
    v2 += v3; v3 = ROTL(v3, 16); v3 ^= v2; \
    v0 += v3; v3 = ROTL(v3, 21); v3 ^= v0; \
    v2 += v1; v1 = ROTL(v1, 17); v1 ^= v2; v2 = ROTL(v2, 32); \
} while (0)

uint64_t gnsp_siphash24(const uint8_t *in, size_t inlen) {
    uint64_t k0 = 0x0706050403020100ULL;
    uint64_t k1 = 0x0F0E0D0C0B0A0908ULL;

    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f6d6d65646162ULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;

    const uint8_t *end = in + (inlen & ~7ULL);
    uint64_t m;

    for (const uint8_t *p = in; p < end; p += 8) {
        m = ((uint64_t)p[0]) | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) |
            ((uint64_t)p[3] << 24) | ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
            ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
        v3 ^= m;
        SIPROUND; SIPROUND;
        v0 ^= m;
    }

    uint64_t b = ((uint64_t)inlen) << 56;
    switch (inlen & 7) {
        case 7: b |= ((uint64_t)in[6]) << 48; /* fallthrough */
        case 6: b |= ((uint64_t)in[5]) << 40; /* fallthrough */
        case 5: b |= ((uint64_t)in[4]) << 32; /* fallthrough */
        case 4: b |= ((uint64_t)in[3]) << 24; /* fallthrough */
        case 3: b |= ((uint64_t)in[2]) << 16; /* fallthrough */
        case 2: b |= ((uint64_t)in[1]) << 8;  /* fallthrough */
        case 1: b |= ((uint64_t)in[0]);       /* fallthrough */
        case 0: break;
    }

    v3 ^= b;
    SIPROUND; SIPROUND;
    v0 ^= b;

    v2 ^= 0xff;
    SIPROUND; SIPROUND; SIPROUND; SIPROUND;

    return v0 ^ v1 ^ v2 ^ v3;
}

uint32_t gnsp_hash_seeded(uint64_t input, uint8_t seed) {
    uint8_t buf[9];
    gnsp_pack_u64(buf, input);
    buf[8] = seed;
    uint64_t full_hash = gnsp_siphash24(buf, 9);
    return (uint32_t)(full_hash ^ (full_hash >> 32));
}

uint64_t gnsp_compute_msg_id(const char *group_name, const uint8_t *payload, size_t payload_len) {
    uint8_t buf[256];
    size_t glen = strlen(group_name);
    if (glen > 16) glen = 16;
    if (payload_len > 240) payload_len = 240;

    memcpy(buf, group_name, glen);
    memcpy(buf + glen, payload, payload_len);
    return gnsp_siphash24(buf, glen + payload_len);
}
