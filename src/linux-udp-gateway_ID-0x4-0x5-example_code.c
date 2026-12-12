#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>

#define GNSP_MAX_FRAME_SIZE 255
#define TRANSIT_RING_BUFFER_SIZE 300
#define BLOOM_BIT_SIZE 2032
#define BLOOM_BYTE_SIZE 254
#define TRIE_ARRAY_SIZE 224

/* --- Configuration Profiles (Section 6.5) --- */
typedef enum {
    PROFILE_CITY_WIDE_RADIO,
    PROFILE_ETHERNET_WIFI_UDP,
    PROFILE_DEEP_SPACE_NETWORK,
    PROFILE_UNDERWATER_ULTRASOUND
} GNSP_ProfileMode;

typedef struct {
    GNSP_ProfileMode mode;
    int response_limit_0x3;
    int range_request_limit_0x2;
    uint32_t t_suppress;  /* seconds */
    uint32_t t_backoff;   /* milliseconds */
} GNSP_Config;

static GNSP_Config current_config = {
    .mode = PROFILE_CITY_WIDE_RADIO,
    .response_limit_0x3 = 3,
    .range_request_limit_0x2 = 5,
    .t_suppress = 150,
    .t_backoff = 800
};

/* Global Static SipHash Key (Section 6.5) */
static const uint8_t DEFAULT_SIPHASH_KEY[16] = {0};

/* --- Platform Agnostic Endianness Utilities --- */
static inline uint64_t swap64(uint64_t val) {
    return ((val & 0x00000000000000FFULL) << 56) |
           ((val & 0x000000000000FF00ULL) << 40) |
           ((val & 0x0000000000FF0000ULL) << 24) |
           ((val & 0x00000000FF000000ULL) << 8)  |
           ((val & 0x000000FF00000000ULL) >> 8)  |
           ((val & 0x0000FF0000000000ULL) >> 24) |
           ((val & 0x00FF000000000000ULL) >> 40) |
           ((val & 0xFF00000000000000ULL) >> 56);
}

static inline uint32_t swap32(uint32_t val) {
    return ((val & 0x000000FF) << 24) |
           ((val & 0x0000FF00) << 8)  |
           ((val & 0x00FF0000) >> 8)  |
           ((val & 0xFF000000) >> 24);
}

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define htobe64(x) (x)
#define be64toh(x) (x)
#define htobe32(x) (x)
#define be32toh(x) (x)
#else
#define htobe64(x) swap64(x)
#define be64toh(x) swap64(x)
#define htobe32(x) swap32(x)
#define be32toh(x) swap32(x)
#endif

/* --- Cryptographic Engine: SipHash-2-4 --- */
#define ROTL(x, b) (uint64_t)(((x) << (b)) | ((x) >> (64 - (b))))

#define SIPROUND do { \
    v0 += v1; v1 = ROTL(v1, 13); v1 ^= v0; v0 = ROTL(v0, 32); \
    v2 += v3; v3 = ROTL(v3, 16); v3 ^= v2; \
    v0 += v3; v3 = ROTL(v3, 21); v3 ^= v0; \
    v2 += v1; v1 = ROTL(v1, 17); v1 ^= v2; \
    v2 = ROTL(v2, 32); \
} while (0)

uint64_t siphash24(const uint8_t *in, size_t inlen, const uint8_t *key) {
    uint64_t k0, k1;
    memcpy(&k0, key, 8);
    memcpy(&k1, key + 8, 8);

    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f6d616e646174ULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;

    const uint8_t *end = in + (inlen & ~7);
    const uint8_t *left = in + (inlen & ~7);
    size_t len_mod8 = inlen & 7;

    for (const uint8_t *p = in; p < end; p += 8) {
        uint64_t m;
        memcpy(&m, p, 8);
        v3 ^= m;
        SIPROUND; SIPROUND;
        v0 ^= m;
    }

    uint64_t b = ((uint64_t)inlen) << 56;
    switch (len_mod8) {
        case 7: b |= ((uint64_t)left[6]) << 48;
        case 6: b |= ((uint64_t)left[5]) << 40;
        case 5: b |= ((uint64_t)left[4]) << 32;
        case 4: b |= ((uint64_t)left[3]) << 24;
        case 3: b |= ((uint64_t)left[2]) << 16;
        case 2: b |= ((uint64_t)left[1]) << 8;
        case 1: b |= ((uint64_t)left[0]);
        case 0: break;
    }

    v3 ^= b;
    SIPROUND; SIPROUND;
    v0 ^= b;
    v2 ^= 0xff;
    SIPROUND; SIPROUND; SIPROUND; SIPROUND;

    return v0 ^ v1 ^ v2 ^ v3;
}

/* --- Storage Architecture & Memory Maps (Section 5) --- */
typedef struct {
    uint32_t write_ptr;
    uint64_t hashes[TRANSIT_RING_BUFFER_SIZE];
} TransitRingBuffer;

static TransitRingBuffer transit_ram_buffer;

/* Struct matching updated Topic Archive File Layout for 0x4 querying */
typedef struct {
    uint64_t msg_id;
    uint64_t timestamp;
    uint16_t payload_len;
} __attribute__((packed)) GroupFileRecord;

/* Helper to extract a variable bit window from MSB down to LSB of an ID */
static uint64_t extract_bits(uint64_t val, uint32_t start_bit, uint32_t num_bits) {
    if (num_bits == 0) return 0;
    uint32_t shift = 64 - start_bit - num_bits;
    uint64_t mask = (1ULL << num_bits) - 1;
    return (val >> shift) & mask;
}

/* Appends an entry into the transit ring buffer */
void transit_buffer_append(uint64_t hash) {
    transit_ram_buffer.hashes[transit_ram_buffer.write_ptr] = hash;
    transit_ram_buffer.write_ptr = (transit_ram_buffer.write_ptr + 1) % TRANSIT_RING_BUFFER_SIZE;
}

/* Persistence Engine: Append raw message payload to a structured group file */
bool save_message_to_group(const char *group_name, uint64_t msg_id, uint64_t timestamp, const uint8_t *payload, uint16_t len) {
    char filename[64];
    snprintf(filename, sizeof(filename), "group_%s.idx", group_name);
    FILE *f = fopen(filename, "ab");
    if (!f) return false;

    GroupFileRecord record = {
        .msg_id = htobe64(msg_id),
        .timestamp = htobe64(timestamp),
        .payload_len = htons(len)
    };

    fwrite(&record, sizeof(GroupFileRecord), 1, f);
    fwrite(payload, 1, len, f);
    fclose(f);
    return true;
}

/* Verifies if a message hash exists locally across a specific group index */
bool check_message_exists_in_group(const char *group_name, uint64_t target_id) {
    char filename[64];
    snprintf(filename, sizeof(filename), "group_%s.idx", group_name);
    FILE *f = fopen(filename, "rb");
    if (!f) return false;

    GroupFileRecord record;
    bool found = false;
    while (fread(&record, sizeof(GroupFileRecord), 1, f) == 1) {
        if (be64toh(record.msg_id) == target_id) {
            found = true;
            break;
        }
        fseek(f, ntohs(record.payload_len), SEEK_CUR);
    }
    fclose(f);
    return found;
}

/* --- Abstract Network Link Layer --- */
void GNSP_Link_Layer_Transmit(const uint8_t *frame, size_t length) {
    printf("[LINK TX] Broadcasting frame of %zu bytes: Type 0x%02X\n", length, frame[0] >> 4);
}

/* --- Hierarchical Merkle Trie Construction & Processing Engine --- */
void build_merkle_trie(const char *group_name, uint8_t depth_level, uint32_t target_bucket, uint8_t *trie_array_out) {
    memset(trie_array_out, 0, TRIE_ARRAY_SIZE);
    char filename[64];
    snprintf(filename, sizeof(filename), "group_%s.idx", group_name);

    uint8_t *layer_ptr = trie_array_out;

    /* Populate three sequential layers: Level+0 (8 nodes), Level+1 (16 nodes), Level+2 (32 nodes) */
    for (int layer = 0; layer < 3; layer++) {
        int num_bits = 3 + layer;
        int num_nodes = 1 << num_bits;

        for (int node_idx = 0; node_idx < num_nodes; node_idx++) {
            uint64_t bucket_accumulator = 0;
            FILE *f = fopen(filename, "rb");
            if (f) {
                GroupFileRecord record;
                while (fread(&record, sizeof(GroupFileRecord), 1, f) == 1) {
                    uint64_t mid = be64toh(record.msg_id);
                    bool inside_parent = true;

                    if (depth_level > 0) {
                        uint64_t msg_prefix = extract_bits(mid, 0, depth_level);
                        uint64_t bucket_prefix = ((uint64_t)target_bucket) >> (32 - depth_level);
                        if (msg_prefix != bucket_prefix) {
                            inside_parent = false;
                        }
                    }

                    if (inside_parent) {
                        uint64_t sub_node_bits = extract_bits(mid, depth_level, num_bits);
                        if (sub_node_bits == (uint64_t)node_idx) {
                            uint64_t sip_h = siphash24((uint8_t*)&record.msg_id, 8, DEFAULT_SIPHASH_KEY);
                            bucket_accumulator ^= sip_h;
                        }
                    }
                    fseek(f, ntohs(record.payload_len), SEEK_CUR);
                }
                fclose(f);
            }
            /* Truncate fingerprint to 32 bits and pack into array in Big-Endian order */
            uint32_t fingerprint = (uint32_t)(bucket_accumulator ^ (bucket_accumulator >> 32));
            uint32_t fingerprint_be = htobe32(fingerprint);
            memcpy(layer_ptr, &fingerprint_be, 4);
            layer_ptr += 4;
        }
    }
}

/* Outbound Frame Formatter Factories */
void send_merkle_request(const char *group_name, uint8_t depth, uint32_t target_bucket) {
    uint8_t frame[GNSP_MAX_FRAME_SIZE] = {0};
    size_t name_len = strlen(group_name);
    if (name_len > 16 || name_len == 0) return;

    frame[0] = (0x5 << 4) | ((uint8_t)(name_len - 1) & 0x0F);
    memcpy(&frame[1], group_name, name_len);

    size_t offset = 1 + name_len;
    frame[offset] = depth;
    uint32_t bucket_be = htobe32(target_bucket);
    memcpy(&frame[offset + 1], &bucket_be, 4);

    GNSP_Link_Layer_Transmit(frame, offset + 5);
}

void send_state_tree(const char *group_name, uint8_t depth, uint32_t target_bucket) {
    uint8_t frame[GNSP_MAX_FRAME_SIZE] = {0};
    size_t name_len = strlen(group_name);
    if (name_len > 16 || name_len == 0) return;

    frame[0] = (0x4 << 4) | ((uint8_t)(name_len - 1
