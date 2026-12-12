#include "gnsp_sync.h"
#include "gnsp_crypto.h"
#include "gnsp_storage.h"
#include "../lib-0xA/gnsp_rc.h"
#include <string.h>

void gnsp_bloom_generate(uint8_t *bloom_buffer_254b) {
    memset(bloom_buffer_254b, 0, GNSP_BLOOM_BYTES);
    uint32_t total_items = gnsp_transit_count();
    uint32_t count_to_scan = (total_items < GNSP_SYNC_WINDOW) ? total_items : GNSP_SYNC_WINDOW;

    GNSP_Transit_Entry entry;
    for (uint32_t i = 0; i < count_to_scan; i++) {
        if (!gnsp_transit_get_recent(i, &entry)) break;
        if (entry.msg_id_hash == 0) continue;

        for (uint8_t k = 0; k < GNSP_HASH_FUNCTIONS; k++) {
            uint32_t bit_index = gnsp_hash_seeded(entry.msg_id_hash, k) % GNSP_BLOOM_BITS;
            bloom_buffer_254b[bit_index / 8] |= (uint8_t)(1U << (bit_index % 8));
        }
    }
}

uint8_t gnsp_bloom_contains(const uint8_t *filter_254b, uint64_t hash) {
    if (hash == 0) return 1;
    for (uint8_t k = 0; k < GNSP_HASH_FUNCTIONS; k++) {
        uint32_t bit_index = gnsp_hash_seeded(hash, k) % GNSP_BLOOM_BITS;
        if (!(filter_254b[bit_index / 8] & (uint8_t)(1U << (bit_index % 8)))) {
            return 0;
        }
    }
    return 1;
}

void gnsp_merkle_build(const char *group_name, uint8_t depth, uint32_t target_branch, uint8_t *output_224b) {
    uint32_t layer0_hashes[8]  = {0};
    uint32_t layer1_hashes[16] = {0};
    uint32_t layer2_hashes[32] = {0};

    GNSP_Group_Record records[1024];
    int count = gnsp_disk_read_group(group_name, records, 1024);

    for (int r = 0; r < count; r++) {
        uint64_t hash_val  = records[r].msg_id_hash;
        uint32_t high_bits = (uint32_t)(hash_val >> 32);

        if (depth > 0) {
            uint32_t mask = (uint32_t)(0xFFFFFFFFULL << (32 - depth));
            if ((high_bits & mask) != (target_branch & mask)) {
                continue;
            }
        }

        uint8_t shift_offset = (depth <= 27) ? (uint8_t)(32 - depth - 5) : 0;
        uint8_t slot_idx     = (uint8_t)((high_bits >> shift_offset) & 0x1F);
        layer2_hashes[slot_idx] ^= gnsp_hash_seeded(hash_val, 0x44);
    }

    for (int i = 0; i < 16; i++) {
        uint64_t combined = ((uint64_t)layer2_hashes[i * 2] << 32) | layer2_hashes[(i * 2) + 1];
        layer1_hashes[i] = gnsp_hash_seeded(combined, 0x41);
    }

    for (int i = 0; i < 8; i++) {
        uint64_t combined = ((uint64_t)layer1_hashes[i * 2] << 32) | layer1_hashes[(i * 2) + 1];
        layer0_hashes[i] = gnsp_hash_seeded(combined, 0x40);
    }

    uint8_t *ptr = output_224b;
    for (int i = 0; i < 8; i++)  { gnsp_pack_u32(ptr, layer0_hashes[i]); ptr += 4; }
    for (int i = 0; i < 16; i++) { gnsp_pack_u32(ptr, layer1_hashes[i]); ptr += 4; }
    for (int i = 0; i < 32; i++) { gnsp_pack_u32(ptr, layer2_hashes[i]); ptr += 4; }
}

int gnsp_build_data_frame(uint8_t *out_frame, uint64_t msg_hash, const char *group_name,
                          const uint8_t *payload, uint8_t payload_len, bool try_compress) {
    uint8_t g_len = (uint8_t)strlen(group_name);
    if (g_len == 0) g_len = 1;
    if (g_len > GNSP_MAX_GROUP_LEN) g_len = GNSP_MAX_GROUP_LEN;
    if (payload_len > GNSP_MAX_PAYLOAD) payload_len = GNSP_MAX_PAYLOAD;

    uint8_t raw_frame[GNSP_MAX_FRAME];
    raw_frame[0] = (uint8_t)((GNSP_FRAME_DATA << 4) | ((g_len - 1) & 0x0F));
    gnsp_pack_u64(&raw_frame[1], msg_hash);
    memcpy(&raw_frame[9], group_name, g_len);
    memcpy(&raw_frame[9 + g_len], payload, payload_len);
    int raw_len = 9 + g_len + payload_len;

    if (try_compress) {
        char comp_frame[GNSP_MAX_FRAME];
        int comp_len = 0;
        if (gnsp_frame_compress_0x1_to_0xA((const char *)raw_frame, raw_len,
                                           comp_frame, sizeof(comp_frame), &comp_len) == GNSP_RC_OK) {
            memcpy(out_frame, comp_frame, (size_t)comp_len);
            return comp_len;
        }
    }

    memcpy(out_frame, raw_frame, (size_t)raw_len);
    return raw_len;
}

int gnsp_build_bloom_frame(uint8_t *out_frame) {
    out_frame[0] = (uint8_t)(GNSP_FRAME_BLOOM << 4);
    gnsp_bloom_generate(&out_frame[1]);
    return GNSP_MAX_FRAME; /* 255 bytes */
}

int gnsp_build_merkle_tree_frame(uint8_t *out_frame, const char *group_name, uint8_t depth, uint32_t target_branch) {
    uint8_t g_len = (uint8_t)strlen(group_name);
    if (g_len == 0) g_len = 1;
    if (g_len > GNSP_MAX_GROUP_LEN) g_len = GNSP_MAX_GROUP_LEN;

    out_frame[0] = (uint8_t)((GNSP_FRAME_MERKLE_TREE << 4) | ((g_len - 1) & 0x0F));
    memcpy(&out_frame[1], group_name, g_len);
    out_frame[1 + g_len] = depth;
    gnsp_pack_u32(&out_frame[1 + g_len + 1], target_branch);
    gnsp_merkle_build(group_name, depth, target_branch, &out_frame[1 + g_len + 1 + 4]);
    return 1 + g_len + 1 + 4 + 224;
}

int gnsp_build_merkle_req_frame(uint8_t *out_frame, const char *group_name, uint8_t depth, uint32_t target_branch) {
    uint8_t g_len = (uint8_t)strlen(group_name);
    if (g_len == 0) g_len = 1;
    if (g_len > GNSP_MAX_GROUP_LEN) g_len = GNSP_MAX_GROUP_LEN;

    out_frame[0] = (uint8_t)((GNSP_FRAME_MERKLE_REQ << 4) | ((g_len - 1) & 0x0F));
    memcpy(&out_frame[1], group_name, g_len);
    out_frame[1 + g_len] = depth;
    gnsp_pack_u32(&out_frame[1 + g_len + 1], target_branch);
    return 1 + g_len + 1 + 4;
}
