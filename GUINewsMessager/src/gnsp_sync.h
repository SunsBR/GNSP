#ifndef GNSP_SYNC_H
#define GNSP_SYNC_H

#include "gnsp_types.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Bloom Filter Anti-Entropy */
void    gnsp_bloom_generate(uint8_t *bloom_buffer_254b);
uint8_t gnsp_bloom_contains(const uint8_t *filter_254b, uint64_t hash);

/* Merkle Trie Anti-Entropy */
void    gnsp_merkle_build(const char *group_name, uint8_t depth, uint32_t target_branch, uint8_t *output_224b);

/* Frame Builders */
int     gnsp_build_data_frame(uint8_t *out_frame, uint64_t msg_hash, const char *group_name,
                              const uint8_t *payload, uint8_t payload_len, bool try_compress);
int     gnsp_build_bloom_frame(uint8_t *out_frame);
int     gnsp_build_merkle_tree_frame(uint8_t *out_frame, const char *group_name, uint8_t depth, uint32_t target_branch);
int     gnsp_build_merkle_req_frame(uint8_t *out_frame, const char *group_name, uint8_t depth, uint32_t target_branch);

#ifdef __cplusplus
}
#endif

#endif /* GNSP_SYNC_H */
