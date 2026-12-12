#ifndef GNSP_CRYPTO_H
#define GNSP_CRYPTO_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

uint64_t gnsp_unpack_u64(const uint8_t *buf);
uint32_t gnsp_unpack_u32(const uint8_t *buf);
void     gnsp_pack_u64(uint8_t *buf, uint64_t val);
void     gnsp_pack_u32(uint8_t *buf, uint32_t val);

uint64_t gnsp_siphash24(const uint8_t *in, size_t inlen);
uint32_t gnsp_hash_seeded(uint64_t input, uint8_t seed);
uint64_t gnsp_compute_msg_id(const char *group_name, const uint8_t *payload, size_t payload_len);

#ifdef __cplusplus
}
#endif

#endif /* GNSP_CRYPTO_H */
