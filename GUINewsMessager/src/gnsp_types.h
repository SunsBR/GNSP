#ifndef GNSP_TYPES_H
#define GNSP_TYPES_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

#define GNSP_DEFAULT_PORT       8266
#define GNSP_TRANSIT_LIMIT      300
#define GNSP_SYNC_WINDOW        200
#define GNSP_BLOOM_BITS         2032    /* 254 Bytes * 8 */
#define GNSP_BLOOM_BYTES        254
#define GNSP_MAX_PAYLOAD        240
#define GNSP_MAX_FRAME          255
#define GNSP_MAX_GROUP_LEN      16
#define GNSP_HASH_FUNCTIONS     4
#define GNSP_TIME_BLOOM_CYCLE   30
#define GNSP_TIME_MERKLE_CYCLE  45
#define GNSP_MAX_PEERS          64
#define GNSP_MAX_SUBSCRIPTIONS  64

/* Frame Types (High Nibble of Control Byte) */
#define GNSP_FRAME_DATA         0x01
#define GNSP_FRAME_REQ          0x02
#define GNSP_FRAME_BLOOM        0x03
#define GNSP_FRAME_MERKLE_TREE  0x04
#define GNSP_FRAME_MERKLE_REQ   0x05
#define GNSP_FRAME_COMPRESSED   0x0A

typedef struct {
    uint64_t msg_id_hash;
    uint8_t  payload_len;
    char     group_name[GNSP_MAX_GROUP_LEN + 1];
    char     payload[GNSP_MAX_PAYLOAD + 1];
} GNSP_Transit_Entry;

typedef struct {
    uint64_t msg_id_hash;
    uint8_t  payload_len;
    uint8_t  padding[7];
    char     payload[GNSP_MAX_PAYLOAD];
} GNSP_Group_Record;

#ifdef __cplusplus
}
#endif

#endif /* GNSP_TYPES_H */
