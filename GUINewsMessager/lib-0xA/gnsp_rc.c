/**
 * @file gnsp_rc.c
 * @brief GNSP Mode 0xA Carryless Range Coder & Frame Conversion Implementation
 */

#include "gnsp_rc.h"
#include <string.h>

/* Carryless Range Coder Normalization Thresholds */
#define RC_TOP    (1U << 24) /* 0x01000000 */
#define RC_BOTTOM (1U << 16) /* 0x00010000 */

/* GNSP Frame Header Offsets */
#define GNSP_HDR_CTRL_SIZE   1
#define GNSP_HDR_MSGID_SIZE  8
#define GNSP_HDR_FIXED_SIZE  (GNSP_HDR_CTRL_SIZE + GNSP_HDR_MSGID_SIZE) /* 9 bytes */

/*
 * Canonical Static Symbol Frequencies (256 Byte Values + 1 EOF = 257 Symbols)
 * Sum = 16384 (2^14). Stored in Flash (.rodata) on microcontrollers.
 */
static const uint16_t gnsp_static_freq[GNSP_RC_SYMBOL_COUNT] = {
        4,     4,     4,     4,     4,     4,     4,     4,     4,    32,   175,     4,     4,    24,     4,     4,
        4,     4,     4,     4,     4,     4,     4,     4,     4,     4,     4,     4,    16,     4,     4,     4,
     1598,    36,    39,    20,    12,    12,    12,    47,    28,    28,    16,    16,   136,   107,   184,    62,
      116,   107,    92,    82,    78,    78,    73,    73,    73,    73,    62,    24,    12,    24,    12,    43,
       28,   112,    53,    73,    63,   131,    44,    44,    58,    92,    20,    25,    63,    58,    92,    92,
       53,    15,    82,    92,   107,    44,    30,    44,    20,    35,    15,    16,    12,    16,     8,    47,
        8,   757,   150,   281,   369,  1145,   204,   189,   466,   670,    28,    82,   398,   247,   650,   718,
      204,    18,   573,   611,   835,   286,   107,   180,    26,   175,    16,    12,    12,    12,    12,     4,
       16,    16,    16,    16,    16,    16,    16,    16,    16,    16,    16,    16,    16,    16,    16,    16,
       14,    14,    14,    14,    14,    14,    14,    14,    14,    14,    14,    14,    14,    14,    14,    14,
       20,    20,    20,    20,    20,    20,    20,    20,    20,    24,    20,    20,    20,    24,    20,    20,
       16,    16,    16,    16,    16,    16,    16,    16,    16,    16,    16,    16,    16,    16,    16,    16,
        4,     4,    24,    47,     8,     8,     6,     6,     6,     6,     6,     6,     6,     6,     6,     6,
        6,     6,     6,     6,     6,     6,     6,     6,     6,     6,     6,     6,     6,     6,     6,     6,
        6,     6,    24,     6,     6,     6,     6,     6,     6,     6,     6,     6,     6,     6,     6,     6,
       16,     4,     4,     4,     4,     4,     4,     4,     4,     4,     4,     4,     4,     4,     4,     4,
       16
};

/*
 * Precomputed Cumulative Frequency Table (516 bytes in Flash).
 * cum_freq[0] = 0, cum_freq[257] = 16384.
 */
static const uint16_t gnsp_cum_freq[GNSP_RC_SYMBOL_COUNT + 1] = {
        0,     4,     8,    12,    16,    20,    24,    28,    32,    36,    68,   243,   247,   251,   275,   279,
      283,   287,   291,   295,   299,   303,   307,   311,   315,   319,   323,   327,   331,   347,   351,   355,
      359,  1957,  1993,  2032,  2052,  2064,  2076,  2088,  2135,  2163,  2191,  2207,  2223,  2359,  2466,  2650,
     2712,  2828,  2935,  3027,  3109,  3187,  3265,  3338,  3411,  3484,  3557,  3619,  3643,  3655,  3679,  3691,
     3734,  3762,  3874,  3927,  4000,  4063,  4194,  4238,  4282,  4340,  4432,  4452,  4477,  4540,  4598,  4690,
     4782,  4835,  4850,  4932,  5024,  5131,  5175,  5205,  5249,  5269,  5304,  5319,  5335,  5347,  5363,  5371,
     5418,  5426,  6183,  6333,  6614,  6983,  8128,  8332,  8521,  8987,  9657,  9685,  9767, 10165, 10412, 11062,
    11780, 11984, 12002, 12575, 13186, 14021, 14307, 14414, 14594, 14620, 14795, 14811, 14823, 14835, 14847, 14859,
    14863, 14879, 14895, 14911, 14927, 14943, 14959, 14975, 14991, 15007, 15023, 15039, 15055, 15071, 15087, 15103,
    15119, 15133, 15147, 15161, 15175, 15189, 15203, 15217, 15231, 15245, 15259, 15273, 15287, 15301, 15315, 15329,
    15343, 15363, 15383, 15403, 15423, 15443, 15463, 15483, 15503, 15523, 15547, 15567, 15587, 15607, 15631, 15651,
    15671, 15687, 15703, 15719, 15735, 15751, 15767, 15783, 15799, 15815, 15831, 15847, 15863, 15879, 15895, 15911,
    15927, 15931, 15935, 15959, 16006, 16014, 16022, 16028, 16034, 16040, 16046, 16052, 16058, 16064, 16070, 16076,
    16082, 16088, 16094, 16100, 16106, 16112, 16118, 16124, 16130, 16136, 16142, 16148, 16154, 16160, 16166, 16172,
    16178, 16184, 16190, 16214, 16220, 16226, 16232, 16238, 16244, 16250, 16256, 16262, 16268, 16274, 16280, 16286,
    16292, 16308, 16312, 16316, 16320, 16324, 16328, 16332, 16336, 16340, 16344, 16348, 16352, 16356, 16360, 16364,
    16368, 16384
};

/* Encode a single symbol (0..256) into the carryless range coder state */
static inline int rc_encode_symbol(uint32_t *low, uint32_t *range,
                                   uint8_t *dst, size_t dst_cap, size_t *out_pos,
                                   uint16_t sym)
{
    uint32_t cum  = gnsp_cum_freq[sym];
    uint32_t freq = gnsp_static_freq[sym];

    *range >>= GNSP_RC_TOTAL_SHIFT;
    *low   += cum * (*range);
    *range *= freq;

    /* Carryless byte renormalization loop */
    while (((*low ^ (*low + *range)) < RC_TOP) ||
           ((*range < RC_BOTTOM) && ((*range = (uint32_t)(-(int32_t)*low) & (RC_BOTTOM - 1U)), 1))) {
        if (*out_pos >= dst_cap) {
            return GNSP_RC_ERR_BUF_SMALL;
        }
        dst[(*out_pos)++] = (uint8_t)(*low >> 24);
        *low   <<= 8;
        *range <<= 8;
    }

    return GNSP_RC_OK;
}

int gnsp_rc_encode(const uint8_t *src, size_t src_len,
                   uint8_t *dst, size_t dst_cap, size_t *out_len)
{
    if (!dst || !out_len || (!src && src_len > 0)) {
        return GNSP_RC_ERR_NULL;
    }

    uint32_t low   = 0x00000000U;
    uint32_t range = 0xFFFFFFFFU;
    size_t   pos   = 0;
    int      rc;

    for (size_t i = 0; i < src_len; i++) {
        rc = rc_encode_symbol(&low, &range, dst, dst_cap, &pos, src[i]);
        if (rc != GNSP_RC_OK) {
            return rc;
        }
    }

    /* Append mandatory EOF symbol (256) */
    rc = rc_encode_symbol(&low, &range, dst, dst_cap, &pos, GNSP_RC_EOF_SYMBOL);
    if (rc != GNSP_RC_OK) {
        return rc;
    }

    /* Flush remaining 32-bit state (4 bytes big-endian) */
    if (pos + 4 > dst_cap) {
        return GNSP_RC_ERR_BUF_SMALL;
    }
    for (int i = 0; i < 4; i++) {
        dst[pos++] = (uint8_t)(low >> 24);
        low <<= 8;
    }

    *out_len = pos;
    return GNSP_RC_OK;
}

/* Binary search for symbol where cum_freq[sym] <= target < cum_freq[sym + 1] */
static inline uint16_t rc_find_symbol(uint32_t target)
{
    uint16_t lo = 0;
    uint16_t hi = GNSP_RC_SYMBOL_COUNT; /* 257 */

    while (lo + 1 < hi) {
        uint16_t mid = (uint16_t)((lo + hi) >> 1);
        if (gnsp_cum_freq[mid] <= target) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    return lo;
}

int gnsp_rc_decode(const uint8_t *src, size_t src_len,
                   uint8_t *dst, size_t dst_cap, size_t *out_len)
{
    if (!src || !out_len || (!dst && dst_cap > 0)) {
        return GNSP_RC_ERR_NULL;
    }
    if (src_len < 4) {
        return GNSP_RC_ERR_CORRUPT;
    }

    uint32_t low   = 0x00000000U;
    uint32_t range = 0xFFFFFFFFU;
    uint32_t code  = 0x00000000U;
    size_t   in_pos  = 0;
    size_t   out_pos = 0;

    /* Prime 32-bit code register from first 4 compressed bytes */
    for (int i = 0; i < 4; i++) {
        code = (code << 8) | src[in_pos++];
    }

    for (;;) {
        range >>= GNSP_RC_TOTAL_SHIFT;
        if (range == 0) {
            return GNSP_RC_ERR_CORRUPT;
        }

        uint32_t target = (code - low) / range;
        if (target >= GNSP_RC_TOTAL_FREQ) {
            return GNSP_RC_ERR_CORRUPT;
        }

        uint16_t sym = rc_find_symbol(target);

        /* Advance interval */
        low   += (uint32_t)gnsp_cum_freq[sym] * range;
        range *= (uint32_t)gnsp_static_freq[sym];

        if (sym == GNSP_RC_EOF_SYMBOL) {
            break;
        }

        if (out_pos >= dst_cap) {
            return GNSP_RC_ERR_BUF_SMALL;
        }
        dst[out_pos++] = (uint8_t)sym;

        /* Carryless byte renormalization loop */
        while (((low ^ (low + range)) < RC_TOP) ||
               ((range < RC_BOTTOM) && ((range = (uint32_t)(-(int32_t)low) & (RC_BOTTOM - 1U)), 1))) {
            if (in_pos >= src_len) {
                return GNSP_RC_ERR_CORRUPT;
            }
            code   = (code << 8) | src[in_pos++];
            low  <<= 8;
            range <<= 8;
        }
    }

    *out_len = out_pos;
    return GNSP_RC_OK;
}

int gnsp_frame_compress_0x1_to_0xA(const char *frame_in, int size_len_in,
                                   char *frame_out, int dst_cap, int *size_len_out)
{
    if (!frame_in || !frame_out || !size_len_out) {
        return GNSP_RC_ERR_NULL;
    }
    if (size_len_in < 0 || dst_cap < GNSP_HDR_FIXED_SIZE) {
        return GNSP_RC_ERR_BUF_SMALL;
    }

    const uint8_t *in_bytes  = (const uint8_t *)frame_in;
    uint8_t       *out_bytes = (uint8_t *)frame_out;

    uint8_t ctrl       = in_bytes[0];
    uint8_t frame_type = (ctrl >> 4) & 0x0FU;
    uint8_t group_n    = ctrl & 0x0FU;
    size_t  group_len  = (size_t)group_n + 1U; /* 1..16 bytes */

    if (frame_type != GNSP_TYPE_DATA) {
        return GNSP_RC_ERR_FRAME_TYPE;
    }

    /* Minimum valid Type 0x1 frame: 1B Ctrl + 8B MsgID + group_len bytes */
    size_t min_in_len = GNSP_HDR_FIXED_SIZE + group_len;
    if ((size_t)size_len_in < min_in_len) {
        return GNSP_RC_ERR_FRAME_SHORT;
    }

    /*
     * Compaction Sieve cap: compressed output must be strictly smaller than
     * size_len_in AND fit inside dst_cap.
     */
    size_t max_allowed = (size_t)size_len_in - 1U;
    if ((size_t)dst_cap < max_allowed) {
        max_allowed = (size_t)dst_cap;
    }
    if (max_allowed <= GNSP_HDR_FIXED_SIZE) {
        return GNSP_RC_ERR_NO_GAIN;
    }

    /* Compress [Newsgroup String + Main Message Payload] starting at offset 9 */
    const uint8_t *raw_block     = in_bytes + GNSP_HDR_FIXED_SIZE;
    size_t         raw_block_len = (size_t)size_len_in - GNSP_HDR_FIXED_SIZE;
    size_t         comp_cap      = max_allowed - GNSP_HDR_FIXED_SIZE;
    size_t         comp_len      = 0;

    int rc = gnsp_rc_encode(raw_block, raw_block_len,
                            out_bytes + GNSP_HDR_FIXED_SIZE, comp_cap, &comp_len);
    if (rc == GNSP_RC_ERR_BUF_SMALL) {
        /* Compressed block did not shrink enough to beat raw Type 0x1 size */
        return GNSP_RC_ERR_NO_GAIN;
    }
    if (rc != GNSP_RC_OK) {
        return rc;
    }

    /* Write Type 0xA Control Byte (preserving Group Size nibble) & 8-byte Message ID */
    out_bytes[0] = (uint8_t)((GNSP_TYPE_COMPRESSED_DATA << 4) | (group_n & 0x0FU));
    memcpy(out_bytes + GNSP_HDR_CTRL_SIZE, in_bytes + GNSP_HDR_CTRL_SIZE, GNSP_HDR_MSGID_SIZE);

    *size_len_out = (int)(GNSP_HDR_FIXED_SIZE + comp_len);
    return GNSP_RC_OK;
}

int gnsp_frame_decompress_0xA_to_0x1(const char *frame_in, int size_len_in,
                                     char *frame_out, int dst_cap, int *size_len_out)
{
    if (!frame_in || !frame_out || !size_len_out) {
        return GNSP_RC_ERR_NULL;
    }
    if (size_len_in < GNSP_HDR_FIXED_SIZE + 4) {
        return GNSP_RC_ERR_FRAME_SHORT;
    }
    if (dst_cap < GNSP_HDR_FIXED_SIZE) {
        return GNSP_RC_ERR_BUF_SMALL;
    }

    const uint8_t *in_bytes  = (const uint8_t *)frame_in;
    uint8_t       *out_bytes = (uint8_t *)frame_out;

    uint8_t ctrl       = in_bytes[0];
    uint8_t frame_type = (ctrl >> 4) & 0x0FU;
    uint8_t group_n    = ctrl & 0x0FU;
    size_t  group_len  = (size_t)group_n + 1U;

    if (frame_type != GNSP_TYPE_COMPRESSED_DATA) {
        return GNSP_RC_ERR_FRAME_TYPE;
    }

    const uint8_t *comp_block     = in_bytes + GNSP_HDR_FIXED_SIZE;
    size_t         comp_block_len = (size_t)size_len_in - GNSP_HDR_FIXED_SIZE;
    size_t         raw_cap        = (size_t)dst_cap - GNSP_HDR_FIXED_SIZE;
    size_t         raw_len        = 0;

    int rc = gnsp_rc_decode(comp_block, comp_block_len,
                            out_bytes + GNSP_HDR_FIXED_SIZE, raw_cap, &raw_len);
    if (rc != GNSP_RC_OK) {
        return rc;
    }

    /* Validate that decompressed payload contains at least the declared Newsgroup String */
    if (raw_len < group_len) {
        return GNSP_RC_ERR_CORRUPT;
    }

    /* Write Type 0x1 Control Byte (preserving Group Size nibble) & 8-byte Message ID */
    out_bytes[0] = (uint8_t)((GNSP_TYPE_DATA << 4) | (group_n & 0x0FU));
    memcpy(out_bytes + GNSP_HDR_CTRL_SIZE, in_bytes + GNSP_HDR_CTRL_SIZE, GNSP_HDR_MSGID_SIZE);

    *size_len_out = (int)(GNSP_HDR_FIXED_SIZE + raw_len);
    return GNSP_RC_OK;
}
