/**
 * @file gnsp_rc.h
 * @brief GNSP Mode 0xA Carryless Byte-Renormalized Range Coder & Frame Helpers
 *
 * Implements the deterministic 32-bit Subbotin-style carryless range coder
 * with the canonical 257-symbol static frequency table (256 byte values + EOF)
 * scaled to T = 16384 (2^14), plus Type 0x1 <-> Type 0xA frame conversion helpers.
 *
 * Frame Layouts (GNSP-01):
 *   Type 0x1 (DATA):
 *     [0]       Ctrl Byte: (0x1 << 4) | GroupSizeN  [Bits 4-7: Type, Bits 0-3: GroupSizeN]
 *     [1..8]    Message ID Hash (8 bytes)
 *     [9..9+G]  Newsgroup String (G = GroupSizeN + 1 bytes, 1..16)
 *     [9+G..]   Main Message Payload
 *
 *   Type 0xA (COMPRESSED-DATA):
 *     [0]       Ctrl Byte: (0xA << 4) | GroupSizeN
 *     [1..8]    Message ID Hash (8 bytes, kept uncompressed outside entropy block)
 *     [9..]     Entropy-Encoded Block: [Newsgroup String (G bytes)] + [Main Message Payload] + [EOF]
 */

#ifndef GNSP_RC_H
#define GNSP_RC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Protocol Frame Type Constants (Bits 0-3 of Control Byte) */
#define GNSP_TYPE_DATA            0x01
#define GNSP_TYPE_COMPRESSED_DATA 0x0A

/* Maximum standard GNSP frame size (LoRa / 8-bit compatibility cap) */
#define GNSP_MAX_FRAME_SIZE       255

/* Range Coder Probability Scale (2^14) */
#define GNSP_RC_TOTAL_SHIFT       14
#define GNSP_RC_TOTAL_FREQ        (1U << GNSP_RC_TOTAL_SHIFT) /* 16384 */
#define GNSP_RC_SYMBOL_COUNT      257 /* 0..255 byte symbols + 256 EOF */
#define GNSP_RC_EOF_SYMBOL        256

/* Return / Error Codes */
#define GNSP_RC_OK                0
#define GNSP_RC_ERR_NULL         -1
#define GNSP_RC_ERR_FRAME_TYPE   -2
#define GNSP_RC_ERR_FRAME_SHORT  -3
#define GNSP_RC_ERR_BUF_SMALL    -4
#define GNSP_RC_ERR_NO_GAIN      -5 /* Compressed output >= raw frame size */
#define GNSP_RC_ERR_CORRUPT      -6 /* Truncated or malformed compressed stream */

/**
 * @brief Compresses an arbitrary byte buffer using the GNSP static carryless range coder.
 *
 * Appends the mandatory EOF symbol (256) and flushes the final 4-byte state.
 *
 * @param src        Pointer to input uncompressed data.
 * @param src_len    Length of input data in bytes.
 * @param dst        Pointer to output buffer for compressed bitstream.
 * @param dst_cap    Capacity of output buffer in bytes.
 * @param out_len    Receives exact byte length written to dst.
 * @return GNSP_RC_OK on success, or negative GNSP_RC_ERR_* code.
 */
int gnsp_rc_encode(const uint8_t *src, size_t src_len,
                   uint8_t *dst, size_t dst_cap, size_t *out_len);

/**
 * @brief Decompresses a byte buffer produced by gnsp_rc_encode().
 *
 * Decodes symbols until the explicit EOF symbol (256) is encountered.
 *
 * @param src        Pointer to input compressed bitstream.
 * @param src_len    Length of input compressed bitstream in bytes.
 * @param dst        Pointer to output buffer for decompressed data.
 * @param dst_cap    Capacity of output buffer in bytes.
 * @param out_len    Receives exact byte length written to dst.
 * @return GNSP_RC_OK on success, or negative GNSP_RC_ERR_* code.
 */
int gnsp_rc_decode(const uint8_t *src, size_t src_len,
                   uint8_t *dst, size_t dst_cap, size_t *out_len);

/**
 * @brief Compresses a Type 0x1 (DATA) frame into a Type 0xA (COMPRESSED-DATA) frame.
 *
 * Implements the GNSP Compaction Sieve:
 *  - Preserves the 8-byte Message ID Hash uncompressed at bytes [1..8].
 *  - Compresses [Newsgroup String + Message Payload] into bytes [9..].
 *  - Aborts and returns GNSP_RC_ERR_NO_GAIN if the resulting Type 0xA frame
 *    is not strictly smaller than the input Type 0x1 frame (or exceeds dst_cap).
 *
 * @param frame_in       Input Type 0x1 frame (including Control Byte header).
 * @param size_len_in    Input frame length in bytes.
 * @param frame_out      Output buffer for Type 0xA frame (including Control Byte header).
 * @param dst_cap        Capacity of frame_out buffer (e.g., 255 or 1500).
 * @param size_len_out   Receives exact output Type 0xA frame length in bytes.
 * @return GNSP_RC_OK on success, GNSP_RC_ERR_NO_GAIN if compression did not shrink frame,
 *         or negative GNSP_RC_ERR_* on invalid input/overflow.
 */
int gnsp_frame_compress_0x1_to_0xA(const char *frame_in, int size_len_in,
                                   char *frame_out, int dst_cap, int *size_len_out);

/**
 * @brief Decompresses a Type 0xA (COMPRESSED-DATA) frame back into a Type 0x1 (DATA) frame.
 *
 * Restores the Type 0x1 Control Byte, copies the 8-byte Message ID Hash verbatim,
 * and decodes the entropy-coded [Newsgroup String + Message Payload] block.
 * Validates that the decompressed length covers at least the Newsgroup String
 * specified by the Control Byte's Group Size nibble.
 *
 * @param frame_in       Input Type 0xA frame (including Control Byte header).
 * @param size_len_in    Input frame length in bytes.
 * @param frame_out      Output buffer for Type 0x1 frame (including Control Byte header).
 * @param dst_cap        Capacity of frame_out buffer (e.g., 255 or 1500).
 * @param size_len_out   Receives exact output Type 0x1 frame length in bytes.
 * @return GNSP_RC_OK on success, or negative GNSP_RC_ERR_* code.
 */
int gnsp_frame_decompress_0xA_to_0x1(const char *frame_in, int size_len_in,
                                     char *frame_out, int dst_cap, int *size_len_out);

#ifdef __cplusplus
}
#endif

#endif /* GNSP_RC_H */
