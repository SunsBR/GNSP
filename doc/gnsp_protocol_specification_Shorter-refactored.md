# Network Working Group
**Request for Comments:** GNSP-01  
**Category:** Experimental Standard  
**Date:** May 2026  
**Authors:** GNSP Working Group  

---

# Gossip News Synchronization Protocol (GNSP)

## Status of this Memo
This document specifies an experimental protocol for decentralized, store-and-forward bulletin board replication over lossy, half-duplex, or broadcast-native mediums (e.g., Ethernet UDP Broadcast, LoRa PHY, BLE5 Extended Advertising, Amateur Radio Digital Modes, Acoustic Links, and Delay-Tolerant Networks).

---

## Table of Contents
1. [Introduction & Architectural Philosophy](#1-introduction--architectural-philosophy)
2. [Core Wire Format & Packet Serialization](#2-core-wire-format--packet-serialization)
3. [Core Protocol Operations & State Machines](#3-core-protocol-operations--state-machines)
4. [Storage Architecture & Node Profiles](#4-storage-architecture--node-profiles)
5. [Configuration & Tuning Parameters](#5-configuration--tuning-parameters)
6. [Security & Network Integrity](#6-security--network-integrity)
7. [Physical Layer Abstraction & Medium Adaptations](#7-physical-layer-abstraction--medium-adaptations)
8. [Operational Use Cases & Walkthroughs](#8-operational-use-cases--walkthroughs)
9. [Comparative Architectural Analysis](#9-comparative-architectural-analysis)
10. [Appendix A: Application-Layer File Hosting & Streaming](#appendix-a-application-layer-file-hosting--streaming)

---

## 1. Introduction & Architectural Philosophy

The **Gossip News Synchronization Protocol (GNSP)** is an asynchronous, content-addressed, eventually consistent replication protocol inspired by NNTP. It is engineered for networks where nodes possess substantial non-volatile storage ($>16\text{ GB}$ down to constrained embedded flash) but communicate over highly constrained, half-duplex, intermittent, or shared broadcast mediums. GNSP fundamentally prioritizes local storage over interactive network chatter.

### 1.1. Dual Execution Strategies
Communication in GNSP is strictly divided into two complementary phases:
* **Reactive Broadcast (Push Phase):** Transmitting newly authored or newly discovered messages immediately to listening peers using micro-jittered opportunistic flooding.
* **Anti-Entropy (Pull/Heal Phase):** Periodically exchanging compressed probabilistic summaries or deterministic tree states to detect and heal delta gaps caused by packet loss, terrain obstructions, or topological isolation.

### 1.2. Two-Tier Synchronization Model
To balance low-latency propagation against deep historical consistency, GNSP splits data reconciliation into two functional layers:
* **The Global Fast-Transit Layer (`0x3`):** A stateless, groupless, real-time message propagation conveyor belt that treats the network's recent message stream as a unified universe using Bloom filters.
* **The Targeted Archive Layer (`0x4`, `0x5`, & `0x2`):** A low-frequency, per-group, deep-history reconciliation framework that replaces probabilistic limits with a deterministic, hierarchical Prefix Merkle Trie and surgical range queries.

---

## 2. Core Wire Format & Packet Serialization

To guarantee native interoperability across constrained radios (such as LoRa's 255-byte physical hard-cap) and standard IP networks without fragmentation, the **core GNSP frame is strictly bounded to a maximum of 255 bytes**.

* **Byte Order:** All multi-byte integer fields MUST be serialized in **Big-Endian (Network)** byte order.
* **Zero Padding Over-the-Air:** Unallocated or reserved trailing bytes in local memory buffers MUST NOT be transmitted over the air.
* **Framing Assumption:** The core protocol assumes the underlying link layer provides exact frame byte-length boundaries. (For stream-oriented mediums lacking native boundaries, see Section 7.2.4).

### 2.1. The Control Byte Structure
Every GNSP frame begins with a mandatory 1-byte **Control Header**, split into two 4-bit nibbles:

```
  0   1   2   3   4   5   6   7
+---------------+---------------+
|  Message Type |   Group Size  |
+---------------+---------------+
```

* **Message Type (Bits 0–3):** A 4-bit unsigned integer defining the frame variant:
  * `0x1`: `DATA` — Standard raw message payload.
  * `0x2`: `RANGE-REQ` — Targeted namespace range query.
  * `0x3`: `GLOBAL BLOOM` — High-frequency, groupless anti-entropy catalog sync.
  * `0x4`: `STATE TREE` — Low-frequency, per-group Merkle historical hash audit.
  * `0x5`: `MERKLE-REQ` — High-resolution sub-tree query.
  * `0xA`: `COMPRESSED-DATA` — Entropy-encoded message payload.
  * `0xE`: `HAM BEACON` — Regulatory station callsign identification (and optional identity key).
* **Group Size (Bits 4–7):** A 4-bit unsigned integer encoding the byte length of the `Newsgroup` identifier using a **0-offset index**:
  * A raw nibble value of `0` represents a **1-byte** identifier.
  * A raw nibble value of `15` (`0xF`) represents a **16-byte** identifier.
  * A length of 0 bytes is invalid and prohibited. (For frames without a newsgroup, such as `0x3` or `0xE`, this nibble is repurposed or ignored as defined below).

#### Namespace Addressing Policy
The `Newsgroup` identifier supports two addressing modes within its 1-to-16-byte allocation:
1. **User-Space ASCII Groups:** Printable ASCII strings (e.g., `alt.news`, `trail.ridge`) for human-readable forums. Longer names proportionally reduce the remaining payload budget.
2. **Compact Binary Groups:** Raw 1- or 2-byte binary identifiers (e.g., `0x00`–`0xFFFF`) for machine-to-machine (M2M) telemetry or high-efficiency tactical channels, maximizing available payload space.

---

### 2.2. Frame Type Definitions

#### Type `0x1`: DATA Frame
Propagates raw content. Every message is uniquely content-addressed via its 64-bit cryptographic hash. It is recommended that the first 8 bytes of the Main Message Payload encode a 64-bit Unix timestamp.

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-----------------------------------------------+
|  Ctrl (0x1)   |                                               |
+-+-+-+-+-+-+-+-+         Message ID Hash (8 Bytes)             +
|                                                               |
+               +-----------------------------------------------+
|               |     Newsgroup String (1 to 16 Bytes)          |
+---------------+                                               +
|                                                               |
+---------------------------------------------------------------+
|                                                               |
|       Main Message Payload (Remaining bytes, up to 245B)      |
|                                                               |
+---------------------------------------------------------------+
```
* **Wire Footprint:** $1\text{B Ctrl} + 8\text{B MsgID} + (N+1)\text{B Group} + \text{Payload} \le 255\text{ Bytes}$.

---

#### Type `0xA`: COMPRESSED-DATA Frame
An optimized transport frame for text-heavy payloads using a static-dictionary entropy coder (Carryless Range Coder). The **8-byte Message ID Hash remains uncompressed** outside the entropy block, allowing resource-constrained nodes to perform $O(1)$ deduplication without decoding the payload.

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-----------------------------------------------+
|  Ctrl (0xA)   |                                               |
+-+-+-+-+-+-+-+-+         Message ID Hash (8 Bytes)             +
|                                                               |
+               +-----------------------------------------------+
|               |                                               |
+---------------+       Entropy-Encoded Payload Block           +
|                  (Contains Newsgroup + Message Text)          |
|                     (Variable Length, up to 246 Bytes)        |
+---------------------------------------------------------------+
```
* **Control Nibble (`Group Size`):** Still encodes the uncompressed length ($1\text{–}16\text{B}$) of the `Newsgroup` identifier contained inside the compressed stream.
* **Entropy-Encoded Payload Block:** A compressed bitstream packing the `Newsgroup` identifier immediately followed by the message text.

---

#### Type `0x2`: RANGE-REQ Frame
An explicit query to pull missing messages within a bounded 64-bit Message ID span, scoped to a specific newsgroup (or globally via wildcard).

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-----------------------------------------------+
|  Ctrl (0x2)   |     Newsgroup String (1 to 16 Bytes)          |
+-+-+-+-+-+-+-+-+                                               +
|                                                               |
+---------------------------------------------------------------+
|            Surgical Range Lower Bound ID (8 Bytes)            |
|                                                               |
+---------------------------------------------------------------+
|            Surgical Range Upper Bound ID (8 Bytes)            |
|                                                               |
+---------------------------------------------------------------+
|            Optional TLV Extensions (0 to remaining MTU)       |
+---------------------------------------------------------------+
```
* **Wildcard / Match-All:** Setting `Group Size` to `15` (`0xF`) and filling the 16-byte `Newsgroup String` with `0xFF` bytes (`0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF`) instructs peers to match across all newsgroups within the specified ID bounds.
* **Lower & Upper Bound IDs (8 Bytes each):** Inclusive 64-bit unsigned integer boundaries within the message-ID namespace.
* **Optional TLV Extensions:** Trailing bytes MUST be parsed as compact Type-Length-Value records. Unrecognized TLV types MUST be skipped by advancing `Value Length` bytes.

```
  0   1   2   3   4   5   6   7
+---------------+---------------+
|   TLV Type    |  Value Length |
+---------------+---------------+
|      Value (0 to 15 Bytes)    |
+-------------------------------+
```
  * **`0x10` — Compression Accepted (`Type=0x1`, `Len=0`, 1 Byte Total):** Boolean presence flag. Indicates the requester accepts `Type 0xA` (`COMPRESSED-DATA`) responses. If omitted, responders MUST reply exclusively with raw `Type 0x1` frames.
  * **`0x21` — Burst Control (`Type=0x2`, `Len=1`, 2 Bytes Total):** 1-byte unsigned integer specifying the maximum number of sequential frames requested in response (`0x00` or `0xFF` = Unlimited; `1`–`254` = exact frame cap). Local medium safety limits override this request.
* **Base Wire Footprint:** $18\text{ to }33\text{ Bytes}$ (plus optional TLVs).

---

#### Type `0x3`: GLOBAL BLOOM Frame
A groupless, stateless probabilistic snapshot of the most recent unique messages that have transited a node.

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-----------------------------------------------+
|  Ctrl (0x3)   |                                               |
+-+-+-+-+-+-+-+-+                                               +
|                                                               |
|                  254-Byte Bloom Bit-Array                     |
|                       (2,032 Bits)                            |
|                                                               |
+---------------------------------------------------------------+
```
* **Standard Core Tuning ($m, n, k$):**
  * **Bit Array Size ($m$):** $2,032\text{ bits}$ ($254\text{ bytes}$).
  * **Transmitter Insert Window ($n$):** Hard-capped at the latest **$200$ messages** (Default 255b mtu, refer Table 7.2) from the local sequential transit index.
  * **Hash Iterations ($k$):** $7$.
  * **False-Positive Rate ($p$):** $\approx 0.73\%$.

---

#### Type `0x4`: STATE TREE Frame
Transmits a 3-tier hierarchical slice of a specific newsgroup's deterministic Prefix Merkle Trie. By default, nodes broadcast the root baseline (`Depth = 0x00`, `Bucket = 0x00000000`). In response to a `0x5` query, it transmits a deeper sub-tree slice.

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-----------------------------------------------+
|  Ctrl (0x4)   |     Newsgroup String (1 to 16 Bytes)          |
+-+-+-+-+-+-+-+-+                                               +
|                                                               |
+---------------+-----------------------------------------------+
| Tree Depth(1B)|         Target Branch / Bucket (4 Bytes)      |
+---------------+-----------------------------------------------+
|                                                               |
|               Symmetric Binary Merkle Trie Array              |
|                           (224 Bytes)                         |
|                                                               |
+---------------------------------------------------------------+
```
* **Tree Depth Level (1 Byte):** Starting depth index of the transmitted segment (`0x00` for global baseline).
* **Target Branch/Bucket (4 Bytes):** A 32-bit prefix identifying the parent branch coordinates in the 64-bit message-ID namespace (`0x00000000` for global baseline).
* **Symmetric Binary Merkle Trie Array (224 Bytes):** A contiguous block containing three consecutive tree layers below `Tree Depth Level`, where each node is a 4-byte (32-bit) truncated SipHash fingerprint:
  * **Relative Level + 0:** $8\text{ nodes} \times 4\text{B} = 32\text{ Bytes}$
  * **Relative Level + 1:** $16\text{ nodes} \times 4\text{B} = 64\text{ Bytes}$
  * **Relative Level + 2:** $32\text{ nodes} \times 4\text{B} = 128\text{ Bytes}$
* **Max Wire Footprint:** $246\text{ Bytes}$ (when `Group Size` $= 15$).

---

#### Type `0x5`: MERKLE-REQ Frame
An ultra-lean query requesting a deeper `Type 0x4` sub-tree expansion centered on a diverging branch detected during an archive audit. Nodes may also manually broadcast a `Type 0x5` at `Depth = 0x00` when entering a new physical location to solicit immediate archive states.

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-----------------------------------------------+
|  Ctrl (0x5)   |     Newsgroup String (1 to 16 Bytes)          |
+-+-+-+-+-+-+-+-+                                               +
|                                                               |
+---------------+-----------------------------------------------+
| Req. Depth(1B)|         Requested Target Bucket (4 Bytes)     |
+---------------+-----------------------------------------------+
```
* **Max Wire Footprint:** $22\text{ Bytes}$ (when `Group Size` $= 15$).

---

#### Type `0xE`: HAM BEACON Frame
Designed for amateur radio regulatory compliance (periodic 10-minute station identification, also unlocking higher transmit power limits on certain bands).

```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+---------------+-------------------------------+
|  Ctrl (0xE)   | Callsign Len  |    Callsign ASCII Payload     |
+-+-+-+-+-+-+-+-+---------------+                               |
|                     (Variable, 4 to 15 Bytes)                 |
+---------------------------------------------------------------+
|      [Optional] BLS-MinSig Public Key (96 Bytes)              |
+---------------------------------------------------------------+
```
* **Callsign Len (1 Byte):** Byte length of the station callsign ($4\text{ to }15\text{ bytes}$).
* **Optional Cryptographic Identity:** If 96 trailing bytes are present, they represent a **BLS-MinSig public key**. When advertised, the application layer can verify cryptographic authorship of `Type 0x1` messages signed with a trailing 48-byte BLS signature.

---

## 3. Core Protocol Operations & State Machines

### 3.1. Ingestion, Deduplication & Reactive Fast-Forwarding
When any `Type 0x1` (`DATA`) or `Type 0xA` (`COMPRESSED-DATA`) frame arrives:

1. **Header Inspection:** Extract the 8-byte `Message ID Hash`.
2. **Integrity & Deduplication Check:** Perform an $O(1)$ lookup against the local database/transit index.
   * If the hash **already exists**, immediately drop the packet without disk writes or rebroadcasting.
   * If the hash is **new**, verify payload integrity against the hash (unless hash verification is explicitly disabled on a low-CPU gateway), write the message to local storage, and register the ID in `transit.idx`.
3. **Reactive Fast-Forwarding (Optional Real-Time Flood):** To achieve low-latency multi-hop propagation for fresh traffic without waiting for Bloom sync cycles:
   * Schedule a pending retransmission using a randomized micro-jitter window:
     $$\text{Delay}_{\text{jitter}} = \text{Random}(200\text{ ms}, 800\text{ ms})$$
   * **Passive Channel Suppression:** While the jitter timer runs, monitor the medium. If the node hears neighboring peers rebroadcast the same 8-byte `Message ID Hash`, increment a local duplicate counter.
   * **Termination:** If the duplicate counter reaches the suppression threshold (default: **$2\text{ detections}$**), cancel the pending transmission to prevent a broadcast storm. If the timer expires below the threshold, transmit the frame.

```
                         [ INCOMING DATA FRAME (0x1 / 0xA) ]
                                          |
                        +-----------------+-----------------+
                        |                                   |
         (Hash NOT in Local Database)          (Hash ALREADY in Database)
                        |                                   |
                        v                                   v
          [ REAL-TIME FLOOD PHASE ]              [ SILENT DROP & PASSIVE ]
           - Commit to local storage.             - No rebroadcast.
           - Micro-Jitter (200–800 ms).           - Handled later via 0x3/0x4
           - Cancel if >= 2 peers echo.             anti-entropy if needed.
```

---

### 3.2. Static Entropy Compression Pipeline (`Type 0xA`)
Nodes supporting `Type 0xA` maintain an immutable, pre-shared Carryless Range Coder frequency table in flash memory optimized for conversational plain text. No dictionary data is ever sent over the air.

1. **Assemble:** Concatenate the raw `Newsgroup` identifier and the message text payload.
2. **Compress:** Run the combined array through the static entropy encoder.
3. **Compaction Sieve (Length Validation):** Compare the compressed output length against the raw uncompressed length (and verify any user-configured minimum savings threshold, e.g., $10\%$).
   * If **smaller**, encapsulate in `Type 0xA` and transmit.
   * If **equal or larger** (e.g., pre-compressed files or high-entropy encrypted blocks), **abort compression**, fall back to `Type 0x1` (`DATA`), and transmit raw. This guarantees compression never expands a frame past the 255-byte MTU.

#### 3.2.1 Entropy Coding Rules

> #### Pre-Shared Static Carryless Range Coder Engine
> 
> 
> Nodes utilizing Type `0xA` (`COMPRESSED-DATA`) frames MUST use a deterministic, 32-bit **Carryless Byte-Renormalized Range Coder** (Subbotin variant) initialized with `low = 0x00000000`, `range = 0xFFFFFFFF`, `TOP = 0x01000000` ($2^{24}$), and `BOTTOM = 0x00010000` ($2^{16}$). The encoder and decoder MUST reference the immutable 257-symbol static probability model defined in 3.2.1.1 table, scaled to a cumulative total of $T = 16,384$ ($2^{14}$). Symbol `256` (`0x100`) is strictly reserved as an explicit End-of-Stream (`EOF`) sentinel appended immediately after the final payload byte prior to flushing the final 4 state bytes (`low`). Because all 256 byte values (`0x00`–`0xFF`) are assigned non-zero weights ($w_i \ge 1$), the coder natively supports arbitrary binary payloads and multi-byte UTF-8 sequences without escaping, while prioritizing conversational ASCII/UTF-8 text throughput. No probability tables or framing headers are transmitted over the air.

---

##### Recommended Static Symbol Frequency Table ($T = 16,384$)

###### Design Parameters for Arbitrary Binary + UTF-8/ASCII Text

1. **Total Cumulative Weight ($T = 16,384 = 2^{14}$):** Keeps every cumulative frequency inside a `uint16_t` (514 bytes total in Flash for `cum_freq[258]`) and allows `range / T` to be computed as a single bit-shift (`range >> 14`), avoiding 32-bit hardware division during decoding.
2. **Minimum Floor Weight ($w_i \ge 4$ for `0x00`–`0xFF`):** Assigning a floor of `4` (probability $4/16384 \approx 0.024\%$, or ~12 bits per byte) guarantees that arbitrary binary blobs, high-bit UTF-8 continuation bytes (`0x80`–`0xBF`), and UTF-8 leading bytes (`0xC2`–`0xF4`) encode cleanly without catastrophic expansion.
3. **UTF-8 Multi-Byte Boost:** UTF-8 leading bytes (`0xC3` for Latin-1 accented characters like `á, é, ç, ã, ü`, `0xE2` for symbols/punctuation, `0xF0` for emojis) and continuation bytes (`0x80`–`0xBF`) are weighted higher (`12`–`48`) than raw control bytes (`0x00`–`0x1F`) so non-English UTF-8 text still compresses well.
4. **Explicit `EOF` Symbol (`256`):** Given weight `16` (~10 bits overhead once per packet) so the decoder terminates at the exact byte length without needing an extra length field in the `0xA` header.

###### 3.2.1.1 Canonical C Array (`uint16_t gnsp_static_freq[257]`)

The weights below sum to **16,384** (`0x4000`):

```c
// GNSP Mode 0xA Canonical Static Symbol Weights (256 Byte Symbols + 1 EOF)
// Total sum = 16384 (2^14). Minimum byte weight = 4 (supports arbitrary binary/UTF-8).
const uint16_t gnsp_static_freq[257] = {
    // 0x00 - 0x0F: Control characters (0x09 TAB=32, 0x0A LF=180, 0x0D CR=24, others=4)
       4,    4,    4,    4,    4,    4,    4,    4,    4,   32,  180,    4,    4,   24,    4,    4,
    // 0x10 - 0x1F: Control characters (0x1C UFLD File Separator=16, others=4)
       4,    4,    4,    4,    4,    4,    4,    4,    4,    4,    4,    4,   16,    4,    4,    4,
    // 0x20 - 0x2F: SPACE(1650), !, ", #, $, %, &, ', (, ), *, +, ,, -, ., /
    1650,   36,   40,   20,   12,   12,   12,   48,   28,   28,   16,   16,  140,  110,  190,   64,
    // 0x30 - 0x3F: Digits '0'-'9' (tactical coords/timestamps), :, ;, <, =, >, ?
     120,  110,   95,   85,   80,   80,   75,   75,   75,   75,   64,   24,   12,   24,   12,   44,
    // 0x40 - 0x4F: '@', Uppercase 'A'-'O' (Callsigns, Newsgroup prefixes, Acronyms)
      28,  115,   55,   75,   65,  135,   45,   45,   60,   95,   20,   25,   65,   60,   95,   95,
    // 0x50 - 0x5F: Uppercase 'P'-'Z', [, \, ], ^, _
      55,   15,   85,   95,  110,   45,   30,   45,   20,   35,   15,   16,   12,   16,    8,   48,
    // 0x60 - 0x6F: '`', Lowercase 'a'-'o' (Core conversational & newsgroup body)
       8,  780,  155,  290,  380, 1180,  210,  195,  480,  690,   28,   85,  410,  255,  670,  740,
    // 0x70 - 0x7F: Lowercase 'p'-'z', {, |, }, ~, DEL
     210,   18,  590,  630,  860,  295,  110,  185,   26,  180,   16,   12,   12,   12,   12,    4,
    // 0x80 - 0x8F: UTF-8 Continuation Bytes (boosted for multi-byte UTF-8 text)
      16,   16,   16,   16,   16,   16,   16,   16,   16,   16,   16,   16,   16,   16,   16,   16,
    // 0x90 - 0x9F: UTF-8 Continuation Bytes
      14,   14,   14,   14,   14,   14,   14,   14,   14,   14,   14,   14,   14,   14,   14,   14,
    // 0xA0 - 0xAF: UTF-8 Continuation Bytes (Latin-1 diacritics & common symbols)
      20,   20,   20,   20,   20,   20,   20,   20,   20,   24,   20,   20,   20,   24,   20,   20,
    // 0xB0 - 0xBF: UTF-8 Continuation Bytes
      16,   16,   16,   16,   16,   16,   16,   16,   16,   16,   16,   16,   16,   16,   16,   16,
    // 0xC0 - 0xCF: UTF-8 2-Byte Leaders (0xC2, 0xC3 Latin-1 Accents boosted)
       4,    4,   24,   48,    8,    8,    6,    6,    6,    6,    6,    6,    6,    6,    6,    6,
    // 0xD0 - 0xDF: UTF-8 2-Byte Leaders (Cyrillic/Greek/Arabic ranges)
       6,    6,    6,    6,    6,    6,    6,    6,    6,    6,    6,    6,    6,    6,    6,    6,
    // 0xE0 - 0xEF: UTF-8 3-Byte Leaders (0xE2 punctuation/symbols boosted)
       6,    6,   24,    6,    6,    6,    6,    6,    6,    6,    6,    6,    6,    6,    6,    6,
    // 0xF0 - 0xFF: UTF-8 4-Byte Leaders (0xF0 emojis) & Raw Binary High Bytes
      16,    4,    4,    4,    4,    4,    4,    4,    4,    4,    4,    4,    4,    4,    4,    4,
    // 0x100 (256): Mandatory End-of-Stream (EOF) Sentinel
      16
};

```

###### Bit-Cost Characteristics of This Table

* **Common ASCII Text (`' '`, `'e'`, `'t'`, `'a'`, `'o'`, `'i'`, `'n'`):** Encodes at **3.3 to 4.6 bits/character** (~42–55% compression on standard conversational text and newsgroup names).
* **Tactical Data (Digits, Callsigns, `.`, `-`, `/`, `:`):** Encodes at **5.8 to 7.2 bits/character** (still yields ~15–25% savings on coordinates, URLs, and timestamps).
* **UTF-8 Accented Characters (e.g., `ã`, `ç`, `é` = 2 bytes `0xC3 0xA3`):** Encodes in ~18.1 bits total (~2.26 bytes) instead of blowing up to 3–4 bytes.
* **Arbitrary Binary / Encrypted Bytes:** Worst-case cost for a floor-weight byte (`w = 4`) is $-\log_2(4 / 16384) = \mathbf{12\text{ bits}}$ (1.5x expansion). Whenever a payload contains high-entropy binary data, the Compaction Sieve (Section 3.6.B) immediately detects that the output exceeds the raw input length and aborts cleanly to `Type 0x1` raw delivery.
---

### 3.3. Global Fast-Transit Sync (`Type 0x3` Bloom Mode)

#### 3.3.1. Sender Construction
1. Allocate a zeroed $m$-bit array ($2,032\text{ bits}$ / $254\text{ bytes}$ in core mode).
2. Read the most recent **$n = 200$** SipHash-64 Message IDs from `transit.idx`.
3. Split each 64-bit ID into two 32-bit unsigned integers ($h_1, h_2$) and set $k = 7$ bit positions via double-hashing:
   $$p_i = (h_1 + i \cdot h_2) \bmod m \quad \text{for } i \in \{0, \dots, k-1\}$$
4. Broadcast the resulting `Type 0x3` frame.

#### 3.3.2. Receiver Evaluation & The 1.5x Over-Scan Rule
To heal out-of-order message arrivals near the 200-message rolling boundary, receivers perform an asymmetric **1.5x Over-Scan**:
1. Read up to the last **$300$** local Message IDs ($1.5 \times n$) from `transit.idx`.
2. Test every local ID against the incoming 200-message Bloom filter:
   * **Definite Absence (Push Trigger):** Because Bloom filters have a $0\%$ false-negative rate, if *any* bit $p_i = 0$, the sender definitively lacks that message (even if it sits at position #280 locally). Queue the missing `Type 0x1` or `Type 0xA` frame for transmission, applying a macro-scale backoff delay ($\text{Delay}_{\text{calculated}} = \text{Random}(100\text{ ms}, T_{\text{backoff}})$) to prevent a **Synchronized Stampede** among peers.
   * **Probable Presence:** If all $k$ bits are `1`, suppress retransmission.
   * **Remote Surplus (Pull Escalation):** If the incoming filter's set-bit count (popcount) significantly exceeds the bits accounted for by matched local messages—or if the filter is saturated ($>50\%$ ones)—the sender holds unseen data. Escalate to **Section 3.4 (Merkle Tree Mode)** or issue a wildcard `Type 0x2` query.

#### 3.3.3. Adaptive Silence Suppression (The Heartbeat Rule)
To prevent channel saturation, nodes regulate `Type 0x3` broadcasts using a monotonic countdown timer governed by their node profile ($T_{\text{gw}} = 30\text{ s}$ for Gateways; $T_{\text{fn}} = 150\text{ s}$ for Full Nodes):
* **Timer Reset:** Upon receiving a valid `Type 0x3` frame whose Bloom filter matches the local transit database, immediately reset the local countdown timer to $T_{\text{gw}}$ or $T_{\text{fn}}$ without transmitting.
* **Transmission:** A node broadcasts its own `Type 0x3` frame *only* when its countdown timer reaches zero (indicating channel silence) or when a received `Type 0x3` filter reveals a synchronization mismatch.

#### 3.3.4. Cold-Start Bootstrapping
When an empty or newly initialized node powers on:
1. It listens for a neighbor's `Type 0x3` broadcast (or triggers immediately upon startup).
2. It constructs a **254-byte all-zero `Type 0x3` frame** and broadcasts it. All-zero Bloom frames are explicitly exempt from suppression timers and do not reset neighbor timers.
3. Listening neighbors recognize the empty state and immediately begin pushing recent `Type 0x1` / `Type 0xA` frames from their transit buffer (respecting local burst caps). Deep historical archives are restored later via `Type 0x4` sweeps.

---

### 3.4. Targeted Archive Reconciliation (`Type 0x4`, `0x5`, & `0x2`)
For subscribed newsgroups with **Distributed Storage Mode** enabled, deep historical gaps are healed via a multi-stage Merkle Trie descent:

1. **Baseline Broadcast:** Nodes periodically broadcast a `Type 0x4` (`STATE TREE`) frame for a subscribed newsgroup at `Depth = 0x00` and `Bucket = 0x00000000`.
2. **Passive Audit:** Receiving peers compute their local Merkle Trie for that newsgroup and compare it against the 224-byte payload. If all hashes match, the frame is silently dropped.
3. **Resolution Descent (`0x5` Query):** If a divergence is detected in the 32 leaves of `Relative Level + 2`, the observing node extracts the diverging `Depth` and `Bucket` prefix and transmits a `Type 0x5` (`MERKLE-REQ`) frame.
4. **Sub-Tree Expansion & Bystander Suppression:**
   * **Source Node Rule:** *Only* the node that transmitted the triggering `Type 0x4` frame MUST respond with a down-sampled `Type 0x4` frame stepped down by 3 tree tiers.
   * **Bystander Suppression Rule:** All other peers overhearing the `Type 0x5` frame MUST remain silent, even if they hold the requested data.
5. **Surgical Range Recovery (`0x2` Query):** Once the Merkle descent narrows a divergence to an un-branched terminal leaf range, the requesting node transmits a `Type 0x2` (`RANGE-REQ`) frame bounded by the leaf's exact lower and upper 64-bit IDs. The peer responds with the missing `Type 0x1`/`0xA` frames (capped by burst limits).
6. **Transaction Timeout ($T_{\text{req}}$) & Sign-Based Control Logic:**
   The dynamic request timeout is calculated as:
   $$T_{\text{req}} = (2 \times \text{Max\_Airtime\_of\_255\_Bytes}) + \text{Processing\_Margin}$$
   If $T_{\text{req}}$ expires without receiving a valid response, behavior depends on the configured sign of $T_{\text{req}}$:
   * **$T_{\text{req}} > 0$ (Adaptive Data Injection):** The requester assumes the remote peer is the one missing data in that range. Instead of repeating the `0x2` request, it actively pushes its own local messages within that exact ID range to force-heal the peer, then resumes from Step 3.
   * **$T_{\text{req}} = 0$ (Suppressed Watchdog):** Disables timeouts; the node waits indefinitely (used for deterministic scheduled downlinks).
   * **$T_{\text{req}} < 0$ (Explicit Retry Path):** Used by unidirectional or receive-only telemetry nodes. The node never injects data; instead, it decrements `max_tries` and retransmits the `Type 0x2` query until a reply arrives or `max_tries` hits zero.

---

## 4. Storage Architecture & Node Profiles

### 4.1. Fixed-Allocation Storage Files
To support 8-bit microcontrollers (e.g., ATmega328P with 2 KB RAM) alongside full Linux gateways, storage structures use static, compile-time bounds:
* **Transit Ring Buffer (`transit.idx` / RAM):** An append-only circular buffer storing exactly **300 SipHash-64 entries** ($1.5 \times n$). Once full, the pointer wraps and overwrites the oldest entry to preserve flash endurance. *Volatile RAM-Only Rule:* Gateways running purely in RAM without non-volatile backup SHOULD passively listen and ingest 200–300 frames upon boot before actively broadcasting `Type 0x3` frames to avoid advertising a false empty state.
* **Topic Archives (`<group_name>.idx`):** Per-newsgroup persistent indices storing long-term message histories and Merkle Trie state for `Type 0x4` / `0x5` synchronization.

### 4.2. Node Operational Roles
* **Gateway Nodes:** Bridge physical mediums (e.g., LoRa to Ethernet UDP) or act as high-elevation relays. They require minimal storage (only the 300-entry transit ring buffer) and operate with an aggressive `Type 0x3` heartbeat ($T_{\text{gw}} = 30\text{ s}$).
* **Full User Nodes:** Subscribe to specific newsgroups, store full historical archives, and actively participate in both `Type 0x3` transit sync ($T_{\text{fn}} = 150\text{ s}$) and `Type 0x4`/`0x5` Merkle healing.
* **Partial / Leaf Nodes:** Disable proactive `Type 0x3` and `Type 0x4` broadcasts to save battery/airtime, listening passively and issuing `Type 0x5` or `Type 0x2` queries only on demand.

---

## 5. Configuration & Tuning Parameters

Implementations expose the following core operational controls:

| Parameter | Default / Recommended Value | Description & Purpose |
| :--- | :--- | :--- |
| **Hash Function** | `SipHash-2-4` (Zero 128-bit key `0x00...` for public networks) | Generates 64-bit Message IDs. Gateways may optionally disable incoming hash verification to save CPU at the risk of cache pollution. |
| **Merkle Sync Opt-In** | Disabled (`false`) by default per group | New subscriptions default to `Type 0x3` fast-transit only. Users explicitly enable Distributed Storage Mode (`0x4`/`0x5`) per group to conserve flash/CPU. |
| **Fast-Forward Jitter** | $\text{Min: } 200\text{ ms}, \text{ Max: } 800\text{ ms}$ | Micro-jitter window for reactive flooding of newly discovered frames (suppressed after 2 peer echoes). |
| **Macro Backoff ($T_{\text{backoff}}$)** | $5,000\text{ ms}$ (Regional Radio)<br>$10\text{k–}20\text{k ms}$ (High-Density Crisis)<br>$0\text{–}100\text{ ms}$ (Wired UDP/AX.25) | Upper bound for $\text{Random}(100\text{ ms}, T_{\text{backoff}})$ delay when replying to `Type 0x3` gaps, preventing synchronized collisions. |
| **Silence Suppression ($T_{\text{supp}}$)** | $30\text{ s}$ (Gateway) / $150\text{ s}$ (Full Node) | Countdown timer for `Type 0x3` broadcasts; resets whenever a matching peer `Type 0x3` is heard. |
| **Burst Caps (`0x3` / `0x2`)** | $1\text{–}3$ msgs (`0x3`) / $2\text{–}5$ msgs (`0x2`) on LoRa; Unlimited on UDP | Maximum sequential `0x1`/`0xA` frames emitted in a single anti-entropy response burst. |
| **Compaction Threshold** | Enabled (e.g., $\ge 10\%$ size reduction) | Forces `Type 0xA` to fall back to `Type 0x1` if compression savings are negligible. |

---

## 6. Security & Network Integrity

* **Content-Addressed Corruption Immunity:** Because every frame carries its own 64-bit SipHash-64 digest, bit flips caused by RF noise or lossy UDP links immediately fail local hash verification. Corrupted frames are silently discarded and automatically healed during the next Bloom or Merkle cycle.
* **Cryptographic Authorship (Optional):** While the core protocol operates trustlessly over open broadcast channels, nodes can optionally bind messages to verifiable identities by broadcasting a 96-byte **BLS-MinSig public key** inside `Type 0xE` frames and appending a 48-byte BLS signature to `Type 0x1` payloads.
* **Quarantine & Anti-Spam Isolation:** Multi-part objects (Appendix A) are strictly quarantined until their full cryptographic digest locks, preventing unverified or malicious partial chunks from polluting the `Type 0x3` / `Type 0x4` gossip fabric.

---

## 7. Physical Layer Abstraction & Medium Adaptations

To maintain a single portable codebase across disparate transceivers, the GNSP state machine interacts exclusively with an abstract `GNSP_Link_Layer` driver.

### 7.1. Environmental Timing & MTU Capacity Matrices

#### Table 7.1: Environmental Timing Matrix
| Environment | Media Layer Example | Fast-Forward Jitter | Baseline $T_{\text{gw}}$ | Baseline $T_{\text{fn}}$ | Adaptive Timeout ($T_{\text{req}}$) |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **High-Speed Wired** | UDP Ethernet / Wi-Fi | $10\text{–}50\text{ ms}$ | $5\text{ s}$ | $15\text{ s}$ | $200\text{ ms}$ |
| **Short-Range Ad-Hoc** | BLE5 Extended Adv. | $50\text{–}200\text{ ms}$ | $15\text{ s}$ | $60\text{ s}$ | $1.5\text{ s}$ |
| **Terrestrial LPWAN** | LoRa PHY / AX.25 TNC | $200\text{–}800\text{ ms}$ | $30\text{ s}$ | $150\text{ s}$ | $5.0\text{ s}$ |
| **Acoustic Channels** | Underwater Modem | $2.0\text{–}8.0\text{ s}$ | $300\text{ s}$ | $1,500\text{ s}$ | $45.0\text{ s}$ |
| **Interplanetary** | Deep Space Net (DSN) | *Suppressed* | $3,600\text{ s}$ | $18,000\text{ s}$ | $\text{OWLT} \times 2.5$ |

#### Table 7.2: Anti-Entropy Capacity Scaling by Medium MTU
*(Assuming $p \approx 1\%$ Bloom false-positive rate at $9.6\text{ bits/element}$ with $k=7$, and $16\text{ messages/leaf}$ bucketing for Merkle Tries).*

| Physical Medium / Link Profile | Max Frame MTU | Max Protocol Tax | Wire Efficiency | Max Bloom Capacity ($p \approx 1\%$) | Max Merkle Resolution (64-bit IDs) | Max Merkle Resolution (32-bit Truncated) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **AX.25 Legacy Packet** | $128\text{ B}$ | $29\text{ B}$ | $77.34\%$ | $\approx 82\text{ msgs}$ | $\approx 192\text{ msgs}$ | $\approx 384\text{ msgs}$ |
| **BLE5 Extended Adv.** | $251\text{–}254\text{ B}$ | $29\text{ B}$ | $88.44\%$ | $\approx 185\text{ msgs}$ | $\approx 432\text{ msgs}$ | $\approx 880\text{ msgs}$ |
| **Standard LoRa PHY** | $255\text{ B}$ | $29\text{ B}$ | $88.62\%$ | $\approx 188\text{ msgs}$ | $\approx 448\text{ msgs}$ | $\approx 896\text{ msgs}$ |
| **Ethernet / Wi-Fi UDP** | $1,500\text{ B}$ | $29\text{ B}$ | $98.06\%$ | $\approx 1,225\text{ msgs}$ | $\approx 2,928\text{ msgs}$ | $\approx 5,872\text{ msgs}$ |
| **Ethernet Jumbo Frame** | $9,000\text{ B}$ | $29\text{ B}$ | $99.67\%$ | $\approx 7,475\text{ msgs}$ | $\approx 17,936\text{ msgs}$ | $\approx 35,872\text{ msgs}$ |
| **Super-Packet (DSN/Fiber)**| $65,536\text{ B}$ | $29\text{ B}$ | $99.95\%$ | $\approx 54,580\text{ msgs}$ | $\approx 131,008\text{ msgs}$ | $\approx 262,016\text{ msgs}$ |

---

### 7.2. Medium-Specific Driver Adaptations

#### 7.2.1. Ethernet / Wi-Fi UDP Driver
* **Port & Addressing:** Daemons bind to **UDP port `15100`** (`0x3AFC`) and broadcast to the local subnet (e.g., `255.255.255.255` or `192.168.4.255`).
* **Standard vs. Extended MTU Mode:** Nodes may adhere to the 255-byte core frame or scale datagrams up to the **1,500-byte Ethernet MTU** (expanding `Type 0x3` Bloom arrays to $1,499\text{ bytes}$ / $n = 1,199\text{ messages}$).
* **Cross-Media Gateway Truncation Rule:** When a gateway bridges an extended UDP `Type 0x1` frame ($>255\text{ bytes}$) onto a 255-byte wireless link (such as LoRa), it **MUST truncate trailing payload bytes at byte 255**. To preserve deduplication across media boundaries, the 8-byte Message ID Hash MUST be computed exclusively over the **first 255 bytes** of the frame.

#### 7.2.2. Raw LoRa PHY Driver
* **Channel Access:** Enforces Listen-Before-Talk (LBT) via hardware Channel Activity Detection (CAD).
* **Zero Framing Overhead:** GNSP frames map byte-for-byte directly into the LoRa FIFO payload registers, relying on LoRa's physical preamble and hardware CRC.

#### 7.2.3. Bluetooth LE 5 Extended Advertising (BLE5 EA)
* **Connectionless Broadcast:** Maps GNSP frames into non-connectable, undirected BLE5 Extended Advertising PDUs ($254\text{-byte}$ host controller ceiling).
* **Frame Adjustments:** `Type 0x4` ($246\text{ B}$) and `Type 0x5` ($22\text{ B}$) fit unmodified. For `Type 0x3` (`GLOBAL BLOOM`), the driver **MUST downscale the Bloom bit-array from $2,032\text{ bits}$ ($254\text{ B}$) to $2,024\text{ bits}$ ($253\text{ B}$)** so the complete frame equals exactly $254\text{ bytes}$.

#### 7.2.4. Amateur Radio (AX.25 Packet & HF Audio Digital Modes)
* **AX.25 UI Broadcast Mode:** Frames are placed directly in the Information field of AX.25 Unnumbered Information (UI) frames addressed to a shared network alias (e.g., `GNSP-0` or `NODES-0`), with the source set to the operator's licensed callsign.
  * `Type 0xE` (`HAM BEACON`) frames MUST be suppressed on AX.25, as layer-2 headers already satisfy station ID rules.
  * On legacy 128-byte MTU TNCs, `Type 0x3` Bloom arrays MUST scale down to $127\text{ bytes}$ ($n = 101\text{ messages}$).
* **Continuous HF Digital Modes (JS8Call, PSK63, VarAC, MT63):** Because soundcard streams lack packet boundaries, the HF driver **MUST prepend a 1-byte length prefix** to the start of every outbound transmission declaring the exact byte length of the following GNSP frame. This length byte is local to the audio link and MUST NOT be bridged to packetized mediums.

#### 7.2.5. High-Latency & Extreme Channels (Acoustic & Deep Space)
* **Underwater Acoustic Links:** Raw 254-byte Bloom filters saturate sub-kilobit acoustic channels. Acoustic drivers substitute raw bit-arrays in `Type 0x3` with a condensed list of 32-bit hash seeds representing local buckets, disable reactive fast-forwarding, and enforce multi-second jitter windows ($2.0\text{–}8.0\text{ s}$) so multipath sound echoes dissipate before transmission.
* **Deep Space Networks (DSN) Feed-Forward Pipeline:** Because One-Way Light Time (OWLT) spans minutes or hours, interactive `0x4`/`0x5` round-trips stall. During scheduled line-of-sight passes, DSN nodes emit a non-interactive **Interleaved Feed-Forward Burst** containing a `Type 0x3` Bloom summary, a `Type 0x4` Merkle slice, and buffered `Type 0x1`/`0xA` data frames back-to-back. The receiver reconciles its database in a single pass and queues a single, un-throttled `Type 0x2` (`RANGE-REQ`) for any remaining gaps to transmit on the next orbital window.

---

## 8. Operational Use Cases & Walkthroughs

The following scenarios illustrate how GNSP's state machines interact across real-world topologies.

### Use Case 1: Terrain Obstruction & Opportunistic Healing (Mountain Trail Mesh)
**Context:** Four hikers (Nodes A, B, C, and D) carry LoRa radios subscribed to the ASCII group `trail.ridge` ($11\text{ bytes}$, Control Nibble `0xA`).

1. **Initial Reactive Broadcast:** Hiker A posts `"Water cache is dry"`. Hiker A's node runs the Compaction Sieve (Section 3.2), compresses the payload into a `Type 0xA` frame, and broadcasts it.
2. **Micro-Jitter Flood & Suppression:** Hikers B and C receive the frame, verify its 64-bit hash, store it, and schedule a reactive fast-forward between $200\text{ ms}$ and $800\text{ ms}$. Hiker B draws $240\text{ ms}$ and rebroadcasts; Hiker C draws $610\text{ ms}$, hears Hiker B's echo (plus a nearby trail relay), hits the 2-echo suppression cap, and cancels its transmission. Hiker D is behind a granite ridge and misses the transmission entirely.
3. **Anti-Entropy Discovery (`0x3` Bloom):** Thirty seconds later, Hiker D crests the ridge. Hiker D's silence timer expires, and it broadcasts its `Type 0x3` `GLOBAL BLOOM` frame.
4. **Asymmetric Push Recovery:** Hiker B receives Hiker D's Bloom filter and tests its local `transit.idx` entries against it. Hiker A's message hashes to bit positions containing `0`s in Hiker D's filter. Hiker B applies a macro-backoff ($\text{Random}(100\text{ ms}, 5000\text{ ms})$) to avoid colliding with Hiker C, then pushes the `Type 0xA` frame.
5. **Convergence:** Hiker D ingests the message. On the next `Type 0x3` cycle, Hiker D's Bloom filter reflects `1`s for that Message ID, and all peers return to silence.

---

### Use Case 2: Cold-Start Node Joining an Active Urban Crisis Mesh
**Context:** A rescue volunteer arrives in a dense urban protest zone with a freshly powered-on node (empty storage) and sets $T_{\text{backoff}} = 15,000\text{ ms}$ to prevent channel saturation.

1. **Zero-Filter Solicitation:** Rather than waiting passively for deep Merkle audits, the volunteer's node immediately broadcasts a **254-byte all-zero `Type 0x3` frame** (Section 3.3.4).
2. **Collision-Spread Backfill:** Dozens of nearby nodes receive the all-zero filter and detect that the new node lacks all recent traffic. Instead of replying simultaneously (which would cause a Synchronized Stampede), each neighbor selects a random delay between $100\text{ ms}$ and $15,000\text{ ms}$ and respects the City-Wide Radio burst cap ($1\text{–}3\text{ messages}$ per trigger).
3. **Rapid Situational Awareness:** Within seconds, staggered `Type 0x1` and `Type 0xA` frames trickle into the volunteer's node. As the volunteer's node caches them, its subsequent `Type 0x3` broadcasts advertise the newly acquired hashes, automatically halting duplicate pushes from other neighbors.

---

### Use Case 3: Deep Historical Archive Sync After Multi-Day Isolation
**Context:** Two remote off-grid cabins (`cabin.log` group, Distributed Storage Mode enabled) are separated by a snowstorm that knocks down an intermediate repeater for 4 days. During the outage, Cabin Alpha logs 450 new entries—exceeding the 300-entry `transit.idx` Bloom window.

1. **Link Restoration & Bloom Saturation:** When the repeater returns, Cabin Alpha broadcasts a `Type 0x3` Bloom filter. Cabin Beta sees a heavily populated filter (`popcount` $>50\%$) that does not match its local index, signaling a remote surplus beyond the recent transit window.
2. **Merkle Baseline Audit (`0x4`):** Cabin Alpha's periodic archive timer fires, broadcasting a `Type 0x4` `STATE TREE` frame for `cabin.log` at `Depth = 0x00`, `Bucket = 0x00000000`.
3. **Tree Descent (`0x5` $\rightarrow$ `0x4`):** Cabin Beta compares the 224-byte Trie Array against its local Merkle tree, spots a hash mismatch in leaf #14 of `Relative Level + 2`, and transmits a 22-byte `Type 0x5` `MERKLE-REQ` targeting that exact bucket. Cabin Alpha responds with a deeper `Type 0x4` slice (stepping down 3 tiers), while the repeater node obeys the **Bystander Suppression Rule** and stays silent.
4. **Surgical Range Pull (`0x2`) & Timeout Healing:** Once Cabin Beta isolates the missing branches to specific 64-bit ID spans, it issues `Type 0x2` `RANGE-REQ` frames with the `0x10` (Compression Accepted) TLV. Cabin Alpha streams the missing 450 entries in throttled bursts. If Cabin Alpha *also* missed messages logged by Cabin Beta during the storm, Cabin Beta's `Type 0x2` timeout ($T_{\text{req}} > 0$) triggers **Adaptive Data Injection**, pushing Cabin Beta's missing entries back to Cabin Alpha.

---

### Use Case 4: Cross-Media Bridging (LoRa Field Nodes to Ethernet Backbone)
**Context:** A dual-interface Gateway bridges a 915 MHz LoRa tactical mesh ($255\text{ B}$ MTU) to a local Ethernet LAN ($1,500\text{ B}$ Extended MTU) running UDP port `15100`.

1. **Inbound LoRa to Ethernet:** A field sensor transmits a 140-byte `Type 0x1` frame over LoRa. The Gateway verifies its SipHash-64 ID, caches it in its 300-entry transit buffer, and immediately forwards it to `255.255.255.255:15100` with zero backoff ($T_{\text{backoff}} = 0\text{ ms}$ on Ethernet).
2. **Outbound Ethernet to LoRa Truncation:** A dispatch operator on the Ethernet LAN posts a 900-byte bulletin in `Type 0x1` Extended MTU mode. When bridging this frame onto LoRa, the Gateway truncates the payload at byte 255. Because the 8-byte Message ID Hash was calculated strictly over the **first 255 bytes**, LoRa nodes still validate the hash cleanly and deduplicate the frame against future transmissions.

---

## 9. Comparative Architectural Analysis

Unlike session-centric mesh routing protocols (such as Meshtastic or MeshCore), GNSP eliminates routing tables and hop limits in favor of eventual database consistency.

```
[Meshtastic]  ----> Real-Time Managed Flood (Instant relaying, 7-hop cap)
[MeshCore]    ----> Structured Source Routing (Static infrastructure paths)
[NASA DTN]    ----> Custody-Transfer Store-and-Forward (Bundle Protocol v7)
[GNSP]        ----> Hybrid Anti-Entropy Replication (Opportunistic flood + Merkle healing)
```

| Architectural Vector | Meshtastic | MeshCore | NASA DTN (BPv7 / LTP) | GNSP |
| :--- | :--- | :--- | :--- | :--- |nd hop limits in favor of eventual database consistency.

| **Routing Topology** | Managed Flood (Dynamic P2P) | Source Routing / Hierarchical | Schedule-Aware Bundle Routing | None (Content-Addressed Gossip) |
| **Primary Constraint** | RF Airtime Availability | Link-Path Integrity | Line-of-Sight Windows & OWLT | Local Non-Volatile Storage |
| **Hop-Limit Boundary** | 7 Hops (Hard-Capped) | 64 Hops | Custody-Managed Hops | Infinite (Eventually Consistent) |
| **Collision Mitigation** | Adaptive SNR Jitter | Fixed Infrastructure Slots | Ephemeris Link Scheduling | Micro-Jitter + Bloom Suppression |
| **Partition Behavior** | Live packets drop immediately | Fails until path rebuilds | Persistent custody queuing | Normal state; heals via Merkle Trie |
| **Target Application** | Synchronous Tactical Chat | Managed Metro Grid SMS | Interplanetary Telemetry | Decentralized Bulletin & File Sync |

---

## Appendix A: Application-Layer File Hosting & Streaming

This appendix defines standard application-layer conventions for chunking, validating, and linking multi-part binary files over the core GNSP transport.

### A.1. Content-Derived Namespace Allocation
Rather than polluting human-readable forums with raw file chunks, files use a **Group-as-a-Container** model:
* **Container Group ID:** The 16-byte `Newsgroup` field (`Group Size` nibble `0xF`) is populated with the raw **128-bit SipHash-4-8 digest** of the complete file.
* **Public vs. Private Keys:** Public files use a zero-filled 128-bit initialization key (`0x00...00`). Access-controlled files use a random 128-bit key shared out-of-band alongside the file digest.

### A.2. Segment Indexing & Chunk Geometry
File chunks are carried inside standard `Type 0x1` or `Type 0xA` payloads using a 4-byte Big-Endian **Segment Index** immediately following the 16-byte Container Group ID:

```
+---------------+-----------------------------------------------+
|  Ctrl (0x1)   |          Message ID Hash (8 Bytes)            |
+---------------+-----------------------------------------------+
|       SipHash-128 File Container Identifier (16 Bytes)        |
+---------------------------------------------------------------+
| Segment Index (4 Bytes, Big-Endian)                           |
+---------------------------------------------------------------+
| Binary File Chunk Data (Remaining Available Bytes)            |
+---------------------------------------------------------------+
```
* **Addressable Capacity:** A 32-bit index supports up to $2^{32} = 4,294,967,296$ chunks:
  * **Standard $255\text{ B}$ MTU ($226\text{ B}$ chunk):** $\approx 970.66\text{ GB}$ max file size.
  * **Extended $1,500\text{ B}$ UDP MTU ($1,471\text{ B}$ chunk):** $\approx 6.31\text{ TB}$ max file size.

### A.3. Index `0` Manifest Frame & Binary TLV Schema
`Segment Index 0x00000000` is strictly reserved for the **File Metadata Manifest** and MUST NEVER carry raw file data (even a 10-byte file requires Index `0` for metadata and Index `1` for data). Index `0` payloads contain compact 1-byte Tag / 1-byte Length TLV records:
* `0x01` **File Size (8 Bytes):** 64-bit unsigned integer declaring total file byte length.
* `0x02` **Display Name (1–64 Bytes):** UTF-8 human-readable filename.
* `0x03` **Deep Verification Hash (32 Bytes):** Full `SHAKE256` digest of the assembled file.
* `0x04` **Media MIME Type (2 Bytes):** 16-bit **IANA CoAP Content-Format ID (RFC 7252)** (defaults to `0x0013` raw binary stream).

### A.4. File Transfer Optimization Modes
* **Selective Metadata Isolation (Constrained Links):** When a node holding a file receives a broad `Type 0x2` `RANGE-REQ` for that file's Container ID over LoRa or HF, it **MUST transmit only the Index `0` Manifest frame first**. This lets the requester learn the file size and hashes without saturating the channel, scheduling targeted chunk requests afterward.
* **Aggressive Blast Mode (Unrestricted / Scheduled Links):** Over Ethernet UDP or DSN windows, a requester may issue a `Type 0x2` query spanning `0x00000000` to `0xFFFFFFFF` with Burst Control `0xFF`. Hosting nodes bypass standard burst caps and pipeline all chunks sequentially, while receivers bypass `transit.idx` for chunks $\ge 1$ so bulk transfers do not evict urgent text messages from the transit cache.

### A.5. Quarantine & Cryptographic Lock (Anti-Spam)
1. **Staging Quarantine:** Incoming file chunks are held in an unverified staging cache indexed by their 4-byte segment number. Conflicting chunks for the same index are retained side-by-side.
2. **Combinatorial Validation & Lock:** Once all expected indices arrive, the receiver validates the assembled stream against the 128-bit SipHash-4-8 Container ID (and `BLAKE3` hash). Validated combinations transition to **LOCKED**, commit to permanent storage, and purge conflicting rogue chunks.
3. **Zero-Spam Replication Bound:** Nodes MUST NOT advertise file chunks in outgoing `Type 0x3` Bloom filters or `Type 0x4` Merkle Tries until the entire file container reaches the **LOCKED** state.

### A.6. Inline Conversational File Links (UFLD)
To embed file attachments inside conversational text messages without breaking UTF-8 parsers, applications use the non-printable ASCII File Separator byte **`0x1C`** as an inline boundary marker:

```
+---------------+-----------------------------------------------+
| Anchor (1B)   | Index 0 Message ID Hash (8 Bytes)             |
|    [0x1C]     |                                               |
+---------------+-----------------------------------------------+
| Total File Size (8 Bytes, Big-Endian)                         |
+---------------------------------------------------------------+
| Name Len (1B) | Variable-Length UTF-8 Display Name            |
+---------------+-----------------------------------------------+
```
* **Feed-Forward Index `0`:** When broadcasting a message containing a UFLD marker, the sender SHOULD immediately append the `Index 0` Manifest frame in the same transmission burst when link budgets allow, enabling instant metadata resolution without a round-trip `Type 0x2` fetch.
* **Late-Binding MIME Rendering:** Receiving UIs render text preceding `0x1C` immediately, display a generic file placeholder for the UFLD block, and update the icon/preview asynchronously once the `Index 0` Manifest (`Tag 0x04` CoAP MIME ID) is retrieved.
