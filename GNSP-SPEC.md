## Network Working Group Draft GNSP Group

Request for Comments: GNSP-01 May 2026\
Category: Experimental Standard Protocols: UDP Broadcast / LoRa Link Layer / Bluetooth LE / BLE5 EA / Ham Digital modes\
Gossip News Synchronization Protocol (GNSP)

### Status of this Memo

This document specifies an experimental protocol for decentralized, store-and-forward bulletin board replication over lossy, half-duplex, or broadcast-native mediums (Ethernet UDP Broadcast, LoRa PHY, Ham Digimodes).

## 1. Introduction & Core Philosophy

The Gossip News Synchronization Protocol (GNSP) is an asynchronous, content-addressed, eventually consistent replication protocol inspired by NNTP. It assumes nodes possess significant non-volatile storage (\>16 GB) but operate on highly constrained or shared broadcast mediums. GNSP fundamentally prioritizes local storage over network interactions.

Communication is strictly divided into two distinct execution strategies:

- **Reactive Broadcast (Push Phase):** Transmitting newly authored messages immediately to all listening peers in a single shot.
- **Anti-Entropy (Pull Phase):** Periodically exchanging compressed probabilistic states or deterministic tree summaries to identify and heal delta gaps across nodes.

To optimize network performance, the protocol splits data reconciliation into two distinct functional layers:

- **The Global Fast-Transit Layer (0x3):** A stateless, groupless, real-time message propagation conveyor belt that treats the entire network\'s message stream as a unified universe.
- **The Targeted Archive Layer (0x4 & 0x5):** A slow, per-group, deep-history reconciliation framework that replaces probabilistic limits with a deterministic, hierarchical Prefix Merkle Trie protocol.

## 2. Packet Serialization (Frame Geometry)

To ensure absolute compatibility between Ethernet UDP MTU limits and the strict 255-byte maximum physical payload hard-cap of LoRa radios, the GNSP frame is limited to a maximum of 255 bytes. All integer fields MUST be serialized in Big-Endian (Network) byte order. Any unallocated or reserved message bytes at the end of a structured framework are treated as local-only padding and MUST NOT be transmitted over the air to save bandwidth. This protocol assumes that the base layer controls the number of bytes transmitted/received. (if needed an implementation can add one extra byte at start with the full size of the msg transmited but this should not be bridged to other phys (udp/lora))

### 2.1. The Control Byte Structure

The first byte of every GNSP frame is the Control Byte, split evenly into two 4-bit nibbles:

```
  0   1   2   3   4   5   6   7
+---------------+---------------+
|  Message Type |   Group Size  |
+---------------+---------------+

```

* **Message Type (Bits 0-3):** A 4-bit unsigned integer defining the frame variant:

* `0x1`: DATA (Standard Message Payload)

* `0x2`: RANGE-REQ (Targeted Namespace Range Query)

* `0x3`: GLOBAL BLOOM (High-frequency groupless anti-entropy catalog sync)

* `0x4`: STATE TREE (Low-frequency, per-group Merkle historical hash audit)

* `0x5`: MERKLE-REQ (High-resolution sub-tree query)

* `0xA`: COMPRESSED-DATA Frame (Compressed standard Message Payload)

* `0xE`: HAM BEACON (Mandatory periodic callsign identification)

* **Group Size (Bits 4-7):** A 4-bit unsigned integer scaling factor mapping the length of the `news_group` ASCII string. Group names have a maximum length of 16 bytes. To optimize byte boundaries inside the 4-bit nibble space, the value is encoded with a 0-offset index: a raw nibble value of `0` represents a 1-byte string, while a value of `15` represents a 16-byte string. A group name length of 0 bytes is invalid and explicitly prohibited.

### 2.2. Frame Type Definitions

#### Type 0x1: DATA Frame

Used to propagate actual content. Every message is explicitly content-addressed via its 64-bit ID hash. Its recomended that the first 8 bytes of the Main message payload to be used as unix time.

```
+---------------+-----------------------------------------------+
| Ctrl (Type:1) |            Message ID Hash (8 Bytes)          |
+---------------+-----------------------------------------------+
| Newsgroup String (Variable, 1 to 16 Bytes defined by Ctrl)    |
+---------------------------------------------------------------+
| Main Message Payload (Remaining available bytes, up to 246B)  |
+---------------------------------------------------------------+

```

#### Type 0x2: RANGE-REQ Frame

An explicit query transmitted by a node to pull missing message datasets isolated during an archive tree resolution pass. Instead of requesting a single discrete hash, it defines a rigid, upper-and-lower bounded span within the 64-bit message-id namespace scoped to a specific newsgroup (or globally via wildcard).

```
+---------------+-----------------------------------------------+
| Ctrl (Type:2) | Newsgroup String (Variable, 1 to 16 Bytes)    |
+---------------+-----------------------------------------------+
|            Surgical Range Lower Bound ID (8 Bytes)            |
+---------------------------------------------------------------+
|            Surgical Range Upper Bound ID (8 Bytes)            |
+---------------------------------------------------------------+
| Optional TLV Extensions (0 to remaining MTU bytes)            |
+---------------------------------------------------------------+
```

* **Group Size (Bits 4-7 of Initial Ctrl):** Standard 4-bit unsigned integer defining the length of the `Newsgroup String` (1 to 16 bytes, using the 0-offset index where `0` = 1 byte and `15` = 16 bytes).

* **Newsgroup String (1 to 16 Bytes):** Placed immediately after the initial Control Byte, specifying the target `news_group` identifier.

  * **Note (Wildcard / Match-All):** Setting the `Group Size` nibble to `15` (16 bytes) and filling the `Newsgroup String` with `0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF` (sixteen `0xFF` bytes) acts as a match-all wildcard, instructing the receiving peer to search across all groups within the full 64-bit message-id namespace.

* **Surgical Range Lower Bound ID (8 Bytes):** A 64-bit big-endian unsigned integer defining the inclusive lower cryptographic boundary.

* **Surgical Range Upper Bound ID (8 Bytes):** A 64-bit big-endian unsigned integer defining the inclusive upper cryptographic boundary.

* **Optional TLV Extensions (Trailing):** Any bytes transmitted after the 8-byte Upper Bound ID are optional and MUST be parsed as a sequence of compact Type-Length-Value (TLV) records. Each TLV record begins with a 1-byte header split into two 4-bit nibbles:

```
  0   1   2   3   4   5   6   7
+---------------+---------------+
|   TLV Type    |  Value Length |
+---------------+---------------+
|      Value (0 to 15 Bytes)    |
+-------------------------------+
```

* **TLV Type (Bits 0-3):** A 4-bit unsigned integer identifying the extension option. Unrecognized TLV types MUST be safely skipped by advancing `Value Length` bytes.

* **Value Length (Bits 4-7):** A 4-bit unsigned integer (`0` to `15`) specifying the exact byte length of the `Value` payload that immediately follows the TLV header byte.

**Defined TLV Types:**

* **`0x10` — Compression Accepted (1 Byte Total, `Value Length = 0`):**

  * **Header Byte:** `0x10` (`Type = 0x1`, `Length = 0`).

  * **Value:** None (0 bytes).

  * **Semantics:** A boolean presence flag. If this TLV is present in the frame, the requesting node accepts compressed streams and the receiver may respond using Type `0xA` (`COMPRESSED-DATA`) frames. If omitted, the receiver MUST respond using only Type `0x1` (`DATA`) raw payloads.

* **`0x21` — Burst Control (2 Bytes Total, `Value Length = 1`):**

  * **Header Byte:** `0x21` (`Type = 0x2`, `Length = 1`).

  * **Value (1 Byte):** An 8-bit unsigned integer (`0` to `255`) directly specifying the maximum number of sequential frames to return in the response burst (`0x00` or `0xFF` = Unlimited, `1`–`254` = exact frame count cap).

  * **Semantics:** Sets the maximum sequential frame cap for the response stream. When omitted, receivers default to local medium limits.

* **Wired Payload Size:** 1 Byte Control Header + 1 to 16 Bytes Newsgroup String + 8 Bytes Lower Bound ID + 8 Bytes Upper Bound ID + $N$ Bytes Optional TLVs. The base wire footprint is 18 to 33 bytes (plus 1 byte for Compression Accepted and/or 2 bytes for Burst Control).

* **Medium-Aware Execution Limits:** Retransmissions triggered by a RANGE-REQ frame are hardware-medium aware. Listening peers serving data over high-throughput interfaces like UDP Broadcast may transmit all matching messages found in the sequence. Peers operating over constrained LoRa, HF, or high-power amateur digital modes MUST throttle execution, only broadcasting the first match or a tightly limited subset of matching content-hashes to protect airtime, local node settings override burst request.

#### Type 0x3: GLOBAL BLOOM Frame

Features zero topic or context overhead, prioritizing pure mathematical array resolution. It represents a snapshot of the latest unique messages that have crossed a node\'s sector, transforming all peers into blind transit routers.
```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-----------------------------------------------+
|  Type (0x3)   |                                               |
+-+-+-+-+-+-+-+-+                                               |
|                                                               |
|                  254-Byte Bloom Bit-Array                     |
|                       (2032 Bits)                             |
|                                                               |
+---------------------------------------------------------------+
```
- Mathematical Tuning (m, n, k):

  - Bit Size ($m$): 2032 bits (254 bytes \* 8).
  - Transmitter Insert Window ($n$): Hard-capped at exactly 200 messages from the local sequential transit index.
  - Optimal Hash Iterations ($k$): 7.
  - False-Positive Rate ($p$): Approximately 0.73%.

#### Type 0x4: State Tree Frame

Represents an active slice of a newsgroup\'s Merkle tree. By default, it propagates the top layers of the archive. On explicit demand via a 0x5 request, it propagates a deeper local sub-tree mapping a specific target branch.
```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-------------------------------+
|  Type (0x4)   | Group Size(N) |     Newsgroup ASCII String    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  (Variable, 1 to 16 Bytes)    |
|                                                               |
+-------------------------------+-------------------------------+
|     Tree Depth Level (1B)     |   Target Branch/Bucket (4B)   |
+-------------------------------+-------------------------------+
|                                                               |
|               Symmetric Binary Merkle Trie Array              |
|                           (224 Bytes)                         |
|                                                               |
+---------------------------------------------------------------+
```
- **Tree Depth Level (1 Byte):** Starting depth index of the transmitted segment (0x00 for global baseline sync).

- **Target Branch/Bucket (4 Bytes):** A 32-bit big-endian prefix identifying the coordinates of the parent branch in the 64-bit message-id namespace (0x00000000 for global baseline sync).

- **Symmetric Binary Merkle Trie Array (224 Bytes):** A contiguous binary block containing three complete consecutive layers of hierarchical resolution branched directly below the Depth Level. Each tree node is stored as a 4-byte (32-bit) truncated cryptographic fingerprint (e.g., Siphash).

  - Relative Level + 0: 8 Nodes x 4 Bytes = 32 Bytes
  - Relative Level + 1: 16 Nodes x 4 Bytes = 64 Bytes
  - Relative Level + 2: 32 Nodes x 4 Bytes = 128 Bytes

- **Wired Payload Size:** 1 Byte Header + $(N+1)$ Bytes Newsgroup String + 1 Byte Tree Depth + 4 Bytes Target Bucket + 224 Bytes Trie Array. The maximum physical wire footprint is exactly 246 bytes when $N = 15$ (representing 16 bytes).

#### Type 0x5: MERKLE-REQ Frame

An ultra-lean query packet transmitted by a node upon detecting a fingerprint discrepancy inside a 0x4 frame layer, requesting a high-resolution 0x4 sub-tree response centered on the failing namespace coordinates. Its permitted that nodes manually trigger this on level 0 on a new location to try to sync its database.
```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-------------------------------+
|  Type (0x5)   | Group Size(N) |     Newsgroup ASCII String    |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+  (Variable, 1 to 16 Bytes)    |
|                                                               |
+-------------------------------+-------------------------------+
|   Requested Depth Level (1B)  |  Requested Target Bucket (4B) |
+-------------------------------+-------------------------------+
```
- **Requested Depth Level (1 Byte):** The precise tree depth level where the mismatch was discovered.
- **Requested Target Bucket (4 Bytes):** The 32-bit prefix index matching the specific diverging sub-branch leaf requiring expansion.
- **Wired Payload Size:** 1 Byte Header + $(N+1)$ Bytes Newsgroup String + 1 Byte Requested Depth + 4 Bytes Requested Target Bucket. The maximum physical wire footprint is exactly 22 bytes when $N = 15$ (representing 16 bytes).

#### Type 0xA: COMPRESSED-DATA Frame

The Type `0xA` frame provides an optimized transport pipeline for text-heavy environments (such as USENET-style feeds, urban protest chat groups, or tactical field logs) by wrapping contextual tracking headers and text payloads into a static-dictionary entropy coder.

The **8-Byte Message ID Hash remains strictly outside the entropy-encoded block**. This preservation ensures that resource-constrained edge routing systems or low-power nodes can perform rapid, $O(1)$ de-duplication lookups directly on raw packet bytes without consuming local processor cycles to decode mismatched payloads.
```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|  Type (0xA)   | Group Size(N) |                               |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+                               +
|                    Message ID Hash (8 Bytes)                  |
|                                                               |
+---------------------------------------------------------------+
|                                                               |
|             Entropy-Encoded Payload Block                     |
|         (Variable Length Stream, Maximum 246 Bytes)           |
|                                                               |
+---------------------------------------------------------------+
```
- **Message Type (Bits 0-3):** A 4-bit unsigned integer set to `0xA`.
- **Group Size (Bits 4-7):** A 4-bit unsigned integer scaling factor mapping the length of the binary or ASCII `news_group` identifier. Group names have a maximum footprint of 16 bytes. A raw nibble value of `0` maps to a 1-byte namespace, while a raw nibble value of `15` maps to a 16-byte namespace. A value of 0 bytes is strictly invalid.
- **Message ID Hash (8 Bytes):** A 64-bit big-endian unsigned integer representing the uncompressed cryptographic anchor for content-addressed lookup and deduplication.
- **Entropy-Encoded Payload Block (Variable, Max 246 Bytes):** A compressed bitstream containing the Newsgroup Identifier followed immediately by the Message Text String. Trailing local unallocated memory padding bytes MUST NOT be transmitted over the air.

#### Type 0xE: HAM BEACON Frame

Designed for regulatory compliance (e.g., periodic 10-minute station identification also enabling high power over LoRa).\
(Optional) If more 96 bytes are present, that is a BLS-MinSig key used to sign messages.\
If key is present application layer can confirm identity of 0x1 message thru last 48 bytes.
```
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+---------------+-------------------------------+
|  Type (0xE)   | Callsign Len  |    Callsign ASCII Payload     |
+-+-+-+-+-+-+-+-+---------------+                               |
|                     (Variable, 4 to 15 Bytes)                 |
+---------------------------------------------------------------+
```
## 3. Protocol Operation

How It Works in Practice (Trekking Mesh Example)

Four hikers on a mountain trail carry LoRa/mesh nodes subscribed to the trail.ridge group.
    Initial Broadcast: Hiker A posts "Water cache is dry" to trail.ridge. Hikers B and C receive it, but Hiker D is behind a ridge and misses the frame.
    Bloom Sync (Type 0x3): 30 seconds later, Hiker D clears the ridge and broadcasts a Type 0x3 Bloom filter.
    Recovery: Hiker B sees the 0 bits for Hiker A's message ID, knows Hiker D is missing it, and retransmits the message. Once Hiker D's next Bloom filter shows 1 bits for that ID, peers have the frame.

### 3.1. Network Transport Configuration

- **Port Mapping:** GNSP daemons SHOULD bind to and listen on UDP port 15100 (GNSP (ASCII - 68) to nibble = 0x3AFC).
- **Addressing:** Outbound frames are transmitted directly to the local subnet broadcast address (e.g., `255.255.255.255` or `192.168.4.255`)

### 3.2 Bloom Filter Mode (Probabilistic Set Reconciliation)

Bloom Filter Mode provides single-packet set discovery without session state, ideal for constrained links (128 B acoustic, 255 B LoRa) or as a fast pre-filter before Merkle Trie resolution.

#### 3.2.1. Bit-Array Construction (Sender)

To advertise a newsgroup's state, the sender allocates an $m$-bit zeroed array sized to fit within a single link-layer MTU:

1. **Stream Local Hashes:** Iterate through all local **SipHash-64** message IDs.
2. **Double-Hash Mapping:** Split each 64-bit ID into two 32-bit unsigned halves ($h_1, h_2$) and set $k$ bit positions without running extra cryptographic hashes:

$$p_i = (h_1 + i \cdot h_2) \bmod m \quad \text{for } i \in \{0, \dots, k-1\}$$


3. **Transmit (`Type 0x3`):** Pack the last 300 frames, hash count $k$, and raw bit array into a `Type 0x3` frame and broadcast.

#### 3.2.2. Verification & Sync Triggers (Receiver)

Upon receiving a `Type 0x3` frame, the receiver checks its local IDs against the incoming bit array:

* **Definite Absence (Push Trigger):** If any bit $p_i = 0$ for a local ID, the sender lacks that message. The receiver queues it for transmission (`Type 0x1` or `Type 0xA`), subject to local airtime limits.
* **Probable Presence:** If all $k$ bits are `1`, the sender likely has the message; suppress retransmission.
* **Remote Surplus (Pull Escalation):** If the incoming filter's set-bit count (popcount) noticeably exceeds the bits accounted for by matched local messages—or if the filter is saturated (>50% ones)—the sender holds unseen data. The receiver escalates to **Section 3.3 (Merkle Tree Mode)**.

### 3.3. De-duplication and Storage Pipeline

When a GNSP frame is received via the UDP socket:

1.  The engine reads the Message Type.
2.  If `Type == 0x1` (DATA), the engine extracts the 8-byte Message ID Hash.
3.  The engine performs a rapid index lookup on the local storage engine.
4.  If the hash is already present, the packet is immediately dropped; no processing, re-broadcasting, or disk-write occurs.
5.  If the hash is unique, the payload is appended to the local storage database under the designated `news_group`, if fast-forward is present add it to its queue.

### 3.4. Archive Tree Reconciliation State Machine

Long-term archive optimization executes in a multi-stage request-response loop that systematically narrows the data search window:

1.  **Baseline Synchronization:** Nodes periodically broadcast a `0x4` state frame configured to Tree Depth Level `0x00` and Target Bucket `0x00000000`.
2.  **Passive Evaluation:** Receiving peers calculate a matching local Merkle tree for the designated newsgroup. The local array is compared sequentially against the received 224-byte Trie Array. If all relative nodes match, the archives are considered perfectly consistent and the frame is silently dropped.
3.  **Resolution Descent:** If a node fingerprint divergence is detected within the 32 leaves of Relative Level + 2, the observing node extracts the corresponding Depth Level and Bucket prefix coordinates. It then transmits a `0x5` MERKLE-REQ frame targeting that specific block.
4.  **Sub-Tree Expansion:** The original transmitter of the preceding Type 0x4 frame MUST intercept the incoming Type 0x5 query, construct a localized Merkle tree restricted to the requested bucket prefix, and reply with a down-sampled Type 0x4 frame updating the Depth Level and Target Bucket fields. This steps the network\'s synchronization visibility downward by 3 full tree tiers. Bystander nodes possessing the dataset MUST remain silent during this exchange.
5.  **Surgical Recovery:** Once the resolution descent isolates a micro-gap to an un-branched terminal range, nodes bypass the tree layer and issue an updated Type `0x2` RANGE-REQ frame to trigger the final retransmission of the missing raw message content.
6.  **Timeout Override Loop:** In the event of a protocol timeout where no corresponding Type 0x1 (DATA) messages return within the requested ID range, the requesting node SHALL NOT repeat the passive request. Instead, it MUST transmit its own current local message database entries falling within that exact requested Type 0x2 range to actively force an anti-entropy update on the remote node, subsequently restarting execution from Step 3 (Resolution Descent).

### 3.5. ID 0x1 - Dual-Mode Namespace Layout Policy

To accommodate both high-level user navigation and raw Machine-to-Machine (M2M) communication speeds, the network layer supports two distinct configuration schemes inside the `Group Size` descriptor:

- **Real-Named ASCII Groups (User Space):** For standard USENET or wide-area forum exchanges, the Newsgroup space contains regular printable ASCII strings (e.g., `alt.news`, `mesh`). Because a larger group name naturally consumes byte space inside the static encoder window, selecting a larger group name proportionally decreases the maximum possible message size remaining for that specific frame.
- **Compact Binary Groups (Local Fast-Chat Space):** For low-overhead tactical street updates, emergency channels, or localized high-speed chat zones, the Newsgroup space is restricted to a compact 1 or 2-byte raw binary address (e.g., `0x00` through `0xFF`). This layout completely optimizes packet layout, leaving the maximum possible byte budget available for text payloads.

### 3.6. ID 0xA - Entropy Coding Execution Rules

#### A. Pre-Shared Static Weights Engine

Nodes utilizing Type `0xA` frames MUST maintain an immutable, pre-shared language model (rANS/tANS frequency table) optimized for standard plain-text conversational communication. The dictionary remains fixed in local non-volatile flash memory. Packets do not carry any tree or table overhead over the air.

#### B. The Compaction Sieve Procedure

Before routing or passing data to the link transmitter layer, power nodes (such as an ESP32, Raspberry Pi, or smartphone) MUST execute the following compression pipeline:
```
+--------------------------------------------------------+
| 1. Read Frame Array: [Binary Group ID] + [Raw Text]    |
+--------------------------------------------------------+
                           |
                           v
+--------------------------------------------------------+
| 2. Run Entropy Coder: Compress using Static Weights   |
+--------------------------------------------------------+
                           |
           (Evaluate Output Bitstream Length)
                           |
           +---------------+---------------+
           |                               |
  (Size < Raw Array Size)       (Size >= Raw Array Size)
           |                               |
           v                               v
+-----------------------+       +------------------------+
| 3. Set Type = 0xA     |       | 3. Abort Compression   |
|    Transmit Bitstream |       |    Set Type = 0x1      |
+-----------------------+       |    Transmit Raw Frame  |
                                +------------------------+
```
1.  **Assembly:** Read the raw sub-array containing the newsgroup identifier directly followed by the message text payload.

2.  **Execution:** Pass the stream through the local entropy encoder.

3.  **Length Validation:** Check the absolute length of the resulting bitstream.

    - If the compressed bitstream length is **smaller** than the uncompressed representation, write the compressed stream into the frame, assign the Message Type to `0xA`, and transmit.
    - If the compressed bitstream length matches or **exceeds** the uncompressed representation (such as an encrypted binary block or pre-compressed data), the local node MUST abort the compressed path, revert the Message Type to standard raw `0x1` DATA mode, and transmit the content completely raw. This explicit check prevents compression expansion from breaking the physical 255-byte link boundaries.

## 4. Hardware Abstraction Hooks

To run this identical code base seamlessly on top of transceiver hardware, the underlying Network Transport Layer MUST present a unified abstraction interface. The core state machine interacts only with the abstract `GNSP_Link_Layer`.

### 4.1. Medium-Specific Adaptations

- **Option A: Ethernet/Wi-Fi UDP Driver Implementation:** Frames are encapsulated directly into the UDP payload. Collision avoidance is handled implicitly by hardware Ethernet CSMA/CD or Wi-Fi 802.11 DCF. Fast rates for IDs 0x3 and 0x4 can be used.



- **Option B: Raw LoRa Hardware Driver Implementation:** The driver enforces Listen-Before-Talk (LBT) using LoRa hardware Channel Activity Detection (CAD). Because LoRa frames include physical-layer CRCs and preambles, the GNSP frame maps natively byte-for-byte directly onto the LoRa payload registers without requiring external framing envelopes (like AX.25).



- **Option C: AX.25 Broadcast Mode (Packet Radio/APRS):** For legacy VHF/UHF terminal node controllers (TNCs) and amateur packet radio infrastructure, GNSP frames are transmitted using AX.25 Unnumbered Information (UI) broadcast frames. The destination callsign MUST be set to an agreed-upon network identifier (e.g., `GNSP -0` or `NODES -0`), and the source callsign MUST match the licensed amateur station identifier. Because AX.25 provides native layer-2 framing, flags, and error checking, the 255-byte raw GNSP frame is embedded directly into the AX.25 Information field without additional encapsulation. (IDs 0xE does not need to be transmitted)



- **Option D: High-Attenuation / High-Frequency (HF) Digital Modes:** When operating over highly constrained, non-packet digital modes (such as PSK31/63, DominoEX, JS8Call, VarAC, MT63, or custom soundcard modems), data streams lack explicit packet-boundary markers. To resolve this, the network interface layer MUST prepend exactly 1 byte at the absolute start of the stream to declare the true serialized length of the incoming GNSP frame payload. This length byte allows receiving nodes to reliably isolate frame boundaries out of continuous audio demodulation buffers.



- **Option E: Bluetooth LE / BLE5 Extended Advertising (EA):** For localized off-grid ad-hoc mesh environments, GNSP frames map cleanly into BLE5 Extended Advertising Data payloads. By leveraging non-connectable, undirected advertising events, a node can broadcast a complete 254-byte frame inside a single over-the-air transmission without the pairing or connection overhead of standard attribute protocols, or 1500 MTU via standard chain.

## 5. Storage Architecture

To ensure compatibility with low-resource 8-bit hardware (e.g., ATmega328P with 2KB RAM), memory allocations are fixed at compile-time. Systems MUST implement two distinct file structures on their flash/SD storage.

### 5.1. The Transit Ring Buffer (transit.idx or in RAM)

Manages the global sequential transit index for Type `0x3` frames. To perfectly mirror the anti-entropy scanning mechanics and ensure a baseline for resolving edge delta anomalies, it stores a fixed sequence of exactly 300 hashes (matching 1.5X the transmitter\'s insert window size) in an append-only file. Once the 300-message capacity limit is reached, the file pointer wraps to the beginning, executing an overwrite of the oldest record to maintain sequential flash endurance. \
If data is only stored in RAM (no flash/nvram or browout backup) mostly like for gateway nodes, it should option to receive first 200 or 300 msgs before becoming active (send 0x3 msgs).

### 5.2. The Topic Archive (`<group_name>.idx`)

Manages long-term storage for specific user subscriptions, evaluated asynchronously via Type `0x4` tasks.

## 6. Peer Interaction & Anti-Entropy Synchronization Rules

Reconciliation uses a dual-sided push/pull system triggered entirely by the reception of Bloom filters or archive states.

### 6.1. The 1.5x Over-Scan Rule (Asymmetric Defense)

To prevent network desynchronization caused by out-of-order packet integration near the 200-message edge, the processing node MUST execute an over-scan policy:

- When generating a Type `0x3` frame, the transmitter is bounded to $n=200$ hashes.
- When evaluating an incoming Type `0x3` frame, the receiver reads its last 300 or less registered entries from `transit.idx`.
- The receiver passes all 300 or less hashes against the incoming 200-message filter.
- Because Bloom filters feature a 0% false-negative rate, any message that tests as 0 is definitively absent on the transmitter---even if it sits at historical position #280 on the receiver. The receiver immediately schedules a proactive Type `0x1` DATA push for that frame, naturally clearing edge anomalies.

### 6.2. Bootstrapping Protocol

When an isolated or empty node initializes:

1.  It listens for a neighbor's Type `0x3` global frame broadcast.
2.  It detects a tracking mismatch, sets a local bit-array of 254 bytes to all zeros, and broadcasts it. This is exempt of the 0x3 suppresion logic, and will not trigger the suppresion logic in other nodes.
3.  Neighbors receiving this all-zero filter realize the node possesses nothing within the current transit spectrum and immediately begin pouring sequential Type `0x1` DATA packets down to backfill the bootstrapping node.
4.  Deep historical restoration is handled later, at a lower priority, via targeted Type `0x4` bucket sweeps.\
    6. Peer Interaction & Anti-Entropy Synchronization Rules

#### 6.3. Adaptive Suppression and Asymmetric Timing (The Heartbeat Rule)

To prevent network self-congestion, nodes MUST implement adaptive timing rules based on their operational profile:

1.  Profile Cooldowns:

    - **Gateway Profile:** Baseline `0x3` broadcast interval set to Tgw = 30 seconds.
    - **Full Node Profile:** Baseline `0x3` broadcast interval set to Tfn = 150 seconds (5x suppression gap). Proactive transmission may be disabled entirely via local administrative configuration.

2.  **The Passive Reset Loop:** Every node maintains a monotonic countdown timer matching its profile baseline. Upon successful reception of any valid Type `0x3` GLOBAL BLOOM frame over the link layer matching the active network layer, the local node MUST immediately reset its countdown timer to its profile maximum Tgw or Tfn without transmitting. A node SHALL only broadcast its local Type `0x3` frame if its internal countdown timer successfully reaches zero, proving that the local radio domain has experienced total synchronization silence for the duration of its profile window. The node should not reset its timer if the received bloom filters does not match the current transit local database.

#### 6.4. Reactive Fast-Forwarding (Optional Optimization)

To minimize end-to-end network propagation latency for fresh content without waiting for a scheduled `0x3` Bloom filter sweep or a `0x4` Merkle synchronization cycle, nodes may optionally implement an automated reactive forwarding pipeline for transient messages.

#### A. Execution Logic

When a node receives a valid `0x1` (DATA) or `0xA` (COMPRESSED-DATA) frame, it extracts the 8-byte Message ID hash and cross-references it against its local transient tracking database. If the hash is **Not Found**, the packet is recognized as newly discovered infrastructure-free data rushing through the mesh. The node executes a multi-stage suppression check before committing local airtime:

1.  **Local Commit:** The raw block is written directly to the localized `transit.db` file and its index is updated.
2.  **Micro-Jitter Scheduling:** Rather than transmitting immediately and causing multi-node broadcast collisions, the node schedules a pending retransmission across a tight, randomized time-domain macro-grid:

$$\text{Delay}_{\text{jitter}} = \text{Random}(200\text{ ms}, 800\text{ ms})$$


3.  **Passive Channel Suppression:** While the jitter countdown timer is active, the node monitors the physical medium. If neighboring nodes (which selected shorter random jitter windows) rebroadcast the identical 8-byte Message ID, the local node increments an internal duplication counter.

#### B. Termination Rules

- **Suppression Cutoff:** If the duplicate counter meets or exceeds the local network threshold (Default: **2 independent detections**), the node flags the local geographic cluster as already covered. The pending fast-forward event is safely **cancelled**, conserving battery power and preventing a self-inflicted broadcast channel storm.
- **Flushing:** If the jitter timer expires and the duplicate counter remains below the threshold, the node keys its push-to-talk (PTT) line, flushes the raw payload frame back to the link abstraction layer, and returns to passive sleep.


```
                                  [ INCOMING FRAME ]
                                          |
                        +-----------------+-----------------+
                        |                                   |
         (Hash NOT in Local Database)          (Hash ALREADY in Database)
                        |                                   |
                        v                                   v
          [ REAL-TIME FLOOD PHASE ]              [ ANTI-ENTROPY PULL PHASE ]
           - Micro-Jitter (200-800ms)             - Suppressed by default.
           - Passive Channel Suppression.         - Bloom filter Anti-Entropy
           - Matches Meshtastic Speed.            - Merkle Trie Descent (0x4/0x5).
```
#### 6.5. Implementation/User defined controls

The user has control over a range of operational and compilation parameters to tailor the protocol daemon\'s behavior to specific physical layer properties, resource constraints, and storage intents.

- **Recomended hash:** The specific hash algorithm may be determined by the individual implementation. By default, SipHash-2-4 is recommended; for public mesh networks, a static zero-filled 128-bit shared key (0x00\...) should be utilized. Hardware-restricted gateway nodes may option to disable incoming hash verification to reduce computational overhead, though this must not be configured as the default state. While operating in this hash-transparent mode reduces processing load, it increases the node\'s vulnerability to transmission errors and out-of-sync cache pollution.
- **Archive Synchronization Toggling (Merkle Sync Opt-In):** By default, newly subscribed newsgroups operate strictly within the Global Fast-Transit Layer (`0x3`), treating historical data reactively. To conserve local CPU cycles and non-volatile flash wear, the execution of the Targeted Archive Layer (`0x4` State Tree and `0x5` MERKLE-REQ) is **disabled by default**. The user must explicitly toggle a group to Distributed Storage Mode to enable background hierarchical Merkle tree delta audits and deep historical archive healing.
- **Sequential Anti-Entropy Transmission Burst Caps:** Defines the maximum threshold of sequential `0x1` or `0xA` data frames a node is permitted to transmit in immediate response to a single `0x3` GLOBAL BLOOM filter gap detection or a `0x2` RANGE-REQ sweep. This parameter scales the network\'s behavior across diverse environments via the following baseline deployment profiles:

| Profile Mode | 0x3 Response Limit | 0x2 Range Request Limit | Core Operational Focus |
| :--- | :--- | :--- | :--- |
| City-Wide Radio (Default) | 1--3 Messages | 2--5 Messages | Enforces strict airtime politeness; relies on small random windows and aggressive suppression to prevent unslotted ALOHA mesh collapse. |
| Ethernet / Wi-Fi UDP | Unlimited | Unlimited | Maximizes high-bandwidth pipes; flushes all missing delta-packet sequences instantly without collision fear. |
| Deep Space Network (DSN) | Full Sliding Window | Maximized Range | Maximizes data throughput per line-of-sight window; pushes data aggressively to compensate for hours of propagation latency. |
| Underwater Ultrasound | 1 Message | 1 Message | Prioritizes extreme power saving and sound-deadening; minimizes time-on-water to dodge severe acoustic multipath echo distortion. |

- **Adaptive Silence-Suppression Baseline ($T_{supp}$):** Sets the duration of the passive monitoring countdown window. If a node detects a valid neighbor `0x3` bloom broadcast within this timeline, it suppresses its own upcoming sync transmission.

  - *Default (Full Ground Node):* 150 Seconds.
  - *Default (Elevated Gateway Node):* 30 Seconds.

- Macro-Scale Random Backoff Boundary ($T_{backoff}$):

  Defines the maximum upper limit (expressed in milliseconds) for the protocol\'s anti-collision jitter engine.

  **The Problem it Solves:** In a store-and-forward gossip network, specific network-wide triggers---such as an Elevated Gateway broadcasting a new `0x3` GLOBAL BLOOM filter---occur at an exact millisecond timestamp. If multiple ground nodes receive this filter simultaneously, parse it, and find they are missing the same message, they will naturally try to reply at the exact same moment. This creates a highly destructive event known as a **Synchronized Stampede**, causing immediate packet collisions over half-duplex links (like LoRa or HF digital modes) where Listen-Before-Talk (LBT) mechanisms cannot react fast enough.

  **The Mechanism:** To prevent this, every node is required to artificially delay its outbound transmission when responding to a network state event. Before a packet is sent to the physical layer, the node seeds a pseudo-random number generator to select a dynamic delay value uniformly distributed between a minimum buffer baseline and this user-defined ceiling:

  $$\text{Delay}_{\text{calculated}} = \text{Random}(100\text{ ms}, T_{backoff})$$

  By slicing the time domain into a wide, unpredictable macro-grid, nodes spread their transmissions across a broad window. If Node A randomly picks a $450\text{ ms}$ delay and Node B randomly picks a $3200\text{ ms}$ delay, their $420\text{ ms}$ LoRa frames pass through the air completely sequentially rather than overlapping.

  Configuration Guidelines:

  The value of $T_{backoff}$ represents a direct engineering trade-off between **network propagation speed (latency)** and **collision avoidance (reliability)**. The user can adjust this boundary based on their operating deployment environment:


```
Timeline Distribution Example (With T_backoff set to 10,000 ms)
+-----------------------------------------------------------------------+
|  Node A Tx   |            |  Node C Tx   |            |  Node B Tx   |
| (Slot: 450ms)|            | (Slot:3200ms)|            | (Slot:7100ms)|
+-----------------------------------------------------------------------+
     |                           |                           |
     v                           v                           v
 [420ms Airtime]             [420ms Airtime]             [420ms Airtime]
```

- **High-Density / Crisis Profiles (e.g., Protest Zones, Urban Rallies):** Set to a high threshold, such as `10000` *to* `20000` *(10 to 20 seconds)**. When hundreds of nodes occupy the same street block, maximizing the time-domain spread is critical to preventing channel saturation, even if it means updates take a few extra seconds to ripple through the crowd.
- **Standard Regional Radio Profiles (Default):** Set to `5000` *(5 seconds)**. This provides a balanced baseline, offering sufficient statistical separation for medium-sized local talking clusters while maintaining snappy multi-hop forwarding speeds.
- **High-Throughput Wired Profiles (Ethernet / Wi-Fi UDP /** **AX25**):** Set to `0` *to* `100` *(0 to 0.1 seconds)**. Because wired networks operate with hardware-level collision detection (CSMA/CD) and negligible serialization delays, macro-scale backoffs are unnecessary and can be safely bypassed to facilitate instantaneous synchronization.
- **Fallback Compaction Threshold:** A user-configurable boolean flag determining whether the Type `0xA` entropy coder should fall back to Type `0x1` raw delivery if the compressed output size savings do not meet a minimum percentage threshold (e.g., minimum 10% reduction).
- **Fast Forward jitter time:** Default min = 200ms, max = 800ms
- Timing and Timeout Control Matrix:

> The transaction timeout window ($T_{req}$) is dynamically calculated based on the physical limits of the underlying transmission medium. The duration MUST accommodate the round-trip serialization delay of a maximum length frame plus local baseband processing overhead:
>
> $$\text{Timeout} = (2 \times \text{Max\_Airtime\_of\_255\_Bytes}) + \text{Processing\_Margin}$$

#### Operational Bounds

- **Standard Ethernet/UDP:** $$\approx 500\text{ ms}$$
- **High-Speed LoRa (e.g., SF7):** $$\approx 2000\text{ ms}$$
- **Interplanetary DSN (Mars Tracking):** $$\approx 8 \text{ to } 44\text{ minutes}$$ (Ephemeris-calculated RTLT)

#### Timeout Execution Paths (Sign-Based Control Logic)

> Upon the expiration of $T_{req}$ without receiving a valid matching Type 0x1 payload response, the internal state machine evaluation behavior is determined by the configured timeout value property:

1.  **Positive Lifetime Status ($$\text{Timeout} \> 0$):** *Adaptive Data Injection Path.* The node assumes an un-reconciled cache delta. It bypasses further handshakes and pushes its own local message content (or localized Type 0x4 tier branch) matching the requested block index range to force-heal the remote node.
2.  **Null Status ($$\text{Timeout} = 0$):** *Suppressed Timeout Path.* The transaction watchdog is completely disabled. The node will wait indefinitely for a response frame, intended for highly deterministic scheduled downlinks.
3.  **Negative Status ($\text{Timeout} < 0$):** Explicit Retry Path. Intended for non-generating receiver nodes or unidirectional telemetry links. The node SHALL NOT attempt a data injection. Instead, it decrements an internal `max_tries` counter and re-transmits the original Type 0x2 RANGE-REQ frame. If `max_tries` reaches zero, the transaction is aborted, and the node restarts from baseline synchronization evaluation.

> 

## 7. Security and Network Integrity Considerations

Because GNSP treats data globally via content-addressed hashing, it is highly resilient against transmission corruption. If a bit flips over a bad LoRa link or a lossy UDP stream, the computed local hash of the received data payload will fail to match the incoming message ID hash. The packet will be deemed corrupted, discarded, and subsequently repaired automatically during the next anti-entropy Bloom or Merkle synchronization cycle.

### 7.1. Gateway nodes

Nodes can specialize in gateway for network, and dont need storage capacities as only 300 messages would need to be stored if using default MTU.

### 7.2. User Nodes

User nodes will store subscribed groups, this nodes can choose if they want their operation to be transparent as a gateway node or a full node supporting the protocol 0x4 and 0x5 Ids. Or they can be partial that they dont broadcast 0x4 actively but still support syncronization if requested via 0x5.\
\
When a node recognizes a data divergence and transmits a Type 0x5 MERKLE-REQ frame, the request inherently targets the specific dataset state introduced by the preceding Type 0x4 STATE TREE frame.

- The Source Node Rule: The node that originally transmitted the triggering Type 0x4 frame MUST intercept the incoming Type 0x5 request and scheduled-respond with the requested hash payloads.
- The Bystander Suppression Rule: All other neighboring nodes overhearing the Type 0x5 request MUST verify the transaction context. If a node was not the immediate sender of the prior Type 0x4 frame that generated this request, it SHALL NOT respond to the Type 0x5 message, even if it possesses the requested data blocks.

## Chapter 8. Ambient-Specific Adaptations & Physical Layer Harmonization

This chapter defines the precise timing parameters, maximum transmission unit (MTU) adaptations, and structural modifications required to run the Gossip News Synchronization Protocol (GNSP) across diverse physical topologies, ensuring eventual consistency even over highly asymmetric or extreme transport layers.

### 8.1. Environmental Timing and Parameter Matrix

To maintain network stability, maximize energy efficiency, and prevent self-congestion across disparate mediums, nodes MUST enforce the parameter limits defined below based on their active hardware interface.


| Environment | Media Layer Example | Jitter Window (Delayjitter) | Baseline Tgw | Baseline Tfn | Adaptive Timeout Threshold |
| :--- | :--- | :--- | :--- | :--- | :--- |
| High-Speed Wired | UDP Ethernet / Wi-Fi | $10\text{ ms} - 50\text{ ms}$ | $5\text{ s}$ | $15\text{ s}$ | $200\text{ ms}$ |
| Short-Range Ad-Hoc | BLE5 Extended Adv | $50\text{ ms} - 200\text{ ms}$ | $15\text{ s}$ | $60\text{ s}$ | $1.5\text{ s}$ |
| Terrestrial LPWAN | LoRa PHY / AX.25 TNC | $200\text{ ms} - 800\text{ ms}$ | $30\text{ s}$ | $150\text{ s}$ | $5.0\text{ s}$ |
| Acoustic Channels | Underwater Comm | $2.0\text{ s} - 8.0\text{ s}$ | $300\text{ s}$ | $1500\text{ s}$ | $45.0\text{ s}$ |
| Interplanetary | Deep Space Net (DSN) | *Suppressed* (Static) | $3600\text{ s}$ | $18000\text{ s}$ | Calculated (OWLT $$\times 2.5$) |

### 8.2. Anti-Entropy State Capacity Mapping

To preserve a deterministic, zero-handshake synchronization loop across diverse physical communication mediums, the protocol defines strict mathematical boundaries for its local anti-entropy vectors. When utilizing `Type 0x3` (GLOBAL BLOOM) or `Type 0x4` (STATE TREE) frames, nodes MUST balance physical Maximum Transmission Unit (MTU) limitations against cryptographic resolution capacities.

Bloom filter structures are capped at an optimal false-positive ceiling of p≈1%, requiring approximately 9.6 bits of allocation space per inserted element utilizing 7 independent hash functions. Concurrently, native Merkle Trie structures leverage the protocol\'s standard 64-bit (8-byte) Message ID Hashes, or an optional, context-optimized 32-bit (4-byte) truncation prefix. Assuming a standard base bucketing factor where each resolved leaf hash verifies a cluster of up to 16 messages, the total message sync resolution scales directly with the physical frame envelope.

The following table dictates the absolute maximum number of message states that can be tracked and validated within a single discrete network frame before a node MUST fragment, partition, or rotate its synchronization indices:


| Physical Medium / Link Profile | Maximum Frame MTU | Max GNSP Protocol Tax | Wire Overhead Efficiency | Max Bloom Filter Capacity (p≈1%) | Max Merkle Trie Resolution (64-bit Hashes, 16x Bucket) | Max Merkle Trie Resolution (32-bit Truncated, 16x Bucket) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| AX.25 Packet Radio Link | 128 Bytes | 29 Bytes | 77.34% | ≈82 Messages | ≈192 Messages | ≈384 Messages |
| BLE5 Extended Adv. (EA) | 251 Bytes | 29 Bytes | 88.44% | ≈185 Messages | ≈432 Messages | ≈880 Messages |
| Standard Wireless / LoRa | 255 Bytes | 29 Bytes | 88.62% | ≈188 Messages | ≈448 Messages | ≈896 Messages |
| Standard Ethernet Stream / Wifi | 1,500 Bytes | 29 Bytes | 98.06% | ≈1,225 Messages | ≈2,928 Messages | ≈5,872 Messages |
| Standard Jumbo Frame | 9,000 Bytes | 29 Bytes | 99.67% | ≈7,475 Messages | ≈17,936 Messages | ≈35,872 Messages |
| Controlled Super-Packet | 65,536 Bytes | 29 Bytes | 99.95% | ≈54,580 Messages | ≈131,008 Messages | ≈262,016 Messages |

\
Nodes operating on low-throughput or constrained wireless channels (\<1500 Bytes) MUST utilize highly frequent, interactive, micro-range delta sweeps to prevent filter saturation. Conversely, nodes communicating via Jumbo or Super-Packet ambients (such as deep-space optical trunks, dedicated fiber links, or localized orbital cross-links) SHOULD prioritize monolithic, wide-branching Merkle Trie deployments.

By mapping up to 262,016 unique message states inside a single 64KB frame using truncated hashes, a high-capacity orbital relay can encapsulate and reconcile the exact cryptographic alignment of a massive local database in a single, unidirectional, feed-forward transmission window, completely bypassing multi-hop interactive round-trip handshake penalties over interplanetary light-time delays.

### 8.3. Medium-Specific Layer Adaptations

#### 8.3.1. Ethernet / Wi-Fi UDP Driver Implementation

The UDP driver supports dual structural configurations based on local configuration:

- **Standard Mode:** Frames adhere strictly to the core 255-byte limit, mapping cleanly to high-frequency broadcast slots.
- **Extended MTU Mode:** Nodes MAY scale single datagrams to the full **1500 bytes** network MTU boundary. For anti-entropy operations (Type 0x3 and Type 0x4), this unlocks an expansive **1499-byte available bit-array allocation**, scaling $n$ to $1199$ messages per frame.

When a gateway bridging high-speed wired networks and a constrained wireless link layer encounters an extended Type 0x1 frame ($$> 255\text{ bytes}$), it **MUST** strip the extra application trailing bytes down to the standard 255-byte limit prior to wireless transmission. The 8-byte Message ID Hash is calculated solely based on the *first 255 bytes* of the frame, preserving structural deduplication flags across the media boundary.

#### 8.3.2. Bluetooth LE 5 Extended Advertising (EA)

Type 0x4 (STATE TREE) frames are structurally unaffected by the 254-byte host PDU limitation. Under maximum configuration ($N = 15$, representing 16 bytes for the Newsgroup name), a Type 0x4 frame resolves to a fixed wire geometry of:

$$\text{1B Header} + \text{16B Newsgroup} + \text{1B Depth} + \text{4B Bucket} + \text{224B Array} = \mathbf{246\text{ Bytes}}$$

Because 246 bytes sits safely beneath the 254-byte controller ceiling, Type 0x4 and Type 0x5 (22 bytes) compile natively without modification.

Conversely, Type 0x3 (GLOBAL BLOOM) frames **MUST** implement a hardware-aware downscale transformation: the local Bloom Bit-Array size ($m$) is dynamically reduced from 2032 bits to **2024 bits (253 bytes)** to guarantee the final host package fits exactly within the 254-byte BLE PDU limit ($1\text{B Control Byte} + 253\text{B Array} = 254\text{B}$).

#### 8.3.3. AX.25 & Amateur Digital Modes (Ham Radio HF/VHF)

- **AX.25 Unnumbered Information (UI) Framing:** For VHF/UHF packet networks, GNSP frames are nested directly within the AX.25 Information field. If the local AX.25 TNC path dictates a legacy 128-byte MTU limit, the node **MUST** scale down its Type 0x3 Bloom array to 127 bytes ($n = 101$ messages) to prevent fragmentation. Type 0xE (HAM BEACON) frames are suppressed on this medium, as AX.25 natively handles station identification within the layer-2 header.
- **Continuous Audio Modems (HF Digital Modes):** On non-packet HF digital links (e.g., JS8Call, PSK63, VarAC), data is delivered as an uninterrupted stream of characters without packet boundaries. To maintain frame synchronization, the network interface layer **MUST** prepend exactly 1 byte to the absolute start of the transmission specifying the total serialized length of the oncoming GNSP payload. Receiving nodes pull this length byte from the audio demodulation buffer to cleanly segment incoming frames out of the stream noise.

### 8.4. High-Latency / High-Attenuation Delay-Tolerant Channels

#### 8.4.1. Underwater Acoustic Communications

Acoustic channels feature massive propagation delays ($1500\text{ m/s}$) and minimal bitrates. Transmitting raw 254-byte bit arrays causes severe channel saturation.

Nodes operating acoustically **MUST** substitute raw bit arrays in Type 0x3 frames with compressed probabilistic states, serializing a condensed list of *32-bit Hash seed values* representing localized historical buckets. Reactive real-time suppression loops are completely disabled; the adaptive suppression macro-grid expands into multi-second territory ($$\text{Delay}\_{\text{jitter}} = 2.0\text{ s} - 8.0\text{ s}$) to prevent marine multipath reflections from registering as artificial node duplicates.

#### 8.4.2. Deep Space Networks (DSN) & Scheduled Telemetry Windows

In interplanetary scenarios where round-trip times span minutes or hours, interactive step-by-step resolution descent loops (Type 0x4 to Type 0x5 cycles) degrade into protocol deadlocks. To bypass this latency penalty, deep space architectures utilize a **Buffered Fast-Forward Telemetry Pipeline**:

- **Interleaved Feed-Forward Arrays:** During an open telemetry line-of-sight window, nodes bypass passive waiting loops. The transmitting station generates and emits a predictive, non-interactive **Feed-Forward Burst**. This sequence interleaves Type 0x3 (GLOBAL BLOOM) summaries, Type 0x4 (STATE TREE) historical range summaries, and the actual buffered Type 0x1 / 0xA data frames sequentially inside the same transmission block.
- **Single-Shot Reconciliation:** The receiving space-node ingests the interleaved stream, passes the feed-forward Bloom and Merkle matrices against its local database to immediately deduce structural state gaps, and extracts the accompanying data frames. Any remaining missing data spans are compiled into an absolute, un-throttled Type 0x2 RANGE-REQ frame transmitted back during the next available scheduled window, reducing historical healing to a single round-trip event.

## 

## Chapter 9. Comparative Protocol Analysis & Future Strategic Projections

This chapter provides a rigorous architectural evaluation of the Gossip News Synchronization Protocol (GNSP) against leading off-grid network implementations---specifically **Meshtastic** and **MeshCore**---and details deterministic behavioral predictions for GNSP deployments within specialized, high-latency, and extreme transport environments.

### 9.1. Architectural Philosophy Comparison

The foundational divergence between GNSP and prevailing off-grid wireless paradigms lies in the optimization variable: Meshtastic and MeshCore operate as *session-centric, real-time routing engines*, whereas GNSP behaves as an *asynchronous, content-addressed, store-and-forward replication database*.

    [Meshtastic] --------> Real-Time Flooding (Instant multi-hop relaying)
    [MeshCore]  --------> Structured Source Routing (Static infrastructure paths)
    [GNSP]      --------> Anti-Entropy Replication (Asynchronous database alignment)
    [NASA DTN]  --------> Custody-Transfer Store-and-Forward (Hop-by-hop persistent data storage)



| Architectural Vector | Meshtastic | MeshCore | GNSP | NASA DTN (BPv7 / LTP) |
| :--- | :--- | :--- | :--- | :--- |
| Routing Topology | Managed Flood (Dynamic P2P) | Source Routing / Hierarchical | None (Anti-Entropy Delta Healing) | Store-and-Forward Overlay / Schedule-Aware Bundle Routing |
| Primary Resource Constraint | RF Airtime Availability | Link-Path Integrity | Local Flash Storage (>GB) | Scheduled Line-of-Sight Windows & Multi-Hour Asymmetrical Latency |
| Hop-Limit Boundary | 7 Hops (Hard-Capped) | 64 Hops | Infinite (Eventually Consistent) | Controlled Hops via Persistent Node Custody Transfer |
| Collision Mitigation | Adaptive Jitter / Backoff | Fixed Infrastructure Scheduling | Native Bloom Filtering ($m=2032$) | Strict Space Link Extension (SLE) Scheduling & Ephemeris Planning |
| Target Application | Synchronous P2P Tactical Chat | Managed Metropolitan Grid SMS | Decentralized Immutable Bulletin | Interplanetary Solar System Internet (SSI) Telemetry & File Delivery |


#### 9.1.1. Airtime vs. Storage Scaling

Meshtastic networks face severe channel degradation (broadcast storms) in dense topological clusters due to continuous node telemetry emissions. MeshCore mitigates this by assigning specialized, silent routing infrastructure.

GNSP bypasses the airtime limitation entirely by leveraging cheap, non-volatile storage. By evaluating incoming 254-byte Bloom filters (`Type 0x3`) directly against an append-only, local 300-entry transit ring buffer (`transit.idx`), a receiving node performs an instantaneous $O(1)$ duplicate interception, dropping redundant packets before they consume local CPU cycles or airtime.

#### 9.1.2. Intermittent Topology Resilience

If a Meshtastic or MeshCore node drops offline or steps behind a physical terrain barrier, live transmissions fail immediately unless an active routing path can be established.

GNSP treats network fragmentation as a normal state. Nodes operate in total topological isolation for indefinite intervals, securely storing local data logs, and automatically healing multi-megabyte database deltas via targeted Prefix Merkle Trie sweeps (`Type 0x4` and `Type 0x5`) the moment a physical or wireless link peer is detected.

### 

### 9.2. Specialized Environment Projections

By abstracting link-layer interactions into a unified execution interface (`GNSP_Link_Layer`), the protocol scales natively into environments that are fundamentally incompatible with traditional interactive networking frameworks.


| Ambient Environment | Primary Challenge | GNSP Tuning Profile | Key Architectural Tool |
| :--- | :--- | :--- | :--- |
| Deep Space | Extreme Latency (OWLT) | 9k-64KB Super-Packets | Monolithic Merkle Tries |
| Underwater Acoustic | Abysmal Bandwidth / Sluggish Propagation | 128B MTU / Large Time Guards | 10-Byte Micro-Frames / Lean Bloom Pings |
| Tactical / Disaster | Active Jamming / Fragmented Links | 255B LoRa/VHF Scale | Asynchronous Quarantining & Gossip |
| Aerospace Swarms | Rapid Topological Changes | 1500B+ Dynamic Offload | Blind, Tableless Content Routing |
| Subterranean / Mining | Total Isolation / Dead Zones | 128B-255B Low-Power Micro-Frames | Asymmetric Data Mule Sync |

#### 

#### 9.2.1. Interplanetary Links & Deep Space Networks (DSN)

**The Bottleneck:** Interactive network handshakes (such as TCP/IP or traditional ARQ loops) collapse mathematically when the One-Way Light Time (OWLT) between nodes spans minutes or hours.

##### Architectural Transformations for GNSP:

- **The Feed-Forward Telemetry Wave:** During scheduled line-of-sight satellite passes, deep-space GNSP nodes transition from interactive requests to a single-shot **Interleaved Telemetry Pipeline**. The transmitting station serializes a contiguous wave containing a predictive `Type 0x3` Global Bloom summary, a deterministic `Type 0x4` Historical Merkle slice, and the actual buffered raw data frames (`Type 0x1` / `Type 0xA`) embedded sequentially within a single transmission burst.
- **One-Round-Trip Delta Healing:** The receiving space station ingests the continuous wave, evaluates the Bloom/Merkle matrices against its local registry to instantly map structural namespace holes, and immediately extracts the trailing data payloads. Any remaining isolated data gaps are queued as a non-throttled, absolute `Type 0x2` RANGE-REQ frame to be flushed back on the next scheduled orbital window---reducing deep-space database synchronization to a single round-trip event.

#### 9.2.2. Underwater Acoustic Channels

**The Bottleneck:** Acoustic sound propogation in marine environments is severely restricted by a crawling propagation speed ($1500\text{ m/s}$), multipath fading reflections, and extreme sub-kilobit bandwidth limits.

##### Architectural Transformations for GNSP:

- **Multi-Second Attenuation Windows:** Protocols relying on rapid link-layer carrier sensing fail underwater because long-tail sound echoes saturate transceivers. GNSP\'s expanded acoustic jitter macro-grid ($$\text{Delay}\_{\text{jitter}} = 2.0\text{ s} - 8.0\text{ s}$) allows physical channel reflections to completely dissipate before a node activates its transducer, eliminating self-inflicted packet collisions.
- **Hash-Bucket Compression Tuning:** Because raw 254-byte Bloom arrays are too wide for narrow sub-kilobit acoustic channels, marine implementations substitute flat bit arrays with highly condensed probabilistic state registers---such as a sequence of raw 32-bit hash seed coordinates. Nodes aggressively trade local CPU processing cycles to mathematically reconstruct database profiles, preserving precious acoustic airtime.

### 9.3. Protocol Evolution & Ecosystem Integration

- **The Real-Time-to-Asynchronous Bridge:** High-throughput gateway nodes operating over wired/wifi UDP Ethernet or VaraRf/ New Packet Radio (NPR) networks can serve as local infrastructure taps. These gateways will collect real-time data streams from local Meshtastic and MeshCore zones, pass them through the static rANS/tANS compression engine (Type 0xA), content-address them via 64-bit ID hashes, and push them down the global GNSP anti-entropy conveyor belt.
- **Single-Stack Convergence via Reactive Fast-Forwarding:** The implementation of Reactive Fast-Forwarding (Section 6.4) eliminates the absolute structural requirement for a dual-stack architecture when operating alongside flood-based networks. By splitting its execution strategy between real-time opportunistic forwarding (for newly discovered message hashes) and passive historical anti-entropy reconciliation (for established data states), a single GNSP stack natively collapses the barrier between synchronous chat mesh and asynchronous bulletin directory. The network scales fluidly: acting as a low-latency, micro-jittered flooding array under active human communication spikes, and returning to a quiet, airtime-preserving storage archive during structural background stabilization.

## Appendix A. Application-Layer Specifications for File-Hosting and Data-Streaming

This appendix defines the standard recomended operating procedures, architectural schemas, and transport mechanics required to execute multi-part file broadcasting, validation, and targeted tracking directly on top of the content-addressed Gossip News Synchronization Protocol (GNSP) core.

### A.1. Namespace Topology (Dynamic Group Allocation)

To streamline large file transfers without polluting global public message boards, the protocol utilizes a **Group-as-a-Container** paradigm. When a file is segmented for transport, the application layer bypasses traditional ASCII newsgroup strings. Instead, the `news_group` space is structurally transformed into a raw binary namespace derived directly from the file content itself.

- **Group Identification Hash:** The target namespace identifier MUST be a 128-bit (16-byte) cryptographic fingerprint generated via the **SipHash-4-8** algorithm. The resulting 16-byte raw block maps natively into a maximum-length GNSP Group Size allocation (Control Byte nibble value `0xF`, declaring a 16-byte string length).

- **Public Allocation Key (Zero-Key Matrix):** For unencrypted, public file distribution networks, the underlying SipHash-4-8 initialization key MUST be set to a static, unallocated 128-bit array of absolute zeros:

  $$\text{Key}\_{\text{public}} = \text{0x00000000000000000000000000000000}$$

- **Private Allocation Key (Out-of-Band Sharing):** For access-controlled or obscured networks, the file transmitter generates a random 128-bit SipHash initialization key. To discover, reconstruct, or verify the file segment namespace, listening peers must ingest both the final 128-bit target file hash and the corresponding 128-bit private initialization key via an external, out-of-band coordination line.

### A.2. Segment Indexing & Chunk Geometry

Every file container is split down sequentially into indexing blocks. The segment layout inside standard `Type 0x1` (DATA) or `Type 0xA` (COMPRESSED-DATA) frames shifts to a fixed binary segmentation structure.
```
+---------------+-----------------------------------------------+
| Ctrl (0x1)    |          Message ID Hash (8 Bytes)            |
+---------------+-----------------------------------------------+
|       SipHash-128 File Container Identifier (16 Bytes)        |
+---------------------------------------------------------------+
| Segment Index (4 Bytes, Big-Endian)                           |
+---------------------------------------------------------------+
| Binary File Chunk Data (Remaining Available Bytes)            |
+---------------------------------------------------------------+
```
- **Segment Index Capacity:** The allocation of exactly **4 bytes (32-bit big-endian unsigned integer)** allows up to $2\^{32} = 4,294,967,296$ unique chunks.

- **Standard Wireless Link Capacity:** A standard 255-byte frame leaves exactly **226 bytes** for raw binary chunk data ($255 - 1\text{B Ctrl} - 8\text{B MsgID} - 16\text{B Group} - 4\text{B Index}$).

  $$\text{Max Volume (Standard)} = 4,294,967,296 \times 226\text{ Bytes} \approx \mathbf{970.66\text{ Gigabytes}}$$

- **Wired Extended MTU Capacity:** Under UDP Extended MTU configurations, a single frame leaves **1471 bytes** for raw chunk data ($1500 - 1\text{B Ctrl} - 8\text{B MsgID} - 16\text{B Group} - 4\text{B Index}$).

  $$\text{Max Volume (Extended)} = 4,294,967,296 \times 1,471\text{ Bytes} \approx \mathbf{6.31\text{ Terabytes}}$$

### A.3. Index 0 Manifest Frame & Binary TLV Schema

**Segment Index* `0x00000000` is strictly reserved for the **File Metadata Manifest** and MUST NOT contain raw sequential file content. If a file is small enough to fit completely into a single payload chunk ($ \le 226\text{ bytes}$), it still MUST be split across two frames: Index 0 containing the file properties, and Index 1 containing the actual raw bytes.

The chunk data payload immediately following Index 0 is serialized as a highly compressed binary **Type-Length-Value (TLV)** array:
```
+------------------+--------------------+---------------------------------------+
| Tag Type (1B)    | Length (1B)        | Value (Variable, up to Length)        |
+------------------+--------------------+---------------------------------------+
```
#### A.3.1. Standardized Protocol Tags

- `0x01`*File Size:** Length: Fixed 8 Bytes. A 64-bit Big-Endian Unsigned Integer declaring total file footprint in bytes.
- `0x02`*Display Name:** Length: Variable (1--64 Bytes). UTF-8 / ASCII string representing the human-readable filename.
- `0x03`*Deep Verification Hash:** Length: Fixed 64 Bytes. Full `BLAKE3` integrity hash used to validate the payload upon final extraction and structural assembly.
- `0x04`*Media Mime Type (CoAP Standard):** Length: Fixed 2 Bytes. To eliminate ASCII string bloat, this field maps directly to the official **IANA CoAP Content-Formats Registry (RFC 7252)** using a 16-bit big-endian unsigned integer. Unrecognized formats default to a raw binary stream handler (`0x00 0x13`).

### A.4. Reactive Pull-Push Optimization Loops

To optimize airtime efficiency over lossy links while enabling maximum acceleration on unrestricted channels, the file transmission engine operates under two specialized `Type 0x2` (RANGE-REQ) execution parameters:
```
                                  [ INCOMING RANGE-REQ (0x2) ]
                                               |
                     +-------------------------+-------------------------+
                     |                                                   |
       (Discovered Data Gap Request)                       (Surgical Verification Request)
                     |                                                   |
                     v                                                   v
     [ Aggressive Burst Mode ]                             [ Selective Metadata Isolation ]
      - Bounds: Full namespace (0 -> 0xFFFFFFFF)            - Bounds: Target Index 0 Only
      - Mediums: Unrestricted (UDP, Deep Space)             - Mediums: High-Loss / Low-Throughput
      - Action: Pipeline all buffered chunks sequentially   - Action: Emit Index 0 frame only
```
#### A.4.1. Selective Metadata Isolation (Index 0 Intercept)

When an application node managing a stored file container intercepts a generic namespace discovery request (`Type 0x2 RANGE-REQ`) over a constrained, low-throughput link layer (e.g., LoRa, HF), the node **MUST selectively push the Index 0 Manifest frame first**.

By isolating the Index 0 frame, listening edge clients acquire the entire blueprint of the file (name, length, verification hashes) instantly, without risking local channel saturation. The requesting client then uses the extracted data layout to systematically schedule surgical, micro-targeted range sweeps for the remaining payload blocks.

#### A.4.2. Aggressive Blast Mode (Full Namespace Pipeline)

When operating over unconstrained high-bandwidth channels (such as wired UDP Ethernet loops) or long-delay scheduled link layers (Deep Space Network telemetry passes), the requesting application layer MAY intentionally issue an **Aggressive Range Burst**.

The node configures the `Type 0x2` lower bound to `0x00000000` and the upper bound to the maximum addressable space (`0xFFFFFFFF`). Upon receipt, any hosting companion node overrides standard link-throttling or single-packet limits, pipelining all matching chunk indices sequentially down the abstraction layer to maximize bandwidth saturation during open transmission windows.

### A.5. Receiver Validation Pipeline & Anti-Spam Mitigation

Because GNSP operates over unauthenticated broadcast mediums, applications MUST isolate incoming multi-part blocks through a **Staging Quarantine Loop**:

1.  **Quarantine Ingestion:** Incoming chunk blocks matching a targeted 128-bit file hash container are cached inside a temporary block registry indexed by their 4-byte chunk position. They are not committed to permanent disk or registered as verified.
2.  **Collision Resolution:** If a duplicate index packet arrives carrying a conflicting data block for an already populated slot, the receiver retains both variations within the quarantine perimeter.
3.  **Combinatorial Verification Testing:** Upon receiving the final expected chunk index, the file engine runs an asynchronous calculation routine. It generates permutation branches across any conflicting chunk slots, streaming the combined data blocks through the validation engine.
4.  **The Cryptographic Lock:** If a specific block combination successfully yields the targeted 128-bit File Container Identifier, that path is instantly validated. The file state transitions to **LOCKED**, committing the file directly to the immutable database area while clearing out the temporary quarantine cache. Any data variations that fail the cryptographic check are flagged as malicious noise; the originating peer signatures are blacklisted, and the offending blocks are safely purged.
5.  **Outbound Transmission Isolation (The Zero-Spam Replication Bound):** To prevent malicious or malformed packets from cascading downstream on public networks, a node MUST NOT include chunks from a localized file container in its outgoing anti-entropy announcements (Type 0x3 Bloom or Type 0x4 Merkle Tries) until that specific container has achieved a completely LOCKED state. Nodes function strictly as absolute dead-ends for incomplete, corrupted, or unverified chunk ranges. By restricting protocol propagation solely to cryptographically locked assets, adversarial injection attempts are completely neutralized at the immediate point of ingestion, preventing spam pollution from crossing network boundaries.
6.  **Transit Buffer Bypass (Stream Containment):** When a node enters or handles an Aggressive Blast Mode sequence (Section A.4.2), the application layer SHOULD temporarily bypass the global transit.idx ring buffer for all high-index payload chunks (Index≥1). Instead of filling the shared network transit cache with bulky, short-lived binary file chunks---which risks displacing lightweight, high-priority system alerts and text frames---the incoming chunks are piped directly into the isolated file staging quarantine (Section A.5.1). This architectural partition ensures that high-volume data streaming remains safely contained within its targeted file space, maintaining the responsiveness of the host ambient medium even under full channel saturation.

### A.6. Conversational Link Injection (Unified File Link Descriptor)

To enable native, inline file distribution within text conversations or system log streams without breaking standard layout parsers, applications MUST utilize the binary **Unified File Link Descriptor (UFLD)** syntax.

#### A.6.1. The Non-Printable Control Anchor

*To guarantee complete separation between raw user-entered text strings and protocol-injected binary links, the protocol establishes the non-printable ASCII/ANSI control byte `0x1C` *(File Separator)** as the absolute link boundary marker.

- **UTF-8 Compatibility:** Because `0x1C` sits safely within the standard 7-bit ASCII range (\<0x80), it is 100% stable under UTF-8 text encoding. The UTF-8 specification strictly forbids multi-byte characters from utilizing bytes below `0x80` for trailing code values, ensuring that a raw byte value of `0x1C` can never accidentally appear hidden inside a complex multi-byte character or emoji.

#### A.6.2. UFLD Wire Geometry

When a file link is embedded within a conversational text stream, the application layer injects a compact, 17-byte fixed-overhead metadata block directly following the `0x1C` control anchor:
```
+---------------+-----------------------------------------------+
| Anchor (1B)   | Index 0 Message ID Hash (8 Bytes)             |
|    [0x1C]     |                                               |
+---------------+-----------------------------------------------+
| Size Pointer (8 Bytes, Big-Endian)                            |
+---------------------------------------------------------------+
| Name Len (1B) | Variable-Length ASCII / UTF-8 Display Name    |
+---------------+-----------------------------------------------+
```
-     Index 0 Hash Anchoring: The link identifier points explicitly to the global 64-bit Message ID Hash of the file's Index 0 Manifest frame. This maps file discovery directly into the core GNSP message-tracking index, eliminating the requirement for a secondary application-layer tracking table.

-     Feed-Forward Index 0 (Proactive Transit Injection): When a user broadcasts a conversational message containing a file attachment, if the network permits the transmitting node SHOULD proactively append the complete Index 0 Manifest frame directly behind the message frame within the same outbound physical burst. This bypasses the need for neighboring nodes to perform an interactive Type 0x2 background fetch. It allows receiving edge stations to instantly ingest the file size, display name, and cryptographic verification hashes, populating the local transit.idx cache with the metadata immediately while the file chunks themselves are still traversing the pipeline.

- **Late-Binding MIME Resolution:** To preserve critical over-the-air bytes, the UFLD completely omits media format declarations. Client user interfaces MUST implement an asynchronous late-binding loading routine: a generic file asset placeholder is rendered immediately upon intercepting the `0x1C` marker while a background `Type 0x2` request is dispatched to pull the target Message ID. Once the Index 0 Manifest frame is user requested or fetched from the network, the UI dynamically updates its styling to match the decoded **CoAP Content-Format ID** (`Tag 0x04`).

#### A.6.3. Host Payload Parsing Flow

Receiving nodes scan the incoming byte stream of text messages to cleanly isolate content boundaries:
```
[ Incoming Payload Text Stream ] ---> Scans for Byte 0x1C (FS)
                                             |
                                             v
                       (Split byte stream at 0x1C marker boundary)
                                             |
             +-------------------------------+-------------------------------+
             |                                                               |
    [ Raw Conversational Text ]                                    [ Binary UFLD Metadata Block ]
   - Forwarded directly to the text                                - Intercepts 8-Byte Msg ID Pointer.
     rendering display buffer.                                     - Instantly issues a target-seeking
                                                                     Type 0x2 RANGE-REQ to pull the 
                                                                     Index 0 Manifest frame from peers.
```


