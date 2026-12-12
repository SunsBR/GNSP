# GNSP — Global Newsgroup Synchronization Protocol

**GNSP** is a lightweight, delay-tolerant, content-addressed synchronization protocol designed for extreme, heterogeneous networks—from 2 KB RAM microcontrollers over Radio or underwater acoustic. **LoRa** links to multi-threaded OS relays over high-throughput UDP trunks.

It eliminates session state, handshakes, and routing tables in favor of stateless anti-entropy synchronization using **Bloom Filters**, and **Merkle Tries**.

> **Full Wire Specification:** See [`GNSP-SPEC.md`](./GNSP-SPEC.md) for complete frame layouts, state machine rules, and Annex A large-object framing.

---

## Core Design Principles

* **Zero Session State (Sans-Handshake):** Nodes do not establish connections or maintain peer routing tables. Any intercepted frame is self-contained, content-addressed, and idempotent.
* **Bare-Metal to Cloud Portability:** The core protocol engine is designed as a pure, I/O-free C library (`C99`) with zero dynamic memory allocation (`malloc`). It runs inside a **2 KB SRAM** budget (e.g., ATmega328P + raw SD card) and scales cleanly via FFI bindings into Rust, Go, or C++ relays.
* **Adaptive MTU & Medium Awareness:** Frame overhead scales from **10–18 byte micro-frames** on 128 B constrained links (underwater acoustic, LoRa, HF) up to **64 KB super-packets** over satellite or terrestrial trunks.
* **Hybrid Framing & Forward Compatibility:** Core fields use deterministic bit-packed headers for branchless parsing, while trailing extensions use compact TLVs so older nodes safely skip unknown options without breaking wire compatibility.

---

## Target Environments

| Ambient Environment | Link Characteristics | GNSP Profile |
| :--- | :--- | :--- |
| **Tactical & Disaster Mesh** | Chat/Bulletin Board, transient links | 255 B LoRa/VHF, opportunistic quarantine & gossip |
| **Deep Space & Orbital** | Extreme One-Way Light Time (OWLT), intermittent passes | 64 KB MTU, Merkle Trie delta resolution |
| **Underwater Acoustic** | High propagation delay, severe bandwidth limits | 128 B MTU, compact Bloom pings, strict burst caps |
| **Subterranean & Mining** | Total RF isolation, dead zones | 128 B micro-frames, asynchronous data-mule sync |
| **Industrial SCADA** | Solar/ionospheric duty cycles, remote pipelines | Stateless one-shot bursts, zero handshake overhead |

---

## Protocol Overview

### Anti-Entropy & Content Addressing
* **Core Message Identity:** Messages are identified by **SipHash-64** digests, keeping index footprints tiny on 8-bit microcontrollers while avoiding collisions within active synchronization windows.
* **Annex A (Large Objects):** Monolithic files and binary blobs are segmented and verified independently at the application layer using **SipHash-128** container descriptors.

### Frame Types at a Glance
* **`0x1` — DATA / PAYLOAD:** Carries a content-addressed message scoped to a target newsgroup.
* **`0x2` — RANGE-REQ:** Surgical pull request
* **`0x3` — BLOOM FILTER:** Compact probabilistic summary of local group state for single-packet presence/absence discovery.
* **`0x4` — MERKLE NODE:** Prefix-tree branch digest for logarithmic delta isolation across large message archives.
* **`0x5` — SYNC / CONTROL:** Peer state advertisement and anti-entropy coordination.
* **`0xA` — COMPRESSED BLOCK:** compressed payload (0x1) for capable nodes.

---

Extracted from documentation:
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
