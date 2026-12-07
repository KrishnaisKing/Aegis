# RV College of Engineering®
*Mysore Road, RV Vidyaniketan Post, Bengaluru – 560059, Karnataka, India*

## DEPARTMENT OF COMPUTER SCIENCE AND ENGINEERING

### **AEGIS: Anti-Money Laundering Smurfing & Cycle Detection Engine**
**Data Structures and Applications – [COURSE CODE]**  
**Experiential Learning (Lab) / Project-Based Learning REPORT**

**Submitted by**
- **Jairaj S** — USN: `1RV25CI073`
- **Krishnadasa Raja** — USN: `1RV25CI080`
- **Likith K Moger** — USN: `1RV25CI088`

**Under the guidance of**  
**Prof. Sahana D Shejwadkar**  
Assistant Professor, Dept. of Computer Science and Engineering

**Bachelor of Engineering in Department of Computer Science and Engineering (AIML)**  
**2025–2026**

---

## CERTIFICATE

Certified that the project work titled **AEGIS: Anti-Money Laundering Smurfing & Cycle Detection Engine** is carried out by **Jairaj S (1RV25CI073)**, **Krishnadasa Raja (1RV25CI080)**, and **Likith K Moger (1RV25CI088)**, who are bonafide students of RV College of Engineering, Bengaluru, in partial fulfilment for the award of degree of **Bachelor of Engineering in Computer Science and Engineering (AIML)** of the **Visvesvaraya Technological University**, Belagavi during the academic year 2025–2026. It is certified that all corrections/suggestions indicated for the Internal Assessment have been incorporated in the report deposited in the departmental library. The report has been approved as it satisfies the academic requirements in respect of experiential learning work prescribed by the institution for the said degree.

- **Signature of Guide:** Prof. Sahana D Shejwadkar
- **Signature of Head of the Department:** Dr. Shanta Rangaswamy
- **External Viva — Examiners & Signatures with Date:** `1. ___________________` | `2. ___________________`

---

## DECLARATION

We, **Jairaj S**, **Krishnadasa Raja**, and **Likith K Moger**, students of Third Semester B.E., Department of CSE, RV College of Engineering, Bengaluru, hereby declare that Experiential Learning (Lab) titled **AEGIS: Anti-Money Laundering Smurfing & Cycle Detection Engine** has been carried out by us and submitted in partial fulfilment for the award of degree of **Bachelor of Engineering in Computer Science and Engineering (AIML)** during the academic year 2025–26.

We also declare that any Intellectual Property Rights generated out of this project carried out at RVCE will be the property of RV College of Engineering, Bengaluru and we will be one of the authors of the same.

- **Place:** Bengaluru | **Date:** ____________
1. **Jairaj S** (`1RV25CI073`) — Signature: `________________`
2. **Krishnadasa Raja** (`1RV25CI080`) — Signature: `________________`
3. **Likith K Moger** (`1RV25CI088`) — Signature: `________________`

---

## ABSTRACT

Modern Anti-Money Laundering (AML) surveillance pipelines face severe algorithmic and memory bottlenecks when tracing illicit funds across multi-hop financial networks. Relational database architectures require expensive recursive self-joins to evaluate multi-step transfer paths, whereas naive in-memory graph engines often rely on fixed-range direct-address arrays and `O(V²)` dense reachability matrices that restrict account identifiers and waste hundreds of megabytes per sweep. This report presents **AEGIS v3.0**, a bare-metal ANSI C Anti-Money Laundering engine architected around **six coordinated foundational data structures** to detect both *Fan-Out → Fan-In smurfing* and *circular round-tripping* rings with optimal asymptotic complexity.

The entire analytical kernel is engineered from scratch in ISO C99/C11 using only five standard headers (`stdio.h`, `stdlib.h`, `stdbool.h`, `time.h`, `string.h`) with zero external library dependencies. Arbitrary account identifiers are indexed via a **Chained Hash Table** (`4099` prime buckets) coupled with a compact active-vertex vector for `O(V)` sweeps. Transactions are stored in a **Timestamp-Sorted Adjacency List Multigraph**, enabling `O(1)` chronological tail-appends and early temporal pruning. To eliminate the legacy `200 MB` (`2 × 10,000 × 10,000`) dense tracking matrices and `O(V²)` per-scan `memset` overhead, AEGIS introduces an **Epoch-Stamped Open-Addressed Sparse Hash Set** requiring `256 KB` of RAM with `O(1)` per-scan state reset via generation counters. A heap-allocated **Circular Queue** drives causal 4-hop Breadth-First Search (BFS) for multi-path smurfing, an explicit **LIFO Stack** performs iterative Depth-First Search (DFS) with Johnson-style canonical minimum-ID pruning for circular laundering rings, and a **Binary Max-Heap** ranks all flagged networks by composite risk score in `O(K log K)`.

Empirical validation across six benchmark transaction ledgers confirms zero false positives on clean baselines, complete detection of 2-hop to 4-hop smurfing cartels and 4-node round-tripping cycles (including high account IDs above `50,000`), a **99.87% reduction** in verification memory (`195,312 KB → 256 KB`), and verified zero-leak deterministic teardown. A Node.js and Vis.js visualization layer renders live DSA runtime telemetry, risk-prioritized alert cards, and interactive fraud topology graphs.

---

## 1. Introduction

### 1.1 Background
Financial compliance systems monitor directed monetary transfers to uncover structural evasion techniques:
1. **Smurfing (Fan-Out → Fan-In Layering):** An origin account splits large sums into smaller transfers across multiple intermediate "mule" accounts that reconverge onto a terminal collector within a narrow time window (`3600s` for high-velocity `ALERT`, `86400s` for delayed `SUSPECT`).
2. **Circular Laundering (Round-Tripping / Carousel Fraud):** Funds move through a directed causal cycle (`A → B → C → A`) to obscure provenance and fabricate volume.

From a **Data Structures and Algorithms (DSA)** standpoint, AML surveillance is a **temporal directed multigraph motif-mining problem**. Modeling accounts as vertices and transactions as directed, weighted, timestamped edges in primary memory avoids relational join/lock latency and exposes explicit control over time and space complexity.

### 1.2 Problem Statement
Legacy in-memory AML prototypes (AEGIS v2.x) suffered from four structural DSA bottlenecks:
- **Fixed Account-ID Ceiling:** A static `account_registry[10000]` array rejected account IDs `>= 10,000` and forced full sweeps to scan `10,000` slots even on small graphs.
- **Quadratic Memory & Reset Bandwidth:** Two dense `10,000 × 10,000` boolean slabs (`195.3 MB`) required `memset` clearing before every account scan (`O(V³)` total sweep bandwidth).
- **Incomplete Traversal & Stack Risk:** Stack-allocating a `~480 KB` BFS queue risked `1 MB` thread-stack overflow, unsorted adjacency lists prevented early window exits, 4-hop paths lost middle intermediates, and BFS alone could not detect circular laundering loops.
- **Unprioritized Alert Emission:** Outputting alerts in arbitrary account-ID order failed to prioritize high-risk cartels.

### 1.3 Objectives
1. Implement a **Chained Hash Table** (`4099` prime buckets) and compact active-account vector supporting arbitrary positive IDs in `O(1)` average lookup and `O(V)` sweep iteration.
2. Maintain **Timestamp-Sorted Adjacency Lists** enforcing causal forward-in-time edges (`edge->timestamp >= last_tx_ts`) with early temporal loop termination.
3. Replace `O(V²)` dense matrices with an **Epoch-Stamped Open-Addressed Sparse Hash Set** achieving `O(1)` resets and `>99%` memory reduction.
4. Implement dual traversals using a heap-allocated **Circular Queue** (4-hop causal BFS smurfing) and an explicit **LIFO Stack** (iterative DFS cycle detection with canonical minimum-ID pruning).
5. Rank all flagged anomalies using a **Binary Max-Heap** in `O(K log K)` with deterministic zero-leak teardown and live DSA telemetry.

---

## 2. Literature Survey

**Table 2.1: Comparative Mapping of Data Structure and AML Graph Foundations**

| Reference / System | Data Structure / Algorithmic Paradigm | Identified Limitation / Trade-Off |
| :--- | :--- | :--- |
| Cormen et al. (CLRS) [1] | Hash Tables, Adjacency Lists, BFS Queues, DFS Stacks, Binary Heaps | General foundations require adaptation for causal temporal multigraphs. |
| Johnson [2] | Stack-based DFS elementary circuit enumeration with canonical vertex ordering | Exponential growth without hop and time-window bounding. |
| Savage et al. [3] | Structural and temporal anomaly detection in dynamic directed graphs | False positives if forward-in-time causality is not enforced per hop. |
| Weber et al. [4] | Graph Convolutional Networks (GCN) on Bitcoin AML graphs | High memory/training overhead and black-box scoring vs. deterministic rules. |
| Li et al. (FlowScope) [5] | Multipartite graph dense-flow modeling for money laundering | Batch overhead and high complexity for lightweight bare-metal edge engines. |
| Then et al. (BigDAMA) [6] | In-memory C/C++ graph engines with cache-friendly epoch structures | Requires explicit manual memory management and sparse indexing discipline. |

### 2.1 Graph and Hash-Indexed Representations in Auditing
Sparse transaction graphs (`|E| ≪ |V|²`) are optimally represented via **Adjacency Lists** in `O(V + E)` space [1]. Pairing adjacency lists with a **Chained Hash Table** decouples vertex storage from contiguous integer ranges, enabling `O(1)` expected lookups across arbitrary account numbers while sorting outgoing edges chronologically supports temporal pruning [3].

### 2.2 Bounded BFS, Iterative DFS, and Canonical Cycle Pruning
Standard global `visited` markers in BFS block alternative converging paths needed to count distinct fan-in mules. Bounding hop depth (`<= 4`), enforcing causal timestamps, and tracking full path lineage preserves multi-path accuracy without exponential blowup. For circular laundering (`A → B → C → A`), Johnson's canonical vertex ordering (`next_id >= origin_id`) prevents reporting an `L`-node cycle `L` separate times during full-graph sweeps [2], while an explicit **LIFO Stack** removes recursion stack overflow risk.

### 2.3 Sparse Epoch State Management and Priority Triage
In-memory graph engines show that repeatedly clearing large `O(V²)` per-traversal state arrays saturates memory bandwidth [6]. An **Epoch-Stamped Open-Addressed Hash Set** replaces `memset` with an `O(1)` generation increment (`current_epoch++`), and a **Binary Max-Heap** orders detected rings by risk score in `O(K log K)` [1].

---

## 3. Requirement Analysis

### 3.1 Hardware Specifications
- **Processor:** x86_64 / ARM64 CPU (`>= 2.0 GHz`)
- **RAM:** Minimum `4 GB` (core C engine uses `< 2 MB` active heap vs. `> 200 MB` in v2.x)
- **Storage:** `200 MB` for C source, compiled binary, Node.js runtime dependencies, CSV ledgers, and alert logs

### 3.2 Software Infrastructure Components
- **Host OS:** Linux (Ubuntu 22.04+ / WSL2) or Windows 10/11
- **Compiler:** GCC (`gcc -O2 -Wall aegis.c -o aegis`) or MSVC (`cl /W4 /O2`), strictly standard C99/C11 with 5 headers (`stdio.h`, `stdlib.h`, `stdbool.h`, `time.h`, `string.h`) and no `-lm` requirement
- **Backend:** Node.js (v18+) + Express (`execFile` invocation, sandbox live injection API)
- **Visualization:** Browser + `vis-network` (Barnes-Hut Quadtree force-directed graph layout)

---

## 4. System Design

### 4.1 Design Goals
- `O(1)` expected account lookup and `O(1)` per-scan epoch reset
- `99.87%` verification memory compression (`195,312 KB → 256 KB`)
- Heap-allocated queue/stack structures preventing call-stack overflow
- `O(K log K)` priority extraction of highest-risk criminal rings
- Zero external C library dependencies and zero memory leaks

### 4.2 System Architecture

**Figure 4.1: AEGIS v3.0 End-to-End Multi-DSA Architectural Pipeline**

```mermaid
flowchart LR
    CSV["CSV Ledger / Live Sandbox"] --> HT["1. Chained Hash Table\n(4099 Buckets + Active Vector)"]
    HT --> GRAPH["2. Timestamp-Sorted\nAdjacency List Multigraph"]
    GRAPH --> BFS["4. Circular Queue\n(4-Hop Causal BFS Smurfing)"]
    GRAPH --> DFS["5. Explicit LIFO Stack\n(Iterative Cycle DFS)"]
    BFS <--> EPOCH["3. Epoch-Stamped Sparse Set\n(256 KB, O(1) Reset)"]
    DFS <--> EPOCH
    BFS --> HEAP["6. Binary Max-Heap\n(Risk Priority Queue O(K log K))"]
    DFS --> HEAP
    HEAP --> WEB["Express API + Vis.js UI\n+ Live DSA Telemetry"]
```

---

## 5. Implementation

### 5.1 Detailed Data Structure and Algorithmic Methodologies

1. **Chained Hash Table (`AccountHashTable`) & Active Vertex Vector:** Hashes arbitrary non-negative account IDs via a 32-bit avalanche mixer modulo prime `4099`, resolving collisions with intrusive `hash_next` linked chains while appending active `AccountNode*` pointers to a dynamic array (`active_list`) for `O(V)` sweeps.
2. **Timestamp-Sorted Adjacency List (`AccountNode` + `TransactionEdge`):** Stores outgoing edges sorted by ascending `timestamp` with an `O(1)` `outgoing_tail` append fast-path for chronological CSV streams, allowing immediate `break` pruning once edges exceed the `86400s` window.
3. **Epoch-Stamped Open-Addressed Sparse Hash Set (`PairDedupSet`):** Stores 64-bit `(first_hop_id, terminal_id)` keys in `16,384` open-addressed linear-probing slots (`256 KB`, auto-doubling at 75% load) stamped with a 32-bit `epoch` counter. Incrementing `current_epoch++` resets the table in `O(1)` with zero `memset`, and a compact `g_touched_nodes` list limits post-BFS consolidation to `O(V_reached)` nodes.
4. **Heap-Allocated Circular Queue (`BFSQueue`):** Ring buffer (`front`, `rear`, `size`, auto-doubling from `32,768` entries) where each `QueueEntry` stores `node*`, `depth`, `path_start_ts`, `last_tx_ts`, and `hops[4]` lineage. Enforces causal timing (`edge->timestamp >= cur.last_tx_ts`) and separates 1-hour `ALERT` from 24-hour `SUSPECT` fan-in spans.
5. **Explicit LIFO Stack (`DFSStack`):** Heap-allocated iterative DFS stack (`DFSFrame` holding `node*`, `next_edge*`, `cycle_start_ts`, `last_tx_ts`, `accumulated_flow`, `depth`). Tracks active recursion paths via `in_dfs_path` and applies Johnson's minimum-ID canonical pruning (`next_id >= origin_id`) to report each circular laundering ring (`[CYCLE]`) exactly once.
6. **Binary Max-Heap (`AlertMaxHeap`):** Array-backed max-heap scoring every detected ring on tier severity, distinct path count, logarithmic dollar volume (using a math-free piecewise `approx_log10_pos`), and velocity (`0–99.9`), inserting in `O(log K)` and extracting top risks first via `heap_extract_max()`.

**Figure 5.1: Multi-DSA Algorithmic Execution Flowchart**

```mermaid
flowchart TD
    S0["Start Full Sweep: Iterate active_list[0..V-1]"] --> S1["O(1) Epoch Reset (current_epoch++)\nEnqueue origin in BFSQueue (depth=0)"]
    S1 --> D1{"BFSQueue Empty?"}
    D1 -- No --> B1["Dequeue cur; walk sorted outgoing edges\nBreak early if delta > 86400s"]
    B1 --> D2{"Causal (t >= last_tx_ts)\nand depth >= 1?"}
    D2 -- Yes --> B2["Mark (hops[0], next) in PairDedupSet\nUpdate alert/suspect fan-in & mules"]
    B2 --> B3["If depth + 1 < 4: Enqueue next with hops[]"]
    D2 -- No --> B3
    B3 --> D1
    D1 -- Yes --> C1["Consolidate g_touched_nodes (fan-in >= 2)\nPush ALERT/SUSPECT to AlertMaxHeap"]
    C1 --> C2["Push origin onto DFSStack\nIterative DFS with next_id >= origin_id"]
    C2 --> D3{"Causal return to origin\nwith depth >= 2?"}
    D3 -- Yes --> C3["Push [CYCLE] record to AlertMaxHeap"]
    C3 --> END["Extract all alerts via heap_extract_max()\nEmit Risk-Ranked Logs + DSA Telemetry"]
    D3 -- No --> END
```

**Table 5.1: Asymptotic Complexity & Memory Comparison (AEGIS v2.x vs. AEGIS v3.0)**

| Dimension / Operation | Legacy AEGIS v2.1 / v2.2 | Optimized AEGIS v3.0 (DSA Edition) |
| :--- | :--- | :--- |
| **Account Lookup Table** | Fixed `[0..9999]` array (rejects IDs `>= 10,000`) | Chained Hash Table (`4099` buckets); arbitrary IDs in `O(1)` avg |
| **Sweep Vertex Iteration** | Fixed `10,000` iterations | `O(V)` over compact `active_list` |
| **Verification Memory** | `O(V_max²) = 195,312 KB` (`2` dense slabs) | `O(P) = 256 KB` sparse set (**99.87% reduction**) |
| **Per-Scan State Reset** | `O(V_max²)` `memset` (`200 MB`/account) | **`O(1)`** epoch counter (`current_epoch++`) |
| **Post-Scan Consolidation** | `O(V_max²)` nested scan (`10⁸` ops) | `O(V_reached)` over `g_touched_nodes` |
| **Adjacency List** | Unsorted prepend; full history scan | Timestamp-sorted (`O(1)` tail append) + early window `break` |
| **Anomaly Coverage** | Fan-In BFS only (drops middle 4-hop nodes) | 4-hop full-lineage BFS Queue + Iterative Stack Cycle DFS |
| **Alert Prioritization** | Arbitrary account-ID order | Binary Max-Heap risk triage in `O(K log K)` |

### 5.2 Results and Discussion

**Table 5.2: Verified Experimental Results & Live DSA Telemetry Across Six Datasets**

| Dataset | `V / E` | Hash LF / Collisions | BFS Enqueues (Peak) | DFS Pushes (Peak Depth) | Sparse RAM | Flagged Rings | Top Risk |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- | :---: |
| `transactions.csv` | `45 / 25` | `0.0110 / 0` | `55 (1)` | `55 (3)` | `256 KB` | `0` (Clean) | — |
| `clean_baseline.csv` | `45 / 25` | `0.0110 / 0` | `55 (1)` | `55 (3)` | `256 KB` | `0` (Clean) | — |
| `bitcoin_clean.csv` | `91 / 50` | `0.0222 / 2` | `95 (6)` | `94 (3)` | `256 KB` | `0` (Clean) | — |
| `bitcoin_fraud.csv` | `157 / 100` | `0.0383 / 4` | `178 (21)` | `176 (3)` | `256 KB` | `1 ALERT` | `89.8` |
| `smurf_cartel.csv` | `72 / 50` | `0.0176 / 0` | `114 (8)` | `114 (4)` | `256 KB` | `2 ALERT, 2 SUSPECT` | `87.7` |
| `round_trip_cartel.csv` | `22 / 20` | `0.0054 / 0` | `52 (3)` | `49 (4)` | `256 KB` | `1 CYCLE, 1 ALERT, 1 SUSPECT` | `94.5` |

**Figure 5.2 & 5.3 — Verified Console Trace (`round_trip_cartel.csv`):**
```text
[AEGIS v3.0] Initialized: HashBuckets=4099, SparseDedup=16384 slots (256 KB), MaxHops=4.
[IO] Dataset 'round_trip_cartel.csv' loaded: 20 transactions ingested, 0 skipped (22 unique accounts).

[SWEEP] Running full-graph smurfing (BFS Queue) + cycle (DFS Stack) sweep...
[CYCLE] Pattern Detected: Origin [90010] -> Intermediates [90020, 90030, 90040] -> Terminal [90010] | Flow [$56550.00] | Span [900s] | Risk [94.5]
[ALERT] Pattern Detected: Origin [50001] -> Intermediates [50101, 50102, 50103, 50201, 50202] -> Terminal [50999] | Flow [$29000.00] | Span [480s] | Risk [94.4]
[SUSPECT] Pattern Detected: Origin [70001] -> Intermediates [70101, 70102] -> Terminal [70888] | Flow [$8400.00] | Span [22000s] | Risk [58.2]
[SWEEP] Sweep complete. Total anomalous networks flagged: 3

--- [DSA TELEMETRY] ---
[DSA:HASH_TABLE] Accounts=22 | Buckets=4099 | LoadFactor=0.0054 | Collisions=0 | MaxChain=1
[DSA:ADJ_GRAPH]  Vertices=22 | DirectedEdges=20 | TemporalPrunes=0
[DSA:BFS_QUEUE]  Enqueues=52 | Dequeues=52 | PeakOccupancy=3/32768
[DSA:DFS_STACK]  Pushes=49 | Pops=49 | PeakDepth=4/4096
[DSA:MAX_HEAP]   Inserts=3 | Extracts=3
[DSA:SPARSE_SET] Epochs=35 | PeakPairs=5 | Memory=256 KB (vs 195312 KB dense matrix)
[TEARDOWN] System clean. Freed 22 nodes, 20 edges. Zero leaks.
```

*(Insert browser screenshots of `smurf_cartel.csv` and `round_trip_cartel.csv` from `http://localhost:3000` as Figures 5.4 and 5.5 when exporting to PDF/Word.)*

---

## 6. Conclusion and Future Scope

### 6.1 Conclusion
AEGIS v3.0 proves that combining classical data structures cleanly in ANSI C—**Chained Hash Tables**, **Timestamp-Sorted Adjacency Lists**, **Epoch-Stamped Sparse Hash Sets**, **Circular Queues**, **Explicit LIFO Stacks**, and **Binary Max-Heaps**—delivers dramatic space-time improvements (`99.87%` verification RAM savings, `O(1)` scan resets, unrestricted account IDs, dual smurfing + cycle detection, and `O(K log K)` risk triage) with verified zero-leak cleanup.

### 6.2 Future Scope
- **Amount-Conservation / Flow-Ratio Filtering:** Enforce downstream value-conservation bounds (`70%–100%`) along BFS/DFS edges to suppress false positives on legitimate payment hubs.
- **Min-Heap Sliding-Window Stream Ingestion:** Maintain a persistent streaming daemon with a timestamp-ordered **Min-Heap** evicting expired `>24h` edges in `O(log E)`.
- **Balanced Search Tree (AVL / B-Tree) Amount Index:** Index transfers by monetary value for `O(log E + K)` CTR structuring range queries (e.g., `\$9,000–\$9,999`).

---

## Bibliography

1. Cormen, T. H., Leiserson, C. E., Rivest, R. L., and Stein, C. (2022). *Introduction to Algorithms* (4th ed.). MIT Press.
2. Johnson, D. B. (1975). "Finding all the elementary circuits of a directed graph." *SIAM Journal on Computing*, 4(1), 77–84.
3. Savage, D., Zhang, X., Yu, X., Chou, P., and Wang, Q. (2014). "Anomaly detection in online social networks: A survey." *Social Networks*, 39, 62–70.
4. Weber, M., Domeniconi, G., Chen, J., Weidele, D. K. I., Bellei, C., Robinson, T., and Leiserson, C. E. (2019). "Anti-money laundering in Bitcoin: Experimenting with graph convolutional networks for financial forensics." *arXiv preprint arXiv:1908.02591*.
5. Li, X., Liu, S., Li, Z., Han, X., Shi, C., Hooi, B., Huang, H., and Cheng, X. (2020). "FlowScope: Spotting money laundering based on graphs." *Proceedings of the AAAI Conference on Artificial Intelligence*, 34(04), 4731–4738.
6. Then, M., Kaufmann, M., Chirigati, F., Hoang-Vu, T. A., Pham, K., Kemper, A., Neumann, T., and Vo, H. T. (2014). "The more the merrier: Efficient multi-source graph traversal." *Proceedings of the VLDB Endowment*, 8(4), 449–460.
