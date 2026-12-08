/*
 * AEGIS: Anti-Money Laundering Smurfing & Cycle Detection Engine
 * Version 3.0 — OPTIMIZED MULTI-DSA EDITION
 * Language: ANSI C (C99/C11) — Zero external flags required (`gcc aegis.c -o aegis`)
 * Allowed Headers: stdio.h, stdlib.h, stdbool.h, time.h, string.h
 *
 * CORE DATA STRUCTURES & OPTIMIZATIONS
 * ====================================
 * 1. Chained Hash Table (AccountHashTable, 4099 prime buckets):
 *    Replaces the fixed 0..9999 pointer array. Supports arbitrary positive
 *    account IDs in O(1) average lookup while maintaining a compact vector
 *    of active accounts for O(V) full-graph sweeps.
 *
 * 2. Timestamp-Sorted Adjacency List Multigraph (AccountNode + TransactionEdge):
 *    Maintains outgoing edges per account in ascending timestamp order with an
 *    O(1) tail fast-path for chronological streams. Enables O(1) earliest-edge
 *    lookup and early loop termination once edges exceed the 24h time window.
 *
 * 3. Epoch-Stamped Open-Addressed Sparse Hash Set (PairDedupSet):
 *    Replaces the legacy 200 MB (2 x 10000 x 10000) dense boolean matrices
 *    and O(V^2) per-scan memset calls. Uses generation counters (epochs) for
 *    O(1) per-scan reset in 256 KB of RAM (>99.8% memory reduction).
 *
 * 4. Heap-Allocated Circular Queue (BFSQueue):
 *    Bounded FIFO ring buffer on the heap carrying full multi-hop lineage
 *    (up to 4 hops) for causal Fan-Out -> Fan-In smurfing detection.
 *
 * 5. Explicit LIFO Stack (DFSStack):
 *    Iterative depth-first search with active-path tracking and Johnson-style
 *    minimum-ID canonical pruning to detect circular money laundering /
 *    round-tripping rings (A -> B -> C -> A) without recursion.
 *
 * 6. Binary Max-Heap Priority Queue (AlertMaxHeap):
 *    Ranks all detected anomalies (ALERT, CYCLE, SUSPECT) by a composite
 *    AML Risk Score (severity tier, distinct paths, dollar flow, velocity)
 *    and extracts highest-priority cases first in O(K log K).
 */

#define _CRT_SECURE_NO_WARNINGS

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <time.h>
#include <string.h>

/* ============================================================
 *  SECTION 1: CONSTANTS & TYPES
 * ============================================================ */

typedef unsigned int       u32;
typedef unsigned long long u64;
typedef unsigned char      u8;

#define ACCOUNT_HASH_BUCKETS   4099U       /* Prime bucket count for chaining   */
#define INITIAL_ACTIVE_CAP     128U        /* Dynamic active-account array cap  */
#define INITIAL_PAIR_CAP       16384U      /* Power-of-2 sparse dedup capacity  */
#define BFS_QUEUE_INIT_CAP     32768U      /* Heap-allocated ring buffer cap    */
#define DFS_STACK_CAP          4096U       /* Explicit LIFO stack capacity      */
#define INITIAL_HEAP_CAP       128U        /* Binary Max-Heap initial capacity  */

#define SMURF_TIME_WINDOW      3600.0      /* 1 hour  -> Tier 1 High ALERT      */
#define SUSPECT_TIME_WINDOW    86400.0     /* 24 hours -> Tier 2 Weak SUSPECT   */
#define SMURF_HOPS             4           /* Max multi-hop layering depth      */
#define MAX_CYCLE_HOPS         4           /* Max round-trip cycle length       */
#define MAX_RING_INTERMEDIATES 32          /* Max distinct mules tracked/target */

#define ALERT_LOG_FILE         "fraud_alerts.log"
#define DATASET_DEFAULT        "transactions.csv"

/* Math-free inline helpers so `gcc aegis.c -o aegis` needs no `-lm` */
static double d_min(double a, double b) { return (a < b) ? a : b; }
static double d_abs(double x) { return (x < 0.0) ? -x : x; }

/* Fast piecewise log10 approximation for positive flow scoring (no libm needed) */
static double approx_log10_pos(double val) {
    if (val <= 1.0) return 0.0;
    double exp_part = 0.0;
    while (val >= 10.0) { val *= 0.1; exp_part += 1.0; }
    /* Smooth Pade-like interpolation on [1, 10): exact at 1 and 10 */
    double frac = (val - 1.0) / (val + 2.16227766);
    return exp_part + frac * 1.3521825;
}

/* ============================================================
 *  SECTION 2: GRAPH & CHAINED HASH TABLE DATA STRUCTURES
 * ============================================================ */

struct AccountNode;

typedef struct TransactionEdge {
    struct AccountNode     *receiver;
    float                   amount;
    time_t                  timestamp;
    struct TransactionEdge *next;
} TransactionEdge;

typedef struct AccountNode {
    int                     account_id;
    int                     out_degree;
    int                     in_degree;
    double                  total_sent;
    double                  total_received;

    /* Timestamp-sorted singly linked list of outgoing edges */
    TransactionEdge        *outgoing_head;
    TransactionEdge        *outgoing_tail;

    /* Separate-chaining pointer for AccountHashTable */
    struct AccountNode     *hash_next;

    /* Per-scan O(1) epoch-stamped fan-in aggregation state */
    u32                     scan_epoch;
    int                     alert_fan_in;
    int                     suspect_fan_in;
    double                  alert_flow;
    double                  suspect_flow;
    time_t                  alert_min_ts;
    time_t                  alert_max_ts;
    time_t                  suspect_min_ts;
    time_t                  suspect_max_ts;
    int                     alert_mules[MAX_RING_INTERMEDIATES];
    int                     alert_mule_count;
    int                     suspect_mules[MAX_RING_INTERMEDIATES];
    int                     suspect_mule_count;

    /* Iterative DFS active-path marker */
    bool                    in_dfs_path;
} AccountNode;

typedef struct {
    AccountNode  *buckets[ACCOUNT_HASH_BUCKETS];
    AccountNode **active_list;
    size_t        active_count;
    size_t        active_capacity;
    size_t        collision_count;
    size_t        total_edges;
} AccountHashTable;

/* ============================================================
 *  SECTION 3: EPOCH-STAMPED SPARSE DEDUP HASH SET
 * ============================================================ */

typedef struct {
    u64 key;        /* ((u64)(u32)first_hop_id << 32) | (u32)terminal_id */
    u32 epoch;      /* Valid only when epoch == current_epoch            */
    u8  tier_mask;  /* Bit 1: ALERT, Bit 2: SUSPECT, Bit 4: CYCLE        */
} PairSlot;

typedef struct {
    PairSlot *slots;
    size_t    capacity;  /* Always a power of 2 */
    size_t    used_in_epoch;
    size_t    peak_used;
    u32       current_epoch;
} PairDedupSet;

/* ============================================================
 *  SECTION 4: CIRCULAR QUEUE (HEAP-ALLOCATED RING BUFFER)
 * ============================================================ */

typedef struct {
    AccountNode *node;
    int          depth;
    time_t       path_start_ts;
    time_t       last_tx_ts;
    float        leg_amount;
    int          hops[SMURF_HOPS];
} QueueEntry;

typedef struct {
    QueueEntry *data;
    size_t      capacity;
    size_t      front;
    size_t      rear;
    size_t      size;
    size_t      peak_size;
    size_t      total_enqueues;
    size_t      total_dequeues;
} BFSQueue;

/* ============================================================
 *  SECTION 5: EXPLICIT LIFO STACK (ITERATIVE CYCLE DFS)
 * ============================================================ */

typedef struct {
    AccountNode     *node;
    TransactionEdge *next_edge;
    time_t           cycle_start_ts;
    time_t           last_tx_ts;
    double           accumulated_flow;
    int              depth;
} DFSFrame;

typedef struct {
    DFSFrame *frames;
    size_t    capacity;
    size_t    top;
    size_t    peak_depth;
    size_t    total_pushes;
    size_t    total_pops;
} DFSStack;

/* ============================================================
 *  SECTION 6: BINARY MAX-HEAP (RISK PRIORITY QUEUE)
 * ============================================================ */

typedef enum {
    TIER_SUSPECT = 1,
    TIER_CYCLE   = 2,
    TIER_ALERT   = 3
} AlertTier;

typedef struct {
    AlertTier tier;
    int       origin_id;
    int       terminal_id;
    int       intermediates[MAX_RING_INTERMEDIATES];
    int       intermediate_count;
    int       distinct_paths;
    double    total_flow;
    long      span_seconds;
    double    risk_score;
    time_t    detected_at;
} AlertRecord;

typedef struct {
    AlertRecord *items;
    size_t       size;
    size_t       capacity;
    size_t       total_inserts;
    size_t       total_extracts;
} AlertMaxHeap;

/* ============================================================
 *  GLOBAL ENGINE STATE & TELEMETRY COUNTERS
 * ============================================================ */

static AccountHashTable g_graph;
static PairDedupSet     g_pair_set;
static BFSQueue         g_bfs_queue;
static DFSStack         g_dfs_stack;
static AlertMaxHeap     g_alert_heap;
static AccountNode    **g_touched_nodes   = NULL;
static size_t           g_touched_cap     = 0;
static size_t           g_temporal_prunes = 0;

/* ============================================================
 *  HASH TABLE IMPLEMENTATION
 * ============================================================ */

static u32 hash_account_id(int id) {
    u32 x = (u32)id;
    x = ((x >> 16) ^ x) * 0x45d9f3bU;
    x = ((x >> 16) ^ x) * 0x45d9f3bU;
    x = (x >> 16) ^ x;
    return x % ACCOUNT_HASH_BUCKETS;
}

static u64 hash_u64(u64 k) {
    k ^= k >> 33;
    k *= 0xff51afd7ed558ccdULL;
    k ^= k >> 33;
    k *= 0xc4ceb9fe1a85ec53ULL;
    k ^= k >> 33;
    return k;
}

static AccountNode *find_account(int id) {
    if (id < 0) return NULL;
    u32 bucket = hash_account_id(id);
    AccountNode *cur = g_graph.buckets[bucket];
    while (cur != NULL) {
        if (cur->account_id == id) return cur;
        cur = cur->hash_next;
    }
    return NULL;
}

static AccountNode *get_or_create_account(int id) {
    if (id < 0) {
        fprintf(stderr, "[ERROR] Negative Account ID %d rejected.\n", id);
        return NULL;
    }

    u32 bucket = hash_account_id(id);
    AccountNode *cur = g_graph.buckets[bucket];
    while (cur != NULL) {
        if (cur->account_id == id) return cur;
        cur = cur->hash_next;
    }

    AccountNode *node = (AccountNode *)calloc(1, sizeof(AccountNode));
    if (node == NULL) {
        fprintf(stderr, "[FATAL] Out of memory allocating AccountNode %d.\n", id);
        return NULL;
    }
    node->account_id = id;

    if (g_graph.buckets[bucket] != NULL) {
        g_graph.collision_count++;
    }
    node->hash_next = g_graph.buckets[bucket];
    g_graph.buckets[bucket] = node;

    if (g_graph.active_count >= g_graph.active_capacity) {
        size_t new_cap = g_graph.active_capacity * 2;
        AccountNode **grown = (AccountNode **)realloc(
            g_graph.active_list, new_cap * sizeof(AccountNode *));
        if (grown == NULL) {
            fprintf(stderr, "[FATAL] Out of memory growing active account vector.\n");
            exit(EXIT_FAILURE);
        }
        g_graph.active_list = grown;
        g_graph.active_capacity = new_cap;
    }
    g_graph.active_list[g_graph.active_count++] = node;
    return node;
}

/* ============================================================
 *  SPARSE EPOCH PAIR SET IMPLEMENTATION
 * ============================================================ */

static void pair_set_next_epoch(void) {
    g_pair_set.current_epoch++;
    if (g_pair_set.current_epoch == 0) {
        memset(g_pair_set.slots, 0, g_pair_set.capacity * sizeof(PairSlot));
        g_pair_set.current_epoch = 1;
    }
    g_pair_set.used_in_epoch = 0;
}

static void pair_set_grow(void) {
    size_t old_cap = g_pair_set.capacity;
    PairSlot *old_slots = g_pair_set.slots;

    size_t new_cap = old_cap * 2;
    PairSlot *new_slots = (PairSlot *)calloc(new_cap, sizeof(PairSlot));
    if (new_slots == NULL) {
        fprintf(stderr, "[FATAL] Out of memory growing PairDedupSet.\n");
        exit(EXIT_FAILURE);
    }

    size_t mask = new_cap - 1;
    u32 ep = g_pair_set.current_epoch;
    for (size_t i = 0; i < old_cap; i++) {
        if (old_slots[i].epoch == ep) {
            size_t idx = (size_t)(hash_u64(old_slots[i].key) & mask);
            while (new_slots[idx].epoch == ep) {
                idx = (idx + 1) & mask;
            }
            new_slots[idx] = old_slots[i];
        }
    }

    free(old_slots);
    g_pair_set.slots = new_slots;
    g_pair_set.capacity = new_cap;
}

static bool pair_set_mark(int first_hop_id, int terminal_id, u8 tier_bit) {
    if (g_pair_set.used_in_epoch * 4 >= g_pair_set.capacity * 3) {
        pair_set_grow();
    }

    u64 key = ((u64)(u32)first_hop_id << 32) | (u32)terminal_id;
    size_t mask = g_pair_set.capacity - 1;
    size_t idx = (size_t)(hash_u64(key) & mask);
    u32 ep = g_pair_set.current_epoch;

    while (g_pair_set.slots[idx].epoch == ep) {
        if (g_pair_set.slots[idx].key == key) {
            if (g_pair_set.slots[idx].tier_mask & tier_bit) {
                return false;
            }
            g_pair_set.slots[idx].tier_mask |= tier_bit;
            return true;
        }
        idx = (idx + 1) & mask;
    }

    g_pair_set.slots[idx].key = key;
    g_pair_set.slots[idx].epoch = ep;
    g_pair_set.slots[idx].tier_mask = tier_bit;
    g_pair_set.used_in_epoch++;
    if (g_pair_set.used_in_epoch > g_pair_set.peak_used) {
        g_pair_set.peak_used = g_pair_set.used_in_epoch;
    }
    return true;
}

/* ============================================================
 *  CIRCULAR BFS QUEUE IMPLEMENTATION
 * ============================================================ */

static void queue_reset(BFSQueue *q) {
    q->front = 0;
    q->rear  = 0;
    q->size  = 0;
}

static bool queue_is_empty(const BFSQueue *q) {
    return q->size == 0;
}

static bool queue_enqueue(BFSQueue *q, const QueueEntry *entry) {
    if (q->size >= q->capacity) {
        size_t new_cap = q->capacity * 2;
        QueueEntry *grown = (QueueEntry *)malloc(new_cap * sizeof(QueueEntry));
        if (grown == NULL) {
            fprintf(stderr, "[WARN] BFSQueue overflow at %zu items.\n", q->size);
            return false;
        }
        for (size_t i = 0; i < q->size; i++) {
            grown[i] = q->data[(q->front + i) % q->capacity];
        }
        free(q->data);
        q->data = grown;
        q->capacity = new_cap;
        q->front = 0;
        q->rear = q->size;
    }

    q->data[q->rear] = *entry;
    q->rear = (q->rear + 1) % q->capacity;
    q->size++;
    q->total_enqueues++;
    if (q->size > q->peak_size) {
        q->peak_size = q->size;
    }
    return true;
}

static QueueEntry queue_dequeue(BFSQueue *q) {
    QueueEntry entry = q->data[q->front];
    q->front = (q->front + 1) % q->capacity;
    q->size--;
    q->total_dequeues++;
    return entry;
}

/* ============================================================
 *  EXPLICIT LIFO STACK IMPLEMENTATION
 * ============================================================ */

static void stack_reset(DFSStack *s) {
    s->top = 0;
}

static bool stack_is_empty(const DFSStack *s) {
    return s->top == 0;
}

static bool stack_push(DFSStack *s, DFSFrame frame) {
    if (s->top >= s->capacity) {
        return false;
    }
    s->frames[s->top++] = frame;
    s->total_pushes++;
    if (s->top > s->peak_depth) {
        s->peak_depth = s->top;
    }
    return true;
}

static DFSFrame stack_pop(DFSStack *s) {
    s->total_pops++;
    return s->frames[--s->top];
}

static DFSFrame *stack_peek(DFSStack *s) {
    return &s->frames[s->top - 1];
}

/* ============================================================
 *  BINARY MAX-HEAP IMPLEMENTATION (RISK PRIORITY QUEUE)
 * ============================================================ */

static bool alert_higher_priority(const AlertRecord *a, const AlertRecord *b) {
    if (d_abs(a->risk_score - b->risk_score) > 1e-6) {
        return a->risk_score > b->risk_score;
    }
    if (a->tier != b->tier) {
        return a->tier > b->tier;
    }
    return a->total_flow > b->total_flow;
}

static void heap_push(AlertMaxHeap *h, const AlertRecord *rec) {
    if (h->size >= h->capacity) {
        size_t new_cap = h->capacity * 2;
        AlertRecord *grown = (AlertRecord *)realloc(h->items, new_cap * sizeof(AlertRecord));
        if (grown == NULL) {
            fprintf(stderr, "[FATAL] Out of memory growing AlertMaxHeap.\n");
            exit(EXIT_FAILURE);
        }
        h->items = grown;
        h->capacity = new_cap;
    }

    size_t idx = h->size++;
    h->items[idx] = *rec;
    h->total_inserts++;

    while (idx > 0) {
        size_t parent = (idx - 1) / 2;
        if (alert_higher_priority(&h->items[idx], &h->items[parent])) {
            AlertRecord tmp = h->items[parent];
            h->items[parent] = h->items[idx];
            h->items[idx] = tmp;
            idx = parent;
        } else {
            break;
        }
    }
}

static AlertRecord heap_extract_max(AlertMaxHeap *h) {
    AlertRecord top = h->items[0];
    h->size--;
    h->total_extracts++;

    if (h->size > 0) {
        h->items[0] = h->items[h->size];
        size_t idx = 0;
        while (1) {
            size_t left = 2 * idx + 1;
            size_t right = 2 * idx + 2;
            size_t best = idx;

            if (left < h->size && alert_higher_priority(&h->items[left], &h->items[best])) {
                best = left;
            }
            if (right < h->size && alert_higher_priority(&h->items[right], &h->items[best])) {
                best = right;
            }
            if (best != idx) {
                AlertRecord tmp = h->items[idx];
                h->items[idx] = h->items[best];
                h->items[best] = tmp;
                idx = best;
            } else {
                break;
            }
        }
    }
    return top;
}

/* ============================================================
 *  SECTION 7: SYSTEM INITIALIZATION & GRAPH MUTATION
 * ============================================================ */

void init_system(void) {
    memset(&g_graph, 0, sizeof(g_graph));
    g_graph.active_capacity = INITIAL_ACTIVE_CAP;
    g_graph.active_list = (AccountNode **)calloc(g_graph.active_capacity, sizeof(AccountNode *));

    g_pair_set.capacity = INITIAL_PAIR_CAP;
    g_pair_set.slots = (PairSlot *)calloc(g_pair_set.capacity, sizeof(PairSlot));
    g_pair_set.current_epoch = 1;
    g_pair_set.used_in_epoch = 0;
    g_pair_set.peak_used = 0;

    g_bfs_queue.capacity = BFS_QUEUE_INIT_CAP;
    g_bfs_queue.data = (QueueEntry *)malloc(g_bfs_queue.capacity * sizeof(QueueEntry));
    queue_reset(&g_bfs_queue);
    g_bfs_queue.peak_size = 0;
    g_bfs_queue.total_enqueues = 0;
    g_bfs_queue.total_dequeues = 0;

    g_dfs_stack.capacity = DFS_STACK_CAP;
    g_dfs_stack.frames = (DFSFrame *)malloc(g_dfs_stack.capacity * sizeof(DFSFrame));
    stack_reset(&g_dfs_stack);
    g_dfs_stack.peak_depth = 0;
    g_dfs_stack.total_pushes = 0;
    g_dfs_stack.total_pops = 0;

    g_alert_heap.capacity = INITIAL_HEAP_CAP;
    g_alert_heap.items = (AlertRecord *)malloc(g_alert_heap.capacity * sizeof(AlertRecord));
    g_alert_heap.size = 0;
    g_alert_heap.total_inserts = 0;
    g_alert_heap.total_extracts = 0;

    g_touched_cap = INITIAL_ACTIVE_CAP;
    g_touched_nodes = (AccountNode **)malloc(g_touched_cap * sizeof(AccountNode *));
    g_temporal_prunes = 0;

    if (!g_graph.active_list || !g_pair_set.slots || !g_bfs_queue.data ||
        !g_dfs_stack.frames || !g_alert_heap.items || !g_touched_nodes) {
        fprintf(stderr, "[FATAL] Engine allocation failure during init_system().\n");
        exit(EXIT_FAILURE);
    }

    printf("[AEGIS v3.0] Initialized: HashBuckets=%u, SparseDedup=%zu slots (%zu KB), MaxHops=%d.\n",
           ACCOUNT_HASH_BUCKETS, g_pair_set.capacity,
           (g_pair_set.capacity * sizeof(PairSlot)) / 1024, SMURF_HOPS);
}

bool validate_transaction(int sender, int receiver, float amount) {
    if (amount <= 0.0f) {
        fprintf(stderr, "[VALIDATION FAIL] Non-positive amount %.2f.\n", amount);
        return false;
    }
    if (sender == receiver) {
        fprintf(stderr, "[VALIDATION FAIL] Self-loop %d -> %d rejected.\n", sender, receiver);
        return false;
    }
    if (sender < 0 || receiver < 0) {
        fprintf(stderr, "[VALIDATION FAIL] Negative account ID (%d -> %d).\n", sender, receiver);
        return false;
    }
    return true;
}

void add_transaction(int sender_id, int receiver_id, float amount, time_t timestamp) {
    if (!validate_transaction(sender_id, receiver_id, amount)) return;

    AccountNode *sender   = get_or_create_account(sender_id);
    AccountNode *receiver = get_or_create_account(receiver_id);
    if (!sender || !receiver) return;

    TransactionEdge *edge = (TransactionEdge *)malloc(sizeof(TransactionEdge));
    if (!edge) {
        fprintf(stderr, "[FATAL] malloc failed for TransactionEdge.\n");
        return;
    }
    edge->receiver  = receiver;
    edge->amount    = amount;
    edge->timestamp = timestamp;
    edge->next      = NULL;

    /* Maintain ascending timestamp order with O(1) tail fast-path */
    if (sender->outgoing_head == NULL) {
        sender->outgoing_head = edge;
        sender->outgoing_tail = edge;
    } else if (timestamp >= sender->outgoing_tail->timestamp) {
        sender->outgoing_tail->next = edge;
        sender->outgoing_tail = edge;
    } else if (timestamp <= sender->outgoing_head->timestamp) {
        edge->next = sender->outgoing_head;
        sender->outgoing_head = edge;
    } else {
        TransactionEdge *cur = sender->outgoing_head;
        while (cur->next != NULL && cur->next->timestamp <= timestamp) {
            cur = cur->next;
        }
        edge->next = cur->next;
        cur->next = edge;
    }

    sender->out_degree++;
    sender->total_sent += amount;
    receiver->in_degree++;
    receiver->total_received += amount;
    g_graph.total_edges++;
}

/* ============================================================
 *  SECTION 8: DATASET I/O & ALERT LOGGING
 * ============================================================ */

void load_dataset(const char *filename) {
    FILE *file = fopen(filename, "r");
    if (file == NULL) {
        fprintf(stderr, "[IO ERROR] Cannot open dataset: %s\n", filename);
        return;
    }

    int   sender, receiver;
    float amount;
    long  ts_raw;
    int   loaded  = 0;
    int   skipped = 0;
    char  line[512];

    while (fgets(line, sizeof(line), file) != NULL) {
        if (sscanf(line, " %d , %d , %f , %ld", &sender, &receiver, &amount, &ts_raw) == 4) {
            if (validate_transaction(sender, receiver, amount)) {
                add_transaction(sender, receiver, amount, (time_t)ts_raw);
                loaded++;
            } else {
                skipped++;
            }
        }
    }

    fclose(file);
    printf("[IO] Dataset '%s' loaded: %d transactions ingested, %d skipped (%zu unique accounts).\n",
           filename, loaded, skipped, g_graph.active_count);
}

static const char *tier_to_label(AlertTier tier) {
    switch (tier) {
        case TIER_ALERT:   return "ALERT";
        case TIER_CYCLE:   return "CYCLE";
        case TIER_SUSPECT: return "SUSPECT";
        default:           return "INFO";
    }
}

static double compute_risk_score(AlertTier tier, int distinct_paths,
                                 double total_flow, long span_sec) {
    double base = (tier == TIER_ALERT) ? 72.0 :
                  (tier == TIER_CYCLE) ? 68.0 : 42.0;
    double path_bonus = (distinct_paths > 1) ? d_min(14.0, (distinct_paths - 1) * 4.5) : 4.0;
    double flow_bonus = (total_flow > 0.0) ? d_min(10.0, approx_log10_pos(total_flow + 1.0) * 2.2) : 0.0;
    double window_ref = (tier == TIER_SUSPECT) ? SUSPECT_TIME_WINDOW : SMURF_TIME_WINDOW;
    double velocity_ratio = 1.0 - d_min(1.0, (double)span_sec / window_ref);
    double velocity_bonus = velocity_ratio * 4.0;
    double score = base + path_bonus + flow_bonus + velocity_bonus;
    return (score > 99.9) ? 99.9 : score;
}

static void emit_alert_record(const AlertRecord *rec) {
    char time_str[64];
    struct tm *tm_info = localtime(&rec->detected_at);
    if (tm_info != NULL) {
        strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M:%S", tm_info);
    } else {
        strncpy(time_str, "unknown-time", sizeof(time_str) - 1);
        time_str[sizeof(time_str) - 1] = '\0';
    }

    const char *label = tier_to_label(rec->tier);

    FILE *log = fopen(ALERT_LOG_FILE, "a");
    if (log != NULL) {
        fprintf(log, "[%s] Pattern Detected: Origin [%d] -> Intermediates [",
                label, rec->origin_id);
        for (int i = 0; i < rec->intermediate_count; i++) {
            fprintf(log, "%d%s", rec->intermediates[i],
                    (i < rec->intermediate_count - 1) ? ", " : "");
        }
        fprintf(log, "] -> Terminal [%d] | Flow [$%.2f] | Span [%lds] | Risk [%.1f] at [%s]\n",
                rec->terminal_id, rec->total_flow, rec->span_seconds,
                rec->risk_score, time_str);
        fclose(log);
    }

    printf("[%s] Pattern Detected: Origin [%d] -> Intermediates [",
           label, rec->origin_id);
    for (int i = 0; i < rec->intermediate_count; i++) {
        printf("%d%s", rec->intermediates[i],
               (i < rec->intermediate_count - 1) ? ", " : "");
    }
    printf("] -> Terminal [%d] | Flow [$%.2f] | Span [%lds] | Risk [%.1f] at [%s]\n",
           rec->terminal_id, rec->total_flow, rec->span_seconds,
           rec->risk_score, time_str);
}

/* ============================================================
 *  SECTION 9: DETECTION ALGORITHMS (BFS QUEUE + DFS STACK)
 * ============================================================ */

static void add_unique_int(int *arr, int *count, int max_cap, int val) {
    for (int i = 0; i < *count; i++) {
        if (arr[i] == val) return;
    }
    if (*count < max_cap) {
        int pos = *count;
        while (pos > 0 && arr[pos - 1] > val) {
            arr[pos] = arr[pos - 1];
            pos--;
        }
        arr[pos] = val;
        (*count)++;
    }
}

static bool path_contains_id(const int *hops, int count, int id) {
    for (int i = 0; i < count; i++) {
        if (hops[i] == id) return true;
    }
    return false;
}

static void record_touched_node(AccountNode *node, u32 ep,
                                size_t *touched_count) {
    if (node->scan_epoch != ep) {
        node->scan_epoch         = ep;
        node->alert_fan_in       = 0;
        node->suspect_fan_in     = 0;
        node->alert_flow         = 0.0;
        node->suspect_flow       = 0.0;
        node->alert_min_ts       = 0;
        node->alert_max_ts       = 0;
        node->suspect_min_ts     = 0;
        node->suspect_max_ts     = 0;
        node->alert_mule_count   = 0;
        node->suspect_mule_count = 0;

        if (*touched_count >= g_touched_cap) {
            size_t new_cap = g_touched_cap * 2;
            AccountNode **grown = (AccountNode **)realloc(
                g_touched_nodes, new_cap * sizeof(AccountNode *));
            if (grown == NULL) {
                fprintf(stderr, "[FATAL] Out of memory growing touched buffer.\n");
                exit(EXIT_FAILURE);
            }
            g_touched_nodes = grown;
            g_touched_cap = new_cap;
        }
        g_touched_nodes[(*touched_count)++] = node;
    }
}

static int scan_fan_in_bfs(AccountNode *origin) {
    if (origin == NULL || origin->outgoing_head == NULL) return 0;

    pair_set_next_epoch();
    u32 ep = g_pair_set.current_epoch;
    size_t touched_count = 0;

    queue_reset(&g_bfs_queue);

    QueueEntry seed;
    memset(&seed, 0, sizeof(seed));
    seed.node          = origin;
    seed.depth         = 0;
    seed.path_start_ts = origin->outgoing_head->timestamp;
    seed.last_tx_ts    = 0;
    seed.leg_amount    = 0.0f;
    queue_enqueue(&g_bfs_queue, &seed);

    while (!queue_is_empty(&g_bfs_queue)) {
        QueueEntry cur = queue_dequeue(&g_bfs_queue);
        if (cur.depth >= SMURF_HOPS) continue;

        TransactionEdge *edge = cur.node->outgoing_head;
        while (edge != NULL) {
            if (cur.depth > 0 && edge->timestamp < cur.last_tx_ts) {
                edge = edge->next;
                continue;
            }

            time_t start_ts = (cur.depth == 0) ? edge->timestamp : cur.path_start_ts;
            double delta = difftime(edge->timestamp, start_ts);

            if (delta > SUSPECT_TIME_WINDOW) {
                g_temporal_prunes++;
                break;
            }

            AccountNode *next_node = edge->receiver;
            int next_id = next_node->account_id;

            if (next_id == origin->account_id ||
                path_contains_id(cur.hops, cur.depth, next_id)) {
                edge = edge->next;
                continue;
            }

            if (cur.depth >= 1) {
                int first_hop_id = cur.hops[0];
                record_touched_node(next_node, ep, &touched_count);

                if (next_node->suspect_min_ts == 0 || start_ts < next_node->suspect_min_ts) {
                    next_node->suspect_min_ts = start_ts;
                }
                if (edge->timestamp > next_node->suspect_max_ts) {
                    next_node->suspect_max_ts = edge->timestamp;
                }
                double suspect_span = difftime(next_node->suspect_max_ts, next_node->suspect_min_ts);

                if (delta <= SMURF_TIME_WINDOW) {
                    time_t cand_min = (next_node->alert_min_ts == 0 || start_ts < next_node->alert_min_ts)
                                      ? start_ts : next_node->alert_min_ts;
                    time_t cand_max = (edge->timestamp > next_node->alert_max_ts)
                                      ? edge->timestamp : next_node->alert_max_ts;
                    if (difftime(cand_max, cand_min) <= SMURF_TIME_WINDOW) {
                        next_node->alert_min_ts = cand_min;
                        next_node->alert_max_ts = cand_max;
                        if (pair_set_mark(first_hop_id, next_id, 0x01U)) {
                            next_node->alert_fan_in++;
                            next_node->alert_flow += edge->amount;
                        }
                        for (int h = 0; h < cur.depth; h++) {
                            add_unique_int(next_node->alert_mules,
                                           &next_node->alert_mule_count,
                                           MAX_RING_INTERMEDIATES, cur.hops[h]);
                        }
                    } else if (suspect_span <= SUSPECT_TIME_WINDOW) {
                        if (pair_set_mark(first_hop_id, next_id, 0x02U)) {
                            next_node->suspect_fan_in++;
                            next_node->suspect_flow += edge->amount;
                        }
                        for (int h = 0; h < cur.depth; h++) {
                            add_unique_int(next_node->suspect_mules,
                                           &next_node->suspect_mule_count,
                                           MAX_RING_INTERMEDIATES, cur.hops[h]);
                        }
                    }
                } else if (suspect_span <= SUSPECT_TIME_WINDOW) {
                    if (pair_set_mark(first_hop_id, next_id, 0x02U)) {
                        next_node->suspect_fan_in++;
                        next_node->suspect_flow += edge->amount;
                    }
                    for (int h = 0; h < cur.depth; h++) {
                        add_unique_int(next_node->suspect_mules,
                                       &next_node->suspect_mule_count,
                                       MAX_RING_INTERMEDIATES, cur.hops[h]);
                    }
                }
            }

            if (cur.depth + 1 < SMURF_HOPS) {
                QueueEntry next_q = cur;
                next_q.node            = next_node;
                next_q.path_start_ts   = start_ts;
                next_q.last_tx_ts      = edge->timestamp;
                next_q.leg_amount      = edge->amount;
                next_q.hops[cur.depth] = next_id;
                next_q.depth           = cur.depth + 1;
                queue_enqueue(&g_bfs_queue, &next_q);
            }

            edge = edge->next;
        }
    }

    int hits = 0;
    time_t now = time(NULL);

    for (size_t i = 0; i < touched_count; i++) {
        AccountNode *term = g_touched_nodes[i];

        if (term->alert_fan_in >= 2) {
            long span = (term->alert_max_ts >= term->alert_min_ts)
                        ? (long)difftime(term->alert_max_ts, term->alert_min_ts) : 0L;
            AlertRecord rec;
            memset(&rec, 0, sizeof(rec));
            rec.tier               = TIER_ALERT;
            rec.origin_id          = origin->account_id;
            rec.terminal_id        = term->account_id;
            rec.intermediate_count = term->alert_mule_count;
            memcpy(rec.intermediates, term->alert_mules,
                   (size_t)term->alert_mule_count * sizeof(int));
            rec.distinct_paths     = term->alert_fan_in;
            rec.total_flow         = term->alert_flow;
            rec.span_seconds       = span;
            rec.risk_score         = compute_risk_score(TIER_ALERT, rec.distinct_paths,
                                                        rec.total_flow, span);
            rec.detected_at        = now;
            heap_push(&g_alert_heap, &rec);
            hits++;
        } else if ((term->alert_fan_in + term->suspect_fan_in) >= 2) {
            long span = (term->suspect_max_ts >= term->suspect_min_ts)
                        ? (long)difftime(term->suspect_max_ts, term->suspect_min_ts) : 0L;
            AlertRecord rec;
            memset(&rec, 0, sizeof(rec));
            rec.tier        = TIER_SUSPECT;
            rec.origin_id   = origin->account_id;
            rec.terminal_id = term->account_id;

            for (int m = 0; m < term->alert_mule_count; m++) {
                add_unique_int(rec.intermediates, &rec.intermediate_count,
                               MAX_RING_INTERMEDIATES, term->alert_mules[m]);
            }
            for (int m = 0; m < term->suspect_mule_count; m++) {
                add_unique_int(rec.intermediates, &rec.intermediate_count,
                               MAX_RING_INTERMEDIATES, term->suspect_mules[m]);
            }

            rec.distinct_paths = term->alert_fan_in + term->suspect_fan_in;
            rec.total_flow     = term->alert_flow + term->suspect_flow;
            rec.span_seconds   = span;
            rec.risk_score     = compute_risk_score(TIER_SUSPECT, rec.distinct_paths,
                                                    rec.total_flow, span);
            rec.detected_at    = now;
            heap_push(&g_alert_heap, &rec);
            hits++;
        }
    }

    return hits;
}

static int scan_cycles_dfs(AccountNode *origin, bool canonical_min_only) {
    if (origin == NULL || origin->outgoing_head == NULL) return 0;

    stack_reset(&g_dfs_stack);

    DFSFrame root;
    root.node             = origin;
    root.next_edge        = origin->outgoing_head;
    root.cycle_start_ts   = 0;
    root.last_tx_ts       = 0;
    root.accumulated_flow = 0.0;
    root.depth            = 0;

    origin->in_dfs_path = true;
    stack_push(&g_dfs_stack, root);

    int cycles_found = 0;
    time_t now = time(NULL);

    pair_set_next_epoch();

    while (!stack_is_empty(&g_dfs_stack)) {
        DFSFrame *top = stack_peek(&g_dfs_stack);
        TransactionEdge *edge = top->next_edge;

        if (edge == NULL) {
            DFSFrame popped = stack_pop(&g_dfs_stack);
            popped.node->in_dfs_path = false;
            continue;
        }

        top->next_edge = edge->next;

        if (top->depth > 0 && edge->timestamp < top->last_tx_ts) {
            continue;
        }

        time_t start_ts = (top->depth == 0) ? edge->timestamp : top->cycle_start_ts;
        double delta = difftime(edge->timestamp, start_ts);
        if (delta > SUSPECT_TIME_WINDOW) {
            g_temporal_prunes++;
            top->next_edge = NULL;
            continue;
        }

        AccountNode *next_node = edge->receiver;
        int next_id = next_node->account_id;

        if (canonical_min_only && next_id < origin->account_id) {
            continue;
        }

        if (next_node == origin && top->depth >= 2) {
            int first_hop = g_dfs_stack.frames[1].node->account_id;
            int last_hop  = top->node->account_id;

            if (pair_set_mark(first_hop, last_hop, 0x04U)) {
                AlertRecord rec;
                memset(&rec, 0, sizeof(rec));
                rec.tier        = TIER_CYCLE;
                rec.origin_id   = origin->account_id;
                rec.terminal_id = origin->account_id;

                for (size_t s = 1; s < g_dfs_stack.top; s++) {
                    if (rec.intermediate_count < MAX_RING_INTERMEDIATES) {
                        rec.intermediates[rec.intermediate_count++] =
                            g_dfs_stack.frames[s].node->account_id;
                    }
                }

                rec.distinct_paths = top->depth + 1;
                rec.total_flow     = top->accumulated_flow + edge->amount;
                rec.span_seconds   = (long)delta;
                rec.risk_score     = compute_risk_score(TIER_CYCLE, rec.distinct_paths,
                                                        rec.total_flow, rec.span_seconds);
                rec.detected_at    = now;
                heap_push(&g_alert_heap, &rec);
                cycles_found++;
            }
            continue;
        }

        if (!next_node->in_dfs_path && top->depth + 1 < MAX_CYCLE_HOPS) {
            DFSFrame child;
            child.node             = next_node;
            child.next_edge        = next_node->outgoing_head;
            child.cycle_start_ts   = start_ts;
            child.last_tx_ts       = edge->timestamp;
            child.accumulated_flow = top->accumulated_flow + edge->amount;
            child.depth            = top->depth + 1;

            next_node->in_dfs_path = true;
            stack_push(&g_dfs_stack, child);
        }
    }

    return cycles_found;
}

static void flush_alert_heap_to_output(void) {
    while (g_alert_heap.size > 0) {
        AlertRecord top = heap_extract_max(&g_alert_heap);
        emit_alert_record(&top);
    }
}

bool detect_smurfing(int origin_id) {
    AccountNode *origin = find_account(origin_id);
    if (origin == NULL) {
        printf("[CLEAN] Account %d not found in ledger.\n", origin_id);
        return false;
    }

    int hits = scan_fan_in_bfs(origin) + scan_cycles_dfs(origin, false);
    if (hits > 0) {
        flush_alert_heap_to_output();
        return true;
    }

    printf("[CLEAN] No anomalies detected from origin account %d.\n", origin_id);
    return false;
}

void print_dsa_telemetry(void) {
    size_t max_chain = 0;
    for (size_t b = 0; b < ACCOUNT_HASH_BUCKETS; b++) {
        size_t len = 0;
        for (AccountNode *n = g_graph.buckets[b]; n != NULL; n = n->hash_next) {
            len++;
        }
        if (len > max_chain) max_chain = len;
    }

    double load_factor = (double)g_graph.active_count / (double)ACCOUNT_HASH_BUCKETS;
    size_t sparse_kb = (g_pair_set.capacity * sizeof(PairSlot)) / 1024;

    printf("\n--- [DSA TELEMETRY] ---\n");
    printf("[DSA:HASH_TABLE] Accounts=%zu | Buckets=%u | LoadFactor=%.4f | Collisions=%zu | MaxChain=%zu\n",
           g_graph.active_count, ACCOUNT_HASH_BUCKETS, load_factor,
           g_graph.collision_count, max_chain);
    printf("[DSA:ADJ_GRAPH]  Vertices=%zu | DirectedEdges=%zu | TemporalPrunes=%zu\n",
           g_graph.active_count, g_graph.total_edges, g_temporal_prunes);
    printf("[DSA:BFS_QUEUE]  Enqueues=%zu | Dequeues=%zu | PeakOccupancy=%zu/%zu\n",
           g_bfs_queue.total_enqueues, g_bfs_queue.total_dequeues,
           g_bfs_queue.peak_size, g_bfs_queue.capacity);
    printf("[DSA:DFS_STACK]  Pushes=%zu | Pops=%zu | PeakDepth=%zu/%zu\n",
           g_dfs_stack.total_pushes, g_dfs_stack.total_pops,
           g_dfs_stack.peak_depth, g_dfs_stack.capacity);
    printf("[DSA:MAX_HEAP]   Inserts=%zu | Extracts=%zu\n",
           g_alert_heap.total_inserts, g_alert_heap.total_extracts);
    printf("[DSA:SPARSE_SET] Epochs=%u | PeakPairs=%zu | Memory=%zu KB (vs 195312 KB dense matrix)\n",
           g_pair_set.current_epoch, g_pair_set.peak_used, sparse_kb);
}

static int compare_account_nodes_by_id(const void *a, const void *b) {
    const AccountNode *na = *(const AccountNode * const *)a;
    const AccountNode *nb = *(const AccountNode * const *)b;
    if (na->account_id < nb->account_id) return -1;
    if (na->account_id > nb->account_id) return 1;
    return 0;
}

void run_full_sweep(void) {
    printf("\n[SWEEP] Running full-graph smurfing (BFS Queue) + cycle (DFS Stack) sweep...\n");
    int total_patterns = 0;

    AccountNode **ordered = NULL;
    if (g_graph.active_count > 0) {
        ordered = (AccountNode **)malloc(g_graph.active_count * sizeof(AccountNode *));
        if (ordered != NULL) {
            memcpy(ordered, g_graph.active_list, g_graph.active_count * sizeof(AccountNode *));
            qsort(ordered, g_graph.active_count, sizeof(AccountNode *), compare_account_nodes_by_id);
        }
    }

    AccountNode **list = (ordered != NULL) ? ordered : g_graph.active_list;

    for (size_t i = 0; i < g_graph.active_count; i++) {
        AccountNode *acc = list[i];
        int hits = scan_fan_in_bfs(acc) + scan_cycles_dfs(acc, true);
        if (hits == 0) {
            printf("[CLEAN] No anomalies detected from origin account %d.\n", acc->account_id);
        }
        total_patterns += hits;
    }

    free(ordered);

    flush_alert_heap_to_output();

    printf("[SWEEP] Sweep complete. Total anomalous networks flagged: %d\n", total_patterns);
    print_dsa_telemetry();
}

/* ============================================================
 *  SECTION 10: DETERMINISTIC MEMORY TEARDOWN
 * ============================================================ */

void teardown_system(void) {
    size_t freed_nodes = 0;
    size_t freed_edges = 0;

    for (size_t i = 0; i < g_graph.active_count; i++) {
        AccountNode *node = g_graph.active_list[i];
        TransactionEdge *edge = node->outgoing_head;
        while (edge != NULL) {
            TransactionEdge *next = edge->next;
            free(edge);
            freed_edges++;
            edge = next;
        }
        free(node);
        freed_nodes++;
    }

    free(g_graph.active_list);
    free(g_pair_set.slots);
    free(g_bfs_queue.data);
    free(g_dfs_stack.frames);
    free(g_alert_heap.items);
    free(g_touched_nodes);

    memset(&g_graph, 0, sizeof(g_graph));
    g_pair_set.slots    = NULL;
    g_bfs_queue.data    = NULL;
    g_dfs_stack.frames  = NULL;
    g_alert_heap.items  = NULL;
    g_touched_nodes     = NULL;

    printf("[TEARDOWN] System clean. Freed %zu nodes, %zu edges. Zero leaks.\n",
           freed_nodes, freed_edges);
}

/* ============================================================
 *  SECTION 11: CLI & BATCH ENTRYPOINT
 * ============================================================ */

static void print_menu(void) {
    printf("\n");
    printf("============================================\n");
    printf("  AEGIS — Multi-DSA AML Engine\n");
    printf("============================================\n");
    printf("  1. Load Dataset from CSV\n");
    printf("  2. Inject Live Transaction\n");
    printf("  3. Run Targeted Scan (Single Account)\n");
    printf("  4. Run Full-Graph Sweep (BFS + DFS + Heap)\n");
    printf("  5. Show DSA Telemetry & Memory Stats\n");
    printf("  6. Exit & Cleanup\n");
    printf("============================================\n");
    printf("  Choice: ");
}

static void flush_stdin(void) {
    int c;
    while ((c = getchar()) != '\n' && c != EOF) {}
}

int main(int argc, char *argv[]) {
    if (argc >= 3 && strcmp(argv[1], "--batch") == 0) {
        init_system();
        load_dataset(argv[2]);

        if (argc >= 5 && strcmp(argv[3], "--origin") == 0) {
            int origin_id = atoi(argv[4]);
            printf("\n[SCAN] Running targeted scan on Account [%d]...\n", origin_id);
            detect_smurfing(origin_id);
            print_dsa_telemetry();
        } else {
            run_full_sweep();
        }

        teardown_system();
        return 0;
    }

    init_system();
    int choice;

    while (1) {
        print_menu();
        if (scanf("%d", &choice) != 1) {
            flush_stdin();
            printf("[INPUT ERROR] Enter a number 1-6.\n");
            continue;
        }
        flush_stdin();

        switch (choice) {
            case 1: {
                char filename[256];
                printf("  CSV filename [default: %s]: ", DATASET_DEFAULT);
                if (fgets(filename, sizeof(filename), stdin) != NULL) {
                    char *start = filename;
                    while (*start == ' ' || *start == '\t') start++;
                    size_t len = strlen(start);
                    while (len > 0 && (start[len - 1] == '\n' || start[len - 1] == '\r' ||
                                       start[len - 1] == ' '  || start[len - 1] == '\t')) {
                        start[--len] = '\0';
                    }
                    if (len == 0) {
                        strncpy(filename, DATASET_DEFAULT, sizeof(filename) - 1);
                        filename[sizeof(filename) - 1] = '\0';
                    } else if (start != filename) {
                        memmove(filename, start, len + 1);
                    }
                }
                load_dataset(filename);
                break;
            }
            case 2: {
                int   sender, receiver;
                float amount;
                printf("  Sender ID:   ");
                if (scanf("%d", &sender) != 1) { flush_stdin(); break; }
                flush_stdin();
                printf("  Receiver ID: ");
                if (scanf("%d", &receiver) != 1) { flush_stdin(); break; }
                flush_stdin();
                printf("  Amount:      ");
                if (scanf("%f", &amount) != 1) { flush_stdin(); break; }
                flush_stdin();
                time_t now = time(NULL);
                add_transaction(sender, receiver, amount, now);
                printf("[TX] Injected %d -> %d ($%.2f) at %ld.\n",
                       sender, receiver, amount, (long)now);
                break;
            }
            case 3: {
                int origin_id;
                printf("  Origin Account ID to scan: ");
                if (scanf("%d", &origin_id) == 1) {
                    flush_stdin();
                    detect_smurfing(origin_id);
                } else {
                    flush_stdin();
                }
                break;
            }
            case 4:
                run_full_sweep();
                break;
            case 5:
                print_dsa_telemetry();
                break;
            case 50:
            case 6:
                teardown_system();
                printf("[AEGIS] Shutdown complete.\n");
                return 0;
            default:
                printf("[INPUT] Invalid choice. Enter 1-6.\n");
                break;
        }
    }
}
