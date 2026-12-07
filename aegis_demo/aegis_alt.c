/*
 * AEGIS: Anti-Money Laundering Smurfing Detection Engine
 * Version 2.2 — DUAL THRESHOLD EXTENSION
 * Language: ANSI C (C99/C11)
 * Architecture: In-memory adjacency list graph.
 */

#include <stdio.h>
#include <stdlib.h>
#include <stdbool.h>
#include <time.h>
#include <string.h>

/* ============================================================
 *  SECTION 1: CONSTANTS & MACROS
 * ============================================================ */

#define MAX_ACCOUNTS      10000
#define SMURF_TIME_WINDOW 3600          /* 1 hour (High Alert)      */
#define SUSPECT_TIME_WINDOW 86400       /* 24 hours (Weak Suspicion)*/
#define SMURF_HOPS        4             /* TWEAKED: Increased from 3 to 4 */
#define BFS_QUEUE_SIZE    (MAX_ACCOUNTS * 2)
#define ALERT_LOG_FILE    "fraud_alerts.log"
#define DATASET_DEFAULT   "transactions.csv"

/* ============================================================
 *  SECTION 2: CORE DATA STRUCTURES
 * ============================================================ */

typedef struct TransactionEdge {
    struct AccountNode    *receiver;
    float                  amount;
    time_t                 timestamp;
    struct TransactionEdge *next;
} TransactionEdge;

typedef struct AccountNode {
    int              account_id;
    bool             visited;                  
    TransactionEdge *outgoing_transactions;
} AccountNode;

AccountNode *account_registry[MAX_ACCOUNTS];

/* Dual runtime tracking structures for distinct classification tiers */
static int   terminal_hit_count[MAX_ACCOUNTS];
static int   suspect_hit_count[MAX_ACCOUNTS];
static bool *contributed = NULL;   
static bool *contributed_suspect = NULL;

/* ============================================================
 *  SECTION 3: BFS QUEUE
 * ============================================================ */

typedef struct {
    int    node_id;
    int    depth;
    time_t origin_time;
    int    intermediate_id;   
} QueueEntry;

typedef struct {
    QueueEntry data[BFS_QUEUE_SIZE];
    int front;
    int rear;
    int size;
} BFSQueue;

static void queue_init(BFSQueue *q) {
    q->front = 0;
    q->rear  = 0;
    q->size  = 0;
}

static bool queue_is_empty(const BFSQueue *q) {
    return q->size == 0;
}

static bool queue_enqueue(BFSQueue *q, int node_id, int depth,
                          time_t origin_time, int intermediate_id) {
    if (q->size >= BFS_QUEUE_SIZE) {
        fprintf(stderr, "[WARN] BFS queue overflow. Traversal may be incomplete.\n");
        return false;
    }
    q->data[q->rear].node_id         = node_id;
    q->data[q->rear].depth           = depth;
    q->data[q->rear].origin_time     = origin_time;
    q->data[q->rear].intermediate_id = intermediate_id;
    q->rear  = (q->rear + 1) % BFS_QUEUE_SIZE;
    q->size++;
    return true;
}

static QueueEntry queue_dequeue(BFSQueue *q) {
    QueueEntry entry = q->data[q->front];
    q->front = (q->front + 1) % BFS_QUEUE_SIZE;
    q->size--;
    return entry;
}

/* ============================================================
 *  SECTION 4: VALIDATION & REGISTRY INITIALIZATION
 * ============================================================ */

void init_system(void) {
    for (int i = 0; i < MAX_ACCOUNTS; i++) {
        account_registry[i] = NULL;
    }

    contributed = (bool *)calloc((size_t)MAX_ACCOUNTS * MAX_ACCOUNTS, sizeof(bool));
    contributed_suspect = (bool *)calloc((size_t)MAX_ACCOUNTS * MAX_ACCOUNTS, sizeof(bool));
    
    if (contributed == NULL || contributed_suspect == NULL) {
        fprintf(stderr, "[FATAL] calloc failed for bitset trackers. Aborting.\n");
        exit(EXIT_FAILURE);
    }

    printf("[AEGIS] System initialized. Tracking capacity: %d accounts at %d hops max.\n",
           MAX_ACCOUNTS, SMURF_HOPS);
}

bool validate_transaction(int sender, int receiver, float amount) {
    if (amount <= 0.0f) {
        fprintf(stderr, "[VALIDATION FAIL] Amount %.2f is non-positive.\n", amount);
        return false;
    }
    if (sender == receiver) {
        fprintf(stderr, "[VALIDATION FAIL] Self-loop: sender == receiver (%d).\n", sender);
        return false;
    }
    if (sender < 0 || sender >= MAX_ACCOUNTS) {
        fprintf(stderr, "[VALIDATION FAIL] Sender ID %d out of bounds.\n", sender);
        return false;
    }
    if (receiver < 0 || receiver >= MAX_ACCOUNTS) {
        fprintf(stderr, "[VALIDATION FAIL] Receiver ID %d out of bounds.\n", receiver);
        return false;
    }
    return true;
}

/* ============================================================
 *  SECTION 5: GRAPH MEMORY MANAGEMENT
 * ============================================================ */

AccountNode *get_or_create_account(int id) {
    if (id < 0 || id >= MAX_ACCOUNTS) {
        fprintf(stderr, "[ERROR] Account ID %d out of bounds.\n", id);
        return NULL;
    }
    if (account_registry[id] != NULL) {
        return account_registry[id];
    }
    AccountNode *node = (AccountNode *)malloc(sizeof(AccountNode));
    if (node == NULL) {
        fprintf(stderr, "[FATAL] malloc failed for AccountNode ID=%d.\n", id);
        return NULL;
    }
    node->account_id            = id;
    node->visited               = false;
    node->outgoing_transactions = NULL;
    account_registry[id]        = node;
    return node;
}

void add_transaction(int sender_id, int receiver_id, float amount, time_t timestamp) {
    if (!validate_transaction(sender_id, receiver_id, amount)) {
        return;
    }

    AccountNode *sender   = get_or_create_account(sender_id);
    AccountNode *receiver = get_or_create_account(receiver_id);

    if (sender == NULL || receiver == NULL) {
        return;
    }

    TransactionEdge *edge = (TransactionEdge *)malloc(sizeof(TransactionEdge));
    if (edge == NULL) {
        return;
    }

    edge->receiver  = receiver;
    edge->amount    = amount;
    edge->timestamp = timestamp;
    edge->next      = sender->outgoing_transactions;  
    sender->outgoing_transactions = edge;
}

/* ============================================================
 *  SECTION 6: FILE I/O
 * ============================================================ */

void load_dataset(const char *filename) {
    FILE *file = fopen(filename, "r");
    if (file == NULL) {
        fprintf(stderr, "[IO ERROR] Cannot open dataset: %s\n", filename);
        return;
    }

    int    sender, receiver;
    float  amount;
    long   ts_raw;
    int    loaded  = 0;
    int    skipped = 0;
    char   line[256];

    if (fgets(line, sizeof(line), file) != NULL) {
        if (sscanf(line, "%d,%d,%f,%ld", &sender, &receiver, &amount, &ts_raw) == 4) {
            time_t ts = (time_t)ts_raw;
            if (validate_transaction(sender, receiver, amount)) {
                add_transaction(sender, receiver, amount, ts);
                loaded++;
            } else {
                skipped++;
            }
        }
    }

    while (fscanf(file, " %d,%d,%f,%ld", &sender, &receiver, &amount, &ts_raw) == 4) {
        time_t ts = (time_t)ts_raw;
        if (validate_transaction(sender, receiver, amount)) {
            add_transaction(sender, receiver, amount, ts);
            loaded++;
        } else {
            skipped++;
        }
    }

    fclose(file);
    printf("[IO] Dataset loaded: %d transactions ingested, %d skipped.\n", loaded, skipped);
}

void log_tier_classification(const char* tier_label, int origin_id, int terminal_id, const int intermediates[], int intermediate_count, time_t time_detected) {
    FILE *log = fopen(ALERT_LOG_FILE, "a");
    if (log == NULL) return;

    char time_str[64];
    struct tm *tm_info = localtime(&time_detected);
    strftime(time_str, sizeof(time_str), "%Y-%m-%d %H:%M:%S", tm_info);

    fprintf(log, "[%s] Pattern Detected: Origin [%d] -> Intermediates [", tier_label, origin_id);
    printf("[%s] Pattern Detected: Origin [%d] -> Intermediates [", tier_label, origin_id);
    
    for (int i = 0; i < intermediate_count; i++) {
        fprintf(log, "%d%s", intermediates[i], (i < intermediate_count - 1) ? ", " : "");
        printf("%d%s", intermediates[i], (i < intermediate_count - 1) ? ", " : "");
    }

    fprintf(log, "] -> Terminal [%d] at [%s]\n", terminal_id, time_str);
    printf("] -> Terminal [%d] at [%s]\n", terminal_id, time_str);

    fclose(log);
}

/* ============================================================
 *  SECTION 7: BFS DETECTION ENGINE
 * ============================================================ */

void reset_visited_flags(void) {
    for (int i = 0; i < MAX_ACCOUNTS; i++) {
        if (account_registry[i] != NULL) {
            account_registry[i]->visited = false;
        }
    }
}

bool detect_smurfing(int origin_id) {
    if (origin_id < 0 || origin_id >= MAX_ACCOUNTS) return false;

    AccountNode *origin = account_registry[origin_id];
    if (origin == NULL) return false;

    memset(terminal_hit_count, 0, sizeof(terminal_hit_count));
    memset(suspect_hit_count, 0, sizeof(suspect_hit_count));
    memset(contributed, 0, (size_t)MAX_ACCOUNTS * MAX_ACCOUNTS * sizeof(bool));
    memset(contributed_suspect, 0, (size_t)MAX_ACCOUNTS * MAX_ACCOUNTS * sizeof(bool));

    BFSQueue queue;
    queue_init(&queue);

    time_t origin_time = 0;
    {
        TransactionEdge *e = origin->outgoing_transactions;
        if (e != NULL) {
            origin_time = e->timestamp;
            while (e != NULL) {
                if (e->timestamp < origin_time) origin_time = e->timestamp;
                e = e->next;
            }
        }
    }

    queue_enqueue(&queue, origin_id, 0, origin_time, -1);
    bool operational_hit = false;

    while (!queue_is_empty(&queue)) {
        QueueEntry current = queue_dequeue(&queue);

        if (current.depth >= SMURF_HOPS) {
            continue;
        }

        AccountNode *cur_node = account_registry[current.node_id];
        if (cur_node == NULL) continue;

        TransactionEdge *edge = cur_node->outgoing_transactions;
        while (edge != NULL) {
            AccountNode *next_node = edge->receiver;
            int          next_id   = next_node->account_id;

            double time_delta = difftime(edge->timestamp, current.origin_time);
            
            if (time_delta < 0.0) {
                edge = edge->next;
                continue;
            }

            int effective_intermediate = (current.depth == 0) ? next_id : current.intermediate_id;

            /* Route metrics based on multi-window chronological distance variables */
            if (current.depth >= 1 && effective_intermediate >= 0) {
                size_t matrix_idx = (size_t)effective_intermediate * MAX_ACCOUNTS + next_id;
                size_t middle_idx = (size_t)current.node_id * MAX_ACCOUNTS + next_id; // CATCHES DOWNSTREAM LINKS (DEPTH 2+)

                if (time_delta <= (double)SMURF_TIME_WINDOW) {
                    if (!contributed[matrix_idx]) {
                        contributed[matrix_idx] = true;
                        terminal_hit_count[next_id]++;
                    }
                    contributed[middle_idx] = true; // Mark this specific link as part of the alert network
                } else if (time_delta <= (double)SUSPECT_TIME_WINDOW) {
                    if (!contributed_suspect[matrix_idx]) {
                        contributed_suspect[matrix_idx] = true;
                        suspect_hit_count[next_id]++;
                    }
                    contributed_suspect[middle_idx] = true; // Mark this specific link as part of the suspect network
                }
            }

            if (current.depth + 1 < SMURF_HOPS) {
                queue_enqueue(&queue, next_id, current.depth + 1,
                              current.origin_time, effective_intermediate);
            }

            edge = edge->next;
        }
    }

    /* Consolidation Loop evaluating both alert classes safely */
    for (int t = 0; t < MAX_ACCOUNTS; t++) {
        int active_intermediates[MAX_ACCOUNTS];
        int int_count = 0;

        if (terminal_hit_count[t] >= 2) {
            /* TIER 1: High-Priority Alert Case */
            for (int m = 0; m < MAX_ACCOUNTS; m++) {
                if (contributed[(size_t)m * MAX_ACCOUNTS + t]) {
                    active_intermediates[int_count++] = m;
                }
            }
            log_tier_classification("ALERT", origin_id, t, active_intermediates, int_count, time(NULL));
            operational_hit = true;
        } 
        else if ((terminal_hit_count[t] + suspect_hit_count[t]) >= 2) {
            /* TIER 2: Weak Suspicion Case */
            for (int m = 0; m < MAX_ACCOUNTS; m++) {
                size_t idx_a = (size_t)m * MAX_ACCOUNTS + t;
                if (contributed[idx_a] || contributed_suspect[idx_a]) {
                    active_intermediates[int_count++] = m;
                }
            }
            log_tier_classification("SUSPECT", origin_id, t, active_intermediates, int_count, time(NULL));
            operational_hit = true;
        }
    }

    if (!operational_hit) {
        printf("[CLEAN] No anomalies detected from origin account %d.\n", origin_id);
    }

    return operational_hit;
}

void run_full_sweep(void) {
    printf("\n[SWEEP] Running full-graph smurfing sweep...\n");
    int active_triggers = 0;
    for (int i = 0; i < MAX_ACCOUNTS; i++) {
        if (account_registry[i] != NULL) {
            if (detect_smurfing(i)) {
                active_triggers++;
            }
        }
    }
    printf("[SWEEP] Sweep complete. Total anomalous networks flagged: %d\n", active_triggers);
}
/* ============================================================
 *  SECTION 8: TEARDOWN
 * ============================================================ */

void teardown_system(void) {
    int freed_nodes = 0;
    int freed_edges = 0;

    for (int i = 0; i < MAX_ACCOUNTS; i++) {
        if (account_registry[i] != NULL) {
            TransactionEdge *edge = account_registry[i]->outgoing_transactions;
            while (edge != NULL) {
                TransactionEdge *next_edge = edge->next;
                free(edge);
                freed_edges++;
                edge = next_edge;
            }
            free(account_registry[i]);
            account_registry[i] = NULL;
            freed_nodes++;
        }
    }

    if (contributed != NULL) { free(contributed); contributed = NULL; }
    if (contributed_suspect != NULL) { free(contributed_suspect); contributed_suspect = NULL; }

    printf("[TEARDOWN] System clean. Freed %d nodes, %d edges.\n", freed_nodes, freed_edges);
}

/* ============================================================
 *  SECTION 9: CLI MENU
 * ============================================================ */

static void print_menu(void) {
    printf("\n");
    printf("========================================\n");
    printf("  AEGIS v2.2 — AML Detection Engine\n");
    printf("========================================\n");
    printf("  1. Load Dataset from CSV\n");
    printf("  2. Inject Live Transaction\n");
    printf("  3. Run Smurfing Scan (Single Account)\n");
    printf("  4. Run Full-Graph Sweep\n");
    printf("  5. Exit & Cleanup\n");
    printf("========================================\n");
    printf("  Choice: ");
}

static void flush_stdin(void) {
    int c;
    while ((c = getchar()) != '\n' && c != EOF);
}

int main(void) {
    init_system();
    int choice;

    while (1) {
        print_menu();
        if (scanf("%d", &choice) != 1) {
            flush_stdin();
            printf("[INPUT ERROR] Enter a number 1-5.\n");
            continue;
        }
        flush_stdin();   

        switch (choice) {
            case 1: {
                char filename[256];
                printf("  CSV filename [default: %s]: ", DATASET_DEFAULT);
                if (fgets(filename, sizeof(filename), stdin) != NULL) {
                    size_t len = strlen(filename);
                    if (len > 0 && filename[len - 1] == '\n') filename[len - 1] = '\0';
                    if (strlen(filename) == 0) {
                        strncpy(filename, DATASET_DEFAULT, sizeof(filename) - 1);
                        filename[sizeof(filename) - 1] = '\0';
                    }
                }
                load_dataset(filename);
                break;
            }
            case 2: {
                int   sender, receiver;
                float amount;
                printf("  Sender ID:   ");   scanf("%d", &sender);   flush_stdin();
                printf("  Receiver ID: ");   scanf("%d", &receiver); flush_stdin();
                printf("  Amount:      ");   scanf("%f", &amount);   flush_stdin();
                time_t now = time(NULL);
                add_transaction(sender, receiver, amount, now);
                break;
            }
            case 3: {
                int origin_id;
                printf("  Origin Account ID to scan: ");
                scanf("%d", &origin_id); flush_stdin();
                detect_smurfing(origin_id);
                break;
            }
            case 4: {
                run_full_sweep();
                break;
            }
            case 5: {
                teardown_system();
                return 0;
            }
            default:
                break;
        }
    }
    return 0;
}
