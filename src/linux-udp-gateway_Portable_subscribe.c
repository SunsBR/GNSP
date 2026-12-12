#define _DEFAULT_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>
#include <inttypes.h>    
#include <sys/time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/types.h>
#include <sys/stat.h>

#define GNSP_PORT               8266        
#define TRANSIT_LIMIT           300         
#define SYNC_WINDOW             200         
#define BLOOM_BITS              2032        // 254 Bytes * 8
#define MAX_GNSP_PAYLOAD        240         
#define HASH_FUNCTIONS          4           
#define TIME_BLOOM_CYCLE	30

// --- Hardcoded Local Group Subscription List ---
#define SUBSCRIBED_GROUPS_COUNT 3
static const char *SUBSCRIBED_GROUPS[SUBSCRIBED_GROUPS_COUNT] = {
    "tech.hardware",
    "gossip.general",
    "nodes.status"
};

// --- Core Data Structures ---
typedef struct {
    uint64_t msg_id_hash;
    uint8_t payload_len;
    char group_name[17];            
    char payload[MAX_GNSP_PAYLOAD];
} RAM_Transit_Entry;

static RAM_Transit_Entry transit_ring_buffer[TRANSIT_LIMIT];
static uint32_t write_index = 0;
static bool buffer_is_full = false;

// --- Helper to append message payloads to group files inside groups/ subdirectory ---
static void persist_message_to_group_file(const char *group_name, uint64_t msg_hash, const char *data, uint8_t len) {
    // Ensure the groups directory exists
    struct stat st = {0};
    if (stat("groups", &st) == -1) {
        mkdir("groups", 0755);
    }
    
    char filepath[64];
    snprintf(filepath, sizeof(filepath), "groups/%s", group_name);
    
    // Open file in append mode to build historical record log
    FILE *fp = fopen(filepath, "a");
    if (fp != NULL) {
        // Log clear boundaries for entries
        fprintf(fp, "[MSGID: 0x%016" PRIx64 " | LEN: %d]\n", msg_hash, len);
        fwrite(data, 1, len, fp);
        fprintf(fp, "\n\n");
        fclose(fp);
    }
}

// --- Helper function to check if a group is locally subscribed ---
static bool is_group_subscribed(const char *group_name) {
    for (int i = 0; i < SUBSCRIBED_GROUPS_COUNT; i++) {
        if (strcmp(SUBSCRIBED_GROUPS[i], group_name) == 0) {
            return true;
        }
    }
    return false;
}

// --- Enhanced Avalanche 32/64-bit Bit-Mixer ---
uint32_t run_gnsp_hash(uint64_t input, uint8_t seed) {
    uint32_t low  = (uint32_t)(input & 0xFFFFFFFFULL);
    uint32_t high = (uint32_t)((input >> 32) & 0xFFFFFFFFULL);
    uint32_t hash = (low ^ high) + seed; 
    
    hash ^= hash >> 16;
    hash *= 0x85ebca6b;
    hash ^= hash >> 13;
    hash *= 0xc2b2ae35;
    hash ^= hash >> 16;
    
    return hash;
}

// --- Architecture-Safe Network Endian Wire Unpacking ---
uint64_t unpack_uint64_safe(const uint8_t *buffer) {
    uint64_t value = 0;
    for (int i = 0; i < 8; i++) {
        value = (value << 8) | buffer[i];
    }
    return value;
}

uint32_t unpack_uint32_safe(const uint8_t *buffer) {
    uint32_t value = 0;
    for (int i = 0; i < 4; i++) {
        value = (value << 8) | buffer[i];
    }
    return value;
}

// --- Architecture-Safe Network Endian Wire Packing ---
void pack_uint64_safe(uint8_t *buffer, uint64_t value) {
    for (int i = 7; i >= 0; i--) {
        buffer[i] = (uint8_t)(value & 0xFF);
        value >>= 8;
    }
}

// --- Strict Boundary Cache Verification ---
static bool is_already_cached(uint64_t hash) {
    uint32_t total_items = buffer_is_full ? TRANSIT_LIMIT : write_index;
    for (uint32_t i = 0; i < total_items; i++) {
        if (transit_ring_buffer[i].msg_id_hash == hash) {
            return true;
        }
    }
    return false;
}

// --- Safe Ring Buffer Entry Write ---
static void add_to_transit(uint64_t hash, const char *group_name, const char* data, uint8_t len) {
    transit_ring_buffer[write_index].msg_id_hash = hash;
    transit_ring_buffer[write_index].payload_len = len;
    
    strncpy(transit_ring_buffer[write_index].group_name, group_name, 16);
    transit_ring_buffer[write_index].group_name[16] = '\0';
    
    memcpy(transit_ring_buffer[write_index].payload, data, len);
    
    write_index++;
    if (write_index >= TRANSIT_LIMIT) {
        write_index = 0;
        buffer_is_full = true;
    }
}

// --- Original, Restored Bloom Generation Engine ---
static void generate_local_bloom(uint8_t *bloom_buffer) {
    memset(bloom_buffer, 0, 254);
    
    uint32_t total_items = buffer_is_full ? TRANSIT_LIMIT : write_index;
    uint32_t count_to_scan = (total_items < SYNC_WINDOW) ? total_items : SYNC_WINDOW;
    
    for (uint32_t i = 0; i < count_to_scan; i++) {
        uint32_t target_idx = (write_index + TRANSIT_LIMIT - 1 - i) % TRANSIT_LIMIT;
        uint64_t msg_hash = transit_ring_buffer[target_idx].msg_id_hash;
        
        if (msg_hash == 0) continue; 

        for (uint8_t k = 0; k < HASH_FUNCTIONS; k++) {
            uint32_t bit_index = run_gnsp_hash(msg_hash, k) % BLOOM_BITS;
            uint32_t byte_pos = bit_index / 8;
            uint8_t bit_mask = (uint8_t)(1 << (bit_index % 8));
            bloom_buffer[byte_pos] |= bit_mask;
        }
    }
}

// --- Hardened Cross-Platform Bloom Math Verification ---
static uint8_t is_hash_in_filter(const uint8_t *filter, uint64_t hash) {
    if (hash == 0) return 1; 
    
    for (uint8_t k = 0; k < HASH_FUNCTIONS; k++) {
        uint32_t bit_index = run_gnsp_hash(hash, k) % BLOOM_BITS;
        uint32_t byte_pos = bit_index / 8;
        uint8_t bit_mask = (uint8_t)(1 << (bit_index % 8));
        
        if (!(filter[byte_pos] & bit_mask)) {
            return 0; 
        }
    }
    return 1; 
}

// --- Hardened Bloom Evaluation Engine ---
static void handle_incoming_bloom(int sock, const struct sockaddr_in *source_addr, const uint8_t *incoming_bloom, socklen_t addr_len) {
    uint8_t *raw_ip_bytes = (uint8_t *)&source_addr->sin_addr.s_addr;
    
    if (raw_ip_bytes[0] == 127 && raw_ip_bytes[1] == 0 && raw_ip_bytes[2] == 0 && raw_ip_bytes[3] == 1) {
        return; 
    }

    struct sockaddr_in unicast_repair_addr;
    memset(&unicast_repair_addr, 0, sizeof(unicast_repair_addr));
    unicast_repair_addr.sin_family = AF_INET;
    unicast_repair_addr.sin_port = source_addr->sin_port;
    unicast_repair_addr.sin_addr.s_addr = source_addr->sin_addr.s_addr;

    uint32_t total_items = buffer_is_full ? TRANSIT_LIMIT : write_index;
    
    uint64_t sent_repairs[TRANSIT_LIMIT];
    uint32_t sent_count = 0;
    memset(sent_repairs, 0, sizeof(sent_repairs));

    for (uint32_t i = 0; i < total_items; i++) {
        uint32_t target_idx = (write_index + TRANSIT_LIMIT - 1 - i) % TRANSIT_LIMIT;
        uint64_t local_hash = transit_ring_buffer[target_idx].msg_id_hash;
        
        if (local_hash == 0) continue; 

        bool already_repaired_now = false;
        for (uint32_t c = 0; c < sent_count; c++) {
            if (sent_repairs[c] == local_hash) {
                already_repaired_now = true;
                break;
            }
        }
        if (already_repaired_now) continue; 

        if (is_hash_in_filter(incoming_bloom, local_hash) == 0) {
            uint8_t tx_frame[255];
            uint8_t g_len = strlen(transit_ring_buffer[target_idx].group_name);
            if (g_len == 0) g_len = 1; 

            tx_frame[0] = (0x1 << 4) | ((g_len - 1) & 0x0F); 
            pack_uint64_safe(&tx_frame[1], local_hash);
            memcpy(&tx_frame[9], transit_ring_buffer[target_idx].group_name, g_len);
            
            uint8_t p_len = transit_ring_buffer[target_idx].payload_len;
            if (p_len > MAX_GNSP_PAYLOAD) p_len = MAX_GNSP_PAYLOAD;
            memcpy(&tx_frame[9 + g_len], transit_ring_buffer[target_idx].payload, p_len);
            
            sendto(sock, tx_frame, 9 + g_len + p_len, 0, (struct sockaddr *)&unicast_repair_addr, sizeof(unicast_repair_addr));
            printf("DEBUG: Sending repair packet\n");
            
            sent_repairs[sent_count++] = local_hash;
            usleep(5000); 
        }
    }
}

// --- Full Procedural Generation Engine for 0x4/0x5 Merkle Tries ---
static void build_symmetric_merkle_array(const char *group_name, uint8_t depth, uint32_t target_branch, uint8_t *output_buffer) {
    // 3 complete consecutive layers below target depth
    // Layer 0: 8 Nodes (32 bytes), Layer 1: 16 Nodes (64 bytes), Layer 2: 32 Nodes (128 bytes)
    uint32_t layer0_hashes[8]  = {0};
    uint32_t layer1_hashes[16] = {0};
    uint32_t layer2_hashes[32] = {0};
    
    uint32_t total_items = buffer_is_full ? TRANSIT_LIMIT : write_index;
    
    // Step 1: Populating Lowest Relative Layer (Layer 2, 32 Slots) with data allocations
    // The target_branch represents a 32-bit prefix of the higher part of the 64-bit message ID.
    // Layer 2 adds 5 additional routing bits to the address validation (depth + 3 bits down)
    for (uint32_t i = 0; i < total_items; i++) {
        if (strcmp(transit_ring_buffer[i].group_name, group_name) != 0) {
            continue;
        }
        
        uint64_t hash_val = transit_ring_buffer[i].msg_id_hash;
        uint32_t high_bits = (uint32_t)(hash_val >> 32);
        
        // Match base coordination branch check
        if (depth > 0) {
            uint32_t mask = (0xFFFFFFFFULL << (32 - depth));
            if ((high_bits & mask) != (target_branch & mask)) {
                continue;
            }
        }
        
        // Locate matching bucket slot index at Layer 2
        // Layer 2 uses bits from: 32 - depth - 1 down to 32 - depth - 5
        uint8_t shift_offset = 32 - depth - 5;
        uint8_t slot_idx = (high_bits >> shift_offset) & 0x1F; // 5 bits = 32 slots
        
        // Accumulate matching metrics using our local run_gnsp_hash engine
        layer2_hashes[slot_idx] = layer2_hashes[slot_idx] ^ run_gnsp_hash(hash_val, 0x44);
    }
    
    // Step 2: Bubble up to Layer 1 (16 Nodes)
    for (int i = 0; i < 16; i++) {
        uint64_t combined = ((uint64_t)layer2_hashes[i * 2] << 32) | layer2_hashes[(i * 2) + 1];
        layer1_hashes[i] = run_gnsp_hash(combined, 0x41);
    }
    
    // Step 3: Bubble up to Layer 0 (8 Nodes)
    for (int i = 0; i < 8; i++) {
        uint64_t combined = ((uint64_t)layer1_hashes[i * 2] << 32) | layer1_hashes[(i * 2) + 1];
        layer0_hashes[i] = run_gnsp_hash(combined, 0x40);
    }
    
    // Step 4: Serialize the continuous array structures to the 224-byte payload block
    uint8_t *ptr = output_buffer;
    for (int i = 0; i < 8; i++) {
        ptr[0] = (layer0_hashes[i] >> 24) & 0xFF; ptr[1] = (layer0_hashes[i] >> 16) & 0xFF;
        ptr[2] = (layer0_hashes[i] >> 8) & 0xFF;  ptr[3] = layer0_hashes[i] & 0xFF;
        ptr += 4;
    }
    for (int i = 0; i < 16; i++) {
        ptr[0] = (layer1_hashes[i] >> 24) & 0xFF; ptr[1] = (layer1_hashes[i] >> 16) & 0xFF;
        ptr[2] = (layer1_hashes[i] >> 8) & 0xFF;  ptr[3] = layer1_hashes[i] & 0xFF;
        ptr += 4;
    }
    for (int i = 0; i < 32; i++) {
        ptr[0] = (layer2_hashes[i] >> 24) & 0xFF; ptr[1] = (layer2_hashes[i] >> 16) & 0xFF;
        ptr[2] = (layer2_hashes[i] >> 8) & 0xFF;  ptr[3] = layer2_hashes[i] & 0xFF;
        ptr += 4;
    }
}

// --- Main Server Process ---
int main(int argc, char const *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <peer_ip_1> [peer_ip_2] ... [peer_ip_n]\n", argv[0]);
        exit(EXIT_FAILURE);
    }

    int server_fd;
    uint8_t rx_buffer[512]; 
    struct sockaddr_in address;

    memset(transit_ring_buffer, 0, sizeof(transit_ring_buffer));

    if ((server_fd = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
        perror("Socket creation failed");
        exit(EXIT_FAILURE);
    }

    int broadcast_permission = 1;
    if (setsockopt(server_fd, SOL_SOCKET, SO_BROADCAST, &broadcast_permission, sizeof(broadcast_permission)) < 0) {
        perror("Failed to set SO_BROADCAST option");
        close(server_fd);
        exit(EXIT_FAILURE);
    }

    struct timeval tv;
    tv.tv_sec = 1; 
    tv.tv_usec = 0;
    if (setsockopt(server_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) {
        perror("Failed to set SO_RCVTIMEO option");
        close(server_fd);
        exit(EXIT_FAILURE);
    }

    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons(GNSP_PORT);

    if (bind(server_fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
        perror("Bind failed");
        close(server_fd);
        exit(EXIT_FAILURE);
    }

    printf("GNSP-3 Hybrid Single-Threaded Linux Gateway Active on UDP Port %d...\n", GNSP_PORT);
    time_t last_bloom_time = time(NULL); 

    while (1) {
        struct sockaddr_in client_address;
        memset(&client_address, 0, sizeof(client_address));
        socklen_t addr_len = sizeof(client_address);

        time_t now = time(NULL);

        if (now - last_bloom_time >= TIME_BLOOM_CYCLE) {
            last_bloom_time = now; 

            uint8_t outbound_frame[255];
            memset(outbound_frame, 0, sizeof(outbound_frame));
            outbound_frame[0] = 0x30; 
            generate_local_bloom(&outbound_frame[1]);

            for (int i = 1; i < argc; i++) {
                struct sockaddr_in peer_addr;
                memset(&peer_addr, 0, sizeof(peer_addr));
                peer_addr.sin_family = AF_INET;
                peer_addr.sin_port = htons(GNSP_PORT);
                
                if (inet_pton(AF_INET, argv[i], &peer_addr.sin_addr) > 0) {
                    sendto(server_fd, outbound_frame, 255, 0, (struct sockaddr *)&peer_addr, sizeof(peer_addr));
                }
            }
            printf("[GOSSIP] Dispatched 0x3 Bloom filter matrix pulse to full peer list.\n");
        }

        ssize_t len = recvfrom(server_fd, rx_buffer, sizeof(rx_buffer) - 1, 0, 
                               (struct sockaddr *)&client_address, &addr_len);

        if (len < 1) continue;

        uint8_t *raw_ip_bytes = (uint8_t *)&client_address.sin_addr.s_addr;
        uint8_t ip_b1 = raw_ip_bytes[0]; uint8_t ip_b2 = raw_ip_bytes[1];
        uint8_t ip_b3 = raw_ip_bytes[2]; uint8_t ip_b4 = raw_ip_bytes[3];

        uint8_t frame_type = (rx_buffer[0] >> 4) & 0x0F;
        uint8_t group_len = (rx_buffer[0] & 0x0F) + 1; 

        switch (frame_type) {
            case 0x1: { // DATA FRAME ARRIVED
                if (len < 9 + group_len) break;
                
                uint64_t incoming_hash = unpack_uint64_safe(&rx_buffer[1]);
                
                char extracted_group[17];
                memcpy(extracted_group, &rx_buffer[9], group_len);
                extracted_group[group_len] = '\0';
                
                uint16_t payload_offset = 9 + group_len;
                int16_t payload_bytes = len - payload_offset;
                if (payload_bytes < 0) payload_bytes = 0;
                if (payload_bytes > MAX_GNSP_PAYLOAD) payload_bytes = MAX_GNSP_PAYLOAD;
                
                // 1. GLOBAL FAST-TRANSIT COMPLIANCE: Unconditionally cache message data
                if (is_already_cached(incoming_hash)) {
                    printf("[DATA] Dup msg received hash: %016" PRIx64 " from %u.%u.%u.%u\n", 
                            incoming_hash, ip_b1, ip_b2, ip_b3, ip_b4);  
                    break; 
                }
                
                // Add completely to transit ring buffer
                add_to_transit(incoming_hash, extracted_group, (char*)&rx_buffer[payload_offset], (uint8_t)payload_bytes);
                
                char text_preview[MAX_GNSP_PAYLOAD + 1];
                memcpy(text_preview, &rx_buffer[9+group_len], payload_bytes);
                text_preview[payload_bytes] = '\0';
                printf("[DATA] Cached message hash: %016" PRIx64 " [Group: %s] from %u.%u.%u.%u\n", 
                        incoming_hash, extracted_group, ip_b1, ip_b2, ip_b3, ip_b4);
                printf("       └─ Content Group %s - Payload (%u Bytes): \"%s\"\n", extracted_group ,payload_bytes, text_preview);

                // 2. FILE SYSTEM REPLICATION LAYER: Save content directly to specific group file if subscribed
                if (is_group_subscribed(extracted_group)) {
                    printf("       \u2514\u2500 [STORAGE OPT-IN] Subscribed group hit. Persisting payload to file.\n");
                    persist_message_to_group_file(extracted_group, incoming_hash, (char*)&rx_buffer[payload_offset], (uint8_t)payload_bytes);
                } else {
                    printf("       \u2514\u2500 [ROUTER PASS] Unsubscribed channel. Retained in memory buffer only.\n");
                }
                break;
            }
            case 0x2: { // REQ FRAME ARRIVED
                if (len < 9) break;
                
                uint64_t requested_hash = unpack_uint64_safe(&rx_buffer[1]);
                uint32_t total_items = buffer_is_full ? TRANSIT_LIMIT : write_index;
                
                for (uint32_t i = 0; i < total_items; i++) {
                    if (transit_ring_buffer[i].msg_id_hash == requested_hash) {
                        uint8_t tx_frame[255];
                        uint8_t g_len = strlen(transit_ring_buffer[i].group_name);
                        if (g_len == 0) g_len = 1;
                        
                        tx_frame[0] = (0x1 << 4) | ((g_len - 1) & 0x0F); 
                        pack_uint64_safe(&tx_frame[1], requested_hash);
                        memcpy(&tx_frame[9], transit_ring_buffer[i].group_name, g_len);
                        
                        uint8_t p_len = transit_ring_buffer[i].payload_len;
                        memcpy(&tx_frame[9 + g_len], transit_ring_buffer[i].payload, p_len);
                        
                        sendto(server_fd, tx_frame, 9 + g_len + p_len, 0, (struct sockaddr *)&client_address, addr_len);
                        printf("[REQ] Served explicit repair for hash: %016" PRIx64 " to %u.%u.%u.%u\n", 
                                requested_hash, ip_b1, ip_b2, ip_b3, ip_b4);
                        break;
                    }
                }
                break;
            }
            case 0x3: { // GLOBAL BLOOM ARRIVED
                if (len != 255) break; 
                printf("[BLOOM] Scanning matrix filter request from %u.%u.%u.%u\n", ip_b1, ip_b2, ip_b3, ip_b4);
                handle_incoming_bloom(server_fd, &client_address, &rx_buffer[1], addr_len);
                break;
            }
            case 0x4: { // STATE TREE FRAME ARRIVED
                uint16_t standard_headers = 1 + group_len + 1 + 4; 
                if (len < standard_headers) break;
                
                char tree_group[17];
                memcpy(tree_group, &rx_buffer[1], group_len);
                tree_group[group_len] = '\0';
                
                uint8_t depth_level = rx_buffer[1 + group_len];
                uint32_t target_bucket = unpack_uint32_safe(&rx_buffer[1 + group_len + 1]);
                
                printf("[MERKLE-TREE] Archive layer summary read for group: %s (Depth: %u, Bucket: 0x%08x) from %u.%u.%u.%u\n", 
                        tree_group, depth_level, target_bucket, ip_b1, ip_b2, ip_b3, ip_b4);
                break;
            }
            case 0x5: { // MERKLE-REQ FRAME ARRIVED
                uint16_t req_headers = 1 + group_len + 1 + 4;
                if (len < req_headers) break;
                
                char req_group[17];
                memcpy(req_group, &rx_buffer[1], group_len);
                req_group[group_len] = '\0';
                
                uint8_t requested_depth = rx_buffer[1 + group_len];
                uint32_t parent_bucket = unpack_uint32_safe(&rx_buffer[1 + group_len + 1]);
                
                printf("[MERKLE-REQ] Subtree resolution evaluation match detected for group: %s (Depth: %u) from %u.%u.%u.%u\n", 
                        req_group, requested_depth, ip_b1, ip_b2, ip_b3, ip_b4);
                break;
            }
            default:
                break;
        }
    }

    close(server_fd);
    return 0;
}
