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
#define TIME_BLOOM_CYCLE        30
#define TIME_MERKLE_CYCLE       45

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

typedef struct {
    uint64_t msg_id_hash;
    uint8_t payload_len;
    uint8_t padding[7]; // Alignment boundary 
    char payload[MAX_GNSP_PAYLOAD];
} Group_Record;

static RAM_Transit_Entry transit_ring_buffer[TRANSIT_LIMIT];
static uint32_t write_index = 0;
static bool buffer_is_full = false;

// --- Network Byte Ordering Packs/Unpacks ---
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

void pack_uint64_safe(uint8_t *buffer, uint64_t value) {
    for (int i = 7; i >= 0; i--) {
        buffer[i] = (uint8_t)(value & 0xFF);
        value >>= 8;
    }
}

void pack_uint32_safe(uint8_t *buffer, uint32_t value) {
    for (int i = 3; i >= 0; i--) {
        buffer[i] = (uint8_t)(value & 0xFF);
        value >>= 8;
    }
}

// --- Cryptographically Secure SipHash-2-4 Implementation ---
#define ROTL(x, b) (uint64_t)(((x) << (b)) | ((x) >> (64 - (b))))
#define SIPROUND do { \
    v0 += v1; v1 = ROTL(v1, 13); v1 ^= v0; v0 = ROTL(v0, 32); \
    v2 += v3; v3 = ROTL(v3, 16); v3 ^= v2; \
    v0 += v3; v3 = ROTL(v3, 21); v3 ^= v0; \
    v2 += v1; v1 = ROTL(v1, 17); v1 ^= v2; v2 = ROTL(v2, 32); \
} while (0)

uint64_t siphash24(const uint8_t *in, size_t inlen) {
    uint64_t k0 = 0x0706050403020100ULL;
    uint64_t k1 = 0x0F0E0D0C0B0A0908ULL;
    
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f6d6d65646162ULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;
    
    const uint8_t *end = in + (inlen & ~7);
    uint64_t m;
    
    for (const uint8_t *p = in; p < end; p += 8) {
        m = ((uint64_t)p[0]) | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) | 
            ((uint64_t)p[3] << 24) | ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) | 
            ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
        v3 ^= m;
        SIPROUND; SIPROUND;
        v0 ^= m;
    }
    
    uint64_t b = ((uint64_t)inlen) << 56;
    switch (inlen & 7) {
        case 7: b |= ((uint64_t)in[6]) << 48;
        case 6: b |= ((uint64_t)in[5]) << 40;
        case 5: b |= ((uint64_t)in[4]) << 32;
        case 4: b |= ((uint64_t)in[3]) << 24;
        case 3: b |= ((uint64_t)in[2]) << 16;
        case 2: b |= ((uint64_t)in[1]) << 8;
        case 1: b |= ((uint64_t)in[0]);
        case 0: break;
    }
    
    v3 ^= b;
    SIPROUND; SIPROUND;
    v0 ^= b;
    
    v2 ^= 0xff;
    SIPROUND; SIPROUND; SIPROUND; SIPROUND;
    
    return v0 ^ v1 ^ v2 ^ v3;
}

uint32_t run_gnsp_hash(uint64_t input, uint8_t seed) {
    uint8_t buf[9];
    buf[0] = (input >> 56) & 0xFF; buf[1] = (input >> 48) & 0xFF;
    buf[2] = (input >> 40) & 0xFF; buf[3] = (input >> 32) & 0xFF;
    buf[4] = (input >> 24) & 0xFF; buf[5] = (input >> 16) & 0xFF;
    buf[6] = (input >> 8) & 0xFF;  buf[7] = input & 0xFF;
    buf[8] = seed;
    
    uint64_t full_hash = siphash24(buf, 9);
    return (uint32_t)(full_hash ^ (full_hash >> 32));
}

// --- Subscription Utilities ---
static bool is_group_subscribed(const char *group_name) {
    for (int i = 0; i < SUBSCRIBED_GROUPS_COUNT; i++) {
        if (strcmp(SUBSCRIBED_GROUPS[i], group_name) == 0) {
            return true;
        }
    }
    return false;
}

// --- Storage Utilities ---
static bool is_hash_in_group_file(const char *group_name, uint64_t hash) {
    char filepath[64];
    snprintf(filepath, sizeof(filepath), "groups/%s.bin", group_name);
    FILE *fp = fopen(filepath, "rb");
    if (!fp) return false;
    
    Group_Record record;
    bool found = false;
    while (fread(&record, sizeof(Group_Record), 1, fp) == 1) {
        if (record.msg_id_hash == hash) {
            found = true;
            break;
        }
    }
    fclose(fp);
    return found;
}

static void persist_message_to_group_file(const char *group_name, uint64_t msg_hash, const char *data, uint8_t len) {
    struct stat st = {0};
    if (stat("groups", &st) == -1) {
        mkdir("groups", 0755);
    }
    
    char filepath[64];
    snprintf(filepath, sizeof(filepath), "groups/%s.bin", group_name);
    
    FILE *fp = fopen(filepath, "ab");
    if (fp != NULL) {
        Group_Record record;
        memset(&record, 0, sizeof(record));
        record.msg_id_hash = msg_hash;
        record.payload_len = len;
        memcpy(record.payload, data, len);
        
        fwrite(&record, sizeof(Group_Record), 1, fp);
        fclose(fp);
    }
}

// --- Active Cache Operations ---
static bool is_already_cached_in_ram(uint64_t hash) {
    uint32_t total_items = buffer_is_full ? TRANSIT_LIMIT : write_index;
    for (uint32_t i = 0; i < total_items; i++) {
        if (transit_ring_buffer[i].msg_id_hash == hash) {
            return true;
        }
    }
    return false;
}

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

static void load_archives_to_transit_on_startup() {
    printf("[STARTUP] Restoring local disk archives to volatile transit cache...\n");
    for (int g = 0; g < SUBSCRIBED_GROUPS_COUNT; g++) {
        char filepath[64];
        snprintf(filepath, sizeof(filepath), "groups/%s.bin", SUBSCRIBED_GROUPS[g]);
        
        FILE *fp = fopen(filepath, "rb");
        if (fp != NULL) {
            Group_Record record;
            uint32_t count = 0;
            while (fread(&record, sizeof(Group_Record), 1, fp) == 1) {
                add_to_transit(record.msg_id_hash, SUBSCRIBED_GROUPS[g], record.payload, record.payload_len);
                count++;
            }
            fclose(fp);
            printf("  \u2514\u2500 Synchronized %u entries from %s.bin\n", count, SUBSCRIBED_GROUPS[g]);
        }
    }
    printf("[STARTUP] Volatile active cache warm-up sequence complete.\n");
}

// --- Anti-Entropy Bloom Computations (RAM Only) ---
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
            
            sent_repairs[sent_count++] = local_hash;
            usleep(5000); 
        }
    }
}

// --- Merkle Generation Engine (Strictly Binary Storage File Only) ---
static void build_symmetric_merkle_array(const char *group_name, uint8_t depth, uint32_t target_branch, uint8_t *output_buffer) {
    uint32_t layer0_hashes[8]  = {0};
    uint32_t layer1_hashes[16] = {0};
    uint32_t layer2_hashes[32] = {0};
    
    char filepath[64];
    snprintf(filepath, sizeof(filepath), "groups/%s.bin", group_name);
    
    FILE *fp = fopen(filepath, "rb");
    if (fp != NULL) {
        Group_Record record;
        while (fread(&record, sizeof(Group_Record), 1, fp) == 1) {
            uint64_t hash_val = record.msg_id_hash;
            uint32_t high_bits = (uint32_t)(hash_val >> 32);
            
            if (depth > 0) {
                uint32_t mask = (0xFFFFFFFFULL << (32 - depth));
                if ((high_bits & mask) != (target_branch & mask)) {
                    continue;
                }
            }
            
            uint8_t shift_offset = 32 - depth - 5;
            uint8_t slot_idx = (high_bits >> shift_offset) & 0x1F;
            layer2_hashes[slot_idx] = layer2_hashes[slot_idx] ^ run_gnsp_hash(hash_val, 0x44);
        }
        fclose(fp);
    }
    
    for (int i = 0; i < 16; i++) {
        uint64_t combined = ((uint64_t)layer2_hashes[i * 2] << 32) | layer2_hashes[(i * 2) + 1];
        layer1_hashes[i] = run_gnsp_hash(combined, 0x41);
    }
    
    for (int i = 0; i < 8; i++) {
        uint64_t combined = ((uint64_t)layer1_hashes[i * 2] << 32) | layer1_hashes[(i * 2) + 1];
        layer0_hashes[i] = run_gnsp_hash(combined, 0x40);
    }
    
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

// --- Main Execution Context ---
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

    load_archives_to_transit_on_startup();

    printf("GNSP-3 Routing Node Running on UDP Port %d...\n", GNSP_PORT);
    time_t last_bloom_time = time(NULL); 
    time_t last_merkle_time = time(NULL);

    while (1) {
        struct sockaddr_in client_address;
        memset(&client_address, 0, sizeof(client_address));
        socklen_t addr_len = sizeof(client_address);

        time_t now = time(NULL);

        // --- TIMER 1: Automatic 0x3 Bloom Pulse (RAM context) ---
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
        }

        // --- TIMER 2: Automatic 0x4 Merkle Broadcast (Storage contexts) ---
        if (now - last_merkle_time >= TIME_MERKLE_CYCLE) {
            last_merkle_time = now;

            for (int g = 0; g < SUBSCRIBED_GROUPS_COUNT; g++) {
                const char *g_name = SUBSCRIBED_GROUPS[g];
                uint8_t g_len = strlen(g_name);
                
                uint8_t tx_frame[512];
                memset(tx_frame, 0, sizeof(tx_frame));
                
                tx_frame[0] = (0x4 << 4) | ((g_len - 1) & 0x0F);
                memcpy(&tx_frame[1], g_name, g_len);
                tx_frame[1 + g_len] = 0; 
                pack_uint32_safe(&tx_frame[1 + g_len + 1], 0); 
                
                build_symmetric_merkle_array(g_name, 0, 0, &tx_frame[1 + g_len + 1 + 4]);
                uint16_t total_tx_len = 1 + g_len + 1 + 4 + 224;

                for (int i = 1; i < argc; i++) {
                    struct sockaddr_in peer_addr;
                    memset(&peer_addr, 0, sizeof(peer_addr));
                    peer_addr.sin_family = AF_INET;
                    peer_addr.sin_port = htons(GNSP_PORT);
                    
                    if (inet_pton(AF_INET, argv[i], &peer_addr.sin_addr) > 0) {
                        sendto(server_fd, tx_frame, total_tx_len, 0, (struct sockaddr *)&peer_addr, sizeof(peer_addr));
                    }
                }
            }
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
            case 0x1: { // DATA FRAME (RAM and Long Storage integration)
                if (len < 9 + group_len) break;
                
                uint64_t incoming_hash = unpack_uint64_safe(&rx_buffer[1]);
                
                char extracted_group[17];
                memcpy(extracted_group, &rx_buffer[9], group_len);
                extracted_group[group_len] = '\0';
                
                uint16_t payload_offset = 9 + group_len;
                int16_t payload_bytes = len - payload_offset;
                if (payload_bytes < 0) payload_bytes = 0;
                if (payload_bytes > MAX_GNSP_PAYLOAD) payload_bytes = MAX_GNSP_PAYLOAD;
                
                // Rule: Check RAM Cache first
                bool is_duplicate = is_already_cached_in_ram(incoming_hash);
                
                // Rule: If subscribed and not in RAM, verify disk archive file bounds
                if (!is_duplicate && is_group_subscribed(extracted_group)) {
                    is_duplicate = is_hash_in_group_file(extracted_group, incoming_hash);
                }
                
                if (is_duplicate) {
                    break; 
                }
                
                // Store inside RAM ring buffer structure
                add_to_transit(incoming_hash, extracted_group, (char*)&rx_buffer[payload_offset], (uint8_t)payload_bytes);
                printf("[DATA] Cached message hash: %016" PRIx64 " [Group: %s] from %u.%u.%u.%u\n", 
                        incoming_hash, extracted_group, ip_b1, ip_b2, ip_b3, ip_b4);

                if (is_group_subscribed(extracted_group)) {
                    persist_message_to_group_file(extracted_group, incoming_hash, (char*)&rx_buffer[payload_offset], (uint8_t)payload_bytes);
                }
                break;
            }
            case 0x2: { // REQ FRAME (Lookup across RAM and Storage archives)
                if (len < 9) break;
                
                uint64_t requested_hash = unpack_uint64_safe(&rx_buffer[1]);
                uint32_t total_items = buffer_is_full ? TRANSIT_LIMIT : write_index;
                bool served = false;
                
                // Phase A: Resolve out of RAM cache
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
                        printf("[REQ] Served repair from RAM for hash: %016" PRIx64 "\n", requested_hash);
                        served = true;
                        break;
                    }
                }
                
                // Phase B: Resolve out of Subscription Binaries if RAM missed
                if (!served) {
                    for (int g = 0; g < SUBSCRIBED_GROUPS_COUNT; g++) {
                        char filepath[64];
                        snprintf(filepath, sizeof(filepath), "groups/%s.bin", SUBSCRIBED_GROUPS[g]);
                        FILE *fp = fopen(filepath, "rb");
                        if (fp) {
                            Group_Record record;
                            while (fread(&record, sizeof(Group_Record), 1, fp) == 1) {
                                if (record.msg_id_hash == requested_hash) {
                                    uint8_t tx_frame[255];
                                    uint8_t g_len = strlen(SUBSCRIBED_GROUPS[g]);
                                    
                                    tx_frame[0] = (0x1 << 4) | ((g_len - 1) & 0x0F); 
                                    pack_uint64_safe(&tx_frame[1], requested_hash);
                                    memcpy(&tx_frame[9], SUBSCRIBED_GROUPS[g], g_len);
                                    memcpy(&tx_frame[9 + g_len], record.payload, record.payload_len);
                                    
                                    sendto(server_fd, tx_frame, 9 + g_len + record.payload_len, 0, (struct sockaddr *)&client_address, addr_len);
                                    printf("[REQ] Served repair from Disk for hash: %016" PRIx64 "\n", requested_hash);
                                    served = true;
                                    break;
                                }
                            }
                            fclose(fp);
                        }
                        if (served) break;
                    }
                }
                break;
            }
            case 0x3: { // GLOBAL BLOOM MATRIX (RAM Context Processing)
                if (len != 255) break; 
                handle_incoming_bloom(server_fd, &client_address, &rx_buffer[1], addr_len);
                break;
            }
            case 0x4: { // STATE TREE FRAME (Isolated strictly to long storage file validation)
                uint16_t standard_headers = 1 + group_len + 1 + 4; 
                if (len < standard_headers + 224) break;
                
                char tree_group[17];
                memcpy(tree_group, &rx_buffer[1], group_len);
                tree_group[group_len] = '\0';
                
                // Rule: If 0x4 is received for an unsubscribed group, do not reply/process
                if (!is_group_subscribed(tree_group)) {
                    break;
                }
                
                uint8_t depth_level = rx_buffer[1 + group_len];
                uint32_t target_bucket = unpack_uint32_safe(&rx_buffer[1 + group_len + 1]);
                
                uint8_t local_merkle[224];
                build_symmetric_merkle_array(tree_group, depth_level, target_bucket, local_merkle);
                
                if (memcmp(&rx_buffer[standard_headers], local_merkle, 224) != 0) {
                    uint8_t tx_frame[64];
                    uint8_t g_len = strlen(tree_group);
                    tx_frame[0] = (0x5 << 4) | ((g_len - 1) & 0x0F);
                    memcpy(&tx_frame[1], tree_group, g_len);
                    tx_frame[1 + g_len] = depth_level + 1; 
                    pack_uint32_safe(&tx_frame[1 + g_len + 1], target_bucket);
                    
                    sendto(server_fd, tx_frame, 1 + g_len + 1 + 4, 0, (struct sockaddr *)&client_address, addr_len);
                    printf("[MERKLE-TREE] Dissonance detected in group %s -> Sent 0x5 request\n", tree_group);
                }
                break;
            }
            case 0x5: { // MERKLE-REQ FRAME (Isolated strictly to long storage processing)
                uint16_t req_headers = 1 + group_len + 1 + 4;
                if (len < req_headers) break;
                
                char req_group[17];
                memcpy(req_group, &rx_buffer[1], group_len);
                req_group[group_len] = '\0';
                
                // Rule: If 0x5 is received for an unsubscribed group, ignore it completely
                if (!is_group_subscribed(req_group)) {
                    break;
                }
                
                uint8_t requested_depth = rx_buffer[1 + group_len];
                uint32_t parent_bucket = unpack_uint32_safe(&rx_buffer[1 + group_len + 1]);
                
                uint8_t tx_frame[512];
                uint8_t g_len = strlen(req_group);
                tx_frame[0] = (0x4 << 4) | ((g_len - 1) & 0x0F);
                memcpy(&tx_frame[1], req_group, g_len);
                tx_frame[1 + g_len] = requested_depth;
                pack_uint32_safe(&tx_frame[1 + g_len + 1], parent_bucket);
                
                build_symmetric_merkle_array(req_group, requested_depth, parent_bucket, &tx_frame[1 + g_len + 1 + 4]);
                
                sendto(server_fd, tx_frame, 1 + g_len + 1 + 4 + 224, 0, (struct sockaddr *)&client_address, addr_len);
                printf("[MERKLE-REQ] Serviced subtree resolution for group %s\n", req_group);
                break;
            }
            default:
                break;
        }
    }

    close(server_fd);
    return 0;
}
