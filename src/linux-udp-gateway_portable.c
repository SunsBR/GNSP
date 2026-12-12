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

#define GNSP_PORT               8266        
#define TRANSIT_LIMIT           300         
#define SYNC_WINDOW             200         
#define BLOOM_BITS              2032        // 254 Bytes * 8
#define MAX_GNSP_PAYLOAD        240         // Fixed missing definition
#define HASH_FUNCTIONS          4           // Optimized down to 4 to minimize false-positive collisions

// --- Core Data Structures ---
typedef struct {
    uint64_t msg_id_hash;
    uint8_t payload_len;
    char payload[MAX_GNSP_PAYLOAD];
} RAM_Transit_Entry;

static RAM_Transit_Entry transit_ring_buffer[TRANSIT_LIMIT];
static uint32_t write_index = 0;
static bool buffer_is_full = false;

// --- Enhanced Avalanche 32/64-bit Bit-Mixer ---
uint32_t run_gnsp_hash(uint64_t input, uint8_t seed) {
    uint32_t low  = (uint32_t)(input & 0xFFFFFFFFULL);
    uint32_t high = (uint32_t)((input >> 32) & 0xFFFFFFFFULL);
    uint32_t hash = (low ^ high) + seed; // Fixed typo here (seed instead of dynamic_seed)
    
    // Hardened MurmurHash3 Avalanche Mix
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
static void add_to_transit(uint64_t hash, const char* data, uint8_t len) {
    transit_ring_buffer[write_index].msg_id_hash = hash;
    transit_ring_buffer[write_index].payload_len = len;
    memcpy(transit_ring_buffer[write_index].payload, data, len);
    
    write_index++;
    if (write_index >= TRANSIT_LIMIT) {
        write_index = 0;
        buffer_is_full = true;
    }
}

// --- Hardened Cross-Platform Bloom Generation Engine ---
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
            return 0; // Confirmed missing!
        }
    }
    return 1; // High probability match
}

// --- Hardened Bloom Evaluation Engine with Duplicate Blast Filtering ---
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
            tx_frame[0] = 0x10; 
            pack_uint64_safe(&tx_frame[1], local_hash);
            uint8_t p_len = transit_ring_buffer[target_idx].payload_len;
            memcpy(&tx_frame[9], transit_ring_buffer[target_idx].payload, p_len);
            
            sendto(sock, tx_frame, 9 + p_len, 0, (struct sockaddr *)&unicast_repair_addr, sizeof(unicast_repair_addr));
            printf("DEBUG: Sending repair packet\n");
            
            sent_repairs[sent_count++] = local_hash;
            
            // 5ms micro-delay to let the receiver capture the packet completely before enqueuing another interrupt
            usleep(5000); 
        }
    }
}

// --- Main Server Process ---
int main(int argc, char const *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <peer_ip_1> [peer_ip_2] ... [peer_ip_n]\n", argv[0]);
        exit(EXIT_FAILURE);
    }

    int server_fd;
    uint8_t rx_buffer[256];
    struct sockaddr_in address;
    //time_t last_bloom_time = 0;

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

    // Explicit cast applied here to satisfy the compiler type checker
    if (bind(server_fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
        perror("Bind failed");
        close(server_fd);
        exit(EXIT_FAILURE);
    }

    printf("GNSP-3 Hybrid Single-Threaded Linux Gateway Active on UDP Port %d...\n", GNSP_PORT);

// Initialize this explicitly ABOVE the while(1) loop
time_t last_bloom_time = time(NULL); 

while (1) {
    struct sockaddr_in client_address;
    memset(&client_address, 0, sizeof(client_address));
    socklen_t addr_len = sizeof(client_address);

    // 1. CAPTURE TIME IMMEDIATELY AT THE TOP OF THE LOOP CYCLE
    time_t now = time(NULL);

    // 2. RUN TIMER CHECK BEFORE RECVFROM CAN BLOCK OR TRIP THE SCHEDULER
    if (now - last_bloom_time >= 30) {
        // CRITICAL: Lock the timer instantly BEFORE calling sendto() 
        // This stops back-to-back iterations within the same second from evaluating true.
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

    // 3. NOW ENTER THE BLOCKING / TIMEOUT RECEIVE INTERRUPT
    ssize_t len = recvfrom(server_fd, rx_buffer, sizeof(rx_buffer) - 1, 0, 
                           (struct sockaddr *)&client_address, &addr_len);

    if (len < 0) continue; // If timeout hits, it loops back up cleanly and handles the timer smoothly
    if (len == 0 || len > 255) continue;


        uint8_t *raw_ip_bytes = (uint8_t *)&client_address.sin_addr.s_addr;
        uint8_t ip_b1 = raw_ip_bytes[0];
        uint8_t ip_b2 = raw_ip_bytes[1];
        uint8_t ip_b3 = raw_ip_bytes[2];
        uint8_t ip_b4 = raw_ip_bytes[3];

        uint8_t frame_type = (rx_buffer[0] >> 4) & 0x0F;

        switch (frame_type) {
            case 0x1: { // DATA FRAME ARRIVED
                if (len < 9) break;
                
                uint64_t incoming_hash = unpack_uint64_safe(&rx_buffer[1]);
                uint8_t payload_len = len - 9;
                
                if (is_already_cached(incoming_hash)) {
                    printf("[DATA] Dup msg received hash: %016" PRIx64 " from %u.%u.%u.%u\n", 
                            incoming_hash, ip_b1, ip_b2, ip_b3, ip_b4);  
                    break; 
                }
                
                add_to_transit(incoming_hash, (char*)&rx_buffer[9], payload_len);
                
                char text_preview[MAX_GNSP_PAYLOAD + 1];
                memcpy(text_preview, &rx_buffer[9], payload_len);
                text_preview[payload_len] = '\0';
                
                printf("[DATA] Cached message hash: %016" PRIx64 " from %u.%u.%u.%u\n", 
                        incoming_hash, ip_b1, ip_b2, ip_b3, ip_b4);
                printf("       └─ Content Payload (%u Bytes): \"%s\"\n", 
                        payload_len, text_preview);
                break;
            }
            case 0x2: { // REQ FRAME ARRIVED
                if (len < 9) break;
                
                uint64_t requested_hash = unpack_uint64_safe(&rx_buffer[1]);
                uint32_t total_items = buffer_is_full ? TRANSIT_LIMIT : write_index;
                
                for (uint32_t i = 0; i < total_items; i++) {
                    if (transit_ring_buffer[i].msg_id_hash == requested_hash) {
                        uint8_t tx_frame[255];
                        tx_frame[0] = 0x10; 
                        pack_uint64_safe(&tx_frame[1], requested_hash);
                        uint8_t p_len = transit_ring_buffer[i].payload_len;
                        memcpy(&tx_frame[9], transit_ring_buffer[i].payload, p_len);
                        
                        sendto(server_fd, tx_frame, 9 + p_len, 0, (struct sockaddr *)&client_address, addr_len);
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
            default:
                break;
        }
    }

    close(server_fd);
    return 0;
}
