#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <stdbool.h>
#include <time.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/types.h>
#include <sys/time.h>

#define GNSP_PORT               8266        // GNSP UDP Port
#define TRANSIT_LIMIT           300         // 1.5x Over-Scan Limit
#define SYNC_WINDOW             200         // Bloom evaluation window
#define BLOOM_BITS              2032        // 254 Bytes * 8
#define MAX_GNSP_PAYLOAD        240

// --- Core Data Structures ---
typedef struct {
    uint64_t msg_id_hash;
    uint8_t payload_len;
    char payload[MAX_GNSP_PAYLOAD];
} RAM_Transit_Entry;

static RAM_Transit_Entry transit_ring_buffer[TRANSIT_LIMIT];
static uint32_t write_index = 0;
static bool buffer_is_full = false;

// --- MurmurHash3 / GNSP Native Hash Adaptation ---
uint32_t run_gnsp_hash(uint64_t input, uint8_t seed) {
    uint32_t hash = (uint32_t)(input ^ (input >> 32)) + seed;
    hash ^= hash >> 16;
    hash *= 0x85ebca6b;
    hash ^= hash >> 13;
    hash *= 0xc2b2ae35;
    hash ^= hash >> 16;
    return hash;
}

// --- Ring Buffer Insert with Duplication Guard ---
static void add_to_transit(uint64_t hash, const char* data, uint8_t len) {
    uint32_t total_items = buffer_is_full ? TRANSIT_LIMIT : write_index;

    // 1. Check if the message hash already exists in our buffer
    for (uint32_t i = 0; i < total_items; i++) {
        if (transit_ring_buffer[i].msg_id_hash == hash) {
            // Already cached! Drop out immediately to prevent wasting buffer slots.
            printf("Message 0x%llX, Already stored...\n",hash);
            return; 
        }
    }

    // 2. Message is unique, execute standard ring buffer insertion
    transit_ring_buffer[write_index].msg_id_hash = hash;
    transit_ring_buffer[write_index].payload_len = len;
    memcpy(transit_ring_buffer[write_index].payload, data, len);
    
    write_index++;
    if (write_index >= TRANSIT_LIMIT) {
        write_index = 0;
        buffer_is_full = true;
    }
}

// --- Bloom Generation Engine ---
static void generate_local_bloom(uint8_t *bloom_buffer) {
    memset(bloom_buffer, 0, 254);
    uint32_t total_items = buffer_is_full ? TRANSIT_LIMIT : write_index;
    uint32_t count_to_scan = (total_items < SYNC_WINDOW) ? total_items : SYNC_WINDOW;
    int32_t current_ptr = (int32_t)write_index - 1;

    for (uint32_t i = 0; i < count_to_scan; i++) {
        if (current_ptr < 0) {
            current_ptr = TRANSIT_LIMIT - 1;
        }

        uint64_t msg_hash = transit_ring_buffer[current_ptr].msg_id_hash;

        for (int k = 0; k < 7; k++) {
            uint32_t bit_index = run_gnsp_hash(msg_hash, k) % BLOOM_BITS;
            bloom_buffer[bit_index >> 3] |= (1 << (bit_index & 7));
        }
        current_ptr--;
    }
}

// --- Bloom Math Verification ---
static uint8_t is_hash_in_filter(const uint8_t *filter, uint64_t hash) {
    for (int k = 0; k < 7; k++) {
        uint32_t bit_index = run_gnsp_hash(hash, k) % BLOOM_BITS;
        if (!(filter[bit_index >> 3] & (1 << (bit_index & 7)))) {
            return 0; // Definitively missing from peer
        }
    }
    return 1;
}

// --- 0x3 Bloom Evaluation Engine ---
static void handle_incoming_bloom(int sock, const struct sockaddr_in *source_addr, const uint8_t *incoming_bloom, socklen_t addr_len) {
    uint32_t total_items = buffer_is_full ? TRANSIT_LIMIT : write_index;
    int32_t current_ptr = (int32_t)write_index - 1;
    
    for (uint32_t i = 0; i < total_items; i++) {
        if (current_ptr < 0) {
            current_ptr = TRANSIT_LIMIT - 1;
        }
        
        uint64_t local_hash = transit_ring_buffer[current_ptr].msg_id_hash;
        
        if (is_hash_in_filter(incoming_bloom, local_hash) == 0) {
            uint8_t tx_frame[255];
            tx_frame[0] = 0x10; // Type 0x1 DATA
            memcpy(&tx_frame[1], &local_hash, 8);
            uint8_t p_len = transit_ring_buffer[current_ptr].payload_len;
            memcpy(&tx_frame[9], transit_ring_buffer[current_ptr].payload, p_len);
            
            sendto(sock, tx_frame, 9 + p_len, 0, (struct sockaddr *)source_addr, addr_len);
        }
        current_ptr--;
    }
}

// --- Main Server Process ---
int main(int argc, char const *argv[]) {
    if (argc < 2) {
        fprintf(stderr, "Usage: %s <peer_ip_1> [peer_ip_2] ... [peer_ip_n]\n", argv[0]);
        fprintf(stderr, "Hint: Pass 255.255.255.255 to enable local LAN broadcast discovery.\n");
        fprintf(stderr, "Example: %s 255.255.255.255 198.51.100.42\n", argv[0]);
        exit(EXIT_FAILURE);
    }

    int server_fd;
    uint8_t rx_buffer[256];
    struct sockaddr_in address;
    struct sockaddr_in client_address;
    socklen_t addr_len = sizeof(client_address);
    time_t last_bloom_time = 0;

    // Create UDP Socket
    if ((server_fd = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
        perror("Socket creation failed");
        exit(EXIT_FAILURE);
    }

    // CRITICAL: Explicitly unlock kernel-level Broadcast capabilities
    int broadcast_permission = 1;
    if (setsockopt(server_fd, SOL_SOCKET, SO_BROADCAST, &broadcast_permission, sizeof(broadcast_permission)) < 0) {
        perror("Failed to set SO_BROADCAST option");
        close(server_fd);
        exit(EXIT_FAILURE);
    }

    // Configure a 1-second receive timeout to allow the periodic loop to execute smoothly
    struct timeval tv;
    tv.tv_sec = 1; 
    tv.tv_usec = 0;
    if (setsockopt(server_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv)) < 0) {
        perror("Failed to set SO_RCVTIMEO timeout option");
        close(server_fd);
        exit(EXIT_FAILURE);
    }

    memset(&address, 0, sizeof(address));
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = INADDR_ANY;
    address.sin_port = htons(GNSP_PORT);

    // Bind socket to standard port 8266
    if (bind(server_fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
        perror("Bind failed");
        close(server_fd);
        exit(EXIT_FAILURE);
    }

    printf("GNSP-3 Hybrid Single-Threaded Linux Gateway Active on UDP Port %d...\n", GNSP_PORT);
    printf("Configured Target Sync Peer List:\n");
    for (int i = 1; i < argc; i++) {
        printf(" -> [%d] %s\n", i, argv[i]);
    }

    while (1) {
        ssize_t len = recvfrom(server_fd, rx_buffer, sizeof(rx_buffer) - 1, 0, 
                               (struct sockaddr *)&client_address, &addr_len);

        time_t now = time(NULL);

        // --- TIMER TASK: Periodically Blast 0x3 Bloom State to Peer List (Every 30 Seconds) ---
        if (now - last_bloom_time >= 30) {
            uint8_t outbound_frame[255];
            outbound_frame[0] = 0x30; // Type 0x3 in upper nibble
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
            last_bloom_time = now;
            printf("[GOSSIP] Dispatched 0x3 Bloom filter matrix pulse to full peer list.\n");
        }

        // Check if an actual frame arrived or if we simply hit our 1-second timeout
        if (len < 0) {
            continue; // Normal timeout cycle, spin back around to verify timers
        }

        if (len == 0 || len > 255) continue;

        uint8_t frame_type = (rx_buffer[0] >> 4) & 0x0F;

        switch (frame_type) {
            case 0x1: { // DATA FRAME ARRIVED
                if (len < 9) break;
                uint64_t incoming_hash;
                memcpy(&incoming_hash, &rx_buffer[1], 8);
                uint8_t payload_len = len - 9;
                
                add_to_transit(incoming_hash, (char*)&rx_buffer[9], payload_len);
                
                char text_preview[MAX_GNSP_PAYLOAD + 1];
                memcpy(text_preview, &rx_buffer[9], payload_len);
                text_preview[payload_len] = '\0';
                
                printf("[DATA] Cached message hash: %016lX from %s\n", 
                        incoming_hash, inet_ntoa(client_address.sin_addr));
                printf("       └─ Content Payload (%u Bytes): \"%s\"\n", 
                        payload_len, text_preview);
                break;
            }
            case 0x2: { // REQ FRAME ARRIVED
                if (len < 9) break;
                uint64_t requested_hash;
                memcpy(&requested_hash, &rx_buffer[1], 8);
                
                uint32_t total_items = buffer_is_full ? TRANSIT_LIMIT : write_index;
                
                for (uint32_t i = 0; i < total_items; i++) {
                    if (transit_ring_buffer[i].msg_id_hash == requested_hash) {
                        uint8_t tx_frame[255];
                        tx_frame[0] = 0x10; // Type 0x1 DATA
                        memcpy(&tx_frame[1], &requested_hash, 8);
                        uint8_t p_len = transit_ring_buffer[i].payload_len;
                        memcpy(&tx_frame[9], transit_ring_buffer[i].payload, p_len);
                        
                        sendto(server_fd, tx_frame, 9 + p_len, 0, (struct sockaddr *)&client_address, addr_len);
                        printf("[REQ] Served explicit repair for hash: %016lX to %s\n", 
                                requested_hash, inet_ntoa(client_address.sin_addr));
                        break;
                    }
                }
                break;
            }
            case 0x3: { // GLOBAL BLOOM ARRIVED
                if (len != 255) break; 
                printf("[BLOOM] Scanning matrix filter request from %s\n", inet_ntoa(client_address.sin_addr));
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
