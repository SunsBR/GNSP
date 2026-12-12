#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#define GNSP_PORT 8266

// --- Lightweight FNV-1a Hash for quick 64-bit ID generation ---
uint64_t calculate_msg_hash(const char *str, size_t len) {
    uint64_t hash = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < len; i++) {
        hash ^= (unsigned char)str[i];
        hash *= 0x00000100000001B3ULL;
    }
    return hash;
}

int main(int argc, char *argv[]) {
    if (argc != 4) {
        fprintf(stderr, "Usage: %s <gateway_ip> <group_name> <\"message string\">\n", argv[0]);
        fprintf(stderr, "Example: %s 127.0.0.1 local.general \"Hello Mesh Network!\"\n", argv[0]);
        return EXIT_FAILURE;
    }

    const char *gateway_ip = argv[1];
    const char *group_name = argv[2];
    const char *msg_string = argv[3];

    size_t group_len = strlen(group_name);
    // 1. Enforce constraints based on fixed buffer sizes
    if (strlen(group_name) > 16) {
        fprintf(stderr, "Error: Group name too long (Max 15 characters).\n");
        return EXIT_FAILURE;
    }
    
    size_t msg_len = strlen(msg_string);
    // Max payload = 255 total - 1B header - 8B hash - 15B group = 231 Bytes
    if (msg_len > 231) {
        fprintf(stderr, "Error: Message payload too large (Max 231 bytes for structural safety).\n");
        return EXIT_FAILURE;
    }

    // 2. Generate the unique 64-bit Message Identifier from the content text
    uint64_t msg_hash = calculate_msg_hash(msg_string, msg_len);

    // 3. Assemble the raw binary frame matching the Type 0x1 Specification
    uint8_t packet[256];
    memset(packet, 0, sizeof(packet));

    packet[0] = 0x10; // Type 0x1 in the upper nibble (0x1 << 4)
    packet[0] |= (0x0F & (group_len-1));
    
    // Copy 8-byte hash right after the control header
    memcpy(&packet[1], &msg_hash, 8);
    
    // Copy the newsgroup payload or text payload sequentially
    // (Adjust buffer packing destination based on your exact layout rule if needed)
    memcpy(&packet[9], group_name, group_len);
    memcpy(&packet[9+group_len], msg_string, msg_len);

    size_t packet_size = 9 + group_len + msg_len;

    // 4. Setup the network socket
    int sock;
    struct sockaddr_in serv_addr;

    if ((sock = socket(AF_INET, SOCK_DGRAM, 0)) < 0) {
        perror("Socket creation failed");
        return EXIT_FAILURE;
    }

    memset(&serv_addr, 0, sizeof(serv_addr));
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(GNSP_PORT);
    
    if (inet_pton(AF_INET, gateway_ip, &serv_addr.sin_addr) <= 0) {
        perror("Invalid or unsupported target IP address");
        close(sock);
        return EXIT_FAILURE;
    }

    // 5. Fire the frame into the system
    ssize_t sent_bytes = sendto(sock, packet, packet_size, 0, 
                                (struct sockaddr *)&serv_addr, sizeof(serv_addr));
    
    if (sent_bytes < 0) {
        perror("Failed to send UDP frame");
        close(sock);
        return EXIT_FAILURE;
    }

    printf("[SUCCESS] Injected packet into GNSP System!\n");
    printf(" -> Target:  %s:%d\n", gateway_ip, GNSP_PORT);
    printf(" -> Group:   %s\n", group_name);
    printf(" -> Generated Hash: 0x%016lX\n", msg_hash);
    printf(" -> Payload Size:   %zu Bytes (Total Frame: %zu Bytes)\n", msg_len, packet_size);

    close(sock);
    return EXIT_SUCCESS;
}
