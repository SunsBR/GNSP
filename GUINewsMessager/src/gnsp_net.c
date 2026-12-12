#define _DEFAULT_SOURCE
#include "gnsp_net.h"
#include "gnsp_crypto.h"
#include "gnsp_storage.h"
#include "gnsp_sync.h"
#include "../lib-0xA/gnsp_rc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/select.h>
#include <netinet/in.h>
#include <arpa/inet.h>

int gnsp_node_init(GNSP_Node *node, uint16_t port, bool use_compression) {
    if (!node) return -1;
    memset(node, 0, sizeof(GNSP_Node));
    node->port            = (port == 0) ? GNSP_DEFAULT_PORT : port;
    node->use_compression = use_compression;
    node->sock_fd         = -1;

    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        perror("socket");
        return -1;
    }

    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_BROADCAST, &opt, sizeof(opt));
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port        = htons(node->port);

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        close(fd);
        return -1;
    }

    node->sock_fd          = fd;
    node->last_bloom_time  = time(NULL);
    node->last_merkle_time = time(NULL);
    return 0;
}

void gnsp_node_add_peer(GNSP_Node *node, const char *ip_str) {
    if (!node || !ip_str || ip_str[0] == '\0') return;
    if (node->peer_count >= GNSP_MAX_PEERS) return;

    struct in_addr tmp;
    if (inet_pton(AF_INET, ip_str, &tmp) <= 0) return;

    for (int i = 0; i < node->peer_count; i++) {
        if (strcmp(node->peer_ips[i], ip_str) == 0) return;
    }
    strncpy(node->peer_ips[node->peer_count], ip_str, 63);
    node->peer_ips[node->peer_count][63] = '\0';
    node->peer_count++;
}

static char *trim_whitespace(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    char *end = s + strlen(s);
    while (end > s && isspace((unsigned char)*(end - 1))) {
        *(--end) = '\0';
    }
    return s;
}

int gnsp_node_load_config(GNSP_Node *node, const char *config_path) {
    if (!node || !config_path) return -1;
    FILE *fp = fopen(config_path, "r");
    if (!fp) return -1;

    char line[256];
    while (fgets(line, sizeof(line), fp)) {
        char *comment = strchr(line, '#');
        if (comment) *comment = '\0';
        char *clean = trim_whitespace(line);
        if (clean[0] == '\0') continue;

        if (strncmp(clean, "peer=", 5) == 0) {
            gnsp_node_add_peer(node, trim_whitespace(clean + 5));
        } else if (strncmp(clean, "group=", 6) == 0) {
            gnsp_sub_add(trim_whitespace(clean + 6));
        } else if (strncmp(clean, "port=", 5) == 0) {
            /* Optional port override prior to socket bind */
            int p = atoi(clean + 5);
            if (p > 0 && p <= 65535) node->port = (uint16_t)p;
        } else if (strncmp(clean, "compress=", 9) == 0) {
            node->use_compression = (atoi(clean + 9) != 0);
        } else {
            /* Bare IP line support */
            gnsp_node_add_peer(node, clean);
        }
    }
    fclose(fp);
    return 0;
}

void gnsp_node_set_callback(GNSP_Node *node, gnsp_on_message_cb cb, void *user_data) {
    if (!node) return;
    node->on_message = cb;
    node->user_data  = user_data;
}

static void broadcast_to_peers(GNSP_Node *node, const uint8_t *frame, size_t len) {
    for (int i = 0; i < node->peer_count; i++) {
        struct sockaddr_in peer_addr;
        memset(&peer_addr, 0, sizeof(peer_addr));
        peer_addr.sin_family = AF_INET;
        peer_addr.sin_port   = htons(node->port);
        if (inet_pton(AF_INET, node->peer_ips[i], &peer_addr.sin_addr) > 0) {
            sendto(node->sock_fd, frame, len, 0, (struct sockaddr *)&peer_addr, sizeof(peer_addr));
        }
    }
}

uint64_t gnsp_node_publish(GNSP_Node *node, const char *group_name, const char *text, size_t text_len) {
    if (!node || !group_name || !text || text_len == 0) return 0;
    if (text_len > GNSP_MAX_PAYLOAD) text_len = GNSP_MAX_PAYLOAD;

    uint64_t msg_hash = gnsp_compute_msg_id(group_name, (const uint8_t *)text, text_len);
    if (!gnsp_transit_contains(msg_hash)) {
        gnsp_transit_add(msg_hash, group_name, text, (uint8_t)text_len);
    }
    if (gnsp_sub_is_subscribed(group_name) && !gnsp_disk_contains_hash(group_name, msg_hash)) {
        gnsp_disk_persist_message(group_name, msg_hash, text, (uint8_t)text_len);
    }

    uint8_t tx_frame[GNSP_MAX_FRAME];
    int tx_len = gnsp_build_data_frame(tx_frame, msg_hash, group_name,
                                       (const uint8_t *)text, (uint8_t)text_len,
                                       node->use_compression);
    if (tx_len > 0) {
        broadcast_to_peers(node, tx_frame, (size_t)tx_len);
    }

    if (node->on_message) {
        node->on_message(group_name, msg_hash, text, (uint8_t)text_len, node->user_data);
    }
    return msg_hash;
}

static void handle_incoming_bloom(GNSP_Node *node, const struct sockaddr_in *source_addr, const uint8_t *incoming_bloom) {
    uint32_t total_items = gnsp_transit_count();
    uint64_t sent_repairs[GNSP_TRANSIT_LIMIT];
    uint32_t sent_count = 0;

    GNSP_Transit_Entry entry;
    for (uint32_t i = 0; i < total_items; i++) {
        if (!gnsp_transit_get_recent(i, &entry)) break;
        if (entry.msg_id_hash == 0) continue;

        bool already_sent = false;
        for (uint32_t c = 0; c < sent_count; c++) {
            if (sent_repairs[c] == entry.msg_id_hash) {
                already_sent = true;
                break;
            }
        }
        if (already_sent) continue;

        if (gnsp_bloom_contains(incoming_bloom, entry.msg_id_hash) == 0) {
            uint8_t tx_frame[GNSP_MAX_FRAME];
            int tx_len = gnsp_build_data_frame(tx_frame, entry.msg_id_hash, entry.group_name,
                                               (const uint8_t *)entry.payload, entry.payload_len,
                                               node->use_compression);
            if (tx_len > 0) {
                sendto(node->sock_fd, tx_frame, (size_t)tx_len, 0,
                       (const struct sockaddr *)source_addr, sizeof(*source_addr));
                sent_repairs[sent_count++] = entry.msg_id_hash;
                usleep(2000);
            }
        }
    }
}

static void handle_data_payload(GNSP_Node *node, const uint8_t *frame, size_t len) {
    uint8_t group_len = (frame[0] & 0x0F) + 1;
    if (len < (size_t)(9 + group_len)) return;

    uint64_t incoming_hash = gnsp_unpack_u64(&frame[1]);
    char extracted_group[GNSP_MAX_GROUP_LEN + 1];
    memcpy(extracted_group, &frame[9], group_len);
    extracted_group[group_len] = '\0';

    size_t payload_offset = 9 + group_len;
    size_t payload_bytes  = len - payload_offset;
    if (payload_bytes > GNSP_MAX_PAYLOAD) payload_bytes = GNSP_MAX_PAYLOAD;

    bool is_duplicate = gnsp_transit_contains(incoming_hash);
    if (!is_duplicate && gnsp_sub_is_subscribed(extracted_group)) {
        is_duplicate = gnsp_disk_contains_hash(extracted_group, incoming_hash);
    }
    if (is_duplicate) return;

    gnsp_transit_add(incoming_hash, extracted_group, (const char *)&frame[payload_offset], (uint8_t)payload_bytes);

    if (gnsp_sub_is_subscribed(extracted_group)) {
        gnsp_disk_persist_message(extracted_group, incoming_hash,
                                  (const char *)&frame[payload_offset], (uint8_t)payload_bytes);
    }

    if (node->on_message) {
        node->on_message(extracted_group, incoming_hash,
                         (const char *)&frame[payload_offset], (uint8_t)payload_bytes,
                         node->user_data);
    }
}

int gnsp_node_poll(GNSP_Node *node, int timeout_ms) {
    if (!node || node->sock_fd < 0) return -1;

    time_t now = time(NULL);

    /* Periodic 0x3 Bloom Broadcast */
    if (now - node->last_bloom_time >= GNSP_TIME_BLOOM_CYCLE) {
        node->last_bloom_time = now;
        uint8_t bloom_frame[GNSP_MAX_FRAME];
        int flen = gnsp_build_bloom_frame(bloom_frame);
        broadcast_to_peers(node, bloom_frame, (size_t)flen);
    }

    /* Periodic 0x4 Merkle Broadcast per Subscribed Group */
    if (now - node->last_merkle_time >= GNSP_TIME_MERKLE_CYCLE) {
        node->last_merkle_time = now;
        int sub_cnt = gnsp_sub_count();
        for (int g = 0; g < sub_cnt; g++) {
            const char *g_name = gnsp_sub_get(g);
            uint8_t merkle_frame[512];
            int flen = gnsp_build_merkle_tree_frame(merkle_frame, g_name, 0, 0);
            broadcast_to_peers(node, merkle_frame, (size_t)flen);
        }
    }

    fd_set rfds;
    FD_ZERO(&rfds);
    FD_SET(node->sock_fd, &rfds);

    struct timeval tv;
    tv.tv_sec  = timeout_ms / 1000;
    tv.tv_usec = (timeout_ms % 1000) * 1000;

    int ready = select(node->sock_fd + 1, &rfds, NULL, NULL, &tv);
    if (ready <= 0) return 0;

    uint8_t rx_buffer[512];
    struct sockaddr_in client_addr;
    socklen_t addr_len = sizeof(client_addr);
    ssize_t len = recvfrom(node->sock_fd, rx_buffer, sizeof(rx_buffer) - 1, 0,
                           (struct sockaddr *)&client_addr, &addr_len);
    if (len < 1) return 0;

    uint8_t frame_type = (rx_buffer[0] >> 4) & 0x0F;
    uint8_t group_len  = (rx_buffer[0] & 0x0F) + 1;

    switch (frame_type) {
        case GNSP_FRAME_DATA: {
            handle_data_payload(node, rx_buffer, (size_t)len);
            break;
        }
        case GNSP_FRAME_COMPRESSED: {
            char raw_frame[GNSP_MAX_FRAME];
            int raw_len = 0;
            if (gnsp_frame_decompress_0xA_to_0x1((const char *)rx_buffer, (int)len,
                                                 raw_frame, sizeof(raw_frame), &raw_len) == GNSP_RC_OK) {
                handle_data_payload(node, (const uint8_t *)raw_frame, (size_t)raw_len);
            }
            break;
        }
        case GNSP_FRAME_REQ: {
            if (len < 9) break;
            uint64_t requested_hash = gnsp_unpack_u64(&rx_buffer[1]);
            uint32_t total_items = gnsp_transit_count();
            bool served = false;

            GNSP_Transit_Entry entry;
            for (uint32_t i = 0; i < total_items; i++) {
                if (gnsp_transit_get_recent(i, &entry) && entry.msg_id_hash == requested_hash) {
                    uint8_t tx_frame[GNSP_MAX_FRAME];
                    int tx_len = gnsp_build_data_frame(tx_frame, requested_hash, entry.group_name,
                                                       (const uint8_t *)entry.payload, entry.payload_len,
                                                       node->use_compression);
                    if (tx_len > 0) {
                        sendto(node->sock_fd, tx_frame, (size_t)tx_len, 0,
                               (struct sockaddr *)&client_addr, addr_len);
                    }
                    served = true;
                    break;
                }
            }

            if (!served) {
                char found_group[GNSP_MAX_GROUP_LEN + 1];
                GNSP_Group_Record rec;
                if (gnsp_disk_find_message(requested_hash, found_group, &rec)) {
                    uint8_t tx_frame[GNSP_MAX_FRAME];
                    int tx_len = gnsp_build_data_frame(tx_frame, requested_hash, found_group,
                                                       (const uint8_t *)rec.payload, rec.payload_len,
                                                       node->use_compression);
                    if (tx_len > 0) {
                        sendto(node->sock_fd, tx_frame, (size_t)tx_len, 0,
                               (struct sockaddr *)&client_addr, addr_len);
                    }
                }
            }
            break;
        }
        case GNSP_FRAME_BLOOM: {
            if (len != GNSP_MAX_FRAME) break;
            handle_incoming_bloom(node, &client_addr, &rx_buffer[1]);
            break;
        }
        case GNSP_FRAME_MERKLE_TREE: {
            uint16_t hdr_len = (uint16_t)(1 + group_len + 1 + 4);
            if (len < hdr_len + 224) break;

            char tree_group[GNSP_MAX_GROUP_LEN + 1];
            memcpy(tree_group, &rx_buffer[1], group_len);
            tree_group[group_len] = '\0';

            if (!gnsp_sub_is_subscribed(tree_group)) break;

            uint8_t  depth_level   = rx_buffer[1 + group_len];
            uint32_t target_bucket = gnsp_unpack_u32(&rx_buffer[1 + group_len + 1]);

            uint8_t local_merkle[224];
            gnsp_merkle_build(tree_group, depth_level, target_bucket, local_merkle);

            if (memcmp(&rx_buffer[hdr_len], local_merkle, 224) != 0) {
                uint8_t tx_frame[64];
                int tx_len = gnsp_build_merkle_req_frame(tx_frame, tree_group, (uint8_t)(depth_level + 1), target_bucket);
                sendto(node->sock_fd, tx_frame, (size_t)tx_len, 0, (struct sockaddr *)&client_addr, addr_len);
            }
            break;
        }
        case GNSP_FRAME_MERKLE_REQ: {
            uint16_t hdr_len = (uint16_t)(1 + group_len + 1 + 4);
            if (len < hdr_len) break;

            char req_group[GNSP_MAX_GROUP_LEN + 1];
            memcpy(req_group, &rx_buffer[1], group_len);
            req_group[group_len] = '\0';

            if (!gnsp_sub_is_subscribed(req_group)) break;

            uint8_t  req_depth     = rx_buffer[1 + group_len];
            uint32_t parent_bucket = gnsp_unpack_u32(&rx_buffer[1 + group_len + 1]);

            uint8_t tx_frame[512];
            int tx_len = gnsp_build_merkle_tree_frame(tx_frame, req_group, req_depth, parent_bucket);
            sendto(node->sock_fd, tx_frame, (size_t)tx_len, 0, (struct sockaddr *)&client_addr, addr_len);
            break;
        }
        default:
            break;
    }

    return 1;
}

void gnsp_node_close(GNSP_Node *node) {
    if (node && node->sock_fd >= 0) {
        close(node->sock_fd);
        node->sock_fd = -1;
    }
}
