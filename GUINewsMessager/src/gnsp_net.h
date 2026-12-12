#ifndef GNSP_NET_H
#define GNSP_NET_H

#include "gnsp_types.h"
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef void (*gnsp_on_message_cb)(const char *group_name, uint64_t msg_hash,
                                   const char *payload, uint8_t payload_len, void *user_data);

typedef struct {
    int               sock_fd;
    uint16_t          port;
    char              peer_ips[GNSP_MAX_PEERS][64];
    int               peer_count;
    bool              use_compression;
    time_t            last_bloom_time;
    time_t            last_merkle_time;
    gnsp_on_message_cb on_message;
    void             *user_data;
} GNSP_Node;

int  gnsp_node_init(GNSP_Node *node, uint16_t port, bool use_compression);
int  gnsp_node_load_config(GNSP_Node *node, const char *config_path);
void gnsp_node_add_peer(GNSP_Node *node, const char *ip_str);
void gnsp_node_set_callback(GNSP_Node *node, gnsp_on_message_cb cb, void *user_data);

/* Non-blocking / short-timeout tick: handles timers (0x3, 0x4) and incoming UDP packets */
int  gnsp_node_poll(GNSP_Node *node, int timeout_ms);

/* Publish a new message locally (RAM + disk if subscribed) and broadcast to configured peers */
uint64_t gnsp_node_publish(GNSP_Node *node, const char *group_name, const char *text, size_t text_len);

void gnsp_node_close(GNSP_Node *node);

#ifdef __cplusplus
}
#endif

#endif /* GNSP_NET_H */
