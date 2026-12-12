#include "../src/gnsp_net.h"
#include "../src/gnsp_storage.h"
#include <stdio.h>
#include <inttypes.h>

static void on_msg_print(const char *group, uint64_t hash, const char *payload, uint8_t len, void *ud) {
    (void)ud;
    printf("[MSG] [%s] (%016" PRIx64 ", %u B): %.*s\n", group, hash, len, (int)len, payload);
}

int main(int argc, char **argv) {
    const char *cfg = (argc > 1) ? argv[1] : "gnsp.config";

    gnsp_storage_init(".");
    gnsp_transit_clear();

    GNSP_Node node;
    if (gnsp_node_init(&node, GNSP_DEFAULT_PORT, true) != 0) {
        return 1;
    }
    if (gnsp_node_load_config(&node, cfg) != 0) {
        fprintf(stderr, "Warning: could not open %s, using defaults.\n", cfg);
        gnsp_sub_add("tech.hardware");
        gnsp_sub_add("gossip.general");
        gnsp_sub_add("nodes.status");
        gnsp_node_add_peer(&node, "255.255.255.255");
    }

    gnsp_storage_load_archives_to_transit();
    gnsp_node_set_callback(&node, on_msg_print, NULL);

    printf("GNSP Daemon listening on UDP %u with %d peers...\n", node.port, node.peer_count);
    while (1) {
        gnsp_node_poll(&node, 250);
    }

    gnsp_node_close(&node);
    return 0;
}
