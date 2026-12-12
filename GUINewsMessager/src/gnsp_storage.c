#include "gnsp_storage.h"
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>

static char g_storage_dir[256] = ".";
static char g_subscriptions[GNSP_MAX_SUBSCRIPTIONS][GNSP_MAX_GROUP_LEN + 1];
static int  g_sub_count = 0;

static GNSP_Transit_Entry g_transit_ring[GNSP_TRANSIT_LIMIT];
static uint32_t           g_write_index = 0;
static bool               g_buffer_full = false;

void gnsp_storage_init(const char *base_dir) {
    if (base_dir && base_dir[0] != '\0') {
        snprintf(g_storage_dir, sizeof(g_storage_dir), "%s", base_dir);
    } else {
        strcpy(g_storage_dir, ".");
    }
    char groups_path[300];
    snprintf(groups_path, sizeof(groups_path), "%s/groups", g_storage_dir);
    struct stat st = {0};
    if (stat(groups_path, &st) == -1) {
        mkdir(groups_path, 0755);
    }
}

int gnsp_sub_add(const char *group_name) {
    if (!group_name || group_name[0] == '\0') return -1;
    if (gnsp_sub_is_subscribed(group_name)) return 0;
    if (g_sub_count >= GNSP_MAX_SUBSCRIPTIONS) return -1;

    strncpy(g_subscriptions[g_sub_count], group_name, GNSP_MAX_GROUP_LEN);
    g_subscriptions[g_sub_count][GNSP_MAX_GROUP_LEN] = '\0';
    g_sub_count++;
    return 0;
}

int gnsp_sub_count(void) {
    return g_sub_count;
}

const char *gnsp_sub_get(int index) {
    if (index < 0 || index >= g_sub_count) return NULL;
    return g_subscriptions[index];
}

bool gnsp_sub_is_subscribed(const char *group_name) {
    if (!group_name) return false;
    for (int i = 0; i < g_sub_count; i++) {
        if (strcmp(g_subscriptions[i], group_name) == 0) {
            return true;
        }
    }
    return false;
}

void gnsp_transit_clear(void) {
    memset(g_transit_ring, 0, sizeof(g_transit_ring));
    g_write_index = 0;
    g_buffer_full = false;
}

bool gnsp_transit_contains(uint64_t hash) {
    uint32_t total = g_buffer_full ? GNSP_TRANSIT_LIMIT : g_write_index;
    for (uint32_t i = 0; i < total; i++) {
        if (g_transit_ring[i].msg_id_hash == hash) {
            return true;
        }
    }
    return false;
}

void gnsp_transit_add(uint64_t hash, const char *group_name, const char *data, uint8_t len) {
    if (len > GNSP_MAX_PAYLOAD) len = GNSP_MAX_PAYLOAD;

    g_transit_ring[g_write_index].msg_id_hash = hash;
    g_transit_ring[g_write_index].payload_len = len;
    strncpy(g_transit_ring[g_write_index].group_name, group_name, GNSP_MAX_GROUP_LEN);
    g_transit_ring[g_write_index].group_name[GNSP_MAX_GROUP_LEN] = '\0';

    memset(g_transit_ring[g_write_index].payload, 0, sizeof(g_transit_ring[g_write_index].payload));
    memcpy(g_transit_ring[g_write_index].payload, data, len);

    g_write_index++;
    if (g_write_index >= GNSP_TRANSIT_LIMIT) {
        g_write_index = 0;
        g_buffer_full = true;
    }
}

uint32_t gnsp_transit_count(void) {
    return g_buffer_full ? GNSP_TRANSIT_LIMIT : g_write_index;
}

bool gnsp_transit_get_recent(uint32_t reverse_idx, GNSP_Transit_Entry *out_entry) {
    uint32_t total = gnsp_transit_count();
    if (!out_entry || reverse_idx >= total) return false;

    uint32_t target_idx = (g_write_index + GNSP_TRANSIT_LIMIT - 1 - reverse_idx) % GNSP_TRANSIT_LIMIT;
    *out_entry = g_transit_ring[target_idx];
    return true;
}

static void build_group_filepath(char *dst, size_t cap, const char *group_name) {
    snprintf(dst, cap, "%s/groups/%s.bin", g_storage_dir, group_name);
}

bool gnsp_disk_contains_hash(const char *group_name, uint64_t hash) {
    char filepath[320];
    build_group_filepath(filepath, sizeof(filepath), group_name);
    FILE *fp = fopen(filepath, "rb");
    if (!fp) return false;

    GNSP_Group_Record record;
    bool found = false;
    while (fread(&record, sizeof(GNSP_Group_Record), 1, fp) == 1) {
        if (record.msg_id_hash == hash) {
            found = true;
            break;
        }
    }
    fclose(fp);
    return found;
}

void gnsp_disk_persist_message(const char *group_name, uint64_t msg_hash, const char *data, uint8_t len) {
    if (len > GNSP_MAX_PAYLOAD) len = GNSP_MAX_PAYLOAD;

    char filepath[320];
    build_group_filepath(filepath, sizeof(filepath), group_name);

    FILE *fp = fopen(filepath, "ab");
    if (fp != NULL) {
        GNSP_Group_Record record;
        memset(&record, 0, sizeof(record));
        record.msg_id_hash = msg_hash;
        record.payload_len = len;
        memcpy(record.payload, data, len);
        fwrite(&record, sizeof(GNSP_Group_Record), 1, fp);
        fclose(fp);
    }
}

bool gnsp_disk_find_message(uint64_t msg_hash, char *out_group, GNSP_Group_Record *out_record) {
    for (int g = 0; g < g_sub_count; g++) {
        char filepath[320];
        build_group_filepath(filepath, sizeof(filepath), g_subscriptions[g]);
        FILE *fp = fopen(filepath, "rb");
        if (!fp) continue;

        GNSP_Group_Record record;
        while (fread(&record, sizeof(GNSP_Group_Record), 1, fp) == 1) {
            if (record.msg_id_hash == msg_hash) {
                if (out_group) strcpy(out_group, g_subscriptions[g]);
                if (out_record) *out_record = record;
                fclose(fp);
                return true;
            }
        }
        fclose(fp);
    }
    return false;
}

int gnsp_disk_read_group(const char *group_name, GNSP_Group_Record *records, int max_records) {
    if (!group_name || !records || max_records <= 0) return 0;

    char filepath[320];
    build_group_filepath(filepath, sizeof(filepath), group_name);
    FILE *fp = fopen(filepath, "rb");
    if (!fp) return 0;

    int count = 0;
    while (count < max_records && fread(&records[count], sizeof(GNSP_Group_Record), 1, fp) == 1) {
        count++;
    }
    fclose(fp);
    return count;
}

void gnsp_storage_load_archives_to_transit(void) {
    for (int g = 0; g < g_sub_count; g++) {
        char filepath[320];
        build_group_filepath(filepath, sizeof(filepath), g_subscriptions[g]);
        FILE *fp = fopen(filepath, "rb");
        if (fp != NULL) {
            GNSP_Group_Record record;
            while (fread(&record, sizeof(GNSP_Group_Record), 1, fp) == 1) {
                if (!gnsp_transit_contains(record.msg_id_hash)) {
                    gnsp_transit_add(record.msg_id_hash, g_subscriptions[g], record.payload, record.payload_len);
                }
            }
            fclose(fp);
        }
    }
}
