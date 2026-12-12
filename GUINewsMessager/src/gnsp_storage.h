#ifndef GNSP_STORAGE_H
#define GNSP_STORAGE_H

#include "gnsp_types.h"

#ifdef __cplusplus
extern "C" {
#endif

void gnsp_storage_init(const char *base_dir);

/* Subscription management */
int         gnsp_sub_add(const char *group_name);
int         gnsp_sub_count(void);
const char *gnsp_sub_get(int index);
bool        gnsp_sub_is_subscribed(const char *group_name);

/* Volatile transit ring buffer */
void        gnsp_transit_clear(void);
bool        gnsp_transit_contains(uint64_t hash);
void        gnsp_transit_add(uint64_t hash, const char *group_name, const char *data, uint8_t len);
uint32_t    gnsp_transit_count(void);
bool        gnsp_transit_get_recent(uint32_t reverse_idx, GNSP_Transit_Entry *out_entry);

/* Persistent group disk archives (<base_dir>/groups/<group>.bin) */
bool        gnsp_disk_contains_hash(const char *group_name, uint64_t hash);
void        gnsp_disk_persist_message(const char *group_name, uint64_t msg_hash, const char *data, uint8_t len);
bool        gnsp_disk_find_message(uint64_t msg_hash, char *out_group, GNSP_Group_Record *out_record);
int         gnsp_disk_read_group(const char *group_name, GNSP_Group_Record *records, int max_records);
void        gnsp_storage_load_archives_to_transit(void);

#ifdef __cplusplus
}
#endif

#endif /* GNSP_STORAGE_H */
