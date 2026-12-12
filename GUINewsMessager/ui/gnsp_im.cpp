#include <FL/Fl.H>
#include <FL/Fl_Double_Window.H>
#include <FL/Fl_Tile.H>
#include <FL/Fl_Group.H>
#include <FL/Fl_Hold_Browser.H>
#include <FL/Fl_Text_Display.H>
#include <FL/Fl_Text_Buffer.H>
#include <FL/Fl_Input.H>
#include <FL/Fl_Button.H>
#include <FL/Fl_Box.H>

#include "../src/gnsp_net.h"
#include "../src/gnsp_storage.h"

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cinttypes>
#include <string>

struct AppState {
    GNSP_Node        node;
    Fl_Double_Window *win;
    Fl_Hold_Browser  *group_list;
    Fl_Text_Display  *msg_view;
    Fl_Text_Buffer   *msg_buf;
    Fl_Input         *input_box;
    Fl_Button        *send_btn;
    std::string       active_group; // "Transit Messages" or subscribed group name
};

static std::string sanitize_printable(const char *data, uint8_t len) {
    std::string out;
    out.reserve(len);
    for (uint8_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)data[i];
        if (c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c != 0x7F)) {
            out.push_back((char)c);
        } else {
            out.push_back('.');
        }
    }
    return out;
}

static void refresh_message_view(AppState *app) {
    std::string content;

    if (app->active_group == "Transit Messages") {
        uint32_t total = gnsp_transit_count();
        if (total == 0) {
            content = "(No messages in transit ring buffer yet)\n";
        } else {
            /* Show oldest-to-newest from the ring buffer */
            GNSP_Transit_Entry entry;
            for (int i = (int)total - 1; i >= 0; i--) {
                if (gnsp_transit_get_recent((uint32_t)i, &entry)) {
                    char hdr[128];
                    snprintf(hdr, sizeof(hdr), "[%s] (%u B) #%016" PRIx64 "\n",
                             entry.group_name, entry.payload_len, entry.msg_id_hash);
                    content += hdr;
                    content += sanitize_printable(entry.payload, entry.payload_len);
                    content += "\n----------------------------------------\n";
                }
            }
        }
    } else {
        GNSP_Group_Record records[512];
        int count = gnsp_disk_read_group(app->active_group.c_str(), records, 512);
        if (count == 0) {
            content = "(No archived messages in " + app->active_group + ")\n";
        } else {
            for (int i = 0; i < count; i++) {
                char hdr[96];
                snprintf(hdr, sizeof(hdr), "(%u B) #%016" PRIx64 "\n",
                         records[i].payload_len, records[i].msg_id_hash);
                content += hdr;
                content += sanitize_printable(records[i].payload, records[i].payload_len);
                content += "\n----------------------------------------\n";
            }
        }
    }

    app->msg_buf->text(content.c_str());
    /* Scroll to bottom */
    app->msg_view->insert_position(app->msg_buf->length());
    app->msg_view->show_insert_position();
}

static void on_incoming_gnsp_message(const char *group_name, uint64_t msg_hash,
                                     const char *payload, uint8_t payload_len, void *user_data) {
    (void)msg_hash;
    (void)payload;
    (void)payload_len;
    AppState *app = static_cast<AppState *>(user_data);
    if (app->active_group == "Transit Messages" || app->active_group == group_name) {
        refresh_message_view(app);
    }
}

static void on_group_selected(Fl_Widget *w, void *user_data) {
    (void)w;
    AppState *app = static_cast<AppState *>(user_data);
    int line = app->group_list->value();
    if (line <= 0) return;

    const char *selected = app->group_list->text(line);
    if (!selected) return;

    app->active_group = selected;
    if (app->active_group == "Transit Messages") {
        app->input_box->deactivate();
        app->send_btn->deactivate();
    } else {
        app->input_box->activate();
        app->send_btn->activate();
    }
    refresh_message_view(app);
}

static void on_send_message(Fl_Widget *w, void *user_data) {
    (void)w;
    AppState *app = static_cast<AppState *>(user_data);
    if (app->active_group == "Transit Messages") return;

    const char *txt = app->input_box->value();
    if (!txt || txt[0] == '\0') return;

    size_t len = strlen(txt);
    if (len > GNSP_MAX_PAYLOAD) len = GNSP_MAX_PAYLOAD;

    gnsp_node_publish(&app->node, app->active_group.c_str(), txt, len);
    app->input_box->value("");
    app->input_box->take_focus();
}

static void network_timer_cb(void *user_data) {
    AppState *app = static_cast<AppState *>(user_data);
    /* Non-blocking poll (0 ms timeout) so Xorg UI stays completely responsive */
    while (gnsp_node_poll(&app->node, 0) > 0) {
        /* Drain queued UDP frames */
    }
    Fl::repeat_timeout(0.05, network_timer_cb, user_data);
}

int main(int argc, char **argv) {
    const char *cfg_path = (argc > 1) ? argv[1] : "gnsp.config";

    gnsp_storage_init(".");
    gnsp_transit_clear();

    AppState app;
    if (gnsp_node_init(&app.node, GNSP_DEFAULT_PORT, true) != 0) {
        fprintf(stderr, "Failed to bind GNSP UDP socket on port %d\n", GNSP_DEFAULT_PORT);
        return 1;
    }

    if (gnsp_node_load_config(&app.node, cfg_path) != 0) {
        gnsp_sub_add("tech.hardware");
        gnsp_sub_add("gossip.general");
        gnsp_sub_add("nodes.status");
        gnsp_node_add_peer(&app.node, "255.255.255.255");
    }

    gnsp_storage_load_archives_to_transit();
    gnsp_node_set_callback(&app.node, on_incoming_gnsp_message, &app);

    /* Build FLTK Window */
    const int W = 820;
    const int H = 520;
    const int LEFT_W = 210;
    const int BOTTOM_H = 44;

    app.win = new Fl_Double_Window(W, H, "GNSP IM Client");

    /* Left Pane: Transit Messages + Subscribed Groups */
    app.group_list = new Fl_Hold_Browser(0, 0, LEFT_W, H);
    app.group_list->textsize(14);
    app.group_list->add("Transit Messages");
    for (int i = 0; i < gnsp_sub_count(); i++) {
        app.group_list->add(gnsp_sub_get(i));
    }
    app.group_list->callback(on_group_selected, &app);

    /* Right Pane: Top (Message List / Multi-line View) + Bottom (Input + Send Button) */
    Fl_Group *right_pane = new Fl_Group(LEFT_W, 0, W - LEFT_W, H);

    app.msg_buf  = new Fl_Text_Buffer();
    app.msg_view = new Fl_Text_Display(LEFT_W, 0, W - LEFT_W, H - BOTTOM_H);
    app.msg_view->buffer(app.msg_buf);
    app.msg_view->textfont(FL_COURIER);
    app.msg_view->textsize(13);
    app.msg_view->wrap_mode(Fl_Text_Display::WRAP_AT_BOUNDS, 0);

    Fl_Group *bottom_bar = new Fl_Group(LEFT_W, H - BOTTOM_H, W - LEFT_W, BOTTOM_H);
    const int BTN_W = 84;
    app.input_box = new Fl_Input(LEFT_W + 4, H - BOTTOM_H + 6, W - LEFT_W - BTN_W - 12, BOTTOM_H - 12);
    app.input_box->when(FL_WHEN_ENTER_KEY);
    app.input_box->callback(on_send_message, &app);

    app.send_btn = new Fl_Button(W - BTN_W - 4, H - BOTTOM_H + 6, BTN_W, BOTTOM_H - 12, "Send");
    app.send_btn->callback(on_send_message, &app);
    bottom_bar->end();
    bottom_bar->resizable(app.input_box);

    right_pane->end();
    right_pane->resizable(app.msg_view);

    app.win->end();
    app.win->resizable(right_pane);

    /* Select "Transit Messages" initially */
    app.active_group = "Transit Messages";
    app.group_list->select(1);
    app.input_box->deactivate();
    app.send_btn->deactivate();
    refresh_message_view(&app);

    Fl::add_timeout(0.05, network_timer_cb, &app);
    app.win->show(argc, argv);

    int ret = Fl::run();
    gnsp_node_close(&app.node);
    return ret;
}
