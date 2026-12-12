CC       ?= gcc
CXX      ?= g++
CFLAGS   ?= -O2 -Wall -Wextra -std=c99 -Isrc -Ilib-0xA
CXXFLAGS ?= -O2 -Wall -Wextra -std=c++11 -Isrc -Ilib-0xA

FLTK_CXXFLAGS := $(shell fltk-config --cxxflags 2>/dev/null)
FLTK_LDFLAGS  := $(shell fltk-config --ldflags 2>/dev/null)

CORE_SRCS := \
	lib-0xA/gnsp_rc.c \
	src/gnsp_crypto.c \
	src/gnsp_storage.c \
	src/gnsp_sync.c \
	src/gnsp_net.c

CORE_OBJS := $(CORE_SRCS:.c=.o)

all: libgnsp.a gnsp_daemon gnsp_im

libgnsp.a: $(CORE_OBJS)
	ar rcs $@ $^

%.o: %.c
	$(CC) $(CFLAGS) -c $< -o $@

gnsp_daemon: src/daemon_main.c libgnsp.a
	$(CC) $(CFLAGS) $< libgnsp.a -o $@

gnsp_im: ui/gnsp_im.cpp libgnsp.a
	$(CXX) $(CXXFLAGS) $(FLTK_CXXFLAGS) $< libgnsp.a $(FLTK_LDFLAGS) -lX11 -o $@

clean:
	rm -f $(CORE_OBJS) libgnsp.a gnsp_daemon gnsp_im

.PHONY: all clean
