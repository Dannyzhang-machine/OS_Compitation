CC ?= gcc
CFLAGS = -O2 -g -fPIC -Wall -Wextra -Wno-unused-parameter
CPPFLAGS = -Iinclude $(shell pkg-config --cflags glib-2.0)
LDLIBS = $(shell pkg-config --libs glib-2.0)
all: libnf_maque.so
libnf_maque.so: nf_maque.c include/qemu-plugin.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -shared -o $@ $< $(LDLIBS)
clean:
	rm -f libnf_maque.so
.PHONY: all clean
