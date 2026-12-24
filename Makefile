# libdhac -- Deterministic High Availability Cluster
#
# SPDX-License-Identifier: MPL-2.0

CC      ?= cc
AR      ?= ar
CFLAGS  ?= -O2 -g
CFLAGS  += -std=c99 -fPIC -Wall -Wextra -Iinclude
LDFLAGS ?=
PREFIX  ?= /usr/local
LIBDIR  ?= $(PREFIX)/lib
INCDIR  ?= $(PREFIX)/include/dhac

# Optional AEAD / compression backends, auto-detected via pkg-config.
# Without libsodium dhac_secure_pack/unpack return DHAC_SEC_E_UNAVAILABLE;
# without liblz4 the envelope skips compression. The library always builds.
SODIUM_CFLAGS := $(shell pkg-config --cflags libsodium 2>/dev/null)
SODIUM_LIBS   := $(shell pkg-config --libs   libsodium 2>/dev/null)
LZ4_CFLAGS    := $(shell pkg-config --cflags liblz4 2>/dev/null)
LZ4_LIBS      := $(shell pkg-config --libs   liblz4 2>/dev/null)
ifneq ($(strip $(SODIUM_LIBS)),)
CFLAGS  += -DDHAC_HAVE_SODIUM $(SODIUM_CFLAGS)
LDFLAGS += $(SODIUM_LIBS)
endif
ifneq ($(strip $(LZ4_LIBS)),)
CFLAGS  += -DDHAC_HAVE_LZ4 $(LZ4_CFLAGS)
LDFLAGS += $(LZ4_LIBS)
endif

VERSION  = 1.0.0
SOMAJOR  = 1
SONAME   = libdhac.so.$(SOMAJOR)
REALNAME = libdhac.so.$(VERSION)

SRCS = src/dhac_crypto.c src/dhac_waterfill.c src/dhac_wire.c \
       src/dhac_config.c src/dhac_core.c src/dhac_secure.c \
       src/dhac_codec.c src/dhac_codec3.c
OBJS = $(SRCS:.c=.o)

TESTS = tests/test_crypto_wire tests/test_waterfill tests/test_cluster_sim \
        tests/test_listener tests/test_tickless tests/test_secure

.PHONY: all clean check install force

all: $(REALNAME) libdhac.a dhac.pc

%.o: %.c
	$(CC) $(CFLAGS) -c -o $@ $<

$(REALNAME): $(OBJS) dhac.map
	$(CC) -shared -Wl,-soname,$(SONAME) -Wl,--version-script,dhac.map \
		-o $@ $(OBJS) $(LDFLAGS)
	ln -sf $(REALNAME) $(SONAME)
	ln -sf $(SONAME) libdhac.so

libdhac.a: $(OBJS)
	$(AR) rcs $@ $(OBJS)

# Always regenerate: PREFIX/LIBDIR/INCDIR may differ between `all`
# (default /usr/local) and `install` (debian/rules passes /usr + multiarch).
# Without the force prerequisite the file built by dh_auto_build would be
# installed verbatim, baking /usr/local into the packaged dhac.pc.
dhac.pc: force dhac.pc.in
	sed -e 's|@PREFIX@|$(PREFIX)|g' \
	    -e 's|@LIBDIR@|$(LIBDIR)|g' \
	    -e 's|@INCDIR@|$(INCDIR)|g' \
	    -e 's|@VERSION@|$(VERSION)|g' dhac.pc.in > $@

force:

# Tests link against the object files directly (no rpath games) and may use
# the private header for white-box inspection.
tests/%: tests/%.c $(OBJS)
	$(CC) $(CFLAGS) -Isrc -o $@ $< $(OBJS) $(LDFLAGS)

check: $(TESTS)
	@rc=0; for t in $(TESTS); do \
		echo "=== $$t ==="; \
		./$$t || rc=1; \
	done; exit $$rc

install: all
	install -d $(DESTDIR)$(LIBDIR) $(DESTDIR)$(INCDIR) $(DESTDIR)$(LIBDIR)/pkgconfig
	install -m 644 $(REALNAME) $(DESTDIR)$(LIBDIR)/
	ln -sf $(REALNAME) $(DESTDIR)$(LIBDIR)/$(SONAME)
	ln -sf $(SONAME) $(DESTDIR)$(LIBDIR)/libdhac.so
	install -m 644 libdhac.a $(DESTDIR)$(LIBDIR)/
	install -m 644 include/dhac.h include/dhac_wire.h \
		include/dhac_crypto.h include/dhac_waterfill.h \
		include/dhac_secure.h include/dhac_codec.h include/dhac_codec3.h \
		include/dhac_topo.h include/dhac_compat.h $(DESTDIR)$(INCDIR)/
	install -m 644 dhac.pc $(DESTDIR)$(LIBDIR)/pkgconfig/

clean:
	rm -f $(OBJS) $(REALNAME) $(SONAME) libdhac.so libdhac.a dhac.pc $(TESTS)
