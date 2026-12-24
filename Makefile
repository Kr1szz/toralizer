CC      ?= cc
CFLAGS  ?= -O2 -g
PREFIX  ?= $(HOME)/.local
WARN    := -std=gnu11 -Wall -Wextra -Wshadow
SAN     := -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all

all: build/libtoralize.so

build/libtoralize.so: src/toralize.c
	@mkdir -p build
	$(CC) $(WARN) $(CFLAGS) -fPIC -shared -Wl,-z,now $(LDFLAGS) -o $@ $<

# The sanitizer runtime has to be preloaded too; the test runner does that.
build/libtoralize-asan.so: src/toralize.c
	@mkdir -p build
	gcc $(WARN) $(SAN) -fPIC -shared -o $@ $<

test: build/libtoralize.so
	tests/run.sh $(CURDIR)/build/libtoralize.so

test-asan: build/libtoralize-asan.so
	tests/run.sh $(CURDIR)/build/libtoralize-asan.so

# Needs a running Tor daemon and internet access.
test-tor: build/libtoralize.so
	tests/real_tor.sh

install: build/libtoralize.so
	install -Dm755 scripts/toralize $(DESTDIR)$(PREFIX)/bin/toralize
	install -Dm755 build/libtoralize.so $(DESTDIR)$(PREFIX)/lib/toralize/libtoralize.so

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/toralize $(DESTDIR)$(PREFIX)/lib/toralize/libtoralize.so

clean:
	rm -rf build

.PHONY: all test test-asan test-tor install uninstall clean
