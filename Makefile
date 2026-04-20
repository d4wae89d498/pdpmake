# Makefile for make!
.POSIX:
.PHONY: install uninstall test clean examples

PREFIX = /usr/local
BINDIR = $(PREFIX)/bin
MANDIR = $(PREFIX)/share/man

OBJS = check.o input.o macro.o main.o make.o modtime.o rules.o target.o utils.o seal/manifest.o seal/hash.o seal/config.o seal/resolve.o seal/elf.o seal/env.o seal/exec.o
CFLAGS += -I.

make: $(OBJS)
	$(CC) $(LDFLAGS) -o make $(OBJS)

$(OBJS): make.h

install: make
	test -d $(DESTDIR)$(BINDIR) || mkdir -p $(DESTDIR)$(BINDIR)
	cp -f make $(DESTDIR)$(BINDIR)/pdpmake
	test -d $(DESTDIR)$(MANDIR)/man1 || mkdir -p $(DESTDIR)$(MANDIR)/man1
	cp -f pdpmake.1 $(DESTDIR)$(MANDIR)/man1/pdpmake.1

uninstall:
	rm -f $(DESTDIR)$(BINDIR)/pdpmake
	rm -f $(DESTDIR)$(MANDIR)/man1/pdpmake.1

test: make
	@cd testsuite && ./runtest

clean:
	rm -f $(OBJS) make

examples:
	@echo "SEAL example available in examples/seal"
	@echo "Build pdpmake first: make"
	@echo "Try the example using the built pdpmake binary:" \
		"cd examples/seal && ../../make -s a.out --manifest=test.cbor && python3 -m cbor2.tool -p test.cbor"
	@echo "Or stream to decoder (suppresses command echo with -s):" \
		"cd examples/seal && ../../make -s a.out --manifest=/dev/stdout | base64 -w0 | python3 -m cbor2.tool --decode -"
