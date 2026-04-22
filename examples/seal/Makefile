# SEAL example Makefile
# Build a small program and demonstrate a .SEAL block that declares the
# toolchain and environment variables to capture.

.SEAL:
		tool: cc
		lib: libc.so.6
		env: CC CFLAGS
a.out: a.c
	cc a.c -o a.out

.PHONY: clean

clean:
	rm -f a.out test.cbor
