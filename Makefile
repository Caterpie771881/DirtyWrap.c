# SPDX-License-Identifier: MIT
#
# Dirty Wrap build:
#   payload.c -> payload     (freestanding static ELF, no libc)
#   payload   -> payload.o   (raw bytes embedded by ld -r -b binary)
#   DirtyWrap.c + payload.o -> DirtyWrap
#
# Cross-compiling: pass the matching toolchain, e.g.
#   make CC=aarch64-linux-gnu-gcc
# LD and OBJCOPY default to the tools matching CC.

CC ?= cc

# GNU make predefines LD=ld, so only replace the default/undefined values.
LD_FROM_CC := $(shell $(CC) -print-prog-name=ld)
OBJCOPY_FROM_CC := $(shell $(CC) -print-prog-name=objcopy)

ifneq ($(filter default undefined,$(origin LD)),)
LD := $(LD_FROM_CC)
endif
ifneq ($(filter default undefined,$(origin OBJCOPY)),)
OBJCOPY := $(OBJCOPY_FROM_CC)
endif

CFLAGS ?= -std=c11 -O2 -Wall -Wextra
LDFLAGS ?= -static -Wl,-z,noexecstack

CF_PROTECTION_NONE := $(shell $(CC) -fcf-protection=none -x c -c /dev/null -o /dev/null >/dev/null 2>&1 && echo -fcf-protection=none)

PAYLOAD_CFLAGS ?= -nostdlib -static -Os -s \
                  -ffreestanding \
                  -fno-asynchronous-unwind-tables \
                  -fno-ident \
                  -fno-stack-protector \
                  -Wl,--build-id=none \
                  $(CF_PROTECTION_NONE) \
                  -Wl,-N -Wl,-z,max-page-size=0x10

.PHONY: all clean

all: DirtyWrap

payload: payload.c
	$(CC) $(PAYLOAD_CFLAGS) $< -o $@
	@$(OBJCOPY) --strip-section-headers $@ 2>/dev/null \
		|| echo "note: $(OBJCOPY) did not strip section headers; payload is valid but larger" >&2

payload.o: payload
	$(LD) -r -b binary -o $@ $<

DirtyWrap: DirtyWrap.c payload.o
	$(CC) $(CFLAGS) $(LDFLAGS) -pthread -o $@ DirtyWrap.c payload.o

clean:
	rm -f DirtyWrap payload payload.o
