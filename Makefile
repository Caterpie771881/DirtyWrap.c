# SPDX-License-Identifier: MIT
#
# Dirty Wrap build:
#   payload.c -> payload     (freestanding static ELF, no libc)
#   payload   -> payload.o   (raw bytes embedded by ld -r -b binary)
#   utils.c   -> utils.o     (shared kTLS page-cache primitive)
#   DirtyWrap.c + utils.o + payload.o -> dirtywrap-c-exploit
#   vulnerable.c + utils.o            -> dirtywrap-c-vulnerable (non-destructive checker)
#
# Cross-compiling: pass the matching toolchain, e.g.
#   make CC=aarch64-linux-gnu-gcc
# LD and OBJCOPY default to the tools matching CC.
#
# musl-static: native musl build using musl-gcc + UAPI header shim.
# zig-musl-static: cross musl build using zig cc and target binutils, e.g.
#   make zig-musl-static ZIG_TARGET=aarch64-linux-musl \
#        LD=aarch64-linux-gnu-ld OBJCOPY=aarch64-linux-gnu-objcopy

CC ?= cc

# GNU make predefines LD=ld, so only replace the default/undefined values.
ifneq ($(filter default undefined,$(origin LD)),)
LD := $(shell $(CC) -print-prog-name=ld)
endif
ifneq ($(filter default undefined,$(origin OBJCOPY)),)
OBJCOPY := $(shell $(CC) -print-prog-name=objcopy)
endif

CFLAGS ?= -std=c11 -O2 -Wall -Wextra
LDFLAGS ?= -static -Wl,-z,noexecstack

CF_PROTECTION_NONE := $(shell $(CC) -fcf-protection=none -x c -c /dev/null -o /dev/null >/dev/null 2>&1 && echo -fcf-protection=none)

PAYLOAD_BASE_CFLAGS ?= -nostdlib -static -Os -s \
                       -ffreestanding \
                       -fno-asynchronous-unwind-tables \
                       -fno-ident \
                       -fno-stack-protector \
                       -Wl,--build-id=none \
                       $(CF_PROTECTION_NONE)
PAYLOAD_PACK_LDFLAGS ?= -Wl,-N -Wl,-z,max-page-size=0x10
PAYLOAD_CFLAGS ?= $(PAYLOAD_BASE_CFLAGS) $(PAYLOAD_PACK_LDFLAGS)

.PHONY: all clean musl-shim musl-static zig-musl-static FORCE

all: dirtywrap-c-exploit dirtywrap-c-vulnerable

# musl-gcc on Ubuntu isolates its include search path and does not expose the
# kernel UAPI headers needed by payload.c (<asm/unistd.h>). Mirror copy-fail-c
# and expose those directories through a small symlink shim.
ARCH := $(shell uname -m)
MUSL_SHIM_DIR ?= .musl-shim
UAPI_LINUX_DIR ?= /usr/include/linux
UAPI_ASM_GENERIC_DIR ?= /usr/include/asm-generic
UAPI_ASM_DIR ?= /usr/include/$(ARCH)-linux-gnu/asm

musl-shim:
	@test -d "$(UAPI_LINUX_DIR)" || { echo "missing UAPI headers: $(UAPI_LINUX_DIR)" >&2; exit 1; }
	@test -d "$(UAPI_ASM_GENERIC_DIR)" || { echo "missing UAPI headers: $(UAPI_ASM_GENERIC_DIR)" >&2; exit 1; }
	@test -d "$(UAPI_ASM_DIR)" || { echo "missing UAPI headers: $(UAPI_ASM_DIR)" >&2; exit 1; }
	@mkdir -p "$(MUSL_SHIM_DIR)"
	@ln -sfn "$(UAPI_LINUX_DIR)" "$(MUSL_SHIM_DIR)/linux"
	@ln -sfn "$(UAPI_ASM_GENERIC_DIR)" "$(MUSL_SHIM_DIR)/asm-generic"
	@ln -sfn "$(UAPI_ASM_DIR)" "$(MUSL_SHIM_DIR)/asm"

MUSL_CC ?= musl-gcc
musl-static: musl-shim
	rm -f dirtywrap-c-exploit dirtywrap-c-vulnerable payload payload.o payload-abi.o utils.o
	$(MAKE) CC="$(MUSL_CC)" \
		PAYLOAD_CFLAGS="$(PAYLOAD_CFLAGS) -isystem $(CURDIR)/$(MUSL_SHIM_DIR)" \
		CFLAGS="$(CFLAGS) -isystem $(CURDIR)/$(MUSL_SHIM_DIR)"

# Zig ships musl for each target, but the payload embedding still uses GNU
# target binutils. Set LD/OBJCOPY to the cross tools for non-native targets.
ZIG_PAYLOAD_PACK_LDFLAGS ?=
ZIG_CC ?= zig cc

zig-musl-static: musl-shim
	@test -n "$(ZIG_TARGET)" || { echo "ZIG_TARGET is required, e.g. x86_64-linux-musl" >&2; exit 1; }
	rm -f dirtywrap-c-exploit dirtywrap-c-vulnerable payload payload.o payload-abi.o utils.o
	$(MAKE) CC="$(ZIG_CC) -target $(ZIG_TARGET)" \
		LD="$(LD)" \
		OBJCOPY="$(OBJCOPY)" \
		PAYLOAD_OBJ_DEPS="payload-abi.o" \
		PAYLOAD_ABI_OBJ_CMD="$(ZIG_CC) -target $(ZIG_TARGET) -x c -c /dev/null -o payload-abi.o" \
		PAYLOAD_OBJ_CMD="$(LD) -r -z noexecstack -o payload.o payload-abi.o -b binary payload" \
		PAYLOAD_CFLAGS="$(PAYLOAD_BASE_CFLAGS) $(ZIG_PAYLOAD_PACK_LDFLAGS) -isystem $(CURDIR)/$(MUSL_SHIM_DIR)" \
		CFLAGS="$(CFLAGS) -isystem $(CURDIR)/$(MUSL_SHIM_DIR)"

payload: payload.c
	$(CC) $(PAYLOAD_CFLAGS) $< -o $@
	@$(OBJCOPY) --strip-section-headers $@ 2>/dev/null \
		|| echo "note: $(OBJCOPY) did not strip section headers; payload is valid but larger" >&2

PAYLOAD_OBJ_DEPS ?=
PAYLOAD_OBJ_CMD ?= $(LD) -r -b binary -o $@ $<
PAYLOAD_ABI_OBJ_CMD ?= @echo "PAYLOAD_ABI_OBJ_CMD is required" >&2; exit 1
payload.o: payload $(PAYLOAD_OBJ_DEPS)
	$(PAYLOAD_OBJ_CMD)

payload-abi.o: FORCE
	$(PAYLOAD_ABI_OBJ_CMD)

utils.o: utils.c utils.h
	$(CC) $(CFLAGS) -c utils.c -o $@

dirtywrap-c-exploit: DirtyWrap.c utils.o payload.o
	$(CC) $(CFLAGS) $(LDFLAGS) -pthread -o $@ DirtyWrap.c utils.o payload.o

dirtywrap-c-vulnerable: vulnerable.c utils.o
	$(CC) $(CFLAGS) $(LDFLAGS) -pthread -o $@ vulnerable.c utils.o

clean:
	rm -rf .musl-shim
	rm -f dirtywrap-c-exploit dirtywrap-c-vulnerable payload payload.o payload-abi.o utils.o
