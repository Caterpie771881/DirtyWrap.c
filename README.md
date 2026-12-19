# Dirty Wrap - CVE-2026-145930

This repository holds a C implementation of the Dirty Wrap exploit.

## Requirements

Running the exploit or checker requires:

- a Linux kernel with kTLS support; the `tls` module must already be loaded or
  loadable by the current user;
- a readable setuid-root target executable (default: `/bin/su`);
- the target must not be on a `nosuid` mount and must be at least as large as
  the embedded payload.

The target and the built binaries must use the same architecture.

## Build

Every build command produces:

- `dirtywrap-c-exploit`
- `dirtywrap-c-vulnerable`

Run `make clean` before switching architecture or libc variant.

### glibc version

Prerequisites: a C compiler and GNU make/binutils.

Native build:

```sh
make
```

Cross-compile for aarch64 on Ubuntu/Debian:

```sh
sudo apt-get install gcc-aarch64-linux-gnu binutils-aarch64-linux-gnu \
  libc6-dev-arm64-cross linux-libc-dev-arm64-cross

make CC=aarch64-linux-gnu-gcc
```

`LD` and `OBJCOPY` are derived from `CC` automatically. If your toolchain
cannot report them, pass `LD=...` and `OBJCOPY=...` explicitly.

### musl version

musl builds are statically linked and considerably smaller than static glibc
builds.

#### Option 1: native musl-gcc

Prerequisites:

- `musl-tools` providing `musl-gcc`;
- Linux UAPI headers (for example `linux-libc-dev` on Ubuntu/Debian).

```sh
make musl-static
```

`musl-static` creates `.musl-shim` and points it at the kernel UAPI headers
needed for `payload.c`. Override the paths with `UAPI_LINUX_DIR`,
`UAPI_ASM_GENERIC_DIR`, and `UAPI_ASM_DIR` if needed.

#### Option 2: Zig musl cross-build

Prerequisites:

- `zig` in `PATH` (CI uses Zig 0.14.0);
- target GNU binutils for payload embedding and section stripping;
- target kernel UAPI headers.

For aarch64 on Ubuntu/Debian:

```sh
sudo apt-get install binutils-aarch64-linux-gnu linux-libc-dev-arm64-cross

make zig-musl-static \
  ZIG_TARGET=aarch64-linux-musl \
  LD=aarch64-linux-gnu-ld \
  OBJCOPY=aarch64-linux-gnu-objcopy \
  UAPI_LINUX_DIR=/usr/aarch64-linux-gnu/include/linux \
  UAPI_ASM_GENERIC_DIR=/usr/aarch64-linux-gnu/include/asm-generic \
  UAPI_ASM_DIR=/usr/aarch64-linux-gnu/include/asm
```

For x86-64 with Zig:

```sh
make zig-musl-static ZIG_TARGET=x86_64-linux-musl
```

## Usage

```sh
./dirtywrap-c-exploit [target] [command]
```

- `target` defaults to `/bin/su`.
- `command` is optional. If supplied, it is executed with `/bin/sh -c`
  instead of executing the target directly.

Examples:

```sh
./dirtywrap-c-exploit
./dirtywrap-c-exploit /path/to/setuid-binary
./dirtywrap-c-exploit /bin/su '/bin/su'
```

On kernels older than 6.5 the exploit uses a race path. A VM with only one
vCPU may not win the race reliably; assign at least two vCPUs.

The page-cache change is memory-only and disappears after a reboot or
`drop_caches`.

## Vulnerability checker

```sh
./dirtywrap-c-vulnerable [timeout_seconds]
```

The checker creates a temporary file, tests the same page-cache primitive
against it, reads the result, and unlinks the file. It does not modify system
files.

Default timeout: 3 seconds.

Exit codes:

- `100`: vulnerable
- `0`: primitive ran, page cache did not change
- `2`: kTLS/TLS_TX unavailable; cannot determine
- `3`: inconclusive; old-kernel race did not land within the timeout
- `1`: runtime error

The checker verifies only the page-cache write primitive, not whether a
particular setuid target and payload produce a root shell.

## References

- [`AgusNicco/DirtyWrap`](https://github.com/AgusNicco/DirtyWrap): original
  DirtyWrap exploit.
- [Dirty Wrap writeup](https://agus.red/DirtyWrap): vulnerability details and
  affected kernels.
- [`tgies/copy-fail-c`](https://github.com/tgies/copy-fail-c): C port used as
  a build reference.

## Disclaimer

This exploit is published for security research and authorized testing only.
Use it only against systems you own or have explicit permission to test. The
authors are not responsible for misuse or damage caused by this software.
