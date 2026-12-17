# Dirty Wrap - CVE-2026-145930

This repository holds the Dirty Wrap exploit.

See the writeup for all details about the bug:
https://agus.red/DirtyWrap

## C version

The C implementation builds a tiny freestanding static ELF payload from
`payload.c`, embeds it into the dropper, and overwrites the target file's
page cache starting at offset 0. Because the target is replaced by a complete
payload ELF, the exploit does not depend on the target being PIE or on its
entry-point layout.

```sh
make
./DirtyWrap [target] [command]
```

- `target` defaults to `/bin/su`.
- `command` is optional. If provided, the dropper runs it with
  `/bin/sh -c` after patching; otherwise it executes the target directly.

The target must be readable, at least as large as the embedded payload,
setuid-root (or otherwise granted root credentials on exec), and located on a
filesystem that does not mount with `nosuid`. Like the Python version, the
change exists only in the page cache and disappears after a reboot or
`drop_caches`.

Supported payload architectures are x86-64 and aarch64. Cross-compile with the
matching toolchain, for example:

```sh
make CC=aarch64-linux-gnu-gcc
```

The embedded-payload build approach is inspired by
[`tgies/copy-fail-c`](https://github.com/tgies/copy-fail-c).
