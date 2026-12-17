# Dirty Wrap - CVE-2026-145930

This repository holds a C implementation of the Dirty Wrap exploit.

## References

- [`AgusNicco/DirtyWrap`](https://github.com/AgusNicco/DirtyWrap): original
  DirtyWrap exploit.
- [Dirty Wrap writeup](https://agus.red/DirtyWrap): full details about the
  bug.
- [`tgies/copy-fail-c`](https://github.com/tgies/copy-fail-c): C
  implementation whose embedded-payload build approach inspired this port.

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
filesystem that does not mount with `nosuid`. The change exists only in the
page cache and disappears after a reboot or `drop_caches`.

Supported payload architectures are x86-64 and aarch64. Cross-compile with the
matching toolchain, for example:

```sh
make CC=aarch64-linux-gnu-gcc
```
