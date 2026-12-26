# noa32c reconstruction

This directory contains a C89 reconstruction of the original
`noa32c.exe` (ERISA archiver version 1.0c). The original binary and
decompiler outputs remain in the parent directory as reference.

## Source layout

- `compat.h` -- Win32 includes, C89 type aliases, 64-bit helpers and
  compatibility macros.
- `orig_globals.h` -- global data symbols relocated to the reconstructed
  original image mapping, with the user-visible message symbols redirected
  to the English translations.
- `english_messages.h` -- English translations of the original Japanese
  command-line, error, progress and dialog messages.
- `orig_protos.h` -- prototypes for the reconstructed application functions.
- `orig_code.c` -- reconstructed application functions (`orig_main` and
  `sub_40xxxx`/`sub_41xxxx` routines) with 32-bit pointer-slot handling.
- `orig_data.c` -- named strings and typed tables for the original static
  `.rdata`/`.data` values that the application actually uses; unused CRT,
  import-table and translated-Japanese message bytes are omitted.
- `orig_image.c` -- startup setup that maps the low-address data region,
  loads `orig_data.c`, installs English messages, relocates pointers and
  wires the code address map.
- `runtime.c` -- low-address bump allocator, heap API shims, collapsed
  helper/destructor routines and the process entry wrapper.
- `Makefile` -- MinGW-w64/gcc build.
- `build_msvc6.bat` -- Visual C++ 6 (x86) build.

## Building

MinGW-w64/gcc from `noa32c_src`:

```sh
PATH="/c/msys64/mingw64/bin:$PATH"
make
```

The result is `noa32c_rebuilt.exe`. The linker options place the program at
`0x10000000` with a fixed image base; original data is mapped at
`0x50000000`, while allocations come from a low-address arena starting at
`0x20000000`. Keeping all pointer values below 4 GB makes the original
32-bit pointer slots valid in the 64-bit build.

Visual C++ 6 (x86):

```bat
build_msvc6.bat
```

## Compatibility notes

All archive modes (`/raw`, `/erisa`, `/bshf`, `/erisa_bshf`), passwords
(`/pass`, `/gp`), directory/list modes (`/d`, `/l`), extraction (`/x`) and
CLI error/help paths were checked against the original binary. Archives
created by the reconstruction extract identically with the original tool
and vice versa.

All user-visible command-line, error, progress and dialog messages have
been translated to English; see `english_messages.h`. Archive format data
and internal identifiers are unchanged, so archive compatibility is
preserved, but text output naturally differs from the original Japanese.

For `/bshf` and `/erisa_bshf`, the final cipher block of the original
program is padded from an uninitialized stack buffer (`sub_412E80`), so the
original itself is not deterministic for those trailing bytes. The
reconstruction deterministically zero-fills that padding; the resulting
archives are valid and cross-extract correctly, but the final encrypted
padding block can differ from a particular original run. All other tested
archive formats are byte-for-byte identical.

## Performance notes

The reconstruction keeps all archive bytes identical to the prior
(unoptimized) reconstruction, with two implementation-level fast paths:

- **ERISA-N match finder**: an auxiliary bigram index over the 64 KiB
  history window records the current `(window[c], window[c+1])` pair for
  each position.  It enumerates the same candidate ranks as the original
  per-byte lookup buckets without scanning 255 bucket entries per input
  position.  The initial all-zero window state is preserved.
- **BSHF permutation tables**: for key lengths up to 32 bytes (the normal
  expanded password size) the per-block-offset 256-bit permutation is
  cached and applied as 32 byte-table lookups plus 64-bit ORs.  Longer
  keys use the original permutation generator.
- The GCC build uses `-O2`; the MSVC6 build continues to use `/O2`.

Representative timings on the development machine (32-bit original
`noa32c.exe` vs optimized gcc build):

| Workload | Original | Optimized |
| --- | ---: | ---: |
| 4 MiB text, EriSA pack | 0.70 s | 0.31 s |
| 3 MiB random, EriSA pack | 3.21 s | 0.81 s |
| 4 MiB text, BSHF pack | 0.52 s | 0.05 s |
| 4 MiB text, BSHF unpack | 0.50 s | 0.05 s |
| 3 MiB random, EriSA+BSHF unpack | 0.96 s | 0.53 s |

Both gcc and MSVC6 builds were checked to produce identical archives to
the previous implementation for all tested inputs and modes.

## Reference library and documentation

The `erisalib/` tree in the repository root is original reference material
(ERISA-Library headers, C++/assembly sources, docs and prebuilt libraries).
It is not compiled or linked by this reconstruction and its source is not
copied into `noa32c_src`; the standalone C89 implementation remains the
buildable source. The reference was used to audit the reconstruction:

- `../FORMAT.md` documents the ERISA archive container and list-file format.
- `../ALGORITHMS.md` documents the ERISA-N codec, arithmetic coder and BSHF
  cipher, with mappings to the original `erisalib` class/method names.
- `../ERISALIB.md` summarizes the audit, confirmed behavior, and version
  differences between the reference snapshot and the original binary.
