# ERISA Archive Format (`noa32c` 1.0c)

This document describes the on-disk format produced and consumed by
`noa32c.exe`. The EriSA compression and BSHF encryption algorithms are
described in `ALGORITHMS.md`.

All multi-byte integer fields are little-endian. There is no alignment
padding between fields or chunks.

## Top-level layout

```
+--------------------------------------+  offset 0
| File Header (64 bytes)               |
+--------------------------------------+  offset 0x40
| Root directory content stream         |
|   - DirEntry chunk                    |
|   - entry data chunks (recursive)     |
+--------------------------------------+  EOF
```

The value at file-header offset `0x38` is the byte length of the content
stream (the archive file size minus 64).

## File header (64 bytes)

| Offset | Size | Description |
| ---: | ---: | --- |
| `0x00` | 8 | Magic: `45 6E 74 69 73 1A 00 00` (`"Entis\x1a\x00\x00"`). |
| `0x08` | 4 | Header/version constant `0x02000400` (`00 04 00 02` on disk). |
| `0x0C` | 4 | Reserved, zero. |
| `0x10` | 32 | ASCII description `"ERISA-Archive file"`, zero-padded. |
| `0x30` | 8 | Reserved zero bytes (root chunk tag placeholder). |
| `0x38` | 8 | Unsigned 64-bit length of the content stream after this header. |

## Chunks

The content stream, and every nested directory stream, is a sequence of
chunks. Each chunk begins with a 16-byte header:

| Offset | Size | Description |
| ---: | ---: | --- |
| `0x00` | 8 | ASCII tag, exactly 8 bytes without NUL. |
| `0x08` | 8 | Unsigned 64-bit payload length. |

Two tags appear in archive files:

- `"DirEntry"` — directory listing.
- `"filedata"` — file payload, or nested directory content stream.

### Directory stream layout

A directory stream consists of:

1. One `DirEntry` chunk listing all entries in the directory.
2. One `filedata` chunk for each entry, in the same order as the listing.

For a file entry, its `filedata` chunk contains the encoded file payload.
For a directory entry, its `filedata` chunk payload is a complete nested
directory stream (starting with that directory's own `DirEntry` chunk).
Directory nesting is therefore encoded recursively inside `filedata`
payloads.

### `DirEntry` payload

The payload starts with a 32-bit entry count, followed by that many packed
entry records:

```
uint32_t entry_count;
repeat entry_count times:
    uint64_t data_size;      // uncompressed file size; 0 for directories
    uint32_t flags;          // 0 for files, 0x10 for directories
    uint32_t storage_mode;   // codec/encryption selection, see below
    uint64_t data_offset;    // relative to this directory stream's start
    uint64_t timestamp;      // packed local last-write time; 0 for dirs
    uint32_t extra_length;   // extension blob length (normally 0)
    uint8_t  extra[extra_length];
    uint32_t name_length;    // includes the terminating NUL byte
    uint8_t  name[name_length];
```

Field notes:

- `data_offset` points to the start of the entry's `filedata` chunk
  (including its 16-byte chunk header). It is relative to the first byte of
  the containing directory stream. For the root stream, that base is file
  offset `0x40`; for a nested stream, it is the start of the parent
  directory entry's `filedata` payload.
- `flags` is `0x10` (`FILE_ATTRIBUTE_DIRECTORY`) for directories and `0`
  for regular files.
- `timestamp` is zero for directories. For files it packs the local
  last-write `SYSTEMTIME`:

  | Bits | Width | Field |
  | ---: | ---: | --- |
  | `0..7` | 8 | second |
  | `8..15` | 8 | minute |
  | `16..23` | 8 | hour |
  | `24..31` | 8 | day of week (`SYSTEMTIME.wDayOfWeek`) |
  | `32..39` | 8 | day |
  | `40..47` | 8 | month |
  | `48..63` | 16 | year |

- `name` is stored as an ANSI/legacy-codepage C string including its
  terminating NUL; `name_length` includes that NUL. The CLI currently
  writes `extra_length = 0`; readers preserve non-empty extra blobs.
- `data_size` is always the original uncompressed file size, even when the
  stored `filedata` payload is compressed or encrypted. It is zero for
  directory entries.

### `storage_mode` values

| Value | Meaning |
| --- | --- |
| `0x00000000` | Raw: no compression, no encryption. |
| `0x80000010` | EriSA compression. |
| `0x40000000` | BSHF encryption. |
| `0xC0000010` | EriSA compression followed by BSHF encryption. |

The combined value is the union of the compression (`0x80000010`) and
encryption (`0x40000000`) flags. Directory entries always use mode `0`.

The CLI may automatically fall back to mode `0` for a file when compression
does not reduce its size (unless `/r` is specified).

## `filedata` payload encoding

### Raw files (`storage_mode == 0`, non-directory)

The payload is exactly the original file bytes. Its length equals
`data_size`. There is no trailing checksum.

### Compressed and/or encrypted files

For a file entry with any non-zero `storage_mode`, the payload is:

```
encoded_bytes || checksum[4]
```

- `checksum[4]` is appended after the encoded bytes and is not compressed
  or encrypted.
- `checksum[k]` is the XOR of every original plaintext byte whose file
  offset `mod 4 == k`:

  ```c
  uint8_t checksum[4] = {0, 0, 0, 0};
  for (size_t i = 0; i < data_size; ++i)
      checksum[i & 3] ^= plaintext[i];
  ```

- `encoded_bytes` is produced by applying the selected stages in this order:
  1. If EriSA compression is enabled, compress the original plaintext to a
     word-aligned EriSA stream (its length is a multiple of 4 bytes; the
     observed stream starts with the two bytes `00 00`).
  2. If BSHF encryption is enabled, encrypt the plaintext (or the compressed
     stream) in 32-byte blocks and pad the input with zero bytes up to a
     multiple of 32 bytes. No BSHF header or IV is stored in the archive;
     the key is derived from the password supplied on the command line.
  3. Append the 4-byte plaintext checksum described above.

  For example, BSHF-only payload length is
  `ceil(data_size / 32) * 32 + 4` (zero for an empty file gives 4 bytes).

  The original implementation's cipher finalization padded from an
  uninitialized stack buffer; the reconstruction deterministically pads
  with zero bytes. Both forms decode identically.

### Directory entries

A directory entry's `filedata` chunk is **not** codec-processed and has no
checksum. Its payload is the nested directory stream (starting with the
nested `DirEntry` chunk). The corresponding entry has `data_size = 0`,
`flags = 0x10`, `storage_mode = 0`, and a zero `timestamp`.

## Empty archive

An archive with no entries is 84 bytes total: 64-byte file header, a
16-byte `DirEntry` chunk header, and a 4-byte entry count of zero.
