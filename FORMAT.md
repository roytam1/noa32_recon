# ERISA Archive Format (`noa32c` 1.0c)

This document describes the on-disk format produced and consumed by
`noa32c.exe`. The EriSA compression and BSHF encryption algorithms are
described in `ALGORITHMS.md`.

The format matches the `EMCFile` / `ERISAArchive` structures in the
`erisalib` reference (`erisafile.h`, `erisafile.cpp`); notes where the
`noa32c` CLI or its older library snapshot differs are included below.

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
stream (the archive file size minus 64). This is the root EMC record header
(`nRecordID = 0`, `nRecLength = content length`), written at `0x30` when
the archive is finalized.

## File header (64 bytes)

The underlying `EMCFile::FILE_HEADER` is 64 bytes: an 8-byte signature, a
4-byte file ID, a 4-byte reserved field, and a 48-byte description field
(`cFormatDesc[0x30]` at offset `0x10`). `EMCFile` later writes the root
record header 16 bytes before the root payload at `0x40`; that overwrites
the last 16 bytes of the description field with the root record header.

| Offset | Size | Description |
| ---: | ---: | --- |
| `0x00` | 8 | Magic: `45 6E 74 69 73 1A 00 00` (`"Entis\x1a\x00\x00"`). |
| `0x08` | 4 | File ID `0x02000400` (`fidArchive`; `00 04 00 02` on disk). |
| `0x0C` | 4 | Reserved, zero (validated when reading). |
| `0x10` | 32 | ASCII description `"ERISA-Archive file"`, zero-padded. The full library field is 48 bytes; this first part holds the description. |
| `0x30` | 8 | Root record ID: 0 (`nRecordID`), i.e. zero bytes. |
| `0x38` | 8 | Root record payload length (`nRecLength`): unsigned 64-bit length of the content stream after this header. |

`EMCFile::Open` validates the magic and the zero reserved field; readers
derive the root stream length from the actual file size (`file_size - 0x40`)
rather than trusting `0x38`, though the writer stores the same value there.

## Chunks

The content stream, and every nested directory stream, is a sequence of
chunks. Each chunk begins with a 16-byte `RECORD_HEADER`:

| Offset | Size | Description |
| ---: | ---: | --- |
| `0x00` | 8 | ASCII tag, exactly 8 bytes without NUL (`nRecordID`). |
| `0x08` | 8 | Unsigned 64-bit payload length (`nRecLength`). |

The library reader also accepts `nRecLength = 0xFFFFFFFFFFFFFFFF` as
"the remainder of the parent stream"; `noa32c` writes actual lengths.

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

Field notes (matching `ERISAArchive::FILE_INFO`):

- `data_size` (`nBytes`) is the original uncompressed file size, even when
  the stored `filedata` payload is compressed or encrypted. It is zero for
  directory entries.
- `data_offset` (`nOffsetPos`) points to the start of the entry's
  `filedata` chunk (including its 16-byte chunk header). It is relative to
  the first byte of the containing directory stream. For the root stream,
  that base is file offset `0x40`; for a nested stream, it is the start of
  the parent directory entry's `filedata` payload.
- `flags` (`dwAttribute`) uses the library attribute bits:

  | Bit | Name | Meaning |
  | ---: | --- | --- |
  | `0x01` | `attrReadOnly` | Read-only |
  | `0x02` | `attrHidden` | Hidden |
  | `0x04` | `attrSystem` | System |
  | `0x10` | `attrDirectory` | Directory entry |
  | `0x20` | `attrEndOfDirectory` | End-of-directory marker |
  | `0x40` | `attrNextDirectory` | Next-directory marker |

  The CLI writes `0` for regular files (it does not copy Windows file
  attributes) and `0x10` for directories; readers preserve the stored bits
  and test `0x10` to identify directories.

- `timestamp` (`ftFileTime`) is zero for directories. For files it packs
  the local last-write `SYSTEMTIME` into the 8-byte library `FILE_TIME`
  structure `{ uint8 second, minute, hour, week, day, month; uint16 year; }`:

  | Bits | Width | Field |
  | ---: | ---: | --- |
  | `0..7` | 8 | second (`nSecond`) |
  | `8..15` | 8 | minute (`nMinute`) |
  | `16..23` | 8 | hour (`nHour`) |
  | `24..31` | 8 | day of week (`nWeek`, from `SYSTEMTIME.wDayOfWeek`) |
  | `32..39` | 8 | day (`nDay`) |
  | `40..47` | 8 | month (`nMonth`) |
  | `48..63` | 16 | year (`nYear`) |

- `extra_length` / `extra` (`dwExtraInfoBytes` / `ptrExtraInfo`) are an
  optional extension blob. The CLI writes `extra_length = 0`; readers
  preserve non-empty extra blobs in memory.
- `name_length` / `name` (`dwFileNameLen` / `ptrFileName`) store the name
  as an ANSI/legacy-codepage C string including its terminating NUL;
  `name_length` includes that NUL.

### `storage_mode` values

| Value | Library name | Meaning |
| --- | --- | --- |
| `0x00000000` | `etRaw` | Raw: no compression, no encryption. |
| `0x80000010` | `etERISACode` | EriSA compression (ERISA-N). |
| `0x40000000` | `etBSHFCrypt` | BSHF encryption. |
| `0xC0000010` | `etERISACrypt` | EriSA compression followed by BSHF encryption. |

The combined value is the union of the compression (`0x80000010`) and
encryption (`0x40000000`) flags. Directory entries always use mode `0`.
When opening a non-raw file, the library rejects any other
`storage_mode` as an invalid encode type.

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

## List files (`/l`)

The CLI's `/l <list-file>` feature uses `ERISAArchiveList` / `EDescription`
serialization. The list file is an 8-bit legacy description format (system
ANSI codepage, no BOM, no XML declaration) written with CRLF line endings
and tab indentation. It resembles XML but uses the older EDescription
escaping: in attribute values, backslashes are doubled (`\\`) and certain
characters are written as backslash codes (`\xNN`, for example `'` becomes
`\x27`); `&` is written literally rather than as an XML entity.

The root is an implicit container consisting of `<file .../>` and
`<directory ...>...</directory>` elements:

```xml
<file encoding="erisa_code" name="C:\\work\\a.txt"/>
<directory name="sub">
	<file encoding="erisa_code" name="C:\\work\\sub\\c.txt"/>
</directory>
```

- `<file>` attributes:
  - `name` — source path (the CLI writes full paths for files when
    generating a list; directory names are relative within their parent).
  - `encoding` — one of `raw`, `erisa_code`, `bshf_crypt`, `erisa_crypt`,
    mapping to the four `storage_mode` values above. If omitted, `raw` is
    assumed.
  - `password` — optional per-file password string; omitted when empty.
- `<directory>` attributes:
  - `name` — directory entry name.
  - Nested content elements are files/subdirectories inside it. Directory
    entries have `attrDirectory` and raw encoding.
- Element order is preserved and becomes the archive's directory order.
  Unknown element tags are ignored with a trace message.

When the CLI itself emits a list while archiving, file `name` attributes
are absolute paths, `encoding` is always written for files, and directories
contain no `encoding` attribute. The list is re-read on subsequent `/l`
archiving to determine entries, encoding/encryption choices, and passwords.
