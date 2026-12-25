# erisalib Reference Audit

The user-supplied `erisalib/` tree contains the original ERISA-Library
headers, C++/assembly sources, documentation and prebuilt libraries. Its
`readme.txt` version history runs through version 1.07e (2005), while
`noa32c.exe` says "Noa Archiver version 1.0c" with a 2002-2003 copyright.
The reference copy is therefore a later snapshot of the same code family,
not necessarily the exact library revision linked into `noa32c.exe`.

## What the reference confirms

Comparing `erisalib` against the reconstruction in `noa32c_src/orig_code.c`
confirmed the reconstructed behavior for the parts used by `noa32c`:

- **BSHF**: `ERIBshfBuffer` password expansion, 256-bit permutation update
  and block streaming; `EncodeBuffer`/`DecodeBuffer` match
  `sub_404BF0`/`sub_404CF0`, including the password default `" "`, `0x1B`
  filler, key-offset rotation per block, and MSB-first bit numbering.
- **ERISA-N**: `ERISA_PROB_MODEL` node layout (1568 bytes), symbol
  sorting/halving at `ERISA_TOTAL_LIMIT = 0x2000`, context-trie shifts
  `{1,3,4,5}` and creation thresholds `{1,8,16,32}`, 2048 work-node limit,
  64 KiB window and `ERISAN_PHRASE_LOOKUP` table, cost heuristics, token
  coding, and arithmetic coder carry/renormalization logic.
- **Archive container**: `EMCFile` 64-byte header, record headers
  (`DirEntry`, `filedata`), directory records (`FILE_INFO`), storage mode
  constants (`etRaw`, `etERISACode`, `etBSHFCrypt`, `etERISACrypt`), checksum
  trailer, and list-entry attribute names.
- **Root record header overlap**: the 16-byte root record header is written
  at `0x30` and overwrites the last 16 bytes of the 48-byte `cFormatDesc`
  field; its length at `0x38` is the root content-stream length. This
  explains the header layout already documented in `FORMAT.md`.

## Differences found

- The 2003+ library decoder has a persistent `m_nFlagEOF` and
  `EncodeERISANCodeEOF`; `noa32c` archive streams do not use that EOF token
  and the reconstructed decoder returns early on the selector escape/error
  without a persistent EOF flag.
- The 2003+ `EDescription` writer emits an XML declaration and entity
  escapes. The `noa32c` binary uses the older declaration-less list format
  with backslash escapes (`\\`, `\xNN`); the reconstruction follows the
  binary. This is documented in `FORMAT.md`.
- The reference library includes additional codecs (ERINA/Huffman, gamma,
  image and sound) that `noa32c`'s archive CLI does not use.
- Original `/bshf` final-block padding came from an uninitialized stack
  buffer; reconstruction keeps deterministic zero padding as already
  documented.

## Changes made from this audit

- Corrected `ALGORITHMS.md`: exact model-node layout (257 symbol entries
  plus reserved fields), ERISA-N flag names, lookup-table semantics,
  context-node creation rules, literal-vs-token update rules, arithmetic
  coder state fields and carry handling, and added the function mapping to
  original `erisalib` class/method names.
- Extended `FORMAT.md`: explained the root record header at `0x30`/`0x38`,
  attribute-bit table, `FILE_TIME` field names, storage-mode enum names,
  record-length sentinel support, and the legacy list-file format.
- No functional reconstruction changes were required for these findings:
  existing tests and cross-checks already matched the original binary.
  The `erisalib/` tree remains reference material only and was not added to
  the reconstruction or copied into committed source.
