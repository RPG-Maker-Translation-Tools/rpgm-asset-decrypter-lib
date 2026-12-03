# The RPG Maker MV/MZ encrypted asset format

A specification of the `rpgmvp`/`png_`, `rpgmvo`/`ogg_` and `rpgmvm`/`m4a_` container, and of how to decrypt, encrypt and
key-recover it, written so it can be implemented in any language without reading this crate's source.

Everything here was derived from the Rust implementation in `src/lib.rs`, called the reference implementation below.

Contents:

1. [Notation](#1-notation)
2. [Overview](#2-overview)
3. [File layout](#3-file-layout)
4. [The cipher](#4-the-cipher)
5. [The key](#5-the-key)
6. [Key recovery from a file](#6-key-recovery-from-a-file)
7. [Decryption](#7-decryption)
8. [Encryption](#8-encryption)
9. [Errors and validation order](#9-errors-and-validation-order)
10. [Pitfalls and design notes](#10-pitfalls-and-design-notes)
11. [Worked examples and test vectors](#11-worked-examples-and-test-vectors)

## 1. Notation

- Bytes are numbered from 0. `X[a..b)` is the half-open slice of bytes `a, a+1, ..., b-1`; `X[a..)` runs to the end.
- `|X|` is the length of `X` in bytes.
- `A ‖ B` is concatenation. `a ⊕ b` is bitwise XOR; on byte strings it is applied byte by byte.
- `BE32(x)` is the 4-byte big-endian encoding of `x`, `LE32(x)` the little-endian one. `u32BE(X[a..a+4))` reads one.
- Hex strings such as `52 50 47 4d` are bytes in file order.
- `P` is a plain (decrypted) file, `C` an encrypted file, `K` the 16-byte key.

## 2. Overview

An encrypted asset is the original file with two changes:

1. Only the first **16 bytes** of the original are encrypted, by XOR with a 16-byte key. Every later byte is stored
   unchanged.
2. A constant **16-byte header** is put in front.

There is no checksum, length field, nonce or authentication tag. Encryption and decryption are the same operation, and
the key is the same for every asset in a game. It is obfuscation, not security.

RPG Maker MV and MZ use the same format. Only the file extension differs:

| Asset | MV extension | MZ extension | Decrypted extension |
| ----- | ------------ | ------------ | ------------------- |
| PNG   | `rpgmvp`     | `png_`       | `png`               |
| OGG   | `rpgmvo`     | `ogg_`       | `ogg`               |
| M4A   | `rpgmvm`     | `m4a_`       | `m4a`               |

Extensions are matched ASCII case-insensitively, and the library also accepts one leading dot (`.rpgmvp`). Nothing in
the header records the file's type, so a decoder takes the type as input, usually from the extension.

Two situations exist:

- **The key is known** (from `System.json`, field `encryptionKey`, 32 hex digits). Decrypt and encrypt are one XOR.
- **The key is not known.** Because the first bytes of PNG, OGG and M4A files are almost fully predictable, the key can be
  recovered from any single encrypted file (section 6). This is the library's headline feature, and the bulk of this
  document.

## 3. File layout

```
offset  0                 16                       32 ...
        +-----------------+------------------------+---------------------------+
        | RPGM header     | P[0..16) ⊕ K           | P[16..)  (unchanged)      |
        | 16 bytes        | 16 bytes               | |P| - 16 bytes           |
        +-----------------+------------------------+---------------------------+
```

Formally, for plain file `P` and key `K` (16 bytes):

```
C = H ‖ ( P[0..16) ⊕ K[0..16) ) ‖ P[16..)
```

If `|P| < 16`, the XOR covers only the `|P|` bytes that exist (`K` is truncated), and `C` is `16 + |P|` bytes long.

`H`, the RPG Maker header, is exactly these 16 bytes:

```
52 50 47 4d 56 00 00 00  00 03 01 00 00 00 00 00
R  P  G  M  V  .  .  .   .  .  .  .  .  .  .  .      ("RPGMV\0\0\0" then 00 03 01 and 5 zero bytes)
```

A decoder compares all 16 bytes and rejects the file if any differ. The `00 03 01` looks like a version field; the reference
implementation accepts only this exact value.

Consequences of the layout:

- `|C| = |P| + 16` always.
- Bytes `C[32..)` equal `P[16..)`. They are *plaintext*. Key-recovery algorithms depend on this: they may read
  structure located past plain offset 16 directly out of the encrypted file.
- `P[i]` corresponds to `C[16 + i]`.

## 4. The cipher

Let `i` range over `0 ≤ i < min(16, |P|)`.

```
Encrypt:  C[16 + i] = P[i] ⊕ K[i]          C[16 + j] = P[j]   for j ≥ 16
Decrypt:  P[i]      = C[16 + i] ⊕ K[i]     P[j]      = C[16 + j]   for j ≥ 16
```

XOR is an involution, so `Decrypt` and `Encrypt` are the same function `X(buf, K)` that XORs the first `min(16, |buf|)`
bytes of `buf` with `K`. For every `P` and `K`:

```
X(X(P, K), K) = P
```

This holds whether or not `K` is the "right" key, and it is why a wrong key silently yields garbage rather than an error.
The only way to detect one is to compare the result against what the file type must look like (the magic bytes of
section 8); the library does not do this when decrypting.

Pseudocode:

```
function xor_prefix(buf, K):                  # in place
    for i in 0 .. min(16, |buf|) - 1:
        buf[i] = buf[i] XOR K[i]

function decrypt_with_key(C, K):
    P = copy(C[16..))
    xor_prefix(P, K)
    return P

function encrypt_with_key(P, K):
    out = H ‖ P                               # copy
    xor_prefix(out[16..), K)
    return out
```

## 5. The key

### 5.1 Representation

`K` is 16 raw bytes. It is normally written as **32 hexadecimal digits**, the value of `encryptionKey` in a game's
`System.json`. Two hex digits make one byte, in order:

```
K[i] = 16 * hexval(s[2i]) + hexval(s[2i + 1])        for i = 0 .. 15
```

A common mistake is to use the 32 ASCII characters of the string as key bytes. That is wrong. The 32 characters are a hex
encoding of 16 bytes.

A key string is accepted exactly when it is 32 bytes long and every byte is in `0-9`, `a-f` or `A-F`. Otherwise it is
rejected (`InvalidKeyLength` if the length is not 32, `InvalidKey` for a bad digit; length is checked first). Upper case
is accepted. The library always reports keys back in lowercase.

### 5.2 The default key

When a project's "Encryption key" is left empty, the engine uses:

```
d41d8cd98f00b204e9800998ecf8427e
```

This is the MD5 digest of the empty string. The other fixture key in this repository, `150f15e73422e0a5ba5b59f997fc2350`,
is the MD5 of the string `aboba`, which is consistent with the editor deriving the stored key as `MD5(user-entered text)`
in hex. The decoder does not rely on this. The key is just 16 bytes and need not be an MD5 of anything (the test suite
uses `00112233445566778899aabbccddeeff` and others).

## 6. Key recovery from a file

Idea: a *known-plaintext attack*. For a file type the first 16 plain bytes are a known string `S` (the *signature*),
possibly with a few bytes that depend on the file and must be read from elsewhere in the file. Since

```
C[16 + i] = P[i] ⊕ K[i]    ⇒    K[i] = C[16 + i] ⊕ S[i]
```

the key follows from any single encrypted file:

```
K = S ⊕ C[16..32)
```

Each type builds its own `S`, described below. Before any type-specific step, every recovery does these two checks, in
this order:

```
if C[0..16) ≠ H:          error InvalidHeader
if |C| < 32:              error UnexpectedEOF          # need the 16 encrypted payload bytes
```

### 6.1 PNG

A PNG begins with the 8-byte PNG signature, then the first chunk, which is always `IHDR` with a 13-byte body, so its
length field is always `00 00 00 0d`. All 16 bytes are therefore constant:

```
S_png = 89 50 4e 47 0d 0a 1a 0a  00 00 00 0d  49 48 44 52
                                              I  H  D  R
```

`K = S_png ⊕ C[16..32)`. The key is recovered **exactly**.

Key recovery does not check this. `validate_content` does, and reads the bytes up to the end of IHDR, so it needs
`|C| ≥ 45`. The IHDR body is:

```
P[16..20) width   P[20..24) height   P[24] bit depth   P[25] color type
P[26] compression method   P[27] filter method   P[28] interlace method
```

Bytes `P[24..29)` lie past plain offset 16, so they are readable directly at `C[40..45)`. Require:

```
|C| ≥ 45                                   else UnexpectedEOF
C[40] ∈ {1, 2, 4, 8, 16}                   # bit depth
C[41] ∈ {0, 2, 3, 4, 6}                    # color type
C[42] = 0                                  # compression method
C[43] = 0                                  # filter method
C[44] ≤ 1                                  # interlace method
```

Otherwise `InvalidContent`. Valid depth/color-type *combinations* are not checked (for example, 16-bit palette is
accepted). Key recovery needs only `|C| ≥ 32`.

> **Keyless PNG shortcut.** Because `S_png` is constant, a PNG can be decrypted without computing the key at all, by
> overwriting `C[16..32)` with `S_png` and dropping the header. This library does not do that, because the key is also
> wanted for later encryption and for the other types.

### 6.2 OGG

An Ogg file is a sequence of *pages*. A page is:

```
offset  size  field
 0      4     capture pattern "OggS"
 4      1     version (0)
 5      1     header type flags
 6      8     granule position
14      4     bitstream serial number (little-endian)
18      4     page sequence number
22      4     CRC checksum
26      1     number of segments, n
27      n     segment table (n bytes, each a segment length)
27+n    Σ     body, of length  Σ segment_table[j]
```

The very first page of a stream is special: it carries the beginning-of-stream flag, a granule position of zero, and a
version of zero. So the first 14 bytes are constant, and only the serial number is file-specific:

```
byte:   0-3        4   5     6-13               14-15
        "OggS"     00  02    00 00 00 00 00 00 00 00   serial number, low 2 bytes (unknown)
```

Only the serial number's low two bytes (`S[14]`, `S[15]`) fall inside the 16 encrypted bytes; its high two bytes sit at
page offsets 16..17, which are already plaintext. To learn the low two, read the **serial number from another page**. The
same serial appears in the header of every page of one logical stream, and every page after the first lies entirely in the
unencrypted region. So:

```
function page_advance(F, pos):          # F = the encrypted file; pos = file offset of a page
    require pos + 27 ≤ |F|               else UnexpectedEOF
    n = F[pos + 26]
    require pos + 27 + n ≤ |F|           else UnexpectedEOF
    body = sum(F[pos + 27 .. pos + 27 + n))
    require pos + 27 + n + body ≤ |F|    else UnexpectedEOF
    serial = LE32(F[pos + 14 .. pos + 18))      # only meaningful if that page's header is plaintext
    return (pos + 27 + n + body, serial)

function ogg_signature(F):
    S = 4f 67 67 53  00  02  00 00 00 00 00 00 00 00  00 00
    pos = 16                                       # start of the first page, in file coordinates
    (pos, first_serial) = page_advance(F, pos)     # skip page 1; upper 16 bits of first_serial are plaintext
    if pos + 4 > |F|:                 error UnexpectedEOF
    if F[pos .. pos + 4) ≠ "OggS":    error InvalidContent
    (_, serial) = page_advance(F, pos)             # page 2: header entirely plaintext
    S[14] = serial & 0xff
    S[15] = (serial >> 8) & 0xff
    return S
```

Key recovery does not check the page fields. `validate_content` does, and fails with `InvalidContent` unless
`F[34..38) = 00 00 00 00` (page 1 sequence number is 0) and `first_serial >> 16 = serial >> 16`.

A subtle but important detail: `page_advance` is applied to page 1 even though its first 16 bytes are encrypted. This is
fine because the fields read past byte 16—the upper two bytes of the serial number (offsets 16..18), the page sequence
number (offsets 18..22), the segment count (offset 26) and the segment table (offset 27 and on)—are all plaintext. Only
the low two serial bytes of page 1 are encrypted and discarded.

`K = S ⊕ C[16..32)` is then recovered **exactly**, assuming the first page matches the template above (it does for
the Vorbis streams in the fixtures; any Ogg stream follows the same first-page rules) and that the stream has a single
logical bitstream, so that page 2 has the same serial as page 1. A file with only one page fails with `UnexpectedEOF` or `InvalidContent`.

### 6.3 M4A

M4A is an ISO Base Media (MP4) file: a sequence of *boxes*, each `[size: u32 big-endian][type: 4 ASCII bytes][payload]`,
where `size` counts the 8 header bytes too. A file starts with an `ftyp` box:

```
 0..4    box size  (28 is typical)        <- file-specific
 4..8    "ftyp"
 8..12   major brand  (usually "M4A ")    <- guessed
12..16   minor version                    <- guessed (usually 00 00 02 00)
16..     compatible brands, 4 bytes each, up to the end of the box
```

The signature has two kinds of unknowns:

- **Bytes 0..4, the `ftyp` size**, differ between files, but it is recoverable: the *next* box starts exactly where `ftyp`
  ends, so find the next box and read off its offset (below).
- **Bytes 8..16, brand and minor version**, cannot be recovered. They are *guessed* as `"M4A "` and `00 00 02 00`, the
  values ffmpeg's `ipod` muxer writes (and what every M4A in this repository's fixtures contains). If a file uses
  another major brand (for example `mp42` or `isom`), bytes 8..12 of the derived key are **wrong**; if it uses another
  minor version (iTunes-style files have `00 00 00 00`), the differing bytes of 12..16 are.

```
S_m4a = [ ftyp size, BE32 ]  66 74 79 70  4d 34 41 20  00 00 02 00
                                f  t  y  p   M  4  A  _
```

**Finding the `ftyp` size.** The box after `ftyp` starts at some original offset `b ≥ 16` (the box is at least 16 bytes, as
it has the 4+4+4+4 fixed fields), which is in the plaintext region. In practice `b` is a multiple of 4 (`ftyp` is a list of
4-byte brands). For recovery, assume each compatible brand is either printable ASCII or all zero (iTunes-style files
pad the list with a zero brand), and that the next box starts with an ordinary 32-bit size and a printable name. The
first word that is neither printable nor zero marks the boundary:

```
CONSTANTS:
    SEARCH_START = 32          # file offset 32 == plain offset 16
    SEARCH_LEN   = 256

window = C[32 .. min(|C|, 32 + 256))
for step = 0, 1, 2, ... while  4*step + 4 ≤ |window|:
    cand = window[4*step .. 4*step + 4)               # the next box's size word
    b    = 16 + 4*step                                # candidate's PLAIN offset
    if cand = 00 00 00 00:                  continue     # zero brand
    if every byte in cand is in 0x20..0x7e: continue     # printable brand, 0x7e included
    ftyp_size = b
    break
if no step matched:  error InvalidContent
S[0..4) = BE32(ftyp_size)
```

Notes on the rules:

- Key recovery reads no further than the word that marks the boundary, and checks nothing about the box after `ftyp`.
  Its size and name are checked by `validate_content`, below.
- A zero word is read as a brand, and the scan goes on.
- Since the largest `step` has `4*step + 4 ≤ 256`, the largest `ftyp_size` key recovery can find is 268.
- `window` is short for files smaller than 36 bytes; with fewer than 4 bytes in the window no candidate exists, and the
  result is `InvalidContent`.
- The prefix needed for key recovery is `32 + 4*step + 4` bytes for the step that matched: at most 288 bytes.
  The file's length is not needed.

`validate_content` checks the box after `ftyp`. It needs the whole file, because the size is checked against `|C|`:

```
boundary = the step found above, as plain offset b - 16
header   = window[boundary .. boundary + 8)  # must lie inside the window: else InvalidContent
require 8 ≤ size(header) ≤ plain_len - boundary        else InvalidContent   # plain_len = |C| - 16
require every byte in header[4..8) is in 0x20..0x7e    else InvalidContent
```

- A box can have any printable name. The name check rejects other file types: a PNG's width and height would otherwise
  pass as a box.
- A box ending exactly at the end of the file is accepted. For layouts outside these assumptions, supply the project key.
- The size values 0 ("to the end of the file") and 1 (64-bit size follows) are not supported for the box after `ftyp`.
- With the 8-byte header inside the 256-byte window, the largest `ftyp_size` that validates is 264. Larger `ftyp` boxes
  fail validation with `InvalidContent`, though key recovery still finds them.

`K = S_m4a ⊕ C[16..32)`: when the boundary is found correctly, bytes 0..8 are exact and bytes 8..16 are a guess.
Best-effort decryption can change the major brand and minor version. See section 10.1 for use of the recovered key.

### 6.4 Summary

| Type | Bytes of `K` obtained exactly | Extra data read from the file                                    | Failure → |
| ---- | ----------------------------- | ---------------------------------------------------------------- | --------- |
| PNG  | all 16                        | none beyond `C[16..32)`                                          | `UnexpectedEOF` |
| OGG  | all 16                        | the walk of pages 1 and 2, both serials                          | `InvalidContent`, `UnexpectedEOF` |
| M4A  | 0..8 (8..16 guessed)          | position of the first box after `ftyp`                           | `InvalidContent` |

Validation (`validate_content`) reads more: the IHDR bytes `C[40..45)` for PNG, page 1's sequence number and both
serials for OGG, and the size and name of the box after `ftyp` for M4A, plus `|C|`.

## 7. Decryption

### 7.1 With a known key

The key is not checked against the file, and the file's type is not needed.

```
function decrypt_keyed(C, K):                     # K must be set, else KeyNotSet
    if C[0..16) ≠ H:                      error InvalidHeader
    if |C| = 16:                          error UnexpectedEOF      # header without a payload
    return decrypt_with_key(C, K)                 # section 4
```

A payload shorter than 16 bytes is accepted.

### 7.2 Deriving the key from the file

```
function decrypt_derive(C, type):
    K = recover_key(C, type)                      # section 6; may fail
    return decrypt_with_key(C, K)
```

### 7.3 Reusing a key across many files

A game has one key, so it can be set once (from `System.json`, or recovered from one file) and used for every other file
as in 7.1. The library's `Decrypter` holds exactly one key and changes it only when told to: it never derives a key
while decrypting, and it does not remember where the key came from. Read 10.1 before reusing a key recovered from an
M4A.

## 8. Encryption

Encryption always needs a key. It cannot be recovered from a plain file (section 6 reads an *encrypted* one), so the
caller should supply the key from `System.json` or recover it from an encrypted PNG or Ogg of the same game. An
M4A-derived key includes guessed bytes and is intended only for best-effort decryption.

Encryption does not look at the plain data: any bytes are encrypted, whatever file they are meant to be. The type is not
needed either, since every output starts with `H`.

```
function encrypt(P, K):                           # K must be set, else KeyNotSet
    return H ‖ xor_prefix(copy(P), K)             # section 4's encrypt_with_key
```

The library also offers an in-place variant that returns only `xor_prefix(P)`, without `H`, and leaves prepending
`H` to the caller.

`encrypt` does not need `|P| ≥ 16`. A plain file of any length encrypts to `16 + |P|` bytes. To check that the plain data
is a given type, use the magic bytes of that type on the plain data (`FileType::check_plain` does this):

| Type | Magic offset | Magic bytes                                       |
| ---- | ------------ | ------------------------------------------------- |
| PNG  | 0            | `89 50 4e 47 0d 0a 1a 0a 00 00 00 0d 49 48 44 52` |
| OGG  | 0            | `4f 67 67 53` (`OggS`)                            |
| M4A  | 4            | `66 74 79 70` (`ftyp`)                            |

## 9. Errors and validation order

The reference error set (`non_exhaustive`):

| Error                  | Meaning                                                                       |
| ---------------------- | ----------------------------------------------------------------------------- |
| `KeyNotSet`            | An operation needing a key had none                                           |
| `InvalidKeyLength`     | Key string is not 32 bytes long                                               |
| `InvalidKey`           | Key string has a non-hex character                                            |
| `InvalidHeader`        | Encrypted file does not start with the 16-byte `H`                            |
| `UnexpectedEOF`        | Data too short for the field being read                                       |
| `InvalidContent`       | The file does not look like the declared type                                 |
| `UnsupportedExtension` | The extension is not one of the six                                           |

Checks, in the order the reference runs them (an implementation need not match the order, but matching it makes error
results comparable):

| Operation                 | Order                                                                                                          |
| ------------------------- | -------------------------------------------------------------------------------------------------------------- |
| Parse a key string        | length → hex digits                                                                                            |
| Recover key               | header → `|C| ≥ 32` → type-specific (OGG: walk pages, `OggS` magic; M4A: boundary search)                      |
| Validate content          | header → type-specific (PNG: IHDR bytes in bounds, then valid; OGG: page fields; M4A: box after `ftyp`, needs `|C|`) |
| Decrypt with a known key  | key set → header → payload not empty                                                                           |
| Encrypt                   | key set                                                                                                       |
| Encrypt with a key string | key string parses                                                                                             |

Failures never modify caller-visible state: the in-place APIs leave the buffer untouched on error, and a failed key
parse or recovery leaves the stored key as it was.

## 10. Pitfalls and design notes

### 10.1 Using an M4A-derived key

Bytes 8..16 of an M4A-derived key can be wrong, because they are guessed (6.3). The key can't be told apart from an
exact one afterwards, and neither decryption nor encryption rejects it. Applied to another file, a wrong byte corrupts
the same position in that file's plain data, even for a PNG or OGG.

- Use such a key only for best-effort decryption of M4A files.
- For a PNG or OGG, recover the key from that file, or use the project key.
- Use the project key, or one recovered from a PNG or OGG, when re-encrypting assets, so that the game can read them.

### 10.2 Determinism and per-file values

`ftyp` size and Ogg serial are file-specific, but the *key* is not. The recovery algorithm uses those values to reconstruct
the true constant key bytes. A recovered `K` is the same for every file of the same game (verified on the fixtures: the
PNG, OGG and M4A of each fixture family all yield the same key).

### 10.3 Truncated and tiny inputs

Every read is bounds-checked. In particular:

- a file shorter than 16 bytes, or with a wrong prefix, is `InvalidHeader`;
- exactly 16 bytes (header only) is `UnexpectedEOF`, both for recovery and for decryption with a known key;
- recovery needs at least 32 bytes, while decryption with a known key needs only 17;
- running out of data is `UnexpectedEOF`, except in the M4A box search, where it is `InvalidContent`.

### 10.4 What is not validated

- Key recovery checks only the header and the bytes it reads to derive the key. `validate_content` checks the fields
  listed in sections 6.1 to 6.3, including bounds checks on the first two Ogg pages, but no checksum or full media parse.
- Chained or multiplexed Ogg streams (several serial numbers) are outside the model: the recovered bytes come from page
  2's serial, and a mismatch in the upper 16 bits with page 1's is rejected.
- Valid decrypted PNG/OGG/M4A is the expected case, not a guaranteed one: with a wrong key `X` still "succeeds".

### 10.5 Thread safety and speed

The whole operation is a XOR over 16 bytes plus a copy, so decryption cost is dominated by moving the file's bytes. A
decoder that streams can XOR the first 16 bytes it reads and pass the rest through. The Rust crate offers this as
`Decrypter::xor_header`: it XORs up to the first 16 bytes of a buffer with the key, with no header or magic check, and
it needs a key. Decrypting and encrypting with a set key only reads the key, so one keyed decrypter can serve many threads.

## 11. Worked examples and test vectors

All vectors are from `tests/assets/`. Files are hex dumps; "payload" is `C[16..32)`.

### 11.1 PNG, default key

File `mv/test-default.rpgmvp` (8622 bytes).

```
C[0..16)   header           52 50 47 4d 56 00 00 00 00 03 01 00 00 00 00 00      = H
C[16..32)  payload          5d 4d c2 9e 82 0a a8 0e e9 80 09 95 a5 b0 06 2c
S_png                       89 50 4e 47 0d 0a 1a 0a 00 00 00 0d 49 48 44 52
K = S ⊕ payload             d4 1d 8c d9 8f 00 b2 04 e9 80 09 98 ec f8 42 7e      = d41d8cd98f00b204e9800998ecf8427e
C[32..40)                   00 00 07 80 00 00 04 38                              = width 1920, height 1080 (plain, unchanged)
C[40..45)                   08 02 00 00 00                                       = depth 8, color type 2 (RGB), 0, 0, no interlace
```

The IHDR sanity check passes. `payload ⊕ K` returns `S_png`, and the decrypted file begins `89 50 4e 47 ...`.

### 11.2 M4A, default key

File `mz/test-default.m4a_` (45220 bytes).

```
C[16..32)   payload     d4 1d 8c c5 e9 74 cb 74 a4 b4 48 b8 ec f8 40 7e
C[32..52)   plain tail  4d 34 41 20 69 73 6f 6d 69 73 6f 32 00 00 00 08 66 72 65 65
                        |-- "M4A " |-- "isom" |-- "iso2" |-- size 8, "free"
```

Scan, with candidate plain offset `b`, 8 bytes read from `window[4*step ..)`:

| step | `b`  | 8 bytes at `b`            | first word      | result |
| ---- | ---- | ------------------------- | --------------- | ------ |
| 0    | 16   | `4d 34 41 20 69 73 6f 6d` | `M4A `          | printable brand, continue |
| 1    | 20   | `69 73 6f 6d 69 73 6f 32` | `isom`          | printable brand, continue |
| 2    | 24   | `69 73 6f 32 00 00 00 08` | `iso2`          | printable brand, continue |
| 3    | 28   | `00 00 00 08 66 72 65 65` | `00 00 00 08`   | **boundary**: size 8 (`free`), 8 ≤ 8 ≤ plain_len − 28 |

So `ftyp_size = 28 = 0x1c`, and:

```
S_m4a = 00 00 00 1c  66 74 79 70  4d 34 41 20  00 00 02 00
payload                          d4 1d 8c c5  e9 74 cb 74  a4 b4 48 b8  ec f8 40 7e
K = S ⊕ payload                  d4 1d 8c d9  8f 00 b2 04  e9 80 09 98  ec f8 42 7e   = the same default key
```

The keys of the PNG, OGG and M4A fixtures of the same family agree (as stated in 10.2). Here the guess of bytes 8..16
(`M4A `, `00 00 02 00`) was right.

### 11.3 OGG, default key

File `mv/test-default.rpgmvo` (11776 bytes).

```
C[16..32)   payload     9b 7a eb 8a 8f 02 b2 04 e9 80 09 98 ec f8 65 d8
K (default)             d4 1d 8c d9 8f 00 b2 04 e9 80 09 98 ec f8 42 7e
payload ⊕ K             4f 67 67 53 00 02 00 00 00 00 00 00 00 00 27 a6
                        O  g  g  S  v0 BOS granule = 0 ...          serial low bytes 27 a6
```

The recovery algorithm walks page 1 (segment count `n = 1`, body 30 bytes, so page 2 starts at file offset
16 + 27 + 1 + 30 = 74), checks `4f 67 67 53` there, and reads page 2's serial bytes at file offsets 88..92: `27 a6 37 0a`
(little-endian, 0x0a37a627). It sets `S[14] = 0x27`, `S[15] = 0xa6`, giving `K[14] = 0x65 ⊕ 0x27 = 0x42` and
`K[15] = 0xd8 ⊕ 0xa6 = 0x7e`. (Page 1's own serial bytes `65 d8 37 0a` confirm it: the high two bytes `37 0a` match
and are plaintext, while the low two are the encrypted ones.)

### 11.4 M4A with a zero brand

No fixture has one, so this vector is synthetic. The 40-byte plain file below, encrypted with the default key:

```
P           00 00 00 20 66 74 79 70 4d 34 41 20 00 00 00 00      size 32, "ftyp", "M4A ", minor version 0
            4d 34 41 20 6d 70 34 32 69 73 6f 6d 00 00 00 00      "M4A ", "mp42", "isom", zero brand
            00 00 00 08 66 72 65 65                              size 8, "free"
C[16..32)   d4 1d 8c f9 e9 74 cb 74 a4 b4 48 b8 ec f8 42 7e
```

The scan passes the three printable brands and the zero brand, and finds the boundary at `b = 32`. The recovered key is
`d41d8cd98f00b204e9800998ecf8407e`: byte 14 differs from the default key, because the minor version was guessed.
Decrypting with it gives `P` except byte 14, which is `02`.

### 11.5 More fixtures

Produced by an independent encryptor (`tests/assets/variants/generate.ts`) from real ImageMagick/ffmpeg output:

| Encrypted                                | Type | Key                                | Notes                                         |
| ---------------------------------------- | ---- | ---------------------------------- | --------------------------------------------- |
| `variants/png-interlaced-palette.rpgmvp` | PNG  | `d41d8cd98f00b204e9800998ecf8427e` | Adam7, 4-bit palette: IHDR checker must pass  |
| `variants/png-rgba16.png_`               | PNG  | `00112233445566778899aabbccddeeff` | 16-bit RGBA                                   |
| `variants/ogg-multipage.ogg_`            | OGG  | `0123456789abcdef0123456789abcdef` | Several pages                                 |
| `variants/m4a-moov-last.rpgmvm`          | M4A  | `d41d8cd98f00b204e9800998ecf8427e` | `ftyp`, `free`, `mdat`; `moov` at the end     |
| `variants/m4a-moov-first.rpgmvm`         | M4A  | `a1b2c3d4e5f60718293a4b5c6d7e8f90` | `moov` right after `ftyp`                     |

Each has its plain original next to it (`.png`, `.ogg`, `.m4a`). A conforming implementation recovers the listed key from
the encrypted file, and decrypts to the plain one byte for byte, then re-encrypts it back to the original encrypted file.

`mv/` and `mz/` contain the default-key (`test-default.*`) and `150f15e73422e0a5ba5b59f997fc2350` (`test-aboba.*`) sets,
for PNG, OGG and M4A (M4A only in `mz/`).

### 11.6 Conformance checklist

A conforming decoder should pass all of the following:

1. Recover the above keys from the above files, for all three types.
2. `decrypt(encrypt(P, K)) = P` and `encrypt(decrypt(C)) = C` for every plain/encrypted pair.
3. Reject a file whose first 16 bytes are not `H` with `InvalidHeader`, in key recovery and in `validate_content`.
4. `validate_content` rejects a PNG whose IHDR bit-depth, color type, compression, filter or interlace byte is out of range with `InvalidContent`. Key recovery does not check these bytes, so it still returns the key.
5. Recover the key of the zero-brand M4A in 11.4.
6. Encrypt any content, of any length, without checking it.
7. Accept key strings of 32 hex digits in either case; reject others.
8. Leave the buffer and the stored key unchanged on failure.
9. Never read out of bounds, whatever the input.
