# rpgmasd-capi

C bindings for [`rpgm-asset-decrypter-lib`](../README.md).

## Installation

```bash
cargo install cargo-c # or binstall
cargo cinstall --release --manifest-path capi/Cargo.toml --prefix=/usr/local
```

Installs `librpgmasd` (shared and static), `rpgmasd/rpgmasd.h` and a `pkg-config` file.

Prebuilt archives (`-O2 -g`, Linux x86_64 and Windows x86_64 MSVC) are attached to each GitHub release. Linking the static library needs the system libraries Rust's `std` uses; `rustc --print native-static-libs` lists them.

```bash
cc main.c -I/usr/local/include -L/usr/local/lib -lrpgmasd
```

## Usage

The library never allocates. Every fallible function returns an `RpgmasdStatus`, and `RPGMASD_STATUS_OK` is the only success value (see [Status codes](#status-codes)).

`RpgmasdDecrypter` is opaque. Reserve `RPGMASD_DECRYPTER_SIZE` bytes aligned to `RPGMASD_DECRYPTER_ALIGN`, and initialize it with `rpgmasd_decrypter_init`. There is nothing to free.

```c
#include <rpgmasd/rpgmasd.h>
#include <stdalign.h>

alignas(RPGMASD_DECRYPTER_ALIGN) uint8_t storage[RPGMASD_DECRYPTER_SIZE];
RpgmasdDecrypter *decrypter = (RpgmasdDecrypter *)storage;
rpgmasd_decrypter_init(decrypter);
```

`file_type` is one of `RPGMASD_FILE_TYPE_PNG`, `RPGMASD_FILE_TYPE_OGG` or `RPGMASD_FILE_TYPE_M4A`. Any other value gives `RPGMASD_STATUS_INVALID_FILE_TYPE`.

## Examples

### Decrypt with the key from the file

`rpgmasd_decrypt_asset_in_place` derives the key from `data` itself, so no decrypter is needed. On failure `data` is unchanged.

```c
RpgmasdStatus status = rpgmasd_decrypt_asset_in_place(data, len, RPGMASD_FILE_TYPE_PNG);
if (status == RPGMASD_STATUS_OK) {
    // The decrypted PNG starts at data + RPGMASD_HEADER_LENGTH.
    fwrite(data + RPGMASD_HEADER_LENGTH, 1, len - RPGMASD_HEADER_LENGTH, out);
}
```

### Decrypt with a known key

Set the key once, then decrypt any number of files. The decrypting functions take `decrypter` as `const`, so threads can share one keyed decrypter. The key is not checked against the data, so a wrong key gives garbage.

```c
rpgmasd_decrypter_set_key_from_str(decrypter, rpgmasd_default_key());

RpgmasdStatus status = rpgmasd_decrypter_decrypt_in_place(decrypter, other, other_len);
```

### Derive the key from a file

A prefix is enough: 32 bytes for a PNG, the first two Ogg pages for an OGG. The derived key is written to `key`, which must be `RPGMASD_KEY_BUFFER_LENGTH` bytes.

```c
char key[RPGMASD_KEY_BUFFER_LENGTH];
RpgmasdStatus status = rpgmasd_decrypter_set_key_from_content(
    decrypter, ogg_prefix, ogg_prefix_len, RPGMASD_FILE_TYPE_OGG, key, sizeof key);
```

### Encrypt into a separate buffer

`rpgmasd_decrypter_encrypt_into` writes the header and the encrypted payload. Use the exact project key. If `out_cap` is too small, it returns `RPGMASD_STATUS_BUFFER_TOO_SMALL` and sets `out_len` to the size needed.

```c
size_t out_len = 0;
RpgmasdStatus status = rpgmasd_decrypter_encrypt_into(decrypter, png, png_len, out, out_cap, &out_len);
if (status == RPGMASD_STATUS_BUFFER_TOO_SMALL) {
    // Allocate out_len bytes and call again.
}
```

### Encrypt in place and prepend the header

The `*_encrypt_in_place` functions produce only the encrypted payload. Write `rpgmasd_header` in front of it to get a valid `.rpgmvp`.

```c
uint8_t header[RPGMASD_HEADER_LENGTH];
rpgmasd_header(header);

RpgmasdStatus status = rpgmasd_decrypter_encrypt_in_place(decrypter, png, png_len);
// Write header (RPGMASD_HEADER_LENGTH bytes), then png (png_len bytes).
```

### Encrypt with a key string

`rpgmasd_encrypt_asset_in_place` uses a temporary decrypter, so it needs no storage. It produces only the payload, so prepend the header as above.

```c
RpgmasdStatus status = rpgmasd_encrypt_asset_in_place(png, png_len, rpgmasd_default_key());
```

## API

### Constants

| Name                        | Value | Meaning                                         |
| --------------------------- | ----- | ----------------------------------------------- |
| `RPGMASD_FILE_TYPE_PNG`     | `0`   | PNG asset (`rpgmvp`/`png_`)                     |
| `RPGMASD_FILE_TYPE_OGG`     | `1`   | OGG asset (`rpgmvo`/`ogg_`)                     |
| `RPGMASD_FILE_TYPE_M4A`     | `2`   | M4A asset (`rpgmvm`/`m4a_`)                     |
| `RPGMASD_HEADER_LENGTH`     | `16`  | Length of the RPG Maker header                  |
| `RPGMASD_KEY_STR_LENGTH`    | `32`  | Length of a hex key string, in characters       |
| `RPGMASD_KEY_BUFFER_LENGTH` | `33`  | Buffer size for a key string, including the NUL |
| `RPGMASD_DECRYPTER_SIZE`    | `49`  | Storage size of an `RpgmasdDecrypter`           |
| `RPGMASD_DECRYPTER_ALIGN`   | `1`   | Storage alignment of an `RpgmasdDecrypter`      |

### Types

- `RpgmasdStatus`: the status code returned by fallible functions.
- `RpgmasdDecrypter`: opaque decrypter.

### Functions

```c
/* Storage */
size_t rpgmasd_decrypter_size(void);   // RPGMASD_DECRYPTER_SIZE, for run-time sizing
size_t rpgmasd_decrypter_align(void);  // RPGMASD_DECRYPTER_ALIGN, for run-time sizing
RpgmasdStatus rpgmasd_decrypter_init(RpgmasdDecrypter *out);

/* Header and default key */
RpgmasdStatus rpgmasd_header(uint8_t *out);      // writes RPGMASD_HEADER_LENGTH bytes
const char *rpgmasd_default_key(void);           // static string, do not free

/* Keys */
RpgmasdStatus rpgmasd_decrypter_set_key_from_str(RpgmasdDecrypter *decrypter, const char *key);
RpgmasdStatus rpgmasd_decrypter_set_key_from_content(RpgmasdDecrypter *decrypter, const uint8_t *data,
                                                     size_t data_len, uint32_t file_type,
                                                     char *out_key, size_t out_key_len);
RpgmasdStatus rpgmasd_decrypter_key(const RpgmasdDecrypter *decrypter, char *out_key, size_t out_key_len);

/* Keyed decrypter */
RpgmasdStatus rpgmasd_decrypter_decrypt_in_place(const RpgmasdDecrypter *decrypter, uint8_t *data, size_t data_len);
RpgmasdStatus rpgmasd_decrypter_encrypt_in_place(const RpgmasdDecrypter *decrypter, uint8_t *data, size_t data_len);
RpgmasdStatus rpgmasd_decrypter_encrypt_into(const RpgmasdDecrypter *decrypter, const uint8_t *data,
                                             size_t data_len, uint8_t *out, size_t out_cap, size_t *out_len);

/* No decrypter needed */
RpgmasdStatus rpgmasd_decrypt_asset_in_place(uint8_t *data, size_t data_len, uint32_t file_type);
RpgmasdStatus rpgmasd_encrypt_asset_in_place(uint8_t *data, size_t data_len, const char *key);
```

Notes:

- `set_key_from_str` takes a NUL-terminated string of 32 hex characters, any case. It keeps the previous key on failure.
- `set_key_from_content` derives the key from `data` and writes it as lowercase hex into `out_key`. It does not validate the content, and keeps the previous key on failure.
- `key` reads the current key back. It returns `RPGMASD_STATUS_KEY_NOT_SET` if none is set. `out_key_len` must be at least `RPGMASD_KEY_BUFFER_LENGTH`.
- An M4A-derived key includes guessed bytes; see the [root README](../README.md).
- `decrypt_in_place` leaves decrypted data valid from byte `RPGMASD_HEADER_LENGTH`. On failure, `data` is unchanged.
- `encrypt_in_place` and `encrypt_asset_in_place` encrypt without checking the data, and leave it unchanged on failure.

## Status codes

Every fallible function returns one of these. The names are the C identifiers, with the `RPGMASD_STATUS_` prefix.

| Status                              | Value | Meaning                                                   |
| ----------------------------------- | ----- | --------------------------------------------------------- |
| `RPGMASD_STATUS_OK`                 | `0`   | Success                                                   |
| `RPGMASD_STATUS_KEY_NOT_SET`        | `1`   | The decrypter has no key                                  |
| `RPGMASD_STATUS_INVALID_KEY_LENGTH` | `2`   | The key string isn't 32 characters                        |
| `RPGMASD_STATUS_INVALID_HEADER`     | `3`   | The data lacks the RPG Maker header                       |
| `RPGMASD_STATUS_UNEXPECTED_EOF`     | `4`   | The data ends before the bytes that are needed            |
| `RPGMASD_STATUS_NULL_ARGUMENT`      | `5`   | A required pointer is null                                |
| `RPGMASD_STATUS_INVALID_UTF8`       | `6`   | The key string isn't valid UTF-8                          |
| `RPGMASD_STATUS_INVALID_KEY`        | `7`   | The key string has non-hexadecimal characters             |
| `RPGMASD_STATUS_INVALID_FILE_TYPE`  | `8`   | `file_type` isn't one of the `RPGMASD_FILE_TYPE_*` values |
| `RPGMASD_STATUS_INVALID_CONTENT`    | `9`   | No key can be derived: the data isn't a file of that type |
| `RPGMASD_STATUS_BUFFER_TOO_SMALL`   | `10`  | An output buffer is too small, or `data_len` is too large |
| `RPGMASD_STATUS_UNKNOWN`            | `11`  | An error this version of the bindings doesn't know about  |

## `no_std`

The library never allocates, so `no_std` needs no allocator, only a panic handler, which the crate provides. On a host target that's enough:

```bash
cargo build --release --no-default-features -p rpgmasd-capi
```

A target without a prebuilt `core` (bare metal, for example) needs `core` built from source, which takes nightly with `rust-src`:

```bash
cargo +nightly build --release --no-default-features -p rpgmasd-capi -Zbuild-std=core --target <your-target-triple>
```

## License

Licensed under [WTFPL](https://www.wtfpl.net/).
