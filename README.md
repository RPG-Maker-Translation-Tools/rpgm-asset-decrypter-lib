# rpgm-asset-decrypter-lib

**BLAZINGLY** 🔥 fast and tiny library for decrypting and encrypting RPG Maker MV/MZ `rpgmvp`/`png_`, `rpgmvo`/`ogg_` and `rpgmvm`/`m4a_` assets.

A Rust rewrite of Petschko's [RPG-Maker-MV-Decrypter](https://gitlab.com/Petschko/RPG-Maker-MV-Decrypter). Unlike it, this crate also extracts the key from `ogg_` and `m4a_` files and works in `no_std` environments.

And since it's implemented in Rust 🦀🦀🦀, it's also very tiny, clean, and performant.

Used in the [rpgm-asset-decrypter-rs](https://github.com/RPG-Maker-Translation-Tools/rpgm-asset-decrypter-rs) CLI.

Ports:

- [C API](./capi) - C bindings, installable via `cargo-c`.
- [WASM](./wasm) - WebAssembly bindings.

## Installation

```bash
cargo add rpgm-asset-decrypter-lib
```

## Usage

### Decrypting

`decrypt` takes the key from the file itself:

```rust no_run
use rpgm_asset_decrypter_lib::{decrypt, FileType};
use std::fs::{read, write};

fn main() {
    let buf = read("./image.rpgmvp").unwrap();

    // The key is extracted from the file; the asset type must be given explicitly.
    let decrypted = decrypt(&buf, FileType::Png).unwrap();

    write("./image.png", decrypted).unwrap();
}
```

To avoid copying, use `decrypt_in_place`, which returns a slice into `buf` starting at offset 16:

```rust no_run
use rpgm_asset_decrypter_lib::{decrypt_in_place, FileType};
use std::fs::{read, write};

fn main() {
    let mut buf = read("./image.rpgmvp").unwrap();
    let decrypted = decrypt_in_place(&mut buf, FileType::Png).unwrap();

    write("./image.png", decrypted).unwrap();
}
```

`FileType` can be parsed from an encrypted extension (case-insensitive, with or without a leading dot):

```rust no_run
use rpgm_asset_decrypter_lib::FileType;

fn main() {
    let filetype = FileType::try_from(".rpgmvp").unwrap();
}
```

### Using a known key

A `Decrypter` holds one key: the game's `System.json` key (`encryptionKey`), or one taken from file content with `set_key_from_content`. Its `decrypt` and `decrypt_in_place` use that key without checking it against the file, so a wrong key gives garbage.

`set_key_from_content` does not validate the content. To check that a file is of a given type, call `validate_content` on the whole file, before or after key recovery.

When streaming an asset, `set_key_from_content` only needs a prefix: 32 bytes for a PNG, the first two complete Ogg pages (typically a few KB) for an OGG, and for an M4A the box after `ftyp`, which starts within the first 288 bytes.

A key derived from an M4A includes guessed bytes, so bytes 8..16 of a decrypted M4A may differ from the original. For exact M4A files, use the `System.json` key or derive it from a PNG or Ogg asset of the same game.

The decrypting methods take `&self`, so one keyed decrypter can serve several threads:

```rust no_run
use rpgm_asset_decrypter_lib::{Decrypter, DEFAULT_KEY};
use std::fs::read;

fn main() {
    let mut decrypter = Decrypter::new();
    decrypter.set_key_from_str(DEFAULT_KEY).unwrap();

    std::thread::scope(|scope| {
        for path in ["./a.rpgmvp", "./b.rpgmvp"] {
            let decrypter = &decrypter;
            scope.spawn(move || {
                let decrypted = decrypter.decrypt(&read(path).unwrap()).unwrap();
                println!("{path}: {} bytes", decrypted.len());
            });
        }
    });
}
```

### Encrypting

For encryption, use the game's `System.json` key (`encryptionKey`) or derive it from an encrypted PNG or Ogg asset with `set_key_from_content`. An M4A-derived key includes guessed bytes and is intended only for best-effort M4A decryption. `DEFAULT_KEY` works for projects that left the key empty.

```rust no_run
use rpgm_asset_decrypter_lib::{Decrypter, DEFAULT_KEY};
use std::fs::{read, write};

fn main() {
    let mut decrypter = Decrypter::new();
    decrypter.set_key_from_str(DEFAULT_KEY).unwrap();

    let buf = read("./image.png").unwrap();
    let encrypted = decrypter.encrypt(&buf).unwrap();

    write("./image.rpgmvp", encrypted).unwrap();
}
```

`encrypt_in_place` produces only the raw payload, without the header. Prepend `RPGM_HEADER` to get a valid `.rpgmvp`:

```rust no_run
use rpgm_asset_decrypter_lib::{Decrypter, DEFAULT_KEY, RPGM_HEADER};
use std::fs::{read, File};
use std::io::Write;

fn main() {
    let mut decrypter = Decrypter::new();
    decrypter.set_key_from_str(DEFAULT_KEY).unwrap();

    let mut buf = read("./image.png").unwrap();
    decrypter.encrypt_in_place(&mut buf).unwrap();

    let mut out = File::create("./image.rpgmvp").unwrap();
    out.write_all(RPGM_HEADER).unwrap();
    out.write_all(&buf).unwrap();
}
```

### Streaming

With a known key, you can stream any asset type using `Decrypter::xor_header`, which XORs up to the first 16 payload bytes in place (encryption and decryption are the same operation). If you need to extract the key from the file itself first, pass a prefix to `set_key_from_content`:

```rust no_run
use rpgm_asset_decrypter_lib::{Decrypter, FileType, DEFAULT_KEY, HEADER_LENGTH, RPGM_HEADER};
use std::fs::File;
use std::io::{copy, Read, Write};

fn main() {
    let mut decrypter = Decrypter::new();
    decrypter.set_key_from_str(DEFAULT_KEY).unwrap();

    let mut input = File::open("./image.rpgmvp").unwrap();
    let mut rpgm_header = [0u8; HEADER_LENGTH];
    input.read_exact(&mut rpgm_header).unwrap();
    assert_eq!(&rpgm_header, RPGM_HEADER);

    let mut payload_header = [0u8; HEADER_LENGTH];
    let n = input.read(&mut payload_header).unwrap();
    decrypter.xor_header(&mut payload_header[..n]).unwrap();
    FileType::Png.check_plain(&payload_header[..n]).unwrap();

    let mut output = File::create("./image.png").unwrap();
    output.write_all(&payload_header[..n]).unwrap();
    copy(&mut input, &mut output).unwrap();
}
```

### Convenience wrappers

The free `encrypt` and `encrypt_in_place` do the same as the methods above with a temporary `Decrypter`, and take the key as a string, like `DEFAULT_KEY`.

## API

The full API reference is on [docs.rs](https://docs.rs/rpgm-asset-decrypter-lib). The [C API](./capi/README.md) and [WASM](./wasm/README.md) pages list their own functions.

## Features

- `default` - enables `std`. Disable default features for `no_std`.
- `alloc` - enables the `Vec`-returning `encrypt`/`decrypt` functions and methods (implied by `std`).
- `std` - implies `alloc`; adds the `TryFrom<&OsStr>` conversion for `FileType`.
- `serde` - serialization for `Error`.

## Support

[Me](https://github.com/savannstm), the maintainer of this project, is a poor college student from Eastern Europe.

If you could, please consider supporting us through:

- [Boosty](https://boosty.to/mcdeimos) (has lower fees)
- [Ko-fi](https://ko-fi.com/savannstm)

Even if you don't, we will still continue working on the project anyways.

## License

Licensed under [WTFPL](https://www.wtfpl.net/).
