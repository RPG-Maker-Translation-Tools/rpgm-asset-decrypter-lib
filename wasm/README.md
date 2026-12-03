# rpgmasd-wasm

WebAssembly bindings for [`rpgm-asset-decrypter-lib`](../README.md).

## Installation

> **I won't be continuing to publish this package on NPM.** NPM has made their 2FA completely unbearable, and I don't want to participate in this logging-in shitshow anymore.

Each [release](https://github.com/RPG-Maker-Translation-Tools/rpgm-asset-decrypter-lib/releases/latest) attaches the package as `rpgmasd-wasm.tar.gz`: the `--target web` build, with the JavaScript glue, types and `.wasm`. Extract it, and point the `rpgmasd-wasm` import at the extracted directory.

To build it yourself, from the `wasm/` directory:

```bash
wasm-pack build --release --target web   # output in pkg/
```

## Usage

Call `init` once, before any other call. It accepts the `.wasm` bytes:

```ts
import { readFile } from "node:fs/promises";
import init, { decryptAsset, FileType } from "rpgmasd-wasm";

await init({
  module_or_path: await readFile(
    new URL("./rpgmasd_wasm_bg.wasm", import.meta.resolve("rpgmasd-wasm")),
  ),
});

const fileContent = new Uint8Array(await readFile("./image.rpgmvp"));

// The key is taken from the file.
const decrypted = decryptAsset(fileContent, FileType.Png);
```

## Examples

The examples below reuse the `init` call from [Usage](#usage).

### Decrypt with a known key

```ts
import { Decrypter, defaultKey, FileType } from "rpgmasd-wasm";

const decrypter = new Decrypter();
decrypter.setKeyFromStr(defaultKey()); // or the `encryptionKey` from System.json

const decrypted = decrypter.decrypt(fileContent);
decrypter.free();
```

`decrypt` doesn't check the key against the file, so a wrong key gives garbage. `Decrypter` also works with `using` where explicit resource management is supported, so `free()` runs automatically.

### Derive the key once, decrypt many files

`setKeyFromContent` returns the key it derived, and needs only a prefix of the file (see the [root README](../README.md)).

```ts
const decrypter = new Decrypter();
const key = decrypter.setKeyFromContent(pngPrefix, FileType.Png);

const ogg = decrypter.decrypt(oggContent);
```

### Check the file type and content

`fileTypeFromExtension` accepts any case, with or without a leading dot. `validateContent` checks the plaintext fields of the whole file, and throws if it can't belong to that type. `decryptAsset` doesn't validate, so call `validateContent` first when the file type isn't certain.

```ts
import {
  decryptAsset,
  fileTypeFromExtension,
  validateContent,
} from "rpgmasd-wasm";

const fileType = fileTypeFromExtension("rpgmvo"); // FileType.Ogg
validateContent(fileContent, fileType);
const decrypted = decryptAsset(fileContent, fileType);
```

### Encrypt

`encrypt` and `encryptAsset` return the complete file, header included. Use the exact project key.

```ts
import { writeFile } from "node:fs/promises";

const decrypter = new Decrypter();
decrypter.setKeyFromStr(projectKey); // the `encryptionKey` from System.json

await writeFile("./image.rpgmvp", decrypter.encrypt(pngContent));

// Or in one call:
const encrypted = encryptAsset(pngContent, projectKey);
```

## API

```ts
enum FileType {
  Png = 0,
  Ogg = 1,
  M4a = 2,
}

class Decrypter {
  constructor(); // no key set
  key(): string | undefined; // lowercase hex, or undefined
  setKeyFromStr(key: string): void; // 32 hex characters, any case
  setKeyFromContent(fileContent: Uint8Array, fileType: FileType): string; // derives and returns the key
  decrypt(fileContent: Uint8Array): Uint8Array; // copy, with the set key
  encrypt(fileContent: Uint8Array): Uint8Array; // copy, with the RPG Maker header
  free(): void; // release early
}

function validateContent(fileContent: Uint8Array, fileType: FileType): void; // throws if the fields can't belong to fileType
function fileTypeFromExtension(extension: string): FileType; // "rpgmvp", ".png_", ...
function decryptAsset(fileContent: Uint8Array, fileType: FileType): Uint8Array; // key taken from the file
function encryptAsset(fileContent: Uint8Array, key: string): Uint8Array; // copy, with the header
function defaultKey(): string; // key for an empty project key

type RpgmasdErrorName =
  | "KeyNotSet"
  | "InvalidKeyLength"
  | "InvalidKey"
  | "InvalidHeader"
  | "UnexpectedEOF"
  | "InvalidContent"
  | "UnsupportedExtension"
  | "InvalidFileType"
  | "Unknown";
```

The default export, `init`, loads the WebAssembly module. Await it once before any other call.

Notes:

- `setKeyFromContent`, `decryptAsset` and `validateContent` take the file as a `Uint8Array`. `validateContent` copies the whole file into WebAssembly memory, because the M4A check uses its length. `setKeyFromContent` and `decryptAsset` copy only the prefix they read.
- `encrypt` and `encryptAsset` encrypt any bytes without checking them.
- `decrypt` and `encrypt` throw `KeyNotSet` without a key.
- An M4A-derived key includes guessed bytes; see the [root README](../README.md).

## Errors

Failing calls throw a JS `Error`. Its `name` is one of the `RpgmasdErrorName` values:

| `name`                 | Thrown when                                                               |
| ---------------------- | ------------------------------------------------------------------------- |
| `KeyNotSet`            | The decrypter has no key                                                  |
| `InvalidKeyLength`     | The key string isn't 32 characters                                        |
| `InvalidKey`           | The key string has non-hexadecimal characters                             |
| `InvalidHeader`        | The file lacks the RPG Maker header                                       |
| `UnexpectedEOF`        | The file ends before the bytes that are needed                            |
| `InvalidContent`       | The data isn't a file of the given type, or no key can be derived from it |
| `UnsupportedExtension` | `fileTypeFromExtension` got an unknown extension                          |
| `InvalidFileType`      | `fileType` isn't a `FileType` value                                       |
| `Unknown`              | A library error this package doesn't map yet                              |

```ts
try {
  decryptAsset(fileContent, FileType.Png);
} catch (error) {
  if (error instanceof Error && error.name === "InvalidHeader") {
    // not an RPG Maker encrypted file
  }
}
```

## License

Licensed under [WTFPL](https://www.wtfpl.net/).
