#![no_main]
use libfuzzer_sys::fuzz_target;
use rpgm_asset_decrypter_lib::{Decrypter, FileType, HEADER_LENGTH, decrypt, decrypt_in_place};

fuzz_target!(|input: &[u8]| {
    // First byte picks the file type, the rest is the file.
    let Some((&selector, file)) = input.split_first() else {
        return;
    };
    let file_type = [FileType::Png, FileType::Ogg, FileType::M4a][selector as usize % 3];

    let first = decrypt(file, file_type);

    let mut in_place = file.to_vec();
    let in_place_result = decrypt_in_place(&mut in_place, file_type).map(<[u8]>::to_vec);

    // A failed decryption must leave the buffer alone.
    if in_place_result.is_err() {
        assert!(in_place == file, "failed decrypt_in_place modified the buffer");
    }

    // The same file encrypted with another key must decrypt to the same plaintext.
    if let Ok(plain) = &first {
        let mut other = file.to_vec();
        for byte in &mut other[HEADER_LENGTH..HEADER_LENGTH * 2] {
            *byte ^= 0x5a;
        }
        assert!(
            decrypt(&other, file_type).as_ref() == Ok(plain),
            "deriving another key changed the result"
        );
    }

    assert!(first == in_place_result, "decrypt and decrypt_in_place disagree");
    let Ok(first) = first else {
        return;
    };

    // A decrypter keyed from the file must agree with the one-shot call.
    let mut decrypter = Decrypter::new();
    decrypter.set_key_from_content(file, file_type).unwrap();
    assert!(
        decrypter.decrypt(file).as_ref() == Ok(&first),
        "Decrypter::decrypt disagrees"
    );

    // Encrypting with the key just derived must give the original file back.
    assert!(
        decrypter.encrypt(&first).unwrap() == file,
        "encrypt(decrypt(file)) != file"
    );
});
