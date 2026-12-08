//! Holds the multi-recipient KEM to the ciphertexts ibe 0.3.0 made.
//!
//! PostGuard's `pg-core` wraps the container key once per recipient with `mkem` over CGWKV, and
//! has done so on ibe 0.3.0 since 2023. Every container written since then carries these
//! ciphertexts, and PostGuard promises they stay readable (`COMPATIBILITY.md` in
//! `privacybydesign/postguard`). So how `mkem` keys its AES-128-GCM wrap is wire format: change
//! it and the tests in this crate still pass, because encapsulation and decapsulation change
//! together, while every existing container stops opening.
//!
//! That happened once on `main`, between 0.3.0 and 0.4.0, and nothing here noticed. The vector
//! below was written by ibe 0.3.0 from crates.io: a user secret key, the ciphertext for that
//! recipient out of a two-recipient encapsulation, and the shared secret it wraps.

#![cfg(all(feature = "cgwkv", feature = "mkem"))]

use ibe::kem::cgw_kv::CGWKV;
use ibe::kem::mkem::{Ciphertext, MultiRecipient};
use ibe::kem::IBKEM;
use ibe::Compress;

/// Bob's user secret key, as `UserSecretKey::to_bytes` wrote it in 0.3.0.
const USK_BOB: &[&str] = &[
    "95107177d5f5f8986565aef26b23b75db53d3ffc41b7822a3d80742f4a913e94",
    "2ee1a3671277ed7fd1436ea1295757dd15692fe797ee081ffa287c996cf9b41c",
    "5f067ed7e2cc10257266e8444a209219b75915c718494bccdcd6360586c5236e",
    "919cafdddea6a334dacad50e6bc59dfe7392653c4ec01876e6d110852014a4c0",
    "9d74566f2034fe61a3404fb4a46154df047053b13bbb8b79eade2b46831e5b94",
    "1fdde3469aa13e921c70114e644724d5d7789526c45726f83e1931850471916f",
    "a8a19f0b6908298592b932cd2cbe6923977dc2836a806a4c8a6e8253990dac8a",
    "8322d0bd5a13979cfcc80a17ec091ab011ca98dbb65ae8e32e5c63658287f181",
    "dca893653f32ec712ac189235b77d24e324d77dd3a1b31a1049054bfce82f4f3",
    "972975b83518b129e72e652676aae17ffaa6bb220fb515bad62f93891d722cc1",
    "7ed65872e29d10fe1f9e313388c296b41730309b6678a292b7bb9e7a08ab7bcf",
    "03c8818d8637280915406990c3d89488da9ca7d0c29b0a5af55fbdeb33e310fa",
    "878f1212774943a76399d60203e0bd4e25575c5fa588c16a1df039ea1aa93138",
    "c97bcde11bf7a8e1947beb09e8598c33050f52ad5c8df03e85310bd0e5b9f324",
    "9cf70c5e60b6c47060910617760756c2ae8cf8ad7d3d0d520fbefd3a619a55f6",
    "b34517d62c44360ba7e40e83aaab2ba66bfafdebfcd9f79fff878a6f77f72035",
    "622e711fc124360d3696da55f2fdb85313ce208d4d7f6a6d518a4b036b86aa4c",
    "3610eff4ca8a86763c4bf45d756088e1419a50f22848046506a6b236394869dc",
];

/// Bob's ciphertext, as `mkem::Ciphertext::<CGWKV>::to_bytes` wrote it in 0.3.0.
const CT_BOB: &[&str] = &[
    "8011b6356439a63e633266c8e9265d1ad9f930a3103604f0282304911b206b9e",
    "98f1dc20b5e18ca50079a0f4136f1937b93a0ee32f1856881d99a5da2085de1f",
    "5c30ebb8a106f5e2002f68442b83996853ce16fbffca8aa41ddd03ccedb413ba",
    "815b4de0ffc5b28454753e7ca890e3e0abb1f08cef80f8e6fe0866a8c124d462",
    "276d6c7882d0ff49eb896a8bfbeaf489b3fb48f6adc10c5dbce281f8327acc96",
    "dac37dea10aea6226caa053d2d70ad4909bc905b41112f40841c7478b795f54c",
    "2c1f393d27903f8fbdf3a3c6fe3d4aaaefff7e2b6ae4ed4d91d4ab2e0d4089a1",
    "ccb1123e04ce2f4825aa2d692794c28be42739f02b1329744a4fc82560ace4ad",
    "4e1fe8d47364fbbe16aef12ee96d2e35ef138f9663c6e3ad6ab5955a",
];

/// The shared secret 0.3.0 encapsulated.
const SHARED_SECRET: &str = "addbbb5fdfa02684123d8b75deac2fd727771fa6e415fe6fbfed7d20e6abd1bd";

fn unhex<const N: usize>(parts: &[&str]) -> [u8; N] {
    let hex: String = parts.concat();
    assert_eq!(
        hex.len(),
        2 * N,
        "the vector is {} bytes, expected {N}",
        hex.len() / 2
    );

    let mut out = [0u8; N];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("a hex digit");
    }
    out
}

#[test]
fn a_ciphertext_made_by_0_3_0_still_opens() {
    let usk = <CGWKV as IBKEM>::Usk::from_bytes(&unhex::<{ CGWKV::USK_BYTES }>(USK_BOB))
        .expect("0.3.0's user secret key no longer parses");
    let ct =
        Ciphertext::<CGWKV>::from_bytes(&unhex::<{ Ciphertext::<CGWKV>::OUTPUT_SIZE }>(CT_BOB))
            .expect("0.3.0's multi-recipient ciphertext no longer parses");

    let shared = CGWKV::multi_decaps(None, &usk, &ct).expect(
        "a multi-recipient ciphertext made by ibe 0.3.0 no longer opens. The key that wraps the \
         shared secret, or the ciphertext layout, changed. That breaks every PostGuard container \
         already written: a new derivation has to be a new scheme next to this one",
    );

    assert_eq!(shared.0, unhex::<32>(&[SHARED_SECRET]));
}

/// The other direction of the same promise: what this version encapsulates is keyed the way
/// 0.3.0 keys it, so a 0.3.0 reader opens it. The wrap is opened here by hand, with the key
/// 0.3.0 would use, and not through `multi_decaps`, which would follow whatever derivation
/// `multi_encaps` has.
#[test]
fn what_this_version_encapsulates_is_keyed_as_0_3_0_keys_it() {
    use aes_gcm::aead::{AeadInPlace, KeyInit};
    use aes_gcm::Aes128Gcm;
    use ibe::Derive;

    let mut rng = rand::thread_rng();
    let (pk, sk) = CGWKV::setup(&mut rng);
    let ids = [
        <CGWKV as IBKEM>::Id::derive_str("alice@example.com"),
        <CGWKV as IBKEM>::Id::derive_str("bob@example.com"),
    ];
    let usk_bob = CGWKV::extract_usk(Some(&pk), &sk, &ids[1], &mut rng);

    let (cts, shared) = CGWKV::multi_encaps(&pk, &ids, &mut rng);
    let cts: Vec<Ciphertext<CGWKV>> = cts.collect();
    let ct_bytes = cts[1].to_bytes();

    // Layout, as `to_bytes` writes it: KEM ciphertext, wrapped secret, tag, nonce.
    let (kem_ct, rest) = ct_bytes.split_at(CGWKV::CT_BYTES);
    let (wrapped, rest) = rest.split_at(32);
    let (tag, nonce) = rest.split_at(16);

    let kem_ct = <CGWKV as IBKEM>::Ct::from_bytes(kem_ct.try_into().unwrap()).unwrap();
    let kek = CGWKV::decaps(None, &usk_bob, &kem_ct).unwrap();

    let mut secret = [0u8; 32];
    secret.copy_from_slice(wrapped);
    Aes128Gcm::new_from_slice(&kek.0[..16])
        .unwrap()
        .decrypt_in_place_detached(nonce.into(), b"", &mut secret, tag.into())
        .expect(
            "multi_encaps no longer wraps the shared secret under the first 16 bytes of the KEM \
             secret, so a reader on ibe 0.3.0 cannot open what this version makes",
        );

    assert_eq!(secret, shared.0);
}
