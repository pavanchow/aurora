use super::*;

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut output = String::new();
    for b in bytes {
        write!(output, "{b:02x}").unwrap();
    }
    output
}

#[test]
fn sha3_and_shake_abc() {
    let mut short = [0; 32];
    let mut long = [0; 64];
    keccak::sha3_256(b"abc", &mut short);
    assert_eq!(
        hex(&short),
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );
    keccak::sha3_512(&[b"a", b"bc"], &mut long);
    assert_eq!(
        hex(&long),
        concat!(
            "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e",
            "10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
        )
    );
    keccak::shake128(&[b"abc"], &mut short);
    assert_eq!(
        hex(&short),
        "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"
    );
    keccak::shake256(&[b"abc"], &mut short);
    assert_eq!(
        hex(&short),
        "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739"
    );
}

#[test]
fn sponge_rate_boundaries() {
    let input: [u8; 168] = core::array::from_fn(|i| i as u8);
    let mut short = [0; 32];
    let mut long = [0; 200];
    keccak::sha3_256(&input[..136], &mut short);
    assert_eq!(
        hex(&short),
        "cf3ccff92480a29160c2d38317c430e14749bfee1788106957dfe73f8c4930e5"
    );
    keccak::shake128(&[&input], &mut long);
    assert_eq!(
        hex(&long[168..]),
        "f4a0d48742c073be05223df144965cb2ad9fb025f0f1f7f568500936ccceb431"
    );
    keccak::shake256(&[&input[..135]], &mut long);
    assert_eq!(
        hex(&long[136..168]),
        "6e77d6d9a7c142817cbf4cedfa17f386dc0206f4509ab4306763512d155dcbfa"
    );
}

const KEYGEN: &[u8; 3648] = include_bytes!("../../../logic/testdata/mlkem/keygen-26.bin");
const ENCAP: &[u8; 2336] = include_bytes!("../../../logic/testdata/mlkem/encap-26.bin");

#[test]
fn acvp_keygen_26() {
    let mut ek = [0; 1184];
    let mut dk = [0; 2400];
    assert!(keygen(KEYGEN[..64].try_into().unwrap(), &mut ek, &mut dk));
    assert_eq!(ek, KEYGEN[64..1248]);
    assert_eq!(dk, KEYGEN[1248..]);
}

#[test]
fn acvp_encapsulate_26() {
    let mut ct = [0; 1088];
    let mut ss = [0; 32];
    let ek = ENCAP[32..1216].try_into().unwrap();
    let m = ENCAP[..32].try_into().unwrap();
    assert!(encapsulate(ek, m, &mut ct, &mut ss));
    assert_eq!(ct, ENCAP[1216..2304]);
    assert_eq!(ss, ENCAP[2304..]);
}

#[test]
fn acvp_decapsulate_86_and_implicit_rejection_87() {
    for vector in [
        include_bytes!("../../../logic/testdata/mlkem/decap-86.bin"),
        include_bytes!("../../../logic/testdata/mlkem/decap-87.bin"),
    ] {
        let dk = vector[..2400].try_into().unwrap();
        let ct = vector[2400..3488].try_into().unwrap();
        let mut ss = [0; 32];
        assert!(decapsulate(dk, ct, &mut ss));
        assert_eq!(ss, vector[3488..]);
    }
}

#[test]
fn acvp_key_checks_126_and_136_clear_stale_outputs() {
    let bad_dk = include_bytes!("../../../logic/testdata/mlkem/dk-check-126.bin");
    let bad_ek = include_bytes!("../../../logic/testdata/mlkem/ek-check-136.bin");
    let mut ss = [0xaa; 32];
    let mut ct = [0xaa; 1088];
    assert_eq!(bad_dk[2400], 0);
    assert!(!decapsulate(
        bad_dk[..2400].try_into().unwrap(),
        &ct,
        &mut ss
    ));
    assert_eq!(ss, [0; 32]);
    ss.fill(0xaa);
    assert_eq!(bad_ek[1184], 0);
    assert!(!encapsulate(
        bad_ek[..1184].try_into().unwrap(),
        &[0; 32],
        &mut ct,
        &mut ss
    ));
    assert_eq!(ss, [0; 32]);
    assert_eq!(ct, [0; 1088]);
}

#[test]
fn openssl_seeded_encapsulation() {
    let mut ek = [0; 1184];
    let mut dk = [0; 2400];
    let mut ct = [0; 1088];
    let mut ss = [0; 32];
    let mut received = [0; 32];
    assert!(keygen(KEYGEN[..64].try_into().unwrap(), &mut ek, &mut dk));
    assert!(encapsulate(
        &ek,
        ENCAP[..32].try_into().unwrap(),
        &mut ct,
        &mut ss
    ));
    assert_eq!(
        hex(&crate::sha2::sha256(&ct)),
        "79375a7710409aec15dcdb6c4c4c0669f868fa93fb69c7d39498b729225b9937"
    );
    assert_eq!(
        hex(&ss),
        "b24631e2cfb0c2439a618864d3ad4076a7612858e562292d59b27d7eb99da3b0"
    );
    assert!(decapsulate(&dk, &ct, &mut received));
    assert_eq!(received, ss);
}

#[test]
fn seed_halves_separate_key_generation_and_rejection() {
    let mut seed: [u8; 64] = KEYGEN[..64].try_into().unwrap();
    let mut ek = [0; 1184];
    let mut dk = [0; 2400];
    seed[63] ^= 1;
    assert!(keygen(&seed, &mut ek, &mut dk));
    assert_eq!(ek, KEYGEN[64..1248]);
    assert_eq!(dk[..2368], KEYGEN[1248..3616]);
    assert_eq!(dk[2368..], seed[32..]);
    seed[0] ^= 1;
    assert!(keygen(&seed, &mut ek, &mut dk));
    assert_ne!(ek, KEYGEN[64..1248]);
    assert_ne!(dk[..1152], KEYGEN[1248..2400]);
    assert_eq!(dk[2368..], seed[32..]);
}

#[test]
fn malformed_coefficients_in_both_vectors_fail_before_decapsulation() {
    let mut dk: [u8; 2400] = KEYGEN[1248..].try_into().unwrap();
    let mut ss = [0xa5; 32];
    dk[0] = 1;
    dk[1] = (dk[1] & 0xf0) | 0x0d;
    assert!(!decapsulate(&dk, &[0; 1088], &mut ss));
    assert_eq!(ss, [0; 32]);

    dk.copy_from_slice(&KEYGEN[1248..]);
    dk[2302] = (dk[2302] & 0x0f) | 0x10;
    dk[2303] = 0xd0;
    let mut hash = [0; 32];
    keccak::sha3_256(&dk[1152..2336], &mut hash);
    dk[2336..2368].copy_from_slice(&hash);
    ss.fill(0xa5);
    assert!(!decapsulate(&dk, &[0; 1088], &mut ss));
    assert_eq!(ss, [0; 32]);
}

#[test]
fn implicit_rejection_covers_both_ciphertext_components() {
    let ek = KEYGEN[64..1248].try_into().unwrap();
    let dk = KEYGEN[1248..].try_into().unwrap();
    let m = ENCAP[..32].try_into().unwrap();
    let mut ct = [0; 1088];
    let mut ss = [0; 32];
    assert!(encapsulate(ek, m, &mut ct, &mut ss));
    for (pos, expected) in [
        (
            0,
            "836fc849411dc0c53bf595bc2a8569f08d8145baf11c33ed99b066de017876ae",
        ),
        (
            959,
            "07d0f61e639ce64632f7d69a1b1a2b26c5f504635d9ccffa24190140325e5f1b",
        ),
        (
            960,
            "9f5b430cd122c179ff0493f58352b1d82b5c785a8b50ddef7cd32f57f059aa45",
        ),
        (
            1087,
            "609dc5c40a98f93a1f13d7fa0ded758a3d7d847d379d12e5b6024d297cf59583",
        ),
    ] {
        ct[pos] ^= 0x80;
        assert!(decapsulate(dk, &ct, &mut ss));
        assert_eq!(hex(&ss), expected);
        ct[pos] ^= 0x80;
    }
}
