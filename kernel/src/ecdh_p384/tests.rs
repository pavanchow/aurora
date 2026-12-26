use super::*;

const GENERATOR: &str = "04\
    aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7\
    3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f";
const TWO_G: &str = "04\
    08d999057ba3d2d969260045c55b97f089025959a6f434d651d207d19fb96e9e4fe0e86ebe0e64f85b96a9c75295df61\
    8e80f1fa5b1b3cedb7bfe8dffd6dba74b275d875bc6cc43e904e505f256ab4255ffd43e94d39e22d61501e700a940e80";
const N: &str = "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973";
const PRIME: &str = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff";

fn hex<const LEN: usize>(s: &str) -> [u8; LEN] {
    assert_eq!(s.len(), 2 * LEN);
    core::array::from_fn(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).unwrap())
}

fn agreement(scalar: &[u8; 48], peer: &[u8; 97], expected: &[u8]) {
    let mut out = [0xa5; 48];
    assert!(shared_secret(scalar, peer, &mut out));
    assert_eq!(out, expected);
}

fn rejection(scalar: &[u8; 48], peer: &[u8]) {
    let mut out = [0xa5; 48];
    assert!(!shared_secret(scalar, peer, &mut out));
    assert_eq!(out, [0; 48]);
}

#[test]
fn rfc5903_section_8_2_both_directions() {
    let i = hex("099f3c7034d4a2c699884d73a375a67f7624ef7c6b3c0f160647b67414dce655e35b538041e649ee3faef896783ab194");
    let r = hex("41cb0779b4bdb85d47846725fbec3c9430fab46cc8dc5060855cc9bda0aa2942e0308312916b8ed2960e4bd55a7448fc");
    let qi = hex("04\
        667842d7d180ac2cde6f74f37551f55755c7645c20ef73e31634fe72b4c55ee6de3ac808acb4bdb4c88732aee95f41aa\
        9482ed1fc0eeb9cafc4984625ccfc23f65032149e0e144ada024181535a0f38eeb9fcff3c2c947dae69b4c634573a81c");
    let qr = hex("04\
        e558dbef53eecde3d3fccfc1aea08a89a987475d12fd950d83cfa41732bc509d0d1ac43a0336def96fda41d0774a3571\
        dcfbec7aacf3196472169e838430367f66eebe3c6e70c416dd5f0c68759dd1fff83fa40142209dff5eaad96db9e6386c");
    let z = hex::<48>("11187331c279962d93d604243fd592cb9d0a926f422e47187521287e7156c5c4d603135569b9e9d09cf5d4a270f59746");
    assert_eq!(public_key(&i), Some(qi));
    assert_eq!(public_key(&r), Some(qr));
    agreement(&i, &qr, &z);
    agreement(&r, &qi, &z);
}

#[test]
fn openssl_high_bit_scalar_and_leading_zero_secret() {
    let mut k = [0; 48];
    k[0] = 0x80;
    k[46..].copy_from_slice(&[4, 6]);
    let q = hex("04\
        7ab60bc35ac10de5198f7aa2c6fe7a50f1026cadc8fb7ad08c17f16ba7d1affbbed0d844a3a74cee6f3f657555b652a4\
        a8000b65616e54ad5c636f66e879f6cf34695d07de1788dd248b468b2c4ee97b4efe39e9ec698c5fcda6bb6dec1b2578");
    let z = hex::<48>("00c70db14983ea4fbf90b4d8ebfcfa2c87fe4162ca0a54125025eab1c328d8e295b1a2b9506c13f1eb9bfc7e84041b5d");
    assert_eq!(public_key(&k), Some(q));
    agreement(&k, &hex(TWO_G), &z);
    let mut two = [0; 48];
    two[47] = 2;
    agreement(&two, &q, &z);
}

#[test]
fn scalar_endpoints_are_inclusive() {
    let mut one = [0; 48];
    one[47] = 1;
    let mut last = hex(N);
    last[47] -= 1;
    let g = hex(GENERATOR);
    let mut neg = g;
    neg[49..].copy_from_slice(&hex::<48>("c9e821b569d9d390a26167406d6d23d6070be242d765eb831625ceec4a0f473ef59f4e30e2817e6285bce2846f15f1a0"));
    assert_eq!(public_key(&one), Some(g));
    assert_eq!(public_key(&last), Some(neg));
    agreement(&one, &neg, &g[1..49]);
    agreement(&last, &g, &g[1..49]);
}

#[test]
fn invalid_scalars_are_rejected_without_reduction() {
    let g = hex::<97>(GENERATOR);
    let mut over = hex(N);
    over[47] += 1;
    for scalar in [[0; 48], hex(N), over, [0xff; 48]] {
        assert_eq!(public_key(&scalar), None);
        rejection(&scalar, &g);
    }
}

#[test]
fn openssl_zero_x_is_finite_but_its_noncanonical_alias_fails() {
    let mut one = [0; 48];
    one[47] = 1;
    let mut peer = [0; 97];
    peer[0] = 4;
    peer[49..].copy_from_slice(&hex::<48>("3cf99ef04f51a5ea630ba3f9f960dd593a14c9be39fd2bd215d3b4b08aaaf86bbf927f2c46e52ab06fb742b8850e521e"));
    agreement(&one, &peer, &[0; 48]);
    peer[1..49].copy_from_slice(&hex::<48>(PRIME));
    rejection(&one, &peer);
}

#[test]
fn malformed_encodings_and_off_curve_points_clear_output() {
    let g = hex::<97>(GENERATOR);
    let k = [0x42; 48];
    let mut padded = [0; 98];
    padded[..97].copy_from_slice(&g);
    for len in (0..97).chain([98]) {
        rejection(&k, &padded[..len]);
    }
    rejection(&k, &[0]);
    for tag in [0, 1, 2, 3, 5, 6, 7, 0xff] {
        let mut bad = g;
        bad[0] = tag;
        rejection(&k, &bad);
    }
    for coord in [1..49, 49..97] {
        let mut bad = g;
        bad[coord.clone()].copy_from_slice(&hex::<48>(PRIME));
        rejection(&k, &bad);
        bad[coord].fill(0xff);
        rejection(&k, &bad);
    }
    let mut bad = g;
    bad[96] ^= 1;
    rejection(&k, &bad);
    bad[1..].fill(0);
    rejection(&k, &bad);
}

#[test]
fn complete_addition_includes_identity_doubles_and_inverses() {
    let p = Point::decode(&hex::<97>(GENERATOR)).unwrap();
    let mut neg = hex::<97>(GENERATOR);
    neg[49..].copy_from_slice(&hex::<48>("c9e821b569d9d390a26167406d6d23d6070be242d765eb831625ceec4a0f473ef59f4e30e2817e6285bce2846f15f1a0"));
    let inverse = Point::decode(&neg).unwrap();
    for identity in [p.add(&inverse), Point::IDENTITY.add(&Point::IDENTITY)] {
        assert_eq!(identity.z.nonzero(), 0);
        assert_eq!(identity.x.nonzero(), 0);
        assert_eq!(identity.y.nonzero(), u64::MAX);
    }
    for (q, expected) in [
        (p.add(&Point::IDENTITY), GENERATOR),
        (Point::IDENTITY.add(&p), GENERATOR),
        (p.add(&p), TWO_G),
    ] {
        let expected = Point::decode(&hex::<97>(expected)).unwrap();
        assert_eq!(q.z.nonzero(), u64::MAX);
        assert_eq!(q.x.0, expected.x.mul(&q.z).0);
        assert_eq!(q.y.0, expected.y.mul(&q.z).0);
    }
}

#[test]
fn field_carries_borrows_and_canonical_decoding() {
    let mut p = hex::<48>(PRIME);
    assert!(F::coordinate(&p).is_none());
    assert!(F::coordinate(&[0xff; 48]).is_none());
    p[47] -= 1;
    let last = F::coordinate(&p).unwrap();
    let zero = F::coordinate(&[0; 48]).unwrap();
    assert_eq!(last.add(&ONE).0, zero.0);
    let mut before_last = p;
    before_last[47] -= 1;
    assert_eq!(last.add(&last).0, F::coordinate(&before_last).unwrap().0);
    assert_eq!(zero.sub(&ONE).0, last.0);
    assert_eq!(last.mul(&last).0, ONE.0);
    assert_eq!(last.inverse().0, last.0);
    assert_eq!(zero.inverse().0, zero.0);
    let mut encoded = [0; 48];
    last.write_be(&mut encoded, u64::MAX);
    assert_eq!(encoded, p);
}
