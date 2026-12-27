//! Standalone host checks. No console or MMIO operations.
#![allow(dead_code)]
#[path = "../../kernel/src/hkdf.rs"]
mod hkdf;
mod memory;
#[path = "../../kernel/src/sha2.rs"]
mod sha2;
mod tpm;
#[path = "../../kernel/src/zeroize.rs"]
mod zeroize;

#[test]
fn hpke_output_does_not_depend_on_initial_contents() {
    for len in [12, 32, 42, 255 * 32] {
        let mut a = vec![0; len];
        let mut b = vec![0xff; len];
        for dst in [&mut a, &mut b] {
            assert!(hkdf::hkdf_expand(&[3; 32], b"test context", dst));
        }
        assert_eq!(a, b);
        assert_ne!(a, vec![0; len]);
    }
    let mut long = vec![0xff; 255 * 32 + 1];
    assert!(!hkdf::hkdf_expand(&[3; 32], b"test context", &mut long));
    assert_eq!(long, vec![0; long.len()]);
}
