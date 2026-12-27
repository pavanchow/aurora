//! Host-only adapter for verify.py. All inputs are public test cases.

#[path = "../../../kernel/src/mlkem.rs"]
mod mlkem;
#[path = "../../../kernel/src/zeroize.rs"]
mod zeroize;

use std::io::{self, Read, Write};

fn main() {
    let mut data = Vec::new();
    io::stdin().read_to_end(&mut data).unwrap();
    let mut ss = [0xa5; 32];
    let mut ct = [0xa5; 1088];
    let mut ek = [0xa5; 1184];
    let mut dk = [0xa5; 2400];
    let (ok, output) = match data.len() {
        64 => {
            let ok = mlkem::keygen(data.as_slice().try_into().unwrap(), &mut ek, &mut dk);
            (ok, [&ek[..], &dk[..]].concat())
        }
        1216 => {
            let ek = data[..1184].try_into().unwrap();
            let m = data[1184..].try_into().unwrap();
            let ok = mlkem::encapsulate(ek, m, &mut ct, &mut ss);
            (ok, [&ct[..], &ss[..]].concat())
        }
        3488 => {
            let dk = data[..2400].try_into().unwrap();
            let ct = data[2400..].try_into().unwrap();
            (mlkem::decapsulate(dk, ct, &mut ss), ss.to_vec())
        }
        _ => panic!("invalid test input length"),
    };
    if !ok {
        assert!(output.iter().all(|&x| x == 0));
    }
    io::stdout().write_all(&[u8::from(ok)]).unwrap();
    io::stdout().write_all(&output).unwrap();
}
