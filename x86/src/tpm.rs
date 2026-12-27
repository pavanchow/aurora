//! TPM 2.0 profile for the locally provisioned emulator.

#[path = "tpm/tis.rs"]
mod tis;

const INDEX: [u8; 4] = 0x0150_0020_u32.to_be_bytes();
const SIGNER: [u8; 4] = 0x8101_0020_u32.to_be_bytes();
const OWNER: [u8; 4] = 0x4000_0001_u32.to_be_bytes();
const PASSWORD: [u8; 13] = [0, 0, 0, 9, 0x40, 0, 0, 9, 0, 0, 1, 0, 0];
const PCRS: [u8; 10] = [0, 0, 0, 1, 0, 11, 3, 0x95, 0, 0];
const RSASSA_SHA256: [u8; 4] = [0, 0x14, 0, 11];
const BARE: u16 = 0x8001;
const SESSION: u16 = 0x8002;

fn response(data: &[u8], tag: u16) -> Option<&[u8]> {
    let header = data.get(..10)?;
    if header[..2] != tag.to_be_bytes()
        || header[2..6] != (data.len() as u32).to_be_bytes()
        || header[6..] != [0; 4]
    {
        return None;
    }
    let body = &data[10..];
    match tag {
        BARE => Some(body),
        SESSION => {
            let len = u32::from_be_bytes(body.get(..4)?.try_into().ok()?) as usize;
            let (params, auth) = body[4..].split_at_checked(len)?;
            (auth == [0, 0, 1, 0, 0]).then_some(params)
        }
        _ => None,
    }
}

fn command<'a>(tag: u16, code: u32, parts: &[&[u8]], rx: &'a mut [u8]) -> Option<&'a [u8]> {
    let mut tx = [0; 96];
    let mut len = 10;
    for part in parts {
        tx.get_mut(len..len + part.len())?.copy_from_slice(part);
        len += part.len();
    }
    tx[..2].copy_from_slice(&tag.to_be_bytes());
    tx[2..6].copy_from_slice(&(len as u32).to_be_bytes());
    tx[6..10].copy_from_slice(&code.to_be_bytes());
    for _ in 0..5 {
        let n = tis::exchange(&tx[..len], rx)?;
        // First use of a persistent key can require loading it and resending the command.
        if rx[..n] != [0x80, 1, 0, 0, 0, 10, 0, 0, 9, 0x22] {
            return response(&rx[..n], tag);
        }
    }
    None
}

pub fn shutdown() -> bool {
    let mut rx = [0; 10];
    command(BARE, 0x145, &[&[0, 0]], &mut rx) == Some(&[])
}

fn sized(data: &[u8]) -> Option<(&[u8], &[u8])> {
    let len = u16::from_be_bytes(data.get(..2)?.try_into().ok()?) as usize;
    data[2..].split_at_checked(len)
}

fn check_index(data: &[u8]) -> Option<()> {
    let (public, rest) = sized(data)?;
    let (name, tail) = sized(rest)?;
    if !tail.is_empty() || name.len() != 34 || name[..2] != [0, 11] || public.len() != 14 {
        return None;
    }
    let attrs = u32::from_be_bytes(public[6..10].try_into().ok()?);
    // WRITTEN, OWNERREAD, COUNTER and OWNERWRITE only.
    (public[..4] == INDEX
        && public[4..6] == [0, 11]
        && attrs == 0x2002_0012
        && public[10..] == [0, 0, 0, 8])
    .then_some(())
}

pub fn counter() -> Option<u64> {
    let mut rx = [0; 128];
    check_index(command(BARE, 0x169, &[&INDEX], &mut rx)?)?;
    let args: &[&[u8]] = &[&OWNER, &INDEX, &PASSWORD, &[0, 8, 0, 0]];
    let (value, tail) = sized(command(SESSION, 0x14e, args, &mut rx)?)?;
    if !tail.is_empty() {
        return None;
    }
    Some(u64::from_be_bytes(value.try_into().ok()?))
}

pub fn random() -> Option<[u8; 32]> {
    let mut rx = [0; 48];
    let (value, tail) = sized(command(BARE, 0x17b, &[&[0, 32]], &mut rx)?)?;
    if !tail.is_empty() || value == [0; 32] {
        return None;
    }
    value.try_into().ok()
}

fn unpack_quote(data: &[u8], binding: &[u8; 32], out: &mut [u8]) -> Option<usize> {
    let (attest, signature) = sized(data)?;
    if attest.len() != 145
        || attest[..10] != [0xff, 0x54, 0x43, 0x47, 0x80, 0x18, 0, 34, 0, 11]
        || attest[42..44] != [0, 32]
        || &attest[44..76] != binding
        || attest[101..111] != PCRS
        || attest[111..113] != [0, 32]
        || signature.get(..4)? != RSASSA_SHA256
    {
        return None;
    }
    let (rsa, end) = sized(&signature[4..])?;
    if rsa.len() != 256 || !end.is_empty() {
        return None;
    }
    let len = attest.len() + rsa.len();
    let dst = out.get_mut(..len)?;
    dst[..attest.len()].copy_from_slice(attest);
    dst[attest.len()..].copy_from_slice(rsa);
    Some(len)
}

pub fn quote(binding: &[u8; 32], out: &mut [u8]) -> Option<usize> {
    let args: &[&[u8]] = &[&SIGNER, &PASSWORD, &[0, 32], binding, &RSASSA_SHA256, &PCRS];
    let mut rx = [0; 512];
    unpack_quote(command(SESSION, 0x158, args, &mut rx)?, binding, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_header_and_empty_password_response() {
        let packet = [
            0x80, 2, 0, 0, 0, 29, 0, 0, 0, 0, 0, 0, 0, 10, 0, 8, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1,
            0, 0,
        ];
        assert_eq!(response(&packet, SESSION), Some(&packet[14..24]));
        assert_eq!(response(&packet, BARE), None);
        for n in 0..packet.len() {
            assert_eq!(response(&packet[..n], SESSION), None);
        }
        for i in (0..14).chain(24..29) {
            let mut bad = packet;
            bad[i] ^= 1;
            assert_eq!(response(&bad, SESSION), None);
        }
        assert_eq!(sized(&[0, 2, 1]), None);
    }

    #[test]
    fn counter_profile_checks_type_name_size_and_initialization() {
        let mut packet = [0; 52];
        packet[..20].copy_from_slice(&[
            0, 14, 1, 0x50, 0, 0x20, 0, 11, 0x20, 2, 0, 0x12, 0, 0, 0, 8, 0, 34, 0, 11,
        ]);
        assert_eq!(check_index(&packet), Some(()));
        for n in 0..packet.len() {
            assert_eq!(check_index(&packet[..n]), None);
        }
        for i in 0..20 {
            for bit in 0..8 {
                let mut bad = packet;
                bad[i] ^= 1 << bit;
                assert_eq!(check_index(&bad), None);
            }
        }
    }

    #[test]
    fn quote_checks_binding_selection_and_framing_before_copy() {
        let mut data = [0; 409];
        data[..12].copy_from_slice(&[0, 145, 255, 84, 67, 71, 128, 24, 0, 34, 0, 11]);
        data[44..46].copy_from_slice(&[0, 32]);
        data[46..78].fill(4);
        data[103..115].copy_from_slice(&[0, 0, 0, 1, 0, 11, 3, 0x95, 0, 0, 0, 32]);
        data[147..153].copy_from_slice(&[0, 20, 0, 11, 1, 0]);
        data[153..].fill(5);
        let mut out = [0; 402];
        let nonce = [4; 32];
        for n in 0..data.len() {
            assert_eq!(unpack_quote(&data[..n], &nonce, &mut out), None);
        }
        for i in (0..12).chain(44..78).chain(103..115).chain(147..153) {
            let mut bad = data;
            bad[i] ^= 1;
            assert_eq!(unpack_quote(&bad, &nonce, &mut out), None);
        }
        assert_eq!(unpack_quote(&data, &nonce, &mut out[..400]), None);
        assert_eq!(out, [0; 402]);
        assert_eq!(unpack_quote(&data, &nonce, &mut out), Some(401));
        assert_eq!(out[..145], data[2..147]);
        assert_eq!(out[145..401], [5; 256]);
        assert_eq!(out[401], 0);
    }
}
