//! Read SHA-256 PCRs 0, 2, 4 and 7 through EFI_TCG2_PROTOCOL 1.1.

pub const GUID: [u32; 4] = [0x607f766c, 0x42be7455, 0xd7e40b93, 0x0f72b26d];

const SHA256: u32 = 2;
const PCR_READ: [u8; 20] = [
    0x80, 1, 0, 0, 0, 20, 0, 0, 1, 0x7e, 0, 0, 0, 1, 0, 11, 3, 0x95, 0, 0,
];
const RESPONSE_SIZE: usize = 28 + 4 * (2 + 32);

#[repr(C)]
#[derive(Default)]
struct Capability {
    size: u8,
    structure_version: [u8; 2],
    protocol_version: [u8; 2],
    algorithms: u32,
    event_logs: u32,
    present: u8,
    max_command: u16,
    max_response: u16,
    manufacturer: u32,
    banks: u32,
    active: u32,
}

type GetCapability = unsafe extern "efiapi" fn(*mut (), *mut Capability) -> usize;
type SubmitCommand = unsafe extern "efiapi" fn(*mut (), u32, *const u8, u32, *mut u8) -> usize;

#[repr(C)]
struct Protocol {
    get_capability: Option<GetCapability>,
    event_methods: [usize; 2],
    submit_command: Option<SubmitCommand>,
}

fn parse(response: &[u8]) -> Result<[[u8; 32]; 4], &'static str> {
    if response.len() != RESPONSE_SIZE
        || response[..2] != [0x80, 1]
        || response[2..6] != (RESPONSE_SIZE as u32).to_be_bytes()
        || response[6..10] != [0; 4]
        || response[14..24] != PCR_READ[10..]
        || response[24..28] != 4u32.to_be_bytes()
    {
        return Err("PCR-RESPONSE");
    }
    let mut pcrs = [[0; 32]; 4];
    let (fields, _) = response[28..].as_chunks::<34>();
    for (digest, field) in pcrs.iter_mut().zip(fields) {
        if field[..2] != [0, 32] {
            return Err("PCR-RESPONSE");
        }
        digest.copy_from_slice(&field[2..]);
    }
    Ok(pcrs)
}

/// # Safety
/// A non-null interface must be a live EFI_TCG2_PROTOCOL from LocateProtocol.
pub unsafe fn read(interface: *mut ()) -> Result<[[u8; 32]; 4], &'static str> {
    let protocol = interface.cast::<Protocol>();
    if protocol.is_null() || !protocol.is_aligned() {
        return Err("TCG-INTERFACE");
    }
    let get = unsafe { (*protocol).get_capability }.ok_or("TCG-INTERFACE")?;
    let submit = unsafe { (*protocol).submit_command }.ok_or("TCG-INTERFACE")?;
    const SIZE: u8 = core::mem::size_of::<Capability>() as u8;
    let mut cap = Capability {
        size: SIZE,
        ..Capability::default()
    };
    if unsafe { get(interface, &mut cap) } != 0
        || cap.size != SIZE
        || cap.structure_version != [1, 1]
        || cap.protocol_version != [1, 1]
    {
        return Err("TCG-CAPABILITY");
    }
    if cap.present != 1 {
        return Err("TPM-ABSENT");
    }
    if cap.active & SHA256 == 0
        || cap.active & !cap.algorithms != 0
        || cap.active.count_ones() > cap.banks
        || cap.banks > 32
    {
        return Err("TCG-BANK");
    }
    if usize::from(cap.max_command) < PCR_READ.len()
        || usize::from(cap.max_response) < RESPONSE_SIZE
    {
        return Err("TCG-LIMIT");
    }
    // SubmitCommand returns status only. The TPM header carries the byte count.
    let mut response = [0; RESPONSE_SIZE];
    let status = unsafe {
        submit(
            interface,
            PCR_READ.len() as u32,
            PCR_READ.as_ptr(),
            response.len() as u32,
            response.as_mut_ptr(),
        )
    };
    if status != 0 {
        return Err("PCR-SUBMIT");
    }
    parse(&response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ptr;

    #[repr(C)]
    struct Mock {
        slots: [*const (); 7],
        capability: [u8; 36],
        response: [u8; 164],
        get_status: usize,
        submit_status: usize,
        calls: [usize; 2],
        request: [u8; 20],
    }

    unsafe extern "efiapi" fn get(this: *mut (), cap: *mut Capability) -> usize {
        let mock = unsafe { &mut *this.cast::<Mock>() };
        mock.calls[0] += 1;
        if unsafe { *cap.cast::<u8>() } != 36 {
            return 1;
        }
        unsafe { ptr::copy_nonoverlapping(mock.capability.as_ptr(), cap.cast(), 36) };
        mock.get_status
    }

    unsafe extern "efiapi" fn submit(
        this: *mut (),
        len: u32,
        input: *const u8,
        capacity: u32,
        output: *mut u8,
    ) -> usize {
        let mock = unsafe { &mut *this.cast::<Mock>() };
        mock.calls[1] += 1;
        if len != 20 || capacity != 164 {
            return 1;
        }
        unsafe {
            ptr::copy_nonoverlapping(input, mock.request.as_mut_ptr(), 20);
            ptr::copy_nonoverlapping(mock.response.as_ptr(), output, 164);
        }
        mock.submit_status
    }

    impl Mock {
        fn new() -> Self {
            let mut slots = [ptr::null(); 7];
            slots[0] = get as *const ();
            slots[3] = submit as *const ();
            let mut capability = [0; 36];
            capability[..5].copy_from_slice(&[36, 1, 1, 1, 1]);
            capability[8] = 3;
            capability[16] = 1;
            capability[18] = 20;
            capability[20] = 164;
            capability[28] = 2;
            capability[32] = 2;
            let mut response = [0; 164];
            response[..28].copy_from_slice(&[
                128, 1, 0, 0, 0, 164, 0, 0, 0, 0, 1, 2, 3, 4, 0, 0, 0, 1, 0, 11, 3, 149, 0, 0, 0,
                0, 0, 4,
            ]);
            let (fields, _) = response[28..].as_chunks_mut::<34>();
            for (field, index) in fields.iter_mut().zip([0, 2, 4, 7]) {
                field[1] = 32;
                field[2..].fill(index);
            }
            Self {
                slots,
                capability,
                response,
                get_status: 0,
                submit_status: 0,
                calls: [0; 2],
                request: [0; 20],
            }
        }

        fn run(&mut self) -> Result<[[u8; 32]; 4], &'static str> {
            unsafe { read(ptr::from_mut(self).cast()) }
        }
    }

    #[test]
    fn fixed_read_through_raw_efi_table() {
        assert_eq!(
            GUID.map(u32::to_le_bytes),
            [
                [0x6c, 0x76, 0x7f, 0x60],
                [0x55, 0x74, 0xbe, 0x42],
                [0x93, 0x0b, 0xe4, 0xd7],
                [0x6d, 0xb2, 0x72, 0x0f],
            ]
        );
        let mut mock = Mock::new();
        assert_eq!(mock.run(), Ok([[0; 32], [2; 32], [4; 32], [7; 32]]));
        assert_eq!(mock.calls, [1, 1]);
        assert_eq!(
            mock.request,
            [128, 1, 0, 0, 0, 20, 0, 0, 1, 126, 0, 0, 0, 1, 0, 11, 3, 149, 0, 0,]
        );
    }

    #[test]
    fn missing_protocol_or_methods_stop_before_call() {
        assert_eq!(unsafe { read(ptr::null_mut()) }, Err("TCG-INTERFACE"));
        for slot in [0, 3] {
            let mut mock = Mock::new();
            mock.slots[slot] = ptr::null();
            assert_eq!(mock.run(), Err("TCG-INTERFACE"));
            assert_eq!(mock.calls, [0, 0]);
        }
    }

    #[test]
    fn invalid_capabilities_stop_before_submit() {
        for (offset, value) in [
            (0, 35),
            (0, 37),
            (1, 2),
            (2, 0),
            (3, 2),
            (4, 0),
            (8, 1),
            (16, 0),
            (16, 2),
            (18, 19),
            (20, 163),
            (28, 0),
            (28, 33),
            (32, 1),
            (32, 6),
        ] {
            let mut mock = Mock::new();
            mock.capability[offset] = value;
            assert!(mock.run().is_err(), "offset {offset}, value {value}");
            assert_eq!(mock.calls, [1, 0]);
        }
    }

    #[test]
    fn efi_errors_override_valid_buffers() {
        let mut mock = Mock::new();
        mock.get_status = usize::MAX;
        assert_eq!(mock.run(), Err("TCG-CAPABILITY"));
        assert_eq!(mock.calls, [1, 0]);
        mock.get_status = 0;
        mock.submit_status = usize::MAX;
        assert_eq!(mock.run(), Err("PCR-SUBMIT"));
        assert_eq!(mock.calls, [2, 1]);
    }

    #[test]
    fn rejects_short_long_and_malformed_replies() {
        let mut mock = Mock::new();
        for end in 0..164 {
            assert_eq!(parse(&mock.response[..end]), Err("PCR-RESPONSE"));
        }
        let mut long = [0; 165];
        long[..164].copy_from_slice(&mock.response);
        assert_eq!(parse(&long), Err("PCR-RESPONSE"));
        for i in (0..10)
            .chain(14..30)
            .chain(62..64)
            .chain(96..98)
            .chain(130..132)
        {
            mock.response[i] ^= 1;
            assert_eq!(mock.run(), Err("PCR-RESPONSE"), "byte {i}");
            mock.response[i] ^= 1;
        }
        mock.response[5] = 10;
        assert_eq!(mock.run(), Err("PCR-RESPONSE"));
    }
}
