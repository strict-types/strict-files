#![no_main]
#![forbid(unsafe_code)]

use libfuzzer_sys::fuzz_target;
use strict_files::{
    STRICT_FILE_HEADER_LEN, STRICT_FILE_NAME_LEN, StrictDeserialize, StrictFileHeader,
    StrictFileSpec, StrictSerialize,
};

fuzz_target!(|data: &[u8]| {
    if let Ok(hdr) = StrictFileHeader::from_strict_serialized_slice(data) {
        assert_eq!(data.len(), STRICT_FILE_HEADER_LEN);
        let mut out = [0u8; STRICT_FILE_HEADER_LEN];
        assert_eq!(
            hdr.strict_serialize_to_slice(&mut out).unwrap(),
            STRICT_FILE_HEADER_LEN
        );
        assert_eq!(&out[..], data);
        assert_eq!(hdr.to_bytes(), out);

        if let Ok((lib, ty)) = hdr.validate_names() {
            let spec = StrictFileSpec::try_named(lib, ty)
                .expect("validated header names must form valid StrictFileSpec")
                .with_magic(hdr.magic)
                .with_sem_id(hdr.sem_id);
            assert_eq!(spec.lib_name, hdr.lib_name);
            assert_eq!(spec.type_name, hdr.type_name);
        }
    }

    if data.len() >= STRICT_FILE_NAME_LEN {
        let mut slot = [0u8; STRICT_FILE_NAME_LEN];
        slot.copy_from_slice(&data[..STRICT_FILE_NAME_LEN]);
        if let Ok(decoded) = StrictFileHeader::decode_name(&slot) {
            let reencoded = StrictFileHeader::encode_name(decoded).expect("canonical ASCII name");
            assert_eq!(reencoded, slot);
        }
    }

    if let Ok(s) = core::str::from_utf8(data)
        && let Ok(slot) = StrictFileHeader::encode_name(s)
    {
        assert_eq!(StrictFileHeader::decode_name(&slot).unwrap(), s);
    }
});
