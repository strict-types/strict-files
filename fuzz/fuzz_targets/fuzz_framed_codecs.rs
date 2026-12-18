#![no_main]
#![forbid(unsafe_code)]

use std::num::NonZeroU16;

use amplify::ascii::{AlphaNumUnderscore, AlphaUpper};
use amplify::confined::{Confined, ConfinedAscii};
use libfuzzer_sys::fuzz_target;
use strict_files::{
    Bytes32, DecodeError, DeserializeError, FramedLoadError, STRICT_FILE_HEADER_LEN, StrictDecode,
    StrictDeserialize, StrictEncode, StrictFileHeader, StrictFileMeta, StrictFramedLoad,
    StrictFramedSave, StrictSerialize, heapless, strict_deserialize_framed_any,
    strict_from_framed_slice_any, strict_inspect_framed, strict_verify_framed,
};

fn assert_framed_equiv<T: PartialEq + core::fmt::Debug>(
    lhs: &Result<(StrictFileHeader, T), FramedLoadError>,
    rhs: &Result<(StrictFileHeader, T), FramedLoadError>,
) {
    match (lhs, rhs) {
        (
            Err(FramedLoadError::Deserialize(DeserializeError::Decode(DecodeError::Io(a)))),
            Err(FramedLoadError::Deserialize(DeserializeError::Decode(DecodeError::Io(b)))),
        ) => assert_eq!(a.kind(), b.kind()),
        _ => assert_eq!(lhs, rhs),
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
#[derive(StrictEncode, StrictDecode, StrictSerialize, StrictDeserialize)]
#[strict_type(crate = strict_files, max_len = 512)]
struct FuzzRecord {
    id: Option<NonZeroU16>,
    tag: ConfinedAscii<1, 16, AlphaUpper, AlphaNumUnderscore>,
    ports: Confined<heapless::Vec<u16, 8>, 0, 8>,
    payload: Confined<Vec<u8>, 0, 256>,
}

impl StrictFileMeta for FuzzRecord {
    const LIB_NAME: &'static str = "FuzzLib";
    const TYPE_NAME: &'static str = "FuzzRecord";
    const SEM_ID: Bytes32 = Bytes32::from_array([0xA5; 32]);
}

fuzz_target!(|data: &[u8]| {
    // 1. Untrusted framed bytes: slice and stream decoders must never panic and must agree.
    let _ = strict_inspect_framed(data);
    let _ = strict_verify_framed::<512>(data);

    let slice_any = strict_from_framed_slice_any::<FuzzRecord, 512>(data);
    let stream_any = strict_deserialize_framed_any::<FuzzRecord, 512>(data);
    assert_framed_equiv(&slice_any, &stream_any);

    let slice_typed = FuzzRecord::from_strict_framed_slice_with_header(data);
    let stream_typed = FuzzRecord::strict_deserialize_framed_with_header(data);
    assert_framed_equiv(&slice_typed, &stream_typed);

    if let Ok((hdr, rec)) = slice_typed {
        let (re_hdr, re_vec) = rec
            .to_strict_framed_vec()
            .expect("canonical framed re-encode");
        assert_eq!(re_hdr, hdr);
        assert_eq!(re_vec.as_slice(), data);
    }

    // 2. Validly checksummed framed roundtrip + deterministic corruption detection.
    if let Ok(rec) = FuzzRecord::from_strict_serialized_slice(data) {
        let mut stack_buf = [0u8; STRICT_FILE_HEADER_LEN + 512];
        let (hdr, written) = rec
            .strict_serialize_framed_to_slice(&mut stack_buf)
            .expect("stack framed encode");
        assert_eq!(written, rec.strict_framed_len().unwrap());

        let (vec_hdr, framed) = rec.to_strict_framed_vec().expect("vec framed encode");
        assert_eq!(hdr, vec_hdr);
        assert_eq!(&stack_buf[..written], framed.as_slice());

        assert_eq!(strict_verify_framed::<512>(framed.as_slice()).unwrap(), hdr);
        assert_eq!(
            FuzzRecord::from_strict_framed_slice_with_header(&framed).unwrap(),
            (hdr, rec.clone())
        );
        assert_eq!(
            FuzzRecord::strict_deserialize_framed_with_header(framed.as_slice()).unwrap(),
            (hdr, rec)
        );

        if let Some(&flip_seed) = data.first() {
            let mut corrupted = framed;
            let idx = 64 + (usize::from(flip_seed) % (corrupted.len() - 64));
            corrupted[idx] ^= 0x01;
            assert!(matches!(
                strict_verify_framed::<512>(corrupted.as_slice()),
                Err(FramedLoadError::ChecksumMismatch { .. })
            ));
        }
    }
});
