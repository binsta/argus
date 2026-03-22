/// Strip the Solidity / Vyper CBOR metadata suffix from deployed bytecode.
///
/// Solidity appends:
///   `<real code> | <cbor payload> | <uint16_be length>`
///
/// The last 2 bytes are a big-endian length field for the CBOR block that
/// immediately precedes them.  A valid CBOR map starts with a byte in the
/// range 0xa0–0xbf (major type 5, 0–31 pairs).
///
/// If the suffix looks valid we return a slice of the real code only.
/// Otherwise we return the full input unchanged — we never truncate
/// aggressively.
pub fn strip_metadata(raw: &[u8]) -> &[u8] {
    if raw.len() < 3 {
        // Need at least 1 byte of code + 2 bytes of length field.
        return raw;
    }

    let len_field = u16::from_be_bytes([raw[raw.len() - 2], raw[raw.len() - 1]]) as usize;

    // The CBOR block + 2-byte length must fit inside the bytecode.
    if len_field == 0 || len_field + 2 > raw.len() {
        return raw;
    }

    let cbor_start = raw.len() - 2 - len_field;

    // CBOR map: major type 5 → top 3 bits = 0b101 → byte 0xa0..=0xbf
    if raw[cbor_start] >= 0xa0 && raw[cbor_start] <= 0xbf {
        return &raw[..cbor_start];
    }

    raw
}

/// Same as `strip_metadata` but returns an owned `Vec<u8>`.
pub fn strip_metadata_owned(raw: &[u8]) -> Vec<u8> {
    strip_metadata(raw).to_vec()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_metadata_unchanged() {
        // Plain bytecode with no CBOR suffix — must be returned as-is.
        let code = vec![0x60, 0x05, 0x56, 0x5b, 0x00];
        assert_eq!(strip_metadata(&code), code.as_slice());
    }

    #[test]
    fn valid_cbor_suffix_stripped() {
        // Real code: PUSH1 0x05, JUMP  (2 bytes)
        // CBOR blob: 0xa1 0x00 0xff     (3 bytes, starts with 0xa1 = valid map)
        // Length field: 0x00 0x03       (big-endian 3)
        let mut raw = vec![0x60u8, 0x05, 0x56]; // real code
        raw.extend_from_slice(&[0xa1, 0x00, 0xff]); // cbor
        raw.extend_from_slice(&[0x00, 0x03]); // length = 3
        let stripped = strip_metadata(&raw);
        assert_eq!(stripped, &[0x60u8, 0x05, 0x56]);
    }

    #[test]
    fn length_too_large_unchanged() {
        // Length field claims more bytes than the bytecode contains.
        let raw = vec![0x60u8, 0x05, 0x00, 0xff];
        // last 2 bytes = 0x00ff = 255, but total len is only 4
        assert_eq!(strip_metadata(&raw), raw.as_slice());
    }

    #[test]
    fn non_cbor_map_byte_unchanged() {
        // CBOR block start byte is 0x82 (array, not map) — do not strip.
        let mut raw = vec![0x60u8, 0x05, 0x56];
        raw.extend_from_slice(&[0x82, 0x00, 0xff]); // 0x82 = CBOR array
        raw.extend_from_slice(&[0x00, 0x03]);
        assert_eq!(strip_metadata(&raw), raw.as_slice());
    }

    #[test]
    fn too_short_unchanged() {
        assert_eq!(strip_metadata(&[]), &[]);
        assert_eq!(strip_metadata(&[0x00]), &[0x00]);
        assert_eq!(strip_metadata(&[0x00, 0x00]), &[0x00, 0x00u8]);
    }

    #[test]
    fn zero_length_field_unchanged() {
        // Length = 0 is invalid — do not strip.
        let raw = vec![0xa1u8, 0x00, 0x00];
        assert_eq!(strip_metadata(&raw), raw.as_slice());
    }

    #[test]
    fn owned_variant_matches_slice() {
        let code = vec![0x60u8, 0x05, 0x56];
        assert_eq!(strip_metadata_owned(&code), code);
    }
}
