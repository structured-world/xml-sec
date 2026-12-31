//! The size of a key, which a constraint compares to the bit.

use super::octet_bits;

#[test]
fn a_number_is_as_long_as_its_highest_bit() {
    for (octets, bits) in [
        (&[0x80, 0][..], 16),
        // A 1023-bit prime is not a 1024-bit one.
        (&[0x7F, 0xFF], 15),
        (&[1, 0], 9),
        (&[0, 0, 1], 1),
        (&[0], 0),
        (&[], 0),
    ] {
        assert_eq!(octet_bits(octets), Some(bits), "{octets:?}");
    }
}
