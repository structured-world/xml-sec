//! What makes a document XML before any parser runs, and what the index of the
//! detached objects costs.

use super::validate::detached;
use super::{BLOCK, begins_as_xml};
use crate::Detached;
use alloc::sync::Arc;
use alloc::vec::Vec;
use structured_asn1::memory::{Memory, MemoryAccount, MemoryError};
use xml_sec::xmldsig::uri::HeldResource;

fn utf16(text: &str, unit: fn(u16) -> [u8; 2]) -> Vec<u8> {
    text.encode_utf16().flat_map(unit).collect()
}

fn utf32(text: &str, unit: fn(u32) -> [u8; 4]) -> Vec<u8> {
    text.chars().flat_map(|each| unit(each.into())).collect()
}

fn told(input: &[u8], work: usize) -> Result<bool, MemoryError> {
    let account = Memory::new(Arc::new(MemoryAccount::new(1 << 10, work)));
    begins_as_xml(input, &account)
}

#[test]
fn xml_is_told_in_every_encoding_a_parser_detects() {
    let text = "\r\n\t <a/>";
    let marked = alloc::format!("\u{FEFF}{text}");
    for text in [text, &marked] {
        for input in [
            text.as_bytes().to_vec(),
            utf16(text, u16::to_le_bytes),
            utf16(text, u16::to_be_bytes),
            utf32(text, u32::to_le_bytes),
            utf32(text, u32::to_be_bytes),
        ] {
            assert_eq!(told(&input, 1 << 10), Ok(true), "{input:?}");
        }
    }
}

#[test]
fn other_bytes_are_not_xml() {
    // A PDF and a CMS value carry `<` later on; that makes them no XML.
    for input in [
        &b""[..],
        b" \n",
        b"%PDF-1.7 <<",
        &[0x30, 0x82, 0x3C, 0x00],
        &[0xFF, 0xFE],
        &[0xFF, 0xFE, 0x00, 0x00],
        &[0xFE, 0xFF, 0x00],
        &[0x00, 0x3D],
        b"text <a/>",
    ] {
        assert_eq!(told(input, 1 << 10), Ok(false), "{input:?}");
    }
}

#[test]
fn the_account_holds_the_index_of_detached_objects_of_any_length() {
    // An index of one entry costs as much as is counted for it, like a long
    // one, and an account with less has none.
    let names = ["b", "c", "a"];
    let objects = names.map(|name| Detached { name, bytes: b"x" });
    for count in 0..=names.len() {
        let bytes = count * size_of::<HeldResource<'_>>();
        let with = |limit| Memory::new(Arc::new(MemoryAccount::new(limit, 1 << 10)));
        let account = with(1 << 10);
        let index = detached(&objects[..count], &account).unwrap();
        assert!(account.used() >= bytes, "{count}: {}", account.used());
        let listed: Vec<_> = index.iter().map(HeldResource::key).collect();
        let mut sorted = names[..count].to_vec();
        sorted.sort_unstable();
        assert_eq!(listed, sorted);
        if let Some(less) = bytes.checked_sub(1) {
            let error = detached(&objects[..count], &with(less)).unwrap_err();
            assert_eq!(error, MemoryError::LimitExceeded, "{count}");
        }
    }
}

#[test]
fn leading_white_space_is_paid_for_before_it_is_read() {
    let input = [&[b' '; 2 * BLOCK][..], b"<a/>"].concat();
    assert_eq!(told(&input, input.len()), Ok(true));
    assert_eq!(told(&input, BLOCK), Err(MemoryError::WorkExceeded));
}
