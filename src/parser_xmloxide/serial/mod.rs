//! XML and HTML serialization.
//!
//! This module serializes a `Document` tree back to XML (or HTML) text.
//! The serializer handles proper escaping, XML declarations, and
//! formatting options. Includes Canonical XML (C14N) serialization for
//! producing deterministic byte sequences required by XML digital signatures.

pub mod xml;

pub use xml::{
    SerializeOptions, serialize, serialize_subtree, serialize_subtree_in_document,
    serialize_with_options, serialize_within, written_at_document_level,
};
