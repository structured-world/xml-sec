//! Reads a document as it arrives, without building its tree.

mod decode;
mod event;

pub(crate) use decode::{Decoder, Refusal, Units};
pub(crate) use event::{Characters, Element, Event, EventReader, Failure, Item};
