//! Reads a document as it arrives, without building its tree.

mod decode;
mod event;

pub(crate) use decode::{Decoder, Refusal, Units};
#[cfg(feature = "xmldsig-sign")]
pub(crate) use event::holds_markup;
pub(crate) use event::{Characters, Element, Event, EventReader, Failure, Item};
