use super::{NEXT, Unread};
use crate::Error;
use crate::basic::ValidationError;
use crate::ts101903::Ts101903Error;
use alloc::boxed::Box;
use alloc::sync::Arc;
use structured_asn1::Parser;
use structured_asn1::memory::{Memory, MemoryAccount, MemoryError};
use structured_cms::signed::SignedData;
use structured_ltv::material::CarriedOrigin;
use structured_xades::binary::Location;
use structured_xades::container::ContainerError;
use structured_xades::material::PipelineError;
use structured_xades::prepare;
use structured_xades::timestamp::{CarriedCause, CarriedError, InputError, TokenPipelineError};
use structured_xades::xml::{AccessError, ChildError, Snapshot};
use xml_sec::XmlDocument;
use xml_sec::document::{DocumentIdentity, NodeIdentity};
use xml_sec::xmldsig::extension::TreeError;

fn account(limit: usize) -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(limit, 1 << 20)))
}

fn location() -> Location<NodeIdentity, DocumentIdentity, u64> {
    let document = XmlDocument::parse("<a/>").unwrap();
    document.with_view(|view| Location {
        snapshot: Snapshot {
            document: view.identity(),
            generation: view.generation(),
        },
        node: view.identity_of(view.document().root_element()).unwrap(),
    })
}

fn prepare(node: NodeIdentity) -> ValidationError {
    let error = prepare::Error::Timestamp(InputError::Unexpected { node });
    ValidationError::Prepare(Box::new(error))
}

/// A cause of each kind that a part can have, and what its box takes.
fn causes(
    location: Location<NodeIdentity, DocumentIdentity, u64>,
) -> [(ValidationError, usize); 5] {
    let node = location.node;
    let undecoded = || AccessError::Xml(Error::Tree(TreeError::Base64("digit")));
    let parser = Parser::der(account(1 << 16));
    let read = SignedData::read(&parser, &[0x30, 0], 0).map(|_| ());
    let message = read.expect_err("no SignedData");
    let tokens = Box::new(TokenPipelineError::Access(undecoded()));
    let material = Box::new(PipelineError::Access(undecoded()));
    let carried = Box::new(CarriedError {
        location,
        origin: CarriedOrigin {
            token: 0,
            choice: 0,
        },
        cause: CarriedCause::Cms(message),
    });
    let historical = Box::new(Ts101903Error::Container(ContainerError::Child(
        ChildError::Text { node },
    )));
    let prepared = Box::new(prepare::Error::Timestamp(InputError::Unexpected { node }));
    let sizes = [
        size_of_val(&*tokens),
        size_of_val(&*material),
        size_of_val(&*carried),
        size_of_val(&*historical),
        size_of_val(&*prepared),
    ];
    let [
        tokens_size,
        material_size,
        carried_size,
        historical_size,
        prepared_size,
    ] = sizes;
    [
        (ValidationError::Tokens(tokens), tokens_size),
        (ValidationError::Material(material), material_size),
        (ValidationError::Carried(carried), carried_size),
        (ValidationError::Ts101903(historical), historical_size),
        (ValidationError::Prepare(prepared), prepared_size),
    ]
}

#[test]
fn nothing_is_read_without_space_for_the_first_cause() {
    // A cause is boxed where it arises, so the account has to admit it before.
    let small = account(NEXT - 1);
    let refused = Unread::none(&small).err().expect("no space for a cause");
    assert_eq!(refused.account_refusal(), Some(MemoryError::LimitExceeded));
    assert_eq!(small.used(), 0);
    let exact = account(NEXT);
    let unread = Unread::none(&exact).unwrap();
    assert_eq!(exact.used(), NEXT);
    drop(unread);
    assert_eq!(exact.used(), 0);
}

#[test]
fn every_kind_of_cause_is_paid_for_once_while_it_is_kept() {
    // All five are alive at once, each in an allocation of its own, beside the
    // space for the next one and the list itself.
    let location = location();
    let memory = account(1 << 20);
    let mut unread = Unread::none(&memory).unwrap();
    let mut boxed = 0;
    for (cause, size) in causes(location) {
        assert!(size <= NEXT, "{cause:?}");
        unread.leave_out(location.node, cause).unwrap();
        boxed += size;
    }
    assert_eq!(unread.parts().len(), 5);
    let list = unread.parts.capacity() * size_of::<super::UnreadPart>();
    assert_eq!(memory.used(), NEXT + boxed + list);
    drop(unread);
    assert_eq!(memory.used(), 0);
}

#[test]
fn a_series_of_causes_stops_at_the_limit_and_keeps_a_terminal_one() {
    // What stops the operation is its own cause, also when the account has
    // nothing left to keep another part with.
    let node = location().node;
    let memory = account(NEXT + (1 << 12));
    let mut unread = Unread::none(&memory).unwrap();
    let refused = loop {
        if let Err(error) = unread.leave_out(node, prepare(node)) {
            break error;
        }
    };
    assert_eq!(refused.account_refusal(), Some(MemoryError::LimitExceeded));
    let (kept, used) = (unread.parts().len(), memory.used());
    assert!(kept > 1);
    assert!(used <= memory.limit());
    let rest = memory.reserve(memory.limit() - used).unwrap();
    let terminal = unread.leave_out(node, ValidationError::OtherPolicy);
    assert!(matches!(terminal, Err(ValidationError::OtherPolicy)));
    let foreign = ValidationError::Tokens(Box::new(TokenPipelineError::Foreign { node }));
    let terminal = unread.leave_out_token(node, 0, foreign);
    assert!(matches!(
        terminal,
        Err(ValidationError::Tokens(error))
            if matches!(*error, TokenPipelineError::Foreign { .. })
    ));
    assert_eq!(unread.parts().len(), kept);
    drop((unread, rest));
    assert_eq!(memory.used(), 0);
}
