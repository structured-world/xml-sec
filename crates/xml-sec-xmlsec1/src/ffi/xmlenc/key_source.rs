//! The `KeyInfo` child a read derived, agreed, decapsulated or recovered its
//! key by, with the octets it yielded, kept in the read context's `reserved1`
//! until the decryption reading with that context takes the key: the core
//! takes a derived, agreed or decapsulated key for that element alone, and
//! decides by the element's `ReferenceList` what its key opens. A signature
//! operation takes an ML-KEM `EncryptedKey` its read decapsulated, or its
//! write encapsulated, the same way.

use xml_sec::Node;
use xml_sec::policy::{DecryptionPolicy, ReferenceListAssociation};
use xml_sec::provider::KeyEncapsulationAlgorithm;
use xml_sec::xmlenc::{AgreementMethod, DerivedKey, ReferenceList};
use zeroize::Zeroizing;

use super::super::buffer::{xmlSecBufferGetData, xmlSecBufferGetSize};
use super::super::keyinfo::XmlSecKeyInfoCtx;
use super::super::keys::{TYPE_SYMMETRIC, XmlSecKey};
use super::super::keysdata::{BINARY_SIZE, xmlSecKeyDataBinaryValueGetBuffer};
use super::super::policy::{self, Side, with_document_policy};
use super::super::transforms::ciphers::HeldKey;
use super::super::tree::XmlNode;

/// The element a key came from, as the core reads it among the descriptors
/// of an `EncryptedData`'s `KeyInfo`.
pub(super) enum Descriptor {
    /// A `DerivedKey`.
    Derived(DerivedKey),
    /// An `AgreementMethod` that yields the content key itself.
    Agreement(AgreementMethod),
    /// An ML-KEM `EncryptedKey`, named by its parameter set and ciphertext:
    /// the ciphertext is the encapsulation's own, so no other element
    /// decapsulates to the same key.
    Encapsulation {
        /// The parameter set.
        algorithm: KeyEncapsulationAlgorithm,
        /// The FIPS 203 ciphertext.
        ciphertext: Vec<u8>,
    },
    /// Any other element, by the list the policy binds its key to. The core
    /// takes the key directly once that list admits the element.
    Listed(ReferenceList),
    /// An element the decryption policy did not let the core read, so whether
    /// a list binds its key is unknown.
    Unread,
}

/// What a source says about the elements its key opens.
enum Binding<'a> {
    /// Nothing: the element carries no list.
    Unbound,
    /// The elements this list names.
    To(&'a ReferenceList),
    /// Unknown: the element could not be read.
    Unknown,
}

impl Descriptor {
    /// What the element says its key opens.
    fn binding(&self) -> Binding<'_> {
        match self {
            Self::Derived(derived) => derived
                .reference_list
                .as_ref()
                .map_or(Binding::Unbound, Binding::To),
            Self::Listed(references) => Binding::To(references),
            Self::Unread => Binding::Unknown,
            Self::Agreement(_) | Self::Encapsulation { .. } => Binding::Unbound,
        }
    }

    /// Whether the core reads the element among an `EncryptedData`'s key
    /// sources and takes the key for it alone.
    pub(super) fn is_established(&self) -> bool {
        matches!(
            self,
            Self::Derived(_) | Self::Agreement(_) | Self::Encapsulation { .. }
        )
    }

    /// The `EncryptedKey` element `node` under `policy`: an ML-KEM
    /// encapsulation, or the list that binds its key; `None` for a key
    /// nothing binds.
    pub(super) fn encrypted_key(node: Node<'_, '_>, policy: &DecryptionPolicy) -> Option<Self> {
        Self::encapsulation(node, policy)
            .or_else(|| ReferenceList::binding_key_source(node, policy).map(Self::Listed))
    }

    /// The `DerivedKey` element `node` under `policy`, or the list that binds
    /// its key when the core does not read the derivation.
    pub(super) fn derived(node: Node<'_, '_>, policy: &DecryptionPolicy) -> Option<Self> {
        DerivedKey::from_element(node, policy)
            .ok()
            .map(Self::Derived)
            .or_else(|| ReferenceList::binding_key_source(node, policy).map(Self::Listed))
    }

    /// The `AgreementMethod` element `node` under `policy`.
    pub(super) fn agreement(node: Node<'_, '_>, policy: &DecryptionPolicy) -> Option<Self> {
        AgreementMethod::from_element(node, policy)
            .ok()
            .map(Self::Agreement)
    }

    /// The ML-KEM `EncryptedKey` element `node`, as the core reads it among
    /// an `EncryptedData`'s key sources; `None` for any other element.
    pub(super) fn encapsulation(node: Node<'_, '_>, _policy: &DecryptionPolicy) -> Option<Self> {
        xml_sec::key_establishment::parse_encapsulation(node, false)
            .ok()
            .map(|parsed| Self::Encapsulation {
                algorithm: parsed.algorithm,
                ciphertext: parsed.ciphertext().to_vec(),
            })
    }

    /// Whether this is the encapsulation `descriptor` the core reads.
    pub(super) fn is_encapsulation(
        &self,
        descriptor: &xml_sec::key_establishment::EncapsulationMechanism,
    ) -> bool {
        matches!(self, Self::Encapsulation { algorithm, ciphertext }
            if *algorithm == descriptor.algorithm && *ciphertext == descriptor.ciphertext)
    }
}

/// A key's element and the octets it yielded.
pub(super) struct KeySource {
    /// The element the key came from.
    pub(super) descriptor: Descriptor,
    key: Zeroizing<Vec<u8>>,
}

impl KeySource {
    /// `descriptor` with the octets of `key`; `None` when it holds none.
    ///
    /// # Safety
    /// `key` is a key.
    unsafe fn new(descriptor: Descriptor, key: *mut XmlSecKey) -> Option<Self> {
        // SAFETY: by the caller's contract.
        let key = Zeroizing::new(unsafe { octets(key) }?.to_vec());
        Some(Self { descriptor, key })
    }

    /// Whether `key` holds the octets this source yielded: a later child of
    /// a read that does not stop on the key may have replaced them.
    pub(super) fn yielded(&self, key: &[u8]) -> bool {
        self.key.as_slice() == key
    }

    /// Whether this source yielded the whole key a cipher holds as `held`: a
    /// lookup may return another key than the one it read, and a callback
    /// may replace it.
    pub(super) fn yielded_held(&self, held: &HeldKey) -> bool {
        self.key
            .strip_prefix(held.cipher.as_slice())
            .is_some_and(|rest| rest == held.rest.as_slice())
    }
}

/// The source by which the element `node` yielded `key`, the element read by
/// `parse` under the decryption policy of the read with `ctx`; `None` when
/// that read pins no revision or the element binds its key to nothing. An
/// element that policy refuses to project is recorded as unread: its key may
/// be bound, so it does not pass for an unbound one.
///
/// # Safety
/// `ctx` is an initialized context; `node` a live node; `key` a key.
pub(super) unsafe fn of(
    ctx: *mut XmlSecKeyInfoCtx,
    node: *mut XmlNode,
    key: *mut XmlSecKey,
    parse: Parse,
) -> Option<KeySource> {
    // SAFETY: by the caller's contract.
    unsafe { KeySource::new(describe(ctx, node, parse)?, key) }
}

/// Reads a descriptor from its element.
type Parse = fn(Node<'_, '_>, &DecryptionPolicy) -> Option<Descriptor>;

/// What the element `node` says of its key, as [`of`] reads it.
///
/// # Safety
/// `ctx` is an initialized context; `node` a live node.
unsafe fn describe(
    ctx: *const XmlSecKeyInfoCtx,
    node: *mut XmlNode,
    parse: Parse,
) -> Option<Descriptor> {
    // SAFETY: by the caller's contract.
    unsafe {
        let pinned = policy::pinned((*ctx).reserved0)?;
        let operation = pinned.of(Side::Decrypt);
        with_document_policy!(operation, |policy| {
            xml_sec_libxml2::document::subtree(node, policy).map_or(
                Some(Descriptor::Unread),
                |document| {
                    document
                        .with_view(|view| parse(view.document().root_element(), &pinned.decryption))
                },
            )
        })
    }
}

/// The octets of `key`'s binary value; `None`, unreported, when it holds
/// none: a private key is no failure here, and its object's layout is not a
/// binary value's however large it is.
///
/// # Safety
/// `key` is a key that outlives the octets, unchanged.
pub(super) unsafe fn octets<'k>(key: *mut XmlSecKey) -> Option<&'k [u8]> {
    // SAFETY: by the caller's contract; a key's value is null or key data of
    // a klass, and symmetric data of at least the binary size is binary.
    unsafe {
        let value = key.as_ref()?.value;
        let klass = value.as_ref()?.id.as_ref()?;
        if klass.obj_size < BINARY_SIZE || klass.get_type?(value) & TYPE_SYMMETRIC == 0 {
            return None;
        }
        let buffer = xmlSecKeyDataBinaryValueGetBuffer(value);
        let data = xmlSecBufferGetData(buffer);
        (!data.is_null()).then(|| std::slice::from_raw_parts(data, xmlSecBufferGetSize(buffer)))
    }
}

/// An element whose key a read is about to take.
pub(super) struct Candidate {
    /// What the element says, if anything binds its key; nothing yet while
    /// `unread` holds the element.
    descriptor: Option<Descriptor>,
    /// The element to read once it yields a key: only a policy that requires
    /// a list to admit the key has it read ahead.
    unread: Option<(*mut XmlNode, Parse)>,
}

impl Candidate {
    /// The element `node`, unless the policy keeps its key from the element
    /// the read with `ctx` is for: the core reads the list. A read passes over
    /// such an element without recovering its key and goes on to the next, as
    /// the core goes on to the next key source. An element the policy left
    /// unread is withheld while the policy requires a list to name what a key
    /// opens; a read for no decryption withholds nothing.
    ///
    /// # Safety
    /// `ctx` is an initialized context; `node` a live node that outlives the
    /// candidate.
    pub(super) unsafe fn admitted(
        ctx: *const XmlSecKeyInfoCtx,
        node: *mut XmlNode,
        parse: Parse,
    ) -> Option<Self> {
        // SAFETY: by the caller's contract; the slot is null or a pin.
        let (pinned, target) = unsafe {
            let slot = (*ctx).reserved0;
            (policy::pinned(slot), policy::opens(slot))
        };
        match (pinned, target) {
            (Some(pinned), Some((target, document)))
                if pinned.decryption.reference_list_association
                    == ReferenceListAssociation::Required =>
            {
                // SAFETY: by the caller's contract.
                let descriptor = unsafe { describe(ctx, node, parse) };
                descriptor
                    .as_ref()
                    .is_none_or(|descriptor| {
                        admits(descriptor, target, document, &pinned.decryption)
                    })
                    .then_some(Self {
                        descriptor,
                        unread: None,
                    })
            }
            // `Preferred` keeps no key from the element, and this read stops
            // on the first child that yields one, as libxmlsec1 does: a later
            // child whose list names the element is not looked for, because
            // its key would not open content encrypted under the first.
            _ => Some(Self {
                descriptor: None,
                unread: Some((node, parse)),
            }),
        }
    }

    /// The source by which the element yielded `key`, as [`of`] gives it.
    ///
    /// # Safety
    /// `ctx` is the context the candidate was admitted under; `key` a key.
    pub(super) unsafe fn yielded(
        self,
        ctx: *const XmlSecKeyInfoCtx,
        key: *mut XmlSecKey,
    ) -> Option<KeySource> {
        // SAFETY: by the caller's contract.
        unsafe {
            let descriptor = match self.unread {
                Some((node, parse)) => describe(ctx, node, parse),
                None => self.descriptor,
            }?;
            KeySource::new(descriptor, key)
        }
    }
}

/// Whether `descriptor` lets its key open `target`, an element of `document`,
/// under a `policy` that requires a list to name what a key opens.
fn admits(
    descriptor: &Descriptor,
    target: *mut XmlNode,
    document: &policy::ReadDocument,
    policy: &DecryptionPolicy,
) -> bool {
    let references = match descriptor.binding() {
        Binding::Unbound => return true,
        Binding::Unknown => return false,
        Binding::To(references) => references,
    };
    // The references resolve in the element's own document; one that cannot
    // be read names nothing. The tree carries the IDs the application
    // registered, so no attribute is registered beside them.
    document
        .with_element(target, policy, |target| {
            references.admits(target, policy, &[])
        })
        .unwrap_or(false)
}

/// Makes `source` the one the read with `ctx` recorded, forgetting an
/// earlier one; with none, the read records nothing.
///
/// # Safety
/// `ctx` is an initialized context.
pub(super) unsafe fn record(ctx: *mut XmlSecKeyInfoCtx, source: Option<KeySource>) {
    // SAFETY: by the caller's contract.
    unsafe {
        forget(ctx);
        if let Some(source) = source {
            (*ctx).reserved1 = Box::into_raw(Box::new(source)).cast();
        }
    }
}

/// Forgets the source the read with `ctx` recorded.
///
/// # Safety
/// `ctx` is an initialized context.
pub(crate) unsafe fn forget(ctx: *mut XmlSecKeyInfoCtx) {
    // SAFETY: by the caller's contract; the slot is null or a recorded
    // source, released once.
    unsafe {
        let slot = (*ctx).reserved1;
        if !slot.is_null() {
            drop(Box::from_raw(slot.cast::<KeySource>()));
            (*ctx).reserved1 = std::ptr::null_mut();
        }
    }
}

/// The ML-KEM `EncryptedKey` the read or write with `ctx` recorded `key`'s
/// octets by, taken from it: the parameter set and ciphertext a signature
/// operation hands the core with that key. `None` when it recorded no
/// encapsulation, or another key's octets.
///
/// # Safety
/// `ctx` is an initialized context; `key` is null or a key.
pub(crate) unsafe fn take_encapsulation(
    ctx: *mut XmlSecKeyInfoCtx,
    key: *mut XmlSecKey,
) -> Option<(KeyEncapsulationAlgorithm, Vec<u8>)> {
    // SAFETY: by the caller's contract.
    unsafe {
        let source = take(ctx)?;
        if key.is_null() || !octets(key).is_some_and(|key| source.yielded(key)) {
            return None;
        }
        match source.descriptor {
            Descriptor::Encapsulation {
                algorithm,
                ciphertext,
            } => Some((algorithm, ciphertext)),
            Descriptor::Derived(_)
            | Descriptor::Agreement(_)
            | Descriptor::Listed(_)
            | Descriptor::Unread => None,
        }
    }
}

/// The source the read with `ctx` recorded, taken from it.
///
/// # Safety
/// `ctx` is an initialized context.
pub(super) unsafe fn take(ctx: *mut XmlSecKeyInfoCtx) -> Option<Box<KeySource>> {
    // SAFETY: by the caller's contract; the slot is null or a recorded
    // source, whose ownership moves to the caller.
    unsafe {
        let slot = std::mem::replace(&mut (*ctx).reserved1, std::ptr::null_mut());
        (!slot.is_null()).then(|| Box::from_raw(slot.cast::<KeySource>()))
    }
}
