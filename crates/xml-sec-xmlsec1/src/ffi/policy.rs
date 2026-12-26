//! The policy under which the library's own work runs: the snapshots the
//! document tree publishes ([`xml_sec_libxml2::policy`]), so a chain the
//! caller executes and the documents it works on are bounded by the same
//! budgets and XML input rules as a core operation, and sign and verify
//! under its algorithm, key and HMAC rules.

use std::cell::{Cell, RefCell};
use std::ffi::{c_char, c_uint, c_void};
use std::rc::Rc;
use std::sync::Arc;

use super::errors::{self, Here};
use super::tree::{XmlNode, nodes};

use xml_sec::document::external::ExternalNode;
use xml_sec::{Node, XmlDocument};

use xml_sec::policy::{
    DecryptionPolicy, EncryptionPolicy, LibxmlsecContextLimits, ResourcePolicy, SigningPolicy,
    VerificationPolicy,
};
use xml_sec::xmldsig::{ExternalUriLocation, UriTypeSet};

/// The current verification snapshot; `None` when it cannot be compiled.
pub(crate) fn verification() -> Option<Arc<VerificationPolicy>> {
    xml_sec_libxml2::policy::library()
}

/// [`verification`] for the entry point at `here`, which reports the
/// failure when the profile is unavailable.
pub(crate) fn verification_at(here: Here) -> Option<Arc<VerificationPolicy>> {
    let policy = verification();
    if policy.is_none() {
        errors::policy_unavailable(here);
    }
    policy
}

/// One revision of both snapshots, pinned for one operation: a `KeyInfo` read
/// or a run of a transform context reads every policy value from it, so a
/// republish during the operation never changes the rules under it.
#[derive(Clone)]
pub(crate) struct Pinned {
    pub(crate) verification: Arc<VerificationPolicy>,
    pub(crate) signing: Arc<SigningPolicy>,
    pub(crate) encryption: Arc<EncryptionPolicy>,
    pub(crate) decryption: Arc<DecryptionPolicy>,
}

impl Pinned {
    /// The current revision, reported at `here` when the profile is
    /// unavailable.
    pub(crate) fn current(here: Here) -> Option<Self> {
        let Some(snapshots) = xml_sec_libxml2::policy::snapshots() else {
            errors::policy_unavailable(here);
            return None;
        };
        Some(Self {
            verification: snapshots.verification,
            signing: snapshots.signing,
            encryption: snapshots.encryption,
            decryption: snapshots.decryption,
        })
    }

    /// The snapshot of this revision that governs work on `side`.
    pub(crate) fn of(&self, side: Side) -> OperationPolicy<'_> {
        match side {
            Side::Verify => OperationPolicy::Verify(&self.verification),
            Side::Sign => OperationPolicy::Sign(&self.signing),
            Side::Encrypt => OperationPolicy::Encrypt(&self.encryption),
            Side::Decrypt => OperationPolicy::Decrypt(&self.decryption),
        }
    }
}

/// The operation a run of a transform chain serves, as libxmlsec1 marks each
/// transform with its operation: signing when one of its transforms signs (a
/// signature method, or a reference's digest method set to sign), encryption
/// or decryption when its cipher, wrap or transport does, verification
/// otherwise.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Side {
    Verify,
    Sign,
    Encrypt,
    Decrypt,
}

/// The snapshot of one side of a pinned revision.
#[derive(Clone, Copy)]
pub(crate) enum OperationPolicy<'a> {
    Verify(&'a VerificationPolicy),
    Sign(&'a SigningPolicy),
    Encrypt(&'a EncryptionPolicy),
    Decrypt(&'a DecryptionPolicy),
}

impl<'a> OperationPolicy<'a> {
    /// Whether `other` is this very snapshot: the same side of the same
    /// published revision.
    pub(crate) fn same(self, other: OperationPolicy<'_>) -> bool {
        match (self, other) {
            (Self::Verify(a), OperationPolicy::Verify(b)) => std::ptr::eq(a, b),
            (Self::Sign(a), OperationPolicy::Sign(b)) => std::ptr::eq(a, b),
            (Self::Encrypt(a), OperationPolicy::Encrypt(b)) => std::ptr::eq(a, b),
            (Self::Decrypt(a), OperationPolicy::Decrypt(b)) => std::ptr::eq(a, b),
            _ => false,
        }
    }

    /// The resource ceilings of the operation.
    pub(crate) fn resources(self) -> &'a ResourcePolicy {
        match self {
            Self::Verify(policy) => &policy.resources,
            Self::Sign(policy) => &policy.resources,
            Self::Encrypt(policy) => &policy.resources,
            Self::Decrypt(policy) => &policy.resources,
        }
    }

    /// The key derivation, agreement and encapsulation rules of the
    /// operation.
    pub(crate) fn key_establishment(self) -> &'a xml_sec::policy::KeyEstablishmentPolicy {
        match self {
            Self::Verify(policy) => &policy.key_establishment,
            Self::Sign(policy) => &policy.key_establishment,
            Self::Encrypt(policy) => &policy.key_establishment,
            Self::Decrypt(policy) => &policy.key_establishment,
        }
    }

    /// How the operation reads a key name element.
    pub(crate) fn key_names(self) -> xml_sec::policy::KeyNameSemantics {
        match self {
            Self::Verify(policy) => policy.xml.key_names,
            Self::Sign(policy) => policy.xml.key_names,
            Self::Encrypt(policy) => policy.xml.key_names,
            Self::Decrypt(policy) => policy.xml.key_names,
        }
    }

    /// What the operation takes an empty `X509Data` value for.
    pub(crate) fn empty_x509_values(self) -> xml_sec::policy::EmptyX509Values {
        match self {
            Self::Verify(policy) => policy.xml.empty_x509_values,
            Self::Sign(policy) => policy.xml.empty_x509_values,
            Self::Encrypt(policy) => policy.xml.empty_x509_values,
            Self::Decrypt(policy) => policy.xml.empty_x509_values,
        }
    }

    /// What the operation takes an `InclusiveNamespaces` without
    /// `PrefixList` for.
    pub(crate) fn absent_prefix_list(self) -> xml_sec::policy::AbsentPrefixList {
        match self {
            Self::Verify(policy) => policy.xml.absent_prefix_list,
            Self::Sign(policy) => policy.xml.absent_prefix_list,
            Self::Encrypt(policy) => policy.xml.absent_prefix_list,
            Self::Decrypt(policy) => policy.xml.absent_prefix_list,
        }
    }

    /// The URI-class permissions of the operation.
    fn uris(self) -> xml_sec::policy::UriPolicy {
        match self {
            Self::Verify(policy) => policy.uris,
            Self::Sign(policy) => policy.uris,
            Self::Encrypt(policy) => policy.uris,
            Self::Decrypt(policy) => policy.uris,
        }
    }

    /// The URI classes the operation admits for a signature's references, a
    /// `CipherReference` or the resource an encryption reads by URI.
    pub(crate) fn references(self) -> UriTypeSet {
        self.uris().references
    }

    /// The URI classes the operation admits for a `RetrievalMethod` of the
    /// key it reads.
    pub(crate) fn retrieval_methods(self) -> UriTypeSet {
        self.uris().retrieval_methods
    }

    /// The URI classes the operation admits for a `KeyInfoReference` of the
    /// key it reads.
    pub(crate) fn key_info_references(self) -> UriTypeSet {
        self.uris().key_info_references
    }
}

/// The limits a context starts with. They only narrow the pinned policy, as
/// [`narrow`] applies them, and the caller sets its own.
pub(crate) const CONTEXT_LIMITS: LibxmlsecContextLimits = LibxmlsecContextLimits::INITIAL;

/// The `xmlSecTransformUriType` mask of the URI classes a context starts with.
pub(crate) const CONTEXT_URIS: c_uint = {
    let uris = CONTEXT_LIMITS.uris;
    let mut mask = 0;
    if uris.allows_empty() {
        mask |= 0x0001; // xmlSecTransformUriTypeEmpty
    }
    if uris.allows_same_document() {
        mask |= 0x0002; // xmlSecTransformUriTypeSameDocument
    }
    if uris.allows_location(ExternalUriLocation::Local) {
        mask |= 0x0004; // xmlSecTransformUriTypeLocal
    }
    if uris.allows_location(ExternalUriLocation::Remote) {
        mask |= 0x0008; // xmlSecTransformUriTypeRemote
    }
    mask
};

/// Narrows the policy's `limit` to `own`, a context's own value of it: zero
/// sets none, and a larger one never widens the policy.
pub(crate) fn narrow(limit: &mut usize, own: usize) {
    if own != 0 {
        *limit = (*limit).min(own);
    }
}

/// `$body` with `$policy` bound to the snapshot `$operation` selects, typed
/// as that policy, for a call that takes `&impl XmlDocumentPolicy`.
macro_rules! with_document_policy {
    ($operation:expr, |$policy:ident| $body:expr) => {
        match $operation {
            $crate::ffi::policy::OperationPolicy::Verify($policy) => $body,
            $crate::ffi::policy::OperationPolicy::Sign($policy) => $body,
            $crate::ffi::policy::OperationPolicy::Encrypt($policy) => $body,
            $crate::ffi::policy::OperationPolicy::Decrypt($policy) => $body,
        }
    };
}
pub(crate) use with_document_policy;

/// What one operation has spent of the policy's per-operation budgets,
/// carried from one transform run it drives to the next, as the core
/// charges one budget across a whole operation.
#[derive(Clone, Copy, Default)]
pub(crate) struct Spent {
    pub(crate) base64_input: usize,
    pub(crate) base64_output: usize,
    /// Octets read from external resources through the input callbacks.
    pub(crate) external_resources: usize,
    /// Octets handed to the XML parser, of `max_xml_parse_work_bytes`.
    pub(crate) xml_parse: usize,
    /// Octets the operation's stylesheets resolved `xml:base` values into,
    /// of `max_xml_base_resolution_bytes`.
    pub(crate) xml_base: usize,
    /// How the core ended the operation's external reads.
    pub(crate) reads_ended: xml_sec::xmldsig::ReadsEnded,
    /// `XPath` expressions evaluated, of `max_xpath_expressions`.
    pub(crate) xpath_expressions: usize,
    /// What the operation's stylesheets spent of `max_xslt_work` and
    /// `max_xslt_output_bytes`.
    pub(crate) xslt: xml_sec::xmldsig::XsltUsage,
    /// The key derivation work reserved of the key establishment limits.
    pub(crate) key_establishment: xml_sec::key_establishment::KeyEstablishmentUsage,
    /// The limit that refused work of the operation: its budget is spent,
    /// so the operation ends wherever its parts hand it back.
    pub(crate) refused_by: Option<super::transforms::ctx::Limit>,
    /// The side of the operation that uses the keys its `KeyInfo` reads
    /// find, fixed by its outermost read and handed to nested ones.
    pub(crate) serves: Option<Side>,
    /// The bytes the caller added to the operation's context, which its
    /// nested reads take in place of the input callbacks.
    pub(crate) supplied: Option<super::resources::SuppliedBytes>,
}

/// The key candidates one `KeyInfo` read has inspected of the policy's
/// `max_key_candidates`, across every key-store search it makes.
#[derive(Clone, Copy)]
pub(crate) struct KeyCandidates {
    pub(crate) inspected: usize,
    /// A search was refused for the allowance; the read fails rather than
    /// taking the refusal for a missing key.
    pub(crate) exhausted: bool,
    /// The `max_key_candidates` of the operation the read is a part of, which
    /// bounds the read with its own; unbounded for a read of its own.
    operation_max: usize,
}

impl Default for KeyCandidates {
    fn default() -> Self {
        Self {
            inspected: 0,
            exhausted: false,
            operation_max: usize::MAX,
        }
    }
}

impl KeyCandidates {
    /// These candidates, read as a part of an operation whose policy allows
    /// `max`.
    pub(crate) fn within(self, max: usize) -> Self {
        Self {
            operation_max: self.operation_max.min(max),
            ..self
        }
    }

    /// Charges one more candidate within `max`, the read's allowance, and the
    /// operation's; refused, marked exhausted and reported for `object` at
    /// `here` once either is spent.
    pub(crate) fn charge(&mut self, max: usize, here: Here, object: *const c_char) -> bool {
        let max = max.min(self.operation_max);
        if self.inspected >= max {
            self.exhausted = true;
            errors::limit_exceeded(here, object, "max_key_candidates", max);
            return false;
        }
        // Below `max`, so the count cannot overflow.
        self.inspected += 1;
        true
    }
}

/// What a context's reserved slot holds during an operation: its policy
/// revision and what its runs have spent so far.
struct Operation {
    pinned: Pinned,
    spent: Cell<Spent>,
    key_candidates: Cell<KeyCandidates>,
    /// The element a `KeyInfo` read finds the decryption key of; null for
    /// any other read.
    opens: Cell<*mut XmlNode>,
    /// The document that element's references resolve in.
    document: ReadDocument,
}

/// The document a `KeyInfo` read resolves `ReferenceList` entries in,
/// projected once however many key elements ask: a read and the reads nested
/// in it share it, as the core reads one document for a whole operation. The
/// IDs are those the document had when the first list was looked at.
#[derive(Clone, Default)]
pub(crate) struct ReadDocument(Rc<RefCell<Option<Projection>>>);

/// A document's slot and what the policy let of it be projected.
type Projection = (usize, Option<XmlDocument>);

impl ReadDocument {
    /// What `work` tells of the element `target` in its document, read under
    /// `policy`; `None` when the document or the element cannot be read.
    pub(crate) fn with_element<R>(
        &self,
        target: *mut XmlNode,
        policy: &DecryptionPolicy,
        work: impl FnOnce(Node<'_, '_>) -> R,
    ) -> Option<R> {
        let (slot, target_node) = nodes::tree_node(target)?;
        let mut held = self.0.borrow_mut();
        // A nested read may be for an element of another document, one a
        // RetrievalMethod brought in.
        let projection = match held.take().filter(|(of, _)| *of == slot) {
            Some(projection) => projection,
            None => (
                slot,
                xml_sec_libxml2::document::snapshot(target, policy)
                    .ok()
                    .map(|(document, _)| document),
            ),
        };
        let (_, document) = held.insert(projection);
        document.as_ref()?.with_view(|view| {
            view.node_of_external(ExternalNode::from(target_node))
                .map(work)
        })
    }
}

/// A pin in a context's reserved slot for one call: the outermost call of an
/// operation pins the current revision and its guard releases it on return,
/// unwinding included; nested calls find the pin and leave it.
pub(crate) struct SlotPin {
    slot: *mut *mut c_void,
    owned: bool,
}

impl SlotPin {
    /// Pins the current revision into `slot` unless it holds one.
    ///
    /// # Safety
    /// `slot` is a context's reserved slot, null or a pin, that outlives
    /// the guard.
    pub(crate) unsafe fn hold(slot: *mut *mut c_void, here: Here) -> Option<Self> {
        // SAFETY: by the caller's contract.
        unsafe {
            if !(*slot).is_null() {
                return Some(Self { slot, owned: false });
            }
            Some(Self::hold_pinned(
                slot,
                Pinned::current(here)?,
                Spent::default(),
                KeyCandidates::default(),
            ))
        }
    }

    /// Pins `pinned` into `slot` unless it holds a pin, so the read sees the
    /// revision of the operation that makes it and counts on from `spent`
    /// and `candidates`, what that operation spent before it.
    ///
    /// # Safety
    /// As for [`SlotPin::hold`].
    pub(crate) unsafe fn hold_pinned(
        slot: *mut *mut c_void,
        pinned: Pinned,
        spent: Spent,
        candidates: KeyCandidates,
    ) -> Self {
        // SAFETY: by the caller's contract.
        unsafe {
            if !(*slot).is_null() {
                return Self { slot, owned: false };
            }
            let operation = Operation {
                pinned,
                spent: Cell::new(spent),
                key_candidates: Cell::new(candidates),
                opens: Cell::new(std::ptr::null_mut()),
                document: ReadDocument::default(),
            };
            *slot = Box::into_raw(Box::new(operation)).cast();
        }
        Self { slot, owned: true }
    }

    /// Makes the read under this pin share the document of the read pinned in
    /// `outer`, the one it is nested in, if there is one.
    ///
    /// # Safety
    /// `outer` is null or a pin.
    pub(crate) unsafe fn sharing_document(self, outer: *mut c_void) -> Self {
        // SAFETY: by the caller's contract; the slot holds a pin while the
        // guard lives, and only an owned one is this read's own.
        unsafe {
            if self.owned
                && let Some(outer) = outer.cast::<Operation>().as_ref()
            {
                let document = outer.document.clone();
                (*(*self.slot).cast::<Operation>()).document = document;
            }
        }
        self
    }

    /// Makes the read under this pin one for the key that decrypts `target`,
    /// so it passes over a key the policy keeps from `target`.
    ///
    /// # Safety
    /// `target` is a live node that outlives the pin.
    pub(crate) unsafe fn opening(self, target: *mut XmlNode) -> Self {
        // SAFETY: the slot holds a pin while the guard lives.
        if let Some(operation) = unsafe { (*self.slot).cast::<Operation>().as_ref() } {
            operation.opens.set(target);
        }
        self
    }
}

impl Drop for SlotPin {
    fn drop(&mut self) {
        if self.owned {
            // SAFETY: the slot holds the pin `hold` boxed and nothing else
            // released it.
            unsafe { release(self.slot) };
        }
    }
}

/// Frees the pin in `slot`, if any, and empties it.
///
/// # Safety
/// `slot` is a context's reserved slot, null or a pin.
pub(crate) unsafe fn release(slot: *mut *mut c_void) {
    // SAFETY: by the caller's contract.
    unsafe {
        if !(*slot).is_null() {
            drop(Box::from_raw((*slot).cast::<Operation>()));
            *slot = std::ptr::null_mut();
        }
    }
}

/// The policy revision the pin in `slot` holds, if any.
///
/// # Safety
/// `slot` is null or a pin that outlives the borrow.
pub(crate) unsafe fn pinned<'a>(slot: *mut c_void) -> Option<&'a Pinned> {
    // SAFETY: by the caller's contract.
    unsafe { slot.cast::<Operation>().as_ref() }.map(|operation| &operation.pinned)
}

/// The element the read pinned in `slot` finds the decryption key of, if it
/// reads for one, and the document its references resolve in.
///
/// # Safety
/// `slot` is null or a pin that outlives the borrow.
pub(crate) unsafe fn opens<'a>(slot: *mut c_void) -> Option<(*mut XmlNode, &'a ReadDocument)> {
    // SAFETY: by the caller's contract.
    unsafe { slot.cast::<Operation>().as_ref() }
        .map(|operation| (operation.opens.get(), &operation.document))
        .filter(|(target, _)| !target.is_null())
}

/// What the operation pinned in `slot` has spent so far, if one is pinned.
///
/// # Safety
/// As for [`pinned`].
pub(crate) unsafe fn spent<'a>(slot: *mut c_void) -> Option<&'a Cell<Spent>> {
    // SAFETY: by the caller's contract.
    unsafe { slot.cast::<Operation>().as_ref() }.map(|operation| &operation.spent)
}

/// The key candidates the operation pinned in `slot` has inspected, if one
/// is pinned.
///
/// # Safety
/// As for [`pinned`].
pub(crate) unsafe fn key_candidates<'a>(slot: *mut c_void) -> Option<&'a Cell<KeyCandidates>> {
    // SAFETY: by the caller's contract.
    unsafe { slot.cast::<Operation>().as_ref() }.map(|operation| &operation.key_candidates)
}

/// `xsPolicyRestrict`: narrows the library's published snapshots by profile
/// `profile` of the `xml-sec-config` document in the `dataSize` bytes at
/// `data`, every operation's in one republish. Each call narrows what the
/// previous ones left; nothing widens the `XmlSecCompatible` ceiling, and a
/// context's enabled transforms and key data narrow further on top. Returns 0,
/// or -1 after a report, publishing nothing.
///
/// # Safety
/// `data` holds `size` bytes; `profile` is a NUL-terminated string.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xsPolicyRestrict(
    data: *const u8,
    size: usize,
    profile: *const c_char,
) -> std::ffi::c_int {
    super::contain(-1, || {
        let here = super::errors::here!("xsPolicyRestrict");
        for (failed, expression) in [
            (data.is_null(), c"data != NULL"),
            (size == 0, c"dataSize > 0"),
            (profile.is_null(), c"profile != NULL"),
        ] {
            if failed {
                errors::assertion(here, expression);
                return -1;
            }
        }
        // SAFETY: the caller's `size` bytes and string.
        let (bytes, name) = unsafe {
            (
                std::slice::from_raw_parts(data, size),
                std::ffi::CStr::from_ptr(profile),
            )
        };
        let refuse = |message: &str| {
            errors::report(
                here,
                std::ptr::null(),
                std::ptr::null(),
                errors::R_INVALID_DATA,
                message,
            );
            -1
        };
        let Ok(name) = name.to_str() else {
            return refuse("the profile name is not UTF-8");
        };
        let config = match xml_sec_config::Configuration::from_reader(
            bytes,
            xml_sec_config::LoadLimits::default(),
        ) {
            Ok(config) => config,
            Err(error) => return refuse(&error.to_string()),
        };
        // The deployment's layer stays in force: every later setter's
        // snapshots are narrowed by it again before they are published.
        let name = name.to_owned();
        let restriction = Arc::new(move |own: &xml_sec_libxml2::policy::Snapshots| {
            restricted(&config, &name, own)
        });
        match xml_sec_libxml2::policy::restrict(restriction) {
            Some(Ok(())) => 0,
            Some(Err(error)) => refuse(&error),
            None => {
                errors::policy_unavailable(here);
                -1
            }
        }
    })
}

/// The snapshots of `current` narrowed by profile `name` of `config`, and
/// compiled by the core as any composed policy is. The composition only
/// intersects, so the result is the library's ceiling or less.
fn restricted(
    config: &xml_sec_config::Configuration,
    name: &str,
    current: &xml_sec_libxml2::policy::Snapshots,
) -> Result<xml_sec_libxml2::policy::Snapshots, String> {
    use xml_sec::policy::{PolicyCompileContext, PolicyCompiler, PolicyProfile, PolicySet};
    let ceiling = PolicySet {
        verification: Some(VerificationPolicy::clone(&current.verification)),
        signing: Some(SigningPolicy::clone(&current.signing)),
        encryption: Some(EncryptionPolicy::clone(&current.encryption)),
        decryption: Some(DecryptionPolicy::clone(&current.decryption)),
    };
    let compiler = PolicyCompiler::from_policies(
        PolicyProfile::XmlSecCompatible,
        xml_sec::provider::default_provider(),
        ceiling,
    );
    // The library's runs resolve external URIs from caller-supplied bytes
    // and receive no expected targets, as its own ceiling was compiled.
    let context = PolicyCompileContext {
        external_resources: true,
        target_evidence: false,
    };
    let policies = config
        .restrict(name, compiler)
        .map_err(|error| error.to_string())?
        .compile(&context)
        .map_err(|error| error.to_string())?;
    let (Some(verification), Some(signing), Some(encryption), Some(decryption)) = (
        policies.verification(),
        policies.signing(),
        policies.encryption(),
        policies.decryption(),
    ) else {
        return Err(format!(
            "profile {name} disables an operation the library runs"
        ));
    };
    Ok(xml_sec_libxml2::policy::Snapshots {
        verification: Arc::new(verification.clone()),
        signing: Arc::new(signing.clone()),
        encryption: Arc::new(encryption.clone()),
        decryption: Arc::new(decryption.clone()),
    })
}

#[cfg(test)]
mod tests;

/// Publishes the current snapshots with the edits applied, as a libxmlsec1
/// setter of a policy value does; `None` when the profile cannot be
/// compiled.
pub(crate) fn republish(
    edit_verification: impl FnOnce(&mut VerificationPolicy),
    edit_signing: impl FnOnce(&mut SigningPolicy),
) -> Option<()> {
    xml_sec_libxml2::policy::republish(edit_verification, edit_signing)
}
