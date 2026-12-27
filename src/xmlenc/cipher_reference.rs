//! Source-anchored `XMLEnc` `CipherReference` processing.

use std::collections::BTreeMap;

use crate::xml::dom::Node;
use crate::xmldsig::transforms::{
    TransformExecutionBudget, TransformOptions, XPathSignatureParseBudget,
    execute_reference_transforms_with_budget, parse_reference_transforms_with_budget,
};
use crate::xmldsig::uri::ExternalResourceContext;

use super::types::{XMLENC_NS, XmlEncError};

pub(super) fn parse_reference<'doc>(
    node: Node<'doc, '_>,
    resources: &crate::policy::ResourcePolicy,
    budget: &mut XPathSignatureParseBudget,
) -> Result<(&'doc str, Vec<crate::xmldsig::transforms::Transform>), XmlEncError> {
    if !node.has_tag_name((XMLENC_NS, "CipherReference")) {
        return Err(XmlEncError::InvalidStructure(
            "expected xenc:CipherReference".into(),
        ));
    }
    let uri = node
        .attribute("URI")
        .ok_or(XmlEncError::MissingRequired("CipherReference URI"))?;
    if uri.len() > resources.max_encryption_metadata_bytes {
        return Err(crate::policy::PolicyViolation::ResourceLimit {
            resource: crate::policy::resource_name::ENCRYPTION_METADATA_BYTES,
            maximum: resources.max_encryption_metadata_bytes,
            actual: uri.len(),
        }
        .into());
    }
    let mut container = None;
    for child in node.children() {
        if child.is_comment() || child.is_pi() {
            continue;
        }
        if child.is_text()
            && child.text().is_some_and(|text| {
                text.bytes()
                    .all(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
            })
        {
            continue;
        }
        if !child.has_tag_name((XMLENC_NS, "Transforms")) || container.is_some() {
            return Err(XmlEncError::InvalidStructure(
                "CipherReference permits only one xenc:Transforms child".into(),
            ));
        }
        container = Some(child);
    }
    // XMLEnc 1.1 section 3.3.1 changes the container namespace but preserves
    // ds:Transform children and requires at least one when the container exists.
    // https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-CipherReference
    let transforms = match container {
        Some(container) => {
            let count = container.children().filter(Node::is_element).count();
            if count > resources.max_transforms_per_reference {
                return Err(crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::REFERENCE_TRANSFORMS,
                    maximum: resources.max_transforms_per_reference,
                    actual: count,
                }
                .into());
            }
            if count == 0 {
                return Err(XmlEncError::InvalidStructure(
                    "xenc:Transforms must contain a ds:Transform".into(),
                ));
            }
            parse_reference_transforms_with_budget(container, XMLENC_NS, budget)?
        }
        None => Vec::new(),
    };
    Ok((uri, transforms))
}

/// One operation's source-anchored ciphertext reference processor.
///
/// Resources are supplied by the caller; this processor performs no I/O. All
/// resolutions through this context share external-byte and transform budgets.
pub struct CipherReferenceContext<'a> {
    policy: &'a crate::policy::DecryptionPolicy,
    external: ExternalResourceContext<'a>,
    transforms: TransformExecutionBudget,
    parse: std::cell::RefCell<XPathSignatureParseBudget>,
    id_attributes: &'a [crate::IdAttributeRegistration],
    backend: crate::XmlBackend,
    operation: Option<&'a dyn ReferenceOperationGate>,
    /// The decryption reads no `EncryptedKey` recipient, so none of their
    /// `CipherReference`s is resolved, however the recipient was reached.
    recipients_declined: bool,
    callers: Option<&'a dyn crate::xmldsig::caller::CallerTransforms>,
    /// What `callers` implements, read once for the operation.
    admitted: Option<crate::xmldsig::transforms::AdmittedCallers>,
    /// The source the stylesheets of `CipherReference` chains read from.
    stylesheets: Option<&'a alloc::sync::Arc<dyn crate::xmldsig::StylesheetResources>>,
    /// Present while the operation lists what it needs instead of running:
    /// a resource the caller did not supply is recorded and read as absent.
    listing: Option<std::cell::RefCell<ResourceListing>>,
    /// The operation's document, if it only stands for one that was read
    /// without its tree.
    held: Option<&'a HeldDocument<'a>>,
}

/// The small document that stands for one that was read without its tree. It
/// holds the selected `EncryptedData`, except its ciphertext, and the
/// encrypted and derived keys outside it. Of all other elements it holds at
/// most the tags.
pub(super) struct HeldDocument<'a> {
    pub(super) document: &'a crate::XmlDomDocument<'a>,
    pub(super) encrypted: crate::NodeId,
    ciphertext: std::cell::RefCell<ContentOctets>,
}

/// The ciphertext or the plaintext of the content.
pub(super) enum ContentOctets {
    Held(Vec<u8>),
    /// That many octets are in the storage of what accepts the content.
    #[cfg(feature = "xml-backend-xmloxide")]
    Stored(usize),
}

impl Default for ContentOctets {
    fn default() -> Self {
        Self::Held(Vec::new())
    }
}

impl ContentOctets {
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Held(octets) => octets.len(),
            #[cfg(feature = "xml-backend-xmloxide")]
            Self::Stored(length) => *length,
        }
    }

    /// How long a plaintext in the same place may be.
    pub(super) fn max_plaintext(&self, resources: &crate::policy::ResourcePolicy) -> usize {
        match self {
            Self::Held(_) => resources.max_resident_plaintext_bytes(),
            #[cfg(feature = "xml-backend-xmloxide")]
            Self::Stored(_) => resources.max_encryption_plaintext_bytes,
        }
    }
}

#[cfg(feature = "xml-backend-xmloxide")]
impl<'a> HeldDocument<'a> {
    pub(super) fn new(
        document: &'a crate::XmlDomDocument<'a>,
        encrypted: crate::NodeId,
        ciphertext: ContentOctets,
    ) -> Self {
        Self {
            document,
            encrypted,
            ciphertext: ciphertext.into(),
        }
    }
}

impl HeldDocument<'_> {
    /// The octets of the `CipherValue` that the document leaves out.
    pub(super) fn take_ciphertext(&self) -> ContentOctets {
        self.ciphertext.take()
    }

    /// Whether `node` is in this document, not in one that a key was
    /// retrieved from.
    fn contains(&self, node: Node<'_, '_>) -> bool {
        core::ptr::eq(
            core::ptr::from_ref(node.document()).cast::<()>(),
            core::ptr::from_ref(self.document).cast(),
        )
    }

    /// Whether `target` has all the content it has in the document that was
    /// read.
    fn is_complete(&self, target: Node<'_, '_>) -> bool {
        target.ancestors().any(|node| {
            node.id() == self.encrypted
                || node.has_tag_name((XMLENC_NS, "EncryptedKey"))
                || node.has_tag_name((super::types::XMLENC11_NS, "DerivedKey"))
        })
    }
}

/// The external resources a listing found missing, and the element of the
/// operation's document each retrieved document was reached through.
#[derive(Default)]
pub(super) struct ResourceListing {
    pub(super) missing: Vec<MissingResource>,
    /// The instructions of the operation's document whose retrieved documents
    /// are being read, innermost last.
    reached_through: Vec<crate::NodeId>,
}

/// A retrieved key document: its bytes and the base its relative URIs
/// resolve against.
pub(super) type KeyDocument = (Vec<u8>, Option<String>);

/// One external resource a listing found missing.
pub(super) struct MissingResource {
    pub(super) kind: crate::xmldsig::ExternalResourceKind,
    pub(super) key: String,
    /// The element of the operation's document it is attributed to.
    pub(super) element: crate::NodeId,
    pub(super) through_retrieved: bool,
}

pub(super) trait ReferenceOperationGate {
    fn run_resource(
        &self,
        identity: &crate::operation::OperationResourceIdentity,
        action: &mut dyn FnMut() -> Result<Vec<u8>, XmlEncError>,
    ) -> Result<Vec<u8>, XmlEncError>;

    /// Record in the operation's audit a reference the policy let it resolve.
    fn record_reference(&self, uri: &str, transforms: &[crate::xmldsig::transforms::Transform]);
}

/// One lazily indexed source document, borrowed for this operation only.
pub(super) struct BoundCipherReferenceContext<'context, 'doc> {
    context: &'context CipherReferenceContext<'context>,
    document: &'doc crate::XmlDomDocument<'doc>,
    document_base: Option<&'doc str>,
    resolver: std::cell::OnceCell<crate::xmldsig::uri::UriReferenceResolver<'doc>>,
}

impl<'context: 'doc, 'doc> BoundCipherReferenceContext<'context, 'doc> {
    pub(super) fn resolver(&self) -> &crate::xmldsig::uri::UriReferenceResolver<'doc> {
        self.resolver.get_or_init(|| {
            self.context.external.bind(
                self.document,
                self.context.id_attributes,
                self.context.policy.transforms.same_document_id_semantics,
            )
        })
    }

    pub(super) fn resolve_parsed(
        &self,
        node: Node<'_, '_>,
        uri: &str,
        transforms: &[crate::xmldsig::transforms::Transform],
        xml_parse: &crate::document::XmlParseWorkBudget,
    ) -> Result<Vec<u8>, XmlEncError> {
        let bytes =
            self.resolve_reading(node, uri, transforms, ReferenceReading::Read(xml_parse))?;
        // Every CipherReference of a decryption, of its content or of any
        // EncryptedKey however it was reached, is resolved here.
        if let Some(operation) = self.context.operation {
            operation.record_reference(uri, transforms);
        }
        Ok(bytes)
    }

    /// Whether this context lists the operation's resources, which discards
    /// every ciphertext.
    pub(super) fn lists(&self) -> bool {
        self.context.listing.is_some()
    }

    /// Checks a ciphertext reference a listing discards the ciphertext of,
    /// as [`Self::resolve_parsed`] does before reading, and lists its
    /// resource when the caller has not supplied it. Its transforms are not
    /// run: the listing names what the operation reads, and a stylesheet in
    /// them reads nothing it lists.
    pub(super) fn check_parsed(
        &self,
        node: Node<'_, '_>,
        uri: &str,
        transforms: &[crate::xmldsig::transforms::Transform],
    ) -> Result<(), XmlEncError> {
        self.resolve_reading(node, uri, transforms, ReferenceReading::Checked)
            .map(drop)
    }

    fn resolve_reading(
        &self,
        node: Node<'_, '_>,
        uri: &str,
        transforms: &[crate::xmldsig::transforms::Transform],
        reading: ReferenceReading<'_>,
    ) -> Result<Vec<u8>, XmlEncError> {
        self.context.validate_reference_policy(uri, transforms)?;
        if !core::ptr::eq(node.document(), self.document) {
            return Err(XmlEncError::OperationPlan(
                "foreign CipherReference origin".into(),
            ));
        }
        self.context.admit_cipher_reference(node, uri, transforms)?;
        self.context.resolve_with_resolver(
            node,
            uri,
            transforms,
            reading,
            self.resolver(),
            self.document_base,
        )
    }
}

/// Whether a ciphertext reference is read, through its transforms, or only
/// checked for a listing that discards the ciphertext.
#[derive(Clone, Copy)]
enum ReferenceReading<'a> {
    Read(&'a crate::document::XmlParseWorkBudget),
    Checked,
}

impl<'a> CipherReferenceContext<'a> {
    pub(super) fn transform_parse_budget(&self) -> XPathSignatureParseBudget {
        // Descriptor capture and execution share the operation's XSLT allowance,
        // including key retrieval that recursively parses another resource.
        let mut budget = XPathSignatureParseBudget::for_execution(
            &self.policy.resources,
            self.policy.xml,
            self.policy.transforms.xslt_stylesheet_semantics,
            &self.transforms,
        );
        if let Some(admitted) = &self.admitted {
            budget.admit_callers(admitted.clone());
        }
        budget
    }

    /// Runs the transforms `callers` implements as steps of the operation's
    /// `CipherReference` and key retrieval chains; what they implement is
    /// read once, for every chain of the operation.
    pub(super) fn with_callers(
        mut self,
        callers: Option<&'a dyn crate::xmldsig::caller::CallerTransforms>,
    ) -> Self {
        self.admitted = callers.map(crate::xmldsig::transforms::AdmittedCallers::read);
        if let Some(admitted) = &self.admitted {
            self.parse.get_mut().admit_callers(admitted.clone());
        }
        self.callers = callers;
        self
    }

    pub(super) fn preflight_cipher_data(
        &self,
        cipher: &super::CipherData,
    ) -> Result<(), XmlEncError> {
        if self.operation.is_some()
            && let super::CipherData::Reference { uri, transforms } = cipher
        {
            self.validate_reference_policy(uri, transforms)?;
        }
        Ok(())
    }

    pub(super) fn validate_method(
        &self,
        method: &super::EncryptionMethod,
        content: bool,
        provider: &dyn crate::provider::CryptoProvider,
    ) -> Result<(), XmlEncError> {
        // Standalone parsing preserves descriptors even for algorithms the
        // selected provider cannot execute. Runtime parsing preflights work.
        if self.operation.is_none() {
            return Ok(());
        }
        if content {
            method.validate_structure()?;
            let algorithm = super::DataEncryptionAlgorithm::from_uri(&method.algorithm)?;
            crate::policy::check_content_algorithm(
                self.policy.data_algorithms.as_ref(),
                algorithm,
                "decryption",
            )?;
            provider.require_capability(crate::provider::ProviderCapability::Decrypt(algorithm))?;
            Ok(())
        } else {
            super::decrypt::validate_key_encryption_method_policy(method, self.policy).map(drop)
        }
    }

    pub(super) fn with_operation(mut self, operation: &'a dyn ReferenceOperationGate) -> Self {
        self.operation = Some(operation);
        self
    }
    /// For a decryption that reads no `EncryptedKey` recipient.
    pub(super) fn declining_recipients(mut self, declined: bool) -> Self {
        self.recipients_declined = declined;
        self
    }
    pub(super) fn recipients_declined(&self) -> bool {
        self.recipients_declined
    }
    pub(super) fn backend(&self) -> crate::XmlBackend {
        self.backend
    }
    /// The bytes and base of the key document `uri` names from `node`, a
    /// `kind` instruction whose URI class the caller already admitted;
    /// `None` when a listing recorded it as missing.
    #[expect(
        clippy::expect_used,
        reason = "an external URI was resolved above, or its resolution returned the error"
    )]
    pub(super) fn resolve_key_reference(
        &self,
        node: Node<'_, '_>,
        kind: crate::xmldsig::ExternalResourceKind,
        uri: &str,
        transforms: &[crate::xmldsig::transforms::Transform],
        document_base: Option<&str>,
        xml_parse: &crate::document::XmlParseWorkBudget,
    ) -> Result<Option<KeyDocument>, XmlEncError> {
        let external = !uri.is_empty() && !uri.starts_with('#');
        crate::xmldsig::transforms::validate_signing_transform_policy(
            external,
            transforms,
            self.policy.transforms.admission(),
        )?;
        if !external {
            // Transforms may ask for what surrounds the element.
            self.admit_key_target(node, uri, None)?;
        }
        let resolved = if external {
            Some(
                crate::c14n::xml_base::resolve_uri_from_node_with_document_base_with_budget(
                    node,
                    uri,
                    document_base,
                    self.transforms.xml_base_resolution(),
                )
                .map_err(|error| {
                    XmlEncError::InvalidStructure(format!("key retrieval XML Base: {error}"))
                })?,
            )
        } else {
            document_base.map(str::to_owned)
        };
        if let Some(key) = resolved.as_deref().filter(|_| external) {
            // The URI was admitted as written; its resolved location decides
            // (a relative URI under a remote xml:base is remote), as for a
            // signature's key references, before a listing names it or its
            // bytes are read.
            let allowed = match kind {
                crate::xmldsig::ExternalResourceKind::KeyInfoReference => {
                    self.policy.uris.key_info_references
                }
                _ => self.policy.uris.retrieval_methods,
            };
            if !allowed.allows_location(crate::xmldsig::ExternalUriLocation::of_read(
                key,
                self.external.plain_path_reading(),
            )) {
                return Err(crate::policy::PolicyViolation::Uri {
                    operation: "encryption key reference",
                    reason: "resolved key reference URI location is not permitted",
                }
                .into());
            }
            // Dereferencing refuses a fragment of an external key document
            // whatever the bytes, so a listing does not ask for them.
            crate::xmldsig::uri::refuse_external_fragment(key)?;
            if self.listed_missing(kind, key, node)? {
                return Ok(None);
            }
        }
        let uri_resolver = self.external.bind(
            node.document(),
            self.id_attributes,
            self.policy.transforms.same_document_id_semantics,
        );
        // XMLDSig 1.1 section 4.5.3 applies transforms in the RetrievalMethod's
        // original context, before interpreting the resulting key XML.
        // https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-RetrievalMethod
        let bytes = self.execute_resolved_reference(
            node,
            if external {
                resolved.as_deref().expect("external URI resolved")
            } else {
                uri
            },
            transforms,
            (xml_parse, document_base),
            &uri_resolver,
        )?;
        Ok(Some((bytes, resolved)))
    }

    pub(super) fn bind_document<'doc>(
        &'doc self,
        document: &'doc crate::XmlDomDocument<'doc>,
    ) -> BoundCipherReferenceContext<'doc, 'doc> {
        BoundCipherReferenceContext {
            context: self,
            document,
            document_base: None,
            resolver: std::cell::OnceCell::new(),
        }
    }

    pub(super) fn bind_document_with_base<'doc>(
        &'doc self,
        document: &'doc crate::XmlDomDocument<'doc>,
        document_base: Option<&'doc str>,
    ) -> BoundCipherReferenceContext<'doc, 'doc> {
        let mut bound = self.bind_document(document);
        bound.document_base = document_base;
        bound
    }
    /// Bind caller-owned resources and the operation's immutable policy.
    ///
    /// # Errors
    ///
    /// Returns [`XmlEncError`] when `policy` fails validation.
    pub fn new(
        policy: &'a crate::policy::DecryptionPolicy,
        resources: Option<&'a BTreeMap<String, Vec<u8>>>,
        backend: crate::XmlBackend,
        id_attributes: &'a [crate::IdAttributeRegistration],
    ) -> Result<Self, XmlEncError> {
        policy.validate()?;
        let transforms =
            TransformExecutionBudget::from_resources(&policy.resources).with_xml_backend(backend);
        let parse = XPathSignatureParseBudget::for_execution(
            &policy.resources,
            policy.xml,
            policy.transforms.xslt_stylesheet_semantics,
            &transforms,
        );
        let external = ExternalResourceContext::new(
            resources,
            policy.resources.max_external_resource_bytes,
            policy.resources.max_external_resource_total_bytes,
        );
        Ok(Self {
            policy,
            external,
            transforms,
            parse: std::cell::RefCell::new(parse),
            id_attributes,
            backend,
            operation: None,
            recipients_declined: false,
            callers: None,
            admitted: None,
            stylesheets: None,
            listing: None,
            held: None,
        })
    }

    /// For a document that only stands for one that was read without its
    /// tree, by an operation that may do `work` in total.
    pub(super) fn holding(
        mut self,
        held: Option<&'a HeldDocument<'a>>,
        work: &crate::document::StreamingWork,
    ) -> Self {
        self.held = held;
        #[cfg(feature = "xml-backend-xmloxide")]
        if held.is_some() {
            self.transforms = self.transforms.within_streaming(work);
            *self.parse.get_mut() = XPathSignatureParseBudget::for_execution(
                &self.policy.resources,
                self.policy.xml,
                self.policy.transforms.xslt_stylesheet_semantics,
                &self.transforms,
            );
        }
        #[cfg(not(feature = "xml-backend-xmloxide"))]
        let _ = work;
        self
    }

    /// Whether the small document leaves out a ciphertext of `encrypted`.
    pub(super) fn leaves_out_ciphertext(&self, encrypted: Node<'_, '_>) -> bool {
        self.held.is_some_and(|held| {
            held.contains(encrypted)
                && held.encrypted == encrypted.id()
                && held.ciphertext.borrow().len() > 0
        })
    }

    /// Refuses `target`, the element `uri` in `source` refers key material
    /// to, if the operation's document may not hold it as it is.
    pub(super) fn admit_key_target(
        &self,
        source: Node<'_, '_>,
        uri: &str,
        target: Option<Node<'_, '_>>,
    ) -> Result<(), crate::xmldsig::NotStreamable> {
        match self.held {
            Some(held)
                if held.contains(source)
                    && !target.is_some_and(|target| held.is_complete(target)) =>
            {
                Err(crate::xmldsig::NotStreamable::KeyReference { uri: uri.into() })
            }
            _ => Ok(()),
        }
    }

    /// Refuses a `CipherReference` in `source` that needs the tree of a
    /// document that was read without one. A resource is taken as it is, or
    /// decoded once.
    fn admit_cipher_reference(
        &self,
        source: Node<'_, '_>,
        uri: &str,
        transforms: &[crate::xmldsig::transforms::Transform],
    ) -> Result<(), crate::xmldsig::NotStreamable> {
        use crate::xmldsig::transforms::Transform;
        let streams = !uri.is_empty()
            && !uri.starts_with('#')
            && matches!(transforms, [] | [Transform::Base64Decode]);
        if streams || !self.held.is_some_and(|held| held.contains(source)) {
            return Ok(());
        }
        Err(crate::xmldsig::NotStreamable::CipherReference { uri: uri.into() })
    }

    /// How the reader behind the resources opens a reference without a
    /// scheme, which decides its location under the policy's URI classes
    /// ([`crate::xmldsig::PlainPathReading`]); percent-decoded by default.
    #[must_use]
    pub fn plain_path_reading(mut self, reading: crate::xmldsig::PlainPathReading) -> Self {
        self.external = self.external.with_plain_path_reading(reading);
        self
    }

    /// Lets the stylesheets of the operation's `CipherReference` chains read
    /// from `source`, at the locations the policy admits.
    pub(super) fn with_stylesheet_resources(
        mut self,
        source: Option<&'a alloc::sync::Arc<dyn crate::xmldsig::StylesheetResources>>,
    ) -> Self {
        self.stylesheets = source;
        self
    }

    /// Continues an operation whose earlier part ended its reads as `ended`.
    pub(super) fn with_reads_ended(mut self, ended: crate::xmldsig::ReadsEnded) -> Self {
        self.external = self.external.with_reads_ended(ended);
        self
    }

    /// Reserves the supplied resources from the total, for a decryption whose
    /// stylesheets may read them: they read within what the rest leave. Set
    /// before the reads an earlier part made are taken on.
    #[cfg(feature = "xslt")]
    pub(super) fn reserving_supplied(mut self) -> Self {
        self.external = self.external.reserving_supplied();
        self
    }

    /// Records the resources the decryption reads, for a counted decryption
    /// that hands them on to the operation it continues.
    #[cfg(feature = "std")]
    pub(super) fn recording_reads(mut self) -> Self {
        self.external = self.external.recording_reads();
        self
    }

    /// Continues an operation whose earlier part read the supplied resources
    /// `earlier` records, which are not reserved again.
    pub(super) fn with_supplied_read_in(
        mut self,
        earlier: Option<&crate::xmldsig::SuppliedReservation>,
    ) -> Self {
        self.external = self.external.with_supplied_read_in(earlier);
        self
    }

    /// The external octets the operation's reads took, and how they ended.
    pub(super) fn external_spent(&self) -> (usize, crate::xmldsig::ReadsEnded) {
        self.external.spent()
    }

    /// Releases from `shared`, the reservation of the operation this
    /// decryption continues, the supplied resources it read.
    #[cfg(feature = "std")]
    pub(super) fn release_read_from(&self, shared: &crate::xmldsig::SuppliedReservation) {
        self.external.release_read_from(shared);
    }

    /// The `xml:base` octets the references' resolution and transforms
    /// produced.
    pub(super) fn xml_base_spent(&self) -> usize {
        self.transforms.xml_base_resolution().consumed()
    }

    /// What the references' stylesheets spent.
    #[cfg(feature = "xslt")]
    pub(super) fn xslt_spent(&self) -> crate::xmldsig::XsltUsage {
        self.transforms.xslt_spent()
    }

    /// Starts the references' stylesheets from what an earlier part of the
    /// operation spent, kind by kind.
    #[cfg(feature = "xslt")]
    pub(super) fn resume_xslt(
        &self,
        spent: &crate::xmldsig::XsltUsage,
    ) -> Result<(), crate::policy::PolicyViolation> {
        self.transforms.resume_xslt(spent)
    }

    /// Lists the external resources the operation needs rather than failing
    /// on the first one the caller did not supply.
    pub(super) fn listing(mut self) -> Self {
        self.listing = Some(std::cell::RefCell::default());
        self
    }

    /// What the listing found missing, in the order the operation asked.
    pub(super) fn take_missing(&self) -> Vec<MissingResource> {
        self.listing
            .as_ref()
            .map(|listing| core::mem::take(&mut listing.borrow_mut().missing))
            .unwrap_or_default()
    }

    /// Whether a listing records `key` as missing: the caller supplied no
    /// bytes under it. `node` names it in the operation's document, or in a
    /// retrieved document, when the instruction that retrieved that document
    /// is the element it is attributed to. A limit that refused a read of the
    /// operation, here or in an earlier part, is reported instead: supplying
    /// the resource would be refused all the same.
    fn listed_missing(
        &self,
        kind: crate::xmldsig::ExternalResourceKind,
        key: &str,
        node: Node<'_, '_>,
    ) -> Result<bool, XmlEncError> {
        let Some(listing) = &self.listing else {
            return Ok(false);
        };
        // Listed and checked under the fragment-free key the lookup uses.
        let key = crate::xmldsig::uri::resource_key(key);
        if self.external.has(key) {
            return Ok(false);
        }
        self.external.admit()?;
        let mut listing = listing.borrow_mut();
        let (element, through_retrieved) = match listing.reached_through.first() {
            Some(instruction) => (*instruction, true),
            None => (node.id(), false),
        };
        listing.missing.push(MissingResource {
            kind,
            key: key.to_owned(),
            element,
            through_retrieved,
        });
        Ok(true)
    }

    /// Runs `read` over the document `instruction` retrieved, so what the
    /// listing finds missing inside it is attributed to the instruction of
    /// the operation's document that the retrieval chain started from.
    pub(super) fn reading_through<T>(
        &self,
        instruction: Node<'_, '_>,
        read: impl FnOnce() -> T,
    ) -> T {
        let Some(listing) = &self.listing else {
            return read();
        };
        listing.borrow_mut().reached_through.push(instruction.id());
        let result = read();
        listing.borrow_mut().reached_through.pop();
        result
    }

    /// Resolve an original `xenc:CipherReference` without serializing its
    /// subtree or discarding inherited namespaces, XML Base, or `XPath` `here()`.
    ///
    /// # Errors
    ///
    /// Returns [`XmlEncError`] when the node's document violates the XML input
    /// policy, the reference or its transforms are malformed or not permitted,
    /// the target is unavailable, or a resource limit is exceeded.
    pub fn resolve(&self, node: Node<'_, '_>) -> Result<Vec<u8>, XmlEncError> {
        // A public Node does not attest which parser policy produced it. Apply
        // the operation policy to its source before processing the original
        // node; XPath provenance must not be replaced by the validation parse.
        let settings = crate::document::DocumentParseSettings::from_policy(
            self.policy.xml,
            &self.policy.resources,
        )
        .with_backend(self.backend);
        crate::document::parse_borrowed_with_settings_and_budget(
            node.document().input_text(),
            settings,
            Some(self.transforms.xml_parse_work()),
        )
        .map_err(|error| super::map_document_error(error, settings))?;
        self.resolve_validated(node, self.transforms.xml_parse_work())
    }

    pub(super) fn resolve_validated(
        &self,
        node: Node<'_, '_>,
        xml_parse: &crate::document::XmlParseWorkBudget,
    ) -> Result<Vec<u8>, XmlEncError> {
        let (uri, transforms) =
            parse_reference(node, &self.policy.resources, &mut self.parse.borrow_mut())?;
        self.resolve_parsed(node, uri, &transforms, xml_parse)
    }

    pub(super) fn resolve_parsed(
        &self,
        node: Node<'_, '_>,
        uri: &str,
        transforms: &[crate::xmldsig::transforms::Transform],
        xml_parse: &crate::document::XmlParseWorkBudget,
    ) -> Result<Vec<u8>, XmlEncError> {
        self.bind_document(node.document())
            .resolve_parsed(node, uri, transforms, xml_parse)
    }

    pub(super) fn validate_reference_policy(
        &self,
        uri: &str,
        transforms: &[crate::xmldsig::transforms::Transform],
    ) -> Result<(), XmlEncError> {
        crate::xmldsig::transforms::validate_relationship_chain(
            transforms,
            self.policy.transforms.opc_relationship_edition,
        )?;
        if !self.policy.uris.references.allows_written(uri) {
            return Err(crate::policy::PolicyViolation::Algorithm {
                operation: "cipher reference URI",
                algorithm: uri.to_owned(),
            }
            .into());
        }
        let initial_binary = !uri.is_empty() && !uri.starts_with('#');
        crate::xmldsig::transforms::validate_signing_transform_policy(
            initial_binary,
            transforms,
            self.policy.transforms.admission(),
        )?;
        Ok(())
    }

    fn resolve_with_resolver(
        &self,
        node: Node<'_, '_>,
        uri: &str,
        transforms: &[crate::xmldsig::transforms::Transform],
        reading: ReferenceReading<'_>,
        resolver: &crate::xmldsig::uri::UriReferenceResolver<'_>,
        document_base: Option<&str>,
    ) -> Result<Vec<u8>, XmlEncError> {
        if uri.is_empty() || uri.starts_with('#') {
            match reading {
                ReferenceReading::Read(xml_parse) => self.execute_resolved_reference(
                    node,
                    uri,
                    transforms,
                    (xml_parse, document_base),
                    resolver,
                ),
                // The target is looked up as decryption looks it up, so one
                // that does not exist fails the listing as it fails the
                // decryption; only the transforms are not run.
                ReferenceReading::Checked => resolver
                    .dereference_with_budget(uri, self.transforms.node_set_materialization())
                    .map(|_| Vec::new())
                    .map_err(XmlEncError::from),
            }
        } else {
            let absolute =
                crate::c14n::xml_base::resolve_uri_from_node_with_document_base_with_budget(
                    node,
                    uri,
                    document_base,
                    self.transforms.xml_base_resolution(),
                )
                .map_err(|error| {
                    XmlEncError::InvalidStructure(format!("cipher reference XML Base: {error}"))
                })?;
            // The URI as resolved is held to the reference classes by its
            // location: a relative URI under a remote xml:base names a remote
            // resource, and `.` without a base resolves to "", still a local
            // URI rather than the empty same-document reference. Key
            // retrievals sharing these resources keep their own URI policy.
            let location = crate::xmldsig::ExternalUriLocation::of_read(
                &absolute,
                self.external.plain_path_reading(),
            );
            if !self.policy.uris.references.allows_location(location) {
                return Err(crate::xmldsig::TransformError::Policy(
                    crate::policy::PolicyViolation::Uri {
                        operation: "cipher reference",
                        reason: "resolved reference URI location is not permitted",
                    },
                )
                .into());
            }
            // An external CipherReference names a resource, never this
            // document: a resolution that leaves only "" or a fragment would
            // otherwise select same-document input.
            if absolute.is_empty() || absolute.starts_with('#') {
                return Err(XmlEncError::InvalidStructure(
                    "an external cipher reference resolves to no external resource".into(),
                ));
            }
            // A listing reads no ciphertext; one the caller has not supplied
            // is recorded and stands empty, unless dereferencing would refuse
            // it whatever the bytes.
            crate::xmldsig::uri::refuse_external_fragment(&absolute)?;
            if self.listed_missing(
                crate::xmldsig::ExternalResourceKind::CipherReference,
                &absolute,
                node,
            )? {
                return Ok(Vec::new());
            }
            match reading {
                ReferenceReading::Read(xml_parse) => self.execute_resolved_reference(
                    node,
                    &absolute,
                    transforms,
                    (xml_parse, document_base),
                    resolver,
                ),
                // Supplied ciphertext is taken through the budgeted lookup
                // decryption takes it through, so one past the external
                // limits fails the listing as it fails the decryption.
                ReferenceReading::Checked => resolver
                    .external_resource(&absolute)?
                    .map(|_| Vec::new())
                    .ok_or_else(|| {
                        crate::xmldsig::TransformError::UnsupportedUri(absolute.clone()).into()
                    }),
            }
        }
    }

    fn execute_resolved_reference(
        &self,
        node: Node<'_, '_>,
        uri: &str,
        transforms: &[crate::xmldsig::transforms::Transform],
        (xml_parse, document_base): (&crate::document::XmlParseWorkBudget, Option<&str>),
        resolver: &crate::xmldsig::uri::UriReferenceResolver<'_>,
    ) -> Result<Vec<u8>, XmlEncError> {
        use crate::operation::OperationResourceIdentity;
        // Reserve selected external bytes before hashing or copying them. The
        // immutable caller map keeps this identity stable through execution.
        let external = if !uri.is_empty() && !uri.starts_with('#') {
            Some(
                resolver
                    .external_resource(uri)?
                    .ok_or_else(|| crate::xmldsig::TransformError::UnsupportedUri(uri.into()))?,
            )
        } else {
            None
        };
        let options = TransformOptions::default();
        // A stylesheet reads within the budget the operation's references
        // are read in, and inherits the base of the document it was retrieved
        // in as the reference URI does.
        #[cfg(feature = "xslt")]
        let options = options
            .stylesheet_resources(self.stylesheets, self.policy.uris.stylesheet_resources)
            .external_resource_budget(resolver.external_resource_budget())
            .stylesheet_document_base(document_base);
        #[cfg(not(feature = "xslt"))]
        let _ = document_base;
        let mut action = || {
            let input = match external {
                Some(bytes) => crate::xmldsig::TransformData::Resource { bytes, uri },
                None => resolver
                    .dereference_with_budget(uri, self.transforms.node_set_materialization())?,
            };
            execute_reference_transforms_with_budget(
                node,
                // XMLDSig 1.1 section 6.6.4 identifies the Signature which
                // contains this transform, not a presumed XMLEnc-only root.
                // An encrypted Object can itself be inside a Signature.
                // https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-EnvelopedSignature
                node.ancestors().find(|ancestor| {
                    ancestor.has_tag_name((super::types::XMLDSIG_NS, "Signature"))
                }),
                input,
                transforms,
                options
                    .id_attributes(resolver.id_registrations())
                    .xpath_here_semantics(self.policy.transforms.xpath_here_semantics)
                    .opc_relationship_edition(self.policy.transforms.opc_relationship_edition)
                    .relationship_target_mode_semantics(
                        self.policy.transforms.relationship_target_mode_semantics,
                    )
                    .xslt_stylesheet_semantics(self.policy.transforms.xslt_stylesheet_semantics)
                    .allow_internal_dtd(self.policy.xml.allow_internal_dtd)
                    .callers(self.callers)
                    .admission(self.policy.transforms.admission()),
                &self.transforms,
                xml_parse,
            )
            .map_err(XmlEncError::from)
        };
        match self.operation {
            Some(operation) => {
                let identity = match external {
                    Some(bytes) => OperationResourceIdentity::external(uri, bytes),
                    None => OperationResourceIdentity::BorrowedDocumentNode {
                        document: std::ptr::from_ref(node.document()).addr(),
                        node: node.id(),
                    },
                };
                operation.run_resource(&identity, &mut action)
            }
            None => action(),
        }
    }
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "the reference fixtures parse and resolve within their policies; a refusal is the test's failure"
)]
mod tests {
    use super::*;
    use crate::xml::dom::Document;
    use crate::xmldsig::UriTypeSet;

    const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
    const BASE64: &str = "http://www.w3.org/2000/09/xmldsig#base64";

    #[test]
    fn bound_references_share_one_index_and_reject_foreign_origins() {
        // Repeated ciphertext references must not rebuild a document-sized
        // index. Equal lexical XML in another document is not this origin.
        let xml = format!("<root>{}</root>", reference("urn:cipher", ""));
        let document = Document::parse(&xml).expect("source XML");
        let foreign = Document::parse(&xml).expect("independent XML");
        let resources = BTreeMap::from([("urn:cipher".into(), b"ciphertext".to_vec())]);
        let policy = crate::policy::DecryptionPolicy {
            uris: crate::policy::UriPolicy {
                references: UriTypeSet::ALL,
                ..Default::default()
            },
            ..Default::default()
        };
        let context = CipherReferenceContext::new(
            &policy,
            Some(&resources),
            crate::XmlBackend::default(),
            &[],
        )
        .expect("reference context");
        let bound = context.bind_document(&document);
        assert!(bound.resolver.get().is_none());
        let node = document
            .descendants()
            .find(|node| node.has_tag_name((XMLENC_NS, "CipherReference")))
            .expect("source reference");
        assert_eq!(
            bound
                .resolve_parsed(node, "urn:cipher", &[], context.transforms.xml_parse_work())
                .expect("first resolution"),
            b"ciphertext"
        );
        let index = std::ptr::from_ref(bound.resolver.get().expect("initialized index"));
        assert_eq!(
            bound
                .resolve_parsed(node, "urn:cipher", &[], context.transforms.xml_parse_work())
                .expect("second resolution"),
            b"ciphertext"
        );
        assert_eq!(
            std::ptr::from_ref(bound.resolver.get().expect("retained index")),
            index
        );
        let foreign_node = foreign
            .descendants()
            .find(|node| node.has_tag_name((XMLENC_NS, "CipherReference")))
            .expect("foreign reference");
        assert!(matches!(
            bound.resolve_parsed(
                foreign_node,
                "urn:cipher",
                &[],
                context.transforms.xml_parse_work()
            ),
            Err(XmlEncError::OperationPlan(_))
        ));
    }

    /// A stylesheet source over one module, recording the URIs asked for.
    #[cfg(feature = "xslt")]
    struct Module {
        uri: &'static str,
        asked: std::sync::Mutex<Vec<String>>,
    }

    #[cfg(feature = "xslt")]
    impl crate::xmldsig::StylesheetResources for Module {
        fn read(
            &self,
            uri: &str,
            _purpose: crate::xmldsig::StylesheetResourcePurpose,
            _most: usize,
        ) -> Result<crate::xmldsig::StylesheetResource, crate::xmldsig::StylesheetResourceRefused>
        {
            self.asked
                .lock()
                .expect("only this test takes the record")
                .push(uri.to_owned());
            Ok(if uri == self.uri {
                crate::xmldsig::StylesheetResource::Found(
                    br#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><included/></xsl:template></xsl:stylesheet>"#.to_vec(),
                )
            } else {
                crate::xmldsig::StylesheetResource::Missing { read: 0 }
            })
        }
    }

    // Under the specification semantics a stylesheet in a retrieved
    // document's CipherReference inherits that document's base, as the
    // reference URI does (XML Base section 4.2): a relative include names the
    // module beside the retrieved document.
    #[cfg(feature = "xslt")]
    #[test]
    fn a_retrieved_documents_stylesheet_includes_against_its_base() {
        includes_beside_the_retrieved_document("", "");
    }

    // The inherited `xml:base` values resolve in order from the retrieved
    // document's base (XML Base section 4.2): `..` climbs from `keys/` to
    // the root and `keys/` comes back. Folding the values alone first would
    // let `keys/` replace the `..` segment and read from `keys/keys/`.
    #[cfg(feature = "xslt")]
    #[test]
    fn inherited_bases_resolve_from_the_retrieved_documents_base() {
        includes_beside_the_retrieved_document(r#" xml:base="..""#, r#" xml:base="keys/""#);
    }

    /// Decrypts a reference in a document retrieved from
    /// `https://example.test/keys/recipient.xml` whose stylesheet includes
    /// `part.xsl` under the `xml:base` attributes `outer` (on `Transforms`)
    /// and `inner` (on the `Transform`), which must lead back to `keys/`.
    #[cfg(feature = "xslt")]
    fn includes_beside_the_retrieved_document(outer: &str, inner: &str) {
        let xml = reference(
            "cipher.xml",
            &format!(
                r#"<Transforms{outer}><ds:Transform{inner} Algorithm="http://www.w3.org/TR/1999/REC-xslt-19991116"><xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:include href="part.xsl"/></xsl:stylesheet></ds:Transform></Transforms>"#
            ),
        );
        let document = Document::parse(&xml).expect("reference XML");
        let resources = BTreeMap::from([(
            "https://example.test/keys/cipher.xml".into(),
            b"<in/>".to_vec(),
        )]);
        let mut policy = crate::policy::DecryptionPolicy::default();
        policy.uris.references = UriTypeSet::ALL;
        policy.uris.stylesheet_resources = UriTypeSet::ALL;
        let module = Module {
            uri: "https://example.test/keys/part.xsl",
            asked: std::sync::Mutex::default(),
        };
        let source: alloc::sync::Arc<dyn crate::xmldsig::StylesheetResources> =
            alloc::sync::Arc::new(module);
        let context = CipherReferenceContext::new(
            &policy,
            Some(&resources),
            crate::XmlBackend::default(),
            &[],
        )
        .expect("context")
        .with_stylesheet_resources(Some(&source));
        let node = document.root_element();
        let (uri, transforms) =
            parse_reference(node, &policy.resources, &mut context.parse.borrow_mut())
                .expect("the reference parses");
        let output = context
            .bind_document_with_base(&document, Some("https://example.test/keys/recipient.xml"))
            .resolve_parsed(node, uri, &transforms, context.transforms.xml_parse_work())
            .expect("the included module is found beside the retrieved document");
        assert!(
            String::from_utf8_lossy(&output).contains("<included/>"),
            "{}",
            String::from_utf8_lossy(&output)
        );
    }

    // A same-document reference in a retrieved document selects nodes whose
    // base is that document's URI (XML Base section 4.2): a relative
    // `document()` with such a node as its second argument resolves beside
    // the retrieved document, not as a bare relative name.
    #[cfg(feature = "xslt")]
    #[test]
    fn same_document_nodes_of_a_retrieved_document_have_its_base() {
        let xml = reference(
            "",
            r#"<Transforms><ds:Transform Algorithm="http://www.w3.org/TR/1999/REC-xslt-19991116"><xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><xsl:copy-of select="document('part.xsl', /*)"/></xsl:template></xsl:stylesheet></ds:Transform></Transforms>"#,
        );
        let document = Document::parse(&xml).expect("reference XML");
        let mut policy = crate::policy::DecryptionPolicy::default();
        policy.uris.stylesheet_resources = UriTypeSet::ALL;
        let module = alloc::sync::Arc::new(Module {
            uri: "https://example.test/keys/part.xsl",
            asked: std::sync::Mutex::default(),
        });
        let source: alloc::sync::Arc<dyn crate::xmldsig::StylesheetResources> = module.clone();
        let context = CipherReferenceContext::new(&policy, None, crate::XmlBackend::default(), &[])
            .expect("context")
            .with_stylesheet_resources(Some(&source));
        let node = document.root_element();
        let (uri, transforms) =
            parse_reference(node, &policy.resources, &mut context.parse.borrow_mut())
                .expect("the reference parses");
        let output = context
            .bind_document_with_base(&document, Some("https://example.test/keys/recipient.xml"))
            .resolve_parsed(node, uri, &transforms, context.transforms.xml_parse_work())
            .expect("the transform runs");
        assert_eq!(
            *module
                .asked
                .lock()
                .expect("only this test takes the record"),
            ["https://example.test/keys/part.xsl"]
        );
        assert!(
            String::from_utf8_lossy(&output).contains("<included/>"),
            "{}",
            String::from_utf8_lossy(&output)
        );
    }

    fn reference(uri: &str, children: &str) -> String {
        format!(
            "<CipherReference xmlns='{XMLENC_NS}' xmlns:ds='{DS}' URI='{uri}'>{children}</CipherReference>"
        )
    }

    #[test]
    fn external_ciphertext_is_raw_not_implicitly_base64_decoded() {
        // CipherReference without transforms already yields ciphertext octets;
        // an inline CipherValue's base64 conversion must not be inherited.
        let xml = reference("urn:cipher", "");
        let document = Document::parse(&xml).expect("reference XML");
        let resources = BTreeMap::from([("urn:cipher".into(), b"YWJj".to_vec())]);
        let mut policy = crate::policy::DecryptionPolicy::default();
        policy.uris.references = UriTypeSet::ALL;
        let context = CipherReferenceContext::new(
            &policy,
            Some(&resources),
            crate::XmlBackend::default(),
            &[],
        )
        .expect("context");
        assert_eq!(
            context
                .resolve(document.root_element())
                .expect("ciphertext"),
            b"YWJj"
        );
    }

    #[test]
    fn encryption_transform_container_uses_signature_transform_children() {
        // Section 3.3.1 intentionally changes only the container namespace.
        let xml = reference(
            "urn:cipher",
            &format!("<Transforms><ds:Transform Algorithm='{BASE64}'/></Transforms>"),
        );
        let document = Document::parse(&xml).expect("reference XML");
        let resources = BTreeMap::from([("urn:cipher".into(), b"YWJj".to_vec())]);
        let mut policy = crate::policy::DecryptionPolicy::default();
        policy.uris.references = UriTypeSet::ALL;
        let context = CipherReferenceContext::new(
            &policy,
            Some(&resources),
            crate::XmlBackend::default(),
            &[],
        )
        .expect("context");
        assert_eq!(
            context
                .resolve(document.root_element())
                .expect("ciphertext"),
            b"abc"
        );
    }

    // Supplied bytes an earlier part of the operation read (a nested key
    // read) were charged there: the decryption continuing it does not
    // reserve them again, and keeps the unread ones reserved.
    #[cfg(feature = "xslt")]
    #[test]
    fn supplied_bytes_a_key_read_took_are_not_reserved_again() {
        let resources = BTreeMap::from([
            ("urn:key".into(), vec![0; 4]),
            ("urn:cipher".into(), vec![0; 3]),
        ]);
        let earlier = crate::xmldsig::SuppliedReservation::reserving(&resources);
        earlier.release("urn:key");
        let mut policy = crate::policy::DecryptionPolicy::default();
        policy.resources.max_external_resource_total_bytes = 10;
        let context = CipherReferenceContext::new(
            &policy,
            Some(&resources),
            crate::XmlBackend::default(),
            &[],
        )
        .expect("context")
        .reserving_supplied()
        .with_supplied_read_in(Some(&earlier));
        assert_eq!(context.external.stylesheet_room(), 7);
    }

    #[test]
    fn malformed_reference_does_not_spend_external_budget() {
        // Syntax rejection precedes resource resolution, leaving the sole
        // permitted read available for the subsequent valid reference.
        let resources = BTreeMap::from([("urn:cipher".into(), b"abc".to_vec())]);
        let mut policy = crate::policy::DecryptionPolicy::default();
        policy.uris.references = UriTypeSet::ALL;
        policy.resources.max_external_resource_total_bytes = 3;
        let context = CipherReferenceContext::new(
            &policy,
            Some(&resources),
            crate::XmlBackend::default(),
            &[],
        )
        .expect("context");
        for children in [
            "<ds:Transforms/>",
            "<Transforms/>",
            "<Transforms/><Transforms/>",
            "non-whitespace",
            "<foreign/>",
        ] {
            let xml = reference("urn:cipher", children);
            let document = Document::parse(&xml).expect("reference XML");
            assert!(
                context.resolve(document.root_element()).is_err(),
                "{children}"
            );
        }
        let xml = reference("urn:cipher", "");
        let document = Document::parse(&xml).expect("reference XML");
        assert_eq!(
            context
                .resolve(document.root_element())
                .expect("remaining read"),
            b"abc"
        );
        assert!(context.resolve(document.root_element()).is_err());
    }

    #[test]
    fn inherited_xml_base_resolves_caller_owned_resource() {
        // Moving the CipherReference into a synthetic fragment would lose the
        // ancestor base and select a different resource identity.
        let xml = format!(
            "<root xml:base='https://example.invalid/a/'><CipherReference xmlns='{XMLENC_NS}' URI='../cipher'/></root>"
        );
        let document = Document::parse(&xml).expect("reference XML");
        let node = document
            .descendants()
            .find(|node| node.has_tag_name((XMLENC_NS, "CipherReference")))
            .expect("reference");
        let resources = BTreeMap::from([("https://example.invalid/cipher".into(), vec![1, 2, 3])]);
        let mut policy = crate::policy::DecryptionPolicy::default();
        policy.uris.references = UriTypeSet::ALL;
        let context = CipherReferenceContext::new(
            &policy,
            Some(&resources),
            crate::XmlBackend::default(),
            &[],
        )
        .expect("context");
        assert_eq!(context.resolve(node).expect("ciphertext"), [1, 2, 3]);
    }

    #[test]
    fn cipher_reference_xpath_inherits_custom_id_registration() {
        // URI lookup and XPath id() must select the same caller-registered ID.
        let xml = format!(
            "<root><data Token='cipher'>YWJj</data>{}</root>",
            reference(
                "#cipher",
                &format!(
                    "<Transforms><ds:Transform Algorithm='http://www.w3.org/TR/1999/REC-xpath-19991116'><ds:XPath>count(id('cipher')) = 1 and count(ancestor-or-self::node() | id('cipher')) = count(ancestor-or-self::node())</ds:XPath></ds:Transform><ds:Transform Algorithm='{BASE64}'/></Transforms>"
                )
            )
        );
        let document = Document::parse(&xml).expect("custom ID reference XML must parse");
        let node = document
            .descendants()
            .find(|node| node.has_tag_name((XMLENC_NS, "CipherReference")))
            .expect("fixture contains a CipherReference");
        let policy = crate::policy::DecryptionPolicy::default();
        let registrations = [crate::IdAttributeRegistration::global("Token")];
        let context = CipherReferenceContext::new(
            &policy,
            None,
            crate::XmlBackend::default(),
            &registrations,
        )
        .expect("default decryption context must be valid");
        assert_eq!(
            context.resolve(node).expect("custom ID must reach XPath"),
            b"abc"
        );
    }

    #[test]
    fn same_document_base64_preserves_original_node_context() {
        // Same-document dereference must retain the actual text nodes, not
        // canonicalize and then decode XML markup as if it were base64.
        let xml = format!(
            "<root><data xml:id='cipher'>YWJj</data>{}</root>",
            reference(
                "#cipher",
                &format!("<Transforms><ds:Transform Algorithm='{BASE64}'/></Transforms>")
            )
        );
        let document = Document::parse(&xml).expect("reference XML");
        let node = document
            .descendants()
            .find(|node| node.has_tag_name((XMLENC_NS, "CipherReference")))
            .expect("reference");
        let policy = crate::policy::DecryptionPolicy::default();
        let context = CipherReferenceContext::new(&policy, None, crate::XmlBackend::default(), &[])
            .expect("context");
        assert_eq!(context.resolve(node).expect("ciphertext"), b"abc");
    }

    #[test]
    fn transforms_reject_character_data_before_resource_resolution() {
        // TransformsType is element-only. Treating arbitrary character data as
        // trivia would accept a malformed reference and still read its source.
        let xml = reference(
            "urn:cipher",
            &format!("<Transforms>invalid<ds:Transform Algorithm='{BASE64}'/></Transforms>"),
        );
        let document = Document::parse(&xml).expect("reference XML");
        let resources = BTreeMap::from([("urn:cipher".into(), b"YWJj".to_vec())]);
        let mut policy = crate::policy::DecryptionPolicy::default();
        policy.uris.references = UriTypeSet::ALL;
        let context = CipherReferenceContext::new(
            &policy,
            Some(&resources),
            crate::XmlBackend::default(),
            &[],
        )
        .expect("context");
        assert!(context.resolve(document.root_element()).is_err());
    }
}
