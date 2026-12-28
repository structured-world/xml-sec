//! Strict parsing for the subset of `XMLEnc` needed by the decryption API.

#[cfg(test)]
use crate::xml::dom::ParsingOptions;
use crate::xml::dom::{Document, Node};

use crate::document::{
    DocumentParseSettings, XmlParseWorkBudget, parse_borrowed_with_settings_and_budget,
};

use super::map_document_error;
use super::types::{
    CipherData, EncryptedData, EncryptedDataType, EncryptedKey, EncryptionMethod,
    MAX_CIPHER_VALUE_BASE64_LEN, ReferenceList, XMLDSIG_NS, XMLENC_NS, XMLENC11_NS, XmlEncError,
};

#[derive(Clone, Copy)]
pub(super) struct ParsingPolicy<'a> {
    key_establishment: &'a crate::policy::KeyEstablishmentPolicy,
    xml: &'a crate::policy::XmlInputPolicy,
    resources: &'a crate::policy::ResourcePolicy,
    uris: Option<&'a crate::policy::UriPolicy>,
    transforms: Option<&'a crate::policy::TransformPolicy>,
    /// The method an `EncryptedData` without `EncryptionMethod` uses: the
    /// one its recipient knows (XML Encryption 1.1 section 3.1).
    default_method: Option<super::DataEncryptionAlgorithm>,
}

impl ParsingPolicy<'_> {
    /// This context with `method` for an `EncryptedData` that names none.
    pub(super) fn with_default_method(
        mut self,
        method: Option<super::DataEncryptionAlgorithm>,
    ) -> Self {
        self.default_method = method;
        self
    }
}

impl<'a> From<&'a crate::policy::EncryptionPolicy> for ParsingPolicy<'a> {
    fn from(policy: &'a crate::policy::EncryptionPolicy) -> Self {
        Self {
            key_establishment: &policy.key_establishment,
            xml: &policy.xml,
            resources: &policy.resources,
            uris: None,
            transforms: None,
            default_method: None,
        }
    }
}

impl<'a> From<&'a crate::policy::DecryptionPolicy> for ParsingPolicy<'a> {
    fn from(policy: &'a crate::policy::DecryptionPolicy) -> Self {
        Self {
            key_establishment: &policy.key_establishment,
            xml: &policy.xml,
            resources: &policy.resources,
            uris: Some(&policy.uris),
            transforms: Some(&policy.transforms),
            default_method: None,
        }
    }
}

#[derive(Default)]
struct ParsedKeyInfo {
    encapsulation_methods: Vec<crate::key_establishment::EncapsulationMechanism>,
    source_nodes: Vec<crate::NodeId>,
    key_name: Option<String>,
    encrypted_keys: Vec<EncryptedKey>,
    derived_keys: Vec<super::DerivedKey>,
    agreement_methods: Vec<super::AgreementMethod>,
}

struct SharedKeySourceParseBudget<'a> {
    retained_cipher_bytes: usize,
    transforms: crate::xmldsig::transforms::XPathSignatureParseBudget,
    key_info: crate::xmldsig::parse::KeyInfoParsingSession<'a>,
    reference_ancestry: Vec<(Option<String>, [u8; 32])>,
}

impl<'a> SharedKeySourceParseBudget<'a> {
    fn new(
        policy: ParsingPolicy<'a>,
        references: Option<&super::CipherReferenceContext<'_>>,
    ) -> Result<Self, XmlEncError> {
        let resources = policy.resources;
        Ok(Self {
            retained_cipher_bytes: 0,
            transforms: match references {
                Some(context) => context.transform_parse_budget(),
                None => crate::xmldsig::transforms::XPathSignatureParseBudget::from_resources(
                    resources,
                    *policy.xml,
                    policy
                        .transforms
                        .map(|transforms| transforms.xslt_stylesheet_semantics)
                        .unwrap_or_default(),
                ),
            },
            key_info: crate::xmldsig::parse::KeyInfoParsingSession::new(resources)
                .map_err(super::agreement::map_key_info_error)?
                .with_xml(*policy.xml),
            reference_ancestry: Vec::new(),
        })
    }
}

struct KeySourceParseBudget<'a, 'doc, 'shared> {
    policy: ParsingPolicy<'a>,
    provider: &'a dyn crate::provider::CryptoProvider,
    shared: &'shared mut SharedKeySourceParseBudget<'a>,
    references: Option<&'a super::CipherReferenceContext<'a>>,
    xml_parse: Option<&'a XmlParseWorkBudget>,
    document_base: Option<String>,
    resolver: Option<crate::xmldsig::uri::UriReferenceResolver<'doc>>,
    registrations: &'a [crate::IdAttributeRegistration],
    ancestry: Vec<crate::NodeId>,
    origins: Vec<Option<crate::NodeId>>,
    encapsulation_values: Vec<Node<'doc, 'doc>>,
    encrypted_key_depth: usize,
    detached: Option<Vec<crate::NodeId>>,
}

impl<'a, 'doc, 'shared> KeySourceParseBudget<'a, 'doc, 'shared> {
    fn resolver(
        &mut self,
        source: Node<'doc, 'doc>,
    ) -> &crate::xmldsig::uri::UriReferenceResolver<'doc> {
        self.resolver.get_or_insert_with(|| {
            crate::xmldsig::uri::UriReferenceResolver::with_id_registrations(
                source.document(),
                self.registrations,
            )
            .with_same_document_id_semantics(self.policy.transforms.map_or(
                crate::policy::SameDocumentIdSemantics::default(),
                |policy| policy.same_document_id_semantics,
            ))
        })
    }

    fn referenced_node(
        &mut self,
        source: Node<'doc, 'doc>,
        uri: &str,
    ) -> Result<Node<'doc, 'doc>, XmlEncError> {
        let target = self
            .resolver(source)
            .node_for_same_document_reference(uri)?;
        if let Some(references) = self.references {
            references.admit_key_target(source, uri, target)?;
        }
        target.ok_or_else(|| {
            XmlEncError::InvalidStructure(
                "encryption key reference target is absent or ambiguous".into(),
            )
        })
    }
    fn new(
        policy: ParsingPolicy<'a>,
        registrations: &'a [crate::IdAttributeRegistration],
        provider: &'a dyn crate::provider::CryptoProvider,
        shared: &'shared mut SharedKeySourceParseBudget<'a>,
    ) -> Self {
        Self {
            policy,
            provider,
            shared,
            references: None,
            xml_parse: None,
            document_base: None,
            resolver: None,
            registrations,
            ancestry: Vec::new(),
            origins: Vec::new(),
            encapsulation_values: Vec::new(),
            encrypted_key_depth: 0,
            detached: None,
        }
    }

    fn charge(&mut self) -> Result<(), XmlEncError> {
        self.shared
            .key_info
            .charge_encryption_source()
            .map_err(super::agreement::map_key_info_error)
    }

    fn charge_recipient(
        &mut self,
        resources: &crate::policy::ResourcePolicy,
        existing: usize,
    ) -> Result<(), XmlEncError> {
        if existing >= resources.max_encryption_recipients {
            return Err(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::ENCRYPTION_RECIPIENTS,
                maximum: resources.max_encryption_recipients,
                actual: existing + 1,
            }
            .into());
        }
        self.charge()
    }
}

/// Parse one `xenc:EncryptedData` document fragment.
///
/// # Errors
/// Returns an error for invalid XML or encryption grammar, malformed metadata
/// or key references, denied policy, or exhausted parsing resources.
pub fn parse_encrypted_data(xml: &str) -> Result<EncryptedData, XmlEncError> {
    parse_encrypted_data_with_policy(xml, &crate::policy::DecryptionPolicy::default())
}

pub(super) fn parse_encrypted_data_with_policy(
    xml: &str,
    policy: &crate::policy::DecryptionPolicy,
) -> Result<EncryptedData, XmlEncError> {
    parse_encrypted_data_with_policy_and_backend(xml, policy, crate::XmlBackend::default())
}

pub(super) fn parse_encrypted_data_with_policy_and_backend(
    xml: &str,
    policy: &crate::policy::DecryptionPolicy,
    backend: crate::XmlBackend,
) -> Result<EncryptedData, XmlEncError> {
    let parse_budget = XmlParseWorkBudget::from_resources(&policy.resources);
    parse_encrypted_data_with_policy_backend_and_budget(xml, policy, backend, &parse_budget)
}

pub(super) fn parse_encrypted_data_with_policy_backend_and_budget(
    xml: &str,
    policy: &crate::policy::DecryptionPolicy,
    backend: crate::XmlBackend,
    parse_budget: &XmlParseWorkBudget,
) -> Result<EncryptedData, XmlEncError> {
    policy.validate()?;
    policy.resources.validate_xml_document_len(xml.len())?;
    let settings =
        DocumentParseSettings::from_policy(policy.xml, &policy.resources).with_backend(backend);
    let document = parse_borrowed_with_settings_and_budget(xml, settings, Some(parse_budget))
        .map_err(|error| map_document_error(error, settings))?;
    let references = super::CipherReferenceContext::new(policy, None, backend, &[])?;
    parse_encrypted_data_node_with_origins(
        document.root_element(),
        policy.into(),
        false,
        &[],
        crate::provider::default_provider(),
        Some(&references),
        Some(parse_budget),
    )
    .map(|(data, _)| data)
}

/// Parse a selected `xenc:EncryptedData` node under an immutable policy snapshot.
///
/// This is the node-oriented counterpart to [`parse_encrypted_data`]. It lets
/// callers that already parsed a containing document validate the complete
/// encrypted-data structure without serializing the selected subtree and losing
/// namespace declarations inherited from its ancestors. The containing source
/// document is reparsed because [`Node`] does not expose its parser provenance.
///
/// # Errors
/// Returns an error for invalid source-document policy, malformed encrypted-data
/// structure or key references, or exhausted parsing resources.
pub fn parse_encrypted_data_node_with_policy(
    node: Node<'_, '_>,
    policy: &crate::policy::DecryptionPolicy,
) -> Result<EncryptedData, XmlEncError> {
    parse_encrypted_data_node_with_policy_and_backend(node, policy, crate::XmlBackend::default())
}

/// Parse a selected `xenc:EncryptedData` node with an explicit parser backend.
///
/// # Errors
/// Returns an error for invalid source-document policy, encrypted-data grammar,
/// key-reference processing, unavailable backend, or exhausted resources.
pub fn parse_encrypted_data_node_with_policy_and_backend(
    node: Node<'_, '_>,
    policy: &crate::policy::DecryptionPolicy,
    backend: crate::XmlBackend,
) -> Result<EncryptedData, XmlEncError> {
    parse_encrypted_data_node_with_context(
        node,
        policy,
        backend,
        crate::provider::default_provider(),
        &[],
    )
}

/// Inspect a selected node using the same provider and ID registrations as decryption.
/// Same-document `KeyInfo` references are resolved before returning recipient metadata.
///
/// # Errors
/// Returns an error for invalid policy or XML, malformed key metadata or
/// references, provider parsing failure, or exhausted resource allowances.
pub fn parse_encrypted_data_node_with_context(
    node: Node<'_, '_>,
    policy: &crate::policy::DecryptionPolicy,
    backend: crate::XmlBackend,
    provider: &dyn crate::provider::CryptoProvider,
    id_attributes: &[crate::IdAttributeRegistration],
) -> Result<EncryptedData, XmlEncError> {
    let parse_budget = XmlParseWorkBudget::from_resources(&policy.resources);
    parse_encrypted_data_node_with_context_and_budget(
        node,
        policy,
        &parse_budget,
        backend,
        provider,
        id_attributes,
    )
}

fn parse_encrypted_data_node_with_context_and_budget(
    node: Node<'_, '_>,
    policy: &crate::policy::DecryptionPolicy,
    parse_budget: &XmlParseWorkBudget,
    backend: crate::XmlBackend,
    provider: &dyn crate::provider::CryptoProvider,
    id_attributes: &[crate::IdAttributeRegistration],
) -> Result<EncryptedData, XmlEncError> {
    policy.validate()?;
    let references = super::CipherReferenceContext::new(policy, None, backend, id_attributes)?;
    let policy = ParsingPolicy::from(policy);
    validate_node_document_policy(node, policy, parse_budget, backend)?;
    parse_encrypted_data_node_with_origins(
        node,
        policy,
        false,
        id_attributes,
        provider,
        Some(&references),
        Some(parse_budget),
    )
    .map(|(data, _)| data)
}

/// Immutable descriptor graph with an association-checked recipient location.
/// No key material is copied to record selection; the private location is bound
/// to this graph and cannot become stale through caller mutation.
pub struct EncryptedDataInspection {
    data: EncryptedData,
    recipient: Option<super::decrypt::EncapsulationRecipient>,
}

impl EncryptedDataInspection {
    /// Validated, fully resolved encrypted-data metadata.
    #[must_use]
    pub fn data(&self) -> &EncryptedData {
        &self.data
    }

    /// Whether decryption must retain the original document's reference and ID
    /// semantics rather than use the standalone typed-descriptor API.
    #[must_use]
    pub fn requires_document_context(&self) -> bool {
        fn keys_require_context(keys: &[EncryptedKey]) -> bool {
            keys.iter().any(|key| {
                key.reference_list.is_some()
                    || matches!(key.cipher_data, CipherData::Reference { .. })
                    || key
                        .sources
                        .derived_keys
                        .iter()
                        .any(|key| key.reference_list.is_some())
                    || keys_require_context(&key.sources.encrypted_keys)
            })
        }
        // Parsed graphs have the non-configurable KeyInfo depth ceiling. This
        // borrowed traversal allocates nothing and cannot recurse past it.
        matches!(self.data.cipher_data, CipherData::Reference { .. })
            || self
                .data
                .derived_keys
                .iter()
                .any(|key| key.reference_list.is_some())
            || keys_require_context(&self.data.encrypted_keys)
    }

    /// The sole applicable KEM recipient, after encrypted-key association checks.
    ///
    /// The inspection holds no key. When the policy also admits a recipient
    /// whose `ReferenceList` names only other objects, one the lists allow is
    /// reported in its place, though the caller may hold only the other's key.
    /// Decryption tries both through its [`DecryptionKeyResolver`](super::DecryptionKeyResolver).
    #[must_use]
    pub fn recipient_encapsulation(
        &self,
    ) -> Option<&crate::key_establishment::EncapsulationMechanism> {
        self.recipient
            .as_ref()
            .map(|recipient| recipient.mechanism(&self.data))
    }

    /// Whether `document` holds an ML-KEM `EncryptedKey` anywhere. A `KeyInfo`
    /// reference may name one beside the encrypted data, so the whole document
    /// counts; without one, no inspection is needed to choose a recipient.
    #[must_use]
    pub fn document_holds_encapsulation(document: &Document<'_>) -> bool {
        document.descendants().any(is_encapsulation)
    }

    /// Whether one ML-KEM `EncryptedKey` is the only recipient in `document` a
    /// private key can open. Beside another encapsulation or a key transport,
    /// a private key may be for either, so its own kind decides.
    #[must_use]
    pub fn sole_private_key_recipient_is_encapsulation(document: &Document<'_>) -> bool {
        let encapsulations = document
            .descendants()
            .filter(|node| is_encapsulation(*node));
        encapsulations.take(2).count() == 1
            && !document.descendants().any(|node| {
                encrypted_key_method(node)
                    .is_some_and(|uri| super::KeyTransportAlgorithm::from_uri(uri).is_ok())
            })
    }
}

/// The symmetric keys an `EncryptedData` asks its recipient for, by the name
/// each is known under.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RequestedSymmetricKeys {
    /// The `KeyName` of the content key.
    pub content_key_name: Option<String>,
    /// The `KeyName`, if any, of the wrapping key of each `EncryptedKey` that
    /// only the caller's own symmetric key unwraps, in document order. A key
    /// wrapped with one its own sources supply is not listed; those are. Nor is
    /// a key the policy's
    /// [`ReferenceListAssociation`](crate::policy::ReferenceListAssociation)
    /// keeps from what it would open.
    pub wrapping_key_names: Vec<Option<String>>,
    /// Whether the data has a wrapped or transported content key at all.
    pub has_encrypted_key: bool,
    /// Whether the data has a content key wrapped with a symmetric key, be it
    /// the caller's or one the wrapped key's own sources supply. A key of the
    /// caller without the name of the content key is then a wrapping key at
    /// most, also when `wrapping_key_names` asks for none.
    pub has_wrapped_key: bool,
}

impl RequestedSymmetricKeys {
    /// The symmetric keys that decrypting the `EncryptedData` element
    /// `encrypted_data` may ask for. The keys are those decryption reaches: in
    /// the data, behind a `KeyInfoReference` or `RetrievalMethod`, bound to the
    /// data by their own `ReferenceList` or `CarriedKeyName`, or nested in
    /// another key. The arguments are those of the decryption, so that both
    /// find the same keys.
    ///
    /// Only the key information is read. The document is not parsed again, and
    /// neither the content nor the ciphertext a `CipherReference` of an
    /// `EncryptedKey` names is; decryption checks them under the policy.
    ///
    /// # Errors
    /// For an invalid policy, malformed or unresolvable key information, or
    /// key information over the policy's limits.
    ///
    /// ```
    /// use xml_sec::{XmlBackend, XmlDomDocument, xmlenc::RequestedSymmetricKeys};
    /// use xml_sec::{policy::DecryptionPolicy, provider::default_provider};
    ///
    /// let document = XmlDomDocument::parse(
    ///     r#"<EncryptedData xmlns="http://www.w3.org/2001/04/xmlenc#">
    ///     <KeyInfo xmlns="http://www.w3.org/2000/09/xmldsig#"><KeyName>content</KeyName></KeyInfo>
    ///     </EncryptedData>"#,
    /// )?;
    /// let requested = RequestedSymmetricKeys::inspect(
    ///     document.root_element(),
    ///     &DecryptionPolicy::default(),
    ///     XmlBackend::default(),
    ///     default_provider(),
    ///     &[],
    /// )?;
    /// assert_eq!(requested.content_key_name.as_deref(), Some("content"));
    /// assert!(requested.wrapping_key_names.is_empty());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn inspect(
        encrypted_data: Node<'_, '_>,
        policy: &crate::policy::DecryptionPolicy,
        backend: crate::XmlBackend,
        provider: &dyn crate::provider::CryptoProvider,
        id_attributes: &[crate::IdAttributeRegistration],
    ) -> Result<Self, XmlEncError> {
        require_element(encrypted_data, XMLENC_NS, "EncryptedData")?;
        policy.validate()?;
        let parse_budget = XmlParseWorkBudget::from_resources(&policy.resources);
        // A name does not depend on the ciphertext of the key that carries it.
        let references = super::CipherReferenceContext::new(policy, None, backend, id_attributes)?
            .declining_recipients(true);
        let parsing = ParsingPolicy::from(policy);
        let mut shared = SharedKeySourceParseBudget::new(parsing, Some(&references))?;
        let mut budget = KeySourceParseBudget::new(parsing, id_attributes, provider, &mut shared);
        budget.references = Some(&references);
        budget.xml_parse = Some(&parse_budget);
        let mut key_infos = encrypted_data
            .children()
            .filter(|child| child.has_tag_name((XMLDSIG_NS, "KeyInfo")));
        let key_info = key_infos.next();
        if key_infos.next().is_some() {
            return Err(duplicate_data_key_info());
        }
        let info = parse_data_key_sources(encrypted_data, key_info, parsing, false, &mut budget)?;
        let has_encrypted_key = !info.encrypted_keys.is_empty();
        let has_wrapped_key = info
            .encrypted_keys
            .iter()
            .any(EncryptedKey::is_unwrapped_by_its_sources);
        let wrapping_key_names = super::decrypt::requested_wrapping_key_names(
            info.encrypted_keys,
            info.key_name.as_deref(),
            &references.bind_document(encrypted_data.document()),
            encrypted_data.id(),
            &budget.origins,
            policy,
        )?;
        Ok(Self {
            content_key_name: info.key_name,
            wrapping_key_names,
            has_encrypted_key,
            has_wrapped_key,
        })
    }

    /// Whether a symmetric key of the caller may open the data: it names its
    /// content key, or a key of it is wrapped with one.
    #[must_use]
    pub fn may_open(&self) -> bool {
        self.content_key_name.is_some() || !self.wrapping_key_names.is_empty()
    }
}

fn duplicate_data_key_info() -> XmlEncError {
    XmlEncError::InvalidStructure("EncryptedData contains more than one direct KeyInfo".into())
}

/// An `EncryptedKey` transporting its key through ML-KEM.
fn is_encapsulation(node: Node<'_, '_>) -> bool {
    crate::key_establishment::encapsulation_algorithm(node).is_some()
}

/// An element standing for key information kept elsewhere.
fn is_key_info_reference(node: Node<'_, '_>) -> bool {
    node.has_tag_name((XMLDSIG_NS, "RetrievalMethod"))
        || node.has_tag_name((crate::xmldsig::parse::XMLDSIG11_NS, "KeyInfoReference"))
}

/// The `EncryptionMethod` algorithm of an `EncryptedKey`.
fn encrypted_key_method<'a>(node: Node<'a, '_>) -> Option<&'a str> {
    if !node.has_tag_name((XMLENC_NS, "EncryptedKey")) {
        return None;
    }
    node.children()
        .find(|child| child.has_tag_name((XMLENC_NS, "EncryptionMethod")))?
        .attribute("Algorithm")
}

/// Inspect recipient selection using the same source identities and association
/// predicates as decryption, before loading any caller-provided private key.
///
/// # Errors
/// Returns an error for invalid policy, source XML or metadata, failed bounded
/// key-reference resolution, or ambiguous/inconsistent recipient association.
pub fn inspect_encrypted_data_node_with_context(
    node: Node<'_, '_>,
    policy: &crate::policy::DecryptionPolicy,
    backend: crate::XmlBackend,
    provider: &dyn crate::provider::CryptoProvider,
    id_attributes: &[crate::IdAttributeRegistration],
) -> Result<EncryptedDataInspection, XmlEncError> {
    let parse_budget = XmlParseWorkBudget::from_resources(&policy.resources);
    policy.validate()?;
    let references = super::CipherReferenceContext::new(policy, None, backend, id_attributes)?;
    validate_node_document_policy(node, policy.into(), &parse_budget, backend)?;
    let (data, origins) = parse_encrypted_data_node_with_origins(
        node,
        policy.into(),
        false,
        id_attributes,
        provider,
        Some(&references),
        Some(&parse_budget),
    )?;
    let bound = references.bind_document(node.document());
    let recipient =
        super::decrypt::select_encapsulation_recipient(&data, &bound, node.id(), &origins, policy)?;
    Ok(EncryptedDataInspection { data, recipient })
}

/// Parse an `xenc:EncryptedData` template under an immutable policy snapshot.
///
/// This applies the complete encrypted-data grammar and metadata limits while
/// permitting empty `CipherValue` placeholders that encryption will replace.
/// Non-empty placeholders must still be well-formed base64. The containing
/// source document is reparsed under this policy before template inspection.
///
/// # Errors
/// Returns an error for invalid source policy, encrypted-data grammar or
/// non-empty placeholders, failed key-reference processing, or resource refusal.
pub fn parse_encrypted_data_template_node_with_policy(
    node: Node<'_, '_>,
    policy: &crate::policy::EncryptionPolicy,
) -> Result<EncryptedData, XmlEncError> {
    parse_encrypted_data_template_node_with_policy_and_backend(
        node,
        policy,
        crate::XmlBackend::default(),
    )
}

/// Parse an `xenc:EncryptedData` template node with an explicit parser backend.
///
/// # Errors
/// Returns an error for invalid template grammar or source-document policy,
/// failed key-reference processing, unavailable backend, or exhausted resources.
pub fn parse_encrypted_data_template_node_with_policy_and_backend(
    node: Node<'_, '_>,
    policy: &crate::policy::EncryptionPolicy,
    backend: crate::XmlBackend,
) -> Result<EncryptedData, XmlEncError> {
    inspect_encrypted_data_template_node_with_context(
        node,
        policy,
        backend,
        crate::provider::default_provider(),
        &[],
    )
    .map(|template| template.data)
}

/// Validated template metadata and original same-document mutation targets.
/// The borrowed nodes remain bound to the inspected source DOM; they are never
/// inferred from a generated document or from a lexical descendant scan.
pub struct EncryptedDataTemplate<'doc> {
    data: EncryptedData,
    encapsulation_values: Vec<Node<'doc, 'doc>>,
}

impl<'doc> EncryptedDataTemplate<'doc> {
    /// Fully resolved establishment descriptors, bound to the original targets.
    #[must_use]
    pub fn data(&self) -> &EncryptedData {
        &self.data
    }

    /// Consume inspection when only the descriptor graph is needed.
    #[must_use]
    pub fn into_data(self) -> EncryptedData {
        self.data
    }

    /// Original `CipherValue` placeholders in resolved mechanism order.
    #[must_use]
    pub fn encapsulation_cipher_values(&self) -> &[Node<'doc, 'doc>] {
        &self.encapsulation_values
    }
}

/// Inspect a template with the operation's engine and registered XML IDs.
///
/// # Errors
/// Returns an error for invalid policy, source XML, template or key metadata,
/// failed reference processing, or exhausted parsing resources.
pub fn inspect_encrypted_data_template_node_with_context<'doc>(
    node: Node<'doc, 'doc>,
    policy: &crate::policy::EncryptionPolicy,
    backend: crate::XmlBackend,
    provider: &dyn crate::provider::CryptoProvider,
    id_attributes: &[crate::IdAttributeRegistration],
) -> Result<EncryptedDataTemplate<'doc>, XmlEncError> {
    let parse_budget = XmlParseWorkBudget::from_resources(&policy.resources);
    policy.validate()?;
    let policy = ParsingPolicy::from(policy);
    validate_node_document_policy(node, policy, &parse_budget, backend)?;
    let (data, _, encapsulation_values) = parse_encrypted_data_node_traced(
        node,
        policy,
        true,
        id_attributes,
        provider,
        None,
        Some(&parse_budget),
    )?;
    Ok(EncryptedDataTemplate {
        data,
        encapsulation_values,
    })
}

fn validate_node_document_policy(
    node: Node<'_, '_>,
    policy: ParsingPolicy<'_>,
    parse_budget: &XmlParseWorkBudget,
    backend: crate::XmlBackend,
) -> Result<(), XmlEncError> {
    parse_policy_document(node.document().input_text(), policy, parse_budget, backend)?;
    Ok(())
}

fn parse_policy_document<'a>(
    xml: &'a str,
    policy: ParsingPolicy<'_>,
    parse_budget: &XmlParseWorkBudget,
    backend: crate::XmlBackend,
) -> Result<Document<'a>, XmlEncError> {
    let settings =
        DocumentParseSettings::from_policy(*policy.xml, policy.resources).with_backend(backend);
    parse_borrowed_with_settings_and_budget(xml, settings, Some(parse_budget))
        .map_err(|error| map_document_error(error, settings))
}

pub(super) fn parse_encrypted_data_node_with_origins(
    node: Node<'_, '_>,
    policy: ParsingPolicy<'_>,
    allow_empty_cipher_values: bool,
    registrations: &[crate::IdAttributeRegistration],
    provider: &dyn crate::provider::CryptoProvider,
    references: Option<&super::CipherReferenceContext<'_>>,
    xml_parse: Option<&XmlParseWorkBudget>,
) -> Result<(EncryptedData, Vec<Option<crate::NodeId>>), XmlEncError> {
    parse_encrypted_data_node_traced(
        node,
        policy,
        allow_empty_cipher_values,
        registrations,
        provider,
        references,
        xml_parse,
    )
    .map(|(data, origins, _)| (data, origins))
}

type TracedEncryptedData<'doc> = (
    EncryptedData,
    Vec<Option<crate::NodeId>>,
    Vec<Node<'doc, 'doc>>,
);

fn parse_encrypted_data_node_traced<'doc>(
    node: Node<'doc, 'doc>,
    policy: ParsingPolicy<'_>,
    allow_empty_cipher_values: bool,
    registrations: &[crate::IdAttributeRegistration],
    provider: &dyn crate::provider::CryptoProvider,
    references: Option<&super::CipherReferenceContext<'_>>,
    xml_parse: Option<&XmlParseWorkBudget>,
) -> Result<TracedEncryptedData<'doc>, XmlEncError> {
    require_element(node, XMLENC_NS, "EncryptedData")?;
    let mut shared = SharedKeySourceParseBudget::new(policy, references)?;
    let mut budget = KeySourceParseBudget::new(policy, registrations, provider, &mut shared);
    budget.references = references;
    budget.xml_parse = xml_parse;
    validate_encrypted_type_attributes(node, policy)?;
    let mut children = element_children(node);
    let named = children
        .peek()
        .is_some_and(|child| child.has_tag_name((XMLENC_NS, "EncryptionMethod")));
    let encryption_method = match policy.default_method {
        // XML Encryption 1.1 section 3.1: EncryptionMethod is optional; when
        // it is absent the recipient must know the algorithm.
        Some(method) if !named => EncryptionMethod {
            algorithm: method.uri().to_owned(),
            key_size_bits: None,
            oaep_digest: None,
            mgf_algorithm: None,
            oaep_params: None,
            chacha: None,
        },
        _ => parse_encryption_method_with_limit(
            next_required(&mut children, "EncryptionMethod")?,
            policy.resources.max_encryption_metadata_bytes,
        )?,
    };
    if children
        .peek()
        .is_some_and(|child| child.has_tag_name((XMLENC_NS, "EncryptionMethod")))
    {
        return Err(XmlEncError::InvalidStructure(
            "EncryptedData contains more than one direct EncryptionMethod".into(),
        ));
    }

    let key_info_node = match children.peek() {
        Some(child) if child.has_tag_name((XMLDSIG_NS, "KeyInfo")) => {
            Some(next_required(&mut children, "KeyInfo")?)
        }
        _ => None,
    };
    if children
        .peek()
        .is_some_and(|child| child.has_tag_name((XMLDSIG_NS, "KeyInfo")))
    {
        return Err(duplicate_data_key_info());
    }

    let cipher_data = parse_cipher_data(
        next_required(&mut children, "CipherData")?,
        allow_empty_cipher_values
            || encryption_method.algorithm == super::DataEncryptionAlgorithm::ChaCha20.uri()
            || references.is_some_and(|references| references.leaves_out_ciphertext(node)),
        policy,
        &mut budget.shared.transforms,
        &mut budget.shared.retained_cipher_bytes,
    )?;
    consume_encryption_properties(&mut children);
    if children.next().is_some() {
        return Err(XmlEncError::InvalidStructure(
            "EncryptedData has unexpected child after CipherData".into(),
        ));
    }

    // Reject the containing value and policy before indirect KeyInfo processing
    // can resolve resources or execute transforms.
    if let Some(references) = references {
        references.validate_method(&encryption_method, true, provider)?;
        references.preflight_cipher_data(&cipher_data)?;
    }
    let key_info = parse_data_key_sources(
        node,
        key_info_node,
        policy,
        allow_empty_cipher_values,
        &mut budget,
    )?;

    let encrypted = EncryptedData {
        encapsulation_methods: key_info.encapsulation_methods,
        id: bounded_attribute(node, "Id", policy)?,
        encrypted_type: parse_encrypted_data_type(node.attribute("Type")),
        key_name: key_info.key_name,
        encryption_method,
        encrypted_keys: key_info.encrypted_keys,
        derived_keys: key_info.derived_keys,
        agreement_methods: key_info.agreement_methods,
        cipher_data,
    };
    validate_encrypted_data_metadata_inner(&encrypted, policy, allow_empty_cipher_values)?;
    Ok((encrypted, budget.origins, budget.encapsulation_values))
}

/// Every key source of the `EncryptedData` element `node`: those its `KeyInfo`
/// holds or refers to, then the detached keys bound to it.
fn parse_data_key_sources<'doc>(
    node: Node<'doc, 'doc>,
    key_info: Option<Node<'doc, 'doc>>,
    policy: ParsingPolicy<'_>,
    allow_empty_cipher_values: bool,
    budget: &mut KeySourceParseBudget<'_, 'doc, '_>,
) -> Result<ParsedKeyInfo, XmlEncError> {
    let mut parsed = match key_info {
        Some(key_info) => parse_key_info(key_info, policy, allow_empty_cipher_values, budget, 0)?,
        None => ParsedKeyInfo::default(),
    };
    append_detached_keys(
        node,
        &mut parsed,
        policy,
        allow_empty_cipher_values,
        budget,
        0,
    )?;
    Ok(parsed)
}

fn parse_key_info_encapsulation<'doc>(
    child: Node<'doc, 'doc>,
    policy: ParsingPolicy<'_>,
    allow_empty_cipher_values: bool,
    budget: &mut KeySourceParseBudget<'_, 'doc, '_>,
    depth: usize,
    parsed: &mut ParsedKeyInfo,
) -> Result<(), XmlEncError> {
    budget.charge()?;
    let mechanism =
        crate::key_establishment::parse_encapsulation(child, allow_empty_cipher_values)?;
    policy
        .key_establishment
        .check_encapsulation(mechanism.algorithm)?;
    let bytes = mechanism.ciphertext().len().div_ceil(3) * 4;
    let maximum = policy.resources.max_xml_document_bytes;
    let used = budget.shared.retained_cipher_bytes;
    if used > maximum || bytes > maximum - used {
        return Err(crate::policy::PolicyViolation::ResourceLimit {
            resource: crate::policy::resource_name::AGGREGATE_ENCRYPTION_CIPHER_VALUE_BYTES,
            maximum,
            actual: used.saturating_add(bytes),
        }
        .into());
    }
    budget.shared.retained_cipher_bytes += bytes;
    let info = match mechanism.key_info {
        Some(key_info) => parse_encapsulation_key_info(key_info, budget, depth + 1)?,
        None => crate::xmldsig::parse::KeyInfo::default(),
    };
    if allow_empty_cipher_values && budget.encrypted_key_depth == 0 {
        budget.encapsulation_values.push(mechanism.cipher_value);
    }
    parsed
        .encapsulation_methods
        .push(crate::key_establishment::EncapsulationMechanism {
            algorithm: mechanism.algorithm,
            key_info: info,
            ciphertext: mechanism.ciphertext().to_vec(),
        });
    parsed.source_nodes.push(child.id());
    Ok(())
}

fn merge_indirect_key_info(
    parsed: &mut ParsedKeyInfo,
    info: ParsedKeyInfo,
    resources: &crate::policy::ResourcePolicy,
) -> Result<(), XmlEncError> {
    if let Some(name) = info.key_name {
        if parsed.key_name.is_some() {
            return Err(XmlEncError::InvalidStructure(
                "indirect KeyInfo contains conflicting KeyName".into(),
            ));
        }
        parsed.key_name = Some(name);
    }
    if parsed.encrypted_keys.len() + info.encrypted_keys.len() > resources.max_encryption_recipients
    {
        return Err(crate::policy::PolicyViolation::ResourceLimit {
            resource: crate::policy::resource_name::ENCRYPTION_RECIPIENTS,
            maximum: resources.max_encryption_recipients,
            actual: parsed.encrypted_keys.len() + info.encrypted_keys.len(),
        }
        .into());
    }
    parsed.encrypted_keys.extend(info.encrypted_keys);
    parsed.source_nodes.extend(info.source_nodes);
    parsed.derived_keys.extend(info.derived_keys);
    parsed.agreement_methods.extend(info.agreement_methods);
    parsed
        .encapsulation_methods
        .extend(info.encapsulation_methods);
    Ok(())
}

fn parse_indirect_key_info<'doc>(
    child: Node<'doc, 'doc>,
    policy: ParsingPolicy<'_>,
    allow_empty_cipher_values: bool,
    budget: &mut KeySourceParseBudget<'_, 'doc, '_>,
    depth: usize,
    parsed: &mut ParsedKeyInfo,
) -> Result<(), XmlEncError> {
    // XMLDSig 1.1 §4.5.10 requires an empty KeyInfoReference and a KeyInfo
    // target: https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-KeyInfoReference
    let uri = child
        .attribute("URI")
        .ok_or(XmlEncError::MissingRequired("KeyInfoReference URI"))?;
    validate_metadata_len(uri.len(), policy.resources.max_encryption_metadata_bytes)?;
    if child.children().any(|node| {
        node.is_element()
            || node.is_text()
                && node.text().is_some_and(|text| {
                    !text
                        .bytes()
                        .all(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
                })
    }) {
        return Err(XmlEncError::InvalidStructure(
            "KeyInfoReference must be empty".into(),
        ));
    }
    let allowed = policy
        .uris
        .map_or(crate::xmldsig::UriTypeSet::SAME_DOCUMENT, |uris| {
            uris.key_info_references
        });
    // Checked as written; an external URI's resolved location is checked
    // when it is resolved (CipherReferenceContext::resolve_key_reference).
    if !allowed.allows_written(uri) {
        return Err(crate::policy::PolicyViolation::Algorithm {
            operation: "encryption KeyInfo reference URI",
            algorithm: uri.to_owned(),
        }
        .into());
    }
    budget.charge()?;
    if !uri.is_empty() && !uri.starts_with('#') {
        // A listing found the document missing: it names nothing yet.
        let Some(info) =
            parse_external_key_info(child, uri, allow_empty_cipher_values, budget, depth)?
        else {
            return Ok(());
        };
        return merge_indirect_key_info(parsed, info, policy.resources);
    }
    let target = budget.referenced_node(child, uri)?;
    let info = parse_key_info(target, policy, allow_empty_cipher_values, budget, depth + 1)?;
    merge_indirect_key_info(parsed, info, policy.resources)
}

/// The `KeyInfo` an external `KeyInfoReference` `child` names by `uri`,
/// read from the caller's bytes of its resource, the fragment selecting the
/// `KeyInfo` inside it ([XMLDSig 1.1 section 4.5.10]); `None` when a listing
/// found the document missing. The `CipherReference`s of its `EncryptedKey`s
/// are resolved in that document, as a retrieved `EncryptedKey`'s are.
///
/// [XMLDSig 1.1 section 4.5.10]: https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-KeyInfoReference
#[expect(
    clippy::expect_used,
    reason = "a processed key reference runs its body with the reference context and parse budget set"
)]
fn parse_external_key_info<'doc>(
    child: Node<'doc, 'doc>,
    uri: &str,
    allow_empty_cipher_values: bool,
    budget: &mut KeySourceParseBudget<'_, 'doc, '_>,
    depth: usize,
) -> Result<Option<ParsedKeyInfo>, XmlEncError> {
    budget
        .policy
        .resources
        .validate_key_info_reference_depth(depth + 1)?;
    let resource = uri.split_once('#').map_or(uri, |(resource, _)| resource);
    let fragment = &uri[resource.len()..];
    with_processed_key_reference(
        child,
        crate::xmldsig::ExternalResourceKind::KeyInfoReference,
        resource,
        &[],
        budget,
        |root, child_budget| {
            let target = if fragment.is_empty() || fragment == "#" {
                root
            } else {
                child_budget.referenced_node(root, fragment)?
            };
            require_element(target, XMLDSIG_NS, "KeyInfo")?;
            let mut info = parse_key_info(
                target,
                child_budget.policy,
                allow_empty_cipher_values,
                child_budget,
                depth + 1,
            )?;
            let context = child_budget
                .references
                .expect("processed reference context");
            // A recipient the decryption does not read needs no ciphertext.
            if !context.recipients_declined() {
                let parse = child_budget
                    .xml_parse
                    .expect("processed reference parse budget");
                let bound = context.bind_document_with_base(
                    target.document(),
                    child_budget.document_base.as_deref(),
                );
                let mut origins = child_budget.origins.iter();
                super::decrypt::resolve_nested_cipher_references(
                    &mut info.encrypted_keys,
                    target.document(),
                    &mut origins,
                    &bound,
                    parse,
                )?;
            }
            // Nodes of the retrieved document name nothing in the operation's.
            info.source_nodes.clear();
            Ok(info)
        },
    )
}

struct KeyRetrieval<'a> {
    uri: &'a str,
    transforms: Vec<crate::xmldsig::Transform>,
    declared_type: Option<RetrievedKeyType>,
}

fn parse_key_retrieval_transforms(
    child: Node<'_, '_>,
    budget: &mut KeySourceParseBudget<'_, '_, '_>,
) -> Result<Vec<crate::xmldsig::Transform>, XmlEncError> {
    let mut children = element_children(child);
    match children.next() {
        Some(container) if container.has_tag_name((XMLDSIG_NS, "Transforms")) => {
            if children.next().is_some() || container.children().all(|node| !node.is_element()) {
                return Err(XmlEncError::InvalidStructure(
                    "RetrievalMethod requires one nonempty ds:Transforms container".into(),
                ));
            }
            Ok(
                crate::xmldsig::transforms::parse_reference_transforms_with_budget(
                    container,
                    XMLDSIG_NS,
                    &mut budget.shared.transforms,
                )?,
            )
        }
        Some(_) => Err(XmlEncError::InvalidStructure(
            "unexpected RetrievalMethod child".into(),
        )),
        None => Ok(Vec::new()),
    }
}

fn parse_key_retrieval<'doc>(
    child: Node<'doc, 'doc>,
    policy: ParsingPolicy<'_>,
    budget: &mut KeySourceParseBudget<'_, 'doc, '_>,
) -> Result<KeyRetrieval<'doc>, XmlEncError> {
    // XMLDSig 1.1 §4.5.3 requires element-only content:
    // https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-RetrievalMethod
    if child.children().any(|node| {
        node.is_text()
            && node.text().is_some_and(|text| {
                !text
                    .bytes()
                    .all(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
            })
    }) {
        return Err(XmlEncError::InvalidStructure(
            "RetrievalMethod contains non-whitespace text".into(),
        ));
    }
    let uri = child
        .attribute("URI")
        .ok_or(XmlEncError::MissingRequired("RetrievalMethod URI"))?;
    validate_metadata_len(uri.len(), policy.resources.max_encryption_metadata_bytes)?;
    let allowed = policy
        .uris
        .map_or(crate::xmldsig::UriTypeSet::SAME_DOCUMENT, |uris| {
            uris.retrieval_methods
        });
    // Checked as written; an external URI's resolved location is checked
    // when it is resolved (CipherReferenceContext::resolve_key_reference).
    if !allowed.allows_written(uri) {
        return Err(crate::policy::PolicyViolation::Algorithm {
            operation: "encryption key retrieval URI",
            algorithm: uri.to_owned(),
        }
        .into());
    }
    let transforms = parse_key_retrieval_transforms(child, budget)?;
    let declared_type = child
        .attribute("Type")
        .map(|kind| {
            validate_metadata_len(kind.len(), policy.resources.max_encryption_metadata_bytes)?;
            RetrievedKeyType::parse(kind)
        })
        .transpose()?;
    Ok(KeyRetrieval {
        uri,
        transforms,
        declared_type,
    })
}

fn parse_retrieved_key_info<'doc>(
    child: Node<'doc, 'doc>,
    policy: ParsingPolicy<'_>,
    allow_empty_cipher_values: bool,
    budget: &mut KeySourceParseBudget<'_, 'doc, '_>,
    depth: usize,
    parsed: &mut ParsedKeyInfo,
) -> Result<(), XmlEncError> {
    // XMLEnc 1.1 §3.5.3 requires explicit Type to agree with the retrieved key:
    // https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-Extensions-to-KeyInfo
    let KeyRetrieval {
        uri,
        transforms,
        declared_type,
    } = parse_key_retrieval(child, policy, budget)?;
    if !uri.is_empty() && !uri.starts_with('#') || !transforms.is_empty() {
        budget.charge()?;
        match parse_processed_key_reference(
            child,
            uri,
            &transforms,
            declared_type,
            allow_empty_cipher_values,
            budget,
            depth + 1,
        )? {
            // A listing found the document missing: no key is read from it yet.
            None => {}
            Some(RetrievedKey::Encrypted(key)) => {
                if parsed.encrypted_keys.len() >= policy.resources.max_encryption_recipients {
                    return Err(crate::policy::PolicyViolation::ResourceLimit {
                        resource: crate::policy::resource_name::ENCRYPTION_RECIPIENTS,
                        maximum: policy.resources.max_encryption_recipients,
                        actual: parsed.encrypted_keys.len() + 1,
                    }
                    .into());
                }
                parsed.encrypted_keys.push(key);
            }
            Some(RetrievedKey::Derived(key)) => parsed.derived_keys.push(key),
        }
        return Ok(());
    }
    let target = budget.referenced_node(child, uri)?;
    if let Some(kind) = declared_type {
        kind.validate_target(target)?;
    }
    if target.has_tag_name((XMLENC11_NS, "DerivedKey")) {
        budget.charge()?;
        parsed.source_nodes.push(target.id());
        parsed.derived_keys.push(super::derived_key::parse(
            target,
            policy.resources,
            policy.xml.key_names,
        )?);
        return Ok(());
    }
    // A named ML-KEM EncryptedKey is decapsulated as a direct child would be.
    if crate::key_establishment::encapsulation_algorithm(target).is_some() {
        return parse_key_info_encapsulation(
            target,
            policy,
            allow_empty_cipher_values,
            budget,
            depth,
            parsed,
        );
    }
    budget.charge_recipient(policy.resources, parsed.encrypted_keys.len())?;
    parsed.source_nodes.push(target.id());
    parsed.encrypted_keys.push(parse_encrypted_key(
        target,
        policy,
        allow_empty_cipher_values,
        budget,
        depth + 1,
    )?);
    Ok(())
}

fn parse_key_info<'doc>(
    node: Node<'doc, 'doc>,
    policy: ParsingPolicy<'_>,
    allow_empty_cipher_values: bool,
    budget: &mut KeySourceParseBudget<'_, 'doc, '_>,
    depth: usize,
) -> Result<ParsedKeyInfo, XmlEncError> {
    require_element(node, XMLDSIG_NS, "KeyInfo")?;
    policy.resources.validate_key_info_reference_depth(depth)?;
    // Counts what `charge_recipient` counts below: an ML-KEM EncryptedKey is
    // a KEM ciphertext bounded by the key-source budget, not a recipient.
    let recipients = node
        .children()
        .filter(|child| {
            child.has_tag_name((XMLENC_NS, "EncryptedKey"))
                && crate::key_establishment::encapsulation_algorithm(*child).is_none()
        })
        .count();
    if recipients > policy.resources.max_encryption_recipients {
        return Err(crate::policy::PolicyViolation::ResourceLimit {
            resource: crate::policy::resource_name::ENCRYPTION_RECIPIENTS,
            maximum: policy.resources.max_encryption_recipients,
            actual: recipients,
        }
        .into());
    }
    if budget.ancestry.contains(&node.id()) {
        return Err(XmlEncError::InvalidStructure(
            "cyclic encryption KeyInfo reference".into(),
        ));
    }
    budget.ancestry.push(node.id());
    let mut parsed = ParsedKeyInfo::default();
    for (index, child) in node.children().filter(Node::is_element).enumerate() {
        // Every child is read before a key is selected, so each one counts.
        policy.resources.validate_key_info_children(index + 1)?;
        // An ML-KEM EncryptedKey carries a KEM ciphertext, not a wrapped or
        // RSA-encrypted key, so it is decapsulated rather than decrypted.
        if crate::key_establishment::encapsulation_algorithm(child).is_some() {
            parse_key_info_encapsulation(
                child,
                policy,
                allow_empty_cipher_values,
                budget,
                depth,
                &mut parsed,
            )?;
        } else if child.has_tag_name((XMLDSIG_NS, "KeyName")) {
            if parsed.key_name.is_some() {
                return Err(XmlEncError::InvalidStructure(
                    "KeyInfo contains more than one direct KeyName".into(),
                ));
            }
            parsed.key_name = Some(parse_key_name(child, policy)?);
        } else if child.has_tag_name((XMLENC_NS, "EncryptedKey")) {
            budget.charge_recipient(policy.resources, parsed.encrypted_keys.len())?;
            parsed.source_nodes.push(child.id());
            parsed.encrypted_keys.push(parse_encrypted_key(
                child,
                policy,
                allow_empty_cipher_values,
                budget,
                depth + 1,
            )?);
        } else if child.has_tag_name((XMLENC11_NS, "DerivedKey")) {
            budget.charge()?;
            parsed.source_nodes.push(child.id());
            parsed.derived_keys.push(super::derived_key::parse(
                child,
                policy.resources,
                policy.xml.key_names,
            )?);
        } else if child.has_tag_name((XMLENC_NS, "AgreementMethod")) {
            budget.charge()?;
            // Role parsing preflights against this same session before binary
            // metadata inspection, then charges embedded keys exactly once.
            parsed.agreement_methods.push(super::agreement::parse(
                child,
                policy.resources,
                &mut budget.shared.key_info,
                budget.provider,
            )?);
        } else if child.has_tag_name((XMLDSIG_NS, "RetrievalMethod")) {
            parse_retrieved_key_info(
                child,
                policy,
                allow_empty_cipher_values,
                budget,
                depth,
                &mut parsed,
            )?;
        } else if child.has_tag_name((crate::xmldsig::parse::XMLDSIG11_NS, "KeyInfoReference")) {
            parse_indirect_key_info(
                child,
                policy,
                allow_empty_cipher_values,
                budget,
                depth,
                &mut parsed,
            )?;
        }
    }
    budget.ancestry.pop();
    Ok(parsed)
}

fn parse_encapsulation_key_info<'doc>(
    node: Node<'doc, 'doc>,
    budget: &mut KeySourceParseBudget<'_, 'doc, '_>,
    depth: usize,
) -> Result<crate::xmldsig::parse::KeyInfo, XmlEncError> {
    use crate::xmldsig::parse::KeyInfoSource;
    budget
        .policy
        .resources
        .validate_key_info_reference_depth(depth)?;
    if budget.ancestry.contains(&node.id()) {
        return Err(XmlEncError::InvalidStructure(
            "cyclic encryption KeyInfo reference".into(),
        ));
    }
    budget.ancestry.push(node.id());
    let mut info = budget
        .shared
        .key_info
        .parse_with_provider_and_document_base(
            node,
            budget.provider,
            budget.document_base.as_deref(),
        )
        .map_err(super::agreement::map_key_info_error)?;
    if info
        .sources
        .iter()
        .any(|source| matches!(source, KeyInfoSource::KeyInfoReference { .. }))
    {
        let mut sources = Vec::new();
        // The parsed sources keep the document order of the KeyInfo's
        // children, so the n-th reference source is the n-th element.
        let mut elements = node.children().filter(|child| {
            child.has_tag_name((crate::xmldsig::parse::XMLDSIG11_NS, "KeyInfoReference"))
        });
        for source in std::mem::take(&mut info.sources) {
            if let KeyInfoSource::KeyInfoReference { uri } = source {
                let element = elements.next().ok_or_else(|| {
                    XmlEncError::OperationPlan("a KeyInfoReference source has no element".into())
                })?;
                // XMLDSig 1.1 §4.5.10 also applies inside the mechanism's KeyInfo.
                // Resolve before recipient selection, sharing ancestry and work.
                // https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-KeyInfoReference
                let allowed = budget
                    .policy
                    .uris
                    .map_or(crate::xmldsig::UriTypeSet::SAME_DOCUMENT, |uris| {
                        uris.key_info_references
                    });
                // Checked as written; the resolved location is checked when
                // an external URI is resolved.
                if !allowed.allows_written(&uri) {
                    return Err(crate::policy::PolicyViolation::Uri {
                        operation: "encryption KeyInfoReference",
                        reason: "URI class is disabled",
                    }
                    .into());
                }
                budget.charge()?;
                budget
                    .policy
                    .resources
                    .validate_key_info_reference_depth(depth + 1)?;
                let referenced = if uri.is_empty() || uri.starts_with('#') {
                    let target = budget.referenced_node(node, &uri)?;
                    parse_encapsulation_key_info(target, budget, depth + 1)?
                } else {
                    // `uri` is already resolved against the element's XML
                    // Base; the reference read resolves the URI as written,
                    // so a relative base is applied once.
                    let written = element.attribute("URI").unwrap_or_default();
                    let resource = written
                        .split_once('#')
                        .map_or(written, |(resource, _)| resource);
                    let fragment = &written[resource.len()..];
                    let referenced = with_processed_key_reference(
                        element,
                        crate::xmldsig::ExternalResourceKind::KeyInfoReference,
                        resource,
                        &[],
                        budget,
                        |root, child| {
                            let target = if fragment.is_empty() || fragment == "#" {
                                root
                            } else {
                                child.referenced_node(root, fragment)?
                            };
                            // §4.5.10 requires KeyInfo, not arbitrary retrieved key data.
                            require_element(target, XMLDSIG_NS, "KeyInfo")?;
                            parse_encapsulation_key_info(target, child, depth + 1)
                        },
                    )?;
                    // A listing found the document missing: it names nothing yet.
                    let Some(referenced) = referenced else {
                        continue;
                    };
                    referenced
                };
                sources.extend(referenced.sources);
            } else {
                sources.push(source);
            }
        }
        info.sources = sources;
    }
    budget.ancestry.pop();
    Ok(info)
}

enum RetrievedKey {
    Encrypted(EncryptedKey),
    Derived(super::DerivedKey),
}

#[derive(Clone, Copy)]
enum RetrievedKeyType {
    Encrypted,
    Derived,
}

impl RetrievedKeyType {
    fn parse(uri: &str) -> Result<Self, XmlEncError> {
        // XMLEnc 1.1 §3.5.2 specifies the xmlenc11 identifier, while §3.5.3
        // prints xmlenc. Accept the latter as an interoperability alias; both
        // still require an xenc11:DerivedKey target, including after transforms.
        // https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-DerivedKey
        // https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-RetrievalMethod
        match uri {
            "http://www.w3.org/2001/04/xmlenc#EncryptedKey" => Ok(Self::Encrypted),
            "http://www.w3.org/2009/xmlenc11#DerivedKey"
            | "http://www.w3.org/2001/04/xmlenc#DerivedKey" => Ok(Self::Derived),
            _ => Err(XmlEncError::InvalidStructure(
                "unsupported encryption RetrievalMethod Type".into(),
            )),
        }
    }

    fn validate_target(self, node: Node<'_, '_>) -> Result<(), XmlEncError> {
        let (namespace, tag) = match self {
            Self::Encrypted => (XMLENC_NS, "EncryptedKey"),
            Self::Derived => (XMLENC11_NS, "DerivedKey"),
        };
        if node.has_tag_name((namespace, tag)) {
            Ok(())
        } else {
            Err(XmlEncError::InvalidStructure(format!(
                "RetrievalMethod Type disagrees with {tag} target"
            )))
        }
    }
}

#[expect(
    clippy::expect_used,
    reason = "a processed key reference runs its body with the reference context and parse budget set"
)]
fn parse_processed_key_reference(
    source: Node<'_, '_>,
    uri: &str,
    transforms: &[crate::xmldsig::transforms::Transform],
    declared_type: Option<RetrievedKeyType>,
    allow_empty: bool,
    budget: &mut KeySourceParseBudget<'_, '_, '_>,
    depth: usize,
) -> Result<Option<RetrievedKey>, XmlEncError> {
    budget
        .policy
        .resources
        .validate_key_info_reference_depth(depth)?;
    with_processed_key_reference(
        source,
        crate::xmldsig::ExternalResourceKind::RetrievalMethod,
        uri,
        transforms,
        budget,
        |target, child_budget| {
            if let Some(kind) = declared_type {
                kind.validate_target(target)?;
            }
            if target.has_tag_name((XMLENC11_NS, "DerivedKey")) {
                return Ok(RetrievedKey::Derived(super::derived_key::parse(
                    target,
                    child_budget.policy.resources,
                    child_budget.policy.xml.key_names,
                )?));
            }
            // A KEM ciphertext keeps no binding to a transformed or external
            // copy of the document, so it is named only in the same document.
            if crate::key_establishment::encapsulation_algorithm(target).is_some() {
                return Err(XmlEncError::InvalidStructure(
                    "an ML-KEM EncryptedKey can be retrieved only from the same document without transforms"
                        .into(),
                ));
            }
            let mut key = parse_encrypted_key(
                target,
                child_budget.policy,
                allow_empty,
                child_budget,
                depth,
            )?;
            let context = child_budget
                .references
                .expect("processed reference context");
            // A recipient the decryption does not read needs no ciphertext.
            if context.recipients_declined() {
                return Ok(RetrievedKey::Encrypted(key));
            }
            let parse = child_budget
                .xml_parse
                .expect("processed reference parse budget");
            let bound = context
                .bind_document_with_base(target.document(), child_budget.document_base.as_deref());
            let mut origins = child_budget.origins.iter();
            super::decrypt::resolve_nested_cipher_references(
                core::slice::from_mut(&mut key),
                target.document(),
                &mut origins,
                &bound,
                parse,
            )?;
            if origins.next().is_some() {
                return Err(XmlEncError::OperationPlan(
                    "unused processed key origin".into(),
                ));
            }
            Ok(RetrievedKey::Encrypted(key))
        },
    )
}

/// Reads the key document `uri` names from `source` with `consume`; `None`
/// when a listing recorded the document as missing.
fn with_processed_key_reference<T>(
    source: Node<'_, '_>,
    kind: crate::xmldsig::ExternalResourceKind,
    uri: &str,
    transforms: &[crate::xmldsig::transforms::Transform],
    budget: &mut KeySourceParseBudget<'_, '_, '_>,
    consume: impl for<'doc> FnOnce(
        Node<'doc, 'doc>,
        &mut KeySourceParseBudget<'_, 'doc, '_>,
    ) -> Result<T, XmlEncError>,
) -> Result<Option<T>, XmlEncError> {
    use sha2::Digest as _;
    let policy = budget.policy;
    let context = budget.references.ok_or_else(|| {
        XmlEncError::InvalidStructure(
            "processed key retrieval requires an operation resource context".into(),
        )
    })?;
    let parse = budget
        .xml_parse
        .ok_or_else(|| XmlEncError::OperationPlan("missing key resource parse budget".into()))?;
    let Some((bytes, base)) = context.resolve_key_reference(
        source,
        kind,
        uri,
        transforms,
        budget.document_base.as_deref(),
        parse,
    )?
    else {
        return Ok(None);
    };
    policy.resources.validate_xml_document_len(bytes.len())?;
    // Equality is over the selected, bounded result, never a phase-local node
    // handle or a scan/hash of every unused caller resource.
    let fingerprint: [u8; 32] = sha2::Sha256::digest(&bytes).into();
    if budget
        .shared
        .reference_ancestry
        .iter()
        .any(|(identity, hash)| identity == &base && hash == &fingerprint)
    {
        return Err(XmlEncError::InvalidStructure(
            "cyclic processed encryption key reference".into(),
        ));
    }
    budget
        .shared
        .reference_ancestry
        .push((base.clone(), fingerprint));
    let settings = DocumentParseSettings::from_policy(*policy.xml, policy.resources)
        .with_backend(context.backend());
    let xml = crate::document::decode_xml_with_budget(
        &bytes,
        policy.resources.max_xml_document_bytes,
        Some(parse),
    )
    .map_err(|error| map_document_error(error, settings))?;
    let document = parse_policy_document(&xml, policy, parse, context.backend())?;
    let mut child_budget = KeySourceParseBudget::new(
        budget.policy,
        budget.registrations,
        budget.provider,
        &mut *budget.shared,
    );
    child_budget.references = Some(context);
    child_budget.xml_parse = Some(parse);
    child_budget.document_base = base;
    let result = context.reading_through(source, || {
        consume(document.root_element(), &mut child_budget)
    })?;
    budget
        .origins
        .extend(child_budget.origins.iter().map(|_| None));
    budget.shared.reference_ancestry.pop();
    Ok(Some(result))
}

fn inventory_detached_keys<'doc>(
    node: Node<'doc, 'doc>,
    policy: ParsingPolicy<'_>,
    budget: &mut KeySourceParseBudget<'_, 'doc, '_>,
) -> Result<(), XmlEncError> {
    if budget.detached.is_some() {
        return Ok(());
    }
    let mut candidates = Vec::new();
    let maximum = policy.resources.effective_xml_nodes() as usize;
    for (index, candidate) in node.document().descendants().enumerate() {
        if index >= maximum {
            return Err(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::XML_NODES,
                maximum,
                actual: index + 1,
            }
            .into());
        }
        if candidate.has_tag_name((XMLENC_NS, "EncryptedKey"))
            || candidate.has_tag_name((XMLENC11_NS, "DerivedKey"))
        {
            candidates.push(candidate.id());
        }
    }
    budget.detached = Some(candidates);
    Ok(())
}

fn detached_key_matches<'doc>(
    node: Node<'doc, 'doc>,
    candidate: Node<'doc, 'doc>,
    expected_name: Option<&str>,
    derived: bool,
    policy: ParsingPolicy<'_>,
    budget: &mut KeySourceParseBudget<'_, 'doc, '_>,
) -> bool {
    let named = expected_name.is_some_and(|expected| {
        candidate
            .children()
            .find(|child| {
                child.has_tag_name(if derived {
                    (XMLENC11_NS, "DerivedKeyName")
                } else {
                    (XMLENC_NS, "CarriedKeyName")
                })
            })
            .is_some_and(|label| {
                label.children().all(|child| !child.is_element())
                    && policy
                        .xml
                        .key_names
                        .carries(label.children().filter_map(Node::text), expected)
            })
    });
    let mut referenced = false;
    for list in candidate
        .children()
        .filter(|child| child.has_tag_name((XMLENC_NS, "ReferenceList")))
    {
        let data_target = node.has_tag_name((XMLENC_NS, "EncryptedData"));
        for child in list.children() {
            if !child.has_tag_name((
                XMLENC_NS,
                if data_target {
                    "DataReference"
                } else {
                    "KeyReference"
                },
            )) {
                continue;
            }
            let Some(uri) = child.attribute("URI") else {
                continue;
            };
            if !uri.is_empty() && !uri.starts_with('#') {
                continue;
            }
            if uri.len() > policy.resources.max_encryption_metadata_bytes {
                continue;
            }
            if budget
                .resolver(node)
                .same_document_reference_targets(uri, node.id())
            {
                referenced = true;
                break;
            }
        }
        if referenced {
            break;
        }
    }
    named || referenced
}

#[expect(
    clippy::expect_used,
    reason = "inventory_detached_keys has just initialized the inventory from this document's nodes"
)]
fn append_detached_keys<'doc>(
    node: Node<'doc, 'doc>,
    info: &mut ParsedKeyInfo,
    policy: ParsingPolicy<'_>,
    allow_empty_cipher_values: bool,
    budget: &mut KeySourceParseBudget<'_, 'doc, '_>,
    depth: usize,
) -> Result<(), XmlEncError> {
    // XMLEnc §§3.5.1, 3.5.2 and 3.6 bind detached transports/derivations to either
    // encrypted-object class. Inventory node IDs once, not the document once
    // per recursive key. Original nodes retain namespaces and provenance.
    // https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-ReferenceList
    inventory_detached_keys(node, policy, budget)?;
    let count = budget
        .detached
        .as_ref()
        .expect("inventory initialized")
        .len();
    for index in 0..count {
        let id = budget.detached.as_ref().expect("inventory initialized")[index];
        let candidate = node
            .document()
            .get_node(id)
            .expect("inventory belongs to this document");
        let derived = candidate.has_tag_name((XMLENC11_NS, "DerivedKey"));
        let matches = detached_key_matches(
            node,
            candidate,
            info.key_name.as_deref(),
            derived,
            policy,
            budget,
        );
        if !matches {
            continue;
        }
        // Once associated, validate the entire list, including malformed
        // siblings and URI grammar, before parsing or resolving key sources.
        for list in candidate
            .children()
            .filter(|child| child.has_tag_name((XMLENC_NS, "ReferenceList")))
        {
            visit_reference_list(list, policy.resources, |_, uri| {
                if uri.is_empty() || uri.starts_with('#') {
                    budget
                        .resolver(candidate)
                        .node_for_same_document_reference(uri)?;
                }
                Ok(())
            })?;
        }
        if budget.ancestry.contains(&id) {
            return Err(XmlEncError::InvalidStructure(
                "cyclic detached EncryptedKey association".into(),
            ));
        }
        if info.source_nodes.contains(&id) {
            continue;
        }
        if derived {
            budget.charge()?;
            info.source_nodes.push(id);
            info.derived_keys.push(super::derived_key::parse(
                candidate,
                policy.resources,
                policy.xml.key_names,
            )?);
            continue;
        }
        budget.charge_recipient(policy.resources, info.encrypted_keys.len())?;
        info.source_nodes.push(id);
        info.encrypted_keys.push(parse_encrypted_key(
            candidate,
            policy,
            allow_empty_cipher_values,
            budget,
            depth + 1,
        )?);
    }
    Ok(())
}

fn preflight_encrypted_key_sources(
    key_info_node: Option<Node<'_, '_>>,
    encryption_method: &EncryptionMethod,
    cipher_data: &CipherData,
    budget: &KeySourceParseBudget<'_, '_, '_>,
) -> Result<(), XmlEncError> {
    if let Some(references) = budget.references {
        // A recipient the decryption does not read needs neither its method
        // nor its CipherReference admitted.
        if references.recipients_declined() {
            return Ok(());
        }
        // Unused recipients remain skippable; only indirect work requires
        // validating the key method at this stage.
        if key_info_node.is_some_and(|info| info.descendants().any(is_key_info_reference)) {
            references.validate_method(encryption_method, false, budget.provider)?;
        }
        references.preflight_cipher_data(cipher_data)?;
    }
    Ok(())
}

fn parse_encrypted_key<'doc>(
    node: Node<'doc, 'doc>,
    policy: ParsingPolicy<'_>,
    allow_empty_cipher_values: bool,
    budget: &mut KeySourceParseBudget<'_, 'doc, '_>,
    depth: usize,
) -> Result<EncryptedKey, XmlEncError> {
    require_element(node, XMLENC_NS, "EncryptedKey")?;
    // XMLEnc §3.5 allows EncryptedKey inside another key's KeyInfo. The
    // product indirection ceiling bounds both parsing and execution stacks.
    // https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-Extensions-to-KeyInfo
    policy.resources.validate_key_info_reference_depth(depth)?;
    if budget.ancestry.contains(&node.id()) {
        return Err(XmlEncError::InvalidStructure(
            "cyclic EncryptedKey reference".into(),
        ));
    }
    budget.ancestry.push(node.id());
    budget.origins.push(Some(node.id()));
    budget.encrypted_key_depth += 1;
    validate_encrypted_type_attributes(node, policy)?;
    let mut children = element_children(node);
    let encryption_method = parse_encryption_method_with_limit(
        next_required(&mut children, "EncryptionMethod")?,
        policy.resources.max_encryption_metadata_bytes,
    )?;
    if children
        .peek()
        .is_some_and(|child| child.has_tag_name((XMLENC_NS, "EncryptionMethod")))
    {
        return Err(XmlEncError::InvalidStructure(
            "EncryptedKey contains more than one direct EncryptionMethod".into(),
        ));
    }
    let key_info_node = if children
        .peek()
        .is_some_and(|child| child.has_tag_name((XMLDSIG_NS, "KeyInfo")))
    {
        Some(next_required(&mut children, "KeyInfo")?)
    } else {
        None
    };
    if children
        .peek()
        .is_some_and(|child| child.has_tag_name((XMLDSIG_NS, "KeyInfo")))
    {
        return Err(XmlEncError::InvalidStructure(
            "EncryptedKey contains more than one direct KeyInfo".into(),
        ));
    }
    let cipher_data = parse_cipher_data(
        next_required(&mut children, "CipherData")?,
        allow_empty_cipher_values,
        policy,
        &mut budget.shared.transforms,
        &mut budget.shared.retained_cipher_bytes,
    )?;
    consume_encryption_properties(&mut children);
    let reference_list = next_optional(&mut children, XMLENC_NS, "ReferenceList", |node| {
        parse_reference_list(node, policy)
    })?;
    let carried_key_name = next_optional(&mut children, XMLENC_NS, "CarriedKeyName", |node| {
        parse_carried_key_name(node, policy)
    })?;
    if children.next().is_some() {
        return Err(XmlEncError::InvalidStructure(
            "EncryptedKey has unexpected child after CipherData".into(),
        ));
    }
    preflight_encrypted_key_sources(key_info_node, &encryption_method, &cipher_data, budget)?;
    let mut key_info = match key_info_node {
        Some(key_info) => {
            parse_key_info(key_info, policy, allow_empty_cipher_values, budget, depth)?
        }
        None => ParsedKeyInfo::default(),
    };
    append_detached_keys(
        node,
        &mut key_info,
        policy,
        allow_empty_cipher_values,
        budget,
        depth,
    )?;
    budget.ancestry.pop();
    budget.encrypted_key_depth -= 1;
    Ok(EncryptedKey {
        sources: super::EncryptionKeySources {
            encapsulation_methods: key_info.encapsulation_methods,
            encrypted_keys: key_info.encrypted_keys,
            derived_keys: key_info.derived_keys,
            agreement_methods: key_info.agreement_methods,
        },
        id: bounded_attribute(node, "Id", policy)?,
        recipient: bounded_attribute(node, "Recipient", policy)?,
        key_name: key_info.key_name,
        encryption_method,
        cipher_data,
        reference_list,
        carried_key_name,
    })
}

fn parse_carried_key_name(
    node: Node<'_, '_>,
    policy: ParsingPolicy<'_>,
) -> Result<String, XmlEncError> {
    require_element(node, XMLENC_NS, "CarriedKeyName")?;
    let value =
        policy
            .xml
            .key_names
            .owned_name(bounded_simple_text(node, "CarriedKeyName", policy)?);
    if value.is_empty() {
        return Err(XmlEncError::InvalidStructure(
            "CarriedKeyName is empty".into(),
        ));
    }
    Ok(value)
}

fn parse_key_name(node: Node<'_, '_>, policy: ParsingPolicy<'_>) -> Result<String, XmlEncError> {
    let value = policy
        .xml
        .key_names
        .owned_name(bounded_simple_text(node, "KeyName", policy)?);
    if value.is_empty() {
        return Err(XmlEncError::InvalidStructure("KeyName is empty".into()));
    }
    Ok(value)
}

fn parse_reference_list(
    node: Node<'_, '_>,
    policy: ParsingPolicy<'_>,
) -> Result<ReferenceList, XmlEncError> {
    parse_reference_list_with_resources(node, policy.resources)
}

pub(super) fn parse_reference_list_with_resources(
    node: Node<'_, '_>,
    resources: &crate::policy::ResourcePolicy,
) -> Result<ReferenceList, XmlEncError> {
    require_element(node, XMLENC_NS, "ReferenceList")?;
    let mut data_references = Vec::new();
    let mut key_references = Vec::new();
    visit_reference_list(node, resources, |data_reference, uri| {
        if data_reference {
            data_references.push(uri.to_owned());
        } else {
            key_references.push(uri.to_owned());
        }
        Ok(())
    })?;
    Ok(ReferenceList {
        data_references,
        key_references,
    })
}

fn visit_reference_list(
    node: Node<'_, '_>,
    resources: &crate::policy::ResourcePolicy,
    mut visit: impl FnMut(bool, &str) -> Result<(), XmlEncError>,
) -> Result<(), XmlEncError> {
    require_element(node, XMLENC_NS, "ReferenceList")?;
    let mut count = 0;
    // XMLEnc 1.1 §3.6: an element-only choice of DataReference/KeyReference;
    // URI is required, but its anyURI type does not require a nonempty value.
    // Validate the choice before allocating its URI or consulting a resolver.
    // https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-ReferenceList
    for child in node.children() {
        if child.is_text()
            && child.text().is_some_and(|text| {
                !text
                    .bytes()
                    .all(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
            })
        {
            return Err(XmlEncError::InvalidStructure(
                "ReferenceList contains character data".into(),
            ));
        }
        if !child.is_element() {
            continue;
        }
        let data_reference = match (child.tag_name().namespace(), child.tag_name().name()) {
            (Some(XMLENC_NS), "DataReference") => true,
            (Some(XMLENC_NS), "KeyReference") => false,
            _ => {
                return Err(XmlEncError::InvalidStructure(format!(
                    "unsupported ReferenceList child {}",
                    child.tag_name().name(),
                )));
            }
        };
        count += 1;
        if count > resources.max_encryption_references {
            return Err(crate::policy::PolicyViolation::ResourceLimit {
                resource: crate::policy::resource_name::ENCRYPTION_REFERENCES,
                maximum: resources.max_encryption_references,
                actual: count,
            }
            .into());
        }
        let uri = child
            .attribute("URI")
            .ok_or(XmlEncError::MissingRequired("Reference URI attribute"))?;
        validate_metadata_len(uri.len(), resources.max_encryption_metadata_bytes)?;
        visit(data_reference, uri)?;
    }
    if count == 0 {
        return Err(XmlEncError::InvalidStructure(
            "ReferenceList must contain at least one reference".into(),
        ));
    }
    Ok(())
}

fn consume_encryption_properties<'a, I>(children: &mut std::iter::Peekable<I>)
where
    I: Iterator<Item = Node<'a, 'a>>,
{
    if children
        .peek()
        .is_some_and(|child| child.has_tag_name((XMLENC_NS, "EncryptionProperties")))
    {
        let _ = children.next();
    }
}

impl EncryptionMethod {
    /// Parse the `EncryptionMethod` element `node`, its key size, OAEP and
    /// `ChaCha` parameters included, each value within the operation's
    /// `max_encryption_metadata_bytes`.
    ///
    /// # Errors
    /// Returns a node that is no `EncryptionMethod`, malformed parameters, or
    /// a value beyond the metadata limit of `resources`.
    pub fn from_element(
        node: Node<'_, '_>,
        resources: &crate::policy::ResourcePolicy,
    ) -> Result<Self, XmlEncError> {
        parse_encryption_method_with_limit(node, resources.max_encryption_metadata_bytes)
    }
}

fn parse_method_algorithm(
    node: Node<'_, '_>,
    missing_attribute: &'static str,
    metadata_limit: usize,
) -> Result<String, XmlEncError> {
    let algorithm = node
        .attribute("Algorithm")
        .ok_or(XmlEncError::MissingRequired(missing_attribute))?;
    validate_metadata_len(algorithm.len(), metadata_limit)?;
    Ok(algorithm.to_owned())
}

fn parse_chacha_parameter(
    child: Node<'_, '_>,
    name: &str,
    parameters: &mut super::ChaChaParameters,
    metadata_limit: usize,
) -> Result<(), XmlEncError> {
    // RFC 9231 §§2.6.7-2.6.8 uses unqualified parameters; both accepted
    // namespace forms share this check: https://www.rfc-editor.org/rfc/rfc9231.html#section-2.6.7
    match name {
        "Nonce" if parameters.nonce.is_none() => {
            parameters.nonce = Some(parse_chacha_hex(child, "Nonce", metadata_limit)?);
        }
        "Counter" if parameters.counter.is_none() => {
            parameters.counter = Some(parse_chacha_hex(child, "Counter", metadata_limit)?);
        }
        "AAD" if parameters.aad.is_none() => {
            parameters.aad = Some(bounded_simple_text_with_limit(
                child,
                "AAD",
                metadata_limit,
            )?);
        }
        _ => {
            return Err(XmlEncError::InvalidStructure(format!(
                "duplicate ChaCha {name}"
            )));
        }
    }
    Ok(())
}

fn parse_encryption_method_with_limit(
    node: Node<'_, '_>,
    metadata_limit: usize,
) -> Result<EncryptionMethod, XmlEncError> {
    require_element(node, XMLENC_NS, "EncryptionMethod")?;
    let algorithm =
        parse_method_algorithm(node, "EncryptionMethod Algorithm attribute", metadata_limit)?;

    let mut oaep_digest = None;
    let mut mgf_algorithm = None;
    let mut oaep_params = None;
    let mut key_size_bits = None;
    let mut chacha = None;
    for child in node.children().filter(Node::is_element) {
        match (child.tag_name().namespace(), child.tag_name().name()) {
            (Some(XMLENC_NS), "KeySize")
                if key_size_bits.is_none()
                    && oaep_params.is_none()
                    && oaep_digest.is_none()
                    && mgf_algorithm.is_none()
                    && chacha.is_none() =>
            {
                key_size_bits = Some(parse_key_size(child, metadata_limit)?);
            }
            (Some(XMLENC_NS), "OAEPparams") if oaep_params.is_none() => {
                oaep_params = Some(decode_bounded_base64_text(
                    child,
                    "OAEPparams",
                    metadata_limit,
                )?);
            }
            (Some(XMLDSIG_NS), "DigestMethod") if oaep_digest.is_none() => {
                oaep_digest = Some(parse_method_algorithm(
                    child,
                    "DigestMethod Algorithm attribute",
                    metadata_limit,
                )?);
            }
            (Some(XMLENC11_NS), "MGF") if mgf_algorithm.is_none() => {
                mgf_algorithm = Some(parse_method_algorithm(
                    child,
                    "MGF Algorithm attribute",
                    metadata_limit,
                )?);
            }
            (
                None | Some("http://www.w3.org/2021/04/xmldsig-more#"),
                name @ ("Nonce" | "Counter" | "AAD"),
            ) => {
                // RFC 9231 §§2.6.7-2.6.8 uses unqualified parameters;
                // libxmlsec1 1.3.13 uses the namespaced draft form. Both share
                // validation, including duplicate detection across forms.
                // https://www.rfc-editor.org/rfc/rfc9231.html#section-2.6.7
                let parameters = chacha.get_or_insert_with(super::ChaChaParameters::default);
                parse_chacha_parameter(child, name, parameters, metadata_limit)?;
            }
            _ => {
                return Err(XmlEncError::InvalidStructure(format!(
                    "unsupported EncryptionMethod child {}",
                    child.tag_name().name()
                )));
            }
        }
    }

    if chacha.is_none() && algorithm == super::DataEncryptionAlgorithm::ChaCha20Poly1305.uri() {
        chacha = Some(super::ChaChaParameters::default());
    }
    let method = EncryptionMethod {
        algorithm,
        key_size_bits,
        oaep_digest,
        mgf_algorithm,
        oaep_params,
        chacha,
    };
    method.validate_structure()?;
    Ok(method)
}

fn parse_chacha_hex<const N: usize>(
    node: Node<'_, '_>,
    field: &'static str,
    metadata_limit: usize,
) -> Result<[u8; N], XmlEncError> {
    let value = bounded_simple_text_with_limit(node, field, metadata_limit)?;
    let value = value.trim_matches([' ', '\t', '\r', '\n']);
    if value.len() != N * 2 {
        return Err(XmlEncError::InvalidStructure(format!(
            "ChaCha {field} requires {} hexadecimal digits",
            N * 2
        )));
    }
    let mut result = [0; N];
    for (byte, pair) in result.iter_mut().zip(value.as_bytes().as_chunks::<2>().0) {
        let digit = |value: u8| match value {
            b'0'..=b'9' => Some(value - b'0'),
            b'a'..=b'f' => Some(value - b'a' + 10),
            b'A'..=b'F' => Some(value - b'A' + 10),
            _ => None,
        };
        *byte = digit(pair[0])
            .zip(digit(pair[1]))
            .map(|(high, low)| high * 16 + low)
            .ok_or_else(|| {
                XmlEncError::InvalidStructure(format!("invalid ChaCha {field} hexBinary"))
            })?;
    }
    Ok(result)
}

fn parse_key_size(node: Node<'_, '_>, metadata_limit: usize) -> Result<usize, XmlEncError> {
    let value = bounded_simple_text_with_limit(node, "KeySize", metadata_limit)?;
    let value = value.trim();
    let bits = value
        .parse::<usize>()
        .map_err(|_| XmlEncError::InvalidStructure("KeySize must be a positive integer".into()))?;
    if bits == 0 {
        return Err(XmlEncError::InvalidStructure(
            "KeySize must be a positive integer".into(),
        ));
    }
    Ok(bits)
}

fn parse_cipher_data(
    node: Node<'_, '_>,
    allow_empty: bool,
    policy: ParsingPolicy<'_>,
    transform_budget: &mut crate::xmldsig::transforms::XPathSignatureParseBudget,
    retained_cipher_bytes: &mut usize,
) -> Result<CipherData, XmlEncError> {
    require_element(node, XMLENC_NS, "CipherData")?;
    let mut children = element_children(node);
    let value = next_required(&mut children, "CipherValue")?;
    if children.next().is_some() {
        return Err(XmlEncError::InvalidStructure(
            "CipherData must contain exactly one CipherValue or CipherReference".into(),
        ));
    }
    // XMLEnc 1.1 section 3.3 defines a choice, not two optional siblings.
    // https://www.w3.org/TR/2013/REC-xmlenc-core1-20130411/#sec-CipherData
    if value.has_tag_name((XMLENC_NS, "CipherReference")) {
        let (uri, transforms) =
            super::cipher_reference::parse_reference(value, policy.resources, transform_budget)?;
        return Ok(CipherData::Reference {
            uri: uri.to_owned(),
            transforms,
        });
    }
    require_element(value, XMLENC_NS, "CipherValue")?;
    // XSD 1.0 section 3.2.16 permits only XML whitespace in base64Binary.
    // Borrow text across comments/CDATA; validate before retaining one buffer.
    // https://www.w3.org/TR/2004/REC-xmlschema-2-20041028/#base64Binary
    let payload = crate::xmldsig::whitespace::XmlBase64Payload::bounded(
        value,
        usize::MAX,
        MAX_CIPHER_VALUE_BASE64_LEN,
    )
    .map_err(|reason| {
        if reason == "unexpected nested element" {
            XmlEncError::InvalidStructure("CipherValue must not contain element children".into())
        } else {
            XmlEncError::Base64(format!("CipherValue: {reason}"))
        }
    })?;
    if payload.normalized_len == 0 && !allow_empty {
        return Err(XmlEncError::Base64("CipherValue is empty".into()));
    }
    let maximum = policy.resources.max_xml_document_bytes;
    if payload.normalized_len > maximum - *retained_cipher_bytes {
        return Err(crate::policy::PolicyViolation::ResourceLimit {
            resource: crate::policy::resource_name::AGGREGATE_ENCRYPTION_CIPHER_VALUE_BYTES,
            maximum,
            actual: retained_cipher_bytes.saturating_add(payload.normalized_len),
        }
        .into());
    }
    *retained_cipher_bytes += payload.normalized_len;
    Ok(CipherData::Value {
        value: payload
            .normalized()
            .map_err(|reason| XmlEncError::Base64(format!("CipherValue: {reason}")))?,
    })
}

fn bounded_simple_text(
    node: Node<'_, '_>,
    field: &'static str,
    policy: ParsingPolicy<'_>,
) -> Result<String, XmlEncError> {
    bounded_simple_text_with_limit(node, field, policy.resources.max_encryption_metadata_bytes)
}

pub(super) fn bounded_simple_text_with_limit(
    node: Node<'_, '_>,
    field: &'static str,
    maximum: usize,
) -> Result<String, XmlEncError> {
    if node.children().any(|child| child.is_element()) {
        return Err(XmlEncError::InvalidStructure(format!(
            "{field} must not contain element children"
        )));
    }
    let mut value = String::new();
    for text in node.children().filter(Node::is_text).filter_map(Node::text) {
        let actual = value.len().saturating_add(text.len());
        validate_metadata_len(actual, maximum)?;
        value.push_str(text);
    }
    Ok(value)
}

fn bounded_attribute(
    node: Node<'_, '_>,
    attribute: &str,
    policy: ParsingPolicy<'_>,
) -> Result<Option<String>, XmlEncError> {
    let Some(value) = node.attribute(attribute) else {
        return Ok(None);
    };
    validate_metadata_len(value.len(), policy.resources.max_encryption_metadata_bytes)?;
    Ok(Some(value.to_owned()))
}

pub(super) fn validate_metadata_len(actual: usize, maximum: usize) -> Result<(), XmlEncError> {
    if actual <= maximum {
        Ok(())
    } else {
        Err(crate::policy::PolicyViolation::ResourceLimit {
            resource: crate::policy::resource_name::ENCRYPTION_METADATA_BYTES,
            maximum,
            actual,
        }
        .into())
    }
}

pub(super) fn validate_encrypted_data_metadata<'a>(
    encrypted: &EncryptedData,
    policy: impl Into<ParsingPolicy<'a>>,
) -> Result<(), XmlEncError> {
    let policy = policy.into();
    validate_encrypted_data_metadata_inner(encrypted, policy, false)
}

fn validate_encrypted_data_metadata_inner(
    encrypted: &EncryptedData,
    policy: ParsingPolicy<'_>,
    template: bool,
) -> Result<(), XmlEncError> {
    let maximum = policy.resources.max_encryption_metadata_bytes;
    let validate = |value: Option<&str>| validate_metadata_len(value.map_or(0, str::len), maximum);
    validate(encrypted.id.as_deref())?;
    if let Some(encrypted_type) = encrypted.encrypted_type.as_ref() {
        let value = match encrypted_type {
            EncryptedDataType::Element => "http://www.w3.org/2001/04/xmlenc#Element",
            EncryptedDataType::Content => "http://www.w3.org/2001/04/xmlenc#Content",
            EncryptedDataType::Other(value) => value,
        };
        validate(Some(value))?;
    }
    validate(encrypted.key_name.as_deref())?;
    validate_encryption_method_metadata(&encrypted.encryption_method, maximum)?;
    if !encrypted.encapsulation_methods.is_empty() {
        policy
            .key_establishment
            .check_kem_content(super::DataEncryptionAlgorithm::from_uri(
                &encrypted.encryption_method.algorithm,
            )?)?;
    }
    validate_key_sources(
        &encrypted.encrypted_keys,
        &encrypted.derived_keys,
        &encrypted.agreement_methods,
        &encrypted.encapsulation_methods,
        KeySourceValidation { policy, template },
        0,
        &mut 0,
    )
}

#[derive(Clone, Copy)]
struct KeySourceValidation<'a> {
    policy: ParsingPolicy<'a>,
    template: bool,
}

fn validate_key_sources(
    keys: &[EncryptedKey],
    derived: &[super::DerivedKey],
    agreements: &[super::AgreementMethod],
    encapsulations: &[crate::key_establishment::EncapsulationMechanism],
    validation: KeySourceValidation<'_>,
    depth: usize,
    count: &mut usize,
) -> Result<(), XmlEncError> {
    let KeySourceValidation { policy, template } = validation;
    policy.resources.validate_key_info_reference_depth(depth)?;
    let actual = count
        .saturating_add(keys.len())
        .saturating_add(derived.len())
        .saturating_add(agreements.len());
    let actual = actual.saturating_add(encapsulations.len());
    policy.resources.validate_key_candidates(actual)?;
    *count = actual;
    let maximum = policy.resources.max_encryption_metadata_bytes;
    let validate = |value: Option<&str>| validate_metadata_len(value.map_or(0, str::len), maximum);
    for descriptor in encapsulations {
        policy
            .key_establishment
            .check_encapsulation(descriptor.algorithm)?;
        if descriptor.ciphertext.len() != descriptor.algorithm.ciphertext_len()
            && !(template && descriptor.ciphertext.is_empty())
        {
            // RFC 9935 Appendix B fixes ciphertext width per parameter set.
            // This shared metadata preflight also gates caller-constructed
            // descriptors before resolver dispatch, not only XML parsing.
            // https://www.rfc-editor.org/rfc/rfc9935.html#appendix-B
            return Err(crate::key_establishment::KeyEstablishmentError::Structure(
                "ciphertext size does not match Algorithm",
            )
            .into());
        }
        super::agreement::validate_role_metadata(&descriptor.key_info, maximum)?;
        *count = count.saturating_add(descriptor.key_info.sources.len());
        policy.resources.validate_key_candidates(*count)?;
    }
    for descriptor in agreements {
        validate(Some(descriptor.algorithm.uri()))?;
        validate(descriptor.legacy_digest.as_deref())?;
        validate_metadata_len(descriptor.nonce.len(), maximum)?;
        for role in descriptor.originator.iter().chain(&descriptor.recipient) {
            super::agreement::validate_role_metadata(role, maximum)?;
            *count = count.saturating_add(role.embedded_candidate_count());
            policy.resources.validate_key_candidates(*count)?;
        }
        if let Some(method) = &descriptor.method {
            method.validate_metadata(maximum)?;
        }
    }
    for descriptor in derived {
        validate(descriptor.id.as_deref())?;
        validate(descriptor.recipient.as_deref())?;
        validate(descriptor.key_type.as_deref())?;
        validate(descriptor.derived_key_name.as_deref())?;
        validate(descriptor.master_key_name.as_deref())?;
        if let Some(method) = &descriptor.method {
            method.validate_metadata(maximum)?;
        }
        if let Some(list) = &descriptor.reference_list {
            validate_reference_list(list, policy.resources)?;
        }
    }
    for key in keys {
        validate(key.id.as_deref())?;
        validate(key.recipient.as_deref())?;
        validate(key.key_name.as_deref())?;
        validate(key.carried_key_name.as_deref())?;
        validate_encryption_method_metadata(&key.encryption_method, maximum)?;
        if let Some(references) = key.reference_list.as_ref() {
            validate_reference_list(references, policy.resources)?;
        }
        validate_key_sources(
            &key.sources.encrypted_keys,
            &key.sources.derived_keys,
            &key.sources.agreement_methods,
            &key.sources.encapsulation_methods,
            validation,
            depth + 1,
            count,
        )?;
    }
    Ok(())
}

fn validate_reference_list(
    references: &ReferenceList,
    resources: &crate::policy::ResourcePolicy,
) -> Result<(), XmlEncError> {
    let count = references
        .data_references
        .len()
        .saturating_add(references.key_references.len());
    if count > resources.max_encryption_references {
        return Err(crate::policy::PolicyViolation::ResourceLimit {
            resource: crate::policy::resource_name::ENCRYPTION_REFERENCES,
            maximum: resources.max_encryption_references,
            actual: count,
        }
        .into());
    }
    if count == 0 {
        return Err(XmlEncError::InvalidStructure(
            "ReferenceList must contain at least one reference".into(),
        ));
    }
    for uri in references
        .data_references
        .iter()
        .chain(&references.key_references)
    {
        validate_metadata_len(uri.len(), resources.max_encryption_metadata_bytes)?;
    }
    Ok(())
}

fn validate_encryption_method_metadata(
    method: &EncryptionMethod,
    maximum: usize,
) -> Result<(), XmlEncError> {
    validate_metadata_len(method.algorithm.len(), maximum)?;
    if let Some(value) = method.oaep_digest.as_deref() {
        validate_metadata_len(value.len(), maximum)?;
    }
    if let Some(value) = method.mgf_algorithm.as_deref() {
        validate_metadata_len(value.len(), maximum)?;
    }
    if let Some(value) = method.oaep_params.as_deref() {
        validate_metadata_len(value.len(), maximum)?;
    }
    if let Some(parameters) = &method.chacha {
        if parameters.nonce.is_some() {
            validate_metadata_len(12, maximum)?;
        }
        if parameters.counter.is_some() {
            validate_metadata_len(4, maximum)?;
        }
        if let Some(aad) = parameters.aad.as_deref() {
            validate_metadata_len(aad.len(), maximum)?;
        }
    }
    Ok(())
}

fn validate_encrypted_type_attributes(
    node: Node<'_, '_>,
    policy: ParsingPolicy<'_>,
) -> Result<(), XmlEncError> {
    // Both EncryptedData and EncryptedKey derive these attributes from the XML
    // Encryption EncryptedType schema. Template mutation preserves attributes
    // that are not represented in the cryptographic model, so bound them here.
    for attribute in ["Id", "Recipient", "Type", "MimeType", "Encoding"] {
        if let Some(value) = node.attribute(attribute) {
            validate_metadata_len(value.len(), policy.resources.max_encryption_metadata_bytes)?;
        }
    }
    Ok(())
}

fn parse_encrypted_data_type(value: Option<&str>) -> Option<EncryptedDataType> {
    value.map(|value| match value {
        "http://www.w3.org/2001/04/xmlenc#Element" => EncryptedDataType::Element,
        "http://www.w3.org/2001/04/xmlenc#Content" => EncryptedDataType::Content,
        other => EncryptedDataType::Other(other.to_owned()),
    })
}

pub(super) fn decode_bounded_base64_text(
    node: Node<'_, '_>,
    field: &'static str,
    maximum: usize,
) -> Result<Vec<u8>, XmlEncError> {
    if node.children().any(|child| child.is_element()) {
        return Err(XmlEncError::InvalidStructure(format!(
            "{field} must not contain element children"
        )));
    }
    let encoded_limit = maximum.div_ceil(3).saturating_mul(4);
    // XSD Datatypes 1.0 §3.2.16 permits only XML whitespace in base64Binary.
    // Borrow fragmented text; reject size before allocating the exact output.
    // https://www.w3.org/TR/2004/REC-xmlschema-2-20041028/#base64Binary
    let payload =
        crate::xmldsig::whitespace::XmlBase64Payload::bounded(node, usize::MAX, encoded_limit)
            .map_err(|reason| {
                if reason == "maximum allowed base64 length" {
                    XmlEncError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                        resource: crate::policy::resource_name::ENCRYPTION_METADATA_BYTES,
                        maximum,
                        actual: maximum.saturating_add(1),
                    })
                } else {
                    XmlEncError::Base64(format!("{field}: {reason}"))
                }
            })?;
    validate_metadata_len(payload.decoded_len, maximum)?;
    payload
        .decode()
        .map_err(|reason| XmlEncError::Base64(format!("{field}: {reason}")))
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "the test base64 text forms well-formed XML inside the element"
)]
fn normalize_base64(value: &str) -> Result<String, XmlEncError> {
    // Exercise the production node parser, not a second normalization algorithm.
    let xml =
        format!("<CipherData xmlns='{XMLENC_NS}'><CipherValue>{value}</CipherValue></CipherData>");
    let document = Document::parse(&xml).expect("base64 test text forms XML");
    let policy = crate::policy::DecryptionPolicy::default();
    let mut budget = crate::xmldsig::transforms::XPathSignatureParseBudget::from_resources(
        &policy.resources,
        policy.xml,
        policy.transforms.xslt_stylesheet_semantics,
    );
    let CipherData::Value { value } = parse_cipher_data(
        document.root_element(),
        false,
        (&policy).into(),
        &mut budget,
        &mut 0,
    )?
    else {
        unreachable!("inline fixture")
    };
    Ok(value)
}

pub(super) fn require_element(
    node: Node<'_, '_>,
    namespace: &str,
    name: &str,
) -> Result<(), XmlEncError> {
    if node.has_tag_name((namespace, name)) {
        Ok(())
    } else {
        Err(XmlEncError::InvalidStructure(format!(
            "expected {{{namespace}}}{name}"
        )))
    }
}

fn element_children<'a>(
    node: Node<'a, 'a>,
) -> std::iter::Peekable<impl Iterator<Item = Node<'a, 'a>>> {
    node.children().filter(Node::is_element).peekable()
}

/// Parse the next child only when it is the optional `{namespace}name` element.
fn next_optional<'a, I, T>(
    children: &mut std::iter::Peekable<I>,
    namespace: &str,
    name: &'static str,
    parse: impl FnOnce(Node<'a, 'a>) -> Result<T, XmlEncError>,
) -> Result<Option<T>, XmlEncError>
where
    I: Iterator<Item = Node<'a, 'a>>,
{
    if children
        .peek()
        .is_some_and(|child| child.has_tag_name((namespace, name)))
    {
        return next_required(children, name).and_then(parse).map(Some);
    }
    Ok(None)
}

fn next_required<'a, I>(
    children: &mut std::iter::Peekable<I>,
    expected: &'static str,
) -> Result<Node<'a, 'a>, XmlEncError>
where
    I: Iterator<Item = Node<'a, 'a>>,
{
    children
        .next()
        .ok_or(XmlEncError::MissingRequired(expected))
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "the encryption metadata fixtures are well-formed XML; an unexpected outcome is the test's failure"
)]
mod tests {
    use super::*;

    #[test]
    fn chacha_accepts_rfc9231_parameter_elements() {
        // RFC 9231 §§2.6.7-2.6.8 examples use unqualified parameter children.
        for (algorithm, tail) in [
            ("chacha20", "<Counter>01000000</Counter>"),
            ("chacha20poly1305", "<AAD>payload</AAD>"),
        ] {
            let xml = format!(
                "<x:EncryptionMethod xmlns:x='{XMLENC_NS}' Algorithm='http://www.w3.org/2021/04/xmldsig-more#{algorithm}'><Nonce>000102030405060708090a0b</Nonce>{tail}</x:EncryptionMethod>"
            );
            let document = Document::parse(&xml).expect("RFC parameter XML");
            let method = parse_encryption_method_with_limit(document.root_element(), 128)
                .expect("RFC parameter grammar must be accepted");
            assert_eq!(
                method
                    .chacha
                    .as_ref()
                    .expect("parsed ChaCha parameters")
                    .nonce,
                Some([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11])
            );
        }
    }

    #[test]
    fn chacha_namespace_aliases_do_not_bypass_duplicate_validation() {
        // Aliases share one parameter state; foreign namespaces are not aliases.
        for child in [
            "<c:Nonce>000102030405060708090a0b</c:Nonce>",
            "<foreign:AAD xmlns:foreign='urn:foreign'>payload</foreign:AAD>",
        ] {
            let xml = format!(
                "<x:EncryptionMethod xmlns:x='{XMLENC_NS}' xmlns:c='http://www.w3.org/2021/04/xmldsig-more#' Algorithm='http://www.w3.org/2021/04/xmldsig-more#chacha20poly1305'><Nonce>000102030405060708090a0b</Nonce>{child}</x:EncryptionMethod>"
            );
            let document = Document::parse(&xml).expect("well-formed namespace regression XML");
            assert!(matches!(
                parse_encryption_method_with_limit(document.root_element(), 128),
                Err(XmlEncError::InvalidStructure(_))
            ));
        }
    }

    const DATA: &str = "<xenc:EncryptedData xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\" Type=\"http://www.w3.org/2001/04/xmlenc#Element\"><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#aes128-gcm\"/><xenc:CipherData><xenc:CipherValue> YWJj\nZA== </xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>";

    #[test]
    fn chacha_parameter_syntax_rejects_malformed_and_cross_profile_values() {
        // Parsing enforces the experimental profile before key resolution:
        // duplicate fields, malformed hex, nested text and cross-profile
        // Counter/AAD cannot reach cryptographic dispatch.
        let nonce = "<c:Nonce>000102030405060708090a0b</c:Nonce>";
        let counter = "<c:Counter>01000000</c:Counter>";
        for (algorithm, children) in [
            ("chacha20", format!("{nonce}{counter}{nonce}")),
            ("chacha20", format!("{nonce}{counter}{counter}")),
            ("chacha20", format!("{nonce}{counter}<c:AAD/>")),
            (
                "chacha20",
                format!("{nonce}<c:Counter>0100000z</c:Counter>"),
            ),
            ("chacha20", format!("{nonce}<c:Counter>010000</c:Counter>")),
            (
                "chacha20",
                format!("<c:Nonce>000102030405060708090a</c:Nonce>{counter}"),
            ),
            (
                "chacha20",
                format!("<c:Nonce><c:Nonce/></c:Nonce>{counter}"),
            ),
            ("chacha20poly1305", format!("{nonce}{counter}")),
            ("chacha20poly1305", format!("{nonce}<c:AAD/><c:AAD/>")),
            (
                "chacha20poly1305",
                format!("{nonce}<c:AAD><c:AAD/></c:AAD>"),
            ),
        ] {
            let xml = format!(
                "<x:EncryptionMethod xmlns:x='{XMLENC_NS}' xmlns:c='http://www.w3.org/2021/04/xmldsig-more#' Algorithm='http://www.w3.org/2021/04/xmldsig-more#{algorithm}'>{children}</x:EncryptionMethod>"
            );
            let document = Document::parse(&xml).expect("well-formed malformed-parameter case");
            assert!(
                matches!(
                    parse_encryption_method_with_limit(document.root_element(), 1024),
                    Err(XmlEncError::InvalidStructure(_))
                ),
                "{algorithm}: {children}"
            );
        }
    }

    #[test]
    fn chacha_metadata_budget_and_xml_text_are_preserved() {
        // AAD is XML text, including whitespace and decoded entities. Bound
        // it as metadata rather than silently trimming or base64-decoding it.
        let aad = "  &lt;payload&gt;\n";
        let xml = format!(
            "<x:EncryptionMethod xmlns:x='{XMLENC_NS}' xmlns:c='http://www.w3.org/2021/04/xmldsig-more#' Algorithm='http://www.w3.org/2021/04/xmldsig-more#chacha20poly1305'><c:Nonce> 000102030405060708090a0b </c:Nonce><c:AAD>{aad}</c:AAD></x:EncryptionMethod>"
        );
        let document = Document::parse(&xml).expect("AAD XML");
        let parsed =
            parse_encryption_method_with_limit(document.root_element(), 128).expect("bounded AAD");
        let parameters = parsed.chacha.expect("ChaCha metadata");
        assert_eq!(parameters.aad.as_deref(), Some("  <payload>\n"));
        assert_eq!(
            parameters.nonce,
            Some([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11])
        );
        let oversized = xml.replace(aad, &"a".repeat(129));
        let document = Document::parse(&oversized).expect("oversized AAD XML");
        assert!(matches!(
            parse_encryption_method_with_limit(document.root_element(), 128),
            Err(XmlEncError::Policy(
                crate::policy::PolicyViolation::ResourceLimit {
                    maximum: 128,
                    actual: 129,
                    ..
                }
            ))
        ));
    }

    #[test]
    fn parses_supported_encrypted_data_and_normalizes_cipher_value() {
        // XML base64 permits line wrapping, but the retained value must be canonical.
        let parsed = parse_encrypted_data(DATA).expect("valid XMLEnc data must parse");
        assert_eq!(parsed.cipher_data.inline_value(), Some("YWJjZA=="));
        assert_eq!(parsed.encrypted_type, Some(EncryptedDataType::Element));
    }

    #[cfg(feature = "xml-backend-differential")]
    #[test]
    fn node_revalidation_uses_the_operation_backend() {
        // A node selected from an operation-scoped document must not silently
        // switch to the build default when its containing XML is revalidated.
        let backend = crate::XmlBackend::Roxmltree;
        let document = Document::parse_with_backend(DATA, backend).expect("test XML must parse");
        let expected_work = DATA.len() * crate::document::selected_parser_passes();
        let resources = crate::policy::ResourcePolicy {
            max_xml_parse_work_bytes: expected_work,
            ..crate::policy::ResourcePolicy::default()
        };
        let policy = crate::policy::DecryptionPolicy {
            resources: resources.clone(),
            ..crate::policy::DecryptionPolicy::default()
        };
        let budget = XmlParseWorkBudget::from_resources(&resources);

        parse_encrypted_data_node_with_context_and_budget(
            document.root_element(),
            &policy,
            &budget,
            backend,
            crate::provider::default_provider(),
            &[],
        )
        .expect("node revalidation must retain the selected backend");
        assert_eq!(budget.consumed(), expected_work);

        parse_encrypted_data_node_with_policy_and_backend(
            document.root_element(),
            &policy,
            backend,
        )
        .expect("public decryption parser must retain the selected backend");
        let encryption_policy = crate::policy::EncryptionPolicy {
            resources,
            ..crate::policy::EncryptionPolicy::default()
        };
        parse_encrypted_data_template_node_with_policy_and_backend(
            document.root_element(),
            &encryption_policy,
            backend,
        )
        .expect("public template parser must retain the selected backend");
    }

    #[test]
    fn node_parsers_enforce_the_containing_document_byte_limit() {
        // A caller-selected node retains its complete source document. Passing a
        // small subtree must not bypass the operation's document-byte ceiling.
        let containing = format!("<root>{DATA}<payload/></root>");
        let document = Document::parse(&containing).expect("containing document must parse");
        let encrypted_data = document
            .descendants()
            .find(|node| node.has_tag_name((XMLENC_NS, "EncryptedData")))
            .expect("selected EncryptedData");
        let resources = crate::policy::ResourcePolicy {
            max_xml_document_bytes: DATA.len(),
            ..crate::policy::ResourcePolicy::default()
        };
        let decryption = crate::policy::DecryptionPolicy {
            resources: resources.clone(),
            ..crate::policy::DecryptionPolicy::default()
        };
        let encryption = crate::policy::EncryptionPolicy {
            resources,
            ..crate::policy::EncryptionPolicy::default()
        };

        for result in [
            parse_encrypted_data_node_with_policy(encrypted_data, &decryption),
            parse_encrypted_data_template_node_with_policy(encrypted_data, &encryption),
        ] {
            assert!(matches!(
                result,
                Err(XmlEncError::Policy(
                    crate::policy::PolicyViolation::ResourceLimit {
                        resource: crate::policy::resource_name::XML_DOCUMENT,
                        ..
                    }
                ))
            ));
        }
    }

    #[test]
    fn node_parsers_enforce_the_containing_document_node_limit() {
        // A selected EncryptedData subtree must not hide sibling nodes from the
        // immutable resource policy supplied for the containing document.
        let containing = format!("<root>{DATA}<payload/></root>");
        let document = Document::parse(&containing).expect("containing document must parse");
        let encrypted_data = document
            .descendants()
            .find(|node| node.has_tag_name((XMLENC_NS, "EncryptedData")))
            .expect("selected EncryptedData");
        let actual_nodes = document.root().descendants().count();
        let resources = crate::policy::ResourcePolicy {
            max_xml_nodes: actual_nodes - 1,
            ..crate::policy::ResourcePolicy::default()
        };
        let decryption = crate::policy::DecryptionPolicy {
            resources: resources.clone(),
            ..crate::policy::DecryptionPolicy::default()
        };
        let encryption = crate::policy::EncryptionPolicy {
            resources,
            ..crate::policy::EncryptionPolicy::default()
        };

        for result in [
            parse_encrypted_data_node_with_policy(encrypted_data, &decryption),
            parse_encrypted_data_template_node_with_policy(encrypted_data, &encryption),
        ] {
            assert!(matches!(
                result,
                Err(XmlEncError::Policy(
                    crate::policy::PolicyViolation::ResourceLimit {
                        resource: "XML nodes",
                        maximum,
                        actual,
                    }
                )) if maximum == actual_nodes - 1 && actual == actual_nodes
            ));
        }

        let exact_resources = crate::policy::ResourcePolicy {
            max_xml_nodes: actual_nodes,
            ..crate::policy::ResourcePolicy::default()
        };
        let exact_policy = crate::policy::DecryptionPolicy {
            resources: exact_resources,
            ..crate::policy::DecryptionPolicy::default()
        };
        parse_encrypted_data_node_with_policy(encrypted_data, &exact_policy)
            .expect("a document exactly at the node ceiling must parse");
    }

    #[test]
    fn policy_parsers_enforce_the_complete_document_depth() {
        // Both borrowed-node entry points revalidate the containing document;
        // selecting a shallow EncryptedData subtree must not hide deep ancestors.
        let containing = format!("<outer><inner>{DATA}</inner></outer>");
        let document = Document::parse(&containing).expect("containing document must parse");
        let encrypted_data = document
            .descendants()
            .find(|node| node.has_tag_name((XMLENC_NS, "EncryptedData")))
            .expect("selected EncryptedData");
        let actual_depth = encrypted_data
            .document()
            .descendants()
            .filter(Node::is_element)
            .map(|node| node.ancestors().filter(Node::is_element).count())
            .max()
            .expect("fixture has elements");
        let resources = crate::policy::ResourcePolicy {
            max_xml_depth: actual_depth - 1,
            ..crate::policy::ResourcePolicy::default()
        };
        let decryption = crate::policy::DecryptionPolicy {
            resources: resources.clone(),
            ..crate::policy::DecryptionPolicy::default()
        };
        let encryption = crate::policy::EncryptionPolicy {
            resources,
            ..crate::policy::EncryptionPolicy::default()
        };

        for result in [
            parse_encrypted_data_node_with_policy(encrypted_data, &decryption),
            parse_encrypted_data_template_node_with_policy(encrypted_data, &encryption),
        ] {
            assert!(matches!(
                result,
                Err(XmlEncError::Policy(
                    crate::policy::PolicyViolation::ResourceLimit {
                        resource: crate::policy::resource_name::XML_DEPTH,
                        maximum,
                        actual,
                    }
                )) if maximum == actual_depth - 1 && actual == actual_depth
            ));
        }
    }

    #[test]
    fn node_parsers_revalidate_the_containing_documents_dtd_policy() {
        // Node parse provenance is not available through roxmltree. Both public
        // entry points must therefore validate the source document themselves.
        let containing = format!(
            r#"<!DOCTYPE root [<!ENTITY marker "allowed">]><root>{DATA}<payload>&marker;</payload></root>"#
        );
        let document = Document::parse_with_options(
            &containing,
            ParsingOptions {
                allow_dtd: true,
                ..ParsingOptions::default()
            },
        )
        .expect("the caller can parse a document under a more permissive policy");
        let encrypted_data = document
            .descendants()
            .find(|node| node.has_tag_name((XMLENC_NS, "EncryptedData")))
            .expect("selected EncryptedData");

        for result in [
            parse_encrypted_data_node_with_policy(
                encrypted_data,
                &crate::policy::DecryptionPolicy::default(),
            ),
            parse_encrypted_data_template_node_with_policy(
                encrypted_data,
                &crate::policy::EncryptionPolicy::default(),
            ),
        ] {
            assert!(matches!(result, Err(XmlEncError::XmlParse(_))));
        }

        let mut decryption_allowed = crate::policy::DecryptionPolicy::default();
        decryption_allowed.xml.allow_internal_dtd = true;
        parse_encrypted_data_node_with_policy(encrypted_data, &decryption_allowed)
            .expect("explicitly permitted internal DTD must remain accepted");
        let mut encryption_allowed = crate::policy::EncryptionPolicy::default();
        encryption_allowed.xml.allow_internal_dtd = true;
        parse_encrypted_data_template_node_with_policy(encrypted_data, &encryption_allowed)
            .expect("template parsing must share the same explicit DTD policy");
    }

    #[test]
    fn template_parser_rejects_nonempty_invalid_cipher_values() {
        // Empty placeholders are intentional template slots, but every nonempty
        // direct or recipient value must already satisfy the base64Binary syntax.
        let invalid_direct = DATA.replace(" YWJj\nZA== ", "!!!!");
        let invalid_recipient = format!(
            "<xenc:EncryptedData xmlns:xenc=\"{XMLENC_NS}\" xmlns:ds=\"{XMLDSIG_NS}\"><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#aes128-gcm\"/><ds:KeyInfo><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p\"/><xenc:CipherData><xenc:CipherValue>!!!!</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue/></xenc:CipherData></xenc:EncryptedData>"
        );
        for xml in [&invalid_direct, &invalid_recipient] {
            let document = Document::parse(xml).expect("template must be well-formed XML");
            assert!(matches!(
                parse_encrypted_data_template_node_with_policy(
                    document.root_element(),
                    &crate::policy::EncryptionPolicy::default(),
                ),
                Err(XmlEncError::Base64(_))
            ));
        }

        let empty = DATA.replace(" YWJj\nZA== ", "");
        let document = Document::parse(&empty).expect("empty template must be XML");
        parse_encrypted_data_template_node_with_policy(
            document.root_element(),
            &crate::policy::EncryptionPolicy::default(),
        )
        .expect("an explicit empty template placeholder remains valid");
    }

    #[test]
    fn parses_cipher_reference_without_performing_retrieval() {
        // Parsing the source descriptor grants no URI permission or I/O.
        let xml = "<xenc:EncryptedData xmlns:xenc=\"http://www.w3.org/2001/04/xmlenc#\"><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#aes128-gcm\"/><xenc:CipherData><xenc:CipherReference URI=\"https://attacker.invalid/key\"/></xenc:CipherData></xenc:EncryptedData>";
        assert!(
            matches!(parse_encrypted_data(xml).expect("reference descriptor").cipher_data,
            CipherData::Reference { ref uri, .. } if uri == "https://attacker.invalid/key")
        );
    }

    #[test]
    fn joins_comment_split_cipher_text_and_rejects_element_children() {
        // Comments may split XML character data, but elements would change the
        // CipherValue schema and must not be silently ignored.
        let split = DATA.replace("YWJj\nZA==", "YW<!-- split -->Jj\nZA==");
        let parsed = parse_encrypted_data(&split).expect("comment-split base64 must parse");
        assert_eq!(parsed.cipher_data.inline_value(), Some("YWJjZA=="));

        let nested = DATA.replace("YWJj\nZA==", "YW<xenc:Unexpected/>JjZA==");
        assert!(matches!(
            parse_encrypted_data(&nested),
            Err(XmlEncError::InvalidStructure(_))
        ));
    }

    #[test]
    fn rejects_wrong_namespaces_and_retains_recipient_keys() {
        // Local names alone are insufficient: accepting lookalike namespaces would
        // let an attacker change the data model interpreted by the decryptor.
        let wrong_namespace = DATA.replace(XMLENC_NS, "urn:not-xmlenc");
        assert!(matches!(
            parse_encrypted_data(&wrong_namespace),
            Err(XmlEncError::InvalidStructure(_))
        ));

        let encrypted_key = |recipient: &str| {
            format!(
                "<xenc:EncryptedKey Recipient=\"{recipient}\"><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#kw-aes128\"/><xenc:CipherData><xenc:CipherValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey>"
            )
        };
        let recipients = format!(
            "<xenc:EncryptedData xmlns:xenc=\"{XMLENC_NS}\" xmlns:ds=\"{XMLDSIG_NS}\"><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#aes128-gcm\"/><ds:KeyInfo>{}{}</ds:KeyInfo><xenc:CipherData><xenc:CipherValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>",
            encrypted_key("alice"),
            encrypted_key("bob")
        );
        let parsed = parse_encrypted_data(&recipients).expect("recipient keys must parse");
        assert_eq!(
            parsed
                .encrypted_keys
                .iter()
                .filter_map(|key| key.recipient.as_deref())
                .collect::<Vec<_>>(),
            ["alice", "bob"]
        );
    }

    /// Known agreement metadata parses independently of execution permission;
    /// unknown mechanisms retain their exact URI and missing algorithms fail.
    #[test]
    fn rejects_unsupported_key_agreement_explicitly() {
        let xml = format!(
            r#"<xenc:EncryptedData xmlns:xenc="{XMLENC_NS}" xmlns:ds="{XMLDSIG_NS}"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/><ds:KeyInfo><xenc:AgreementMethod Algorithm="http://www.w3.org/2001/04/xmlenc#dh"/></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>"#
        );
        let parsed = parse_encrypted_data(&xml).expect("legacy DH descriptor parses");
        assert_eq!(
            parsed.agreement_methods[0].algorithm,
            crate::policy::KeyAgreementAlgorithm::LegacyDh
        );
        let unknown = xml.replace(
            "http://www.w3.org/2001/04/xmlenc#dh",
            "urn:unknown:agreement",
        );
        assert!(matches!(
            parse_encrypted_data(&unknown),
            Err(XmlEncError::UnsupportedAlgorithm(uri))
                if uri == "urn:unknown:agreement"
        ));

        let missing_algorithm =
            xml.replace(" Algorithm=\"http://www.w3.org/2001/04/xmlenc#dh\"", "");
        assert!(matches!(
            parse_encrypted_data(&missing_algorithm),
            Err(XmlEncError::MissingRequired("AgreementMethod Algorithm"))
        ));
    }

    /// Multiple supported mechanisms remain independent ordered candidates.
    #[test]
    fn retains_supported_key_candidates_alongside_unsupported_agreement() {
        // Parsing legacy DH does not discard an independent wrapped recipient.
        let xml = format!(
            r#"<xenc:EncryptedData xmlns:xenc="{XMLENC_NS}" xmlns:ds="{XMLDSIG_NS}"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/><ds:KeyInfo><xenc:AgreementMethod Algorithm="http://www.w3.org/2001/04/xmlenc#dh"/><ds:KeyName>content-key</ds:KeyName><xenc:EncryptedKey Recipient="alice"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#kw-aes128"/><xenc:CipherData><xenc:CipherValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>"#
        );

        let parsed = parse_encrypted_data(&xml)
            .expect("a supported key candidate must take precedence over agreement fallback");
        assert_eq!(parsed.key_name.as_deref(), Some("content-key"));
        assert_eq!(parsed.encrypted_keys.len(), 1);
        assert_eq!(parsed.agreement_methods.len(), 1);
        assert_eq!(parsed.encrypted_keys[0].recipient.as_deref(), Some("alice"));
    }

    #[test]
    fn rejects_missing_algorithm_and_duplicate_oaep_parameters() {
        // Algorithm selection and OAEP parameter cardinality are security-sensitive,
        // so malformed declarations must not fall back to implicit behavior.
        let missing_algorithm = DATA.replace(
            " Algorithm=\"http://www.w3.org/2009/xmlenc11#aes128-gcm\"",
            "",
        );
        assert!(matches!(
            parse_encrypted_data(&missing_algorithm),
            Err(XmlEncError::MissingRequired(_))
        ));

        let duplicate_oaep = format!(
            "<xenc:EncryptedData xmlns:xenc=\"{XMLENC_NS}\"><xenc:EncryptionMethod Algorithm=\"http://www.w3.org/2009/xmlenc11#aes128-gcm\"><xenc:OAEPparams>YQ==</xenc:OAEPparams><xenc:OAEPparams>Yg==</xenc:OAEPparams></xenc:EncryptionMethod><xenc:CipherData><xenc:CipherValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>"
        );
        assert!(matches!(
            parse_encrypted_data(&duplicate_oaep),
            Err(XmlEncError::InvalidStructure(_))
        ));

        let oaep_on_aes = DATA.replace(
            "/><xenc:CipherData>",
            "><xenc:OAEPparams>YQ==</xenc:OAEPparams></xenc:EncryptionMethod><xenc:CipherData>",
        );
        assert!(matches!(
            parse_encrypted_data(&oaep_on_aes),
            Err(XmlEncError::InvalidStructure(_))
        ));
    }

    #[test]
    fn accepts_empty_oaep_params_as_an_explicit_empty_label() {
        // base64Binary permits an empty lexical value. Preserve presence separately
        // from absence because RSA-OAEP treats both as the same empty label bytes.
        for params in ["", " \n\t "] {
            let xml = format!(
                "<xenc:EncryptionMethod xmlns:xenc=\"{XMLENC_NS}\" Algorithm=\"http://www.w3.org/2009/xmlenc11#rsa-oaep\"><xenc:OAEPparams>{params}</xenc:OAEPparams></xenc:EncryptionMethod>"
            );
            let document = Document::parse(&xml).expect("test method must be XML");
            let parsed = EncryptionMethod::from_element(
                document.root_element(),
                &crate::policy::ResourcePolicy::default(),
            )
            .expect("empty OAEPparams must decode as an empty label");
            assert_eq!(parsed.oaep_params, Some(Vec::new()));
        }

        assert!(matches!(
            normalize_base64(" \n\t "),
            Err(XmlEncError::Base64(_))
        ));
    }

    #[test]
    fn bounds_oaep_parameters_before_base64_allocation() {
        // OAEP labels are retained as decoded metadata. The parser must cap the
        // normalized lexical form before either String or decoded Vec can grow.
        let xml = format!(
            "<xenc:EncryptionMethod xmlns:xenc=\"{XMLENC_NS}\" Algorithm=\"http://www.w3.org/2009/xmlenc11#rsa-oaep\"><xenc:OAEPparams>{}</xenc:OAEPparams></xenc:EncryptionMethod>",
            crate::base64::encode(&[0_u8; 65])
        );
        let document = Document::parse(&xml).expect("test method must be XML");

        assert!(matches!(
            parse_encryption_method_with_limit(document.root_element(), 64),
            Err(XmlEncError::Policy(
                crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::ENCRYPTION_METADATA_BYTES,
                    maximum: 64,
                    actual: 65,
                }
            ))
        ));
    }

    #[test]
    fn validates_explicit_key_size_for_supported_aes_methods() {
        // KeySize is valid for every EncryptionMethod, but fixed-size AES URIs
        // must reject a declaration that disagrees with the algorithm.
        for (algorithm, bits) in [
            ("http://www.w3.org/2001/04/xmlenc#aes128-cbc", 128),
            ("http://www.w3.org/2001/04/xmlenc#aes256-cbc", 256),
            ("http://www.w3.org/2009/xmlenc11#aes128-gcm", 128),
            ("http://www.w3.org/2009/xmlenc11#aes256-gcm", 256),
            ("http://www.w3.org/2001/04/xmlenc#kw-aes128", 128),
            ("http://www.w3.org/2001/04/xmlenc#kw-aes256", 256),
        ] {
            let xml = format!(
                "<xenc:EncryptionMethod xmlns:xenc=\"{XMLENC_NS}\" Algorithm=\"{algorithm}\"><xenc:KeySize>{bits}</xenc:KeySize></xenc:EncryptionMethod>"
            );
            let document = Document::parse(&xml).expect("test method must be XML");
            let resources = crate::policy::ResourcePolicy::default();
            let parsed = EncryptionMethod::from_element(document.root_element(), &resources)
                .expect("matching AES KeySize must parse");
            assert_eq!(parsed.key_size_bits, Some(bits));

            let inconsistent = xml.replace(&format!(">{bits}<"), ">192<");
            let document = Document::parse(&inconsistent).expect("test method must be XML");
            assert!(matches!(
                EncryptionMethod::from_element(document.root_element(), &resources),
                Err(XmlEncError::InvalidStructure(_))
            ));
        }

        for key_size in ["128.0", "", "128</xenc:KeySize><xenc:KeySize>128"] {
            let xml = format!(
                "<xenc:EncryptionMethod xmlns:xenc=\"{XMLENC_NS}\" Algorithm=\"http://www.w3.org/2009/xmlenc11#aes128-gcm\"><xenc:KeySize>{key_size}</xenc:KeySize></xenc:EncryptionMethod>"
            );
            let document = Document::parse(&xml).expect("test method must be XML");
            assert!(matches!(
                EncryptionMethod::from_element(
                    document.root_element(),
                    &crate::policy::ResourcePolicy::default()
                ),
                Err(XmlEncError::InvalidStructure(_))
            ));
        }
    }

    #[test]
    fn key_size_text_is_bounded_before_integer_parsing() {
        // Leading zeroes keep the numeric value valid while making the lexical
        // form arbitrarily large; enforce the metadata budget before parsing.
        let key_size = format!("{}128", "0".repeat(65));
        let xml = format!(
            "<xenc:EncryptionMethod xmlns:xenc=\"{XMLENC_NS}\" Algorithm=\"http://www.w3.org/2009/xmlenc11#aes128-gcm\"><xenc:KeySize>{key_size}</xenc:KeySize></xenc:EncryptionMethod>"
        );
        let document = Document::parse(&xml).expect("test method must be XML");

        assert!(matches!(
            parse_encryption_method_with_limit(document.root_element(), 64),
            Err(XmlEncError::Policy(
                crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::ENCRYPTION_METADATA_BYTES,
                    maximum: 64,
                    actual: 68,
                }
            ))
        ));
    }

    #[test]
    fn retains_key_names_and_encrypted_key_reference_list() {
        // Key selection and reference metadata must survive parsing even though
        // sibling-key dereferencing remains the caller's responsibility.
        let xml = format!(
            r##"<xenc:EncryptedData xmlns:xenc="{XMLENC_NS}" xmlns:ds="{XMLDSIG_NS}" Id="data-1"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes128-gcm"/><ds:KeyInfo><ds:KeyName>content-key</ds:KeyName><xenc:EncryptedKey Id="key-1" Recipient="alice"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#kw-aes128"/><ds:KeyInfo><ds:X509Data/><ds:KeyName>wrapping-key</ds:KeyName></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA</xenc:CipherValue></xenc:CipherData><xenc:ReferenceList><xenc:DataReference URI="#data-1"/><xenc:KeyReference URI="#key-2"/></xenc:ReferenceList></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>"##
        );
        let parsed = parse_encrypted_data(&xml).expect("complete key metadata must parse");
        assert_eq!(parsed.key_name.as_deref(), Some("content-key"));
        let encrypted_key = parsed
            .encrypted_keys
            .first()
            .expect("embedded key must be retained");
        assert_eq!(encrypted_key.key_name.as_deref(), Some("wrapping-key"));
        let references = encrypted_key
            .reference_list
            .as_ref()
            .expect("reference list must be retained");
        assert_eq!(references.data_references, ["#data-1"]);
        assert_eq!(references.key_references, ["#key-2"]);
    }

    #[test]
    fn preserves_key_identifier_whitespace() {
        // Key identifiers use exact string matching. Leading and trailing XML
        // character data must not be normalized into a different key identity.
        let xml = format!(
            r#"<xenc:EncryptedData xmlns:xenc="{XMLENC_NS}" xmlns:ds="{XMLDSIG_NS}"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes128-gcm"/><ds:KeyInfo><ds:KeyName> content-key </ds:KeyName><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#kw-aes128"/><ds:KeyInfo><ds:KeyName> wrapping-key </ds:KeyName></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA</xenc:CipherValue></xenc:CipherData><xenc:CarriedKeyName> transported-key </xenc:CarriedKeyName></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>"#
        );
        let parsed = parse_encrypted_data(&xml).expect("key metadata must parse");
        assert_eq!(parsed.key_name.as_deref(), Some(" content-key "));
        let encrypted_key = parsed
            .encrypted_keys
            .first()
            .expect("embedded key must be retained");
        assert_eq!(encrypted_key.key_name.as_deref(), Some(" wrapping-key "));
        assert_eq!(
            encrypted_key.carried_key_name.as_deref(),
            Some(" transported-key ")
        );
    }

    #[test]
    fn accepts_one_carried_key_name_and_rejects_duplicates() {
        // CarriedKeyName is optional transported-key metadata after ReferenceList;
        // accepting more than one would violate EncryptedKey's content model.
        let xml = format!(
            r##"<xenc:EncryptedData xmlns:xenc="{XMLENC_NS}" xmlns:ds="{XMLDSIG_NS}"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes128-gcm"/><ds:KeyInfo><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#kw-aes128"/><xenc:CipherData><xenc:CipherValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA</xenc:CipherValue></xenc:CipherData><xenc:ReferenceList><xenc:DataReference URI="#data-1"/></xenc:ReferenceList><xenc:CarriedKeyName>transported-key</xenc:CarriedKeyName></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>"##
        );
        let parsed = parse_encrypted_data(&xml).expect("one CarriedKeyName must parse");
        assert_eq!(
            parsed
                .encrypted_keys
                .first()
                .expect("embedded key must be retained")
                .carried_key_name
                .as_deref(),
            Some("transported-key")
        );

        let duplicate = xml.replace(
            "</xenc:EncryptedKey>",
            "<xenc:CarriedKeyName>duplicate</xenc:CarriedKeyName></xenc:EncryptedKey>",
        );
        assert!(matches!(
            parse_encrypted_data(&duplicate),
            Err(XmlEncError::InvalidStructure(_))
        ));
    }

    #[test]
    fn accepts_encrypted_key_key_info_without_key_name() {
        // Certificates are valid EncryptedKey KeyInfo content; absence of a
        // direct KeyName must not reject RSA-backed interoperability vectors.
        let xml = format!(
            r#"<xenc:EncryptedData xmlns:xenc="{XMLENC_NS}" xmlns:ds="{XMLDSIG_NS}"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes128-gcm"/><ds:KeyInfo><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/><ds:KeyInfo><ds:X509Data><ds:X509Certificate>YQ==</ds:X509Certificate></ds:X509Data></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>YQ==</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>YQ==</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>"#
        );
        let parsed = parse_encrypted_data(&xml).expect("certificate-only KeyInfo must parse");
        assert_eq!(
            parsed
                .encrypted_keys
                .first()
                .expect("embedded key must be retained")
                .key_name
                .as_deref(),
            None
        );
    }

    #[test]
    fn recipients_are_classified_by_the_kind_of_key_that_opens_them() {
        // A caller holding one key decides from this which recipient it is
        // for. A source inside a wrapped key supplies the wrapping key, so
        // only what that source needs is asked of the caller.
        let key = |method: &str, inner: &str, value: &str| {
            format!(
                r#"<EncryptedKey><EncryptionMethod Algorithm="{method}"/><ds:KeyInfo>{inner}</ds:KeyInfo><CipherData><CipherValue>{value}</CipherValue></CipherData></EncryptedKey>"#
            )
        };
        let algorithm = crate::provider::KeyEncapsulationAlgorithm::MlKem768;
        let ciphertext = structured_base64::STANDARD
            .encode(&vec![0; algorithm.ciphertext_len()])
            .expect("test encoding");
        let kem = key(algorithm.uri(), "", &ciphertext);
        let wrapped = "A".repeat(32);
        let wrap = |inner: &str| {
            key(
                "http://www.w3.org/2001/04/xmlenc#kw-aes128",
                inner,
                &wrapped,
            )
        };
        let rsa = key("http://www.w3.org/2009/xmlenc11#rsa-oaep", "", "AAAA");
        let name = "<ds:KeyName>mine</ds:KeyName>";
        // Named here rather than taken from a profile, which permits ML-KEM
        // only in a build whose provider implements it.
        let mut policy = crate::policy::DecryptionPolicy::default();
        policy.key_establishment.encapsulation_algorithms = [algorithm].into();
        // Key info; then: holds an encapsulation, it is the sole private-key
        // recipient; the content key's name, the wrapping keys' names.
        let mine = Some("mine");
        for (key_info, encapsulation, content, wrapping) in [
            (String::new(), [false, false], None, vec![]),
            (name.to_owned(), [false, false], mine, vec![]),
            (kem.clone(), [true, true], None, vec![]),
            (format!("{kem}{kem}"), [true, false], None, vec![]),
            (format!("{kem}{rsa}"), [true, false], None, vec![]),
            (rsa.clone(), [false, false], None, vec![]),
            (format!("{kem}{name}"), [true, true], mine, vec![]),
            (wrap(""), [false, false], None, vec![None]),
            (wrap(name), [false, false], None, vec![mine]),
            (wrap(&kem), [true, true], None, vec![]),
            (wrap(&rsa), [false, false], None, vec![]),
            (wrap(&wrap(name)), [false, false], None, vec![mine]),
            (
                format!("{}{kem}", wrap(name)),
                [true, true],
                None,
                vec![mine],
            ),
        ] {
            let xml = format!(
                r#"<EncryptedData xmlns="{XMLENC_NS}" xmlns:ds="{XMLDSIG_NS}"><ds:KeyInfo>{key_info}</ds:KeyInfo></EncryptedData>"#
            );
            let document = Document::parse(&xml).expect("well-formed");
            let data = document.root_element();
            assert_eq!(
                [
                    EncryptedDataInspection::document_holds_encapsulation(&document),
                    EncryptedDataInspection::sole_private_key_recipient_is_encapsulation(&document),
                ],
                encapsulation,
                "{key_info}"
            );
            let requested = RequestedSymmetricKeys::inspect(
                data,
                &policy,
                crate::XmlBackend::default(),
                crate::provider::default_provider(),
                &[],
            )
            .expect("well-formed key information");
            let names = requested.wrapping_key_names.iter();
            assert_eq!(
                (
                    requested.content_key_name.as_deref(),
                    names.map(Option::as_deref).collect::<Vec<_>>()
                ),
                (content, wrapping),
                "{key_info}"
            );
            let has_wrapped = key_info.contains("kw-aes128");
            assert_eq!(
                (requested.has_wrapped_key, requested.has_encrypted_key),
                (has_wrapped, has_wrapped || key_info.contains("rsa-oaep")),
                "{key_info}"
            );
        }
    }

    #[test]
    fn a_wrapping_key_is_requested_only_where_decryption_may_use_it() {
        // Decryption under `Required` never unwraps a key whose list names
        // other objects, for the data or for the key it wraps, so no key of
        // the caller is asked for it; under `Preferred` it still may.
        use crate::policy::ReferenceListAssociation::{Preferred, Required};
        let key = |id: &str, inner: &str, list: &str| {
            format!(
                r#"<EncryptedKey Id="{id}"><EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#kw-aes128"/><ds:KeyInfo>{inner}</ds:KeyInfo><CipherData><CipherValue>{}</CipherValue></CipherData>{list}</EncryptedKey>"#,
                "A".repeat(32)
            )
        };
        let list = |kind: &str, uri: &str| {
            format!(r#"<ReferenceList><{kind} URI="{uri}"/></ReferenceList>"#)
        };
        let (mine, other) = (
            "<ds:KeyName>mine</ds:KeyName>",
            "<ds:KeyName>other</ds:KeyName>",
        );
        let nested = |list: &str| key("outer", &key("inner", mine, list), "");
        for (key_info, required, preferred) in [
            (
                key("k", mine, &list("DataReference", "#data")),
                vec!["mine"],
                vec!["mine"],
            ),
            (
                key("k", mine, &list("DataReference", "#x")),
                vec![],
                vec!["mine"],
            ),
            (
                key("a", other, &list("DataReference", "#x"))
                    + &key("k", mine, &list("DataReference", "#data")),
                vec!["mine"],
                vec!["other", "mine"],
            ),
            (
                nested(&list("KeyReference", "#outer")),
                vec!["mine"],
                vec!["mine"],
            ),
            (nested(&list("KeyReference", "#x")), vec![], vec!["mine"]),
        ] {
            let xml = format!(
                r#"<EncryptedData xmlns="{XMLENC_NS}" xmlns:ds="{XMLDSIG_NS}" Id="data"><ds:KeyInfo>{key_info}</ds:KeyInfo></EncryptedData>"#
            );
            let document = Document::parse(&xml).expect("well-formed");
            for (association, expected) in [(Required, required), (Preferred, preferred)] {
                let policy = crate::policy::DecryptionPolicy {
                    reference_list_association: association,
                    ..Default::default()
                };
                let requested = RequestedSymmetricKeys::inspect(
                    document.root_element(),
                    &policy,
                    crate::XmlBackend::default(),
                    crate::provider::default_provider(),
                    &[],
                )
                .expect("well-formed key information");
                let names = requested.wrapping_key_names.iter().flatten();
                assert_eq!(
                    names.map(String::as_str).collect::<Vec<_>>(),
                    expected,
                    "{association:?}: {key_info}"
                );
                assert_eq!(requested.may_open(), !expected.is_empty());
            }
        }
    }

    #[test]
    fn a_wrapping_key_name_is_read_without_the_wrapped_key() {
        // The ciphertext of a retrieved key is an external resource the caller
        // may not have supplied yet. Its key's name does not depend on it.
        let xml = format!(
            r##"<r xmlns:ds="{XMLDSIG_NS}"><EncryptedData xmlns="{XMLENC_NS}"><ds:KeyInfo><ds:RetrievalMethod URI="#k" Type="{XMLENC_NS}EncryptedKey"><ds:Transforms><ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/></ds:Transforms></ds:RetrievalMethod></ds:KeyInfo></EncryptedData>
            <EncryptedKey xmlns="{XMLENC_NS}" Id="k"><EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#kw-aes128"/><ds:KeyInfo><ds:KeyName>mine</ds:KeyName></ds:KeyInfo><CipherData><CipherReference URI="https://example.test/wrapped.bin"/></CipherData></EncryptedKey></r>"##
        );
        let document = Document::parse(&xml).expect("well-formed");
        let mut policy = crate::policy::DecryptionPolicy::default();
        policy.uris.references = crate::xmldsig::UriTypeSet::ALL;
        let requested = RequestedSymmetricKeys::inspect(
            document
                .descendants()
                .find(|node| node.has_tag_name((XMLENC_NS, "EncryptedData")))
                .expect("the document holds the data"),
            &policy,
            crate::XmlBackend::default(),
            crate::provider::default_provider(),
            &[],
        )
        .expect("the names are in the document");
        assert_eq!(requested.wrapping_key_names, [Some("mine".to_owned())]);
    }

    #[test]
    fn rejects_malformed_encrypted_key_reference_lists() {
        // ReferenceList entries are security-sensitive associations: empty lists,
        // absent URIs, and foreign children must fail rather than be ignored.
        let template = format!(
            r#"<xenc:EncryptedData xmlns:xenc="{XMLENC_NS}" xmlns:ds="{XMLDSIG_NS}"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes128-gcm"/><ds:KeyInfo><xenc:EncryptedKey><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#kw-aes128"/><xenc:CipherData><xenc:CipherValue>YQ==</xenc:CipherValue></xenc:CipherData>{{reference_list}}</xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>YQ==</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>"#
        );
        for malformed in [
            "<xenc:ReferenceList/>",
            "<xenc:ReferenceList><xenc:DataReference/></xenc:ReferenceList>",
            "<xenc:ReferenceList><xenc:Unexpected URI=\"#data\"/></xenc:ReferenceList>",
        ] {
            let xml = template.replace("{reference_list}", malformed);
            // `Preferred` admits a key whose list names other objects, not one
            // whose list is malformed.
            for reference_list_association in [
                crate::policy::ReferenceListAssociation::Required,
                crate::policy::ReferenceListAssociation::Preferred,
            ] {
                let policy = crate::policy::DecryptionPolicy {
                    reference_list_association,
                    ..Default::default()
                };
                assert!(
                    parse_encrypted_data_with_policy(&xml, &policy).is_err(),
                    "malformed list must fail under {reference_list_association:?}: {malformed}"
                );
            }
        }
    }

    #[test]
    fn bounds_normalized_cipher_value_before_decode() {
        // The public document ceiling rejects an over-ceiling inline value
        // before its text can be retained or decoded by CipherData parsing.
        let oversized = "A".repeat(MAX_CIPHER_VALUE_BASE64_LEN + 1);
        let xml = DATA.replace("YWJj\nZA==", &oversized);
        assert!(matches!(
            parse_encrypted_data(&xml),
            Err(XmlEncError::Policy(
                crate::policy::PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::XML_DOCUMENT,
                    ..
                }
            ))
        ));
    }

    #[test]
    fn policy_bounds_copied_encryption_metadata() {
        // Every retained metadata field must be rejected before it can bypass
        // the configured per-field ceiling through the XML parser entry point.
        let policy = crate::policy::DecryptionPolicy {
            resources: crate::policy::ResourcePolicy {
                max_encryption_metadata_bytes: 64,
                ..crate::policy::ResourcePolicy::default()
            },
            ..crate::policy::DecryptionPolicy::default()
        };
        let oversized = "x".repeat(65);
        for xml in [
            DATA.replace("<xenc:EncryptedData ", &format!("<xenc:EncryptedData Id=\"{oversized}\" ")),
            DATA.replace(
                "<xenc:EncryptedData ",
                &format!("<xenc:EncryptedData MimeType=\"{oversized}\" "),
            ),
            DATA.replace(
                "<xenc:EncryptedData ",
                &format!("<xenc:EncryptedData Encoding=\"{oversized}\" "),
            ),
            DATA.replace(
                "<xenc:CipherData>",
                &format!("<ds:KeyInfo xmlns:ds=\"{XMLDSIG_NS}\"><ds:KeyName>{oversized}</ds:KeyName></ds:KeyInfo><xenc:CipherData>"),
            ),
        ] {
            assert!(matches!(
                parse_encrypted_data_with_policy(&xml, &policy),
                Err(XmlEncError::Policy(crate::policy::PolicyViolation::ResourceLimit {
                    maximum: 64,
                    actual: 65,
                    ..
                }))
            ));
        }
    }

    #[test]
    fn policy_bounds_common_encrypted_type_metadata_on_nested_keys() {
        // EncryptedKey inherits Type, MimeType, and Encoding from EncryptedType.
        // Even though the key model does not retain them, both parse entry points
        // must reject oversized values before a template can preserve them.
        let resources = crate::policy::ResourcePolicy {
            max_encryption_metadata_bytes: 64,
            ..crate::policy::ResourcePolicy::default()
        };
        let decryption = crate::policy::DecryptionPolicy {
            resources: resources.clone(),
            ..crate::policy::DecryptionPolicy::default()
        };
        let encryption = crate::policy::EncryptionPolicy {
            resources,
            ..crate::policy::EncryptionPolicy::default()
        };
        let oversized = "x".repeat(65);

        for attribute in ["Type", "MimeType", "Encoding"] {
            let xml = format!(
                r#"<xenc:EncryptedData xmlns:xenc="{XMLENC_NS}" xmlns:ds="{XMLDSIG_NS}"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes128-gcm"/><ds:KeyInfo><xenc:EncryptedKey {attribute}="{oversized}"><xenc:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#kw-aes128"/><xenc:CipherData><xenc:CipherValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA</xenc:CipherValue></xenc:CipherData></xenc:EncryptedKey></ds:KeyInfo><xenc:CipherData><xenc:CipherValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==</xenc:CipherValue></xenc:CipherData></xenc:EncryptedData>"#
            );
            assert!(matches!(
                parse_encrypted_data_with_policy(&xml, &decryption),
                Err(XmlEncError::Policy(
                    crate::policy::PolicyViolation::ResourceLimit {
                        resource: "encryption metadata bytes",
                        maximum: 64,
                        actual: 65,
                    }
                ))
            ));

            let document = Document::parse(&xml).expect("test template must be XML");
            assert!(matches!(
                parse_encrypted_data_template_node_with_policy(
                    document.root_element(),
                    &encryption,
                ),
                Err(XmlEncError::Policy(
                    crate::policy::PolicyViolation::ResourceLimit {
                        resource: "encryption metadata bytes",
                        maximum: 64,
                        actual: 65,
                    }
                ))
            ));
        }
    }

    #[test]
    fn rejects_non_ascii_base64_before_it_can_cross_the_byte_bound() {
        // Base64 is ASCII-only. Rejecting Unicode before insertion also prevents a
        // multi-byte scalar from jumping from below the byte limit to above it.
        assert!(matches!(
            normalize_base64("YWJjéA=="),
            Err(XmlEncError::Base64(_))
        ));

        // At an admitted document size the production lexical preflight
        // rejects Unicode, including immediately after a full quartet.
        assert!(matches!(
            normalize_base64("AAAAé"),
            Err(XmlEncError::Base64(_))
        ));
    }
}
