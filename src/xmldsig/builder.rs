//! Builders for deterministic `XMLDSig` signature templates.

use crate::xml_input as xml_sec_xml_input;
use std::io::Write;

use xml_sec_xml_input::lexical::{self, Writer};

use crate::c14n::{
    C14nAlgorithm, C14nMode, SubtreeVisibility, canonicalize_visible_to_writer_bounded,
};
use crate::policy::{PolicyViolation, SigningPolicy};
use crate::xml::{is_xml_1_0_character, is_xml_ncname};

use super::mutation::{
    fill_signature_value_with_budget, fill_signed_info_digest_values_with_budget,
    padded_base64_len_for_xml, projected_signature_value_output_len_at_index_with_budget,
    zero_base64_placeholder,
};
use super::transforms::{
    ENVELOPED_SIGNATURE_XPATH_EXPR, ENVELOPED_SIGNATURE_XPATH_PREFIX, TransformExecutionBudget,
    XPathSignatureParseBudget, map_c14n_resource_policy_violation, transform_chain_produces_binary,
    validate_signing_transform_policy, validate_xpath_namespace_budget_with_resources,
};
use super::uri::{dereferences_to_octets, validate_signing_reference_uri};
use super::{
    BASE64_TRANSFORM_URI, DigestAlgorithm, ENVELOPED_SIGNATURE_URI, SignatureAlgorithm,
    SignatureContext, Transform, XPATH_FILTER2_TRANSFORM_URI, XPATH_TRANSFORM_URI, XPathExpression,
};

const XMLDSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
const XMLNS_NS: &str = "http://www.w3.org/2000/xmlns/";
const EXCLUSIVE_C14N_NS: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";

/// Errors produced while validating or serializing an `XMLDSig` template.
#[derive(Debug, thiserror::Error)]
pub enum SignatureBuilderError {
    /// A namespace prefix was not a supported XML `NCName`.
    #[error("invalid XML namespace prefix: {0}")]
    InvalidNamespacePrefix(String),
    /// A namespace URI could not be represented in an XML 1.0 declaration.
    #[error("XML namespace URI contains a character forbidden by XML 1.0: {0:?}")]
    InvalidNamespaceUri(String),
    /// An `XMLDSig` Id attribute was not a valid XML `NCName`.
    #[error("invalid {element} Id: {value}")]
    InvalidId {
        /// `XMLDSig` element carrying the Id attribute.
        element: &'static str,
        /// Rejected attribute value.
        value: String,
    },
    /// `XMLDSig` requires at least one reference in `SignedInfo` and in each
    /// `Manifest` (`XMLDSig` 1.1 §4.4, §5.1).
    #[error("a SignedInfo or Manifest requires at least one Reference")]
    MissingReference,
    /// `<Object>` content is not one complete element.
    #[error("invalid Object content: {0}")]
    InvalidObjectContent(&'static str),
    /// An `<Object>` attribute value is not valid for its type.
    #[error("invalid Object {attribute}: {value:?}")]
    InvalidObjectAttribute {
        /// Rejected attribute.
        attribute: &'static str,
        /// Rejected value.
        value: String,
    },
    /// The immutable signing policy rejected the template.
    #[error("signing policy violation: {0}")]
    Policy(#[from] PolicyViolation),
    /// An `XPath` parameter cannot be parsed or exceeds its resource bounds.
    #[error("invalid XPath expression: {0}")]
    InvalidXPath(String),

    /// A generated transform chain or its parameters violates its contract.
    #[error("invalid transform: {0}")]
    InvalidTransform(String),
    /// The selected algorithm is disabled by the immutable signing policy.
    #[error("algorithm is not allowed for signing: {0}")]
    SigningAlgorithmDisabled(&'static str),
    /// The selected signature method cannot carry a cryptographic context.
    #[error("signature context is not applicable to algorithm: {0}")]
    SignatureContextNotApplicable(&'static str),
    /// The selected signature method requires a non-empty context
    /// (draft-eastlake-rfc9231bis-xmlsec-uris-12 section 3.3.17).
    #[error("{0} requires a non-empty SignatureContext")]
    SignatureContextRequired(&'static str),
    /// RSA-PSS salt length cannot be represented by the XML xs:int contract.
    #[error("RSA-PSS salt length exceeds xs:int")]
    InvalidRsaPssParameters,
    /// The XML writer failed.
    #[error("XML serialization error: {0}")]
    Serialization(#[from] std::io::Error),
    /// The writer unexpectedly emitted bytes that are not UTF-8.
    #[error("XML writer emitted invalid UTF-8: {0}")]
    InvalidUtf8(#[from] std::string::FromUtf8Error),
    /// The generated template could not be parsed under the selected policy.
    #[error("generated XML template is invalid: {0}")]
    GeneratedXml(#[from] crate::xml::dom::ParseError),
    /// The generated `SignedInfo` could not be canonicalized.
    #[error("generated SignedInfo canonicalization failed: {0}")]
    Canonicalization(#[from] crate::c14n::C14nError),
    /// The generated template did not contain its required `SignedInfo` child.
    #[error("generated XML template is missing SignedInfo")]
    MissingGeneratedSignedInfo,
    /// The generated template could not be prepared for policy validation.
    #[error("generated XML template validation failed: {0}")]
    GeneratedMutation(#[source] super::mutation::XmlMutationError),
}

/// Builder for a single `XMLDSig` `<Reference>` template.
#[derive(Debug, Clone)]
pub struct ReferenceBuilder {
    uri: String,
    id: Option<String>,
    ref_type: Option<String>,
    transforms: Vec<Transform>,
    digest_method: DigestAlgorithm,
}

impl ReferenceBuilder {
    /// Create a reference using the required digest algorithm.
    #[must_use]
    pub fn new(digest_method: DigestAlgorithm) -> Self {
        Self {
            uri: String::new(),
            id: None,
            ref_type: None,
            transforms: Vec::new(),
            digest_method,
        }
    }

    /// Set the reference URI.
    ///
    /// References default to the empty same-document URI because the signing
    /// pipeline requires an explicit `URI` attribute.
    #[must_use]
    pub fn uri(mut self, uri: impl Into<String>) -> Self {
        self.uri = uri.into();
        self
    }

    /// Set the optional reference Id.
    #[must_use]
    pub fn id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// Set the optional reference Type URI.
    #[must_use]
    pub fn ref_type(mut self, ref_type: impl Into<String>) -> Self {
        self.ref_type = Some(ref_type.into());
        self
    }

    /// Append a transform, preserving insertion order.
    #[must_use]
    pub fn transform(mut self, transform: Transform) -> Self {
        self.transforms.push(transform);
        self
    }
}

/// One complete XML element for `<Object>` content.
///
/// The element declares every namespace prefix it uses and is copied into the
/// template unchanged, apart from an `xmlns=""` added to its start tag when it
/// contains an element in no namespace: that keeps such names out of whatever
/// default namespace is in scope where the signature is placed.
#[derive(Debug, Clone)]
pub struct ObjectElement {
    markup: String,
}

impl AsRef<str> for ObjectElement {
    /// The checked markup exactly as it is copied into a document.
    fn as_ref(&self) -> &str {
        &self.markup
    }
}

impl ObjectElement {
    /// Check that `markup` is exactly one well-formed element under `policy`.
    ///
    /// Markup outside the element (an XML declaration, a document type
    /// declaration, comments, processing instructions or whitespace) is
    /// rejected, because it cannot appear inside `<Object>`.
    ///
    /// # Errors
    /// Returns policy refusal, a parse failure, or
    /// [`SignatureBuilderError::InvalidObjectContent`] for markup that is not
    /// one complete element.
    pub fn parse(
        markup: impl Into<String>,
        policy: &SigningPolicy,
    ) -> Result<Self, SignatureBuilderError> {
        let mut markup = markup.into();
        policy.resources.validate_xml_document_len(markup.len())?;
        let settings =
            crate::document::DocumentParseSettings::from_policy(policy.xml, &policy.resources);
        let unqualified = {
            let document = super::mutation::parse_with_options_and_budget(&markup, settings, None)
                .map_err(|error| match error.into_policy_violation(settings) {
                    Ok(error) => SignatureBuilderError::Policy(error),
                    Err(crate::document::XmlDocumentError::Parse(error)) => {
                        SignatureBuilderError::GeneratedXml(error)
                    }
                    Err(error) => SignatureBuilderError::GeneratedMutation(
                        super::mutation::XmlMutationError::Document(error),
                    ),
                })?;
            let root = document.root_element();
            if root.range() != (0..markup.len()) {
                return Err(SignatureBuilderError::InvalidObjectContent(
                    "content must be exactly one element",
                ));
            }
            root.descendants()
                .any(|node| node.is_element() && node.tag_name().namespace().is_none())
        };
        if !unqualified {
            return Ok(Self { markup });
        }
        // Namespaces in XML 1.0 §6.2: an unprefixed element name takes the
        // default namespace in scope, so a name in no namespace needs the
        // default undeclared unless the element already declares one itself.
        let position = {
            let mut scanner = xml_sec_xml_input::lexical::Scanner::new(&markup);
            let Ok(Some(
                xml_sec_xml_input::lexical::Event::Start(tag)
                | xml_sec_xml_input::lexical::Event::Empty(tag),
            )) = scanner.next_event()
            else {
                return Err(SignatureBuilderError::InvalidObjectContent(
                    "content must start with its element",
                ));
            };
            if tag
                .attributes
                .iter()
                .any(|attribute| attribute.name.is_qualified("xmlns"))
            {
                return Ok(Self { markup });
            }
            // The parsed root starts at offset zero, so its name follows `<`.
            1 + tag.name.qualified().len()
        };
        markup.insert_str(position, " xmlns=\"\"");
        policy.resources.validate_xml_document_len(markup.len())?;
        Ok(Self { markup })
    }
}

/// Content of one `<Object>` (`XMLDSig` 1.1 §4.5).
#[derive(Debug, Clone)]
pub enum ObjectContent {
    /// Character data, escaped on output.
    Text(String),
    /// One complete element.
    Element(ObjectElement),
}

/// Builder for one `XMLDSig` `<Object>` of a signature template.
#[derive(Debug, Clone)]
pub struct ObjectBuilder {
    id: Option<String>,
    mime_type: Option<String>,
    encoding: Option<String>,
    content: ObjectContent,
}

impl ObjectBuilder {
    /// Create an object holding `content`.
    #[must_use]
    pub fn new(content: ObjectContent) -> Self {
        Self {
            id: None,
            mime_type: None,
            encoding: None,
            content,
        }
    }

    /// Set the Id a reference can select the object by.
    #[must_use]
    pub fn id(mut self, id: impl Into<String>) -> Self {
        self.id = Some(id.into());
        self
    }

    /// Set the advisory `MimeType` attribute.
    #[must_use]
    pub fn mime_type(mut self, mime_type: impl Into<String>) -> Self {
        self.mime_type = Some(mime_type.into());
        self
    }

    /// Set the advisory `Encoding` URI attribute.
    #[must_use]
    pub fn encoding(mut self, encoding: impl Into<String>) -> Self {
        self.encoding = Some(encoding.into());
        self
    }
}

/// Builder for one `XMLDSig` `<Manifest>` (`XMLDSig` 1.1 §5.1), written with
/// empty digest values that a signing operation processing Manifests fills.
///
/// Its references are checked and written exactly as the ones of
/// [`SignatureBuilder`] are, so a reference behaves the same in either place.
///
/// # Examples
///
/// ```
/// use xml_sec::policy::SigningPolicy;
/// use xml_sec::xmldsig::{
///     DigestAlgorithm, ManifestBuilder, ObjectBuilder, ObjectContent, ReferenceBuilder,
///     UriTypeSet,
/// };
///
/// let mut policy = SigningPolicy::default();
/// policy.uris.references = UriTypeSet::ALL;
/// let manifest = ManifestBuilder::new("manifest")
///     .ns_prefix("ds")
///     .add_reference(ReferenceBuilder::new(DigestAlgorithm::Sha256).uri("data.txt"))
///     .build_with_policy(&policy)?;
/// let object = ObjectBuilder::new(ObjectContent::Element(manifest));
/// # let _ = object;
/// # Ok::<(), xml_sec::xmldsig::SignatureBuilderError>(())
/// ```
#[derive(Debug, Clone)]
pub struct ManifestBuilder {
    id: String,
    ns_prefix: Option<String>,
    references: Vec<ReferenceBuilder>,
}

impl ManifestBuilder {
    /// A `Manifest` with the `Id` a reference to it names.
    #[must_use]
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            ns_prefix: None,
            references: Vec::new(),
        }
    }

    /// Write the `XMLDSig` elements with `prefix` instead of a default
    /// namespace declaration.
    #[must_use]
    pub fn ns_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.ns_prefix = Some(prefix.into());
        self
    }

    /// Append a reference, preserving insertion order.
    #[must_use]
    pub fn add_reference(mut self, reference: ReferenceBuilder) -> Self {
        self.references.push(reference);
        self
    }

    /// The `Manifest` as one element for an `<Object>`, after checking it
    /// against the policy snapshot of the signing operation that will fill it.
    ///
    /// # Errors
    /// Returns an error for an invalid `Id` or prefix, no reference, a
    /// reference or transform `policy` refuses, or a serialization failure.
    pub fn build_with_policy(
        &self,
        policy: &SigningPolicy,
    ) -> Result<ObjectElement, SignatureBuilderError> {
        policy.validate()?;
        let prefix = self.ns_prefix.as_deref();
        if let Some(prefix) = prefix
            && !is_namespace_prefix(prefix)
        {
            return Err(SignatureBuilderError::InvalidNamespacePrefix(prefix.into()));
        }
        // XMLDSig 1.1 §5.1 types Manifest/@Id as ID and requires at least
        // one Reference.
        if !is_xml_ncname(&self.id) {
            return Err(SignatureBuilderError::InvalidId {
                element: "Manifest",
                value: self.id.clone(),
            });
        }
        if self.references.is_empty() {
            return Err(SignatureBuilderError::MissingReference);
        }
        policy
            .resources
            .validate_reference_count(self.references.len())?;
        let mut xpath_parse_budget = XPathSignatureParseBudget::from_resources(
            &policy.resources,
            policy.xml,
            policy.transforms.xslt_stylesheet_semantics,
        );
        #[cfg(feature = "xslt")]
        let mut stylesheet_bytes = 0usize;
        for reference in &self.references {
            validate_reference_transforms(
                prefix,
                reference,
                policy,
                &mut xpath_parse_budget,
                #[cfg(feature = "xslt")]
                &mut stylesheet_bytes,
            )?;
        }
        validate_namespace_bindings(&self.references)?;
        validate_reference_ids_and_digests(&self.references, Some(&self.id), policy)?;
        policy.resources.validate_xml_document_len(
            references_output_len(&self.references).unwrap_or(usize::MAX),
        )?;

        let mut writer = Writer::new(BoundedOutput {
            bytes: Vec::new(),
            maximum: policy.resources.max_xml_document_bytes,
            refused: None,
        });
        let written = self.write(&mut writer, policy);
        let output = writer.into_inner();
        if let Some(actual) = output.refused {
            policy.resources.validate_xml_document_len(actual)?;
        }
        written?;
        ObjectElement::parse(String::from_utf8(output.bytes)?, policy)
    }

    fn write<W: Write>(
        &self,
        writer: &mut Writer<W>,
        policy: &SigningPolicy,
    ) -> Result<(), std::io::Error> {
        let prefix = self.ns_prefix.as_deref();
        let name = qualified_name(prefix, "Manifest");
        let namespace = prefix.map_or_else(|| "xmlns".to_owned(), |p| format!("xmlns:{p}"));
        writer.start(
            &name,
            [(namespace.as_str(), XMLDSIG_NS), ("Id", self.id.as_str())],
        )?;
        for reference in &self.references {
            write_reference(
                writer,
                prefix,
                reference,
                policy.transforms.generated_canonicalization,
            )?;
        }
        writer.end(&name)
    }
}

/// Builder for a complete `XMLDSig` `<Signature>` template.
#[derive(Debug, Clone)]
pub struct SignatureBuilder {
    c14n_method: C14nAlgorithm,
    sign_method: SignatureAlgorithm,
    signature_context: SignatureContext,
    ns_prefix: Option<String>,
    signature_id: Option<String>,
    signature_value_id: Option<String>,
    references: Vec<ReferenceBuilder>,
    include_key_info: bool,
    key_info_id: Option<String>,
    objects: Vec<ObjectBuilder>,
}

impl SignatureBuilder {
    /// Create a signature template using the required algorithms.
    #[must_use]
    pub fn new(c14n_method: C14nAlgorithm, sign_method: SignatureAlgorithm) -> Self {
        Self {
            c14n_method,
            sign_method,
            signature_context: SignatureContext::default(),
            ns_prefix: None,
            signature_id: None,
            signature_value_id: None,
            references: Vec::new(),
            include_key_info: false,
            key_info_id: None,
            objects: Vec::new(),
        }
    }

    /// Use a namespace prefix such as `ds`; the default is an unprefixed namespace.
    #[must_use]
    pub fn ns_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.ns_prefix = Some(prefix.into());
        self
    }

    /// Set the optional Signature Id.
    #[must_use]
    pub fn signature_id(mut self, id: impl Into<String>) -> Self {
        self.signature_id = Some(id.into());
        self
    }

    /// Set the optional `SignatureValue` Id, which a countersignature references.
    #[must_use]
    pub fn signature_value_id(mut self, id: impl Into<String>) -> Self {
        self.signature_value_id = Some(id.into());
        self
    }

    /// Append an `<Object>` after `KeyInfo`, preserving insertion order.
    #[must_use]
    pub fn add_object(mut self, object: ObjectBuilder) -> Self {
        self.objects.push(object);
        self
    }

    /// Set the cryptographic context for a context-capable method; it is
    /// written as the `SignatureContext` child of `SignatureMethod`. Nonempty
    /// contexts on other methods are rejected, never silently ignored, and
    /// Ed25519ctx requires a nonempty one.
    #[must_use]
    pub fn signature_context(mut self, context: SignatureContext) -> Self {
        self.signature_context = context;
        self
    }

    /// Append a reference, preserving insertion order.
    #[must_use]
    pub fn add_reference(mut self, reference: ReferenceBuilder) -> Self {
        self.references.push(reference);
        self
    }

    /// Control whether an empty `KeyInfo` placeholder is emitted.
    #[must_use]
    pub fn key_info(mut self, include: bool) -> Self {
        self.include_key_info = include;
        self
    }

    /// Set the `Id` of the `KeyInfo` placeholder, so a reference can sign the
    /// key information the signing operation writes into it (`XMLDSig` 1.1
    /// §4.5: `KeyInfo` may be referenced and signed).
    #[must_use]
    pub fn key_info_id(mut self, id: impl Into<String>) -> Self {
        self.key_info_id = Some(id.into());
        self
    }

    /// Build a namespace-correct `XMLDSig` template with empty digest and signature values.
    ///
    /// # Errors
    /// Returns an error for invalid parameters, policy refusal or XML serialization failure.
    pub fn build_template(&self) -> Result<String, SignatureBuilderError> {
        self.build_template_with_policy(&SigningPolicy::default())
    }

    /// Build a template after enforcing the same immutable policy snapshot used
    /// by the signing operation that will consume it. This key-independent
    /// method validates generated digest widths; `SignContext::sign_with_builder`
    /// additionally validates the exact key-dependent `SignatureValue` width.
    ///
    /// # Errors
    /// Returns an error if parameters, generated XML or canonical output violate the policy,
    /// or serialization fails.
    pub fn build_template_with_policy(
        &self,
        policy: &SigningPolicy,
    ) -> Result<String, SignatureBuilderError> {
        let budget = TransformExecutionBudget::from_resources(&policy.resources);
        let mut xpath_parse_budget = XPathSignatureParseBudget::from_resources(
            &policy.resources,
            policy.xml,
            policy.transforms.xslt_stylesheet_semantics,
        );
        self.build_template_with_policy_and_signature_output_len(
            policy,
            None,
            None,
            &budget,
            &mut xpath_parse_budget,
        )
    }

    pub(super) fn build_template_with_policy_for_signature_output(
        &self,
        policy: &SigningPolicy,
        signature_output_len: usize,
        encapsulation: Option<crate::provider::KeyEncapsulationAlgorithm>,
        budget: &TransformExecutionBudget,
        xpath_parse_budget: &mut XPathSignatureParseBudget,
    ) -> Result<String, SignatureBuilderError> {
        self.build_template_with_policy_and_signature_output_len(
            policy,
            Some(signature_output_len),
            encapsulation,
            budget,
            xpath_parse_budget,
        )
    }

    fn build_template_with_policy_and_signature_output_len(
        &self,
        policy: &SigningPolicy,
        signature_output_len: Option<usize>,
        encapsulation: Option<crate::provider::KeyEncapsulationAlgorithm>,
        budget: &TransformExecutionBudget,
        xpath_parse_budget: &mut XPathSignatureParseBudget,
    ) -> Result<String, SignatureBuilderError> {
        policy.validate()?;
        self.validate(policy, xpath_parse_budget)?;

        let mut writer = Writer::new(BoundedOutput {
            bytes: Vec::new(),
            maximum: policy.resources.max_xml_document_bytes,
            refused: None,
        });
        let written = self.write_template(&mut writer, policy, encapsulation);
        let output = writer.into_inner();
        if let Some(actual) = output.refused {
            policy.resources.validate_xml_document_len(actual)?;
        }
        written?;
        let template = String::from_utf8(output.bytes)?;
        self.validate_generated_template(&template, policy, signature_output_len, budget)?;
        Ok(template)
    }

    fn write_template<W: Write>(
        &self,
        writer: &mut Writer<W>,
        policy: &SigningPolicy,
        encapsulation: Option<crate::provider::KeyEncapsulationAlgorithm>,
    ) -> Result<(), SignatureBuilderError> {
        let prefix = self.ns_prefix.as_deref();
        let signature_name = qualified_name(prefix, "Signature");
        let namespace_attr = prefix.map_or_else(|| "xmlns".to_owned(), |p| format!("xmlns:{p}"));
        let mut attributes = vec![(namespace_attr.as_str(), XMLDSIG_NS)];
        if let Some(id) = &self.signature_id {
            attributes.push(("Id", id.as_str()));
        }
        writer.start(&signature_name, attributes)?;

        write_start(writer, prefix, "SignedInfo")?;
        write_algorithm(
            writer,
            prefix,
            "CanonicalizationMethod",
            self.c14n_method.uri(),
        )?;
        self.write_signature_method(writer, prefix)?;
        for reference in &self.references {
            write_reference(
                writer,
                prefix,
                reference,
                policy.transforms.generated_canonicalization,
            )?;
        }
        write_end(writer, prefix, "SignedInfo")?;
        writer.empty(
            &qualified_name(prefix, "SignatureValue"),
            self.signature_value_id.as_deref().map(|id| ("Id", id)),
        )?;
        if let Some(algorithm) = encapsulation {
            policy.key_establishment.check_encapsulation(algorithm)?;
            writer.start(
                &qualified_name(prefix, "KeyInfo"),
                self.key_info_id.as_deref().map(|id| ("Id", id)),
            )?;
            // The HMAC key is an ML-KEM shared secret transported in an
            // EncryptedKey (draft-eastlake-rfc9231bis-xmlsec-uris-09 3.6.9).
            writer.start(
                "EncryptedKey",
                [("xmlns", "http://www.w3.org/2001/04/xmlenc#")],
            )?;
            writer.empty("EncryptionMethod", [("Algorithm", algorithm.uri())])?;
            writer.empty("KeyInfo", [("xmlns", XMLDSIG_NS)])?;
            writer.start("CipherData", std::iter::empty::<(&str, &str)>())?;
            writer.empty("CipherValue", std::iter::empty::<(&str, &str)>())?;
            writer.end("CipherData")?;
            writer.end("EncryptedKey")?;
            write_end(writer, prefix, "KeyInfo")?;
        } else if self.include_key_info {
            writer.empty(
                &qualified_name(prefix, "KeyInfo"),
                self.key_info_id.as_deref().map(|id| ("Id", id)),
            )?;
        }
        for object in &self.objects {
            write_object(writer, prefix, object)?;
        }
        writer.end(&signature_name)?;
        Ok(())
    }

    fn write_signature_method<W: Write>(
        &self,
        writer: &mut Writer<W>,
        prefix: Option<&str>,
    ) -> Result<(), SignatureBuilderError> {
        if let SignatureAlgorithm::RsaPss(parameters) = self.sign_method {
            let method_name = qualified_name(prefix, "SignatureMethod");
            writer.start(&method_name, [("Algorithm", self.sign_method.uri())])?;
            // RFC 9231 section 2.3.9 defines the parameter order and namespaces.
            // https://www.rfc-editor.org/rfc/rfc9231.html#section-2.3.9
            writer.start("RSAPSSParams", [("xmlns", super::parse::RSA_PSS_NS)])?;
            writer.empty(
                "DigestMethod",
                [
                    ("xmlns", XMLDSIG_NS),
                    ("Algorithm", parameters.digest.uri()),
                ],
            )?;
            writer.start(
                "MaskGenerationFunction",
                [("Algorithm", "http://www.w3.org/2007/05/xmldsig-more#MGF1")],
            )?;
            writer.empty(
                "DigestMethod",
                [
                    ("xmlns", XMLDSIG_NS),
                    ("Algorithm", parameters.mgf_digest.uri()),
                ],
            )?;
            writer.end("MaskGenerationFunction")?;
            writer.start("SaltLength", std::iter::empty::<(&str, &str)>())?;
            writer.text(&parameters.salt_len.to_string())?;
            writer.end("SaltLength")?;
            writer.end("RSAPSSParams")?;
            writer.end(&method_name)?;
        } else if self.signature_context.as_bytes().is_empty() {
            write_algorithm(writer, prefix, "SignatureMethod", self.sign_method.uri())?;
        } else {
            // `validate` admitted the context for this method only.
            let method_name = qualified_name(prefix, "SignatureMethod");
            writer.start(&method_name, [("Algorithm", self.sign_method.uri())])?;
            self.write_signature_context(writer)?;
            writer.end(&method_name)?;
        }
        Ok(())
    }

    /// The nonempty context as the `SignatureContext` child of
    /// `SignatureMethod`, inside `SignedInfo`
    /// (draft-eastlake-rfc9231bis-xmlsec-uris-12 section 3.3.17).
    fn write_signature_context<W: Write>(
        &self,
        writer: &mut Writer<W>,
    ) -> Result<(), SignatureBuilderError> {
        // A local default namespace cannot collide with caller prefixes.
        let context_name = super::parse::SIGNATURE_CONTEXT_ELEMENT;
        writer.start(
            context_name,
            [("xmlns", super::parse::SIGNATURE_CONTEXT_NS)],
        )?;
        // RFC 8032 section 5's 255-octet ceiling encodes to at most 340
        // padded Base64 characters.
        let mut encoded = [0_u8; 340];
        let length = structured_base64::STANDARD
            .encode_slice(self.signature_context.as_bytes(), &mut encoded)
            .map_err(std::io::Error::other)?;
        writer.text(std::str::from_utf8(&encoded[..length]).map_err(std::io::Error::other)?)?;
        writer.end(context_name)?;
        Ok(())
    }

    fn validate_generated_template(
        &self,
        template: &str,
        policy: &SigningPolicy,
        signature_output_len: Option<usize>,
        budget: &TransformExecutionBudget,
    ) -> Result<(), SignatureBuilderError> {
        // Field-level checks bound each input class; these checks cover the
        // completed artifact exactly as the signing operation will consume it.
        policy.resources.validate_xml_document_len(template.len())?;
        let digest_placeholders = self.references.iter().map(|reference| {
            crate::base64::encode(
                &[0_u8; super::MAX_DIGEST_OUTPUT][..reference.digest_method.output_len()],
            )
        });
        let digest_validation_template = fill_signed_info_digest_values_with_budget(
            template,
            digest_placeholders,
            Some(policy),
            Some(budget.xml_parse_work()),
        )
        .map_err(map_generated_mutation_error)?;
        let validation_template = if let Some(signature_output_len) = signature_output_len {
            let encoded_signature_len = padded_base64_len_for_xml(signature_output_len, policy)
                .map_err(map_generated_mutation_error)?;
            let projected_document_len = projected_signature_value_output_len_at_index_with_budget(
                &digest_validation_template,
                encoded_signature_len,
                0,
                Some(policy),
                Some(budget.xml_parse_work()),
            )
            .map_err(map_generated_mutation_error)?;
            policy
                .resources
                .validate_xml_document_len(projected_document_len)?;
            let signature_placeholder =
                zero_base64_placeholder(signature_output_len, encoded_signature_len);
            fill_signature_value_with_budget(
                &digest_validation_template,
                &signature_placeholder,
                Some(policy),
                Some(budget.xml_parse_work()),
            )
            .map_err(map_generated_mutation_error)?
        } else {
            digest_validation_template
        };
        policy
            .resources
            .validate_xml_document_len(validation_template.len())?;
        let settings =
            crate::document::DocumentParseSettings::from_policy(policy.xml, &policy.resources);
        let document = super::mutation::parse_with_options_and_budget(
            &validation_template,
            settings,
            Some(budget.xml_parse_work()),
        )
        .map_err(|error| match error.into_policy_violation(settings) {
            Ok(error) => SignatureBuilderError::Policy(error),
            Err(crate::document::XmlDocumentError::Parse(error)) => {
                SignatureBuilderError::GeneratedXml(error)
            }
            Err(error) => SignatureBuilderError::GeneratedMutation(
                super::mutation::XmlMutationError::Document(error),
            ),
        })?;
        let signed_info = document
            .root_element()
            .children()
            .find(|node| node.has_tag_name((XMLDSIG_NS, "SignedInfo")))
            .ok_or(SignatureBuilderError::MissingGeneratedSignedInfo)?;
        let mut canonical_signed_info = Vec::new();
        canonicalize_visible_to_writer_bounded(
            &document,
            Some(&SubtreeVisibility { apex: signed_info }),
            &self.c14n_method,
            budget.remaining_c14n_output(),
            budget.xml_base_resolution(),
            &mut canonical_signed_info,
            0,
        )
        .map_err(|error| {
            map_c14n_resource_policy_violation(
                &error,
                crate::policy::resource_name::CANONICALIZED_BYTES,
                budget.c14n_output_limit(),
            )
            .map_or_else(
                || SignatureBuilderError::Canonicalization(error),
                SignatureBuilderError::Policy,
            )
        })?;
        budget.charge_c14n_output_policy(canonical_signed_info.len())?;
        Ok(())
    }

    pub(super) fn signature_method(&self) -> SignatureAlgorithm {
        self.sign_method
    }

    fn validate(
        &self,
        policy: &SigningPolicy,
        xpath_signature_budget: &mut XPathSignatureParseBudget,
    ) -> Result<(), SignatureBuilderError> {
        if let Some(parameters) = self.sign_method.rsa_pss_parameters()
            && parameters.salt_len > i32::MAX as usize
        {
            return Err(SignatureBuilderError::InvalidRsaPssParameters);
        }
        if !self.signature_context.as_bytes().is_empty()
            && !self.sign_method.takes_signature_context()
        {
            return Err(SignatureBuilderError::SignatureContextNotApplicable(
                self.sign_method.uri(),
            ));
        }
        if self.signature_context.as_bytes().is_empty()
            && self.sign_method.requires_signature_context()
        {
            return Err(SignatureBuilderError::SignatureContextRequired(
                self.sign_method.uri(),
            ));
        }
        if let Some(prefix) = &self.ns_prefix
            && !is_namespace_prefix(prefix)
        {
            return Err(SignatureBuilderError::InvalidNamespacePrefix(
                prefix.clone(),
            ));
        }
        // XMLDSig 1.1 types the Signature, SignatureValue and KeyInfo (§4.5)
        // Id attributes as xs:ID.
        for (element, id) in [
            ("Signature", &self.signature_id),
            ("SignatureValue", &self.signature_value_id),
            ("KeyInfo", &self.key_info_id),
        ] {
            if let Some(id) = id
                && !is_xml_ncname(id)
            {
                return Err(SignatureBuilderError::InvalidId {
                    element,
                    value: id.clone(),
                });
            }
        }
        // The template sink stops at the document limit, but escaping builds
        // each value's escaped copy before it reaches the sink: Object content
        // and attributes and the references' attributes, the caller-sized
        // values, are measured escaped first.
        let mut object_bytes = references_output_len(&self.references);
        for object in &self.objects {
            Self::validate_object(object)?;
            object_bytes = object_bytes
                .zip(Self::object_output_len(object))
                .and_then(|(sum, len)| sum.checked_add(len));
        }
        policy
            .resources
            .validate_xml_document_len(object_bytes.unwrap_or(usize::MAX))?;
        if self.references.is_empty() {
            return Err(SignatureBuilderError::MissingReference);
        }
        policy
            .resources
            .validate_reference_count(self.references.len())?;
        // Stylesheets are copied into the template verbatim; their sum is bounded by the
        // document limit before any of them is written.
        #[cfg(feature = "xslt")]
        let mut stylesheet_bytes = 0usize;
        for reference in &self.references {
            validate_reference_transforms(
                self.ns_prefix.as_deref(),
                reference,
                policy,
                xpath_signature_budget,
                #[cfg(feature = "xslt")]
                &mut stylesheet_bytes,
            )?;
        }
        validate_namespace_bindings(&self.references)?;
        policy.check_signature_algorithm(self.sign_method)?;
        if !policy.transforms.admission().admits(self.c14n_method.uri()) {
            return Err(PolicyViolation::Algorithm {
                operation: "signing transform",
                algorithm: self.c14n_method.uri().to_owned(),
            }
            .into());
        }
        validate_reference_ids_and_digests(&self.references, None, policy)
    }

    /// `XMLDSig` 1.1 §4.5 types `Object/@Id` as ID, `MimeType` as string and
    /// `Encoding` as anyURI; text content must use XML 1.0 characters.
    /// <https://www.w3.org/TR/2013/REC-xmldsig-core1-20130411/#sec-Object>
    fn validate_object(object: &ObjectBuilder) -> Result<(), SignatureBuilderError> {
        if let Some(id) = &object.id
            && !is_xml_ncname(id)
        {
            return Err(SignatureBuilderError::InvalidId {
                element: "Object",
                value: id.clone(),
            });
        }
        let invalid = |attribute: &'static str, value: &str| {
            Err(SignatureBuilderError::InvalidObjectAttribute {
                attribute,
                value: value.to_owned(),
            })
        };
        if let Some(mime_type) = &object.mime_type
            && !mime_type.chars().all(is_xml_1_0_character)
        {
            return invalid("MimeType", mime_type);
        }
        if let Some(encoding) = &object.encoding
            && (encoding.is_empty()
                || encoding.trim() != encoding
                || !encoding.chars().all(is_xml_1_0_character))
        {
            return invalid("Encoding", encoding);
        }
        if let ObjectContent::Text(text) = &object.content
            && !text.chars().all(is_xml_1_0_character)
        {
            return Err(SignatureBuilderError::InvalidObjectContent(
                "text contains a character forbidden by XML 1.0",
            ));
        }
        Ok(())
    }

    /// Escaped bytes of an object's content and attribute values, the part of
    /// its output the caller controls; `None` when it exceeds `usize`.
    fn object_output_len(object: &ObjectBuilder) -> Option<usize> {
        let content = match &object.content {
            ObjectContent::Text(text) => lexical::escaped_text_len(text)?,
            ObjectContent::Element(element) => element.markup.len(),
        };
        [&object.id, &object.mime_type, &object.encoding]
            .into_iter()
            .flatten()
            .try_fold(content, |sum, value| {
                sum.checked_add(lexical::escaped_attribute_len(value)?)
            })
    }
}

/// Escaped bytes of the references' caller-sized attributes (`URI`, `Id`,
/// `Type`); `None` when it exceeds `usize`. Escaping builds each value's
/// escaped copy before the bounded sink sees it, so the sum is checked
/// against the document limit before anything is written.
fn references_output_len(references: &[ReferenceBuilder]) -> Option<usize> {
    references.iter().try_fold(0_usize, |sum, reference| {
        [
            Some(&reference.uri),
            reference.id.as_ref(),
            reference.ref_type.as_ref(),
        ]
        .into_iter()
        .flatten()
        .try_fold(sum, |sum, value| {
            sum.checked_add(lexical::escaped_attribute_len(value)?)
        })
    })
}

/// `XMLDSig` 1.1 §4.4.3 types `Reference/@Id` as ID, so each is an `NCName`
/// declared once, and none is `reserved`; each digest method must be one
/// `policy` admits.
fn validate_reference_ids_and_digests(
    references: &[ReferenceBuilder],
    reserved: Option<&str>,
    policy: &SigningPolicy,
) -> Result<(), SignatureBuilderError> {
    for (index, reference) in references.iter().enumerate() {
        if let Some(id) = &reference.id {
            let repeated = reserved == Some(id.as_str())
                || references[..index]
                    .iter()
                    .any(|earlier| earlier.id.as_ref() == Some(id));
            if repeated || !is_xml_ncname(id) {
                return Err(SignatureBuilderError::InvalidId {
                    element: "Reference",
                    value: id.clone(),
                });
            }
        }
        policy.check_digest_algorithm(reference.digest_method)?;
    }
    Ok(())
}

/// Check one reference's URI and transform chain against `policy` before it
/// is written under the `XMLDSig` prefix `ns_prefix`.
fn validate_reference_transforms(
    ns_prefix: Option<&str>,
    reference: &ReferenceBuilder,
    policy: &SigningPolicy,
    xpath_signature_budget: &mut XPathSignatureParseBudget,
    #[cfg(feature = "xslt")] stylesheet_bytes: &mut usize,
) -> Result<(), SignatureBuilderError> {
    validate_signing_reference_uri(&reference.uri, policy)?;
    // A chain already longer than the limit is refused as the caller gave
    // it, before its parameters are scanned or it is cloned; the generated
    // count below still catches one the appended canonicalization tips over.
    let maximum = policy.resources.max_transforms_per_reference;
    if reference.transforms.len() > maximum {
        return Err(PolicyViolation::ResourceLimit {
            resource: crate::policy::resource_name::REFERENCE_TRANSFORMS,
            maximum,
            actual: reference.transforms.len(),
        }
        .into());
    }
    // Bound newly introduced owned parameters before cloning the chain
    // or serializing a generated template.
    for transform in &reference.transforms {
        if let Transform::Relationship(selectors) = transform {
            xpath_signature_budget
                .validate_relationship_selectors(selectors)
                .map_err(|error| match error {
                    super::TransformError::Policy(violation) => {
                        SignatureBuilderError::Policy(violation)
                    }
                    other => SignatureBuilderError::InvalidTransform(other.to_string()),
                })?;
        }
        #[cfg(feature = "xslt")]
        if let Transform::Xslt(stylesheet) = transform {
            // Validate the target policy before cloning the transform
            // chain, not merely before writing the generated template.
            let actual = stylesheet.markup_len();
            if actual > policy.resources.max_xslt_workspace_bytes {
                return Err(PolicyViolation::ResourceLimit {
                    resource: crate::policy::resource_name::XSLT_WORKSPACE_BYTES,
                    maximum: policy.resources.max_xslt_workspace_bytes,
                    actual,
                }
                .into());
            }
            // Check aggregate stylesheet markup before copying it.
            *stylesheet_bytes = stylesheet_bytes.saturating_add(actual);
            policy
                .resources
                .validate_xml_document_len(*stylesheet_bytes)?;
        }
    }
    let generated_transforms = reference_transforms_for_generation(
        reference,
        policy.transforms.generated_canonicalization,
    );
    super::transforms::validate_relationship_chain(
        &generated_transforms,
        policy.transforms.opc_relationship_edition,
    )
    .map_err(|error| SignatureBuilderError::InvalidTransform(error.to_string()))?;
    if generated_transforms.len() > policy.resources.max_transforms_per_reference {
        return Err(PolicyViolation::ResourceLimit {
            resource: crate::policy::resource_name::REFERENCE_TRANSFORMS,
            maximum: policy.resources.max_transforms_per_reference,
            actual: generated_transforms.len(),
        }
        .into());
    }
    validate_signing_transform_policy(
        dereferences_to_octets(&reference.uri),
        &generated_transforms,
        policy.transforms.admission(),
    )?;
    validate_reference_xpath(reference, policy, xpath_signature_budget)?;
    validate_xpath_namespace_budget_with_resources(
        &reference.transforms,
        ns_prefix.map(|prefix| (prefix, XMLDSIG_NS)),
        &policy.resources,
    )
    .map_err(map_transform_validation_error)?;
    Ok(())
}

fn validate_reference_xpath(
    reference: &ReferenceBuilder,
    policy: &SigningPolicy,
    xpath_signature_budget: &mut XPathSignatureParseBudget,
) -> Result<(), SignatureBuilderError> {
    for transform in &reference.transforms {
        match transform {
            Transform::XpathExcludeAllSignatures => {
                validate_xpath_source(ENVELOPED_SIGNATURE_XPATH_EXPR, xpath_signature_budget)?;
            }
            Transform::XPath(xpath) => {
                validate_xpath_source(xpath.expression(), xpath_signature_budget)?;
            }
            Transform::XPathFilter2(filters) => {
                if filters.is_empty() {
                    return Err(SignatureBuilderError::InvalidXPath(
                        "XPath Filter 2.0 requires at least one expression".into(),
                    ));
                }
                if filters.len() > policy.resources.max_xpath_filters {
                    return Err(PolicyViolation::ResourceLimit {
                        resource: crate::policy::resource_name::XPATH_FILTERS,
                        maximum: policy.resources.max_xpath_filters,
                        actual: filters.len(),
                    }
                    .into());
                }
                for filter in filters {
                    validate_xpath_source(filter.xpath().expression(), xpath_signature_budget)?;
                }
            }
            _ => {}
        }
    }
    Ok(())
}

fn validate_namespace_bindings(
    references: &[ReferenceBuilder],
) -> Result<(), SignatureBuilderError> {
    // An XPath parameter that rebinds the signature prefix is written in a
    // local default namespace instead, so any NCName prefix is admitted.
    for (prefix, uri) in references.iter().flat_map(|reference| {
        reference
            .transforms
            .iter()
            .flat_map(|transform| match transform {
                Transform::XPath(xpath) => xpath.namespaces().iter().collect::<Vec<_>>(),
                Transform::XPathFilter2(filters) => filters
                    .iter()
                    .flat_map(|filter| filter.xpath().namespaces().iter())
                    .collect(),
                _ => Vec::new(),
            })
    }) {
        // Namespaces in XML reserves the declaration namespace and both
        // sides of the `xml` binding; prefixed declarations cannot be empty.
        if uri.is_empty() || uri == XMLNS_NS || !uri.chars().all(is_xml_1_0_character) {
            return Err(SignatureBuilderError::InvalidNamespaceUri(uri.clone()));
        }
        if prefix == "xmlns"
            || (prefix == "xml") != (uri == XML_NS)
            || (prefix != "xml" && !is_namespace_prefix(prefix))
        {
            return Err(SignatureBuilderError::InvalidNamespacePrefix(
                prefix.clone(),
            ));
        }
    }
    Ok(())
}

fn validate_xpath_source(
    source: &str,
    budget: &mut XPathSignatureParseBudget,
) -> Result<(), SignatureBuilderError> {
    if let Some(character) = source
        .chars()
        .find(|character| !is_xml_1_0_character(*character))
    {
        return Err(SignatureBuilderError::InvalidXPath(format!(
            "XPath expression contains a character forbidden by XML 1.0: {character:?}"
        )));
    }
    budget
        .validate_expression(source)
        .map_err(map_transform_validation_error)
}

fn map_transform_validation_error(error: super::TransformError) -> SignatureBuilderError {
    match error {
        super::TransformError::Policy(error) => SignatureBuilderError::Policy(error),
        error => SignatureBuilderError::InvalidXPath(error.to_string()),
    }
}

fn map_generated_mutation_error(error: super::mutation::XmlMutationError) -> SignatureBuilderError {
    match error {
        super::mutation::XmlMutationError::Policy(violation) => {
            SignatureBuilderError::Policy(violation)
        }
        other => SignatureBuilderError::GeneratedMutation(other),
    }
}

fn write_reference<W: Write>(
    writer: &mut Writer<W>,
    prefix: Option<&str>,
    reference: &ReferenceBuilder,
    generated: crate::policy::GeneratedCanonicalization,
) -> Result<(), std::io::Error> {
    let name = qualified_name(prefix, "Reference");
    let mut attributes = Vec::new();
    if let Some(id) = &reference.id {
        attributes.push(("Id", id.as_str()));
    }
    if let Some(ref_type) = &reference.ref_type {
        attributes.push(("Type", ref_type.as_str()));
    }
    attributes.push(("URI", reference.uri.as_str()));
    writer.start(&name, attributes)?;

    let generated_transforms = reference_transforms_for_generation(reference, generated);
    if !generated_transforms.is_empty() {
        write_start(writer, prefix, "Transforms")?;
        for transform in &generated_transforms {
            write_transform(writer, prefix, transform)?;
        }
        write_end(writer, prefix, "Transforms")?;
    }
    write_algorithm(
        writer,
        prefix,
        "DigestMethod",
        reference.digest_method.uri(),
    )?;
    write_empty(writer, prefix, "DigestValue")?;
    writer.end(&name)?;
    Ok(())
}

/// Template sink that refuses any write taking it past the policy's document
/// limit, so no markup is ever buffered beyond it; `refused` keeps the length
/// the refused write would have reached.
struct BoundedOutput {
    bytes: Vec<u8>,
    maximum: usize,
    refused: Option<usize>,
}

impl Write for BoundedOutput {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        match self.bytes.len().checked_add(data.len()) {
            Some(len) if len <= self.maximum => {
                self.bytes.extend_from_slice(data);
                Ok(data.len())
            }
            projected => {
                self.refused = Some(projected.unwrap_or(usize::MAX));
                Err(std::io::Error::other(
                    "template exceeds the XML document limit",
                ))
            }
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn write_object<W: Write>(
    writer: &mut Writer<W>,
    prefix: Option<&str>,
    object: &ObjectBuilder,
) -> Result<(), std::io::Error> {
    let name = qualified_name(prefix, "Object");
    let attributes = [
        ("Id", object.id.as_deref()),
        ("MimeType", object.mime_type.as_deref()),
        ("Encoding", object.encoding.as_deref()),
    ]
    .into_iter()
    .filter_map(|(attribute, value)| value.map(|value| (attribute, value)));
    writer.start(&name, attributes)?;
    match &object.content {
        ObjectContent::Text(text) => writer.text(text)?,
        // ObjectElement::parse proved this to be one self-contained element.
        ObjectContent::Element(element) => writer.raw(&element.markup)?,
    }
    writer.end(&name)
}

/// The transforms a generated `Reference` carries: a chain ending in a node
/// set gains an explicit Exclusive C14N transform unless `generated` leaves the
/// conversion implicit (`XMLDSig` 1.1 section 4.4.3.2).
fn reference_transforms_for_generation(
    reference: &ReferenceBuilder,
    generated: crate::policy::GeneratedCanonicalization,
) -> Vec<Transform> {
    let mut transforms = reference.transforms.clone();
    if generated != crate::policy::GeneratedCanonicalization::Implicit
        && !transform_chain_produces_binary(dereferences_to_octets(&reference.uri), &transforms)
    {
        transforms.push(Transform::C14n(C14nAlgorithm::new(
            super::sign::GENERATED_C14N_MODE,
            false,
        )));
    }
    transforms
}

fn write_transform<W: Write>(
    writer: &mut Writer<W>,
    prefix: Option<&str>,
    transform: &Transform,
) -> Result<(), std::io::Error> {
    match transform {
        Transform::Relationship(selectors) => {
            // This builder emits generic XMLDSig references, not an OPC package
            // signature. ECMA-376 Part 2 (2021) §10.5.8.2 Manifest placement
            // and per-part uniqueness require a separate package validator.
            // https://ecma-international.org/publications-and-standards/standards/ecma-376/
            let name = qualified_name(prefix, "Transform");
            writer.start(&name, [("Algorithm", super::RELATIONSHIP_TRANSFORM_URI)])?;
            for selector in selectors {
                let (element, attribute, value) = selector.parameter();
                writer.empty(
                    element,
                    [
                        (
                            "xmlns",
                            "http://schemas.openxmlformats.org/package/2006/digital-signature",
                        ),
                        (attribute, value),
                    ],
                )?;
            }
            writer.end(&name)
        }
        #[cfg(feature = "xslt")]
        Transform::Xslt(stylesheet) => {
            let name = qualified_name(prefix, "Transform");
            writer.start(&name, [("Algorithm", super::XSLT_TRANSFORM_URI)])?;
            // Valid element content that depends on nothing outside it: a stylesheet
            // parsed from another document is written with what it inherited there.
            writer.raw(&stylesheet.markup())?;
            writer.end(&name)
        }
        // Its parameters are the element of the document it was read from,
        // which a template built here does not hold.
        Transform::Caller(step) => Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            alloc::format!(
                "the caller transform {} was read from a document and has no template form",
                step.algorithm()
            ),
        )),
        Transform::Enveloped => {
            write_algorithm(writer, prefix, "Transform", ENVELOPED_SIGNATURE_URI)
        }
        Transform::XpathExcludeAllSignatures => {
            let name = qualified_name(prefix, "Transform");
            writer.start(&name, [("Algorithm", XPATH_TRANSFORM_URI)])?;
            let xpath_name = qualified_name(prefix, "XPath");
            let namespace = format!("xmlns:{ENVELOPED_SIGNATURE_XPATH_PREFIX}");
            writer.start(&xpath_name, [(namespace.as_str(), XMLDSIG_NS)])?;
            writer.text(ENVELOPED_SIGNATURE_XPATH_EXPR)?;
            writer.end(&xpath_name)?;
            writer.end(&name)?;
            Ok(())
        }
        Transform::XPath(xpath) => write_xpath_transform(writer, prefix, xpath),
        Transform::XPathFilter2(filters) => {
            let transform_name = qualified_name(prefix, "Transform");
            writer.start(
                &transform_name,
                [("Algorithm", XPATH_FILTER2_TRANSFORM_URI)],
            )?;
            for filter in filters {
                write_xpath_expression(
                    writer,
                    None,
                    "XPath",
                    Some(filter.operation().as_str()),
                    filter.xpath(),
                    false,
                )?;
            }
            writer.end(&transform_name)?;
            Ok(())
        }
        Transform::Base64Decode => {
            write_algorithm(writer, prefix, "Transform", BASE64_TRANSFORM_URI)
        }
        Transform::C14n(algorithm) if algorithm.inclusive_prefixes().is_empty() => {
            write_algorithm(writer, prefix, "Transform", algorithm.uri())
        }
        Transform::C14n(algorithm) => {
            let name = qualified_name(prefix, "Transform");
            writer.start(&name, [("Algorithm", algorithm.uri())])?;

            if algorithm.mode() == C14nMode::Exclusive1_0 {
                let mut prefixes: Vec<&str> = algorithm
                    .inclusive_prefixes()
                    .iter()
                    .map(String::as_str)
                    .collect();
                prefixes.sort_unstable();
                let prefix_list = prefixes
                    .into_iter()
                    .map(|p| if p.is_empty() { "#default" } else { p })
                    .collect::<Vec<_>>()
                    .join(" ");
                writer.empty(
                    "ec:InclusiveNamespaces",
                    [
                        ("xmlns:ec", EXCLUSIVE_C14N_NS),
                        ("PrefixList", prefix_list.as_str()),
                    ],
                )?;
            }
            writer.end(&name)?;
            Ok(())
        }
    }
}

/// An `XPath` transform. An expression that binds the signature prefix to
/// another namespace keeps that binding: its `XPath` element is then written
/// unprefixed in a local default `XMLDSig` namespace, which no `XPath` 1.0
/// name test reads (`XPath` 1.0 §2.3).
fn write_xpath_transform<W: Write>(
    writer: &mut Writer<W>,
    prefix: Option<&str>,
    xpath: &XPathExpression,
) -> Result<(), std::io::Error> {
    let transform_name = qualified_name(prefix, "Transform");
    writer.start(&transform_name, [("Algorithm", XPATH_TRANSFORM_URI)])?;
    let rebound = prefix.is_some_and(|prefix| {
        xpath
            .namespaces()
            .iter()
            .any(|(bound, uri)| bound == prefix && uri != XMLDSIG_NS)
    });
    let element_prefix = if rebound { None } else { prefix };
    write_xpath_expression(writer, element_prefix, "XPath", None, xpath, rebound)?;
    writer.end(&transform_name)
}

fn write_xpath_expression<W: Write>(
    writer: &mut Writer<W>,
    prefix: Option<&str>,
    local_name: &str,
    filter: Option<&str>,
    xpath: &XPathExpression,
    rebound: bool,
) -> Result<(), std::io::Error> {
    let name = qualified_name(prefix, local_name);
    let namespace_attributes = xpath
        .namespaces()
        .iter()
        .filter(|(namespace_prefix, _)| namespace_prefix.as_str() != "xml")
        .map(|(namespace_prefix, uri)| (format!("xmlns:{namespace_prefix}"), uri))
        .collect::<Vec<_>>();
    let mut attributes = Vec::new();
    if prefix.is_none() && filter.is_some() {
        attributes.push(("xmlns", XPATH_FILTER2_TRANSFORM_URI));
    }
    if rebound {
        attributes.push(("xmlns", XMLDSIG_NS));
    }
    if let Some(filter) = filter {
        attributes.push(("Filter", filter));
    }
    for (attribute, uri) in &namespace_attributes {
        attributes.push((attribute.as_str(), uri.as_str()));
    }
    writer.start(&name, attributes)?;
    writer.text(xpath.expression())?;
    writer.end(&name)?;
    Ok(())
}

fn write_algorithm<W: Write>(
    writer: &mut Writer<W>,
    prefix: Option<&str>,
    local_name: &str,
    algorithm: &str,
) -> Result<(), std::io::Error> {
    let name = qualified_name(prefix, local_name);
    writer.empty(&name, [("Algorithm", algorithm)])?;
    Ok(())
}

fn write_start<W: Write>(
    writer: &mut Writer<W>,
    prefix: Option<&str>,
    local_name: &str,
) -> Result<(), std::io::Error> {
    writer.start(&qualified_name(prefix, local_name), [])?;
    Ok(())
}

fn write_end<W: Write>(
    writer: &mut Writer<W>,
    prefix: Option<&str>,
    local_name: &str,
) -> Result<(), std::io::Error> {
    writer.end(&qualified_name(prefix, local_name))?;
    Ok(())
}

fn write_empty<W: Write>(
    writer: &mut Writer<W>,
    prefix: Option<&str>,
    local_name: &str,
) -> Result<(), std::io::Error> {
    writer.empty(&qualified_name(prefix, local_name), [])?;
    Ok(())
}

fn qualified_name(prefix: Option<&str>, local_name: &str) -> String {
    prefix.map_or_else(
        || local_name.to_owned(),
        |prefix| format!("{prefix}:{local_name}"),
    )
}

fn is_namespace_prefix(value: &str) -> bool {
    // Namespaces in XML reserves these names regardless of the URI being bound.
    !matches!(value, "xml" | "xmlns") && is_xml_ncname(value)
}

#[cfg(test)]
mod tests;
