//! Non-configurable implementation safety ceilings.
//!
//! These caps bound allocations even when a future compiled deployment policy
//! permits larger inputs. Deployment policy may only select stricter values.

#[cfg(feature = "xmldsig")]
pub(crate) mod xpath;

/// Maximum XML nodes allocated while parsing one verification or transform document.
///
/// Published trusted lists have one node per 46 to 55 bytes, so a document of
/// that density reaches [`XML_DOCUMENT_BYTE_CEILING`] first, at about 360,000
/// nodes. This bounds compact markup instead: `<n/>` takes four bytes and some
/// 220 bytes of memory.
pub(crate) const XML_DOCUMENT_NODE_CEILING: u32 = 1_000_000;
/// Maximum general-entity substitutions performed while parsing one document.
pub(crate) const XML_ENTITY_EXPANSION_CEILING: u32 = 10_000;
/// Maximum lexical source positions retained for backend-neutral ranges.
pub(crate) const XML_SOURCE_POSITION_CEILING: usize = 2 * XML_DOCUMENT_NODE_CEILING as usize;
/// Maximum replacement bytes traversed while expanding one XML document.
pub(crate) const XML_ENTITY_EXPANSION_WORK_BYTE_CEILING: usize = 16 * XML_DOCUMENT_BYTE_CEILING;
/// Maximum element nesting accepted by every XML parser backend.
pub(crate) const XML_DOCUMENT_DEPTH_CEILING: usize = 256;
/// Maximum user-declared namespace bindings simultaneously in scope.
///
/// Namespace resolution scans active bindings, so this bounds both retained
/// namespace state and adversarial prefix-resolution work across all backends.
pub(crate) const XML_NAMESPACE_BINDING_CEILING: usize = 1_024;

/// Maximum inherited `xml:base` attributes considered for one URI resolution.
pub(crate) const XML_BASE_COMPONENT_CEILING: usize = 64;

/// Maximum cumulative bytes inspected or allocated while resolving XML Base.
pub(crate) const XML_BASE_RESOLUTION_BYTE_CEILING: usize = 1024 * 1024;

/// Maximum canonicalized `SignedInfo` plus retained diagnostics for one signature.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const CANONICALIZED_SIGNATURE_DATA_BYTE_CEILING: usize = 32 * 1024 * 1024;

#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const EXTERNAL_RESOURCE_BYTE_CEILING: usize = 8 * 1024 * 1024;
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const EXTERNAL_RESOURCE_TOTAL_BYTE_CEILING: usize = 32 * 1024 * 1024;
/// Streamed detached payload bytes per Reference. Streaming retains no input,
/// so this bounds hashing work only: 1 TiB, or the address width below 64 bits.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const DETACHED_PAYLOAD_BYTE_CEILING: usize = match 1_usize.checked_shl(40) {
    Some(bytes) => bytes,
    None => usize::MAX - 1,
};
/// Streamed detached payload bytes across one verified session: 4 TiB, or the
/// address width below 64 bits.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const DETACHED_PAYLOAD_TOTAL_BYTE_CEILING: usize = match 1_usize.checked_shl(42) {
    Some(bytes) => bytes,
    None => usize::MAX - 1,
};
/// Bytes of one document processed in one pass. The pass does not hold the
/// document, so this bounds work, as for a streamed detached payload.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const STREAMED_DOCUMENT_BYTE_CEILING: usize = DETACHED_PAYLOAD_BYTE_CEILING;
/// Bytes one streaming operation reads, canonicalizes and digests in total.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const STREAMING_WORK_BYTE_CEILING: usize = DETACHED_PAYLOAD_TOTAL_BYTE_CEILING;
/// Bytes of one tag, comment or processing instruction held by the window.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const STREAMED_MARKUP_BYTE_CEILING: usize = XML_DOCUMENT_BYTE_CEILING;
/// Bytes of one security element a streaming operation holds whole.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const STREAMED_ELEMENT_BYTE_CEILING: usize = XML_DOCUMENT_BYTE_CEILING;
/// Bytes of the document start held until its signature is authenticated.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const STREAMED_PREFIX_BYTE_CEILING: usize = 256 * 1024 * 1024;
/// Bytes one decryption keeps in the storage of its caller: 2 TiB, or the
/// address width below 64 bits. The ciphertext octets, the plaintext and what
/// follows them take less than twice the longest document.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const DECRYPTION_STORAGE_BYTE_CEILING: usize = match 1_usize.checked_shl(41) {
    Some(bytes) => bytes,
    None => usize::MAX - 1,
};
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const ENCRYPTION_CIPHER_VALUE_BASE64_BYTE_CEILING: usize = XML_DOCUMENT_BYTE_CEILING;
/// Plaintext bytes of an operation that holds them whole. One that does not is
/// bounded as the document it reads.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const ENCRYPTION_PLAINTEXT_BYTE_CEILING: usize =
    (ENCRYPTION_CIPHER_VALUE_BASE64_BYTE_CEILING / 4 * 3) - 32;
pub(crate) const XML_DOCUMENT_BYTE_CEILING: usize = 16 * 1024 * 1024;
/// Maximum cumulative bytes handed to an XML parser by one operation.
///
/// Sixteen full-size passes cover the ordinary staged sign/encrypt/decrypt
/// pipelines while bounding adversarial dependency or key-candidate retries.
/// Differential parsing checks each implementation against the same per-backend
/// allowance, so compiling or selecting a diagnostic backend cannot change the
/// caller-visible work envelope.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const XML_PARSE_WORK_PASS_CEILING: usize = 16;
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const XML_PARSE_WORK_BYTE_CEILING: usize =
    XML_PARSE_WORK_PASS_CEILING * XML_DOCUMENT_BYTE_CEILING;
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const ENCRYPTION_RECIPIENT_CEILING: usize = 64;
/// Maximum entries of one `XMLEnc` `ReferenceList`.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const ENCRYPTION_REFERENCE_CEILING: usize = 64;
/// Maximum symmetric keys attempted by one prepared decryption operation.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const KEY_CANDIDATE_CEILING: usize = 64;
/// Maximum cumulative shared-mechanism work across a session's certificate candidates.
#[cfg(feature = "xmldsig")]
pub(crate) const X509_WORK_CEILING: usize = 256 * 1024 * 1024;
/// Maximum live allocation capacity retained by shared certificate decoding.
/// The CRLs of large public CAs that published documents embed list tens of
/// thousands of certificates, each entry decoded to several times its DER.
#[cfg(feature = "xmldsig")]
pub(crate) const X509_WORKSPACE_BYTE_CEILING: usize = 256 * 1024 * 1024;
/// Absolute ASN.1 nesting bound; operational budgets may only tighten it.
#[cfg(feature = "xmldsig")]
pub(crate) const ASN1_DEPTH_CEILING: u32 = 64;
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const KEY_IMPORT_KDF_WORK_CEILING: u64 = 10_000_000;
/// Maximum workspace reserved by one imported password key derivation.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const KEY_IMPORT_KDF_MEMORY_CEILING: usize = 32 * 1024 * 1024;
/// Bounds hash compression work induced by XML key-establishment parameters.
#[cfg(feature = "xmldsig")]
pub(crate) const KEY_ESTABLISHMENT_HASH_BLOCK_CEILING: usize = 10_000_000;
/// Bounds cumulative derived-key output reservations.
#[cfg(feature = "xmldsig")]
pub(crate) const KEY_ESTABLISHMENT_BYTE_CEILING: usize = 32 * 1024 * 1024;
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const DH_MODULUS_BIT_CEILING: usize = 16_384;
#[cfg(feature = "xmldsig")]
pub(crate) const KEY_ESTABLISHMENT_MODULAR_WORK_CEILING: usize = 1_000_000_000;
/// Absolute ceiling on operation-wide experimental KEM attempts.
#[cfg(feature = "xmldsig")]
pub(crate) const KEY_ENCAPSULATION_OPERATION_CEILING: usize = 4_096;
/// Maximum byte length of one imported DSA integer before big-integer work.
#[cfg(feature = "xmldsig")]
pub(crate) const DSA_KEY_COMPONENT_BYTE_CEILING: usize = 512;
/// Maximum nested `KeyInfoReference` dereference depth.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const KEY_INFO_REFERENCE_DEPTH_CEILING: usize = 8;
/// Maximum child elements of one `KeyInfo` read: lax extensions are parsed
/// before key selection, so their count stays bounded.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const KEY_INFO_CHILD_CEILING: usize = 64;
/// Maximum child elements of one `X509Data` read, for the same reason.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const X509_DATA_CHILD_CEILING: usize = 64;
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const ENCRYPTION_METADATA_BYTE_CEILING: usize = 4 * 1024;

/// Largest RSA modulus accepted by built-in operation paths.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const RSA_MODULUS_BIT_CEILING: usize = 8192;
/// Largest RSA public exponent a key is admitted with, whichever provider
/// verifies: it bounds the modular exponentiation of one verification.
#[cfg(feature = "xmldsig")]
pub(crate) const RSA_PUBLIC_EXPONENT_CEILING: u64 = (1 << 33) - 1;
/// Largest DSA prime modulus accepted by built-in verification paths.
#[cfg(feature = "xmldsig")]
pub(crate) const DSA_MODULUS_BIT_CEILING: usize = 3072;
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const SIGNATURE_REFERENCE_CEILING: usize = 64;
/// Bounds retained per-signature reports and graph execution in one request.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const VERIFICATION_SIGNATURE_CEILING: usize = 64;
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const REFERENCE_TRANSFORM_CEILING: usize = 64;
#[cfg(feature = "xmldsig")]
pub(crate) const X509_CHAIN_DEPTH_CEILING: usize = 9;
#[cfg(feature = "xmldsig")]
pub(crate) const X509_CANDIDATE_PATH_CEILING: usize = 64;

/// Absolute transform and `XPath` work ceilings. Operation policy may only tighten these.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const BASE64_TRANSFORM_INPUT_BYTE_CEILING: usize = 16 * 1024 * 1024;
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const BASE64_TRANSFORM_OUTPUT_BYTE_CEILING: usize = 8 * 1024 * 1024;
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const XPATH_EXPRESSION_COUNT_CEILING: usize = 4_096;
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const XPATH_EXPRESSION_BYTE_CEILING: usize = 16 * 1024;
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const XPATH_EXPRESSION_COMPLEXITY_CEILING: usize = 256;
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const XPATH_CONTEXT_EVALUATION_CEILING: usize = 4_096;
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const XPATH_EVALUATION_WORK_CEILING: usize = 6_000_000;
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const XPATH_MIRROR_STRING_BYTE_CEILING: usize = 8 * 1024 * 1024;
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const XPATH_STRING_WORK_BYTE_CEILING: usize = 512 * 1024 * 1024;
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const XPATH_NAMESPACE_BINDING_CEILING: usize = XML_NAMESPACE_BINDING_CEILING;
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const XPATH_NAMESPACE_BYTE_CEILING: usize = 64 * 1024;
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const XPATH_FILTER_COUNT_CEILING: usize = 64;
/// Entries visited by the filtering transforms of one operation: eight full sets.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const NODE_SET_FILTER_WORK_CEILING: usize = 8 * NODE_SET_ENTRY_CEILING;
/// Tree, attribute and namespace nodes of one node set. Every element counts
/// each namespace in scope, so a set has several entries per tree node: a
/// national trusted list with seven prefixes on its root has three.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const NODE_SET_ENTRY_CEILING: usize = 4 * XML_DOCUMENT_NODE_CEILING as usize;
/// Name bytes one node set covers, 32 for each entry it may have. They are
/// counted, not copied, so this bounds work.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const NODE_SET_OWNED_STRING_BYTE_CEILING: usize = 32 * NODE_SET_ENTRY_CEILING;
/// Name bytes the node sets of one operation cover: eight full sets.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const NODE_SET_CUMULATIVE_OWNED_STRING_BYTE_CEILING: usize =
    8 * NODE_SET_OWNED_STRING_BYTE_CEILING;
/// Absolute aggregate OPC selector/projection allocation bound.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const OPC_WORKSPACE_BYTE_CEILING: usize = 64 * 1024 * 1024;
/// Absolute retained OPC selector allocation bound across one signature parse.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const OPC_PARAMETER_BYTE_CEILING: usize = 1024 * 1024;
/// Absolute `SourceId` selectors of one relationship transform: selection
/// compares each with every `Relationship` of the part.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const RELATIONSHIP_SOURCE_ID_CEILING: usize = 16_384;
/// Absolute octets of an integer written as digits: the conversion costs the
/// square of the length, and 2,048 octets hold the largest RSA modulus in use.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const BIG_INTEGER_BYTE_CEILING: usize = 2_048;
/// Absolute bytes of a digit string read as an integer: the radix 2 writing
/// of a value of [`BIG_INTEGER_BYTE_CEILING`] octets.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const BIG_INTEGER_TEXT_BYTE_CEILING: usize = BIG_INTEGER_BYTE_CEILING * 8;
/// Absolute XSLT work of each kind across one operation.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const XSLT_WORK_CEILING: usize = 16_000_000;
/// Absolute memory owned at once by one XSLT compilation or execution.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const XSLT_WORKSPACE_BYTE_CEILING: usize = 64 * 1024 * 1024;
/// Absolute serialized XSLT output across one operation; a result may be reparsed as XML.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const XSLT_OUTPUT_BYTE_CEILING: usize = XML_DOCUMENT_BYTE_CEILING;
/// The engine keeps native frames for nested compilation and execution up to this depth.
#[cfg(any(feature = "xmldsig", feature = "xmlenc"))]
pub(crate) const XSLT_RECURSION_DEPTH_CEILING: usize = 256;
