//! The external resources an operation needs before authentication, listed
//! under its own selection and policy so the caller can fetch them itself.
//! A verified signature's `Reference`s are never listed here: they are read
//! only after the signature value verified.
#![cfg(feature = "xmldsig")]
#![expect(
    clippy::expect_used,
    reason = "the documents, keys and resources these tests supply are valid; an unexpected outcome is the test's failure"
)]

use std::collections::BTreeMap;

use xml_sec::XmlDocument;
use xml_sec::policy::{PolicyViolation, VerificationPolicy};
use xml_sec::xmldsig::{
    DsigError, ExternalResource, ExternalResourceKind, HmacVerificationKey, UriTypeSet,
    VerifyContext,
};

const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const DS11: &str = "http://www.w3.org/2009/xmldsig11#";

/// A signature over an external payload whose `KeyInfo` names a raw
/// certificate and an external `KeyInfo` document, both outside it.
fn signature() -> String {
    format!(
        concat!(
            r#"<root><Signature xmlns="{ds}"><SignedInfo>"#,
            r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
            r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>"#,
            r#"<Reference URI="http://example.test/payload">"#,
            r#"<DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
            r#"<DigestValue>AAAA</DigestValue></Reference></SignedInfo>"#,
            r#"<SignatureValue>AAAA</SignatureValue><KeyInfo>"#,
            r#"<RetrievalMethod Type="http://www.w3.org/2000/09/xmldsig#rawX509Certificate" URI="certs/leaf.der"/>"#,
            r##"<RetrievalMethod URI="#local"/>"##,
            r#"<dsig11:KeyInfoReference xmlns:dsig11="{ds11}" URI="keys/outer.xml#outer"/>"#,
            r#"</KeyInfo></Signature></root>"#
        ),
        ds = DS,
        ds11 = DS11
    )
}

/// A policy admitting external references and key retrieval.
fn policy() -> VerificationPolicy {
    let mut policy = VerificationPolicy::default();
    policy.uris.references = UriTypeSet::ALL;
    policy.uris.retrieval_methods = UriTypeSet::ALL;
    policy.uris.key_info_references = UriTypeSet::ALL;
    policy
}

/// The identity of the first element named `name` of `document`.
fn identity(document: &XmlDocument, name: &str) -> xml_sec::NodeIdentity {
    document.with_view(|view| {
        let node = view
            .document()
            .descendants()
            .find(|node| node.is_element() && node.tag_name().name() == name)
            .expect("the element exists");
        view.identity_of(node).expect("a node of the document")
    })
}

fn listed(context: &VerifyContext<'_>, xml: &str) -> Result<Vec<ExternalResource>, DsigError> {
    let document = XmlDocument::parse(xml.to_owned()).expect("the document parses");
    context.key_resources(&document)
}

/// The external key retrievals are listed with their element and the key
/// verification looks their bytes up by; the external `Reference` is not,
/// nor is a same-document retrieval.
#[test]
fn key_retrievals_are_listed_and_references_are_not() {
    let xml = signature();
    let document = XmlDocument::parse(xml.clone()).expect("the document parses");
    let listed = VerifyContext::new()
        .policy(policy())
        .key_resources(&document)
        .expect("the listing completes");
    let kinds: Vec<_> = listed
        .iter()
        .map(|resource| (resource.kind, resource.key.as_str()))
        .collect();
    assert_eq!(
        kinds,
        [
            (ExternalResourceKind::RetrievalMethod, "certs/leaf.der"),
            (ExternalResourceKind::KeyInfoReference, "keys/outer.xml"),
        ]
    );
    assert!(
        listed
            .iter()
            .all(|resource| resource.kind != ExternalResourceKind::Reference)
    );
    assert_eq!(listed[0].element, identity(&document, "RetrievalMethod"));
    assert_eq!(listed[1].element, identity(&document, "KeyInfoReference"));
    assert!(listed.iter().all(|resource| !resource.through_retrieved));
    // The URI as written keeps the fragment the key leaves out.
    let written: Vec<_> = listed
        .iter()
        .map(|resource| resource.uri.as_deref())
        .collect();
    assert_eq!(
        written,
        [Some("certs/leaf.der"), Some("keys/outer.xml#outer")]
    );
}

/// A raw certificate named with an empty fragment is listed under the key
/// verification looks it up by, which leaves the fragment out (RFC 3986
/// section 3.5), so bytes supplied under the listed key are found.
#[test]
fn an_empty_fragment_is_left_out_of_a_listed_key() {
    let xml = signature().replace(r#"URI="certs/leaf.der""#, r#"URI="certs/leaf.der#""#);
    let listed =
        listed(&VerifyContext::new().policy(policy()), &xml).expect("the listing completes");
    assert_eq!(listed[0].kind, ExternalResourceKind::RetrievalMethod);
    assert_eq!(listed[0].key, "certs/leaf.der");
    assert_eq!(listed[0].uri.as_deref(), Some("certs/leaf.der#"));
}

/// The merlin vector naming its signing certificate by an external raw
/// `RetrievalMethod` lists that certificate, never its external `Reference`.
#[test]
fn the_merlin_raw_certificate_retrieval_is_listed() {
    let xml = std::fs::read_to_string(
        "tests/fixtures/xmldsig/merlin-xmldsig-twenty-three/signature-retrievalmethod-rawx509crt.xml",
    )
    .expect("the donor vector is readable");
    // The vector signs with DSA-SHA1, which the policy must admit: the
    // listing refuses what verification refuses before key work.
    let mut dsa_sha1 = policy();
    dsa_sha1
        .key_trust
        .allowed_legacy_signature_algorithms
        .insert(xml_sec::xmldsig::SignatureAlgorithm::DsaSha1);
    let listed =
        listed(&VerifyContext::new().policy(dsa_sha1), &xml).expect("the listing completes");
    let kinds: Vec<_> = listed
        .iter()
        .map(|resource| (resource.kind, resource.key.as_str()))
        .collect();
    assert_eq!(
        kinds,
        [(
            ExternalResourceKind::RetrievalMethod,
            "tests/merlin-xmldsig-twenty-three/certs/balor.der"
        )]
    );
}

/// A supplied external `KeyInfo` document is read as verification reads it,
/// so the resource it names in turn is listed, attributed to the element
/// that retrieved the document, and the supplied one is not listed again.
#[test]
fn a_supplied_key_info_document_lists_what_it_names() {
    let outer = format!(
        concat!(
            r#"<keys xmlns:dsig="{ds}" xmlns:dsig11="{ds11}"><dsig:KeyInfo Id="outer">"#,
            r#"<dsig11:KeyInfoReference URI="inner.xml"/></dsig:KeyInfo></keys>"#
        ),
        ds = DS,
        ds11 = DS11
    );
    let resources = BTreeMap::from([("keys/outer.xml".to_owned(), outer.into_bytes())]);
    let xml = signature();
    let document = XmlDocument::parse(xml.clone()).expect("the document parses");
    let listed = VerifyContext::new()
        .policy(policy())
        .external_resources(&resources)
        .key_resources(&document)
        .expect("the listing completes");
    let kinds: Vec<_> = listed
        .iter()
        .map(|resource| {
            (
                resource.kind,
                resource.key.as_str(),
                resource.through_retrieved,
            )
        })
        .collect();
    assert_eq!(
        kinds,
        [
            (
                ExternalResourceKind::RetrievalMethod,
                "certs/leaf.der",
                false
            ),
            (
                ExternalResourceKind::KeyInfoReference,
                "keys/inner.xml",
                true
            ),
        ]
    );
    assert_eq!(listed[1].element, identity(&document, "KeyInfoReference"));
    // The retrieved document writes its URI relative to itself.
    assert_eq!(listed[1].uri, None);
}

/// Two retrievals naming one external `KeyInfo` document need its bytes
/// once: the resource is listed on the first of them, whatever fragment each
/// selects in it.
#[test]
fn a_key_document_two_retrievals_name_is_listed_once() {
    let xml = signature().replace(
        "</KeyInfo>",
        &format!(
            r#"<dsig11:KeyInfoReference xmlns:dsig11="{DS11}" URI="keys/outer.xml#other"/></KeyInfo>"#
        ),
    );
    let document = XmlDocument::parse(xml).expect("the document parses");
    let listed = VerifyContext::new()
        .policy(policy())
        .key_resources(&document)
        .expect("the listing completes");
    let keys: Vec<_> = listed
        .iter()
        .map(|resource| resource.key.as_str())
        .collect();
    assert_eq!(keys, ["certs/leaf.der", "keys/outer.xml"]);
    assert_eq!(listed[1].element, identity(&document, "KeyInfoReference"));
    assert_eq!(listed[1].uri.as_deref(), Some("keys/outer.xml#outer"));
}

/// A key the caller supplies makes verification read no `KeyInfo`, so
/// nothing is needed from outside.
#[test]
fn a_caller_key_needs_no_key_resource() {
    let key = HmacVerificationKey::new(vec![0x61; 32]).expect("test key");
    let context = VerifyContext::new().policy(policy()).key(&key);
    let listed = listed(&context, &signature()).expect("the listing completes");
    assert!(listed.is_empty(), "{listed:?}");
}

/// The resources a decryption reads before any key work: its ciphertext,
/// the ciphertext of the recipients it consults and the key documents their
/// `KeyInfo` retrieves.
#[cfg(feature = "xmlenc")]
mod decryption {
    use std::collections::BTreeMap;

    use structured_base64::STANDARD;
    use xml_sec::XmlDocument;
    use xml_sec::policy::DecryptionPolicy;
    use xml_sec::xmldsig::{ExternalResource, ExternalResourceKind, UriTypeSet};
    use xml_sec::xmlenc::{
        DataEncryptionAlgorithm, DecryptContext, DecryptedContent, DecryptionKeyResolver,
        EncryptedDataBuilder, KekDecryptor, KeyWrapAlgorithm, SymmetricKeyDecryptor, XmlEncError,
    };

    const ENC: &str = "http://www.w3.org/2001/04/xmlenc#";
    const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
    const KEK: [u8; 16] = [0x24; 16];

    fn policy() -> DecryptionPolicy {
        let mut policy = DecryptionPolicy::default();
        policy.uris.references = UriTypeSet::ALL;
        policy.uris.retrieval_methods = UriTypeSet::ALL;
        policy
    }

    /// An `EncryptedData` under a key-wrapped recipient whose wrapped key and
    /// content ciphertext are both external, under an XML Base, with the
    /// bytes each URI names.
    fn referenced() -> (String, BTreeMap<String, Vec<u8>>) {
        let encrypted = EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes128Gcm)
            .recipient_aes_kw(KEK, KeyWrapAlgorithm::AesKw128)
            .encrypt_binary(b"external parts")
            .expect("encryption succeeds");
        let parsed = xml_sec::xmlenc::parse_encrypted_data(&encrypted.encrypted_data_xml)
            .expect("the encryption parses");
        let key_value = parsed.encrypted_keys[0]
            .cipher_data
            .inline_value()
            .expect("an inline wrapped key")
            .to_owned();
        let content_value = parsed
            .cipher_data
            .inline_value()
            .expect("inline content")
            .to_owned();
        let xml = encrypted
            .encrypted_data_xml
            .replacen(
                "<xenc:EncryptedData ",
                "<xenc:EncryptedData xml:base=\"https://example.test/enc/\" ",
                1,
            )
            .replace(
                &format!("<xenc:CipherValue>{key_value}</xenc:CipherValue>"),
                "<xenc:CipherReference URI=\"key.bin\"/>",
            )
            .replace(
                &format!("<xenc:CipherValue>{content_value}</xenc:CipherValue>"),
                "<xenc:CipherReference URI=\"content.bin\"/>",
            );
        let resources = BTreeMap::from([
            (
                "https://example.test/enc/key.bin".to_owned(),
                STANDARD.decode(key_value.as_bytes()).expect("base64"),
            ),
            (
                "https://example.test/enc/content.bin".to_owned(),
                STANDARD.decode(content_value.as_bytes()).expect("base64"),
            ),
        ]);
        (xml, resources)
    }

    fn root(document: &XmlDocument) -> xml_sec::NodeIdentity {
        document
            .with_view(|view| view.identity_of(view.document().root_element()))
            .expect("the root belongs to the document")
    }

    /// The identities of the `CipherReference` elements, in document order.
    fn cipher_references(document: &XmlDocument) -> Vec<xml_sec::NodeIdentity> {
        document.with_view(|view| {
            view.document()
                .descendants()
                .filter(|node| node.is_element() && node.tag_name().name() == "CipherReference")
                .map(|node| view.identity_of(node).expect("a node of the document"))
                .collect()
        })
    }

    fn needed(
        resolver: &dyn DecryptionKeyResolver,
        policy: DecryptionPolicy,
        resources: &BTreeMap<String, Vec<u8>>,
        xml: &str,
    ) -> Result<Vec<ExternalResource>, XmlEncError> {
        let document = XmlDocument::parse(xml.to_owned()).expect("the document parses");
        DecryptContext::new(resolver)
            .policy(policy)
            .external_resources(resources)
            .needed_resources(&document, root(&document))
    }

    /// With nothing supplied, the recipient's wrapped key and the content are
    /// both listed, in document order, keyed by their XML Base resolution and
    /// attributed to their `CipherReference`s.
    #[test]
    fn the_recipient_key_and_the_content_are_listed() {
        let (xml, _) = referenced();
        let document = XmlDocument::parse(xml.clone()).expect("the document parses");
        let listed = DecryptContext::new(&KekDecryptor::new(KEK))
            .policy(policy())
            .needed_resources(&document, root(&document))
            .expect("the listing completes");
        let kinds: Vec<_> = listed
            .iter()
            .map(|resource| (resource.kind, resource.key.as_str()))
            .collect();
        assert_eq!(
            kinds,
            [
                (
                    ExternalResourceKind::CipherReference,
                    "https://example.test/enc/key.bin"
                ),
                (
                    ExternalResourceKind::CipherReference,
                    "https://example.test/enc/content.bin"
                ),
            ]
        );
        let elements: Vec<_> = listed.iter().map(|resource| resource.element).collect();
        assert_eq!(elements, cipher_references(&document));
        assert!(listed.iter().all(|resource| !resource.through_retrieved));
        let written: Vec<_> = listed
            .iter()
            .map(|resource| resource.uri.as_deref())
            .collect();
        assert_eq!(written, [Some("key.bin"), Some("content.bin")]);
    }

    /// Two `CipherReference`s naming one resource need its bytes once: it is
    /// listed on the first of them.
    #[test]
    fn a_resource_two_cipher_references_name_is_listed_once() {
        let (xml, _) = referenced();
        let xml = xml.replace("URI=\"content.bin\"", "URI=\"key.bin\"");
        let document = XmlDocument::parse(xml).expect("the document parses");
        let listed = DecryptContext::new(&KekDecryptor::new(KEK))
            .policy(policy())
            .needed_resources(&document, root(&document))
            .expect("the listing completes");
        let keys: Vec<_> = listed
            .iter()
            .map(|resource| resource.key.as_str())
            .collect();
        assert_eq!(keys, ["https://example.test/enc/key.bin"]);
        assert_eq!(listed[0].element, cipher_references(&document)[0]);
    }

    /// A supplied resource is not listed again; once every one is supplied
    /// the listing is empty and the same context decrypts.
    #[test]
    fn supplied_resources_are_not_listed() {
        let (xml, resources) = referenced();
        let content = resources["https://example.test/enc/content.bin"].clone();
        let partial =
            BTreeMap::from([("https://example.test/enc/content.bin".to_owned(), content)]);
        let resolver = KekDecryptor::new(KEK);
        let listed = needed(&resolver, policy(), &partial, &xml).expect("the listing completes");
        let keys: Vec<_> = listed
            .iter()
            .map(|resource| resource.key.as_str())
            .collect();
        assert_eq!(keys, ["https://example.test/enc/key.bin"]);

        let listed = needed(&resolver, policy(), &resources, &xml).expect("the listing completes");
        assert!(listed.is_empty(), "{listed:?}");
        let decrypted = DecryptContext::new(&resolver)
            .policy(policy())
            .external_resources(&resources)
            .decrypt(&xml)
            .expect("every resource is supplied");
        assert_eq!(
            decrypted.output,
            DecryptedContent::Bytes(b"external parts".to_vec())
        );
    }

    /// A `CipherReference` naming its ciphertext with an empty fragment is
    /// listed under the key decryption looks it up by, which leaves the
    /// fragment out (RFC 3986 section 3.5): bytes supplied under the listed
    /// keys decrypt.
    #[test]
    fn an_empty_fragment_is_left_out_of_a_listed_cipher_reference() {
        let (xml, resources) = referenced();
        let xml = xml.replace(r#"URI="content.bin""#, r#"URI="content.bin#""#);
        let resolver = KekDecryptor::new(KEK);
        let listed =
            needed(&resolver, policy(), &BTreeMap::new(), &xml).expect("the listing completes");
        let keys: Vec<_> = listed
            .iter()
            .map(|resource| resource.key.as_str())
            .collect();
        assert_eq!(
            keys,
            [
                "https://example.test/enc/key.bin",
                "https://example.test/enc/content.bin"
            ]
        );
        let listed = needed(&resolver, policy(), &resources, &xml).expect("the listing completes");
        assert!(listed.is_empty(), "{listed:?}");
        let decrypted = DecryptContext::new(&resolver)
            .policy(policy())
            .external_resources(&resources)
            .decrypt(&xml)
            .expect("the listed keys are supplied");
        assert_eq!(
            decrypted.output,
            DecryptedContent::Bytes(b"external parts".to_vec())
        );
    }

    /// A resolver supplying the content key itself consults no recipient, so
    /// only the content is needed.
    #[test]
    fn a_direct_key_needs_no_recipient_resource() {
        let (xml, _) = referenced();
        let resolver = SymmetricKeyDecryptor::new([0x31; 16]);
        let listed =
            needed(&resolver, policy(), &BTreeMap::new(), &xml).expect("the listing completes");
        let keys: Vec<_> = listed
            .iter()
            .map(|resource| resource.key.as_str())
            .collect();
        assert_eq!(keys, ["https://example.test/enc/content.bin"]);
    }

    /// A recipient retrieved from an external document is listed as that
    /// document; once it is supplied, the ciphertext it names is listed,
    /// attributed to the `RetrievalMethod` that retrieved it.
    #[test]
    fn a_retrieved_recipient_document_is_listed_then_what_it_names() {
        let encrypted = EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes128Gcm)
            .direct_key([0x31; 16])
            .encrypt_binary(b"retrieved recipient")
            .expect("encryption succeeds");
        let xml = encrypted.encrypted_data_xml.replacen(
            "<xenc:CipherData>",
            &format!(
                "<ds:KeyInfo xmlns:ds='{DS}'><ds:RetrievalMethod URI='urn:recipient' \
                 Type='{ENC}EncryptedKey'/></ds:KeyInfo><xenc:CipherData>"
            ),
            1,
        );
        let document = XmlDocument::parse(xml.clone()).expect("the document parses");
        let retrieval = document.with_view(|view| {
            let node = view
                .document()
                .descendants()
                .find(|node| node.is_element() && node.tag_name().name() == "RetrievalMethod")
                .expect("the retrieval exists");
            view.identity_of(node).expect("a node of the document")
        });
        let resolver = KekDecryptor::new(KEK);
        let needed = |resources: &BTreeMap<String, Vec<u8>>| {
            DecryptContext::new(&resolver)
                .policy(policy())
                .external_resources(resources)
                .needed_resources(&document, root(&document))
                .expect("the listing completes")
        };

        let listed = needed(&BTreeMap::new());
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(listed[0].kind, ExternalResourceKind::RetrievalMethod);
        assert_eq!(listed[0].key, "urn:recipient");
        assert_eq!(listed[0].element, retrieval);
        assert!(!listed[0].through_retrieved);
        assert_eq!(listed[0].uri.as_deref(), Some("urn:recipient"));

        let resources = BTreeMap::from([(
            "urn:recipient".to_owned(),
            format!(
                "<xenc:EncryptedKey xmlns:xenc='{ENC}'><xenc:EncryptionMethod \
                 Algorithm='{ENC}kw-aes128'/><xenc:CipherData><xenc:CipherReference \
                 URI='urn:wrapped'/></xenc:CipherData></xenc:EncryptedKey>"
            )
            .into_bytes(),
        )]);
        let listed = needed(&resources);
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(listed[0].kind, ExternalResourceKind::CipherReference);
        assert_eq!(listed[0].key, "urn:wrapped");
        assert_eq!(listed[0].element, retrieval);
        assert!(listed[0].through_retrieved);
        assert_eq!(listed[0].uri, None);
    }

    /// A retrieved recipient's `CipherReference` is checked, not read, by the
    /// listing, which discards its ciphertext: a stylesheet in its
    /// transforms that includes a module, which no source serves here, fails
    /// nothing.
    #[cfg(feature = "xslt")]
    #[test]
    fn a_retrieved_recipients_ciphertext_transforms_are_not_run_by_the_listing() {
        let encrypted = EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes128Gcm)
            .direct_key([0x31; 16])
            .encrypt_binary(b"retrieved recipient")
            .expect("encryption succeeds");
        let xml = encrypted.encrypted_data_xml.replacen(
            "<xenc:CipherData>",
            &format!(
                "<ds:KeyInfo xmlns:ds='{DS}'><ds:RetrievalMethod URI='urn:recipient' \
                 Type='{ENC}EncryptedKey'/></ds:KeyInfo><xenc:CipherData>"
            ),
            1,
        );
        let document = XmlDocument::parse(xml).expect("the document parses");
        let resources = BTreeMap::from([
            (
                "urn:recipient".to_owned(),
                format!(
                    "<xenc:EncryptedKey xmlns:xenc='{ENC}' xmlns:ds='{DS}'>\
                     <xenc:EncryptionMethod Algorithm='{ENC}kw-aes128'/><xenc:CipherData>\
                     <xenc:CipherReference URI='urn:wrapped'><xenc:Transforms>\
                     <ds:Transform Algorithm='http://www.w3.org/TR/1999/REC-xslt-19991116'>\
                     <xsl:stylesheet xmlns:xsl='http://www.w3.org/1999/XSL/Transform' \
                     version='1.0'><xsl:include href='module.xsl'/></xsl:stylesheet>\
                     </ds:Transform></xenc:Transforms></xenc:CipherReference>\
                     </xenc:CipherData></xenc:EncryptedKey>"
                )
                .into_bytes(),
            ),
            ("urn:wrapped".to_owned(), b"<wrapped/>".to_vec()),
        ]);
        let listed = DecryptContext::new(&KekDecryptor::new(KEK))
            .policy(policy())
            .external_resources(&resources)
            .needed_resources(&document, root(&document))
            .expect("the listing completes");
        assert!(listed.is_empty(), "{listed:?}");
    }

    /// The listing checks a recipient's `CipherReference` as decryption does
    /// before it runs the transforms: a same-document target that does not
    /// exist and supplied ciphertext past the per-resource limit fail the
    /// listing, as they fail decryption, instead of listing nothing.
    #[test]
    fn the_listing_refuses_what_decryption_refuses_before_the_transforms() {
        let encrypted = EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes128Gcm)
            .direct_key([0x31; 16])
            .encrypt_binary(b"retrieved recipient")
            .expect("encryption succeeds");
        let xml = encrypted.encrypted_data_xml.replacen(
            "<xenc:CipherData>",
            &format!(
                "<ds:KeyInfo xmlns:ds='{DS}'><ds:RetrievalMethod URI='urn:recipient' \
                 Type='{ENC}EncryptedKey'/></ds:KeyInfo><xenc:CipherData>"
            ),
            1,
        );
        let document = XmlDocument::parse(xml).expect("the document parses");
        let recipient = |uri: &str| {
            format!(
                "<xenc:EncryptedKey xmlns:xenc='{ENC}'><xenc:EncryptionMethod \
                 Algorithm='{ENC}kw-aes128'/><xenc:CipherData><xenc:CipherReference \
                 URI='{uri}'/></xenc:CipherData></xenc:EncryptedKey>"
            )
            .into_bytes()
        };
        let resolver = KekDecryptor::new(KEK);

        let missing = BTreeMap::from([("urn:recipient".to_owned(), recipient("#missing"))]);
        DecryptContext::new(&resolver)
            .policy(policy())
            .external_resources(&missing)
            .needed_resources(&document, root(&document))
            .expect_err("the same-document target does not exist");

        // The recipient fits the per-resource limit exactly; the ciphertext
        // is one octet past it.
        let wrapping = recipient("urn:wrapped");
        let limit = wrapping.len();
        let long = BTreeMap::from([
            ("urn:recipient".to_owned(), wrapping),
            ("urn:wrapped".to_owned(), vec![b'x'; limit + 1]),
        ]);
        let mut limited = policy();
        limited.resources.max_external_resource_bytes = limit;
        limited.resources.max_external_resource_total_bytes = 1 << 20;
        let error = DecryptContext::new(&resolver)
            .policy(limited)
            .external_resources(&long)
            .needed_resources(&document, root(&document))
            .expect_err("the ciphertext is past the per-resource limit");
        assert!(format!("{error:?}").contains("ResourceLimit"), "{error:?}");
    }

    /// The merlin vector whose `CipherReference` selects ciphertext of its
    /// own document through transforms needs nothing from outside: the
    /// listing checks that reference as decryption does and lists none.
    #[cfg(feature = "legacy-algorithms")]
    #[test]
    fn the_merlin_same_document_cipher_reference_needs_nothing() {
        let xml = std::fs::read_to_string(
            "tests/fixtures/xmlenc/merlin-xmlenc-five/encrypt-element-aes192-cbc-ref.xml",
        )
        .expect("the donor vector is readable");
        let mut policy = DecryptionPolicy {
            data_algorithms: Some([DataEncryptionAlgorithm::Aes192Cbc].into()),
            ..Default::default()
        };
        policy.xml.allow_internal_dtd = true;
        let document =
            XmlDocument::parse_with_policy(xml, &policy).expect("the donor vector parses");
        let encrypted = document.with_view(|view| {
            let node = view
                .document()
                .descendants()
                .find(|node| node.is_element() && node.tag_name().name() == "EncryptedData")
                .expect("the EncryptedData exists");
            view.identity_of(node).expect("a node of the document")
        });
        let listed = DecryptContext::new(&SymmetricKeyDecryptor::new([0x31; 24]))
            .policy(policy)
            .needed_resources(&document, encrypted)
            .expect("the listing completes");
        assert!(listed.is_empty(), "{listed:?}");
    }

    /// The external `KeyInfoReference` of an ML-KEM recipient's `KeyInfo` is
    /// listed on the `KeyInfoReference` element itself, with its URI as
    /// written.
    #[cfg(feature = "experimental-pq")]
    #[test]
    fn an_encapsulated_recipients_key_info_reference_names_its_element() {
        let xml = std::fs::read_to_string(
            "tests/fixtures/xmlenc/aleksey-xmlenc-01/enc-aes128gcm-kt-ml-kem-512.xml",
        )
        .expect("the donor vector is readable")
        .replace(
            "<ds:KeyName>TestKeyName-ml-kem-512</ds:KeyName>",
            "<dsig11:KeyInfoReference xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\" \
             URI=\"recipient.xml\"/>",
        );
        let mut policy = policy();
        policy.uris.key_info_references = UriTypeSet::ALL;
        policy
            .key_establishment
            .encapsulation_algorithms
            .insert(xml_sec::provider::KeyEncapsulationAlgorithm::MlKem512);
        let document = XmlDocument::parse(xml).expect("the vector parses");
        let (data, reference) = document.with_view(|view| {
            let find = |name: &str| {
                let node = view
                    .document()
                    .descendants()
                    .find(|node| node.is_element() && node.tag_name().name() == name)
                    .expect("the element exists");
                view.identity_of(node).expect("a node of the document")
            };
            (find("EncryptedData"), find("KeyInfoReference"))
        });
        let listed = DecryptContext::new(&KekDecryptor::new(KEK))
            .policy(policy)
            .needed_resources(&document, data)
            .expect("the listing completes");
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(listed[0].kind, ExternalResourceKind::KeyInfoReference);
        assert_eq!(listed[0].element, reference);
        assert_eq!(listed[0].uri.as_deref(), Some("recipient.xml"));
        assert_eq!(listed[0].key, "recipient.xml");
    }

    /// The URI of an ML-KEM recipient's external `KeyInfoReference` resolves
    /// against its XML Base once: a relative base is not applied twice.
    #[cfg(feature = "experimental-pq")]
    #[test]
    fn an_encapsulated_recipients_key_info_reference_resolves_its_base_once() {
        let xml = std::fs::read_to_string(
            "tests/fixtures/xmlenc/aleksey-xmlenc-01/enc-aes128gcm-kt-ml-kem-512.xml",
        )
        .expect("the donor vector is readable")
        .replace(
            "<ds:KeyName>TestKeyName-ml-kem-512</ds:KeyName>",
            "<dsig11:KeyInfoReference xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\" \
             xml:base=\"keys/\" URI=\"recipient.xml\"/>",
        );
        let mut policy = policy();
        policy.uris.key_info_references = UriTypeSet::ALL;
        policy
            .key_establishment
            .encapsulation_algorithms
            .insert(xml_sec::provider::KeyEncapsulationAlgorithm::MlKem512);
        let document = XmlDocument::parse(xml).expect("the vector parses");
        let data = document.with_view(|view| {
            let node = view
                .document()
                .descendants()
                .find(|node| node.is_element() && node.tag_name().name() == "EncryptedData")
                .expect("the element exists");
            view.identity_of(node).expect("a node of the document")
        });
        let listed = DecryptContext::new(&KekDecryptor::new(KEK))
            .policy(policy)
            .needed_resources(&document, data)
            .expect("the listing completes");
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(listed[0].uri.as_deref(), Some("recipient.xml"));
        assert_eq!(listed[0].key, "keys/recipient.xml");
    }

    /// An external `KeyInfoReference` in a recipient's `KeyInfo` is listed;
    /// once its document is supplied, the decryption reads the recipient it
    /// holds.
    #[test]
    fn a_recipients_external_key_info_reference_is_listed_then_read() {
        let encrypted = EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes128Gcm)
            .recipient_aes_kw(KEK, KeyWrapAlgorithm::AesKw128)
            .encrypt_binary(b"referenced recipient")
            .expect("encryption succeeds");
        let xml = encrypted.encrypted_data_xml;
        let start = xml.find("<xenc:EncryptedKey").expect("an EncryptedKey");
        let end = xml.find("</xenc:EncryptedKey>").expect("its end") + "</xenc:EncryptedKey>".len();
        let recipient = xml[start..end].to_owned();
        let xml = format!(
            "{}<dsig11:KeyInfoReference xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\" \
             URI=\"keys.xml#ki\"/>{}",
            &xml[..start],
            &xml[end..]
        );
        let keys = format!(
            "<ds:KeyInfo xmlns:ds=\"{DS}\" xmlns:xenc=\"{ENC}\" Id=\"ki\">{recipient}</ds:KeyInfo>"
        );
        let mut policy = policy();
        policy.uris.key_info_references = UriTypeSet::ALL;
        let resolver = KekDecryptor::new(KEK);

        let listed = needed(&resolver, policy.clone(), &BTreeMap::new(), &xml)
            .expect("the listing completes");
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(listed[0].kind, ExternalResourceKind::KeyInfoReference);
        assert_eq!(listed[0].key, "keys.xml");
        assert_eq!(listed[0].uri.as_deref(), Some("keys.xml#ki"));

        let resources = BTreeMap::from([("keys.xml".to_owned(), keys.into_bytes())]);
        let listed =
            needed(&resolver, policy.clone(), &resources, &xml).expect("the listing completes");
        assert!(listed.is_empty(), "{listed:?}");
        let decrypted = DecryptContext::new(&resolver)
            .policy(policy)
            .external_resources(&resources)
            .decrypt(&xml)
            .expect("the referenced recipient decrypts");
        assert_eq!(
            decrypted.output,
            DecryptedContent::Bytes(b"referenced recipient".to_vec())
        );
    }

    /// A recipient's relative `KeyInfoReference` under a remote `xml:base`
    /// names a remote resource: a policy admitting only local key references
    /// refuses it on its resolved location, in the listing and in decryption,
    /// even though the caller supplies its bytes.
    #[test]
    fn a_key_reference_under_a_remote_base_is_held_to_its_resolved_location() {
        let encrypted = EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes128Gcm)
            .recipient_aes_kw(KEK, KeyWrapAlgorithm::AesKw128)
            .encrypt_binary(b"referenced recipient")
            .expect("encryption succeeds");
        let xml = encrypted.encrypted_data_xml;
        let start = xml.find("<xenc:EncryptedKey").expect("an EncryptedKey");
        let end = xml.find("</xenc:EncryptedKey>").expect("its end") + "</xenc:EncryptedKey>".len();
        let recipient = xml[start..end].to_owned();
        let xml = format!(
            "{}<dsig11:KeyInfoReference xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\" \
             xml:base=\"https://example.test/\" URI=\"keys.xml\"/>{}",
            &xml[..start],
            &xml[end..]
        );
        let keys =
            format!("<ds:KeyInfo xmlns:ds=\"{DS}\" xmlns:xenc=\"{ENC}\">{recipient}</ds:KeyInfo>");
        let resources = BTreeMap::from([(
            "https://example.test/keys.xml".to_owned(),
            keys.into_bytes(),
        )]);
        let resolver = KekDecryptor::new(KEK);
        let decrypt = |classes: UriTypeSet| {
            let mut policy = policy();
            policy.uris.key_info_references = classes;
            DecryptContext::new(&resolver)
                .policy(policy)
                .external_resources(&resources)
                .decrypt(&xml)
        };
        let local_only = UriTypeSet::SAME_DOCUMENT.with_external_locations(true, false);
        let refused = decrypt(local_only);
        assert!(
            format!("{refused:?}").contains("resolved key reference URI location is not permitted"),
            "{refused:?}"
        );
        let mut policy = policy();
        policy.uris.key_info_references = local_only;
        let listed = needed(&resolver, policy, &BTreeMap::new(), &xml);
        assert!(
            format!("{listed:?}").contains("resolved key reference URI location is not permitted"),
            "{listed:?}"
        );
        let remote_only = UriTypeSet::SAME_DOCUMENT.with_external_locations(false, true);
        assert_eq!(
            decrypt(remote_only).expect("a remote key reference").output,
            DecryptedContent::Bytes(b"referenced recipient".to_vec())
        );
    }

    /// An external `CipherReference` selecting part of its resource is
    /// refused as decrypting refuses it, rather than listed under a key no
    /// supplied bytes could satisfy.
    #[test]
    fn an_external_fragment_is_refused_not_listed() {
        let (xml, _) = referenced();
        let xml = xml.replace("URI=\"content.bin\"", "URI=\"content.xml#part\"");
        let error = needed(
            &SymmetricKeyDecryptor::new([0x31; 16]),
            policy(),
            &BTreeMap::new(),
            &xml,
        )
        .expect_err("a fragment of an external resource is refused");
        assert!(matches!(error, XmlEncError::Transform(_)), "{error:?}");
    }

    /// A `CipherReference` class the policy refuses fails the listing as it
    /// fails the decryption.
    #[test]
    fn a_refused_cipher_reference_class_fails_as_decryption_does() {
        let (xml, resources) = referenced();
        let resolver = KekDecryptor::new(KEK);
        let error = needed(&resolver, DecryptionPolicy::default(), &resources, &xml)
            .expect_err("the policy refuses external ciphertext");
        assert!(matches!(error, XmlEncError::Policy(_)), "{error:?}");
        let refused = DecryptContext::new(&resolver)
            .policy(DecryptionPolicy::default())
            .external_resources(&resources)
            .decrypt(&xml)
            .expect_err("decryption refuses it too");
        assert_eq!(error.to_string(), refused.to_string());
    }
}

/// The data a signing digests from outside its document: the template's
/// external `Reference`s.
#[cfg(feature = "xmldsig-sign")]
mod signing {
    use std::collections::BTreeMap;

    use xml_sec::XmlDocument;
    use xml_sec::policy::{ManifestProcessing, SigningPolicy};
    use xml_sec::xmldsig::{
        ExternalResourceKind, HmacSigningKey, SignContext, SigningError, UriTypeSet,
    };

    const DS: &str = "http://www.w3.org/2000/09/xmldsig#";

    /// A template signing a same-document object, a payload under an XML
    /// Base, and a `Manifest` naming one more external file.
    fn template() -> String {
        format!(
            concat!(
                r#"<root xml:base="https://example.test/docs/"><Signature xmlns="{ds}"><SignedInfo>"#,
                r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
                r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/>"#,
                r##"<Reference URI="#object"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue/></Reference>"##,
                r#"<Reference URI="payload.bin"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue/></Reference>"#,
                r#"</SignedInfo><SignatureValue/><Object Id="object">"#,
                r#"<Manifest><Reference URI="annex.bin"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue/></Reference></Manifest>"#,
                r#"</Object></Signature></root>"#
            ),
            ds = DS
        )
    }

    fn policy() -> SigningPolicy {
        let mut policy = SigningPolicy::default();
        policy.uris.references = UriTypeSet::ALL;
        policy.manifest_processing = ManifestProcessing::Process;
        policy
    }

    fn key() -> HmacSigningKey {
        HmacSigningKey::new(vec![0x61; 32]).expect("test key")
    }

    /// The external `Reference`s of `SignedInfo` and of the processed
    /// `Manifest` are listed, keyed by their XML Base resolution and
    /// attributed to their `Reference`; the same-document one is not.
    #[test]
    fn the_external_references_of_the_template_are_listed() {
        let document = XmlDocument::parse(template()).expect("the template parses");
        // Listing reads the template alone: the signer may not have a key yet.
        let listed = SignContext::without_key()
            .policy(policy())
            .needed_resources(&document)
            .expect("the listing completes");
        let kinds: Vec<_> = listed
            .iter()
            .map(|resource| (resource.kind, resource.key.as_str()))
            .collect();
        assert_eq!(
            kinds,
            [
                (
                    ExternalResourceKind::Reference,
                    "https://example.test/docs/payload.bin"
                ),
                (
                    ExternalResourceKind::Reference,
                    "https://example.test/docs/annex.bin"
                ),
            ]
        );
        let references: Vec<_> = document.with_view(|view| {
            view.document()
                .descendants()
                .filter(|node| node.is_element() && node.tag_name().name() == "Reference")
                .map(|node| view.identity_of(node).expect("a node of the document"))
                .collect()
        });
        let elements: Vec<_> = listed.iter().map(|resource| resource.element).collect();
        assert_eq!(elements, references[1..]);
        assert!(listed.iter().all(|resource| !resource.through_retrieved));
        let written: Vec<_> = listed
            .iter()
            .map(|resource| resource.uri.as_deref())
            .collect();
        assert_eq!(written, [Some("payload.bin"), Some("annex.bin")]);
    }

    /// References naming one resource, in `SignedInfo` or in a processed
    /// `Manifest`, need its bytes once: it is listed on the first of them in
    /// document order. Every one of them is still digested.
    #[test]
    fn a_resource_several_references_name_is_listed_once() {
        let xml = template().replace(r#"URI="annex.bin""#, r#"URI="./payload.bin""#);
        let repeated = r#"<Reference URI="payload.bin"><DigestMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#sha384"/><DigestValue/></Reference></SignedInfo>"#;
        let xml = xml.replace("</SignedInfo>", repeated);
        let document = XmlDocument::parse(xml.clone()).expect("the template parses");
        let listed = SignContext::without_key()
            .policy(policy())
            .needed_resources(&document)
            .expect("the listing completes");
        let named: Vec<_> = listed
            .iter()
            .map(|resource| (resource.key.as_str(), resource.uri.as_deref()))
            .collect();
        assert_eq!(
            named,
            [("https://example.test/docs/payload.bin", Some("payload.bin"))]
        );
        let first = document.with_view(|view| {
            let node = view
                .document()
                .descendants()
                .find(|node| node.attribute("URI") == Some("payload.bin"))
                .expect("the reference exists");
            view.identity_of(node).expect("a node of the document")
        });
        assert_eq!(listed[0].element, first);

        let resources = BTreeMap::from([(listed[0].key.clone(), b"payload".to_vec())]);
        let signed = SignContext::new(&key())
            .policy(policy())
            .external_resources(&resources)
            .sign_template(&xml)
            .expect("the one resource is supplied")
            .output;
        assert!(!signed.contains("<DigestValue/>"), "{signed}");
    }

    /// A supplied resource is not listed; once both are supplied nothing is,
    /// and the same context signs.
    #[test]
    fn supplied_references_are_not_listed() {
        let partial = BTreeMap::from([(
            "https://example.test/docs/payload.bin".to_owned(),
            b"payload".to_vec(),
        )]);
        let document = XmlDocument::parse(template()).expect("the template parses");
        let key = key();
        let listed = SignContext::new(&key)
            .policy(policy())
            .external_resources(&partial)
            .needed_resources(&document)
            .expect("the listing completes");
        let keys: Vec<_> = listed
            .iter()
            .map(|resource| resource.key.as_str())
            .collect();
        assert_eq!(keys, ["https://example.test/docs/annex.bin"]);

        let mut all = partial.clone();
        all.insert(
            "https://example.test/docs/annex.bin".to_owned(),
            b"annex".to_vec(),
        );
        let context = SignContext::new(&key)
            .policy(policy())
            .external_resources(&all);
        let listed = context
            .needed_resources(&document)
            .expect("the listing completes");
        assert!(listed.is_empty(), "{listed:?}");
        context
            .sign_template(&template())
            .expect("every resource is supplied");
    }

    /// A `Manifest` the policy does not process is not digested, so what it
    /// names is not needed.
    #[test]
    fn an_unprocessed_manifest_needs_nothing() {
        let mut ignoring = policy();
        ignoring.manifest_processing = ManifestProcessing::Ignore;
        let document = XmlDocument::parse(template()).expect("the template parses");
        let key = key();
        let listed = SignContext::new(&key)
            .policy(ignoring)
            .needed_resources(&document)
            .expect("the listing completes");
        let keys: Vec<_> = listed
            .iter()
            .map(|resource| resource.key.as_str())
            .collect();
        assert_eq!(keys, ["https://example.test/docs/payload.bin"]);
    }

    /// A keyless context that writes `KeyInfo` refuses to sign rather than
    /// panic: the writer has no key to describe.
    #[test]
    fn a_keyless_context_with_a_key_info_writer_fails_to_sign() {
        let writer = xml_sec::xmldsig::KeyValueInfoWriter;
        let template = format!(
            concat!(
                r#"<Signature xmlns="{ds}"><SignedInfo>"#,
                r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
                r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/>"#,
                r#"<Reference URI=""><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
                r#"<DigestValue/></Reference></SignedInfo><SignatureValue/><KeyInfo/></Signature>"#
            ),
            ds = DS
        );
        let result = SignContext::without_key()
            .key_info_writer(&writer)
            .sign_template(&template);
        assert!(result.is_err(), "a keyless context signs nothing");
    }

    /// A reference whose chain leaves a node set needs the generated
    /// canonicalization; with no transform left for it under the policy,
    /// the listing refuses the template as signing does.
    #[test]
    fn a_refused_generated_canonicalization_fails_as_signing_does() {
        let template = format!(
            concat!(
                r#"<Signature xmlns="{ds}"><SignedInfo>"#,
                r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
                r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/>"#,
                r#"<Reference URI="payload.xml"><Transforms>"#,
                r#"<Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"><XPath>true()</XPath></Transform>"#,
                r#"</Transforms><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
                r#"<DigestValue/></Reference></SignedInfo><SignatureValue/></Signature>"#
            ),
            ds = DS
        );
        let mut policy = policy();
        policy.resources.max_transforms_per_reference = 1;
        policy.transforms.generated_canonicalization =
            xml_sec::policy::GeneratedCanonicalization::ExplicitExclusiveC14n;
        let document = XmlDocument::parse(template.clone()).expect("the template parses");
        let error = SignContext::without_key()
            .policy(policy.clone())
            .needed_resources(&document)
            .expect_err("the generated canonicalization has no room");
        let key = key();
        let resources = BTreeMap::from([("payload.xml".to_owned(), b"<p/>".to_vec())]);
        let refused = SignContext::new(&key)
            .policy(policy)
            .external_resources(&resources)
            .sign_template(&template)
            .expect_err("signing refuses it too");
        assert_eq!(error.to_string(), refused.to_string());
    }

    /// A reference whose chain leaves a node set is checked with the
    /// Exclusive C14N signing appends to it, not the implicit inclusive
    /// conversion: a policy denying inclusive C14N lists what it signs.
    #[test]
    fn a_listing_checks_the_generated_canonicalization_signing_appends() {
        let template = format!(
            concat!(
                r#"<Signature xmlns="{ds}"><SignedInfo>"#,
                r#"<CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>"#,
                r#"<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#hmac-sha256"/>"#,
                r#"<Reference URI="payload.xml"><Transforms>"#,
                r#"<Transform Algorithm="http://www.w3.org/TR/1999/REC-xpath-19991116"><XPath>true()</XPath></Transform>"#,
                r#"</Transforms><DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>"#,
                r#"<DigestValue/></Reference></SignedInfo><SignatureValue/></Signature>"#
            ),
            ds = DS
        );
        let mut policy = policy();
        policy
            .transforms
            .denied_algorithms
            .insert("http://www.w3.org/TR/2001/REC-xml-c14n-20010315".to_owned());
        let document = XmlDocument::parse(template.clone()).expect("the template parses");
        let listed = SignContext::without_key()
            .policy(policy.clone())
            .needed_resources(&document)
            .expect("the listing completes");
        let keys: Vec<_> = listed
            .iter()
            .map(|resource| resource.key.as_str())
            .collect();
        assert_eq!(keys, ["payload.xml"]);
        let key = key();
        let resources = BTreeMap::from([("payload.xml".to_owned(), b"<p/>".to_vec())]);
        SignContext::new(&key)
            .policy(policy)
            .external_resources(&resources)
            .sign_template(&template)
            .expect("signing takes the same chain");
    }

    /// A reference class the policy refuses fails the listing as it fails
    /// the signing.
    #[test]
    fn a_refused_reference_class_fails_as_signing_does() {
        let mut refusing = policy();
        refusing.uris.references = UriTypeSet::SAME_DOCUMENT;
        let document = XmlDocument::parse(template()).expect("the template parses");
        let key = key();
        let error = SignContext::new(&key)
            .policy(refusing.clone())
            .needed_resources(&document)
            .expect_err("the policy refuses external references");
        let resources = BTreeMap::new();
        let refused = SignContext::new(&key)
            .policy(refusing)
            .external_resources(&resources)
            .sign_template(&template())
            .expect_err("signing refuses it too");
        assert!(matches!(error, SigningError::Policy(_)), "{error:?}");
        assert_eq!(error.to_string(), refused.to_string());
    }
}

/// An ML-KEM mechanism in an external `KeyInfo` document is read before the
/// signature value is checked, so a missing document is listed on the
/// `KeyInfoReference` that names it.
#[cfg(feature = "experimental-pq")]
#[test]
fn a_missing_mechanism_document_is_listed() {
    use xml_sec::provider::KeyEncapsulationAlgorithm;
    let vector = std::fs::read_to_string(
        "tests/fixtures/xmldsig/aleksey-xmldsig-01/enveloping-sha256-hmac-sha256-kt-ml-kem-512.xml",
    )
    .expect("the donor vector is readable");
    let start = vector.find("<enc:EncryptedKey").expect("an EncryptedKey");
    let end = vector.find("</enc:EncryptedKey>").expect("its end") + "</enc:EncryptedKey>".len();
    let xml = format!(
        "{}<dsig11:KeyInfoReference xmlns:dsig11=\"{DS11}\" URI=\"mechanism.xml\"/>{}",
        &vector[..start],
        &vector[end..]
    );
    let mut policy = policy();
    policy
        .key_establishment
        .encapsulation_algorithms
        .insert(KeyEncapsulationAlgorithm::MlKem512);
    // KEM/HMAC authenticates no sender, so only a cryptographic-only
    // verification takes it.
    policy.key_trust.mode = xml_sec::policy::VerificationTrustMode::CryptographicOnly;
    let pem = std::fs::read("tests/fixtures/xmldsig/keys/ml-kem/ml-kem-512-key.pem")
        .expect("the recipient key is readable");
    let pkcs8 = xml_sec::key_manager::pem_block_der(&pem, "PRIVATE KEY", &policy.resources)
        .expect("a PKCS#8 block");
    let key = xml_sec::provider::default_provider()
        .import_decapsulation_key(KeyEncapsulationAlgorithm::MlKem512, &pkcs8)
        .expect("the recipient key imports");
    let document = XmlDocument::parse(xml).expect("the document parses");
    let listed = VerifyContext::new()
        .policy(policy)
        .decapsulation_key(key.as_ref())
        .key_resources(&document)
        .expect("the listing completes");
    let kinds: Vec<_> = listed
        .iter()
        .map(|resource| {
            (
                resource.kind,
                resource.key.as_str(),
                resource.uri.as_deref(),
            )
        })
        .collect();
    assert_eq!(
        kinds,
        [(
            ExternalResourceKind::KeyInfoReference,
            "mechanism.xml",
            Some("mechanism.xml")
        )]
    );
    assert_eq!(listed[0].element, identity(&document, "KeyInfoReference"));
}

/// A retrieval class the policy refuses fails the listing as it fails the
/// verification: nothing is offered for fetching that the operation refuses.
#[test]
fn a_refused_retrieval_class_fails_as_verification_does() {
    let mut refusing = policy();
    refusing.uris.retrieval_methods = UriTypeSet::SAME_DOCUMENT;
    let context = VerifyContext::new().policy(refusing);
    let error = listed(&context, &signature()).expect_err("the policy refuses the retrieval");
    assert!(
        matches!(
            error,
            DsigError::Policy(PolicyViolation::Uri {
                reason: "retrieval method URI class is not permitted",
                ..
            })
        ),
        "{error:?}"
    );
}

#[cfg(feature = "xmldsig-sign")]
#[test]
fn a_signing_continuation_preflights_only_the_supplied_bytes_left_unread() {
    // An earlier part of the operation read the three supplied octets and
    // left two of a five-octet total: the signing that continues it, which
    // reads nothing more, holds only the unread resources to that remainder,
    // with or without XSLT in the build.
    use xml_sec::c14n::{C14nAlgorithm, C14nMode};
    use xml_sec::policy::SigningPolicy;
    use xml_sec::xmldsig::{
        DigestAlgorithm, HmacSigningKey, ReferenceBuilder, SignContext, SignatureAlgorithm,
        SignatureBuilder, SigningError, SuppliedReservation, Transform,
    };
    let supplied = BTreeMap::from([("urn:read".to_owned(), b"abc".to_vec())]);
    let builder = SignatureBuilder::new(
        C14nAlgorithm::new(C14nMode::Exclusive1_0, false),
        SignatureAlgorithm::HmacSha256,
    )
    .add_reference(
        ReferenceBuilder::new(DigestAlgorithm::Sha256)
            .uri("")
            .transform(Transform::Enveloped),
    );
    let signing_key = HmacSigningKey::new(vec![7; 32]).expect("an HMAC key");
    let mut signing = SigningPolicy::default();
    signing.resources.max_external_resource_total_bytes = 2;
    let read = SuppliedReservation::reserving(&supplied);
    read.release("urn:read");
    SignContext::new(&signing_key)
        .policy(signing.clone())
        .external_resources(&supplied)
        .supplied_read_in(&read)
        .sign_with_builder("<root/>", &builder)
        .expect("the read resource was charged by the earlier part");
    // A resource the earlier part did not read still counts toward it.
    let unread = SuppliedReservation::reserving(&supplied);
    let error = SignContext::new(&signing_key)
        .policy(signing)
        .external_resources(&supplied)
        .supplied_read_in(&unread)
        .sign_with_builder("<root/>", &builder)
        .expect_err("the unread resource is past the remainder");
    assert!(
        matches!(
            error,
            SigningError::Policy(PolicyViolation::ResourceLimit { .. })
        ),
        "{error:?}"
    );
}
