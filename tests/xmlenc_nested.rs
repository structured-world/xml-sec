#![cfg(feature = "xmlenc")]

use structured_base64::STANDARD;
use xml_sec::policy::DecryptionPolicy;
use xml_sec::provider::{CryptoProvider, RUST_CRYPTO_PROVIDER};
use xml_sec::xmlenc::{
    DataEncryptionAlgorithm, DecryptContext, DecryptedContent, EncryptedDataBuilder, KekDecryptor,
    KeyWrapAlgorithm, PrivateKeyRecipient,
};
use xml_sec::xmlenc::{XmlEncError, parse_encrypted_data};

const X: &str = "http://www.w3.org/2001/04/xmlenc#";
const D: &str = "http://www.w3.org/2000/09/xmldsig#";

#[test]
fn retrieval_method_rejects_non_whitespace_text_before_resolution() {
    // XMLDSig 1.1 section 4.5.3 RetrievalMethodType is element-only, unlike
    // KeyInfoType. Ignoring text would accept a malformed indirect source.
    let detached = key("").replace("<x:EncryptedKey>", "<x:EncryptedKey Id='transport'>");
    let wire = format!(
        "<root xmlns:x='{X}' xmlns:d='{D}'>{}{detached}</root>",
        data("<d:RetrievalMethod URI='#transport'>unexpected</d:RetrievalMethod>")
    );
    let document = xml_sec::XmlDomDocument::parse(&wire).unwrap();
    let node = document
        .descendants()
        .find(|node| node.has_tag_name((X, "EncryptedData")))
        .unwrap();
    assert!(matches!(
        xml_sec::xmlenc::parse_encrypted_data_node_with_policy(node, &DecryptionPolicy::default()),
        Err(XmlEncError::InvalidStructure(_))
    ));
}

#[test]
fn containing_identifiers_are_bounded_before_key_retrieval() {
    // Identifiers are retained only after all children, but their limit must
    // reject the containing element before an indirect source is evaluated.
    for (tag, attribute) in [("EncryptedData", "Id"), ("EncryptedKey", "Recipient")] {
        let inner =
            "<d:KeyInfo><d:RetrievalMethod URI='https://example.test/missing'/></d:KeyInfo>";
        let wire = if tag == "EncryptedData" {
            data("<d:RetrievalMethod URI='https://example.test/missing'/>")
        } else {
            data(&key(inner))
        };
        let wire = wire.replacen(
            &format!("<x:{tag}"),
            &format!("<x:{tag} {attribute}='{}'", "a".repeat(101)),
            1,
        );
        let mut policy = xml_sec::policy::DecryptionPolicy::default();
        policy.resources.max_encryption_metadata_bytes = 100;
        let result = DecryptContext::new(&xml_sec::xmlenc::SymmetricKeyDecryptor::new([0; 16]))
            .policy(policy)
            .decrypt(&wire);
        assert!(
            matches!(
                result,
                Err(XmlEncError::Policy(
                    xml_sec::policy::PolicyViolation::ResourceLimit {
                        resource: "encryption metadata bytes",
                        maximum: 100,
                        actual: 101
                    }
                ))
            ),
            "{result:?}"
        );
    }
}

#[test]
fn repeated_key_retrieval_charges_retained_cipher_values_during_parsing() {
    // Reusing one source node still retains one ciphertext buffer per candidate.
    // The parser must enforce the cumulative allowance before those copies.
    let detached = key("")
        .replace("<x:EncryptedKey>", "<x:EncryptedKey Id='transport'>")
        .replace(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            &structured_base64::STANDARD
                .encode(&[0; 768])
                .expect("test encoding"),
        );
    let wire = format!(
        "<root xmlns:x='{X}' xmlns:d='{D}'>{}{detached}</root>",
        data(&"<d:RetrievalMethod URI='#transport'/>".repeat(6))
    );
    let document = xml_sec::XmlDomDocument::parse(&wire).unwrap();
    let node = document
        .descendants()
        .find(|node| node.has_tag_name((X, "EncryptedData")))
        .unwrap();
    let mut policy = xml_sec::policy::DecryptionPolicy::default();
    policy.resources.max_xml_document_bytes = wire.len();
    let result = xml_sec::xmlenc::parse_encrypted_data_node_with_policy(node, &policy);
    assert!(
        matches!(result, Err(XmlEncError::Policy(
        xml_sec::policy::PolicyViolation::ResourceLimit { resource: "aggregate encryption CipherValue bytes", maximum, actual }
    )) if maximum == wire.len() && actual > maximum),
        "{result:?}"
    );
}

fn key(inner: &str) -> String {
    format!(
        "<x:EncryptedKey><x:EncryptionMethod Algorithm='{X}kw-aes128'/>{inner}<x:CipherData><x:CipherValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA</x:CipherValue></x:CipherData></x:EncryptedKey>"
    )
}

fn data(keys: &str) -> String {
    format!(
        "<x:EncryptedData xmlns:x='{X}' xmlns:d='{D}'><x:EncryptionMethod Algorithm='http://www.w3.org/2009/xmlenc11#aes128-gcm'/><d:KeyInfo>{keys}</d:KeyInfo><x:CipherData><x:CipherValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==</x:CipherValue></x:CipherData></x:EncryptedData>"
    )
}

#[test]
fn nested_key_sources_are_preserved_instead_of_silently_discarded() {
    // An inner EncryptedKey produces the outer wrapping key, not another CEK.
    let wire = data(&key(&format!("<d:KeyInfo>{}</d:KeyInfo>", key(""))));
    let parsed = parse_encrypted_data(&wire).unwrap();
    assert_eq!(parsed.encrypted_keys[0].sources.encrypted_keys.len(), 1);
}

#[test]
fn private_key_recipients_follow_nesting_and_references() {
    // A caller loads only the private keys these recipients name, so one left
    // out, inside a wrapped key or behind a reference, loses its key, and one
    // decryption never tries must not have its key read.
    let transport = |attributes: &str, name: &str, carried: &str| {
        key(&format!(
            "<d:KeyInfo><d:KeyName>{name}</d:KeyName></d:KeyInfo>"
        ))
        .replace("<x:EncryptedKey>", &format!("<x:EncryptedKey{attributes}>"))
        .replace("kw-aes128", "rsa-oaep-mgf1p")
        .replace("</x:EncryptedKey>", &format!("{carried}</x:EncryptedKey>"))
    };
    let wire = format!(
        "<root xmlns:x='{X}' xmlns:d='{D}'>{}{}{}</root>",
        data(&format!(
            "<d:KeyName>content</d:KeyName>{}{}{}{}<d:RetrievalMethod URI='#detached'/>",
            key(&format!(
                "<d:KeyInfo>{}</d:KeyInfo>",
                transport("", "below an unsupported method", "")
            ))
            .replacen(&format!("{X}kw-aes128"), "urn:unsupported:wrap", 1),
            key(&format!(
                "<d:KeyInfo>{}</d:KeyInfo>",
                transport("", "nested", "")
            )),
            transport("", "direct", ""),
            transport(
                "",
                "ruled out",
                "<x:CarriedKeyName>other</x:CarriedKeyName>"
            ),
        )),
        transport(" Id='detached'", "referenced", ""),
        transport(" Id='unrelated'", "unrelated", ""),
    );
    let document = xml_sec::XmlDomDocument::parse(&wire).unwrap();
    let node = document
        .descendants()
        .find(|node| node.has_tag_name((X, "EncryptedData")))
        .unwrap();
    let parsed =
        xml_sec::xmlenc::parse_encrypted_data_node_with_policy(node, &DecryptionPolicy::default())
            .unwrap();
    let names = parsed
        .private_key_recipients()
        .into_iter()
        .map(|recipient| match recipient {
            PrivateKeyRecipient::Transport(key) => key.key_name.as_deref(),
            other => panic!("not an RSA recipient: {other:?}"),
        })
        .collect::<Vec<_>>();
    assert_eq!(names, [Some("nested"), Some("direct"), Some("referenced")]);
}

#[test]
fn nested_key_depth_is_bounded_before_recursive_parsing() {
    // XML depth can be generous while key indirection still has its own hard
    // stack-safety ceiling. Recursive parsing must not reset that allowance.
    let mut nested = key("");
    for _ in 0..9 {
        nested = key(&format!("<d:KeyInfo>{nested}</d:KeyInfo>"));
    }
    assert!(matches!(
        parse_encrypted_data(&data(&nested)),
        Err(XmlEncError::Policy(_))
    ));
}

#[test]
fn retrieval_method_keeps_detached_wrapped_key() {
    // A same-document RetrievalMethod is a required XMLEnc key source; it
    // must not silently turn into direct content-key resolution.
    let detached = key("").replace("<x:EncryptedKey>", "<x:EncryptedKey Id='transport'>");
    let wire = format!(
        "<root xmlns:x='{X}' xmlns:d='{D}'>{}{detached}</root>",
        data(
            "<d:RetrievalMethod URI='#transport' Type='http://www.w3.org/2001/04/xmlenc#EncryptedKey'/>"
        )
    );
    let document = xml_sec::XmlDomDocument::parse(&wire).unwrap();
    let node = document
        .descendants()
        .find(|node| node.has_tag_name((X, "EncryptedData")))
        .unwrap();
    let parsed =
        xml_sec::xmlenc::parse_encrypted_data_node_with_policy(node, &DecryptionPolicy::default())
            .unwrap();
    assert_eq!(parsed.encrypted_keys.len(), 1);
    assert_eq!(parsed.encrypted_keys[0].id.as_deref(), Some("transport"));
}

#[test]
fn retrieval_method_resolves_derived_keys_and_checks_declared_type() {
    // XMLEnc 1.1 section 3.5.3 defines retrieval of DerivedKey as well as
    // EncryptedKey. The Type is a contract, not permission to reinterpret it.
    let derived = "<i:DerivedKey xmlns:i='http://www.w3.org/2009/xmlenc11#' Id='derived'><i:MasterKeyName>master</i:MasterKeyName></i:DerivedKey>";
    let wire = format!(
        "<root xmlns:x='{X}' xmlns:d='{D}'>{}{derived}</root>",
        data(&format!(
            "<d:RetrievalMethod URI='#derived' Type='{X}DerivedKey'/>"
        ))
    );
    let document = xml_sec::XmlDomDocument::parse(&wire).unwrap();
    let node = document
        .descendants()
        .find(|node| node.has_tag_name((X, "EncryptedData")))
        .unwrap();
    let parsed =
        xml_sec::xmlenc::parse_encrypted_data_node_with_policy(node, &DecryptionPolicy::default())
            .expect("retrieved DerivedKey");
    assert_eq!(parsed.derived_keys.len(), 1);
    assert_eq!(
        parsed.derived_keys[0].master_key_name.as_deref(),
        Some("master")
    );
    let invalid = wire.replace(
        &format!("Type='{X}DerivedKey'"),
        &format!("Type='{X}EncryptedKey'"),
    );
    let document = xml_sec::XmlDomDocument::parse(&invalid).unwrap();
    let node = document
        .descendants()
        .find(|node| node.has_tag_name((X, "EncryptedData")))
        .unwrap();
    assert!(matches!(
        xml_sec::xmlenc::parse_encrypted_data_node_with_policy(node, &DecryptionPolicy::default()),
        Err(XmlEncError::InvalidStructure(_))
    ));
}

#[test]
fn derived_retrieval_accepts_both_specification_identifiers() {
    // Sections 3.5.2 and 3.5.3 print different identifiers. Both must select
    // DerivedKey, including after an external resource has been processed.
    let derived = "<i:DerivedKey xmlns:i='http://www.w3.org/2009/xmlenc11#' Id='derived'><i:MasterKeyName>master</i:MasterKeyName></i:DerivedKey>";
    for kind in [
        "http://www.w3.org/2009/xmlenc11#DerivedKey",
        "http://www.w3.org/2001/04/xmlenc#DerivedKey",
    ] {
        let wire = format!(
            "<root xmlns:x='{X}' xmlns:d='{D}'>{}{derived}</root>",
            data(&format!(
                "<d:RetrievalMethod URI='#derived' Type='{kind}'/>"
            ))
        );
        let document = xml_sec::XmlDomDocument::parse(&wire).unwrap();
        let node = document
            .descendants()
            .find(|node| node.has_tag_name((X, "EncryptedData")))
            .unwrap();
        let parsed = xml_sec::xmlenc::parse_encrypted_data_node_with_policy(
            node,
            &DecryptionPolicy::default(),
        )
        .expect("specified DerivedKey identifier");
        assert_eq!(parsed.derived_keys.len(), 1);
        // Transformed/external retrieval must enforce the same type contract.
        let method_xml = derivation_method_xml();
        let method =
            xml_sec::xmlenc::parse_key_derivation_method(&method_xml, &DecryptionPolicy::default())
                .unwrap();
        let secret = b"request secret";
        let resolver = xml_sec::xmlenc::DerivedKeyDecryptor::content(
            &method,
            xml_sec::xmlenc::DerivedKeyInput::Secret(secret),
            DataEncryptionAlgorithm::Aes128Gcm,
        )
        .master_key_name("master");
        let content = RUST_CRYPTO_PROVIDER
            .derive_key(&method.parameters(16).unwrap(), secret)
            .unwrap();
        let encrypted = EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes128Gcm)
            .direct_key(content.clone())
            .encrypt_binary(b"external derived")
            .unwrap();
        let ciphertext = parse_encrypted_data(&encrypted.encrypted_data_xml).unwrap();
        let resources = std::collections::BTreeMap::from([(
            "https://example.test/derived.b64".into(),
            STANDARD
                .encode(derived.as_bytes())
                .expect("test encoding")
                .into_bytes(),
        )]);
        let mut policy = xml_sec::policy::DecryptionPolicy::default();
        policy.uris.retrieval_methods = xml_sec::xmldsig::UriTypeSet::ALL;
        let wire = data(&format!("<d:RetrievalMethod URI='https://example.test/derived.b64' Type='{kind}'><d:Transforms><d:Transform Algorithm='{D}base64'/></d:Transforms></d:RetrievalMethod>")).replace("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==", ciphertext.cipher_data.inline_value().unwrap());
        assert_eq!(
            DecryptContext::new(&resolver)
                .policy(policy.clone())
                .external_resources(&resources)
                .decrypt(&wire)
                .unwrap()
                .output,
            DecryptedContent::Bytes(b"external derived".to_vec())
        );
        let wrong = wire.replace(kind, &format!("{X}EncryptedKey"));
        assert!(matches!(
            DecryptContext::new(&resolver)
                .policy(policy)
                .external_resources(&resources)
                .decrypt(&wrong),
            Err(XmlEncError::InvalidStructure(_))
        ));
    }
}

fn derivation_method_xml() -> String {
    format!(
        "<i:KeyDerivationMethod xmlns:i='http://www.w3.org/2009/xmlenc11#' Algorithm='http://www.w3.org/2009/xmlenc11#ConcatKDF'><i:ConcatKDFParams><d:DigestMethod xmlns:d='{D}' Algorithm='{X}sha256'/></i:ConcatKDFParams></i:KeyDerivationMethod>"
    )
}

/// A document holding encrypted `<secret>derived</secret>` and a detached
/// `DerivedKey` that applies to it by name or by reference, either directly
/// (content key) or through a wrapping `EncryptedKey` (`nested`); returns the
/// document and the association markup.
fn detached_derivation_document(
    nested: bool,
    named: bool,
    method_xml: &str,
    derived: &[u8],
) -> (String, String) {
    let i = "http://www.w3.org/2009/xmlenc11#";
    let content = if nested {
        vec![3; 16]
    } else {
        derived.to_vec()
    };
    let generated = EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes128Gcm)
        .direct_key(content.clone())
        .encrypt_xml("<secret>derived</secret>")
        .unwrap();
    let cipher = parse_encrypted_data(&generated.encrypted_data_xml).unwrap();
    let reference_kind = if nested {
        "KeyReference"
    } else {
        "DataReference"
    };
    let association = if named {
        "<i:DerivedKeyName>content</i:DerivedKeyName>".to_owned()
    } else {
        format!("<x:ReferenceList><x:{reference_kind} URI='#payload'/></x:ReferenceList>")
    };
    let selected = if named {
        "<d:KeyName>content</d:KeyName>"
    } else {
        ""
    };
    let keys = if nested {
        let wrapped = RUST_CRYPTO_PROVIDER
            .wrap_key(KeyWrapAlgorithm::AesKw128, derived, &content)
            .unwrap();
        key(&format!("<d:KeyInfo>{selected}</d:KeyInfo>"))
            .replace("<x:EncryptedKey>", "<x:EncryptedKey ID='payload'>")
            .replace(
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                &structured_base64::STANDARD
                    .encode(&wrapped)
                    .expect("test encoding"),
            )
    } else {
        selected.to_owned()
    };
    let payload = data(&keys)
        .replace(
            "<x:EncryptedData ",
            &format!(
                "<x:EncryptedData Type='{X}Element' {}",
                if nested { "" } else { "ID='payload' " }
            ),
        )
        .replace(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
            cipher.cipher_data.inline_value().unwrap(),
        );
    let descriptor = format!(
        "<i:DerivedKey>{method_xml}{association}<i:MasterKeyName>master</i:MasterKeyName></i:DerivedKey>"
    );
    let wire = format!(
        "<root xmlns:x='{X}' xmlns:d='{D}' xmlns:i='{i}'>{payload}<i:DerivedKey><i:Unknown/></i:DerivedKey>{descriptor}</root>"
    );
    (wire, association)
}

#[test]
fn detached_derivation_executes_for_content_and_nested_wrapping() {
    // Discovery must reach actual KDF/unwrap/decrypt work for both consumer
    // classes; unrelated malformed descriptors cannot poison the chosen source.
    let method_xml = derivation_method_xml();
    let method =
        xml_sec::xmlenc::parse_key_derivation_method(&method_xml, &DecryptionPolicy::default())
            .unwrap();
    let secret = b"request secret";
    let derived = RUST_CRYPTO_PROVIDER
        .derive_key(&method.parameters(16).unwrap(), secret)
        .unwrap();
    for nested in [false, true] {
        for named in [false, true] {
            let (wire, association) =
                detached_derivation_document(nested, named, &method_xml, &derived);
            let registrations = [xml_sec::IdAttributeRegistration::global("ID")];
            let resolver = if nested {
                xml_sec::xmlenc::DerivedKeyDecryptor::wrapping(
                    &method,
                    xml_sec::xmlenc::DerivedKeyInput::Secret(secret),
                    KeyWrapAlgorithm::AesKw128,
                )
            } else {
                xml_sec::xmlenc::DerivedKeyDecryptor::content(
                    &method,
                    xml_sec::xmlenc::DerivedKeyInput::Secret(secret),
                    DataEncryptionAlgorithm::Aes128Gcm,
                )
            }
            .master_key_name("master");
            let result = DecryptContext::new(&resolver)
                .id_attributes(&registrations)
                .decrypt_document(&wire, None)
                .expect("detached derivation execution")
                .output;
            assert!(result.contains("<secret>derived</secret>"));
            let wrong = wire.replace(
                &association,
                &association
                    .replace("content", "other")
                    .replace("#payload", "#absent"),
            );
            // XMLEnc §3.5 also permits application-context keys. Test discovery
            // separately so this negative case does not forbid that valid path.
            let wrong = wrong.replace("ID='payload'", "Id='payload'");
            let document = xml_sec::XmlDomDocument::parse(&wrong).unwrap();
            let node = document
                .descendants()
                .find(|node| node.has_tag_name((X, "EncryptedData")))
                .unwrap();
            let parsed = xml_sec::xmlenc::parse_encrypted_data_node_with_policy(
                node,
                &DecryptionPolicy::default(),
            )
            .unwrap();
            let sources = if nested {
                &parsed.encrypted_keys[0].sources.derived_keys
            } else {
                &parsed.derived_keys
            };
            assert!(sources.is_empty(), "{nested}/{named}");
            let malformed = wire.replace(
                "</i:DerivedKey></root>",
                "<i:Unknown/></i:DerivedKey></root>",
            );
            assert!(matches!(
                DecryptContext::new(&resolver)
                    .id_attributes(&registrations)
                    .decrypt_document(&malformed, None),
                Err(XmlEncError::InvalidStructure(_))
            ));
            let mut policy = DecryptionPolicy::default();
            policy.resources.max_key_candidates = 1;
            if nested {
                assert!(matches!(
                    DecryptContext::new(&resolver)
                        .policy(policy)
                        .id_attributes(&registrations)
                        .decrypt_document(&wire, None),
                    Err(XmlEncError::Policy(_))
                ));
            }
        }
    }
}

#[test]
fn detached_derived_keys_are_discovered_by_name_and_reference() {
    // A standalone descriptor has the same association mechanisms as an
    // embedded derivation, and retrieving it explicitly must not duplicate it.
    let i = "http://www.w3.org/2009/xmlenc11#";
    for (selector, association) in [
        (
            "<d:KeyName>content</d:KeyName>",
            "<i:DerivedKeyName>content</i:DerivedKeyName>",
        ),
        (
            "",
            "<x:ReferenceList><x:DataReference URI='#payload'/></x:ReferenceList>",
        ),
        (
            "<d:RetrievalMethod URI='#derived'/>",
            "<x:ReferenceList><x:DataReference URI='#payload'/></x:ReferenceList>",
        ),
    ] {
        let payload = data(selector).replace("<x:EncryptedData ", "<x:EncryptedData Id='payload' ");
        let wire = format!(
            "<root xmlns:x='{X}' xmlns:d='{D}' xmlns:i='{i}'>{payload}<i:DerivedKey Id='derived'>{association}<i:MasterKeyName>master</i:MasterKeyName></i:DerivedKey></root>"
        );
        let document = xml_sec::XmlDomDocument::parse(&wire).unwrap();
        let node = document
            .descendants()
            .find(|node| node.has_tag_name((X, "EncryptedData")))
            .unwrap();
        let parsed = xml_sec::xmlenc::parse_encrypted_data_node_with_policy(
            node,
            &DecryptionPolicy::default(),
        )
        .unwrap();
        assert_eq!(parsed.derived_keys.len(), 1, "{selector}");
    }
}

#[test]
fn detached_derived_inventory_limits_only_associated_candidates() {
    // Inventory includes unrelated derivations, but candidate execution does
    // not. Selected descriptors still consume the shared cap and parse strictly.
    let i = "http://www.w3.org/2009/xmlenc11#";
    let selected = "<i:DerivedKey><i:DerivedKeyName>content</i:DerivedKeyName><i:MasterKeyName>master</i:MasterKeyName></i:DerivedKey>";
    let unrelated = "<i:DerivedKey><i:Unknown/></i:DerivedKey>".repeat(65);
    let mut policy = xml_sec::policy::DecryptionPolicy::default();
    policy.resources.max_key_candidates = 1;
    for (copies, malformed) in [(1, false), (2, false), (1, true)] {
        let chosen = if malformed {
            selected.replace("</i:DerivedKey>", "<i:Unknown/></i:DerivedKey>")
        } else {
            selected.repeat(copies)
        };
        let wire = format!(
            "<root xmlns:x='{X}' xmlns:d='{D}' xmlns:i='{i}'>{}{unrelated}{chosen}</root>",
            data("<d:KeyName>content</d:KeyName>")
        );
        let document = xml_sec::XmlDomDocument::parse(&wire).unwrap();
        let node = document
            .descendants()
            .find(|node| node.has_tag_name((X, "EncryptedData")))
            .unwrap();
        let parsed = xml_sec::xmlenc::parse_encrypted_data_node_with_policy(node, &policy);
        match (copies, malformed) {
            (1, false) => assert_eq!(parsed.unwrap().derived_keys.len(), 1),
            (_, true) => assert!(matches!(parsed, Err(XmlEncError::InvalidStructure(_)))),
            _ => assert!(matches!(
                parsed,
                Err(XmlEncError::Policy(
                    xml_sec::policy::PolicyViolation::ResourceLimit {
                        resource: "key candidates",
                        maximum: 1,
                        actual: 2
                    }
                ))
            )),
        }
    }
}

#[test]
fn detached_key_association_preserves_registered_ids() {
    // Association is to the resolved node, not only its unqualified Id. Two
    // registered IDs on the same node must work without rewriting public Id.
    let kek = [9; 16];
    let content = [3; 16];
    let wrapped = RUST_CRYPTO_PROVIDER
        .wrap_key(KeyWrapAlgorithm::AesKw128, &kek, &content)
        .unwrap();
    let generated = EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes128Gcm)
        .direct_key(content)
        .encrypt_xml("<secret>registered</secret>")
        .unwrap();
    let parsed = parse_encrypted_data(&generated.encrypted_data_xml).unwrap();
    let registrations = [
        xml_sec::IdAttributeRegistration::global("ID"),
        xml_sec::IdAttributeRegistration::global("ExternalId"),
        xml_sec::IdAttributeRegistration::global("Id"),
    ];
    for (attributes, target) in [
        ("ID='payload' ExternalId='alternate'", "payload"),
        ("ID='payload' ExternalId='alternate'", "alternate"),
        ("xmlns:wsu='urn:security' wsu:Id='payload'", "payload"),
    ] {
        let payload = data("")
            .replace(
                "<x:EncryptedData ",
                &format!("<x:EncryptedData {attributes} Type='{X}Element' "),
            )
            .replace(
                "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
                parsed.cipher_data.inline_value().unwrap(),
            );
        let detached = key("").replace("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", &structured_base64::STANDARD.encode(&wrapped).expect("test encoding")).replace("</x:EncryptedKey>", &format!("<x:ReferenceList><x:DataReference URI='#{target}'/></x:ReferenceList></x:EncryptedKey>"));
        let wire = format!("<root xmlns:x='{X}' xmlns:d='{D}'>{payload}{detached}</root>");
        let resolver = KekDecryptor::new(kek);
        let result = DecryptContext::new(&resolver)
            .id_attributes(&registrations)
            .decrypt_document(&wire, None)
            .expect("registered node association")
            .output;
        assert!(result.contains("<secret>registered</secret>"));
        // Duplicate registered values must never become an ID-string match
        // after the source document's resolver refused the ambiguous identity.
        let ambiguous = wire.replace("</root>", &format!("<other ID='{target}'/></root>"));
        assert!(matches!(
            DecryptContext::new(&resolver)
                .id_attributes(&registrations)
                .decrypt_document(&ambiguous, None),
            Err(XmlEncError::KeyNotFound)
        ));
    }
}

#[test]
fn detached_nested_key_association_keeps_registered_consumer_identity() {
    // KeyReference selects the outer transport's registered ID. A skipped
    // earlier subtree must not shift the preorder origin cursor for that key.
    let root = [9; 16];
    let middle = [7; 16];
    let content = [3; 16];
    let inner_bytes = RUST_CRYPTO_PROVIDER
        .wrap_key(KeyWrapAlgorithm::AesKw128, &root, &middle)
        .unwrap();
    let outer_bytes = RUST_CRYPTO_PROVIDER
        .wrap_key(KeyWrapAlgorithm::AesKw128, &middle, &content)
        .unwrap();
    let outer = key("")
        .replace("<x:EncryptedKey>", "<x:EncryptedKey ID='transport'>")
        .replace(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            &structured_base64::STANDARD
                .encode(&outer_bytes)
                .expect("test encoding"),
        );
    let inner = key("").replace("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", &structured_base64::STANDARD.encode(&inner_bytes).expect("test encoding")).replace("</x:EncryptedKey>", "<x:ReferenceList><x:KeyReference URI='#transport'/></x:ReferenceList></x:EncryptedKey>");
    let skipped = key(&format!("<d:KeyInfo>{}</d:KeyInfo>", key(""))).replace("</x:CipherData></x:EncryptedKey>", "</x:CipherData><x:ReferenceList><x:DataReference URI='#other'/></x:ReferenceList></x:EncryptedKey>");
    let generated = EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes128Gcm)
        .direct_key(content)
        .encrypt_xml("<secret>registered nested</secret>")
        .unwrap();
    let parsed = parse_encrypted_data(&generated.encrypted_data_xml).unwrap();
    let payload = data(&format!("{skipped}{outer}"))
        .replace(
            "<x:EncryptedData ",
            &format!("<x:EncryptedData Type='{X}Element' "),
        )
        .replace(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
            parsed.cipher_data.inline_value().unwrap(),
        );
    let wire =
        format!("<root xmlns:x='{X}' xmlns:d='{D}'>{payload}<other Id='other'/>{inner}</root>");
    let registrations = [xml_sec::IdAttributeRegistration::global("ID")];
    let resolver = KekDecryptor::new(root);
    let result = DecryptContext::new(&resolver)
        .id_attributes(&registrations)
        .decrypt_document(&wire, None)
        .expect("registered nested-key association")
        .output;
    assert!(result.contains("<secret>registered nested</secret>"));
}

#[test]
fn retrieval_uses_the_operation_same_document_id_semantics() {
    // Compatibility grammar is an explicit operation policy, not an implicit
    // default in the indirect-key parser. Specification mode stays strict.
    let detached = key("").replace("<x:EncryptedKey>", "<x:EncryptedKey Id='transport:1'>");
    let wire = format!(
        "<root xmlns:x='{X}' xmlns:d='{D}'>{}{detached}</root>",
        data("<d:RetrievalMethod URI='#transport:1'/>")
    );
    let document = xml_sec::XmlDomDocument::parse(&wire).unwrap();
    let node = document
        .descendants()
        .find(|node| node.has_tag_name((X, "EncryptedData")))
        .unwrap();
    assert!(
        xml_sec::xmlenc::parse_encrypted_data_node_with_policy(node, &DecryptionPolicy::default())
            .is_err()
    );
    let mut policy = xml_sec::policy::DecryptionPolicy::default();
    policy.transforms.same_document_id_semantics =
        xml_sec::policy::SameDocumentIdSemantics::XmlSecBarename;
    assert_eq!(
        xml_sec::xmlenc::parse_encrypted_data_node_with_policy(node, &policy)
            .unwrap()
            .encrypted_keys
            .len(),
        1
    );
}

#[test]
fn retrieval_cycle_is_rejected_before_key_resolution() {
    // Reusing a referenced key on the current ancestry is a cycle, not a
    // reason to reset the indirection budget or omit the nested source.
    let detached = key("<d:KeyInfo><d:RetrievalMethod URI='#loop'/></d:KeyInfo>")
        .replace("<x:EncryptedKey>", "<x:EncryptedKey Id='loop'>");
    let wire = format!(
        "<root xmlns:x='{X}' xmlns:d='{D}'>{}{detached}</root>",
        data("<d:RetrievalMethod URI='#loop'/>")
    );
    let document = xml_sec::XmlDomDocument::parse(&wire).unwrap();
    let node = document
        .descendants()
        .find(|node| node.has_tag_name((X, "EncryptedData")))
        .unwrap();
    assert!(
        xml_sec::xmlenc::parse_encrypted_data_node_with_policy(node, &DecryptionPolicy::default())
            .is_err()
    );
}

#[test]
fn key_info_reference_retains_the_indirect_transport() {
    // XMLDSig 1.1 §4.5.10 refers to KeyInfo, not an arbitrary resource; the
    // referenced encryption sources retain the same bounded parsing session.
    let info = format!("<d:KeyInfo Id='shared'>{}</d:KeyInfo>", key(""));
    let wire = format!(
        "<root xmlns:x='{X}' xmlns:d='{D}'>{}{info}</root>",
        data("<i:KeyInfoReference xmlns:i='http://www.w3.org/2009/xmldsig11#' URI='#shared'/>")
    );
    let document = xml_sec::XmlDomDocument::parse(&wire).unwrap();
    let node = document
        .descendants()
        .find(|node| node.has_tag_name((X, "EncryptedData")))
        .unwrap();
    let parsed =
        xml_sec::xmlenc::parse_encrypted_data_node_with_policy(node, &DecryptionPolicy::default())
            .unwrap();
    assert_eq!(parsed.encrypted_keys.len(), 1);
}

#[test]
fn retrieved_key_decrypts_in_the_original_document_context() {
    // The detached key origin must survive parsing so document replacement
    // uses the retrieved transport rather than treating its KEK as a CEK.
    let kek = [9; 16];
    let content = [3; 16];
    let wrapped = RUST_CRYPTO_PROVIDER
        .wrap_key(KeyWrapAlgorithm::AesKw128, &kek, &content)
        .unwrap();
    let detached = key("")
        .replace("<x:EncryptedKey>", "<x:EncryptedKey Id='transport'>")
        .replace(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            &structured_base64::STANDARD
                .encode(&wrapped)
                .expect("test encoding"),
        );
    let generated = EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes128Gcm)
        .direct_key(content)
        .encrypt_xml("<secret>retrieved</secret>")
        .unwrap();
    let parsed = parse_encrypted_data(&generated.encrypted_data_xml).unwrap();
    let data = data("<d:RetrievalMethod URI='#transport'/>")
        .replace(
            "<x:EncryptedData ",
            &format!("<x:EncryptedData Type='{X}Element' "),
        )
        .replace(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
            parsed.cipher_data.inline_value().unwrap(),
        );
    let wire = format!("<root xmlns:x='{X}' xmlns:d='{D}'>{data}{detached}</root>");
    let resolver = KekDecryptor::new(kek);
    let result = DecryptContext::new(&resolver)
        .decrypt_document(&wire, None)
        .unwrap()
        .output;
    assert!(result.contains("<secret>retrieved</secret>"));
    assert!(!result.contains("<x:EncryptedData"));
    assert!(result.contains("Id='transport'"));
}

#[test]
fn external_retrieval_and_transforms_share_caller_owned_resources() {
    // Retrieval transforms operate on the original reference; key XML is then
    // parsed under the same operation budgets, without filesystem/network I/O.
    let kek = [9; 16];
    let content = [3; 16];
    let wrapped = RUST_CRYPTO_PROVIDER
        .wrap_key(KeyWrapAlgorithm::AesKw128, &kek, &content)
        .unwrap();
    let transport = key("")
        .replace(
            "<x:EncryptedKey>",
            &format!("<x:EncryptedKey xmlns:x='{X}' xmlns:d='{D}'>"),
        )
        .replace(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            &structured_base64::STANDARD
                .encode(&wrapped)
                .expect("test encoding"),
        );
    let generated = EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes128Gcm)
        .direct_key(content)
        .encrypt_binary(b"retrieved external key")
        .unwrap();
    let parsed = parse_encrypted_data(&generated.encrypted_data_xml).unwrap();
    let mut resources = std::collections::BTreeMap::new();
    resources.insert(
        "https://example.test/keys/transport.xml".into(),
        transport.as_bytes().to_vec(),
    );
    resources.insert(
        "https://example.test/keys/transport.b64".into(),
        STANDARD
            .encode(transport.as_bytes())
            .expect("test encoding")
            .into_bytes(),
    );
    let referenced = transport.replace(
        &format!(
            "<x:CipherValue>{}</x:CipherValue>",
            STANDARD.encode(&wrapped).expect("test encoding")
        ),
        "<x:CipherReference URI='wrapped.bin'/>",
    );
    resources.insert(
        "https://example.test/keys/referenced.xml".into(),
        referenced.into_bytes(),
    );
    resources.insert("https://example.test/keys/wrapped.bin".into(), wrapped);
    let utf16 = format!("<?xml version='1.0' encoding='UTF-16'?>{transport}");
    resources.insert(
        "https://example.test/keys/utf16.xml".into(),
        [
            vec![0xff, 0xfe],
            utf16.encode_utf16().flat_map(u16::to_le_bytes).collect(),
        ]
        .concat(),
    );
    let mut policy = xml_sec::policy::DecryptionPolicy::default();
    policy.uris.retrieval_methods = xml_sec::xmldsig::UriTypeSet::ALL;
    policy.uris.references = xml_sec::xmldsig::UriTypeSet::ALL;
    let resolver = KekDecryptor::new(kek);
    for (path, transforms) in [
        ("transport.xml", String::new()),
        ("referenced.xml", String::new()),
        ("utf16.xml", String::new()),
        (
            "transport.b64",
            format!("<d:Transforms><d:Transform Algorithm='{D}base64'/></d:Transforms>"),
        ),
    ] {
        let wire = data(&format!("<d:RetrievalMethod xml:base='https://example.test/keys/' URI='{path}' Type='{X}EncryptedKey'>{transforms}</d:RetrievalMethod>")).replace("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==", parsed.cipher_data.inline_value().unwrap());
        let decrypted = DecryptContext::new(&resolver)
            .policy(policy.clone())
            .external_resources(&resources)
            .decrypt(&wire)
            .expect("caller-owned key retrieval");
        assert_eq!(
            decrypted.output,
            DecryptedContent::Bytes(b"retrieved external key".to_vec())
        );
        // A retrieved key's own CipherReference is part of the same operation.
        let referenced =
            decrypted
                .policy
                .decisions
                .contains(&xml_sec::policy::PolicyDecision::Uri {
                    role: xml_sec::policy::UriRole::CipherReference,
                    class: xml_sec::xmldsig::UriClass::External,
                });
        assert_eq!(referenced, path == "referenced.xml", "{path}");
        assert!(matches!(
            DecryptContext::new(&resolver)
                .external_resources(&resources)
                .decrypt(&wire),
            Err(XmlEncError::Policy(_))
        ));
    }
}

#[test]
fn external_retrieval_rejects_invalid_type_before_resource_lookup() {
    // Invalid type syntax is decided without requiring an unavailable resource
    // or entering a transform chain; it must not become UnsupportedUri.
    let mut policy = xml_sec::policy::DecryptionPolicy::default();
    policy.uris.retrieval_methods = xml_sec::xmldsig::UriTypeSet::ALL;
    let resolver = KekDecryptor::new([9; 16]);
    let wire =
        data("<d:RetrievalMethod URI='https://example.test/missing.xml' Type='urn:unknown'/> ");
    assert!(matches!(
        DecryptContext::new(&resolver).policy(policy).decrypt(&wire),
        Err(XmlEncError::InvalidStructure(_))
    ));
}

#[test]
fn containing_cipher_syntax_and_algorithm_are_checked_before_key_retrieval() {
    // An absent key resource must not obscure a malformed CipherValue or a
    // denied content algorithm, nor cause work for an already-refused request.
    let mut policy = xml_sec::policy::DecryptionPolicy::default();
    policy.uris.retrieval_methods = xml_sec::xmldsig::UriTypeSet::ALL;
    let resolver = KekDecryptor::new([9; 16]);
    let wire = data("<d:RetrievalMethod URI='https://example.test/missing.xml'/>");
    let invalid = wire.replace("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==", "!");
    assert!(matches!(
        DecryptContext::new(&resolver)
            .policy(policy.clone())
            .decrypt(&invalid),
        Err(XmlEncError::Base64(_))
    ));
    policy.data_algorithms = Some(std::collections::BTreeSet::new());
    assert!(matches!(
        DecryptContext::new(&resolver).policy(policy).decrypt(&wire),
        Err(XmlEncError::Policy(
            xml_sec::policy::PolicyViolation::Algorithm {
                operation: "decryption",
                ..
            }
        ))
    ));
}

#[test]
fn external_retrieval_cycles_and_shared_limits_are_not_reset_per_document() {
    // Two external documents can cycle without reusing any local node ID.
    // Byte and candidate budgets cover the entire chain, not each fresh DOM.
    let a = key("<d:KeyInfo><d:RetrievalMethod URI='b.xml'/></d:KeyInfo>").replace(
        "<x:EncryptedKey>",
        &format!("<x:EncryptedKey xmlns:x='{X}' xmlns:d='{D}'>"),
    );
    let b = a.replace("b.xml", "a.xml");
    let resources = std::collections::BTreeMap::from([
        ("https://example.test/a.xml".into(), a.as_bytes().to_vec()),
        ("https://example.test/b.xml".into(), b.as_bytes().to_vec()),
    ]);
    let wire = data("<d:RetrievalMethod URI='https://example.test/a.xml'/>");
    let mut policy = xml_sec::policy::DecryptionPolicy::default();
    policy.uris.retrieval_methods = xml_sec::xmldsig::UriTypeSet::ALL;
    let resolver = KekDecryptor::new([9; 16]);
    assert!(
        matches!(DecryptContext::new(&resolver).policy(policy.clone()).external_resources(&resources).decrypt(&wire), Err(XmlEncError::InvalidStructure(reason)) if reason.contains("cyclic"))
    );
    policy.resources.max_key_candidates = 1;
    assert!(matches!(
        DecryptContext::new(&resolver)
            .policy(policy.clone())
            .external_resources(&resources)
            .decrypt(&wire),
        Err(XmlEncError::Policy(
            xml_sec::policy::PolicyViolation::ResourceLimit {
                resource: "key candidates",
                maximum: 1,
                actual: 2
            }
        ))
    ));
    policy.resources.max_key_candidates = 10;
    policy.resources.max_external_resource_bytes = a.len().max(b.len());
    policy.resources.max_external_resource_total_bytes = a.len() + b.len();
    assert!(matches!(
        DecryptContext::new(&resolver)
            .policy(policy)
            .external_resources(&resources)
            .decrypt(&wire),
        Err(XmlEncError::Transform(
            xml_sec::xmldsig::TransformError::Policy(
                xml_sec::policy::PolicyViolation::ResourceLimit {
                    resource: "aggregate external resource bytes",
                    ..
                }
            )
        ))
    ));
}

#[test]
fn carried_key_name_finds_detached_key_without_retrieval_method() {
    // XMLEnc §3.5.1 permits detached transports named by ds:KeyName. The
    // label is whitespace-sensitive, not a hint for an unrelated direct key.
    let detached = key("").replace(
        "</x:EncryptedKey>",
        "<x:CarriedKeyName>content key</x:CarriedKeyName></x:EncryptedKey>",
    );
    let wire = format!(
        "<root xmlns:x='{X}' xmlns:d='{D}'>{}{detached}</root>",
        data("<d:KeyName>content key</d:KeyName>")
    );
    let document = xml_sec::XmlDomDocument::parse(&wire).unwrap();
    let node = document
        .descendants()
        .find(|node| node.has_tag_name((X, "EncryptedData")))
        .unwrap();
    let parsed =
        xml_sec::xmlenc::parse_encrypted_data_node_with_policy(node, &DecryptionPolicy::default())
            .unwrap();
    assert_eq!(parsed.encrypted_keys.len(), 1);
    assert_eq!(
        parsed.encrypted_keys[0].carried_key_name.as_deref(),
        Some("content key")
    );
}

#[test]
fn detached_inventory_does_not_charge_unrelated_keys_as_candidates() {
    // Candidate limits govern keys usable for this object, not unrelated
    // encrypted payloads elsewhere in a multi-recipient document.
    let selected = key("").replace(
        "</x:EncryptedKey>",
        "<x:CarriedKeyName>selected</x:CarriedKeyName></x:EncryptedKey>",
    );
    let wire = format!(
        "<root xmlns:x='{X}' xmlns:d='{D}'>{}{}{selected}</root>",
        data("<d:KeyName>selected</d:KeyName>"),
        key("").repeat(65)
    );
    let document = xml_sec::XmlDomDocument::parse(&wire).unwrap();
    let node = document
        .descendants()
        .find(|node| node.has_tag_name((X, "EncryptedData")))
        .unwrap();
    let mut policy = xml_sec::policy::DecryptionPolicy::default();
    policy.resources.max_key_candidates = 1;
    let parsed = xml_sec::xmlenc::parse_encrypted_data_node_with_policy(node, &policy).unwrap();
    assert_eq!(parsed.encrypted_keys.len(), 1);
}

#[test]
fn detached_reference_validation_is_scoped_to_associated_keys() {
    // Malformed or oversized unrelated lists cannot abort this selection.
    // Once a key is associated, its complete list remains strictly validated.
    for bad in [
        "<x:DataReference/>",
        "<x:Other/>",
        "text",
        "<x:DataReference URI='#elsewhere'/><x:DataReference URI='#elsewhere'/>",
        "<x:DataReference URI='#xpointer(bad)'/>",
    ] {
        for associated in [false, true] {
            let carried = if associated {
                "<x:CarriedKeyName>selected</x:CarriedKeyName>"
            } else {
                ""
            };
            let detached = key("").replace(
                "</x:EncryptedKey>",
                &format!("<x:ReferenceList>{bad}</x:ReferenceList>{carried}</x:EncryptedKey>"),
            );
            let wire = format!(
                "<root xmlns:x='{X}' xmlns:d='{D}'>{}{detached}</root>",
                data("<d:KeyName>selected</d:KeyName>")
            );
            let document = xml_sec::XmlDomDocument::parse(&wire).unwrap();
            let node = document
                .descendants()
                .find(|node| node.has_tag_name((X, "EncryptedData")))
                .unwrap();
            let mut policy = xml_sec::policy::DecryptionPolicy::default();
            policy.resources.max_encryption_references = 1;
            let parsed = xml_sec::xmlenc::parse_encrypted_data_node_with_policy(node, &policy);
            assert_eq!(
                parsed.is_err(),
                associated,
                "associated={associated}, list={bad}: {parsed:?}"
            );
        }
    }
}

#[test]
fn detached_selected_reference_validates_the_whole_list_and_candidate_limit() {
    // A relevant reference after malformed siblings still selects the key,
    // exposing strict validation; two relevant keys still exceed a one-key cap.
    for malformed in [false, true] {
        let list = format!(
            "<x:ReferenceList>{}<x:DataReference URI='#payload'/></x:ReferenceList>",
            if malformed { "<x:Other/>" } else { "" }
        );
        let detached = key("").replace("</x:EncryptedKey>", &format!("{list}</x:EncryptedKey>"));
        let payload = data("").replace("<x:EncryptedData ", "<x:EncryptedData Id='payload' ");
        let wire = format!(
            "<root xmlns:x='{X}' xmlns:d='{D}'>{payload}{}</root>",
            detached.repeat(if malformed { 1 } else { 2 })
        );
        let document = xml_sec::XmlDomDocument::parse(&wire).unwrap();
        let node = document
            .descendants()
            .find(|node| node.has_tag_name((X, "EncryptedData")))
            .unwrap();
        let mut policy = xml_sec::policy::DecryptionPolicy::default();
        policy.resources.max_key_candidates = 1;
        assert!(xml_sec::xmlenc::parse_encrypted_data_node_with_policy(node, &policy).is_err());
    }
}

#[test]
fn detached_selection_does_not_hide_a_second_relevant_reference_list() {
    // A malformed key with a later association must be selected for strict
    // rejection, not treated as unrelated because its first list is irrelevant.
    let detached = key("").replace("</x:EncryptedKey>", "<x:ReferenceList><x:DataReference URI='#other'/></x:ReferenceList><x:ReferenceList><x:DataReference URI='#payload'/></x:ReferenceList></x:EncryptedKey>");
    let payload = data("").replace("<x:EncryptedData ", "<x:EncryptedData Id='payload' ");
    let wire = format!("<root xmlns:x='{X}' xmlns:d='{D}'>{payload}{detached}</root>");
    let document = xml_sec::XmlDomDocument::parse(&wire).unwrap();
    let node = document
        .descendants()
        .find(|node| node.has_tag_name((X, "EncryptedData")))
        .unwrap();
    assert!(matches!(
        xml_sec::xmlenc::parse_encrypted_data_node_with_policy(node, &DecryptionPolicy::default()),
        Err(XmlEncError::InvalidStructure(_))
    ));
}

#[test]
fn data_reference_finds_detached_key_without_key_info() {
    // Association can be expressed solely by the detached transport's
    // ReferenceList, including an explicit XPointer ID reference.
    let detached = key("").replace("</x:EncryptedKey>", "<x:ReferenceList><x:DataReference URI=\"#xpointer(id('payload'))\"/></x:ReferenceList></x:EncryptedKey>");
    let data = data("")
        .replace("<x:EncryptedData ", "<x:EncryptedData Id='payload' ")
        .replace("<d:KeyInfo></d:KeyInfo>", "");
    let wire = format!("<root xmlns:x='{X}' xmlns:d='{D}'>{data}{detached}</root>");
    let document = xml_sec::XmlDomDocument::parse(&wire).unwrap();
    let node = document
        .descendants()
        .find(|node| node.has_tag_name((X, "EncryptedData")))
        .unwrap();
    let parsed =
        xml_sec::xmlenc::parse_encrypted_data_node_with_policy(node, &DecryptionPolicy::default())
            .unwrap();
    assert_eq!(parsed.encrypted_keys.len(), 1);
}

#[test]
fn key_reference_associates_a_detached_intermediate_transport() {
    // The detached key supplies the wrapping key for an EncryptedKey, not
    // another independent content key; retain it beneath its named consumer.
    let outer = key("").replace("<x:EncryptedKey>", "<x:EncryptedKey Id='outer'>");
    let detached = key("").replace(
        "</x:EncryptedKey>",
        "<x:ReferenceList><x:KeyReference URI='#outer'/></x:ReferenceList></x:EncryptedKey>",
    );
    let wire = format!(
        "<root xmlns:x='{X}' xmlns:d='{D}'>{}{detached}</root>",
        data(&outer)
    );
    let document = xml_sec::XmlDomDocument::parse(&wire).unwrap();
    let node = document
        .descendants()
        .find(|node| node.has_tag_name((X, "EncryptedData")))
        .unwrap();
    let parsed =
        xml_sec::xmlenc::parse_encrypted_data_node_with_policy(node, &DecryptionPolicy::default())
            .unwrap();
    assert_eq!(parsed.encrypted_keys[0].sources.encrypted_keys.len(), 1);
}

#[test]
fn shared_detached_transport_is_not_dropped_from_the_second_consumer() {
    // Discovery deduplication is scoped to the consuming KeyInfo. A key
    // referenced by two independent consumers must remain on both paths.
    let first = key("").replace("<x:EncryptedKey>", "<x:EncryptedKey Id='first'>");
    let second = key("").replace("<x:EncryptedKey>", "<x:EncryptedKey Id='second'>");
    let detached = key("").replace("</x:EncryptedKey>", "<x:ReferenceList><x:KeyReference URI='#first'/><x:KeyReference URI='#second'/></x:ReferenceList></x:EncryptedKey>");
    let wire = format!(
        "<root xmlns:x='{X}' xmlns:d='{D}'>{}{detached}</root>",
        data(&format!("{first}{second}"))
    );
    let document = xml_sec::XmlDomDocument::parse(&wire).unwrap();
    let node = document
        .descendants()
        .find(|node| node.has_tag_name((X, "EncryptedData")))
        .unwrap();
    let parsed =
        xml_sec::xmlenc::parse_encrypted_data_node_with_policy(node, &DecryptionPolicy::default())
            .unwrap();
    assert_eq!(parsed.encrypted_keys.len(), 2);
    for key in parsed.encrypted_keys {
        assert_eq!(key.sources.encrypted_keys.len(), 1);
    }
}

#[test]
fn nested_encrypted_key_recovers_the_outer_kek_not_a_second_content_key() {
    // Deliberately distinct root, intermediate, and content values expose any
    // shortcut which treats the inner key as an independent content recipient.
    let root = [9; 16];
    let intermediate = [7; 16];
    let content = [3; 16];
    let wrap = KeyWrapAlgorithm::AesKw128;
    let inner_bytes = RUST_CRYPTO_PROVIDER
        .wrap_key(wrap, &root, &intermediate)
        .unwrap();
    let outer_bytes = RUST_CRYPTO_PROVIDER
        .wrap_key(wrap, &intermediate, &content)
        .unwrap();
    let inner = key("").replace(
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        &structured_base64::STANDARD
            .encode(&inner_bytes)
            .expect("test encoding"),
    );
    let outer = key(&format!("<d:KeyInfo>{inner}</d:KeyInfo>")).replacen(
        "<x:CipherValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA</x:CipherValue>",
        &format!(
            "<x:CipherValue>{}</x:CipherValue>",
            STANDARD.encode(&outer_bytes).expect("test encoding")
        ),
        1,
    );
    let encrypted = EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes128Gcm)
        .direct_key(content)
        .encrypt_binary(b"nested key path")
        .unwrap();
    let template = data(&outer);
    let parsed = parse_encrypted_data(&encrypted.encrypted_data_xml).unwrap();
    let wire = template.replace(
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
        parsed.cipher_data.inline_value().unwrap(),
    );
    let resolver = KekDecryptor::new(root);
    let decrypted = DecryptContext::new(&resolver).decrypt(&wire).unwrap();
    assert_eq!(
        decrypted.output,
        DecryptedContent::Bytes(b"nested key path".to_vec())
    );
    // Every EncryptedKey level the path unwrapped is a recorded key-wrap decision.
    assert_eq!(
        decrypted
            .policy
            .decisions
            .iter()
            .filter(|decision| matches!(
                decision,
                xml_sec::policy::PolicyDecision::Algorithm {
                    role: xml_sec::policy::AlgorithmRole::KeyWrap,
                    ..
                }
            ))
            .count(),
        2
    );
    let mut policy = xml_sec::policy::DecryptionPolicy::default();
    policy.resources.max_key_candidates = 2;
    assert!(matches!(
        DecryptContext::new(&resolver).policy(policy).decrypt(&wire),
        Err(XmlEncError::Policy(_))
    ));
}

#[test]
fn a_nested_key_listed_for_another_key_unwraps_only_when_lists_are_preferred() {
    // The inner EncryptedKey carries the key that wraps the outer one, but
    // its KeyReference names another object. An unusable key that names the
    // outer one precedes it in the second document: its failure to unwrap
    // does not end the search.
    let (root, intermediate, content) = ([9; 16], [7; 16], [3; 16]);
    let wrap = KeyWrapAlgorithm::AesKw128;
    let wrapped = |kek: &[u8], secret: &[u8]| {
        STANDARD
            .encode(
                &RUST_CRYPTO_PROVIDER
                    .wrap_key(wrap, kek, secret)
                    .expect("the key wraps"),
            )
            .expect("test encoding")
    };
    let placeholder = "A".repeat(32);
    let inner = |target: &str, value: &str| {
        key("").replace(&placeholder, value).replace(
            "</x:EncryptedKey>",
            &format!("<x:ReferenceList><x:KeyReference URI='#{target}'/></x:ReferenceList></x:EncryptedKey>"),
        )
    };
    let unlisted = inner("elsewhere", &wrapped(&root, &intermediate));
    let unusable = inner("outer", &wrapped(&root, &[8; 16]));
    let encrypted = EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes128Gcm)
        .direct_key(content)
        .encrypt_binary(b"nested key path")
        .unwrap();
    let parsed = parse_encrypted_data(&encrypted.encrypted_data_xml).unwrap();
    let resolver = KekDecryptor::new(root);
    // A list naming only data says of a key what one naming another key does.
    let data_only = unlisted.replace("x:KeyReference", "x:DataReference");
    for nested in [unlisted.clone(), data_only, format!("{unusable}{unlisted}")] {
        let outer = key("<d:KeyInfo/>")
            .replace("<x:EncryptedKey>", "<x:EncryptedKey Id='outer'>")
            .replace(&placeholder, &wrapped(&intermediate, &content))
            .replace("<d:KeyInfo/>", &format!("<d:KeyInfo>{nested}</d:KeyInfo>"));
        let wire = data(&outer).replace(
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
            parsed.cipher_data.inline_value().unwrap(),
        );
        assert!(
            DecryptContext::new(&resolver).decrypt(&wire).is_err(),
            "the default policy holds the key to its list"
        );
        let policy = DecryptionPolicy {
            reference_list_association: xml_sec::policy::ReferenceListAssociation::Preferred,
            ..DecryptionPolicy::default()
        };
        assert_eq!(
            DecryptContext::new(&resolver)
                .policy(policy)
                .decrypt(&wire)
                .unwrap()
                .output,
            DecryptedContent::Bytes(b"nested key path".to_vec())
        );
    }
}

#[test]
fn a_nested_listed_key_that_fails_is_reported_over_an_unlisted_one() {
    // Both nested keys are for the caller. The listed one unwraps, but to a
    // key that does not wrap the outer one; the unlisted one is truncated.
    // The default, which never tries the latter, reports the same failure.
    let (root, intermediate, content) = ([9; 16], [7; 16], [3; 16]);
    let wrapped = |kek: &[u8], secret: &[u8]| {
        STANDARD
            .encode(
                &RUST_CRYPTO_PROVIDER
                    .wrap_key(KeyWrapAlgorithm::AesKw128, kek, secret)
                    .expect("the key wraps"),
            )
            .expect("test encoding")
    };
    let placeholder = "A".repeat(32);
    let inner = |target: &str, value: &str| {
        key("").replace(&placeholder, value).replace(
            "</x:EncryptedKey>",
            &format!("<x:ReferenceList><x:KeyReference URI='#{target}'/></x:ReferenceList></x:EncryptedKey>"),
        )
    };
    let nested = format!(
        "{}{}",
        inner("outer", &wrapped(&root, &[8; 16])),
        inner("elsewhere", &"A".repeat(16))
    );
    let wire = data(
        &key("<d:KeyInfo/>")
            .replace("<x:EncryptedKey>", "<x:EncryptedKey Id='outer'>")
            .replace(&placeholder, &wrapped(&intermediate, &content))
            .replace("<d:KeyInfo/>", &format!("<d:KeyInfo>{nested}</d:KeyInfo>")),
    );
    let resolver = KekDecryptor::new(root);
    let [required, preferred] = [
        xml_sec::policy::ReferenceListAssociation::Required,
        xml_sec::policy::ReferenceListAssociation::Preferred,
    ]
    .map(|reference_list_association| {
        DecryptContext::new(&resolver)
            .policy(DecryptionPolicy {
                reference_list_association,
                ..DecryptionPolicy::default()
            })
            .decrypt(&wire)
            .expect_err("no nested key unwraps the outer one")
            .to_string()
    });
    assert_eq!(preferred, required);
}

/// Supplies the content key directly and fails every `EncryptedKey` with
/// the error `refusal` builds.
struct RefusingRecipients {
    content: [u8; 16],
    refusal: fn() -> XmlEncError,
}

impl xml_sec::xmlenc::DecryptionKeyResolver for RefusingRecipients {
    /// Never used: the policy-bound resolution below answers every request.
    fn resolve_key(
        &self,
        _provider: &dyn CryptoProvider,
        _algorithm: DataEncryptionAlgorithm,
        _encrypted_key: Option<&xml_sec::xmlenc::EncryptedKey>,
    ) -> Result<Vec<u8>, XmlEncError> {
        Err(XmlEncError::KeyNotFound)
    }

    /// The content key for the direct source, the refusal for a recipient.
    fn resolve_content_keys_with_policy(
        &self,
        _provider: &dyn CryptoProvider,
        _algorithm: DataEncryptionAlgorithm,
        encrypted_key: Option<&xml_sec::xmlenc::EncryptedKey>,
        _policy: &DecryptionPolicy,
        _budget: &mut xml_sec::xmlenc::KeyCandidateBudget,
    ) -> Result<Vec<xml_sec::provider::RecoveredContentKey>, XmlEncError> {
        match encrypted_key {
            None => Ok(vec![xml_sec::provider::RecoveredContentKey::confirmed(
                self.content.to_vec(),
            )]),
            Some(_) => Err((self.refusal)()),
        }
    }
}

/// A key a recipient cannot supply leaves the next source eligible, but a
/// resolver that aborts ends the operation: the directly resolved content key
/// that would decrypt the data is not used.
#[test]
fn a_resolver_abort_ends_decryption_although_another_source_found_the_key() {
    let content = [3; 16];
    let encrypted = EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes128Gcm)
        .direct_key(content)
        .encrypt_binary(b"resolver abort")
        .unwrap();
    let parsed = parse_encrypted_data(&encrypted.encrypted_data_xml).unwrap();
    let wire = data(&key("")).replace(
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
        parsed.cipher_data.inline_value().unwrap(),
    );
    let not_found = RefusingRecipients {
        content,
        refusal: || XmlEncError::KeyNotFound,
    };
    assert_eq!(
        DecryptContext::new(&not_found)
            .decrypt(&wire)
            .unwrap()
            .output,
        DecryptedContent::Bytes(b"resolver abort".to_vec())
    );
    let aborting = RefusingRecipients {
        content,
        refusal: || XmlEncError::KeyResolverAborted,
    };
    let outcome = DecryptContext::new(&aborting).decrypt(&wire);
    assert!(
        matches!(outcome, Err(XmlEncError::KeyResolverAborted)),
        "{outcome:?}"
    );
}

#[test]
fn an_unsupported_nested_method_falls_through_to_the_next_nested_key() {
    // A nested recipient whose method this build cannot run is one failed
    // candidate, as a key that does not unwrap is, not the end of the outer
    // key: the next nested key still recovers the KEK.
    let root = [9; 16];
    let intermediate = [7; 16];
    let content = [3; 16];
    let wrap = KeyWrapAlgorithm::AesKw128;
    let inner_bytes = RUST_CRYPTO_PROVIDER
        .wrap_key(wrap, &root, &intermediate)
        .unwrap();
    let outer_bytes = RUST_CRYPTO_PROVIDER
        .wrap_key(wrap, &intermediate, &content)
        .unwrap();
    let inner = key("").replace(
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        &structured_base64::STANDARD
            .encode(&inner_bytes)
            .expect("test encoding"),
    );
    let unsupported = inner.replace(&format!("{X}kw-aes128"), "urn:example:unsupported-wrap");
    let outer = key(&format!("<d:KeyInfo>{unsupported}{inner}</d:KeyInfo>")).replacen(
        "<x:CipherValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA</x:CipherValue>",
        &format!(
            "<x:CipherValue>{}</x:CipherValue>",
            STANDARD.encode(&outer_bytes).expect("test encoding")
        ),
        1,
    );
    let encrypted = EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes128Gcm)
        .direct_key(content)
        .encrypt_binary(b"nested fallback")
        .unwrap();
    let parsed = parse_encrypted_data(&encrypted.encrypted_data_xml).unwrap();
    let wire = data(&outer).replace(
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
        parsed.cipher_data.inline_value().unwrap(),
    );
    let resolver = KekDecryptor::new(root);
    let decrypted = DecryptContext::new(&resolver).decrypt(&wire).unwrap();
    assert_eq!(
        decrypted.output,
        DecryptedContent::Bytes(b"nested fallback".to_vec())
    );
}

#[cfg(feature = "legacy-algorithms")]
#[test]
fn a_nested_rsa_1_5_rejection_fails_as_a_wrong_kek_does() {
    use xml_sec::rsa_encoding::RsaPrivateKeyEncoding as _;
    // A nested RSA-1.5 rejection must not become an AES-KW oracle: its
    // substitute KEK fails the unwrap exactly as an accepted padding that
    // transports a wrong KEK does, so the two outcomes are the same.
    let private =
        rsa::PrivateKey::from_pkcs8_pem(include_str!("fixtures/keys/rsa/rsa-2048-key.pem"))
            .unwrap();
    let public = xml_sec::provider::RustCryptoRsaPublicKey::new(private.to_public_key());
    let wrong_kek = RUST_CRYPTO_PROVIDER
        .transport_pkcs1v15(&public, &[9; 16])
        .expect("a valid RSA-1.5 ciphertext");
    let resolver = xml_sec::xmlenc::PrivateKeyDecryptor::new(private);
    let mut outcomes = Vec::new();
    for transported in [vec![0; 256], wrong_kek] {
        let inner = key("").replace("kw-aes128", "rsa-1_5").replace(
            "<x:CipherValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA</x:CipherValue>",
            &format!(
                "<x:CipherValue>{}</x:CipherValue>",
                STANDARD.encode(&transported).expect("test encoding")
            ),
        );
        let wrapped = RUST_CRYPTO_PROVIDER
            .wrap_key(KeyWrapAlgorithm::AesKw128, &[7; 16], &[3; 16])
            .unwrap();
        let outer = key(&format!("<d:KeyInfo>{inner}</d:KeyInfo>")).replacen(
            "<x:CipherValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA</x:CipherValue>",
            &format!(
                "<x:CipherValue>{}</x:CipherValue>",
                STANDARD.encode(&wrapped).expect("test encoding")
            ),
            1,
        );
        let generated = EncryptedDataBuilder::new(DataEncryptionAlgorithm::Aes128Gcm)
            .direct_key([3; 16])
            .encrypt_binary(b"private fallback")
            .unwrap();
        let parsed = parse_encrypted_data(&generated.encrypted_data_xml).unwrap();
        let wire = data(&outer).replace(
            "<x:CipherValue>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==</x:CipherValue>",
            &format!(
                "<x:CipherValue>{}</x:CipherValue>",
                parsed.cipher_data.inline_value().unwrap()
            ),
        );
        let policy = xml_sec::policy::DecryptionPolicy {
            key_transport_algorithms: Some(
                [xml_sec::xmlenc::KeyTransportAlgorithm::RsaPkcs1v15].into(),
            ),
            ..Default::default()
        };
        let result = DecryptContext::new(&resolver).policy(policy).decrypt(&wire);
        outcomes.push(format!("{:?}", result.expect_err("no KEK unwraps the key")));
    }
    assert_eq!(outcomes[0], outcomes[1]);
}
