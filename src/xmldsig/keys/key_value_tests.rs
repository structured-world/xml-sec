//! `KeyValueInfo` conversions to and from `SubjectPublicKeyInfo`, the
//! integration surface key-data readers outside the core build on.

use pkcs8::DecodePublicKey as _;

use super::{KeyResolutionError, KeyValueInfo};
use crate::policy::ResourcePolicy;

/// The DER of a PEM `PUBLIC KEY` fixture.
fn spki(pem: &str) -> Vec<u8> {
    pkcs8::Document::from_public_key_pem(pem)
        .expect("public key fixture")
        .as_bytes()
        .to_vec()
}

#[test]
fn every_supported_spki_round_trips_through_its_key_value() {
    // A reader writes RSAKeyValue, ECKeyValue or DSAKeyValue from a stored
    // SPKI and reads it back: the components must reproduce the same SPKI,
    // or a key written to XML would not be the key that was stored.
    for pem in [
        include_str!("../../../tests/fixtures/keys/rsa/rsa-2048-pubkey.pem"),
        include_str!("../../../tests/fixtures/keys/ec/ec-prime256v1-pubkey.pem"),
        include_str!("../../../tests/fixtures/keys/ec/ec-prime384v1-pubkey.pem"),
        include_str!("../../../tests/fixtures/keys/ec/ec-prime521v1-pubkey.pem"),
        include_str!("../../../tests/fixtures/keys/dsa/dsa-2048-public.pem"),
    ] {
        let original = spki(pem);
        let value = KeyValueInfo::from_spki_der(&original, &ResourcePolicy::default())
            .expect("supported SPKI");
        assert_eq!(value.to_spki_der().expect("valid components"), original);
    }
}

#[test]
fn an_rsa_spki_with_parameters_other_than_null_is_refused() {
    // RFC 3279 section 2.3.1: rsaEncryption parameters are NULL. An SPKI
    // carrying anything else is not converted into an ordinary RSA value.
    let mut der = spki(include_str!(
        "../../../tests/fixtures/keys/rsa/rsa-2048-pubkey.pem"
    ));
    // rsaEncryption followed by its NULL parameter.
    let identifier = [
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01, 0x05, 0x00,
    ];
    let at = der
        .windows(identifier.len())
        .position(|window| window == identifier)
        .expect("an rsaEncryption identifier");
    // An empty OCTET STRING in place of NULL keeps every length unchanged.
    der[at + identifier.len() - 2] = 0x04;
    assert!(KeyValueInfo::from_spki_der(&der, &ResourcePolicy::default()).is_err());
}

#[test]
fn key_value_families_without_an_spki_are_refused() {
    // DSA or DH without its domain parameters and unsupported elements carry
    // no complete public key; reporting one would invent key material.
    let refused = [
        KeyValueInfo::Dsa {
            p: None,
            q: None,
            g: None,
            y: vec![5],
        },
        KeyValueInfo::Dh {
            p: None,
            q: None,
            generator: None,
            public: vec![5],
            seed: None,
            pgen_counter: None,
        },
        KeyValueInfo::InvalidEcKeyValue,
        KeyValueInfo::Unsupported {
            namespace: None,
            local_name: "Other".into(),
        },
        // An even modulus is no RSA key (RFC 8017 section 3.1).
        KeyValueInfo::Rsa {
            modulus: vec![0xc4],
            exponent: vec![3],
        },
    ];
    for value in refused {
        assert!(matches!(
            value.to_spki_der(),
            Err(KeyResolutionError::InvalidPublicKey)
        ));
    }
}

#[test]
fn a_dh_key_value_round_trips_through_its_x942_spki() {
    // RFC 3279 section 2.3.3 orders DomainParameters p, g, q while
    // DHKeyValue orders P, Q, Generator: the SPKI of the RFC 5114 group 3
    // fixture must decode to the components in their own places and encode
    // back to the same DER.
    let der =
        include_bytes!("../../../tests/fixtures/xmlenc/keys/dhx/dhx-rfc5114-3-first-pubkey.der");
    let value =
        KeyValueInfo::from_spki_der(der, &ResourcePolicy::default()).expect("a DH key value");
    let KeyValueInfo::Dh {
        p: Some(p),
        q: Some(q),
        generator: Some(generator),
        public,
        seed: None,
        pgen_counter: None,
    } = &value
    else {
        panic!("a DH key value with its group: {value:?}");
    };
    assert_eq!((p.len(), q.len(), generator.len()), (256, 32, 256));
    assert_eq!(p[0], 0x87);
    assert_eq!(q[0], 0x8c);
    assert_eq!(generator[0], 0x3f);
    assert!(!public.is_empty() && public[0] != 0);
    assert_eq!(value.to_spki_der().expect("an X9.42 SPKI"), der);
}

#[test]
fn a_pss_restricted_rsa_key_has_no_key_value() {
    // An id-RSASSA-PSS key admits only PSS (RFC 4055 section 1.2), which
    // RSAKeyValue cannot express: converting it would yield an unrestricted
    // rsaEncryption key.
    use der::{Decode as _, Encode as _};
    let rsa = spki(include_str!(
        "../../../tests/fixtures/keys/rsa/rsa-2048-pubkey.pem"
    ));
    let info = pkcs8::spki::SubjectPublicKeyInfoRef::from_der(&rsa).expect("an RSA SPKI");
    let pss = pkcs8::spki::SubjectPublicKeyInfoRef {
        algorithm: pkcs8::spki::AlgorithmIdentifierRef {
            oid: der::asn1::ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10"),
            parameters: None,
        },
        subject_public_key: info.subject_public_key,
    }
    .to_der()
    .expect("a PSS SPKI");
    assert!(matches!(
        KeyValueInfo::from_spki_der(&pss, &ResourcePolicy::default()),
        Err(KeyResolutionError::AlgorithmMismatch)
    ));
}

#[test]
fn an_spki_of_another_family_or_malformed_is_no_key_value() {
    // Ed25519 has no XMLDSig KeyValue form; garbage is no SPKI at all.
    let ed25519 = [
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00, 0x19, 0xbf, 0x44,
        0x09, 0x69, 0x84, 0xcd, 0xfe, 0x85, 0x41, 0xba, 0xc1, 0x67, 0xdc, 0x3b, 0x96, 0xc8, 0x50,
        0x86, 0xaa, 0x30, 0xb6, 0xb6, 0xcb, 0x0c, 0x5c, 0x38, 0xad, 0x70, 0x31, 0x66, 0xe1,
    ];
    for bytes in [&ed25519[..], &[0x30, 0x00][..], &[][..]] {
        assert!(matches!(
            KeyValueInfo::from_spki_der(bytes, &ResourcePolicy::default()),
            Err(KeyResolutionError::InvalidPublicKey)
        ));
    }
}

#[test]
fn a_node_that_is_no_element_is_no_key_value() {
    // A text node or the document node has an empty name; read as an
    // unsupported key value, a caller skipping those would skip malformed
    // input in silence.
    let doc = crate::Document::parse("<r>text</r>").expect("a document");
    let text = doc.root_element().first_child().expect("a text node");
    for node in [text, doc.root()] {
        assert!(matches!(
            crate::xmldsig::parse_key_value_child(
                node,
                &ResourcePolicy::default(),
                crate::policy::DhKeyValueGroup::Specification
            ),
            Err(crate::xmldsig::ParseError::InvalidStructure(_))
        ));
    }
}

/// A DH key value of group `(p, q, g)`, with a public value of its own.
fn dh(p: &[u8], q: Option<&[u8]>, g: &[u8]) -> KeyValueInfo {
    KeyValueInfo::Dh {
        p: Some(p.to_vec()),
        q: q.map(<[u8]>::to_vec),
        generator: Some(g.to_vec()),
        public: vec![7],
        seed: None,
        pgen_counter: None,
    }
}

#[test]
fn a_dh_peer_is_admitted_only_in_the_agreeing_keys_group() {
    // The agreeing key fixes the group and the subgroup order the peer's
    // public value is checked in: a peer value must name the same P and
    // Generator, and a Q only when it is that order. A peer value without
    // Q, which only libxmlsec1's reading yields, is of the key's group when
    // its P and Generator are. Leading zero octets carry no value.
    let mine = dh(&[0x17], Some(&[0x0b]), &[0x02]);
    assert!(mine.admits_dh_peer(&dh(&[0x17], Some(&[0x0b]), &[0x02])));
    assert!(mine.admits_dh_peer(&dh(&[0x00, 0x17], None, &[0x02])));
    assert!(!mine.admits_dh_peer(&dh(&[0x17], Some(&[0x05]), &[0x02])));
    assert!(!mine.admits_dh_peer(&dh(&[0x13], None, &[0x02])));
    assert!(!mine.admits_dh_peer(&dh(&[0x17], None, &[0x03])));
    // A key without its own order cannot check a peer's value.
    assert!(!dh(&[0x17], None, &[0x02]).admits_dh_peer(&mine));
    // Only DH values have a group.
    let rsa = KeyValueInfo::Rsa {
        modulus: vec![0xc5],
        exponent: vec![3],
    };
    assert!(!mine.admits_dh_peer(&rsa));
}

#[test]
fn a_dh_key_value_without_q_follows_the_group_reading() {
    // XML Encryption 1.1 section 5.6.1 keeps P, Q and Generator together;
    // libxmlsec1 reads Q as optional beside P and Generator. Either reading
    // refuses P without Generator, and a Q without P.
    use crate::policy::DhKeyValueGroup::{Libxmlsec1, Specification};
    const ENC: &str = "http://www.w3.org/2001/04/xmlenc#";
    let read = |children: &str, group| {
        let xml =
            format!("<DHKeyValue xmlns=\"{ENC}\">{children}<Public>AQID</Public></DHKeyValue>");
        let doc = crate::Document::parse(&xml).expect("a key value");
        crate::xmldsig::parse_key_value_child(doc.root_element(), &ResourcePolicy::default(), group)
    };
    let without_q = "<P>AQID</P><Generator>AQID</Generator>";
    assert!(read(without_q, Specification).is_err());
    assert!(matches!(
        read(without_q, Libxmlsec1),
        Ok(KeyValueInfo::Dh {
            p: Some(_),
            q: None,
            generator: Some(_),
            ..
        })
    ));
    let complete = "<P>AQID</P><Q>AQID</Q><Generator>AQID</Generator>";
    for group in [Specification, Libxmlsec1] {
        assert!(read(complete, group).is_ok(), "{group:?}");
        assert!(read("", group).is_ok(), "{group:?}");
        assert!(read("<P>AQID</P>", group).is_err(), "{group:?}");
        assert!(read("<Q>AQID</Q>", group).is_err(), "{group:?}");
    }
}

#[test]
fn key_value_components_past_the_resource_limit_are_refused() {
    // The components of a key value are one embedded resource: an RSA, DSA or
    // EC key whose components decode past the per-resource limit is refused
    // by the policy before it is decoded, not read as a key; at the limit it
    // is read.
    const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
    const DSIG11: &str = "http://www.w3.org/2009/xmldsig11#";
    // An uncompressed P-256 point: 0x04 and 64 coordinate octets.
    let point = format!("BA{}=", "A".repeat(85));
    let cases = [
        (
            format!(
                "<RSAKeyValue xmlns=\"{DS}\"><Modulus>{}</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>",
                "AQID".repeat(8)
            ),
            24 + 3,
        ),
        (
            format!(
                "<DSAKeyValue xmlns=\"{DS}\"><P>AQID</P><Q>AQID</Q><G>AQID</G><Y>{}</Y></DSAKeyValue>",
                "AQID".repeat(4)
            ),
            9 + 12,
        ),
        (
            format!(
                "<ECKeyValue xmlns=\"{DSIG11}\"><NamedCurve URI=\"urn:oid:1.2.840.10045.3.1.7\"/><PublicKey>{point}</PublicKey></ECKeyValue>"
            ),
            65,
        ),
    ];
    for (xml, decoded) in cases {
        let doc = crate::Document::parse(&xml).expect("a key value");
        let mut resources = ResourcePolicy {
            max_external_resource_bytes: decoded - 1,
            ..ResourcePolicy::default()
        };
        assert!(
            matches!(
                crate::xmldsig::parse_key_value_child(
                    doc.root_element(),
                    &resources,
                    crate::policy::DhKeyValueGroup::Specification
                ),
                Err(crate::xmldsig::ParseError::Policy(
                    crate::policy::PolicyViolation::ResourceLimitExceeded { resource, .. }
                )) if resource == crate::policy::resource_name::EXTERNAL_RESOURCE_BYTES
            ),
            "{xml}"
        );
        resources.max_external_resource_bytes = decoded;
        let read = crate::xmldsig::parse_key_value_child(
            doc.root_element(),
            &resources,
            crate::policy::DhKeyValueGroup::Specification,
        );
        assert!(
            matches!(
                read,
                Ok(KeyValueInfo::Rsa { .. } | KeyValueInfo::Dsa { .. } | KeyValueInfo::Ec { .. })
            ),
            "{xml}: {read:?}"
        );
    }
}
