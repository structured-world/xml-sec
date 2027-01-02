//! ETSI TS 119 612 Annex B.1 signature profile of a trusted list, checked by
//! `structured-xades` over the facts this adapter reads from the verified
//! session: no second parse and no second verification.

#![cfg(feature = "produce")]

use std::sync::Arc;

use structured_asn1::memory::{Memory, MemoryAccount};
use structured_asn1::{Encoding, Limits, Parser};
use structured_pkix::Certificate;
use structured_xades::reference::LexicalSource;
use structured_xades::scalar::{TextValue, TextXml};
use structured_xades::trusted_list::profile::{
    self, KeyInfoValue, Operator, ProfileXml, Reference,
};
use structured_xades::trusted_list::{AuthenticatedXml, Coverage, Element};
use structured_xades::xml::{Access, Name, Xml};
use xml_sec::XmlDocument;
use xml_sec::c14n::{C14nAlgorithm, C14nMode};
use xml_sec::document::NodeIdentity;
use xml_sec::policy::{Instant, SigningPolicy, VerificationPolicy};
use xml_sec::xmldsig::{
    DefaultKeyResolver, DigestAlgorithm, KeyResolverConfig, RsaSigningKey, SignatureAlgorithm,
    VerificationRequest, VerifiedSession, VerifyContext, with_verified_request,
};
use xml_sec_xades::properties::Properties;
use xml_sec_xades::{
    Assessment, DataObject, Document, Envelope, Placement, Prefixes, Request, Requirements, Signer,
    create,
};

const ROOT: &[u8] = include_bytes!("fixtures/creation/root.der");
const INTERMEDIATE: &[u8] = include_bytes!("fixtures/creation/intermediate.der");
const SIGNER: &[u8] = include_bytes!("fixtures/creation/signer.der");
const KEY: &str = include_str!("fixtures/creation/signer.key");
const DS: &str = "http://www.w3.org/2000/09/xmldsig#";

type Failure = Box<dyn std::error::Error>;

/// A `structured-xades` refusal, which carries `Debug` but not `Error`.
fn refused(error: impl std::fmt::Debug) -> Failure {
    format!("{error:?}").into()
}

fn account() -> Memory {
    Memory::new(Arc::new(MemoryAccount::new(1 << 24, 1 << 30)))
}

fn verification_policy() -> VerificationPolicy {
    let mut policy = VerificationPolicy::default();
    policy.key_trust.verify_x509_chains = true;
    // Inside every fixture certificate's validity (2026-01-01 to 2045-01-01).
    policy.key_trust.verification_time = Instant::new(500_000 * 3600, 0);
    policy
}

/// Trusts the fixture root and finds the intermediate by lookup, so the
/// signature's `X509Data` carries only the signer's certificate.
fn resolver() -> DefaultKeyResolver {
    DefaultKeyResolver::new(KeyResolverConfig {
        trusted_certs: vec![ROOT.to_vec()],
        lookup_certs: vec![INTERMEDIATE.to_vec()],
        ..KeyResolverConfig::default()
    })
}

/// A national trusted list signed by the scheme operator with `envelope`,
/// its signature the list's last direct child (TS 119 612 V2.4.1 B.1.0).
fn signed_list(envelope: Envelope) -> Result<XmlDocument, Failure> {
    let list = Element::TrustServiceStatusList.name();
    let mut document = XmlDocument::parse(format!(
        "<tsl:{local} xmlns:tsl=\"{namespace}\" TSLTag=\"http://uri.etsi.org/19612/TSLTag\">\
         <tsl:SchemeInformation><tsl:TSLVersionIdentifier>6</tsl:TSLVersionIdentifier>\
         </tsl:SchemeInformation></tsl:{local}>",
        local = list.local,
        namespace = list.namespace,
    ))?;
    let key = RsaSigningKey::from_pkcs8_pem(KEY)?;
    let policy = SigningPolicy::default();
    let signer = Signer {
        key: &key,
        provider: xml_sec::provider::default_provider(),
        policy: &policy,
        chain: &[SIGNER],
        method: SignatureAlgorithm::RsaSha256,
        digest: DigestAlgorithm::Sha256,
        canonicalization: C14nAlgorithm::new(C14nMode::Exclusive1_0, false),
        prefixes: Prefixes::default(),
    };
    let resolver = resolver();
    let context = VerifyContext::new()
        .policy(verification_policy())
        .key_resolver(&resolver);
    let request = VerificationRequest::default();
    create(
        &mut document,
        &signer,
        Request {
            id: "operator",
            signing_time: "2026-10-18T12:00:00Z",
            objects: vec![DataObject::Document {
                mime_type: "text/xml",
                envelope,
            }],
            placement: Placement::DocumentEnd,
            resources: None,
            id_attributes: &[],
            properties: Properties::default(),
        },
        &Assessment {
            context: &context,
            request: &request,
            certificates: &[ROOT, INTERMEDIATE],
        },
        &account(),
    )?;
    Ok(document)
}

fn certificate_parser() -> Parser {
    Parser::new(
        Encoding::Der,
        Limits {
            max_depth: 64,
            max_elements: 1 << 20,
            max_element_length: u64::MAX,
            max_work: 1 << 24,
        },
        account(),
    )
}

/// Run `check` over the verified list with its operator signature.
fn with_list<R>(
    document: &XmlDocument,
    check: impl FnOnce(&VerifiedSession<'_, '_, '_, Memory>, NodeIdentity) -> Result<R, Failure>,
) -> Result<R, Failure> {
    with_list_under(document, verification_policy(), check)
}

/// [`with_list`] verified under `policy`.
fn with_list_under<R>(
    document: &XmlDocument,
    policy: VerificationPolicy,
    check: impl FnOnce(&VerifiedSession<'_, '_, '_, Memory>, NodeIdentity) -> Result<R, Failure>,
) -> Result<R, Failure> {
    let resolver = resolver();
    let context = VerifyContext::new().policy(policy).key_resolver(&resolver);
    let mut outcome = None;
    with_verified_request(
        document,
        &context,
        &VerificationRequest::default(),
        &account(),
        |session| {
            let signature = session.view().node_for_id("operator", &[]).ok_or(
                xml_sec::xmldsig::DsigError::InvalidRequest {
                    reason: "the operator signature has its ID",
                },
            )?;
            outcome = Some(check(&session, signature));
            Ok(())
        },
    )?;
    outcome.ok_or_else(|| refused("the check did not run"))?
}

#[test]
fn an_enveloped_list_passes_with_annex_b_coverage_and_a_bound_operator() -> Result<(), Failure> {
    // TS 119 612 V2.4.1 B.1.0 and B.1.1: exclusive SignedInfo C14N, one
    // URI="" reference with the enveloped-signature then exclusive C14N
    // transforms, whose coverage excludes only the operator signature, and a
    // SigningCertificateV2 bound to the KeyInfo certificate.
    let document = signed_list(Envelope::Enveloped)?;
    with_list(&document, |session, signature| {
        let xml = Document::new(session);
        let work = account();
        let access = Access::new(&xml, xml.snapshot(), &work);
        let prepared =
            structured_xades::prepare::prepare(&access, signature, Requirements::Basic, None)
                .map_err(refused)?;
        let parser = certificate_parser();
        let certificate = Certificate::read(&parser, SIGNER, 0).map_err(refused)?;
        let checked = structured_xades::certificate::check(
            &xml,
            prepared.bound(),
            prepared.certificates(),
            &certificate,
            &xml,
            &work,
        )
        .map_err(refused)?;
        let root = session.view().root_element();
        let report = profile::check(&access, root, signature, Some(&checked)).map_err(refused)?;
        assert!(report.matches_b_1_0());
        assert!(report.has_usable_coverage());
        assert!(matches!(
            report.reference(),
            Reference::Match {
                enveloped: true,
                ..
            }
        ));
        assert!(matches!(report.operator(), Operator::Bound(_)));
        Ok(())
    })
}

#[test]
fn an_xpath_filtered_list_reports_no_usable_coverage() -> Result<(), Failure> {
    // An XPath filter that removes every signature is arbitrary transformed
    // data: the reference names other transforms, and the adapter reports no
    // enveloped coverage for it even when asked directly.
    let document = signed_list(Envelope::ExcludingSignatures)?;
    with_list(&document, |session, signature| {
        let xml = Document::new(session);
        let work = account();
        let access = Access::new(&xml, xml.snapshot(), &work);
        let root = session.view().root_element();
        let report = profile::check(&access, root, signature, None).map_err(refused)?;
        let Reference::Transforms(reference) = report.reference() else {
            return Err(format!("expected other transforms, got {:?}", report.reference()).into());
        };
        assert!(!report.has_usable_coverage());
        assert!(!xml.enveloped_coverage(xml.snapshot(), signature, reference, &work)?);
        Ok(())
    })
}

#[test]
fn the_enveloped_reference_alone_has_coverage_and_a_foreign_one_is_refused() -> Result<(), Failure>
{
    // Coverage is answered only for a SignedInfo reference of the selected
    // signature; the signature's own node is no such reference.
    let document = signed_list(Envelope::Enveloped)?;
    with_list(&document, |session, signature| {
        let xml = Document::new(session);
        let work = account();
        let access = Access::new(&xml, xml.snapshot(), &work);
        let root = session.view().root_element();
        let report = profile::check(&access, root, signature, None).map_err(refused)?;
        let Reference::Match { node, .. } = report.reference() else {
            return Err("the enveloped reference matches".into());
        };
        assert!(xml.enveloped_coverage(xml.snapshot(), signature, node, &work)?);
        assert!(matches!(
            xml.enveloped_coverage(xml.snapshot(), signature, signature, &work),
            Err(xml_sec_xades::Error::ForeignReference)
        ));
        let document_root = xml.document_root(xml.snapshot(), &work)?;
        assert_eq!(document_root.element, root);
        assert_eq!(document_root.document, session.view().root());
        Ok(())
    })
}

#[test]
fn a_signature_without_an_outcome_still_refuses_a_foreign_reference() -> Result<(), Failure> {
    // When verification ends in a processing error there is no coverage to
    // report, so the signature's own Reference reads as uncovered; a node
    // that is no SignedInfo Reference of it is refused all the same.
    let document = signed_list(Envelope::Enveloped)?;
    let mut policy = verification_policy();
    policy.resources.max_x509_work = 0;
    with_list_under(&document, policy, |session, signature| {
        assert!(
            session
                .evidence()
                .signatures()
                .iter()
                .any(|entry| entry.identity() == signature && entry.result().is_err()),
            "the operator signature ends in a processing error"
        );
        let xml = Document::new(session);
        let work = account();
        let access = Access::new(&xml, xml.snapshot(), &work);
        let reference = child(
            &access,
            child(&access, signature, "SignedInfo")?,
            "Reference",
        )?;
        let snapshot = xml.snapshot();
        assert!(!xml.enveloped_coverage(snapshot, signature, reference, &work)?);
        assert!(matches!(
            xml.enveloped_coverage(snapshot, signature, signature, &work),
            Err(xml_sec_xades::Error::ForeignReference)
        ));
        Ok(())
    })
}

#[test]
fn the_key_info_certificate_matches_its_signer_and_mismatches_another() -> Result<(), Failure> {
    // B.1.1 compares the written KeyInfo values with the checked operator
    // certificate: the same certificate agrees, another contradicts it.
    let document = signed_list(Envelope::Enveloped)?;
    with_list(&document, |session, signature| {
        let xml = Document::new(session);
        let work = account();
        let access = Access::new(&xml, xml.snapshot(), &work);
        let mut node = signature;
        for local in ["KeyInfo", "X509Data", "X509Certificate"] {
            node = child(&access, node, local)?;
        }
        let parser = certificate_parser();
        let signer = Certificate::read(&parser, SIGNER, 0)?;
        let other = Certificate::read(&parser, INTERMEDIATE, 0)?;
        let snapshot = xml.snapshot();
        assert_eq!(
            xml.key_info_value(snapshot, node, &signer, &work)?,
            KeyInfoValue::Matches
        );
        assert_eq!(
            xml.key_info_value(snapshot, node, &other, &work)?,
            KeyInfoValue::Mismatch
        );
        Ok(())
    })
}

#[test]
fn a_certificate_whose_parser_is_spent_is_not_compared() -> Result<(), Failure> {
    // ProfileXml::key_info_value joins the certificate's producing execution
    // with the current one: once the parser that read the certificate has no
    // work left, comparing its data is refused, even though the current
    // operation could afford it.
    use structured_asn1::memory::Work;
    let document = signed_list(Envelope::Enveloped)?;
    with_list(&document, |session, signature| {
        let xml = Document::new(session);
        let work = account();
        let access = Access::new(&xml, xml.snapshot(), &work);
        let mut node = signature;
        for local in ["KeyInfo", "X509Data", "X509Certificate"] {
            node = child(&access, node, local)?;
        }
        let parser = certificate_parser();
        let signer = Certificate::read(&parser, SIGNER, 0)?;
        let spare = account();
        let producing = signer.execution_in(&spare);
        let left = u64::try_from(producing.work_remaining())?;
        producing.charge_work(left)?;
        let answered = xml.key_info_value(xml.snapshot(), node, &signer, &work);
        assert!(
            matches!(
                answered,
                Err(xml_sec_xades::Error::Verification(
                    xml_sec::xmldsig::DsigError::SharedExecution(
                        structured_asn1::memory::MemoryError::WorkExceeded
                    )
                ))
            ),
            "a spent certificate answered {answered:?}"
        );
        Ok(())
    })
}

#[test]
fn a_list_is_covered_only_under_its_own_valid_signature() -> Result<(), Failure> {
    let coverage = |document: &XmlDocument, policy: VerificationPolicy, selected: bool| {
        with_list_under(document, policy, |session, signature| {
            let mut xml = Document::new(session);
            if selected {
                xml = xml.with_list_signature(signature);
            }
            let root = session.view().root_element();
            let work = account();
            let access = Access::new(&xml, xml.snapshot(), &work);
            let list = Element::TrustServiceStatusList.name();
            let inner = child_of_name(&access, root, list.namespace, "SchemeInformation")?;
            // Part of the list is not what the reference names.
            assert_eq!(
                xml.trusted_list_coverage(xml.snapshot(), inner, &work)?,
                Coverage::Uncovered
            );
            let found = xml.trusted_list_coverage(xml.snapshot(), root, &work)?;
            Ok(match found {
                Coverage::Enveloped(excluded) => excluded == signature,
                Coverage::Uncovered => false,
                other => return Err(refused(other)),
            })
        })
    };
    let document = signed_list(Envelope::Enveloped)?;
    assert!(coverage(&document, verification_policy(), true)?);
    // No signature is selected by being in the document.
    assert!(!coverage(&document, verification_policy(), false)?);
    // What an XPath filter leaves is not the list.
    let filtered = signed_list(Envelope::ExcludingSignatures)?;
    assert!(!coverage(&filtered, verification_policy(), true)?);
    // A changed list, and a signature without an outcome.
    let changed = document.as_xml().replace("Identifier>6<", "Identifier>5<");
    assert!(!coverage(
        &XmlDocument::parse(changed)?,
        verification_policy(),
        true
    )?);
    let mut policy = verification_policy();
    policy.resources.max_x509_work = 0;
    assert!(!coverage(&document, policy, true)?);
    Ok(())
}

#[test]
fn text_is_read_as_written_and_a_date_time_as_its_instant() -> Result<(), Failure> {
    let signed = signed_list(Envelope::Enveloped)?;
    let text = "Identifier> 6\n<";
    let xml = signed.as_xml().replace("Identifier>6<", text);
    with_list(&XmlDocument::parse(xml)?, |session, signature| {
        let xml = Document::new(session);
        let work = account();
        let access = Access::new(&xml, xml.snapshot(), &work);
        let root = session.view().root_element();
        let tsl = Element::TrustServiceStatusList.name().namespace;
        let scheme = child_of_name(&access, root, tsl, "SchemeInformation")?;
        let version = child_of_name(&access, scheme, tsl, "TSLVersionIdentifier")?;
        let read = |node, source| {
            xml.with_text(xml.snapshot(), node, source, &work, |value| {
                Ok::<_, std::convert::Infallible>(match value {
                    TextValue::Present(text) => Ok(text.to_owned()),
                    TextValue::ComplexContent => Err("elements"),
                    TextValue::Absent => Err("absent"),
                })
            })
            .map_err(refused)
        };
        let attribute = |local| {
            LexicalSource::Attribute(Name {
                namespace: "",
                local,
            })
        };
        assert_eq!(
            read(version, LexicalSource::SimpleContent)?,
            Ok(" 6\n".to_owned())
        );
        assert_eq!(read(scheme, LexicalSource::SimpleContent)?, Err("elements"));
        assert_eq!(
            read(root, attribute("TSLTag"))?,
            Ok("http://uri.etsi.org/19612/TSLTag".to_owned())
        );
        assert_eq!(read(root, attribute("Id"))?, Err("absent"));

        // 2026-10-18T12:00:00Z, and a value that is no dateTime.
        let mut time = child(&access, signature, "Object")?;
        for local in [
            "QualifyingProperties",
            "SignedProperties",
            "SignedSignatureProperties",
            "SigningTime",
        ] {
            time = child_of_name(&access, time, "http://uri.etsi.org/01903/v1.3.2#", local)?;
        }
        assert_eq!(
            xml.instant(time, &work)?,
            structured_pkix::temporal::Instant::new(1_792_324_800, 0)
        );
        assert_eq!(xml.instant(version, &work)?, None);
        Ok(())
    })
}

/// The signer certificate's details, as `X509Data` reads them.
fn signer_details() -> Result<xml_sec::xmldsig::ParsedX509Certificate, Failure> {
    use xml_sec::xmldsig::{KeyInfoSource, parse_key_info};
    let xml = format!(
        "<KeyInfo xmlns=\"{DS}\"><X509Data><X509Certificate>{}</X509Certificate></X509Data></KeyInfo>",
        structured_base64::STANDARD.encode(SIGNER)?
    );
    let document = xml_sec::XmlDomDocument::parse(&xml)?;
    match parse_key_info(document.root_element())?
        .sources
        .into_iter()
        .next()
    {
        Some(KeyInfoSource::X509Data(mut data)) => Ok(data.parsed_certificates.remove(0)),
        _ => Err("no certificate parsed".into()),
    }
}

/// The signed list with the signer's `X509SKI` added after its
/// `X509Certificate`. `KeyInfo` is outside every signed reference, so the
/// signature still verifies.
fn naming_the_signer_by_ski() -> Result<XmlDocument, Failure> {
    let signed = signed_list(Envelope::Enveloped)?;
    let xml = signed.as_xml();
    // The last `X509Certificate>` closes the only certificate entry.
    let closing = xml.rfind("X509Certificate>").and_then(|name| {
        let open = xml[..name].rfind("</")?;
        Some((name + "X509Certificate>".len(), &xml[open + 2..name]))
    });
    let Some((at, prefix)) = closing else {
        return Err("the signature writes one X509Certificate".into());
    };
    let ski = signer_details()?
        .subject_key_identifier
        .ok_or("the signer has an SKI")?;
    let ski = structured_base64::STANDARD.encode(&ski)?;
    Ok(XmlDocument::parse(format!(
        "{}<{prefix}X509SKI>{ski}</{prefix}X509SKI>{}",
        &xml[..at],
        &xml[at..]
    ))?)
}

#[test]
fn the_key_info_ski_matches_its_signer_and_mismatches_another() -> Result<(), Failure> {
    // B.1.1 also names the operator certificate by its SKI: the signer's SKI
    // agrees, another certificate's contradicts it.
    let document = naming_the_signer_by_ski()?;
    with_list(&document, |session, signature| {
        let xml = Document::new(session);
        let work = account();
        let access = Access::new(&xml, xml.snapshot(), &work);
        let data = child(&access, child(&access, signature, "KeyInfo")?, "X509Data")?;
        let ski = child(&access, data, "X509SKI")?;
        let parser = certificate_parser();
        let signer = Certificate::read(&parser, SIGNER, 0)?;
        let other = Certificate::read(&parser, INTERMEDIATE, 0)?;
        let snapshot = xml.snapshot();
        assert_eq!(
            xml.key_info_value(snapshot, ski, &signer, &work)?,
            KeyInfoValue::Matches
        );
        assert_eq!(
            xml.key_info_value(snapshot, ski, &other, &work)?,
            KeyInfoValue::Mismatch
        );
        Ok(())
    })
}

#[test]
fn an_entry_verification_did_not_read_is_unchecked() -> Result<(), Failure> {
    // Verified with a caller-supplied key, the signature's KeyInfo was never
    // read: its certificate entry proves nothing about the operator
    // certificate, so the profile sees Unchecked, never Mismatch.
    use xml_sec::xmldsig::{SignatureAlgorithm, VerificationKey};
    let document = signed_list(Envelope::Enveloped)?;
    let key = VerificationKey {
        algorithm: SignatureAlgorithm::RsaSha256,
        public_key_bytes: signer_details()?.subject_public_key_info,
        certificate_der: None,
        name: None,
    };
    let context = VerifyContext::new().key(&key);
    with_verified_request(
        &document,
        &context,
        &VerificationRequest::default(),
        &account(),
        |session| {
            let signature = session.view().node_for_id("operator", &[]).ok_or(
                xml_sec::xmldsig::DsigError::InvalidRequest {
                    reason: "the operator signature has its ID",
                },
            )?;
            let xml = Document::new(&session);
            let work = account();
            let access = Access::new(&xml, xml.snapshot(), &work);
            let mut node = signature;
            for local in ["KeyInfo", "X509Data", "X509Certificate"] {
                node = child(&access, node, local).map_err(|_| {
                    xml_sec::xmldsig::DsigError::InvalidRequest {
                        reason: "the signature writes its certificate",
                    }
                })?;
            }
            let parser = certificate_parser();
            let signer = Certificate::read(&parser, SIGNER, 0).map_err(|_| {
                xml_sec::xmldsig::DsigError::InvalidRequest {
                    reason: "the signer certificate reads",
                }
            })?;
            let answered = xml.key_info_value(xml.snapshot(), node, &signer, &work);
            assert!(
                matches!(answered, Ok(KeyInfoValue::Unchecked)),
                "an unread entry answered {answered:?}"
            );
            Ok(())
        },
    )?;
    Ok(())
}

/// The first `ds:{local}` child of `parent`.
fn child(
    access: &Access<'_, Document<'_, '_, '_, '_, Memory>, Memory>,
    parent: NodeIdentity,
    local: &str,
) -> Result<NodeIdentity, Failure> {
    child_of_name(access, parent, DS, local)
}

/// The first `local` child of `parent` in `namespace`.
fn child_of_name(
    access: &Access<'_, Document<'_, '_, '_, '_, Memory>, Memory>,
    parent: NodeIdentity,
    namespace: &str,
    local: &str,
) -> Result<NodeIdentity, Failure> {
    for node in access.children(parent) {
        let node = node.map_err(|error| format!("{error:?}"))?;
        if access
            .has_name(node, Name { namespace, local })
            .map_err(|error| format!("{error:?}"))?
        {
            return Ok(node);
        }
    }
    Err(format!("no {local} child").into())
}
