//! ETSI TS 119 612 Annex B.1 signature profile of a trusted list, checked by
//! `structured-xades` over the facts this adapter reads from the verified
//! session: no second parse and no second verification.

#![cfg(feature = "produce")]

use std::sync::Arc;

use structured_asn1::memory::{Memory, MemoryAccount};
use structured_asn1::{Encoding, Limits, Parser};
use structured_pkix::Certificate;
use structured_xades::trusted_list::Element;
use structured_xades::trusted_list::profile::{
    self, KeyInfoValue, Operator, ProfileXml, Reference,
};
use structured_xades::xml::{Access, Xml};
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

/// The first `ds:{local}` child of `parent`.
fn child(
    access: &Access<'_, Document<'_, '_, '_, '_, Memory>, Memory>,
    parent: NodeIdentity,
    local: &str,
) -> Result<NodeIdentity, Failure> {
    for node in access.children(parent) {
        let node = node.map_err(|error| format!("{error:?}"))?;
        if access
            .has_name(
                node,
                structured_xades::xml::Name {
                    namespace: DS,
                    local,
                },
            )
            .map_err(|error| format!("{error:?}"))?
        {
            return Ok(node);
        }
    }
    Err(format!("no ds:{local} child").into())
}
