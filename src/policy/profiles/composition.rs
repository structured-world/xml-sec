use super::{PolicySet, PolicyValidity, SignatureConstraints, configuration};
use crate::policy::{
    AbsentPrefixList, CertificateSignatureAlgorithms, DetachedDigestAttestation, DsaKeyPolicy,
    EmptyDigestInput, EmptyX509Values, ExternalResourceFragments, HmacPolicy,
    KemContentAuthentication, KemSignatureTrust, KeyDerivationAlgorithm, KeyEstablishmentPolicy,
    KeySourcePolicy, KeyTrustPolicy, ManifestProcessing, OcspResponderByKey, PolicyViolation,
    ResourcePolicy, RsaKeyPolicy, RsaPssPermission, SigningPolicy, StreamingSourceReplay,
    TimestampTokenEncoding, TransformPolicy, TrustAnchorSigner, UriPolicy, VerificationPolicy,
    VerificationTrustMode, XadesSyntax, XmlInputPolicy,
};
#[cfg(feature = "xmlenc")]
use crate::policy::{
    DecryptionPolicy, EncryptionPolicy, OaepDigestAlgorithm, ReferenceListAssociation,
    check_content_algorithm,
};
use crate::xmldsig::UriTypeSet;
use alloc::collections::BTreeSet;

impl PolicySet {
    pub(super) fn intersect(&self, other: &Self) -> Result<Self, PolicyViolation> {
        Ok(Self {
            verification: intersect_operation(
                self.verification.as_ref(),
                other.verification.as_ref(),
                verification,
            )?,
            signing: intersect_operation(self.signing.as_ref(), other.signing.as_ref(), signing)?,
            #[cfg(feature = "xmlenc")]
            encryption: intersect_operation(
                self.encryption.as_ref(),
                other.encryption.as_ref(),
                encryption,
            )?,
            #[cfg(feature = "xmlenc")]
            decryption: intersect_operation(
                self.decryption.as_ref(),
                other.decryption.as_ref(),
                decryption,
            )?,
        })
    }

    pub(super) fn bind_authorization(
        &mut self,
        grant: &PolicyValidity,
        prior: &Self,
    ) -> Result<(), PolicyViolation> {
        fn bind<T>(
            policy: &mut Option<T>,
            prior: Option<&T>,
            grant: &PolicyValidity,
            field: impl Fn(&mut T) -> &mut Option<PolicyValidity>,
            read: impl Fn(&T) -> &Option<PolicyValidity>,
        ) -> Result<(), PolicyViolation> {
            if let Some(policy) = policy {
                let mut validity = grant.clone();
                for inherited in [read(policy).as_ref(), prior.and_then(|p| read(p).as_ref())]
                    .into_iter()
                    .flatten()
                {
                    validity.not_before = validity.not_before.max(inherited.not_before);
                    validity.expires_at = validity.expires_at.min(inherited.expires_at);
                }
                validity.validate_now()?;
                *field(policy) = Some(validity);
            }
            Ok(())
        }
        bind(
            &mut self.verification,
            prior.verification.as_ref(),
            grant,
            |p| &mut p.validity,
            |p| &p.validity,
        )?;
        bind(
            &mut self.signing,
            prior.signing.as_ref(),
            grant,
            |p| &mut p.validity,
            |p| &p.validity,
        )?;
        #[cfg(feature = "xmlenc")]
        {
            bind(
                &mut self.encryption,
                prior.encryption.as_ref(),
                grant,
                |p| &mut p.validity,
                |p| &p.validity,
            )?;
            bind(
                &mut self.decryption,
                prior.decryption.as_ref(),
                grant,
                |p| &mut p.validity,
                |p| &p.validity,
            )?;
        }
        Ok(())
    }
}

fn intersect_operation<T>(
    a: Option<&T>,
    b: Option<&T>,
    merge: impl Fn(&T, &T) -> Result<T, PolicyViolation>,
) -> Result<Option<T>, PolicyViolation> {
    match (a, b) {
        (Some(a), Some(b)) => merge(a, b).map(Some),
        _ => Ok(None),
    }
}

// None has field-specific default semantics. In particular it does NOT grant
// every legacy/experimental method. Ask the existing enforcement core instead
// of maintaining another algorithm permission table here.
fn algorithms<T: Copy + Ord>(
    a: Option<&BTreeSet<T>>,
    b: Option<&BTreeSet<T>>,
    accepts_a: impl Fn(T) -> bool,
    accepts_b: impl Fn(T) -> bool,
) -> Option<BTreeSet<T>> {
    if a.is_none() && b.is_none() {
        return None;
    }
    Some(
        a.into_iter()
            .chain(b)
            .flat_map(|set| set.iter())
            .copied()
            .filter(|value| accepts_a(*value) && accepts_b(*value))
            .collect(),
    )
}

fn set<T: Clone + Ord>(a: &BTreeSet<T>, b: &BTreeSet<T>) -> BTreeSet<T> {
    a.intersection(b).cloned().collect()
}

fn optional_set<T: Clone + Ord>(
    a: Option<&BTreeSet<T>>,
    b: Option<&BTreeSet<T>>,
) -> Option<BTreeSet<T>> {
    match (a, b) {
        (Some(a), Some(b)) => Some(set(a, b)),
        (Some(values), None) | (None, Some(values)) => Some(values.clone()),
        (None, None) => None,
    }
}

fn equal<T: Copy + Eq>(a: T, b: T) -> Result<T, PolicyViolation> {
    if a != b {
        return Err(configuration(
            "policy layers select incompatible interpretation semantics",
        ));
    }
    Ok(a)
}

fn signature_constraints(
    a: SignatureConstraints,
    b: SignatureConstraints,
) -> Result<SignatureConstraints, PolicyViolation> {
    match (a, b) {
        (SignatureConstraints::General, value) | (value, SignatureConstraints::General) => {
            Ok(value)
        }
        _ => equal(a, b),
    }
}

fn validity(
    a: Option<&PolicyValidity>,
    b: Option<&PolicyValidity>,
) -> Result<Option<PolicyValidity>, PolicyViolation> {
    match (a, b) {
        (None, value) | (value, None) => Ok(value.cloned()),
        (Some(a), Some(b)) => {
            if a.authorization_id != b.authorization_id
                || a.authority != b.authority
                || a.reason != b.reason
            {
                return Err(configuration(
                    "distinct authorizations require an explicit replacement grant",
                ));
            }
            let mut result = a.clone();
            result.not_before = a.not_before.max(b.not_before);
            result.expires_at = a.expires_at.min(b.expires_at);
            result.validate_now()?;
            Ok(Some(result))
        }
    }
}

/// The narrower of two RSA-PSS family grants. Taking the lower level is an
/// intersection only because `RsaPssPermission::permits` admits a subset at
/// each lower level, digests that need their own permission included.
fn family(a: RsaPssPermission, b: RsaPssPermission) -> RsaPssPermission {
    match (a, b) {
        (RsaPssPermission::ExactOnly, _) | (_, RsaPssPermission::ExactOnly) => {
            RsaPssPermission::ExactOnly
        }
        (RsaPssPermission::SecureSupported, _) | (_, RsaPssPermission::SecureSupported) => {
            RsaPssPermission::SecureSupported
        }
        (RsaPssPermission::Sha1Supported, _) | (_, RsaPssPermission::Sha1Supported) => {
            RsaPssPermission::Sha1Supported
        }
        _ => RsaPssPermission::AllSupported,
    }
}

fn effective_family<T>(
    algorithms: Option<&BTreeSet<T>>,
    explicit: RsaPssPermission,
    default: RsaPssPermission,
) -> RsaPssPermission {
    if algorithms.is_none() {
        default
    } else {
        explicit
    }
}

fn hmac(a: HmacPolicy, b: HmacPolicy) -> HmacPolicy {
    HmacPolicy {
        minimum_key_bits: a.minimum_key_bits.max(b.minimum_key_bits),
        minimum_output_bits: a.minimum_output_bits.max(b.minimum_output_bits),
    }
}

fn rsa(a: RsaKeyPolicy, b: RsaKeyPolicy) -> RsaKeyPolicy {
    RsaKeyPolicy {
        minimum_modulus_bits: a.minimum_modulus_bits.max(b.minimum_modulus_bits),
    }
}
fn dsa(a: DsaKeyPolicy, b: DsaKeyPolicy) -> DsaKeyPolicy {
    DsaKeyPolicy {
        minimum_modulus_bits: a.minimum_modulus_bits.max(b.minimum_modulus_bits),
    }
}
fn uri_set(a: UriTypeSet, b: UriTypeSet) -> UriTypeSet {
    use crate::xmldsig::ExternalUriLocation::{Local, Remote};
    UriTypeSet::new(
        a.allows_empty() && b.allows_empty(),
        a.allows_same_document() && b.allows_same_document(),
        false,
    )
    .with_external_locations(
        a.allows_location(Local) && b.allows_location(Local),
        a.allows_location(Remote) && b.allows_location(Remote),
    )
}
fn uris(a: UriPolicy, b: UriPolicy) -> UriPolicy {
    UriPolicy {
        references: uri_set(a.references, b.references),
        retrieval_methods: uri_set(a.retrieval_methods, b.retrieval_methods),
        key_info_references: uri_set(a.key_info_references, b.key_info_references),
        stylesheet_resources: uri_set(a.stylesheet_resources, b.stylesheet_resources),
    }
}
fn transforms(
    a: &TransformPolicy,
    b: &TransformPolicy,
) -> Result<TransformPolicy, PolicyViolation> {
    Ok(TransformPolicy {
        allowed_algorithms: optional_set(
            a.allowed_algorithms.as_ref(),
            b.allowed_algorithms.as_ref(),
        ),
        // A layer's denial stands in every composition.
        denied_algorithms: a
            .denied_algorithms
            .union(&b.denied_algorithms)
            .cloned()
            .collect(),
        xpath_here_semantics: equal(a.xpath_here_semantics, b.xpath_here_semantics)?,
        same_document_id_semantics: equal(
            a.same_document_id_semantics,
            b.same_document_id_semantics,
        )?,
        // Dereferencing is a capability: a layer that refuses it keeps refusing.
        external_resource_fragments: if a.external_resource_fragments
            == ExternalResourceFragments::Refuse
            || b.external_resource_fragments == ExternalResourceFragments::Refuse
        {
            ExternalResourceFragments::Refuse
        } else {
            ExternalResourceFragments::Dereference
        },
        opc_relationship_edition: equal(a.opc_relationship_edition, b.opc_relationship_edition)?,
        relationship_target_mode_semantics: equal(
            a.relationship_target_mode_semantics,
            b.relationship_target_mode_semantics,
        )?,
        xslt_stylesheet_semantics: equal(a.xslt_stylesheet_semantics, b.xslt_stylesheet_semantics)?,
        // A layer that refuses empty digest input keeps refusing it.
        empty_digest_input: if a.empty_digest_input == EmptyDigestInput::Refuse
            || b.empty_digest_input == EmptyDigestInput::Refuse
        {
            EmptyDigestInput::Refuse
        } else {
            EmptyDigestInput::Accept
        },
        // Only signing generates a canonicalization; [`signing_transforms`]
        // requires the layers to agree on it.
        generated_canonicalization: a.generated_canonicalization,
    })
}
fn signing_transforms(
    a: &TransformPolicy,
    b: &TransformPolicy,
) -> Result<TransformPolicy, PolicyViolation> {
    Ok(TransformPolicy {
        generated_canonicalization: equal(
            a.generated_canonicalization,
            b.generated_canonicalization,
        )?,
        ..transforms(a, b)?
    })
}
fn manifests(a: ManifestProcessing, b: ManifestProcessing) -> ManifestProcessing {
    if a == ManifestProcessing::Process || b == ManifestProcessing::Process {
        ManifestProcessing::Process
    } else {
        ManifestProcessing::Ignore
    }
}
fn xml(a: XmlInputPolicy, b: XmlInputPolicy) -> Result<XmlInputPolicy, PolicyViolation> {
    Ok(XmlInputPolicy {
        allow_internal_dtd: a.allow_internal_dtd && b.allow_internal_dtd,
        key_names: equal(a.key_names, b.key_names)?,
        // An interpretation: the syntaxes read `;` differently.
        x509_name_syntax: equal(a.x509_name_syntax, b.x509_name_syntax)?,
        // An interpretation of the schema, not a restriction of one reading.
        dh_key_value_group: equal(a.dh_key_value_group, b.dh_key_value_group)?,
        // A restriction: refusing empty values is the stricter reading.
        empty_x509_values: if a.empty_x509_values == EmptyX509Values::Refuse
            || b.empty_x509_values == EmptyX509Values::Refuse
        {
            EmptyX509Values::Refuse
        } else {
            EmptyX509Values::Ignore
        },
        // A restriction: refusing the parameter is the stricter reading.
        absent_prefix_list: if a.absent_prefix_list == AbsentPrefixList::Refuse
            || b.absent_prefix_list == AbsentPrefixList::Refuse
        {
            AbsentPrefixList::Refuse
        } else {
            AbsentPrefixList::NoPrefix
        },
        // A permission: a layer that reads the source once keeps doing so.
        streaming_source_replay: if a.streaming_source_replay == StreamingSourceReplay::Forbid
            || b.streaming_source_replay == StreamingSourceReplay::Forbid
        {
            StreamingSourceReplay::Forbid
        } else {
            StreamingSourceReplay::AllowOnce
        },
    })
}

fn key_establishment(
    a: &KeyEstablishmentPolicy,
    b: &KeyEstablishmentPolicy,
) -> KeyEstablishmentPolicy {
    KeyEstablishmentPolicy {
        encapsulation_algorithms: set(&a.encapsulation_algorithms, &b.encapsulation_algorithms),
        kem_content_authentication: if a.kem_content_authentication
            == KemContentAuthentication::RequireAuthenticatedCipher
            || b.kem_content_authentication == KemContentAuthentication::RequireAuthenticatedCipher
        {
            KemContentAuthentication::RequireAuthenticatedCipher
        } else {
            KemContentAuthentication::ExternalAuthenticated
        },
        kem_signature_trust: if a.kem_signature_trust == KemSignatureTrust::RequireCryptographicOnly
            || b.kem_signature_trust == KemSignatureTrust::RequireCryptographicOnly
        {
            KemSignatureTrust::RequireCryptographicOnly
        } else {
            KemSignatureTrust::AcceptRecipientKey
        },
        agreement_algorithms: algorithms(
            a.agreement_algorithms.as_ref(),
            b.agreement_algorithms.as_ref(),
            |v| a.check_agreement(v).is_ok(),
            |v| b.check_agreement(v).is_ok(),
        ),
        derivation_algorithms: algorithms(
            a.derivation_algorithms.as_ref(),
            b.derivation_algorithms.as_ref(),
            |v| {
                a.derivation_algorithms
                    .as_ref()
                    .map_or(v != KeyDerivationAlgorithm::LegacyDh, |s| s.contains(&v))
            },
            |v| {
                b.derivation_algorithms
                    .as_ref()
                    .map_or(v != KeyDerivationAlgorithm::LegacyDh, |s| s.contains(&v))
            },
        ),
        digest_algorithms: algorithms(
            a.digest_algorithms.as_ref(),
            b.digest_algorithms.as_ref(),
            |v| a.check_derivation_digest(v).is_ok(),
            |v| b.check_derivation_digest(v).is_ok(),
        ),
        max_encapsulation_operations: a
            .max_encapsulation_operations
            .min(b.max_encapsulation_operations),
        max_hash_blocks: a.max_hash_blocks.min(b.max_hash_blocks),
        max_owned_bytes: a.max_owned_bytes.min(b.max_owned_bytes),
        max_dh_modulus_bits: a.max_dh_modulus_bits.min(b.max_dh_modulus_bits),
        minimum_dh_modulus_bits: a.minimum_dh_modulus_bits.max(b.minimum_dh_modulus_bits),
        minimum_dh_subgroup_bits: a.minimum_dh_subgroup_bits.max(b.minimum_dh_subgroup_bits),
        max_modular_work: a.max_modular_work.min(b.max_modular_work),
    }
}

fn resources(a: &ResourcePolicy, b: &ResourcePolicy) -> ResourcePolicy {
    // Exhaustive construction makes adding a resource field a compile-time
    // obligation to define its composition, rather than silently inherit it.
    macro_rules! minima { ($($field:ident),+ $(,)?) => { ResourcePolicy { $($field: a.$field.min(b.$field)),+ } }; }
    minima!(
        max_xml_nodes,
        max_xml_depth,
        max_xml_namespace_bindings,
        max_references,
        max_signatures,
        max_transforms_per_reference,
        max_xml_base_components,
        max_xml_base_resolution_bytes,
        max_canonicalized_bytes,
        max_external_resource_bytes,
        max_external_resource_total_bytes,
        max_detached_payload_bytes,
        max_detached_payload_total_bytes,
        max_encryption_plaintext_bytes,
        max_xml_document_bytes,
        max_xml_parse_work_bytes,
        max_streamed_document_bytes,
        max_streaming_work_bytes,
        max_streamed_markup_bytes,
        max_streamed_prefix_bytes,
        max_streamed_element_bytes,
        max_decryption_storage_bytes,
        max_encryption_recipients,
        max_encryption_references,
        max_encryption_metadata_bytes,
        max_key_candidates,
        max_x509_work,
        max_x509_workspace_bytes,
        max_key_import_kdf_work,
        max_key_import_kdf_memory_bytes,
        max_key_info_reference_depth,
        max_key_info_children,
        max_x509_data_children,
        max_base64_transform_input_bytes,
        max_base64_transform_output_bytes,
        max_big_integer_bytes,
        max_big_integer_text_bytes,
        max_xpath_expressions,
        max_xpath_expression_bytes,
        max_xpath_expression_complexity,
        max_xpath_context_evaluations,
        max_xpath_evaluation_work,
        max_xpath_mirror_string_bytes,
        max_xpath_string_work_bytes,
        max_xpath_namespace_bindings,
        max_xpath_namespace_bytes,
        max_xpath_filters,
        max_node_set_filter_work,
        max_node_set_entries,
        max_node_set_owned_string_bytes,
        max_node_set_cumulative_owned_string_bytes,
        max_opc_parameter_bytes,
        max_opc_workspace_bytes,
        max_relationship_source_ids,
        max_relationship_depth,
        max_xslt_work,
        max_xslt_workspace_bytes,
        max_xslt_output_bytes,
        max_xslt_recursion_depth
    )
}

fn key_sources(a: KeySourcePolicy, b: KeySourcePolicy) -> KeySourcePolicy {
    a.intersection(b)
}
fn certificate_algorithms(
    a: Option<&CertificateSignatureAlgorithms>,
    b: Option<&CertificateSignatureAlgorithms>,
) -> Option<CertificateSignatureAlgorithms> {
    match (a, b) {
        (Some(CertificateSignatureAlgorithms::Allowlist(values)), other)
        | (other, Some(CertificateSignatureAlgorithms::Allowlist(values))) => {
            Some(CertificateSignatureAlgorithms::Allowlist(
                values
                    .iter()
                    .copied()
                    .filter(|v| {
                        KeyTrustPolicy::check_certificate_signature_algorithm(*v, other).is_ok()
                    })
                    .collect(),
            ))
        }
        (
            Some(CertificateSignatureAlgorithms::AllSupported),
            Some(CertificateSignatureAlgorithms::AllSupported),
        ) => Some(CertificateSignatureAlgorithms::AllSupported),
        _ => None,
    }
}
fn key_trust(a: &KeyTrustPolicy, b: &KeyTrustPolicy) -> Result<KeyTrustPolicy, PolicyViolation> {
    let verification_time = match (a.verification_time, b.verification_time) {
        (Some(a), Some(b)) => Some(equal(a, b)?),
        (a, b) => a.or(b),
    };
    Ok(KeyTrustPolicy {
        mode: if a.mode == VerificationTrustMode::RequireTrustedKey
            || b.mode == VerificationTrustMode::RequireTrustedKey
        {
            VerificationTrustMode::RequireTrustedKey
        } else {
            VerificationTrustMode::CryptographicOnly
        },
        verify_x509_chains: a.verify_x509_chains || b.verify_x509_chains,
        max_x509_chain_depth: a.max_x509_chain_depth.min(b.max_x509_chain_depth),
        max_x509_candidate_paths: a.max_x509_candidate_paths.min(b.max_x509_candidate_paths),
        allowed_legacy_signature_algorithms: a
            .allowed_legacy_signature_algorithms
            .union(&b.allowed_legacy_signature_algorithms)
            .copied()
            .filter(|algorithm| {
                (a.allowed_legacy_signature_algorithms.contains(algorithm)
                    || a.parameterized_rsa_pss.permits(*algorithm))
                    && (b.allowed_legacy_signature_algorithms.contains(algorithm)
                        || b.parameterized_rsa_pss.permits(*algorithm))
            })
            .collect(),
        parameterized_rsa_pss: family(a.parameterized_rsa_pss, b.parameterized_rsa_pss),
        certificate_signature_algorithms: certificate_algorithms(
            a.certificate_signature_algorithms.as_ref(),
            b.certificate_signature_algorithms.as_ref(),
        ),
        ocsp_cert_id_digests: algorithms(
            a.ocsp_cert_id_digests.as_ref(),
            b.ocsp_cert_id_digests.as_ref(),
            |v| a.check_ocsp_cert_id_digest(v).is_ok(),
            |v| b.check_ocsp_cert_id_digest(v).is_ok(),
        ),
        ocsp_responder_by_key: if a.ocsp_responder_by_key == OcspResponderByKey::Accepted
            && b.ocsp_responder_by_key == OcspResponderByKey::Accepted
        {
            OcspResponderByKey::Accepted
        } else {
            OcspResponderByKey::Refused
        },
        rsa_keys: rsa(a.rsa_keys, b.rsa_keys),
        dsa_keys: dsa(a.dsa_keys, b.dsa_keys),
        allowed_extended_key_usages: set(
            &a.allowed_extended_key_usages,
            &b.allowed_extended_key_usages,
        ),
        check_crls: a.check_crls || b.check_crls,
        verification_time,
        // An interpretation, not a level: layers must agree on it.
        unknown_x509_certificate: equal(a.unknown_x509_certificate, b.unknown_x509_certificate)?,
        // A permission: a restricting layer that validates the anchor-signer
        // keeps the check.
        trust_anchor_signer: if a.trust_anchor_signer == TrustAnchorSigner::Accepted
            && b.trust_anchor_signer == TrustAnchorSigner::Accepted
        {
            TrustAnchorSigner::Accepted
        } else {
            TrustAnchorSigner::Validated
        },
        // Neither model is narrower: chain accepts a path through an issuer
        // that expired after issuing, shell one that issued before its own
        // validity began. Layers must agree.
        validity_model: equal(a.validity_model, b.validity_model)?,
        // Neither value is narrower: a CRL issuer under another anchor can
        // revoke a certificate and can answer for one whose own issuer may not
        // sign CRLs. Layers must agree.
        crl_issuer_anchor: equal(a.crl_issuer_anchor, b.crl_issuer_anchor)?,
    })
}

fn verification(
    a: &VerificationPolicy,
    b: &VerificationPolicy,
) -> Result<VerificationPolicy, PolicyViolation> {
    Ok(VerificationPolicy {
        validity: validity(a.validity.as_ref(), b.validity.as_ref())?,
        signature_constraints: signature_constraints(
            a.signature_constraints,
            b.signature_constraints,
        )?,
        key_establishment: key_establishment(&a.key_establishment, &b.key_establishment),
        parameterized_rsa_pss: family(
            effective_family(
                a.signature_algorithms.as_ref(),
                a.parameterized_rsa_pss,
                RsaPssPermission::AllSupported,
            ),
            effective_family(
                b.signature_algorithms.as_ref(),
                b.parameterized_rsa_pss,
                RsaPssPermission::AllSupported,
            ),
        ),
        signature_algorithms: algorithms(
            a.signature_algorithms.as_ref(),
            b.signature_algorithms.as_ref(),
            |v| a.check_signature_algorithm(v).is_ok(),
            |v| b.check_signature_algorithm(v).is_ok(),
        ),
        // A method either layer withdraws stays withdrawn.
        denied_signature_algorithms: a
            .denied_signature_algorithms
            .union(&b.denied_signature_algorithms)
            .copied()
            .collect(),
        digest_algorithms: algorithms(
            a.digest_algorithms.as_ref(),
            b.digest_algorithms.as_ref(),
            |v| a.check_digest_algorithm(v).is_ok(),
            |v| b.check_digest_algorithm(v).is_ok(),
        ),
        hmac: hmac(a.hmac, b.hmac),
        ecdsa_signature_value_encoding: equal(
            a.ecdsa_signature_value_encoding,
            b.ecdsa_signature_value_encoding,
        )?,
        // Absent DigestInfo parameters are accepted only when both layers
        // accept them: the narrower encoding set wins.
        rsa_pkcs1_digest_info: a.rsa_pkcs1_digest_info.min(b.rsa_pkcs1_digest_info),
        key_trust: key_trust(&a.key_trust, &b.key_trust)?,
        key_sources: key_sources(a.key_sources, b.key_sources),
        uris: uris(a.uris, b.uris),
        transforms: transforms(&a.transforms, &b.transforms)?,
        manifest_processing: manifests(a.manifest_processing, b.manifest_processing),
        // A request may select only what every layer lets it select.
        request_selections: a.request_selections.intersection(&b.request_selections),
        detached_digest_attestation: attestation(
            a.detached_digest_attestation,
            b.detached_digest_attestation,
        ),
        timestamp_token_encoding: token_encoding(
            a.timestamp_token_encoding,
            b.timestamp_token_encoding,
        ),
        xades_syntax: xades_syntax(a.xades_syntax, b.xades_syntax),
        xml: xml(a.xml, b.xml)?,
        resources: resources(&a.resources, &b.resources),
    })
}

/// A syntax is read only when both layers read it: the narrower layer wins.
fn xades_syntax(a: XadesSyntax, b: XadesSyntax) -> XadesSyntax {
    a.min(b)
}

/// BER is read only when both layers read it.
fn token_encoding(a: TimestampTokenEncoding, b: TimestampTokenEncoding) -> TimestampTokenEncoding {
    if a == TimestampTokenEncoding::Ber && b == TimestampTokenEncoding::Ber {
        TimestampTokenEncoding::Ber
    } else {
        TimestampTokenEncoding::Declared
    }
}

/// A caller-attested digest is accepted only when both layers accept it.
fn attestation(
    a: DetachedDigestAttestation,
    b: DetachedDigestAttestation,
) -> DetachedDigestAttestation {
    if a == DetachedDigestAttestation::Accepted && b == DetachedDigestAttestation::Accepted {
        DetachedDigestAttestation::Accepted
    } else {
        DetachedDigestAttestation::Forbidden
    }
}
fn signing(a: &SigningPolicy, b: &SigningPolicy) -> Result<SigningPolicy, PolicyViolation> {
    Ok(SigningPolicy {
        validity: validity(a.validity.as_ref(), b.validity.as_ref())?,
        signature_constraints: signature_constraints(
            a.signature_constraints,
            b.signature_constraints,
        )?,
        key_establishment: key_establishment(&a.key_establishment, &b.key_establishment),
        parameterized_rsa_pss: family(
            effective_family(
                a.signature_algorithms.as_ref(),
                a.parameterized_rsa_pss,
                RsaPssPermission::SecureSupported,
            ),
            effective_family(
                b.signature_algorithms.as_ref(),
                b.parameterized_rsa_pss,
                RsaPssPermission::SecureSupported,
            ),
        ),
        signature_algorithms: algorithms(
            a.signature_algorithms.as_ref(),
            b.signature_algorithms.as_ref(),
            |v| a.check_signature_algorithm(v).is_ok(),
            |v| b.check_signature_algorithm(v).is_ok(),
        ),
        // A method either layer withdraws stays withdrawn.
        denied_signature_algorithms: a
            .denied_signature_algorithms
            .union(&b.denied_signature_algorithms)
            .copied()
            .collect(),
        // A verify-only method is signed with only when every layer lets it.
        verify_only_signature_algorithms: set(
            &a.verify_only_signature_algorithms,
            &b.verify_only_signature_algorithms,
        ),
        digest_algorithms: algorithms(
            a.digest_algorithms.as_ref(),
            b.digest_algorithms.as_ref(),
            |v| a.check_digest_algorithm(v).is_ok(),
            |v| b.check_digest_algorithm(v).is_ok(),
        ),
        hmac: hmac(a.hmac, b.hmac),
        ecdsa_signature_value_encoding: equal(
            a.ecdsa_signature_value_encoding,
            b.ecdsa_signature_value_encoding,
        )?,
        rsa_keys: rsa(a.rsa_keys, b.rsa_keys),
        dsa_keys: dsa(a.dsa_keys, b.dsa_keys),
        uris: uris(a.uris, b.uris),
        transforms: signing_transforms(&a.transforms, &b.transforms)?,
        manifest_processing: manifests(a.manifest_processing, b.manifest_processing),
        // A request may select only what every layer lets it select.
        request_selections: a.request_selections.intersection(&b.request_selections),
        xml: xml(a.xml, b.xml)?,
        resources: resources(&a.resources, &b.resources),
    })
}

#[cfg(feature = "xmlenc")]
fn encryption(
    a: &EncryptionPolicy,
    b: &EncryptionPolicy,
) -> Result<EncryptionPolicy, PolicyViolation> {
    Ok(EncryptionPolicy {
        validity: validity(a.validity.as_ref(), b.validity.as_ref())?,
        data_algorithms: algorithms(
            a.data_algorithms.as_ref(),
            b.data_algorithms.as_ref(),
            |v| check_content_algorithm(a.data_algorithms.as_ref(), v, "encryption").is_ok(),
            |v| check_content_algorithm(b.data_algorithms.as_ref(), v, "encryption").is_ok(),
        ),
        key_transport_algorithms: algorithms(
            a.key_transport_algorithms.as_ref(),
            b.key_transport_algorithms.as_ref(),
            |v| transport_allowed(a.key_transport_algorithms.as_ref(), v),
            |v| transport_allowed(b.key_transport_algorithms.as_ref(), v),
        ),
        key_wrap_algorithms: algorithms(
            a.key_wrap_algorithms.as_ref(),
            b.key_wrap_algorithms.as_ref(),
            |v| wrap_allowed(a.key_wrap_algorithms.as_ref(), v),
            |v| wrap_allowed(b.key_wrap_algorithms.as_ref(), v),
        ),
        oaep_digests: algorithms(
            a.oaep_digests.as_ref(),
            b.oaep_digests.as_ref(),
            |v| oaep_allowed(a.oaep_digests.as_ref(), v),
            |v| oaep_allowed(b.oaep_digests.as_ref(), v),
        ),
        rsa_keys: rsa(a.rsa_keys, b.rsa_keys),
        uris: uris(a.uris, b.uris),
        key_establishment: key_establishment(&a.key_establishment, &b.key_establishment),
        xml: xml(a.xml, b.xml)?,
        resources: resources(&a.resources, &b.resources),
    })
}

#[cfg(feature = "xmlenc")]
fn decryption(
    a: &DecryptionPolicy,
    b: &DecryptionPolicy,
) -> Result<DecryptionPolicy, PolicyViolation> {
    Ok(DecryptionPolicy {
        validity: validity(a.validity.as_ref(), b.validity.as_ref())?,
        data_algorithms: algorithms(
            a.data_algorithms.as_ref(),
            b.data_algorithms.as_ref(),
            |v| check_content_algorithm(a.data_algorithms.as_ref(), v, "decryption").is_ok(),
            |v| check_content_algorithm(b.data_algorithms.as_ref(), v, "decryption").is_ok(),
        ),
        key_transport_algorithms: algorithms(
            a.key_transport_algorithms.as_ref(),
            b.key_transport_algorithms.as_ref(),
            |v| transport_allowed(a.key_transport_algorithms.as_ref(), v),
            |v| transport_allowed(b.key_transport_algorithms.as_ref(), v),
        ),
        key_wrap_algorithms: algorithms(
            a.key_wrap_algorithms.as_ref(),
            b.key_wrap_algorithms.as_ref(),
            |v| wrap_allowed(a.key_wrap_algorithms.as_ref(), v),
            |v| wrap_allowed(b.key_wrap_algorithms.as_ref(), v),
        ),
        oaep_digests: algorithms(
            a.oaep_digests.as_ref(),
            b.oaep_digests.as_ref(),
            |v| oaep_allowed(a.oaep_digests.as_ref(), v),
            |v| oaep_allowed(b.oaep_digests.as_ref(), v),
        ),
        rsa_keys: rsa(a.rsa_keys, b.rsa_keys),
        key_establishment: key_establishment(&a.key_establishment, &b.key_establishment),
        xml: xml(a.xml, b.xml)?,
        // Withholding a key is a restriction: one layer that asks for it is
        // enough.
        reference_list_association: if a.reference_list_association
            == ReferenceListAssociation::Required
            || b.reference_list_association == ReferenceListAssociation::Required
        {
            ReferenceListAssociation::Required
        } else {
            ReferenceListAssociation::Preferred
        },
        resources: resources(&a.resources, &b.resources),
        uris: uris(a.uris, b.uris),
        transforms: transforms(&a.transforms, &b.transforms)?,
        request_selections: a.request_selections.intersection(&b.request_selections),
    })
}

#[cfg(feature = "xmlenc")]
use crate::policy::{key_transport_allowed as transport_allowed, key_wrap_allowed as wrap_allowed};
#[cfg(feature = "xmlenc")]
fn oaep_allowed(set: Option<&BTreeSet<OaepDigestAlgorithm>>, value: OaepDigestAlgorithm) -> bool {
    set.map_or(!value.requires_explicit_permission(), |s| {
        s.contains(&value)
    })
}

#[cfg(test)]
#[expect(
    clippy::expect_used,
    reason = "the layers composed here are compatible by construction; a refusal is the test's failure"
)]
mod tests {
    use super::*;
    use crate::xmldsig::{DigestAlgorithm, SignatureAlgorithm};

    #[test]
    fn unrestricted_pss_intersection_keeps_nondefault_secure_tuples() {
        // None accepts arbitrary secure tuples; intersecting it with an
        // explicit family grant must not silently collapse to listed tuples.
        let layer = VerificationPolicy {
            signature_algorithms: Some(BTreeSet::from([SignatureAlgorithm::HmacSha256])),
            parameterized_rsa_pss: RsaPssPermission::AllSupported,
            ..VerificationPolicy::default()
        };
        let composed =
            verification(&VerificationPolicy::default(), &layer).expect("compatible policies");
        let algorithm = SignatureAlgorithm::RsaPss(crate::xmldsig::RsaPssParameters {
            digest: DigestAlgorithm::Sha256,
            mgf_digest: DigestAlgorithm::Sha384,
            salt_len: 17,
        });
        assert!(composed.check_signature_algorithm(algorithm).is_ok());
    }

    #[cfg(feature = "rustcrypto")]
    #[test]
    fn a_verify_only_signing_method_needs_its_own_permission() {
        // HMAC-SHA1 is verify-only: a signing policy listing it compiles only
        // when it also names it as permitted, and composition keeps that
        // permission only where every layer grants it.
        use crate::policy::{HmacPolicy, PolicyCompileContext, PolicyCompiler, PolicyProfile};
        let signing = |verify_only: &[SignatureAlgorithm]| SigningPolicy {
            signature_algorithms: Some(BTreeSet::from([
                SignatureAlgorithm::HmacSha1,
                SignatureAlgorithm::HmacSha256,
            ])),
            verify_only_signature_algorithms: verify_only.iter().copied().collect(),
            hmac: HmacPolicy {
                minimum_output_bits: 80,
                ..HmacPolicy::default()
            },
            ..SigningPolicy::default()
        };
        let compiles = |policy: SigningPolicy| {
            PolicyCompiler::from_policies(
                PolicyProfile::XmlSecCompatible,
                &crate::provider::RustCryptoProvider,
                super::super::PolicySet {
                    signing: Some(policy),
                    ..super::super::PolicySet::default()
                },
            )
            .compile(&PolicyCompileContext {
                external_resources: false,
                target_evidence: false,
            })
            .is_ok()
        };
        assert!(!compiles(signing(&[])));
        let permitted = signing(&[SignatureAlgorithm::HmacSha1]);
        assert!(compiles(permitted.clone()));
        let composed = super::signing(&permitted, &signing(&[])).expect("compatible policies");
        assert!(composed.verify_only_signature_algorithms.is_empty());
        assert!(!compiles(composed));
    }

    #[test]
    fn a_layer_refusing_empty_digest_input_keeps_refusing_it() {
        // The refusal is a restriction: composing it with a layer that accepts
        // empty digest input, in either order, refuses it.
        let refusing = VerificationPolicy {
            transforms: TransformPolicy {
                empty_digest_input: EmptyDigestInput::Refuse,
                ..TransformPolicy::default()
            },
            ..VerificationPolicy::default()
        };
        let accepting = VerificationPolicy::default();
        for (a, b) in [(&refusing, &accepting), (&accepting, &refusing)] {
            let composed = verification(a, b).expect("compatible policies");
            assert_eq!(
                composed.transforms.empty_digest_input,
                EmptyDigestInput::Refuse
            );
        }
        let composed = verification(&accepting, &accepting).expect("compatible policies");
        assert_eq!(
            composed.transforms.empty_digest_input,
            EmptyDigestInput::Accept
        );
    }

    #[test]
    fn a_layer_refusing_external_resource_fragments_keeps_refusing_them() {
        // Dereferencing a fragment of an external resource is a capability:
        // composing a refusing layer with a dereferencing one, in either
        // order, refuses it, so a restricting layer can take it back.
        let dereferencing = VerificationPolicy {
            transforms: TransformPolicy {
                external_resource_fragments: ExternalResourceFragments::Dereference,
                ..TransformPolicy::default()
            },
            ..VerificationPolicy::default()
        };
        let refusing = VerificationPolicy::default();
        for (a, b) in [(&refusing, &dereferencing), (&dereferencing, &refusing)] {
            let composed = verification(a, b).expect("compatible policies");
            assert_eq!(
                composed.transforms.external_resource_fragments,
                ExternalResourceFragments::Refuse
            );
        }
        let composed = verification(&dereferencing, &dereferencing).expect("compatible policies");
        assert_eq!(
            composed.transforms.external_resource_fragments,
            ExternalResourceFragments::Dereference
        );
    }

    #[test]
    fn a_second_read_of_the_source_needs_every_layer() {
        // Reading a source twice is a permission no default grants: one layer
        // that forbids it, in either order, keeps it forbidden.
        let once = XmlInputPolicy::default();
        assert_eq!(once.streaming_source_replay, StreamingSourceReplay::Forbid);
        let replaying = XmlInputPolicy {
            streaming_source_replay: StreamingSourceReplay::AllowOnce,
            ..once
        };
        for (a, b, expected) in [
            (once, replaying, StreamingSourceReplay::Forbid),
            (replaying, once, StreamingSourceReplay::Forbid),
            (replaying, replaying, StreamingSourceReplay::AllowOnce),
        ] {
            let composed = xml(a, b).expect("compatible policies");
            assert_eq!(composed.streaming_source_replay, expected);
        }
    }

    #[test]
    fn layers_must_agree_on_how_key_names_are_read() {
        // Neither reading of a key name is a restriction of the other: a name
        // one layer finds the other may not, so composing them is refused.
        let trimming = XmlInputPolicy {
            key_names: crate::policy::KeyNameSemantics::Libxmlsec1,
            ..XmlInputPolicy::default()
        };
        assert!(xml(XmlInputPolicy::default(), trimming).is_err());
        assert_eq!(xml(trimming, trimming).expect("one reading"), trimming);
    }
}
