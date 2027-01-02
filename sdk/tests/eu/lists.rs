//! Trusted lists made for a test: complete ones of TS 119 612, signed by the
//! scheme operators of the test.

use std::fmt::Write as _;
use std::sync::Arc;

use structured_signature::{Memory, MemoryAccount};
use xml_sec::XmlDocument;
use xml_sec::c14n::{C14nAlgorithm, C14nMode};
use xml_sec::policy::{Instant, SigningPolicy, VerificationPolicy};
use xml_sec::xmldsig::{
    DefaultKeyResolver, DigestAlgorithm, KeyResolverConfig, RsaSigningKey, SignatureAlgorithm,
    VerificationRequest, VerifyContext,
};
use xml_sec_xades::properties::Properties;
use xml_sec_xades::{
    Assessment, DataObject, Envelope, Placement, Prefixes, Request, Signer, create,
};

/// A scheme operator: a certificate, its key and its issuers.
pub(crate) struct Operator {
    pub(crate) certificate: &'static [u8],
    pub(crate) issuer: &'static [u8],
    root: &'static [u8],
    key: &'static str,
}

macro_rules! operator {
    ($directory:literal) => {
        Operator {
            certificate: operator!($directory, include_bytes, "signer.der"),
            issuer: operator!($directory, include_bytes, "intermediate.der"),
            root: operator!($directory, include_bytes, "root.der"),
            key: operator!($directory, include_str, "signer.key"),
        }
    };
    ($directory:literal, $include:ident, $file:literal) => {
        $include!(concat!(
            "../../../crates/xml-sec-xades/tests/fixtures/",
            $directory,
            "/",
            $file
        ))
    };
}

pub(crate) const FIRST: Operator = operator!("creation");
pub(crate) const SECOND: Operator = operator!("content");
pub(crate) const THIRD: Operator = operator!("augmentation");

pub(crate) const LOTL: &str = "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUlistofthelists";
pub(crate) const NATIONAL: &str = "http://uri.etsi.org/TrstSvc/TrustedList/TSLType/EUgeneric";
const XML: &str = "application/vnd.etsi.tsl+xml";

/// A pointer to another list.
#[derive(Clone)]
pub(crate) struct Pointer {
    pub(crate) territory: &'static str,
    pub(crate) location: String,
    pub(crate) list_type: &'static str,
    pub(crate) media_type: &'static str,
    pub(crate) signers: Vec<&'static [u8]>,
}

impl Pointer {
    pub(crate) fn national(territory: &'static str, signers: &[&'static [u8]]) -> Self {
        Self {
            territory,
            location: format!("https://{territory}.example/list"),
            list_type: NATIONAL,
            media_type: XML,
            signers: signers.to_vec(),
        }
    }
}

/// A list before it is signed.
#[derive(Clone)]
pub(crate) struct List {
    pub(crate) version: u32,
    pub(crate) number: u32,
    pub(crate) type_uri: &'static str,
    pub(crate) territory: &'static str,
    pub(crate) information: Vec<String>,
    pub(crate) pointers: Vec<Pointer>,
    /// The next update, a `dateTime`; none for a closed list.
    pub(crate) next_update: Option<&'static str>,
    /// Extensions of the scheme.
    pub(crate) extensions: String,
    /// The providers, as the list writes them.
    pub(crate) providers: String,
}

impl List {
    /// A LOTL at `location` whose own signers are `signers`.
    pub(crate) fn lotl(number: u32, location: &str, signers: &[&'static [u8]]) -> Self {
        Self {
            version: 6,
            number,
            type_uri: LOTL,
            territory: "EU",
            information: Vec::new(),
            pointers: vec![Pointer {
                territory: "EU",
                location: location.to_owned(),
                list_type: LOTL,
                media_type: XML,
                signers: signers.to_vec(),
            }],
            next_update: Some("2027-06-01T00:00:00Z"),
            extensions: String::new(),
            providers: String::new(),
        }
    }

    pub(crate) fn national(territory: &'static str, number: u32) -> Self {
        Self {
            type_uri: NATIONAL,
            territory,
            pointers: Vec::new(),
            ..Self::lotl(number, "", &[])
        }
    }

    fn write(&self) -> String {
        let mut uris = String::new();
        for uri in &self.information {
            write!(uris, "<URI xml:lang=\"en\">{uri}</URI>").expect("a string");
        }
        if uris.is_empty() {
            uris.push_str("<URI xml:lang=\"en\">https://operator.example/about</URI>");
        }
        let mut pointers = String::new();
        for pointer in &self.pointers {
            let mut identities = String::new();
            for signer in &pointer.signers {
                write!(
                    identities,
                    "<ServiceDigitalIdentity><DigitalId>{}</DigitalId></ServiceDigitalIdentity>",
                    certificate(signer)
                )
                .expect("a string");
            }
            write!(
                pointers,
                "<OtherTSLPointer><ServiceDigitalIdentities>{identities}\
                 </ServiceDigitalIdentities><TSLLocation>{}</TSLLocation><AdditionalInformation>\
                 <OtherInformation><TSLType>{}</TSLType></OtherInformation>\
                 <OtherInformation><SchemeTerritory>{}</SchemeTerritory></OtherInformation>\
                 <OtherInformation><add:MimeType>{}</add:MimeType></OtherInformation>\
                 </AdditionalInformation></OtherTSLPointer>",
                pointer.location, pointer.list_type, pointer.territory, pointer.media_type
            )
            .expect("a string");
        }
        let optional = |name: &str, content: &str| match content {
            "" => String::new(),
            content => format!("<{name}>{content}</{name}>"),
        };
        let next_update = self.next_update.unwrap_or_default();
        format!(
            "<TrustServiceStatusList xmlns=\"http://uri.etsi.org/02231/v2#\" \
             xmlns:add=\"http://uri.etsi.org/02231/v2/additionaltypes#\" \
             xmlns:sie=\"http://uri.etsi.org/TrstSvc/SvcInfoExt/eSigDir-1999-93-EC-TrustedList/#\" \
             xmlns:xades=\"http://uri.etsi.org/01903/v1.3.2#\" \
             TSLTag=\"http://uri.etsi.org/19612/TSLTag\"><SchemeInformation>\
             <TSLVersionIdentifier>{}</TSLVersionIdentifier>\
             <TSLSequenceNumber>{}</TSLSequenceNumber><TSLType>{}</TSLType>\
             <SchemeOperatorName><Name xml:lang=\"en\">Operator</Name></SchemeOperatorName>\
             <SchemeOperatorAddress><PostalAddresses><PostalAddress xml:lang=\"en\">\
             <StreetAddress>1 Street</StreetAddress><Locality>City</Locality>\
             <CountryName>EU</CountryName></PostalAddress></PostalAddresses><ElectronicAddress>\
             <URI xml:lang=\"en\">https://operator.example</URI></ElectronicAddress>\
             </SchemeOperatorAddress><SchemeName><Name xml:lang=\"en\">Scheme</Name></SchemeName>\
             <SchemeInformationURI>{uris}</SchemeInformationURI>\
             <StatusDeterminationApproach>https://operator.example/approach\
             </StatusDeterminationApproach><SchemeTypeCommunityRules>\
             <URI xml:lang=\"en\">https://operator.example/rules</URI></SchemeTypeCommunityRules>\
             <SchemeTerritory>{}</SchemeTerritory><PolicyOrLegalNotice>\
             <TSLLegalNotice xml:lang=\"en\">Notice</TSLLegalNotice></PolicyOrLegalNotice>\
             <HistoricalInformationPeriod>65535</HistoricalInformationPeriod>{}\
             <ListIssueDateTime>2027-01-01T00:00:00Z</ListIssueDateTime><NextUpdate>{}</NextUpdate>\
             {}</SchemeInformation>{}</TrustServiceStatusList>",
            self.version,
            self.number,
            self.type_uri,
            self.territory,
            optional("PointersToOtherTSL", &pointers),
            optional("dateTime", next_update),
            optional("SchemeExtensions", &self.extensions),
            optional("TrustServiceProviderList", &self.providers),
        )
    }

    /// The bytes of the list signed by `operator`.
    pub(crate) fn signed(&self, operator: &Operator) -> Vec<u8> {
        let whole = DataObject::Document {
            mime_type: "text/xml",
            envelope: Envelope::Enveloped,
        };
        self.signed_over(operator, whole)
    }

    /// The bytes of the list with a signature in its place, over `object`.
    pub(crate) fn signed_over(&self, operator: &Operator, object: DataObject<'_>) -> Vec<u8> {
        let mut document = XmlDocument::parse(self.write()).expect("the list is XML");
        let key = RsaSigningKey::from_pkcs8_pem(operator.key).expect("the key");
        let policy = SigningPolicy::default();
        let signer = Signer {
            key: &key,
            provider: xml_sec::provider::default_provider(),
            policy: &policy,
            chain: &[operator.certificate],
            method: SignatureAlgorithm::RsaSha256,
            digest: DigestAlgorithm::Sha256,
            canonicalization: C14nAlgorithm::new(C14nMode::Exclusive1_0, false),
            prefixes: Prefixes::default(),
        };
        let mut verification = VerificationPolicy::default();
        verification.key_trust.verify_x509_chains = true;
        verification.key_trust.verification_time = Instant::new(super::AT, 0);
        let resolver = DefaultKeyResolver::new(KeyResolverConfig {
            trusted_certs: vec![operator.root.to_vec()],
            lookup_certs: vec![operator.issuer.to_vec()],
            ..KeyResolverConfig::default()
        });
        let context = VerifyContext::new()
            .policy(verification)
            .key_resolver(&resolver);
        create(
            &mut document,
            &signer,
            Request {
                id: "operator",
                signing_time: "2027-01-01T00:00:00Z",
                objects: vec![object],
                placement: Placement::DocumentEnd,
                resources: None,
                id_attributes: &[],
                properties: Properties::default(),
            },
            &Assessment {
                context: &context,
                request: &VerificationRequest::default(),
                certificates: &[operator.root, operator.issuer],
            },
            &Memory::new(Arc::new(MemoryAccount::new(1 << 26, usize::MAX))),
        )
        .expect("the list is signed");
        document.into_xml().into_bytes()
    }

    /// The bytes of the list without a signature.
    pub(crate) fn unsigned(&self) -> Vec<u8> {
        self.write().into_bytes()
    }
}

/// A `DigitalId` content that is the DER `bytes` of a certificate.
pub(crate) fn certificate(bytes: &[u8]) -> String {
    format!(
        "<X509Certificate>{}</X509Certificate>",
        structured_base64::STANDARD
            .encode(bytes)
            .expect("the certificate is encoded")
    )
}
