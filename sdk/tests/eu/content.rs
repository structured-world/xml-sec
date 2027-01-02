//! What a record keeps of a list, and which lists it does not understand.

use structured_signature::eu::{Refusal, UpdateError};
use structured_signature::format::Operation;
use structured_signature::temporal::Instant;
use structured_signature::trusted_list::{Condition, Identity, TrustedList};

use super::lists::{FIRST, List, SECOND, THIRD, certificate};
use super::{World, account, admit, listed, refused, scheme};

const GRANTED: &str = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/granted";
const ACCREDITED: &str = "http://uri.etsi.org/TrstSvc/TrustedList/Svcstatus/accredited";
const CA_QC: &str = "http://uri.etsi.org/TrstSvc/Svctype/CA/QC";
const FOR_SIGNATURES: &str = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/ForeSignatures";
const WITH_QSCD: &str = "http://uri.etsi.org/TrstSvc/TrustedList/SvcInfoExt/QCWithQSCD";

/// An `Extension`, critical or not.
fn extension(critical: bool, content: &str) -> String {
    format!("<Extension Critical=\"{critical}\">{content}</Extension>")
}

fn additional_information() -> String {
    format!(
        "<AdditionalServiceInformation><URI xml:lang=\"en\"> {FOR_SIGNATURES}\n</URI>\
         </AdditionalServiceInformation>"
    )
}

fn qualifications(criteria: &str) -> String {
    format!(
        "<sie:Qualifications><sie:QualificationElement><sie:Qualifiers>\
         <sie:Qualifier uri=\"{WITH_QSCD}\"/></sie:Qualifiers>{criteria}\
         </sie:QualificationElement></sie:Qualifications>"
    )
}

/// The fields every state has, in the order of the schema.
fn state(name: &str, identity: &str, status: &str, since: &str, extensions: &str) -> String {
    let extensions = match extensions {
        "" => String::new(),
        all => format!("<ServiceInformationExtensions>{all}</ServiceInformationExtensions>"),
    };
    format!(
        "<ServiceTypeIdentifier>{CA_QC}</ServiceTypeIdentifier>\
         <ServiceName><Name xml:lang=\"en\">{name}</Name></ServiceName>\
         <ServiceDigitalIdentity><DigitalId>{identity}</DigitalId></ServiceDigitalIdentity>\
         <ServiceStatus>{status}</ServiceStatus>\
         <StatusStartingTime>{since}</StatusStartingTime>{extensions}"
    )
}

fn service(current: &str, history: &[String]) -> String {
    let mut instances = String::new();
    for instance in history {
        instances.push_str("<ServiceHistoryInstance>");
        instances.push_str(instance);
        instances.push_str("</ServiceHistoryInstance>");
    }
    let history = match history {
        [] => String::new(),
        _ => format!("<ServiceHistory>{instances}</ServiceHistory>"),
    };
    format!("<TSPService><ServiceInformation>{current}</ServiceInformation>{history}</TSPService>")
}

fn provider(name: &str, extensions: &str, services: &[String]) -> String {
    let extensions = match extensions {
        "" => String::new(),
        all => format!("<TSPInformationExtensions>{all}</TSPInformationExtensions>"),
    };
    format!(
        "<TrustServiceProvider><TSPInformation><TSPName><Name xml:lang=\"en\">{name}</Name>\
         <Name xml:lang=\"de\">{name} (de)</Name></TSPName><TSPTradeName>\
         <Name xml:lang=\"en\">VATDE-1</Name></TSPTradeName><TSPAddress><PostalAddresses>\
         <PostalAddress xml:lang=\"en\"><StreetAddress>1 Street</StreetAddress>\
         <Locality>City</Locality><CountryName>AA</CountryName></PostalAddress></PostalAddresses>\
         <ElectronicAddress><URI xml:lang=\"en\">https://tsp.example</URI></ElectronicAddress>\
         </TSPAddress><TSPInformationURI><URI xml:lang=\"en\">https://tsp.example</URI>\
         </TSPInformationURI>{extensions}</TSPInformation><TSPServices>{}</TSPServices>\
         </TrustServiceProvider>",
        services.concat()
    )
}

/// Admit a list of these providers and look at its record.
fn with_record(providers: &str, look: impl FnOnce(&TrustedList)) {
    let world = World::new(&[&FIRST]);
    let mut list = List::national("AA", 1);
    list.providers.push_str(providers);
    let bytes = list.signed(&SECOND);
    let generation = world.generation(&scheme(1).signed(&FIRST), &[("AA", &bytes)], None);
    look(listed(&generation, "AA"));
}

/// Why a list of these providers and extensions of the scheme is refused.
fn refusal(providers: &str, extensions: &str) -> Refusal {
    let world = World::new(&[&FIRST]);
    let lotl = scheme(1).signed(&FIRST);
    let mut update = world.update(&lotl, &[], None).expect("authentic");
    let mut list = List::national("AA", 1);
    list.providers.push_str(providers);
    list.extensions.push_str(extensions);
    refused(admit(&mut update, "AA", &list.signed(&SECOND))).1
}

#[test]
fn the_record_has_every_service_with_its_history() {
    // Each fact belongs to its own state: the qualifications of a past state
    // must not reach the current one or the next service.
    let past = state(
        "Old CA",
        "<X509SKI>AQID</X509SKI>",
        ACCREDITED,
        "2015-01-01T00:00:00Z",
        &extension(
            true,
            &qualifications(
                "<sie:CriteriaList assert=\"atLeastOne\"><sie:KeyUsage>\
                 <sie:KeyUsageBit name=\"nonRepudiation\">true</sie:KeyUsageBit>\
                 <sie:KeyUsageBit name=\"digitalSignature\">false</sie:KeyUsageBit>\
                 </sie:KeyUsage><sie:PolicySet><sie:PolicyIdentifier>\
                 <xades:Identifier Qualifier=\"OIDAsURN\">urn:oid:1.2.3</xades:Identifier>\
                 </sie:PolicyIdentifier></sie:PolicySet></sie:CriteriaList>",
            ),
        ),
    );
    let now = state(
        "CA",
        &certificate(THIRD.certificate),
        GRANTED,
        "2016-07-01T00:00:00Z",
        &extension(true, &additional_information()),
    );
    let other = state(
        "Other",
        "<X509SubjectName> CN=Other CA </X509SubjectName>",
        GRANTED,
        "2020-02-29T12:00:00Z",
        "",
    );
    let providers = [
        provider("First", "", &[service(&now, &[past]), service(&other, &[])]),
        provider("Second", "", &[service(&other, &[])]),
    ];
    with_record(&providers.concat(), |list| {
        let [first, second] = list.providers() else {
            panic!("two providers: {list:?}");
        };
        let names: Vec<_> = first.names.iter().map(|name| &**name).collect();
        assert_eq!(names, ["First", "First (de)"]);
        assert_eq!(&*first.trade_names[0], "VATDE-1");
        assert_eq!(second.services.len(), 1);

        let current = first.services[0].current();
        assert_eq!(&*current.service_type, CA_QC);
        assert_eq!(&*current.status, GRANTED);
        assert_eq!(Some(current.since), Instant::new(1_467_331_200, 0));
        assert!(
            matches!(&current.identities[..], [Identity::Certificate(der)] if **der == *THIRD.certificate)
        );
        assert_eq!(&*current.additional_information[0], FOR_SIGNATURES);
        assert!(current.qualifications.is_empty());

        let [past] = first.services[0].history() else {
            panic!("one past state");
        };
        assert_eq!(&*past.names[0], "Old CA");
        assert_eq!(&*past.status, ACCREDITED);
        assert!(past.additional_information.is_empty());
        assert!(
            matches!(&past.identities[..], [Identity::SubjectKeyIdentifier(id)] if **id == [1, 2, 3])
        );
        let [qualification] = &past.qualifications[..] else {
            panic!("one qualification");
        };
        assert!(qualification.critical);
        assert_eq!(&*qualification.qualifiers[0], WITH_QSCD);
        let Some((Condition::AtLeastOne(children), before)) = qualification.conditions.split_last()
        else {
            panic!("{qualification:?}");
        };
        assert_eq!(**children, [0, 1]);
        let [
            Condition::KeyUsage {
                required,
                forbidden,
            },
            Condition::Policies(policies),
        ] = before
        else {
            panic!("{qualification:?}");
        };
        // RFC 5280 §4.2.1.3: digitalSignature is bit 0, nonRepudiation bit 1.
        assert_eq!((*required, *forbidden), (0b10, 0b01));
        assert_eq!(policies.len(), 1);

        let other = first.services[1].current();
        assert!(
            matches!(&other.identities[..], [Identity::SubjectName(name)] if **name == *"CN=Other CA")
        );
        assert!(other.qualifications.is_empty());
        assert!(first.services[1].history().is_empty());
    });
}

#[test]
fn a_service_says_who_took_it_over_and_what_its_revocation_covers() {
    let extensions = [
        extension(
            false,
            "<ExpiredCertsRevocationInfo>2019-01-01T00:00:00Z</ExpiredCertsRevocationInfo>",
        ),
        extension(
            true,
            "<add:TakenOverBy><add:URI xml:lang=\"en\">https://tsp.example/new</add:URI>\
             <add:TSPName><Name xml:lang=\"en\">New TSP</Name></add:TSPName>\
             <SchemeOperatorName><Name xml:lang=\"en\">New operator</Name></SchemeOperatorName>\
             <SchemeTerritory>BB</SchemeTerritory></add:TakenOverBy>",
        ),
    ];
    let identity = certificate(THIRD.certificate);
    let at = |since: &str, extensions: &str| state("CA", &identity, GRANTED, since, extensions);
    let now = at("2020-01-01T00:00:00Z", &extensions.concat());
    let past = at("2016-07-01T00:00:00Z", "");
    let providers = provider("First", "", &[service(&now, &[past])]);
    with_record(&providers, |list| {
        let service = &list.providers()[0].services[0];
        let current = service.current();
        let expired = Instant::new(1_546_300_800, 0);
        assert_eq!(current.expired_certificates_since, expired);
        let takeover = current.taken_over_by.as_ref().expect("a takeover");
        assert_eq!(&*takeover.information, "https://tsp.example/new");
        assert_eq!(&*takeover.provider_names[0], "New TSP");
        assert_eq!(&*takeover.operator_names[0], "New operator");
        assert_eq!(takeover.territory.as_deref(), Some("BB"));
        // The territory and the name are not those of the list and its service.
        assert_eq!(list.territory(), Some("AA"));
        assert_eq!(list.providers()[0].names.len(), 2);

        let past = &service.history()[0];
        assert!(past.taken_over_by.is_none());
        assert_eq!(past.expired_certificates_since, None);
    });
}

#[test]
fn a_critical_extension_that_is_not_understood_refuses_the_list() {
    // TS 119 612 §5.3.17: "shall reject the TL", wherever the extension is.
    let unknown = "<x:Unknown xmlns:x=\"urn:example\"/>";
    let held_by = |provider_extensions: &str, extensions: &str| {
        let state = state(
            "CA",
            &certificate(THIRD.certificate),
            GRANTED,
            "2016-07-01T00:00:00Z",
            extensions,
        );
        provider("First", provider_extensions, &[service(&state, &[])])
    };
    let held = |extensions: &str| held_by("", extensions);
    let plain = held("");
    for (providers, scheme) in [
        (plain.clone(), extension(true, unknown)),
        (held(&extension(true, unknown)), String::new()),
        // The last one counts as well as the first.
        (
            held(&[extension(false, unknown), extension(true, unknown)].concat()),
            String::new(),
        ),
        // Understood in part is not understood.
        (
            held(&extension(
                true,
                &[&*additional_information(), unknown].concat(),
            )),
            String::new(),
        ),
        (held_by(&extension(true, unknown), ""), String::new()),
        // An extension of a service says nothing known about a provider.
        (
            held_by(&extension(true, &additional_information()), ""),
            String::new(),
        ),
    ] {
        let reason = refusal(&providers, &scheme);
        assert!(matches!(reason, Refusal::CriticalExtension), "{reason:?}");
    }

    // One that is not critical may be ignored, also one that means something
    // in another place.
    let misplaced = qualifications(
        "<sie:CriteriaList assert=\"all\"><sie:KeyUsage>\
         <sie:KeyUsageBit name=\"nonRepudiation\">true</sie:KeyUsageBit>\
         </sie:KeyUsage></sie:CriteriaList>",
    );
    for ignored in [
        held(&extension(false, unknown)),
        held_by(&extension(false, &misplaced), ""),
    ] {
        with_record(&ignored, |list| {
            let current = list.providers()[0].services[0].current();
            assert!(current.qualifications.is_empty());
        });
    }
    // A service of the same list still has its own, and only those.
    let state = state(
        "CA",
        &certificate(THIRD.certificate),
        GRANTED,
        "2016-07-01T00:00:00Z",
        &extension(true, &misplaced),
    );
    let services = [service(&state, &[])];
    let mixed = provider("First", &extension(false, &misplaced), &services);
    with_record(&mixed, |list| {
        let current = list.providers()[0].services[0].current();
        assert_eq!(current.qualifications.len(), 1);
        assert!(current.qualifications[0].critical);
    });
    let refused = refusal(
        &provider("First", &extension(true, &misplaced), &services),
        "",
    );
    assert!(matches!(refused, Refusal::CriticalExtension), "{refused:?}");
}

#[test]
fn a_criterion_that_is_not_known_is_kept_as_such() {
    // §5.5.9.2: it discards the certificates it is asked about, which is for
    // whoever evaluates them; the rest of the list stands.
    let criteria = "<sie:CriteriaList assert=\"all\"><sie:otherCriteriaList>\
                    <x:Unknown xmlns:x=\"urn:example\"/></sie:otherCriteriaList>\
                    </sie:CriteriaList>";
    let state = state(
        "CA",
        &certificate(THIRD.certificate),
        GRANTED,
        "2016-07-01T00:00:00Z",
        &extension(true, &qualifications(criteria)),
    );
    let providers = provider("First", "", &[service(&state, &[])]);
    with_record(&providers, |list| {
        let current = list.providers()[0].services[0].current();
        let conditions = &current.qualifications[0].conditions;
        assert!(
            conditions
                .iter()
                .any(|condition| matches!(condition, Condition::Unknown)),
            "{conditions:?}"
        );
    });
}

#[test]
fn a_list_that_breaks_its_schema_has_no_record() {
    let complete = state(
        "CA",
        &certificate(THIRD.certificate),
        GRANTED,
        "2016-07-01T00:00:00Z",
        "",
    );
    for (from, to) in [
        // A mandatory field, a time without its zone, a service before its
        // information.
        ("<ServiceStatus>", "<Service>"),
        ("2016-07-01T00:00:00Z", "2016-07-01T00:00:00"),
        ("2016-07-01T00:00:00Z", "last summer"),
    ] {
        let mut broken = complete.replace(from, to);
        if to == "<Service>" {
            broken = broken.replace("</ServiceStatus>", "</Service>");
        }
        assert_ne!(broken, complete);
        let reason = refusal(&provider("First", "", &[service(&broken, &[])]), "");
        assert!(matches!(reason, Refusal::Malformed), "{to}: {reason:?}");
    }
}

#[test]
fn a_certificate_that_is_no_base64_is_unreadable() {
    let broken = state(
        "CA",
        "<X509Certificate>%%%%</X509Certificate>",
        GRANTED,
        "2016-07-01T00:00:00Z",
        "",
    );
    let reason = refusal(&provider("First", "", &[service(&broken, &[])]), "");
    assert!(matches!(reason, Refusal::Unreadable(_)), "{reason:?}");
}

#[test]
fn a_record_outlives_its_document_and_pays_for_itself() {
    // The record is on the account it was read with: what it holds stays
    // accounted for until it is dropped.
    let world = World::new(&[&FIRST]);
    let account = account();
    let before = account.used();
    let generation = {
        let lotl = scheme(1).signed(&FIRST);
        let operation = Operation::new(&account, None);
        let request = structured_signature::eu::Request {
            authority: &world.authority,
            at: world.at,
            utc: &world.utc,
            previous: None,
            accepted: &[],
        };
        let opened = world.importer.open(&lotl, request, &operation);
        let update = opened.and_then(|lotl| lotl.authenticate(&[], &operation));
        update.map_err(|error: UpdateError| error.to_string())
    }
    .expect("authentic")
    .finish();
    assert!(account.used() > before);
    assert_eq!(generation.lotl().sequence_number(), 1);
    drop(generation);
    assert_eq!(account.used(), before);
}
