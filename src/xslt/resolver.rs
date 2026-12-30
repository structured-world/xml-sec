use crate::xml_input_shared as xml_sec_xml_input;

use super::{ParseUsage, Reported, Result};

/// Stable caller-defined identity for resolved bytes.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ResourceIdentity(pub String);

/// Why the engine is resolving a resource.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ResolvePurpose {
    Include,
    Import,
    Document,
    XInclude,
}

/// One external-resource request passed across the caller-owned resolver boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolveRequest<'a> {
    /// URI reference supplied by the stylesheet or source document.
    pub uri: &'a str,
    /// Base URI against which the reference is resolved, when known.
    pub base_uri: Option<&'a str>,
    /// Engine operation that requested the resource.
    pub purpose: ResolvePurpose,
    /// Preferred media types from `XInclude`'s `accept` attribute, when present.
    pub accept: Option<&'a str>,
    /// Preferred languages from `XInclude`'s `accept-language` attribute, when present.
    pub accept_language: Option<&'a str>,
    /// The most octets of the resource the run can still hold: the engine
    /// refuses a longer one whatever the resolver returns, so a resolver need
    /// not transfer more. `usize::MAX` where nothing is acquired (an
    /// authorization).
    pub most_bytes: usize,
}

impl<'a> ResolveRequest<'a> {
    pub(crate) const fn new(
        uri: &'a str,
        base_uri: Option<&'a str>,
        purpose: ResolvePurpose,
    ) -> Self {
        Self {
            uri,
            base_uri,
            purpose,
            accept: None,
            accept_language: None,
            most_bytes: usize::MAX,
        }
    }

    /// This request for an acquisition of which the run can hold `most_bytes`.
    pub(crate) const fn holding_at_most(mut self, most_bytes: usize) -> Self {
        self.most_bytes = most_bytes;
        self
    }

    /// The URI this request names: [`Self::uri`] resolved against
    /// [`Self::base_uri`] as the engine resolves references (RFC 3986 section
    /// 5.2, without dot segments). References that differ only in their dot
    /// segments or in the part they take from the base get one result, so a
    /// resolver decides and looks resources up by it. Without an absolute base
    /// the result may still be relative.
    ///
    /// ```
    /// use xml_sec_xslt::{ResolvePurpose, ResolveRequest};
    ///
    /// let request = ResolveRequest {
    ///     uri: "../shared/names.xsl",
    ///     base_uri: Some("https://example.org/styles/main.xsl"),
    ///     purpose: ResolvePurpose::Import,
    ///     accept: None,
    ///     accept_language: None,
    ///     most_bytes: usize::MAX,
    /// };
    /// assert_eq!(request.resolved_uri(), "https://example.org/shared/names.xsl");
    /// ```
    #[must_use]
    pub fn resolved_uri(&self) -> String {
        resolve_uri_reference(self.base_uri, self.uri)
    }
}

/// Immutable bytes and provenance supplied by a caller-owned resolver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedResource {
    pub canonical_uri: String,
    pub identity: ResourceIdentity,
    pub bytes: Vec<u8>,
    pub media_type: Option<String>,
    pub encoding: Option<String>,
}

/// Borrowed access checked independently of acquiring or caching resource bytes.
#[derive(Debug, Clone, Copy)]
pub enum ResourceAccess<'a> {
    /// A URI request, including repeated uses satisfied by the operation cache.
    Request(ResolveRequest<'a>),
    /// Use the exact immutable resource obtained for a request, including a cache hit.
    Retained {
        request: ResolveRequest<'a>,
        identity: &'a ResourceIdentity,
    },
    /// A retained stylesheet dependency admitted before each execution.
    Dependency(&'a ResourceIdentity),
}

/// Caller-owned resource permission refusal, independent of transport failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AccessDenialReason {
    NotGranted,
    Revoked,
    Expired,
}

impl ResourceAccess<'_> {
    /// Construct a typed permission refusal without conflating it with transport failure.
    #[must_use]
    pub fn denied(self, reason: AccessDenialReason) -> super::Error {
        let resource = match self {
            Self::Request(request) | Self::Retained { request, .. } => request.uri,
            Self::Dependency(identity) => &identity.0,
        };
        super::Error::ResourceAccessDenied {
            resource: resource.into(),
            reason,
        }
    }
}

/// Explicit resource boundary used by compilation and execution.
pub trait Resolver: Send + Sync {
    /// Authorize use under the caller's current grant, without acquiring resource bytes.
    ///
    /// Called before acquisition and on external document/module cache hits, and for every
    /// compiled dependency before an execution starts. Check expiry, revocation and identity
    /// here: the engine deliberately has no ambient clock or transport policy. Successful
    /// authorization binds the immediately following use; callers must keep identities immutable
    /// and make the acquisition enforce the same grant atomically where revocation can race.
    /// In-memory resolvers with permanent grants may explicitly return `Ok(())`.
    ///
    /// # Errors
    /// Returns a typed access denial when the current grant refuses the resource.
    fn authorize(&self, access: ResourceAccess<'_>) -> Result<()>;

    /// Resolve one URI reference and return stable provenance with its bytes.
    ///
    /// Path-like fallback resolution removes `.` and `..` segments (RFC 3986
    /// section 5.2.4), except the `..` segments a relative result keeps above its
    /// start. A resolver that maps the result onto a filesystem must still
    /// canonicalize it and enforce its configured root boundary before reading any
    /// bytes.
    ///
    /// # Errors
    /// Returns acquisition or access failures without substituting another resource.
    fn resolve(&self, request: ResolveRequest<'_>) -> Result<ResolvedResource>;

    /// Admit the decoded text of a resource this resolver returned before the
    /// engine parses it as XML (a `document()` target or a stylesheet module),
    /// within `limits`, what the run still has of its parser work and of its
    /// live workspace. Reports the parser work the check did, whether or not it
    /// admitted the text; the engine charges it to the run. A resolver that
    /// applies no XML input rules of its own keeps the default, which admits
    /// every text at no cost.
    fn admit_xml(&self, xml: &str, limits: XmlAdmissionLimits) -> Reported<(), ParseUsage> {
        let _ = (xml, limits);
        Reported {
            outcome: Ok(()),
            usage: ParseUsage::default(),
        }
    }
}

/// What a run still has when a resolver admits a resource's text
/// ([`Resolver::admit_xml`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XmlAdmissionLimits {
    /// Parser work, one charge per pass over a text.
    pub parse_work_bytes: usize,
    /// Live workspace the check may hold while it runs.
    pub owned_bytes: usize,
}

/// The bytes to admit before [`resolve_uri_reference`] builds its result: the
/// base and reference joined by one separator (RFC 3986 section 5.2.3), each
/// byte percent-encoded at most once into three (section 2.1). Host
/// normalization can still lengthen a short host (an IPv4 number, an IDNA
/// label), so the caller settles the actual length against this in both
/// directions.
pub(crate) fn resolved_uri_bound(base: Option<&str>, reference: &str) -> Option<usize> {
    base.map_or(0, str::len)
        .checked_add(reference.len())?
        .checked_add(1)?
        .checked_mul(3)
}

/// Whether [`resolve_uri_reference`] reads the base to resolve `reference`:
/// an absolute URI is its own target, and its resolution parses it alone.
pub(crate) fn resolution_reads_base(reference: &str) -> bool {
    url::Url::parse(reference).is_err()
}

pub(crate) fn resolve_uri_reference(base: Option<&str>, reference: &str) -> String {
    // A parsed URL hands over its serialization rather than a copy of it, so
    // no more than the parsed base and the result are live at once.
    if let Ok(absolute) = url::Url::parse(reference) {
        return absolute.into();
    }
    if let Some(base) = base {
        if let Ok(base_url) = url::Url::parse(base) {
            if let Ok(joined) = base_url.join(reference) {
                drop(base_url);
                return joined.into();
            }
            if base_url.cannot_be_a_base()
                && let Some(joined) = resolve_rootless_absolute_uri(&base_url, reference)
            {
                return joined;
            }
        }
        // An empty, fragment-only or query-only reference keeps the base's
        // path (RFC 3986 section 5.2.2), in the normal form a relative-path
        // reference merged with it gets, so every form of one resource is
        // looked up under one key.
        if reference.is_empty() || reference.starts_with('#') {
            let document = base.split_once('#').map_or(base, |(document, _)| document);
            let mut target = normalized_reference(document);
            target.push_str(reference);
            return target;
        }
        if reference.starts_with('?') {
            let document = base.split(['?', '#']).next().unwrap_or(base);
            let mut target = normalized_reference(document);
            target.push_str(reference);
            return target;
        }
        if reference.starts_with("//") {
            return normalized_reference(reference);
        }
        let base_path = base.split(['?', '#']).next().unwrap_or(base);
        let (authority, base_path) = split_authority(base_path);
        if reference.starts_with('/') {
            return with_authority(authority, without_dot_segments(reference));
        }
        // Section 5.2.3: the reference replaces the base's last segment; a
        // base with an authority and an empty path merges to `/reference`,
        // and a base path without a slash to the reference alone.
        let merged = match base_path.rsplit_once('/') {
            Some((directory, _)) => format!("{directory}/{reference}"),
            None if !authority.is_empty() => format!("/{reference}"),
            None => reference.to_owned(),
        };
        return with_authority(authority, without_dot_segments(&merged));
    }
    // Without a base the reference is the target as written; its dot
    // segments still go (RFC 3986 section 5.2.4), so a source finds it under
    // the key a base would have given its normal form.
    if reference.is_empty() || reference.starts_with(['#', '?']) {
        return reference.to_owned();
    }
    normalized_reference(reference)
}

/// `reference` without dot segments. A network-path reference brings its own
/// authority, which is no path segment for their removal (RFC 3986 section
/// 5.2.2).
fn normalized_reference(reference: &str) -> String {
    let (authority, path) = split_authority(reference);
    with_authority(authority, without_dot_segments(path))
}

/// `path` after `authority`. Without an authority a path that starts with
/// two slashes would read as one (RFC 3986 section 3.3), which dot-segment
/// removal can produce (`/a/..//b`): such a path keeps a `/.` before them.
/// The removed segment was longer than the two bytes this adds.
fn with_authority(authority: &str, mut path: String) -> String {
    if authority.is_empty() {
        if path.starts_with("//") {
            path.insert_str(0, "/.");
        }
        return path;
    }
    path.insert_str(0, authority);
    path
}

/// `uri` split into its `//authority` (empty without one) and the rest.
fn split_authority(uri: &str) -> (&str, &str) {
    let Some(after) = uri.strip_prefix("//") else {
        return ("", uri);
    };
    let end = after.find(['/', '?', '#']).map_or(uri.len(), |at| at + 2);
    uri.split_at(end)
}

/// `uri` with the `.` and `..` segments of its path removed (RFC 3986
/// section 5.2.4), its query and fragment kept as they are. A relative path
/// keeps the `..` segments that climb above its start, which nothing can
/// remove without a base, as libxml2's `xmlNormalizeURIPath` keeps them.
fn without_dot_segments(uri: &str) -> String {
    let split = uri.find(['?', '#']).unwrap_or(uri.len());
    let (path, rest) = uri.split_at(split);
    let absolute = path.starts_with('/');
    let body = if absolute { &path[1..] } else { path };
    // The kept segments are written in place, joined by slashes, so the
    // result never holds more than `uri`, which its resolution was charged.
    let mut normalized = String::with_capacity(uri.len());
    if absolute {
        normalized.push('/');
    }
    let start = normalized.len();
    // Segments kept, and how many of them are leading `..` segments.
    let (mut kept, mut climbs) = (0usize, 0usize);
    // A path ending in a dot segment names a directory, so it keeps its slash.
    let mut directory = false;
    for segment in body.split('/') {
        directory = matches!(segment, "." | "..");
        let push = match segment {
            "." => false,
            // A `..` removes the last kept segment that is not one itself.
            ".." if kept > climbs => {
                let cut = normalized[start..]
                    .rfind('/')
                    .map_or(start, |slash| start + slash);
                normalized.truncate(cut);
                kept -= 1;
                false
            }
            ".." => {
                climbs += usize::from(!absolute);
                !absolute
            }
            _ => true,
        };
        if push {
            if kept > 0 {
                normalized.push('/');
            }
            normalized.push_str(segment);
            kept += 1;
        }
    }
    if directory && kept > 0 {
        normalized.push('/');
    }
    // A relative directory its dot segments emptied names its start, "./",
    // not the empty reference to the document itself. It lost a segment and
    // a `..` of at least that length, so the result still fits `uri`.
    if directory && kept == 0 && !absolute && normalized.is_empty() {
        normalized.push_str("./");
    }
    // RFC 3986 section 4.2: a relative path whose first segment holds a colon
    // keeps a leading `./`, or it reads as a scheme; one whose first segment
    // its dot segments emptied keeps it too, or it reads as root-relative,
    // whether a segment or only the directory slash follows it. Such a path
    // reached here only by losing a dot segment of at least that length, so
    // the result still holds no more than `uri`.
    if !absolute
        && (normalized.starts_with('/')
            || normalized
                .split('/')
                .next()
                .is_some_and(|first| first.contains(':')))
    {
        normalized.insert_str(0, "./");
    }
    normalized.push_str(rest);
    normalized
}

fn resolve_rootless_absolute_uri(base: &url::Url, reference: &str) -> Option<String> {
    // XML Base section 4 uses RFC 3986 section 5.2 reference resolution. `url` deliberately
    // treats a rootless absolute URI as opaque, so provide a temporary hierarchical path to reuse
    // its merge and dot-segment removal, then restore the RFC rootless result form.
    // https://www.rfc-editor.org/rfc/rfc3986#section-5.2
    let mut synthetic = url::Url::parse(&format!(
        "{}:/{}",
        base.scheme(),
        base.path().strip_prefix('/').unwrap_or(base.path())
    ))
    .ok()?;
    synthetic.set_query(base.query());
    synthetic.set_fragment(base.fragment());
    let mut joined = synthetic.join(reference).ok()?.to_string();
    if reference.starts_with('/') {
        return Some(joined);
    }
    let synthetic_root = base.scheme().len() + 1;
    debug_assert_eq!(joined.as_bytes().get(synthetic_root), Some(&b'/'));
    joined.remove(synthetic_root);
    Some(joined)
}

pub(crate) fn decode_resource(
    bytes: &[u8],
    explicit: Option<&str>,
    parsed_xml: bool,
    maximum_decoded_bytes: usize,
) -> std::result::Result<String, xml_sec_xml_input::Error> {
    let decoded = if parsed_xml {
        xml_sec_xml_input::decode_xml_bounded(bytes, explicit, maximum_decoded_bytes)
    } else {
        xml_sec_xml_input::decode_text_bounded(
            bytes,
            explicit.unwrap_or("UTF-8"),
            maximum_decoded_bytes,
        )
    };
    decoded.map(std::borrow::Cow::into_owned)
}

/// Resolver that denies every external resource.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoResolver;

impl Resolver for NoResolver {
    fn authorize(&self, access: ResourceAccess<'_>) -> Result<()> {
        Err(access.denied(AccessDenialReason::NotGranted))
    }

    fn resolve(&self, request: ResolveRequest<'_>) -> Result<ResolvedResource> {
        Err(ResourceAccess::Request(request).denied(AccessDenialReason::NotGranted))
    }
}

#[cfg(test)]
mod tests;
