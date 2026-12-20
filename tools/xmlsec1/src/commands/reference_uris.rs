//! `--enabled-reference-uris` and `--enabled-key-data`: the URI classes a
//! signature's `Reference`s may use and the `KeyInfo` sources verification
//! reads, as libxmlsec1's command names them, and the local files a listed
//! `local` class lets the command read for a `Reference` no `--url-map`
//! names. libxmlsec1 opens such a file as its URI names it, a relative path
//! from the working directory, and so does the command; without the class
//! it reads only what `--url-map` maps.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read as _;

use xml_sec::XmlDocument;
use xml_sec::policy::{KeySourceKind, KeySourcePolicy, ResourcePolicy};
use xml_sec::xmldsig::uri::LazyExternalResources;
use xml_sec::xmldsig::{ExternalUriLocation, PlainPathReading, UriTypeSet, VerifyContext};

use super::CommandError;
use crate::args::Invocation;

/// The `Reference` URI classes `--enabled-reference-uris` lists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ReferenceUris {
    classes: UriTypeSet,
}

impl ReferenceUris {
    /// The option's classes, `None` when it is absent. libxmlsec1 reads a
    /// comma-separated list of `empty`, `same-doc`, `local`, `remote` and
    /// `any`; each maps onto the policy's URI classes and external
    /// locations, which the operation enforces. Only `local` lets the command
    /// read a file.
    pub(super) fn from_invocation(invocation: &Invocation) -> Result<Option<Self>, CommandError> {
        let Some(option) = invocation.values("enabled-reference-uris").last() else {
            return Ok(None);
        };
        // Each class as libxmlsec1's bits: empty, same document, local and
        // remote.
        let mut listed = [false; 4];
        for name in list_text(option.value.as_deref(), "--enabled-reference-uris")?.split(',') {
            let set: &[usize] = match name {
                "empty" => &[0],
                "same-doc" => &[1],
                "local" => &[2],
                "remote" => &[3],
                "any" => &[0, 1, 2, 3],
                other => {
                    return Err(CommandError::Usage(format!(
                        "invalid uri type: \"{other}\""
                    )));
                }
            };
            for &class in set {
                listed[class] = true;
            }
        }
        let [empty, same_document, local, remote] = listed;
        Ok(Some(Self {
            classes: UriTypeSet::new(empty, same_document, false)
                .with_external_locations(local, remote),
        }))
    }

    /// The URI classes the policy admits for `Reference`s.
    pub(super) const fn classes(self) -> UriTypeSet {
        self.classes
    }

    /// Whether a `Reference` to a local file no `--url-map` names is read:
    /// the policy admits local external URIs.
    pub(super) const fn reads_local(self) -> bool {
        self.classes.allows_location(ExternalUriLocation::Local)
    }
}

/// The key sources `--enabled-key-data` lists, `None` when it is absent.
/// libxmlsec1 enables the listed key data and no other; the names are those
/// `--list-key-data` prints, plus the `KeyInfo` children libxmlsec1 registers
/// as key data. A key type name (`rsa`, `dsa`, `ec`, `dh`) admits a
/// `KeyValue` child of its type, so `key-value,rsa` reads an `RSAKeyValue`
/// and passes over an `ECKeyValue`; other key type names enable no source.
/// A key the command was given is not key data and stays usable.
pub(super) fn key_sources(
    invocation: &Invocation,
) -> Result<Option<KeySourcePolicy>, CommandError> {
    let mut listed = invocation.values("enabled-key-data").peekable();
    if listed.peek().is_none() {
        return Ok(None);
    }
    let mut sources = KeySourcePolicy::NONE;
    sources.insert(KeySourceKind::PresetKey);
    // libxmlsec1 reads only the key data it enables and passes over the rest.
    sources.set_skip_disabled(true);
    for option in listed {
        for name in list_text(option.value.as_deref(), "--enabled-key-data")?.split(',') {
            match name {
                "key-name" => sources.insert(KeySourceKind::KeyName),
                "key-value" => sources.insert(KeySourceKind::KeyValue),
                "der-encoded-key-value" => sources.insert(KeySourceKind::DerEncodedKeyValue),
                "x509" | "raw-x509-cert" => sources.insert(KeySourceKind::X509Data),
                "key-info-reference" => sources.insert(KeySourceKind::KeyInfoReference),
                "retrieval-method" => sources.insert(KeySourceKind::RetrievalMethod),
                // A key type reads its KeyValue child: with `key-value` it
                // admits that kind of value, as libxmlsec1 reads a KeyValue
                // child only through an enabled key data of its type.
                "rsa" => sources.insert(KeySourceKind::RsaKeyValue),
                "dsa" => sources.insert(KeySourceKind::DsaKeyValue),
                "ec" => sources.insert(KeySourceKind::EcKeyValue),
                "dh" => sources.insert(KeySourceKind::DhKeyValue),
                name if crate::capabilities::KEY_DATA.contains(&name) => {}
                other => {
                    return Err(CommandError::Usage(format!(
                        "unknown key data: \"{other}\""
                    )));
                }
            }
        }
    }
    Ok(Some(sources))
}

/// The keys of the local `Reference` files the verification `context`
/// would read from `document` that no `--url-map` names, as the core lists
/// the selected signature's references; none unless `uris` lists `local`.
/// A URI `--url-map` names is never read from disk, whether its file was
/// loaded or left out under a limit.
pub(super) fn local_reference_keys(
    (uris, invocation): (Option<ReferenceUris>, &Invocation),
    context: &VerifyContext<'_>,
    document: &XmlDocument,
) -> Result<Vec<String>, CommandError> {
    if !uris.is_some_and(ReferenceUris::reads_local) {
        return Ok(Vec::new());
    }
    let mut keys = context
        .reference_resource_keys(document)
        .map_err(|error| CommandError::Signature(error.to_string()))?;
    let named = mapped_uris(invocation);
    keys.retain(|key| local_path(key).is_some() && !named.contains(key.as_str()));
    Ok(keys)
}

/// Every URI a `--url-map` option names.
pub(super) fn mapped_uris(invocation: &Invocation) -> std::collections::BTreeSet<&str> {
    invocation
        .values("url-map")
        .filter_map(|option| option.parameter.as_deref())
        .collect()
}

/// The mapped resources, what the command's external material budget has
/// left, and the most octets `--uri-read-bytes-limit` lets one URI give
/// (`None` without a limit).
pub(super) type LocalReadLimits<'a> = (&'a BTreeMap<String, Vec<u8>>, usize, Option<usize>);

/// Runs `verify` with the external resources a verification reads: the
/// `mapped` ones, and the `local_keys` files too, read as libxmlsec1 opens
/// them and only once the signature value verified (the set is lazy). Local
/// files share the command's external material budget with the keys,
/// certificates and mapped files already read, and each is held to the URI
/// read limit as a mapped one is; a file past either is unavailable, so the
/// Reference fails.
pub(super) fn with_verification_resources<R>(
    local_keys: Vec<String>,
    (mapped, remaining, uri_most): LocalReadLimits<'_>,
    verify: impl FnOnce(VerificationResources<'_>) -> R,
) -> R {
    if local_keys.is_empty() {
        return verify(VerificationResources::Mapped(mapped));
    }
    let left = std::cell::Cell::new(remaining);
    let fetch = |key: &str, most: usize| fetch_with_budget((mapped, &left, uri_most), key, most);
    let lazy = LazyExternalResources::new(mapped.keys().cloned().chain(local_keys), &fetch);
    verify(VerificationResources::Lazy(&lazy))
}

/// The octets of resource `key` for a lazy verification: a copy of a mapped
/// one from `mapped` (held to the URI limit when the map was read), or a
/// local one from disk, either charged to `left`, the shared budget's
/// remainder, since the lazy set keeps its own copy beside the map; `Err`
/// with the octets transferred, which `left` and the core both charge, for
/// one past it, or a local file past `uri_most`. Each bound is checked on its own, so a file
/// one octet past a smaller bound is never passed on under the larger limit
/// `most` of the operation.
fn fetch_with_budget(
    (mapped, left, uri_most): (
        &BTreeMap<String, Vec<u8>>,
        &std::cell::Cell<usize>,
        Option<usize>,
    ),
    key: &str,
    most: usize,
) -> Result<Vec<u8>, usize> {
    if let Some(bytes) = mapped.get(key) {
        // A mapped file is in memory already: refusing it moves nothing.
        left.set(left.get().checked_sub(bytes.len()).ok_or(0_usize)?);
        return Ok(bytes.clone());
    }
    let bound = uri_most.map_or(left.get(), |uri| uri.min(left.get()));
    // A failed or refused read moved its octets all the same: they are spent
    // from the command's remainder, as a signing read's are, besides the
    // core's charge to its own total. A read stops one octet past the
    // remainder at most, which then is spent whole: stopping at zero is the
    // rule, an exhausted remainder, not a masked overflow.
    let spend = |transferred: usize| {
        left.set(left.get().saturating_sub(transferred));
        transferred
    };
    let bytes = read_local(key, most.min(bound), left.get()).map_err(spend)?;
    if bytes.len() > bound {
        // The read stopped one octet past the bound; those octets moved.
        return Err(spend(bytes.len()));
    }
    // A probe past `most` is refused by the operation and never kept, so it
    // is passed on uncharged for the core to report its typed size refusal.
    if bytes.len() <= most {
        left.set(left.get() - bytes.len());
    }
    Ok(bytes)
}

/// The external resources a verification reads, attached to its context.
pub(super) enum VerificationResources<'a> {
    /// The `--url-map` resources alone.
    Mapped(&'a BTreeMap<String, Vec<u8>>),
    /// Those and local files, fetched once the signature value verified.
    Lazy(&'a LazyExternalResources<'a>),
}

impl<'a> VerificationResources<'a> {
    /// `context` reading these resources.
    pub(super) fn attach<'c>(self, context: VerifyContext<'c>) -> VerifyContext<'c>
    where
        'a: 'c,
    {
        // Local files are opened by name as written, and --url-map keys are
        // never decoded either.
        let context = context.plain_path_reading(PlainPathReading::AsWritten);
        match self {
            Self::Mapped(mapped) => context.external_resources(mapped),
            Self::Lazy(lazy) => context.lazy_external_resources(lazy),
        }
    }
}

/// Adds to `mapped` the local `Reference` data signing `document` needs that
/// no `--url-map` names, as the core lists it under `listing`, each charged
/// to `budget` within the policy's per-resource limit. A file past
/// `uri_most`, the URI read limit, is left out as a mapped one is, so its
/// Reference fails; a URI `--url-map` names in `invocation` is never read
/// from disk, even when its mapped file was left out.
pub(super) fn add_signing_local_resources(
    (listing, invocation): (xml_sec::xmldsig::SignContext<'_>, &Invocation),
    document: &XmlDocument,
    (resources, uri_most): (&ResourcePolicy, Option<usize>),
    (mapped, budget): (
        &mut BTreeMap<String, Vec<u8>>,
        &mut super::ExternalMaterialBudget,
    ),
) -> Result<(), CommandError> {
    let needed = listing
        .external_resources(mapped)
        .needed_resources(document)
        .map_err(|error| CommandError::Signature(error.to_string()))?;
    let named = mapped_uris(invocation);
    for resource in needed {
        // The listing names a resource once per Reference; one read and one
        // charge serve every Reference to it.
        if resource.kind != xml_sec::xmldsig::ExternalResourceKind::Reference
            || named.contains(resource.key.as_str())
            || mapped.contains_key(&resource.key)
        {
            continue;
        }
        let most = resources
            .max_external_resource_bytes
            .min(budget.remaining());
        // A read left out or failed transferred its octets all the same:
        // they are charged, as a verification's read is, and a charge past
        // the total ends the reads.
        match read_local(
            &resource.key,
            uri_most.map_or(most, |uri| uri.min(most)),
            budget.remaining(),
        ) {
            Ok(bytes) if uri_most.is_some_and(|uri| bytes.len() > uri) => {
                budget.charge(bytes.len())?;
            }
            Ok(bytes) if bytes.len() > most => {
                return Err(CommandError::ExternalMaterialTooLarge { maximum: most });
            }
            Ok(bytes) => {
                budget.charge(bytes.len())?;
                mapped.insert(resource.key, bytes);
            }
            Err(transferred) => budget.charge(transferred)?,
        }
    }
    Ok(())
}

/// The text of a list option's value, refused when it is not UTF-8.
fn list_text<'v>(value: Option<&'v OsStr>, option: &str) -> Result<&'v str, CommandError> {
    value
        .unwrap_or_default()
        .to_str()
        .ok_or_else(|| CommandError::Usage(format!("{option} requires a UTF-8 list")))
}

/// The file a local resource key names, as libxmlsec1's file callback opens
/// it: a reference without a scheme as it is, a `file:` URI by its path
/// (RFC 8089 section 2: `file:///path`, `file://localhost/path`,
/// `file:/path`) percent-decoded once (RFC 3986 section 2.1); `None` for
/// another scheme, a `file:` URI naming another host, or a malformed escape.
fn local_path(key: &str) -> Option<String> {
    // A reference without a scheme is opened as written below, so its escapes
    // never become separators.
    if ExternalUriLocation::of_read(key, PlainPathReading::AsWritten) != ExternalUriLocation::Local
    {
        return None;
    }
    let Some(rest) = key
        .get(..5)
        .filter(|scheme| scheme.eq_ignore_ascii_case("file:"))
        .map(|_| &key[5..])
    else {
        return Some(key.to_owned()).filter(|path| !path.is_empty());
    };
    let path = match rest.strip_prefix("//") {
        Some(authority) => {
            let (host, path) = authority.split_at(authority.find('/')?);
            (host.is_empty() || host.eq_ignore_ascii_case("localhost")).then_some(path)?
        }
        None => rest,
    };
    let path = percent_decode(path).filter(|path| !path.is_empty())?;
    // RFC 8089 appendix E.2: on Windows `file:///C:/a` names the drive path
    // `C:/a`, as libxml2's file callback opens it; elsewhere `/C:/a` is an
    // ordinary absolute path.
    #[cfg(windows)]
    if let [b'/', drive, b':', ..] = path.as_bytes()
        && drive.is_ascii_alphabetic()
    {
        return Some(path[1..].to_owned());
    }
    Some(path)
}

/// The octets of the local resource `key`, a relative path read from the
/// working directory as libxmlsec1 opens it, at most `most` of them and one
/// more, which the operation refuses; `None` when `key` names no readable
/// local file. The buffer never holds more capacity than those `most + 1`
/// octets: it starts at the file's size, grows within that bound and keeps
/// no more than it read, so a caller charging the octets read charges what
/// is allocated. While it grows the old and the new allocation are both
/// live, so their sum is held to `room`, what the caller's budget has left,
/// and one more octet; a file that would need more is unavailable. `Err`
/// carries the octets the failed read transferred from the file.
pub(super) fn read_local(key: &str, most: usize, room: usize) -> Result<Vec<u8>, usize> {
    const CHUNK: usize = 8192;
    let path = local_path(key).ok_or(0_usize)?;
    let mut file = File::open(path).map_err(|_| 0_usize)?;
    let bound = most.checked_add(1).ok_or(0_usize)?;
    let ceiling = room.checked_add(1).ok_or(0_usize)?;
    // Metadata sizes the buffer once; a file that grows while read still
    // stops at the bound.
    let size = file
        .metadata()
        .ok()
        .and_then(|metadata| usize::try_from(metadata.len()).ok())
        .unwrap_or(0);
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(size.min(bound).min(ceiling))
        .map_err(|_| 0_usize)?;
    let mut chunk = [0_u8; CHUNK];
    while bytes.len() < bound {
        let room = bound - bytes.len();
        // A read failing midway leaves what it had transferred.
        let count = file
            .read(&mut chunk[..room.min(CHUNK)])
            .map_err(|_| bytes.len())?;
        if count == 0 {
            break;
        }
        // The chunk is within the bound, so the sum names no more than it.
        let transferred = bytes.len() + count;
        if bytes.capacity() - bytes.len() < count {
            let grown = bytes
                .capacity()
                .checked_mul(2)
                .map_or(bound, |doubled| doubled.max(transferred).min(bound));
            // The allocator may have given more capacity than asked for.
            if ceiling
                .checked_sub(bytes.capacity())
                .is_none_or(|free| grown > free)
            {
                return Err(transferred);
            }
            bytes
                .try_reserve_exact(grown - bytes.len())
                .map_err(|_| transferred)?;
        }
        bytes.extend_from_slice(&chunk[..count]);
    }
    // A file cut short after its size was read leaves capacity past the
    // octets read, which a caller charging those octets would not pay for.
    bytes.shrink_to_fit();
    Ok(bytes)
}

/// `path` with its percent-encoded octets decoded (RFC 3986 section 2.1), or
/// `None` when an escape is malformed or the result is not UTF-8.
fn percent_decode(path: &str) -> Option<String> {
    let bytes = path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' {
            // Two hexadecimal digits, nothing else: a radix parse alone also
            // takes a sign (`%+A`).
            let hex = path
                .get(at + 1..at + 3)
                .filter(|hex| hex.bytes().all(|byte| byte.is_ascii_hexdigit()))?;
            decoded.push(u8::from_str_radix(hex, 16).ok()?);
            at += 3;
        } else {
            decoded.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8(decoded).ok()
}

#[cfg(test)]
mod tests;
