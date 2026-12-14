//! The XSLT security preferences, shaped like libxslt's `security.h`.
//!
//! A preference block holds, for each kind of access a stylesheet may ask
//! for, the check that decides it: allow, forbid, or a caller's function.
//! A kind without a check is unrestricted, as in libxslt.

use std::ffi::{c_char, c_int, c_void};

/// A kind of access a stylesheet may ask for, libxslt's `xsltSecurityOption`
/// with its values.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum SecurityOption {
    /// Reading a local file (`XSLT_SECPREF_READ_FILE`).
    ReadFile = 1,
    /// Writing a local file (`XSLT_SECPREF_WRITE_FILE`).
    WriteFile = 2,
    /// Creating a directory for a written file (`XSLT_SECPREF_CREATE_DIRECTORY`).
    CreateDirectory = 3,
    /// Reading a network resource (`XSLT_SECPREF_READ_NETWORK`).
    ReadNetwork = 4,
    /// Writing a network resource (`XSLT_SECPREF_WRITE_NETWORK`).
    WriteNetwork = 5,
}

impl SecurityOption {
    /// Every option, in the order of their values.
    pub const ALL: [Self; 5] = [
        Self::ReadFile,
        Self::WriteFile,
        Self::CreateDirectory,
        Self::ReadNetwork,
        Self::WriteNetwork,
    ];

    /// libxslt's name of the option.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ReadFile => "XSLT_SECPREF_READ_FILE",
            Self::WriteFile => "XSLT_SECPREF_WRITE_FILE",
            Self::CreateDirectory => "XSLT_SECPREF_CREATE_DIRECTORY",
            Self::ReadNetwork => "XSLT_SECPREF_READ_NETWORK",
            Self::WriteNetwork => "XSLT_SECPREF_WRITE_NETWORK",
        }
    }

    const fn index(self) -> usize {
        self as usize - 1
    }
}

/// A value that names no [`SecurityOption`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("{0} names no XSLT security option")]
pub struct UnknownOption(pub c_int);

impl TryFrom<c_int> for SecurityOption {
    type Error = UnknownOption;

    fn try_from(value: c_int) -> Result<Self, Self::Error> {
        Self::ALL
            .into_iter()
            .find(|option| *option as c_int == value)
            .ok_or(UnknownOption(value))
    }
}

/// A caller's check function, libxslt's `xsltSecurityCheck`: it receives the
/// preference block, the transformation context and the path or URL, and
/// returns 1 to allow, 0 to forbid and -1 on error.
pub type CheckFunction =
    unsafe extern "C" fn(sec: *mut c_void, ctxt: *mut c_void, value: *const c_char) -> c_int;

/// The check that decides one kind of access.
#[derive(Debug, Clone, Copy)]
pub enum SecurityCheck {
    /// Always allowed (libxslt's `xsltSecurityAllow`).
    Allow,
    /// Always forbidden (libxslt's `xsltSecurityForbid`).
    Forbid,
    /// Decided by the caller's function.
    Custom(CheckFunction),
}

impl PartialEq for SecurityCheck {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Allow, Self::Allow) | (Self::Forbid, Self::Forbid) => true,
            (Self::Custom(a), Self::Custom(b)) => std::ptr::fn_addr_eq(*a, *b),
            _ => false,
        }
    }
}

impl Eq for SecurityCheck {}

/// A preference block, libxslt's `xsltSecurityPrefs`: one optional check per
/// [`SecurityOption`]. A new block has none, so it restricts nothing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SecurityPrefs {
    checks: [Option<SecurityCheck>; 5],
}

impl SecurityPrefs {
    /// A block that forbids every kind of access, the preferences libxmlsec1
    /// installs for its XSLT transform.
    #[must_use]
    pub const fn forbid_all() -> Self {
        Self {
            checks: [Some(SecurityCheck::Forbid); 5],
        }
    }

    /// Sets the check of `option`; `None` leaves it unrestricted
    /// (`xsltSetSecurityPrefs`).
    pub const fn set(&mut self, option: SecurityOption, check: Option<SecurityCheck>) {
        self.checks[option.index()] = check;
    }

    /// The check of `option`, `None` when unrestricted (`xsltGetSecurityPrefs`).
    #[must_use]
    pub const fn get(&self, option: SecurityOption) -> Option<SecurityCheck> {
        self.checks[option.index()]
    }
}

/// What libxslt's `xsltCheckRead` asks before a stylesheet reads `url`: the
/// option that decides it and the value its check receives, `None` standing
/// for a null pointer. A URL without `://` is a local file named by the URL
/// itself; otherwise the URL is parsed as a URI, and one without a scheme or
/// with the scheme `file` (compared exactly, as libxslt compares it) is a
/// local file named by its unescaped path, any other a network resource named
/// by the URL. `None` when the URL holds `://` but is no URI, which
/// `xsltCheckRead` reports as an error.
#[must_use]
pub fn read_target(url: &str) -> Option<(SecurityOption, Option<Vec<u8>>)> {
    if !url.contains("://") {
        return Some((SecurityOption::ReadFile, Some(url.as_bytes().to_vec())));
    }
    let (scheme, path) = parse_uri(url)?;
    Some(match scheme {
        None | Some("file") => (SecurityOption::ReadFile, path),
        Some(_) => (SecurityOption::ReadNetwork, Some(url.as_bytes().to_vec())),
    })
}

/// The scheme and unescaped path of `uri` as libxml2's `xmlParseURI` reads
/// them (RFC 3986 section 3, no lenient characters), `None` when `uri` is not
/// a URI reference. The path is `None` when it is empty.
/// <https://www.rfc-editor.org/rfc/rfc3986#section-3>
fn parse_uri(uri: &str) -> Option<(Option<&str>, Option<Vec<u8>>)> {
    let bytes = uri.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        match bytes[at] {
            b'%' => {
                let escape = bytes.get(at + 1..at + 3)?;
                if !escape.iter().all(u8::is_ascii_hexdigit) {
                    return None;
                }
                at += 3;
            }
            byte if allowed(byte) => at += 1,
            _ => return None,
        }
    }
    let (scheme, rest) = match uri.split_once(':') {
        Some((scheme, rest)) if is_scheme(scheme) => (Some(scheme), rest),
        _ => (None, uri),
    };
    // fragment = *( pchar / "/" / "?" ), section 3.5: it ends the reference.
    let (rest, fragment) = rest.split_once('#').unwrap_or((rest, ""));
    // query = *( pchar / "/" / "?" ), section 3.4.
    let (hierarchy, query) = rest.split_once('?').unwrap_or((rest, ""));
    if !query.bytes().chain(fragment.bytes()).all(query_char) {
        return None;
    }
    let path = match hierarchy.strip_prefix("//") {
        Some(rest) => {
            let end = rest.find('/').unwrap_or(rest.len());
            if !is_authority(&rest[..end]) {
                return None;
            }
            &rest[end..]
        }
        // A relative reference's first segment holds no ":" (path-noscheme,
        // section 4.2): `1x://host/x` has no scheme and is no reference.
        None if scheme.is_none()
            && hierarchy
                .split('/')
                .next()
                .is_some_and(|segment| segment.contains(':')) =>
        {
            return None;
        }
        None => hierarchy,
    };
    // A path is segments of pchar separated by "/", section 3.3.
    if !path.bytes().all(|byte| pchar(byte) || byte == b'/') {
        return None;
    }
    Some((scheme, (!path.is_empty()).then(|| unescape(path))))
}

/// An octet of `pchar` (`unreserved / pct-encoded / sub-delims / ":" / "@"`),
/// with the percent escapes already checked, RFC 3986 section 3.3.
fn pchar(byte: u8) -> bool {
    reg_name(byte) || byte == b':' || byte == b'@'
}

/// An octet of a query or a fragment: `pchar / "/" / "?"`, RFC 3986
/// sections 3.4 and 3.5.
fn query_char(byte: u8) -> bool {
    pchar(byte) || byte == b'/' || byte == b'?'
}

/// `[ userinfo "@" ] host [ ":" port ]`, RFC 3986 section 3.2, with the
/// percent escapes already checked: libxml2's `xmlParse3986Authority` refuses
/// anything else, so the URI has no path to check.
/// <https://www.rfc-editor.org/rfc/rfc3986#section-3.2>
fn is_authority(authority: &str) -> bool {
    // userinfo = *( unreserved / pct-encoded / sub-delims / ":" ), section 3.2.1
    let host_port = match authority.split_once('@') {
        Some((userinfo, rest)) if userinfo.bytes().all(|byte| reg_name(byte) || byte == b':') => {
            rest
        }
        Some(_) => return false,
        None => authority,
    };
    // IP-literal = "[" ( IPv6address / IPvFuture ) "]", section 3.2.2; both
    // forms use only hex digits, unreserved, sub-delims and ":".
    let port = if let Some(literal) = host_port.strip_prefix('[') {
        let Some((inside, rest)) = literal.split_once(']') else {
            return false;
        };
        if inside.is_empty() || !inside.bytes().all(|byte| reg_name(byte) || byte == b':') {
            return false;
        }
        match rest.strip_prefix(':') {
            Some(port) => Some(port),
            None if rest.is_empty() => None,
            None => return false,
        }
    } else {
        // reg-name = *( unreserved / pct-encoded / sub-delims ), section 3.2.2
        let (host, port) = match host_port.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (host_port, None),
        };
        if !host.bytes().all(reg_name) {
            return false;
        }
        port
    };
    // port = *DIGIT, section 3.2.3; libxml2's xmlParse3986Port refuses a
    // `:` without digits and a value past INT_MAX, so they fail here too.
    port.is_none_or(|port| {
        !port.is_empty()
            && port.bytes().all(|byte| byte.is_ascii_digit())
            && port.parse::<i32>().is_ok()
    })
}

/// An octet of `reg-name`: unreserved, sub-delims or part of a
/// percent escape (`%` and the hex digits after it), RFC 3986 section 3.2.2.
fn reg_name(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=%".contains(&byte)
}

/// Whether `byte` may appear unescaped in a URI reference: unreserved,
/// reserved (gen-delims and sub-delims), RFC 3986 section 2.
fn allowed(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"-._~:/?#[]@!$&'()*+,;=".contains(&byte)
}

/// `ALPHA *( ALPHA / DIGIT / "+" / "-" / "." )`, RFC 3986 section 3.1.
fn is_scheme(text: &str) -> bool {
    let mut bytes = text.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(&byte))
}

/// `text` with every `%XX` replaced by its octet; the escapes were checked.
fn unescape(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'%' {
            let digits = std::str::from_utf8(&bytes[at + 1..at + 3]).unwrap_or("00");
            out.push(u8::from_str_radix(digits, 16).unwrap_or(0));
            at += 3;
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    out
}

/// What libxslt's `xsltCheckRead` decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadDecision {
    /// The read may go ahead (1).
    Allowed,
    /// The check of the option refused it (0).
    Refused(SecurityOption),
    /// The URL could not be parsed (-1).
    Failed,
}

#[cfg(test)]
mod tests;
