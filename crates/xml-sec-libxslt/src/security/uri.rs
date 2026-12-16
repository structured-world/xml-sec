//! The URI reading of libxml2's `xmlParseURI` that `xsltCheckRead` relies
//! on: RFC 3986 section 3 with libxml2's own departures, each noted where it
//! applies. <https://www.rfc-editor.org/rfc/rfc3986#section-3>

/// The scheme and unescaped path of `uri` as `xmlParseURI` reads them, `None`
/// when it is no URI reference. The path is `None` when it is empty.
pub(super) fn parse_uri(uri: &str) -> Option<(Option<&str>, Option<Vec<u8>>)> {
    let bytes = uri.as_bytes();
    // URI-reference = URI / relative-ref, section 4.1: an absolute URI first,
    // the relative reference when that fails.
    let (scheme, path) = absolute(bytes).or_else(|| relative(bytes).map(|path| (0, path)))?;
    let scheme = (scheme > 0).then(|| &uri[..scheme]);
    let path = &uri[path.0..path.1];
    Some((scheme, (!path.is_empty()).then(|| unescape(path))))
}

/// `scheme ":" hier-part [ "?" query ] [ "#" fragment ]`, section 3: the
/// scheme's length and the path's range.
fn absolute(bytes: &[u8]) -> Option<(usize, (usize, usize))> {
    // scheme = ALPHA *( ALPHA / DIGIT / "+" / "-" / "." ), section 3.1
    if !bytes.first()?.is_ascii_alphabetic() {
        return None;
    }
    let scheme = 1 + bytes[1..]
        .iter()
        .take_while(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(byte))
        .count();
    if bytes.get(scheme) != Some(&b':') {
        return None;
    }
    let start = scheme + 1;
    let path = if bytes[start..].starts_with(b"//") {
        let from = authority(bytes, start + 2)?;
        (from, path_abempty(bytes, from))
    } else if bytes.get(start) == Some(&b'/') {
        (start, path_absolute(bytes, start))
    } else if pchar(bytes, start).is_some() {
        (start, path_rootless(bytes, start, None)?)
    } else {
        (start, start)
    };
    tail(bytes, path.1).then_some((scheme, path))
}

/// `relative-part [ "?" query ] [ "#" fragment ]`, section 4.2: the path's
/// range.
fn relative(bytes: &[u8]) -> Option<(usize, usize)> {
    let path = if bytes.starts_with(b"//") {
        let from = authority(bytes, 2)?;
        (from, path_abempty(bytes, from))
    } else if bytes.first() == Some(&b'/') {
        (0, path_absolute(bytes, 0))
    } else if pchar(bytes, 0).is_some() {
        // path-noscheme: its first segment holds no ":".
        (0, path_rootless(bytes, 0, Some(b':'))?)
    } else {
        (0, 0)
    };
    tail(bytes, path.1).then_some(path)
}

/// Whether `[ "?" query ] [ "#" fragment ]` ends the reference at `at`.
fn tail(bytes: &[u8], mut at: usize) -> bool {
    // query = *( pchar / "/" / "?" ), section 3.4
    if bytes.get(at) == Some(&b'?') {
        at = scan(bytes, at + 1, |bytes, at| {
            pchar(bytes, at).or_else(|| b"/?".contains(&bytes[at]).then_some(1))
        });
    }
    // fragment = *( pchar / "/" / "?" ), section 3.5; libxml2 also takes "["
    // and "]", which XPointer scheme selection uses.
    if bytes.get(at) == Some(&b'#') {
        at = scan(bytes, at + 1, |bytes, at| {
            pchar(bytes, at).or_else(|| b"/?[]".contains(&bytes[at]).then_some(1))
        });
    }
    at == bytes.len()
}

/// `[ userinfo "@" ] host [ ":" port ]` from `at`, section 3.2: where it
/// ends.
fn authority(bytes: &[u8], at: usize) -> Option<usize> {
    // userinfo = *( unreserved / pct-encoded / sub-delims / ":" ), 3.2.1
    let userinfo = scan(bytes, at, |bytes, at| {
        unreserved_or_sub_delim(bytes, at).or_else(|| (bytes[at] == b':').then_some(1))
    });
    let host = if bytes.get(userinfo) == Some(&b'@') {
        userinfo + 1
    } else {
        at
    };
    // host = IP-literal / IPv4address / reg-name, 3.2.2. libxml2 reads an
    // IP-literal as any octets up to "]"; its IPv4address reading never
    // completes, so such a host is read as a reg-name.
    let end = if bytes.get(host) == Some(&b'[') {
        let inside = &bytes[host + 1..];
        // A C string ends at its first NUL, which no URI holds.
        let close = inside.iter().position(|&byte| byte == b']' || byte == 0)?;
        if inside[close] != b']' {
            return None;
        }
        host + 1 + close + 1
    } else {
        // reg-name = *( unreserved / pct-encoded / sub-delims )
        scan(bytes, host, unreserved_or_sub_delim)
    };
    if bytes.get(end) != Some(&b':') {
        return Some(end);
    }
    // port = *DIGIT, 3.2.3; libxml2 refuses a ":" without digits and a value
    // past INT_MAX.
    let digits = bytes[end + 1..]
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    let port = std::str::from_utf8(&bytes[end + 1..end + 1 + digits]).ok()?;
    (digits > 0 && port.parse::<i32>().is_ok()).then_some(end + 1 + digits)
}

/// `path-abempty = *( "/" segment )`, section 3.3: where it ends.
fn path_abempty(bytes: &[u8], mut at: usize) -> usize {
    while bytes.get(at) == Some(&b'/') {
        at = segment(bytes, at + 1, None);
    }
    at
}

/// `path-absolute = "/" [ segment-nz *( "/" segment ) ]`, section 3.3.
fn path_absolute(bytes: &[u8], at: usize) -> usize {
    let first = segment(bytes, at + 1, None);
    if first == at + 1 {
        return first;
    }
    path_abempty(bytes, first)
}

/// `segment-nz *( "/" segment )`, section 3.3, whose first segment holds no
/// `forbid`: path-rootless, or path-noscheme with ":".
fn path_rootless(bytes: &[u8], at: usize, forbid: Option<u8>) -> Option<usize> {
    let first = segment(bytes, at, forbid);
    (first != at).then(|| path_abempty(bytes, first))
}

/// `segment = *pchar` from `at`, without `forbid`: where it ends.
fn segment(bytes: &[u8], at: usize, forbid: Option<u8>) -> usize {
    scan(bytes, at, |bytes, at| {
        if Some(bytes[at]) == forbid {
            None
        } else {
            pchar(bytes, at)
        }
    })
}

/// Where the octets from `at` that `step` takes end; `step` gives how many
/// octets one character takes.
fn scan(bytes: &[u8], mut at: usize, step: impl Fn(&[u8], usize) -> Option<usize>) -> usize {
    while at < bytes.len()
        && let Some(width) = step(bytes, at)
    {
        at += width;
    }
    at
}

/// `pchar = unreserved / pct-encoded / sub-delims / ":" / "@"` at `at`,
/// section 3.3: how many octets it takes.
fn pchar(bytes: &[u8], at: usize) -> Option<usize> {
    unreserved_or_sub_delim(bytes, at).or_else(|| b":@".contains(bytes.get(at)?).then_some(1))
}

/// `unreserved / pct-encoded / sub-delims` at `at`, sections 2.1 to 2.3:
/// how many octets it takes.
fn unreserved_or_sub_delim(bytes: &[u8], at: usize) -> Option<usize> {
    let byte = *bytes.get(at)?;
    if byte.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=".contains(&byte) {
        return Some(1);
    }
    let escape = bytes.get(at + 1..at + 3)?;
    (byte == b'%' && escape.iter().all(u8::is_ascii_hexdigit)).then_some(3)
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
