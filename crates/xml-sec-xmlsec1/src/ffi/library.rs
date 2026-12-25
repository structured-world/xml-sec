//! `xmlsec/xmlsec.h`: library initialization and shutdown, the version
//! check and the default crypto name. The core parser loads no external
//! entity, so `xmlSecSetExternalEntityLoader`, which installs a loader that
//! reads them, is not part of the surface.
//!
//! libxmlsec1 asks its caller to initialize and shut down once per process
//! and not concurrently. This library serializes `xmlSecInit` and
//! `xmlSecShutdown` against each other, so calls that race do not corrupt
//! the registries they set up; operations still run only between them, as
//! libxmlsec1 requires.

use std::ffi::{CString, c_int};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use super::contain;
use super::crypto::{xmlSecCryptoDLInit, xmlSecCryptoDLShutdown};
use super::errors::{self, here, xmlSecErrorsInit, xmlSecErrorsShutdown};
use super::keysdata::{xmlSecKeyDataIdsInit, xmlSecKeyDataIdsShutdown};
use super::transforms::io::{xmlSecIOInit, xmlSecIOShutdown};
use super::transforms::{xmlSecTransformIdsInit, xmlSecTransformIdsShutdown};
use super::version::VERSION;

#[cfg(test)]
mod tests;

/// `xmlSecCheckVersionExactMatch`.
pub(crate) const VERSION_EXACT: c_int = 0;
/// `xmlSecCheckVersionABICompatible`.
const VERSION_ABI_COMPATIBLE: c_int = 1;

/// Held while `xmlSecInit` or `xmlSecShutdown` runs.
static LIFECYCLE: AtomicBool = AtomicBool::new(false);

/// Whether the registries are set up: written only inside [`serialized`].
static INITIALIZED: AtomicBool = AtomicBool::new(false);

/// Runs `body` while no other initialization or shutdown runs.
fn serialized<T>(body: impl FnOnce() -> T) -> T {
    /// Releases the lifecycle on every exit, a panic included.
    struct Release;
    impl Drop for Release {
        fn drop(&mut self) {
            LIFECYCLE.store(false, Ordering::Release);
        }
    }
    while LIFECYCLE
        .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        std::thread::yield_now();
    }
    let _release = Release;
    body()
}

/// `xmlSecInit`: sets up error reporting, the I/O callback list, the crypto
/// library list and the key-data and transform registries; a second call
/// before a shutdown succeeds and changes nothing, as in libxmlsec1.
///
/// # Safety
/// No operation of the library runs concurrently.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecInit() -> c_int {
    contain(-1, || {
        serialized(|| {
            let here = here!("xmlSecInit");
            if INITIALIZED.load(Ordering::Relaxed) {
                return 0;
            }
            // SAFETY: initialization while no operation runs; libxmlsec1
            // ignores the I/O initialization's result.
            unsafe {
                xmlSecErrorsInit();
                xmlSecIOInit();
                if xmlSecCryptoDLInit() < 0 {
                    errors::internal(here, std::ptr::null(), c"xmlSecCryptoDLInit");
                    return -1;
                }
                // A step that fails releases what the steps before it set
                // up: the crypto library list refuses a second
                // initialization, so a leftover one would block the retry.
                if xmlSecKeyDataIdsInit() < 0 {
                    errors::internal(here, std::ptr::null(), c"xmlSecKeyDataIdsInit");
                    xmlSecCryptoDLShutdown();
                    return -1;
                }
                if xmlSecTransformIdsInit() < 0 {
                    errors::internal(here, std::ptr::null(), c"xmlSecTransformIdsInit");
                    xmlSecKeyDataIdsShutdown();
                    xmlSecCryptoDLShutdown();
                    return -1;
                }
            }
            // Only a complete initialization counts: a failed one is run
            // again by the next call.
            INITIALIZED.store(true, Ordering::Relaxed);
            0
        })
    })
}

/// `xmlSecShutdown`: releases what `xmlSecInit` set up; without an
/// initialization it succeeds and changes nothing, as in libxmlsec1.
///
/// # Safety
/// No operation of the library runs concurrently, and none runs afterwards
/// until the library is initialized again.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecShutdown() -> c_int {
    contain(-1, || {
        serialized(|| {
            if !INITIALIZED.load(Ordering::Relaxed) {
                return 0;
            }
            INITIALIZED.store(false, Ordering::Relaxed);
            // SAFETY: shutdown while no operation runs.
            unsafe { release() }
        })
    })
}

/// Releases what `xmlSecInit` set up; -1 when the crypto library list fails
/// to shut down. The error callbacks are reset first, so the reports of the
/// rest of the shutdown never reach a callback the application has unloaded.
///
/// # Safety
/// Runs inside [`serialized`] while no operation runs.
unsafe fn release() -> c_int {
    let mut result = 0;
    // SAFETY: by the caller's contract.
    unsafe {
        xmlSecErrorsShutdown();
        xmlSecTransformIdsShutdown();
        xmlSecKeyDataIdsShutdown();
        if xmlSecCryptoDLShutdown() < 0 {
            errors::internal(
                here!("xmlSecShutdown"),
                std::ptr::null(),
                c"xmlSecCryptoDLShutdown",
            );
            result = -1;
        }
        xmlSecIOShutdown();
    }
    result
}

/// `xmlSecGetDefaultCrypto`: the name of the built-in crypto provider, the
/// one crypto library `xmlSecCryptoDLLoadLibrary` loads.
///
/// # Safety
/// Callable at any time.
#[unsafe(no_mangle)]
pub(crate) extern "C" fn xmlSecGetDefaultCrypto() -> *const u8 {
    static NAME: OnceLock<CString> = OnceLock::new();
    NAME.get_or_init(|| {
        let name = xml_sec::provider::default_provider().name();
        CString::new(name).expect("a provider name has no NUL")
    })
    .as_ptr()
    .cast()
}

/// `xmlSecStrlen`: the length of `text`, 0 for null.
///
/// # Safety
/// `text` is null or NUL-terminated.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecStrlen(text: *const u8) -> usize {
    if text.is_null() {
        return 0;
    }
    // SAFETY: by the caller's contract.
    unsafe { std::ffi::CStr::from_ptr(text.cast()) }
        .to_bytes()
        .len()
}

/// `xmlSecPrintfOneString`: `tmpl` with its first `%s` replaced by `text`,
/// in a new string the caller frees with libxml2's allocator; null on
/// failure.
///
/// # Safety
/// `tmpl` and `text` are null or NUL-terminated.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecPrintfOneString(tmpl: *const u8, text: *const u8) -> *mut u8 {
    contain(std::ptr::null_mut(), || {
        let here = here!("xmlSecPrintfOneString");
        errors::check!(
            !tmpl.is_null(),
            "xmlSecPrintfOneString",
            c"tmpl != NULL",
            std::ptr::null_mut()
        );
        errors::check!(
            !text.is_null(),
            "xmlSecPrintfOneString",
            c"str != NULL",
            std::ptr::null_mut()
        );
        // SAFETY: both NUL-terminated.
        let (template, fragment) = unsafe {
            (
                std::ffi::CStr::from_ptr(tmpl.cast()).to_bytes(),
                std::ffi::CStr::from_ptr(text.cast()).to_bytes(),
            )
        };
        let at = template.windows(2).position(|pair| pair == b"%s");
        errors::check!(
            at.is_some(),
            "xmlSecPrintfOneString",
            c"insertionPoint != NULL",
            std::ptr::null_mut()
        );
        let at = at.expect("checked above");
        // libxmlsec1 measures both with `xmlStrlen`, an `int`.
        let int_max = usize::try_from(c_int::MAX).expect("c_int fits usize");
        if template.len() > int_max - 1 {
            errors::size_more_than(
                here,
                std::ptr::null(),
                "templateLen",
                template.len(),
                int_max - 1,
            );
            return std::ptr::null_mut();
        }
        let fragment_max = int_max - template.len() + 1;
        if fragment.len() > fragment_max {
            errors::size_more_than(
                here,
                std::ptr::null(),
                "fragmentLen",
                fragment.len(),
                fragment_max,
            );
            return std::ptr::null_mut();
        }
        let size = template.len() - 2 + fragment.len() + 1;
        let output = super::malloc(size).cast::<u8>();
        if output.is_null() {
            errors::malloc_failed(here, std::ptr::null(), size);
            return std::ptr::null_mut();
        }
        let tail = &template[at + 2..];
        // SAFETY: `output` holds `size` bytes, exactly the three parts and
        // the NUL.
        unsafe {
            output.copy_from_nonoverlapping(template.as_ptr(), at);
            output
                .add(at)
                .copy_from_nonoverlapping(fragment.as_ptr(), fragment.len());
            output
                .add(at + fragment.len())
                .copy_from_nonoverlapping(tail.as_ptr(), tail.len());
            output.add(size - 1).write(0);
        }
        output
    })
}

/// `xmlSecCheckVersionExt`: 1 when the version `major.minor.subminor` a caller
/// was built against is acceptable under `mode`, otherwise 0 with libxmlsec1's
/// report.
///
/// As in libxmlsec1, only version numbers are compared. Two builds of one
/// version can differ in struct layouts, which this does not detect: until the
/// binary interface is stable, a caller is compiled with the headers of the
/// exact build it runs with.
///
/// # Safety
/// Callable at any time.
#[unsafe(no_mangle)]
pub(crate) unsafe extern "C" fn xmlSecCheckVersionExt(
    major: c_int,
    minor: c_int,
    subminor: c_int,
    mode: c_int,
) -> c_int {
    contain(-1, || {
        let here = here!("xmlSecCheckVersionExt");
        let (our_major, our_minor, our_subminor) = VERSION;
        let refuse = |message: String| {
            errors::report(
                here,
                std::ptr::null(),
                std::ptr::null(),
                errors::R_INVALID_VERSION,
                &message,
            );
            0
        };
        if major != our_major {
            return refuse(format!(
                "library major version={our_major};required major version={major}"
            ));
        }
        let detail = |name: &str| {
            format!(
                "mode={name};library minor version={our_minor};required minor version={minor};library subminor version={our_subminor};required subminor version={subminor}"
            )
        };
        match mode {
            VERSION_EXACT if minor != our_minor || subminor != our_subminor => {
                refuse(detail("exact"))
            }
            // A negative component would otherwise pass as older than the
            // library.
            VERSION_ABI_COMPATIBLE if minor < 0 || subminor < 0 => refuse(format!(
                "mode=abi compatible;negative version component is not allowed;minor version={minor};subminor version={subminor}"
            )),
            VERSION_ABI_COMPATIBLE
                if minor > our_minor || (minor == our_minor && subminor > our_subminor) =>
            {
                refuse(detail("abi compatible"))
            }
            VERSION_EXACT | VERSION_ABI_COMPATIBLE => 1,
            _ => {
                errors::unsupported_enum(here, std::ptr::null(), "mode", mode);
                0
            }
        }
    })
}
