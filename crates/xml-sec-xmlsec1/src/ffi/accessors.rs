//! The functions libxmlsec1 1.4 reads and changes its contexts, keys, klasses
//! and transforms with, beside the public members of 1.3. Both name the same
//! object: a getter returns the member or its address, never a copy of what it
//! points at, and a setter writes the member a caller may also write itself.

use std::ffi::c_void;

use super::errors::{self, Here};
use super::list::XmlSecPtrList;
use super::malloc;

mod contexts;
mod keys;

/// Getters of the members of one structure. `name -> type = fallback, member;`
/// returns the member; `&member` its address; the fallback answers a null
/// object, which is reported under the given text.
macro_rules! getters {
    ($object:ty, $text:literal; $($rest:tt)*) => {
        $crate::ffi::accessors::getters!(@each $object, $text; $($rest)*);
    };
    (@each $object:ty, $text:literal;) => {};
    (@each $object:ty, $text:literal; $name:ident -> $ty:ty = $fallback:expr, &$member:ident; $($rest:tt)*) => {
        #[doc = concat!("`", stringify!($name), "`.")]
        ///
        /// # Safety
        /// The object is null or initialized.
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $name(object: *mut $object) -> $ty {
            $crate::ffi::contain($fallback, || {
                if object.is_null() {
                    $crate::ffi::errors::assertion($crate::ffi::accessors::named!($name), $text);
                    return $fallback;
                }
                // SAFETY: a live object by the caller's contract.
                unsafe { &raw mut (*object).$member }
            })
        }
        $crate::ffi::accessors::getters!(@each $object, $text; $($rest)*);
    };
    (@each $object:ty, $text:literal; $name:ident -> $ty:ty = $fallback:expr, $member:ident; $($rest:tt)*) => {
        #[doc = concat!("`", stringify!($name), "`.")]
        ///
        /// # Safety
        /// The object is null or initialized.
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $name(object: *mut $object) -> $ty {
            $crate::ffi::contain($fallback, || {
                if object.is_null() {
                    $crate::ffi::errors::assertion($crate::ffi::accessors::named!($name), $text);
                    return $fallback;
                }
                // SAFETY: a live object by the caller's contract.
                unsafe { (*object).$member }
            })
        }
        $crate::ffi::accessors::getters!(@each $object, $text; $($rest)*);
    };
}

/// Setters of the members of one structure: `name(member: type);`, with
/// `if condition => text` for a value the function refuses. Each returns 0, or
/// a negative value for a null object or a refused value.
macro_rules! setters {
    ($object:ty, $text:literal; $(
        $name:ident($member:ident: $ty:ty) $(if $valid:expr => $refused:literal)?;
    )*) => {
        $(
            #[doc = concat!("`", stringify!($name), "`.")]
            ///
            /// # Safety
            /// The object is null or initialized, and a pointer written to it
            /// is valid for as long as the object uses it.
            #[unsafe(no_mangle)]
            pub(crate) unsafe extern "C" fn $name(
                object: *mut $object,
                $member: $ty,
            ) -> std::ffi::c_int {
                $crate::ffi::contain(-1, || {
                    if object.is_null() {
                        $crate::ffi::errors::assertion($crate::ffi::accessors::named!($name), $text);
                        return -1;
                    }
                    $(
                        if !$valid {
                            $crate::ffi::errors::assertion(
                                $crate::ffi::accessors::named!($name),
                                $refused,
                            );
                            return -1;
                        }
                    )?
                    // SAFETY: a live object by the caller's contract.
                    unsafe { (*object).$member = $member };
                    0
                })
            }
        )*
    };
}

/// The size and the items of the lists one structure holds:
/// `size, item -> type, member;` for a list held in place, `*member` for one
/// held by pointer, where null is a list without items.
macro_rules! list_getters {
    ($object:ty, $text:literal; $($rest:tt)*) => {
        $crate::ffi::accessors::list_getters!(@each $object, $text; $($rest)*);
    };
    (@each $object:ty, $text:literal;) => {};
    (@each $object:ty, $text:literal; $size:ident, $at:ident -> $item:ty, *$member:ident; $($rest:tt)*) => {
        $crate::ffi::accessors::list_getters!(
            @one $object, $text, $size, $at, $item, |object: *mut $object| {
                // SAFETY: a live object by the caller's contract.
                unsafe { (*object).$member }
            }
        );
        $crate::ffi::accessors::list_getters!(@each $object, $text; $($rest)*);
    };
    (@each $object:ty, $text:literal; $size:ident, $at:ident -> $item:ty, $member:ident; $($rest:tt)*) => {
        $crate::ffi::accessors::list_getters!(
            @one $object, $text, $size, $at, $item, |object: *mut $object| {
                // SAFETY: a live object by the caller's contract.
                unsafe { &raw mut (*object).$member }
            }
        );
        $crate::ffi::accessors::list_getters!(@each $object, $text; $($rest)*);
    };
    (@one $object:ty, $text:literal, $size:ident, $at:ident, $item:ty, $list:expr) => {
        #[doc = concat!("`", stringify!($size), "`.")]
        ///
        /// # Safety
        /// The object is null or initialized.
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $size(object: *mut $object) -> usize {
            $crate::ffi::contain(0, || {
                if object.is_null() {
                    $crate::ffi::errors::assertion($crate::ffi::accessors::named!($size), $text);
                    return 0;
                }
                let list = $list(object);
                if list.is_null() {
                    return 0;
                }
                // SAFETY: a list of the object.
                unsafe { $crate::ffi::list::xmlSecPtrListGetSize(list) }
            })
        }

        #[doc = concat!("`", stringify!($at), "`.")]
        ///
        /// # Safety
        /// The object is null or initialized.
        #[unsafe(no_mangle)]
        pub(crate) unsafe extern "C" fn $at(object: *mut $object, pos: usize) -> *mut $item {
            $crate::ffi::contain(std::ptr::null_mut(), || {
                if object.is_null() {
                    $crate::ffi::errors::assertion($crate::ffi::accessors::named!($at), $text);
                    return std::ptr::null_mut();
                }
                let list = $list(object);
                if list.is_null() {
                    return std::ptr::null_mut();
                }
                // SAFETY: a list of the object, whose items have this type.
                unsafe { $crate::ffi::list::xmlSecPtrListGetItem(list, pos) }.cast()
            })
        }
    };
}

/// Getters of the texts of a klass; the unknown klass, null, has none.
macro_rules! klass_texts {
    ($klass:ty; $($name:ident -> $member:ident;)*) => {
        $(
            #[doc = concat!("`", stringify!($name), "`.")]
            ///
            /// # Safety
            /// `klass` is null or a klass.
            #[unsafe(no_mangle)]
            pub(crate) unsafe extern "C" fn $name(klass: *const $klass) -> *const u8 {
                // SAFETY: null or a klass by the caller's contract.
                unsafe { klass.as_ref() }.map_or(std::ptr::null(), |klass| klass.$member)
            }
        )*
    };
}

/// Where the function `name` stands, for an error it reports.
macro_rules! named {
    ($name:ident) => {
        $crate::ffi::errors::Here {
            file: concat!(file!(), "\0").as_ptr().cast(),
            line: line!(),
            func: concat!(stringify!($name), "\0").as_ptr().cast(),
        }
    };
}

pub(super) use {getters, named, setters};
use {klass_texts, list_getters};

/// The items of `list` as an array ending in null, which the caller releases
/// with `xmlFree`; null when the allocation fails. A null item is left out and
/// a null `list` has no items.
///
/// # Safety
/// `list` is null or an initialized list.
unsafe fn items_array(list: *const XmlSecPtrList, here: Here) -> *mut *const c_void {
    // SAFETY: by the caller's contract `used` items are stored at `data`,
    // which is null when there are none.
    let items = unsafe {
        match list.as_ref() {
            Some(list) if !list.data.is_null() => {
                std::slice::from_raw_parts(list.data.cast::<*const c_void>(), list.used)
            }
            _ => &[],
        }
    };
    let kept = items.iter().filter(|item| !item.is_null());
    // The items are in memory with their null end or without one item less, so
    // their size does not overflow.
    let size = (kept.clone().count() + 1) * size_of::<*const c_void>();
    let array = malloc(size).cast::<*const c_void>();
    if array.is_null() {
        errors::malloc_failed(here, std::ptr::null(), size);
        return array;
    }
    let end = kept.fold(array, |slot, item| {
        // SAFETY: the array has a slot for each kept item and the end.
        unsafe {
            slot.write(*item);
            slot.add(1)
        }
    });
    // SAFETY: the slot after the last item.
    unsafe { end.write(std::ptr::null()) };
    array
}
