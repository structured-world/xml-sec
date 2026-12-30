//! What a `KeyInfo` context keeps for its `EncryptedKey`s beyond the members
//! libxmlsec1 1.3 declares, behind its `reserved1`: the element a read took its
//! key from, and the transforms the caller enabled for the nested encryption
//! context. Nothing is allocated before one of them is kept.

use std::ffi::{c_char, c_int};

use super::super::accessors::{
    xmlSecTransformCtxEnabledTransformsAdd, xmlSecTransformCtxEnabledTransformsClear,
};
use super::super::errors::{self, Here};
use super::super::keyinfo::XmlSecKeyInfoCtx;
use super::super::transforms::XmlSecTransformKlass;
use super::XmlSecEncCtx;
use super::key_source::KeySource;

#[cfg(test)]
mod tests;

/// The state behind `reserved1`.
#[derive(Default)]
struct Kept {
    /// The element the last read took its key from.
    source: Option<KeySource>,
    /// The klasses that decrypt an `EncryptedKey`; none leaves the nested
    /// context what it has.
    transforms: Vec<*const XmlSecTransformKlass>,
}

/// The state `ctx` keeps, if any.
///
/// # Safety
/// `ctx` is an initialized context; no other reference to its state is live.
unsafe fn existing<'a>(ctx: *mut XmlSecKeyInfoCtx) -> Option<&'a mut Kept> {
    // SAFETY: by the caller's contract; the slot is null or a state.
    unsafe { (*ctx).reserved1.cast::<Kept>().as_mut() }
}

/// The state `ctx` keeps, created on first use.
///
/// # Safety
/// As for [`existing`].
unsafe fn created<'a>(ctx: *mut XmlSecKeyInfoCtx) -> &'a mut Kept {
    // SAFETY: by the caller's contract; the slot owns the state until
    // `release`.
    unsafe {
        if (*ctx).reserved1.is_null() {
            (*ctx).reserved1 = Box::into_raw(Box::<Kept>::default()).cast();
        }
        &mut *(*ctx).reserved1.cast::<Kept>()
    }
}

/// Releases what `ctx` keeps.
///
/// # Safety
/// `ctx` is an initialized context.
pub(crate) unsafe fn release(ctx: *mut XmlSecKeyInfoCtx) {
    // SAFETY: by the caller's contract; the slot is null or a state, released
    // once.
    unsafe {
        let slot = std::mem::replace(&mut (*ctx).reserved1, std::ptr::null_mut());
        if !slot.is_null() {
            drop(Box::from_raw(slot.cast::<Kept>()));
        }
    }
}

/// Replaces the source the read with `ctx` recorded by `source` and returns
/// the earlier one.
///
/// # Safety
/// `ctx` is an initialized context.
pub(super) unsafe fn replace_source(
    ctx: *mut XmlSecKeyInfoCtx,
    source: Option<KeySource>,
) -> Option<KeySource> {
    // SAFETY: by the caller's contract.
    unsafe {
        if source.is_none() {
            return existing(ctx)?.source.take();
        }
        std::mem::replace(&mut created(ctx).source, source)
    }
}

/// The klasses the caller enabled for the nested encryption context of `ctx`.
///
/// # Safety
/// `ctx` is an initialized context whose klasses are not changed while they
/// are read.
pub(crate) unsafe fn enabled_transforms<'a>(
    ctx: *mut XmlSecKeyInfoCtx,
) -> &'a [*const XmlSecTransformKlass] {
    // SAFETY: by the caller's contract.
    unsafe { existing(ctx) }.map_or(&[], |kept| &kept.transforms)
}

/// Enables `id` for the nested encryption context of `ctx`, the one there is
/// and one created later; `false` after a report at `here`.
///
/// # Safety
/// `ctx` is an initialized context; `id` is a klass.
pub(crate) unsafe fn enable_transform(
    ctx: *mut XmlSecKeyInfoCtx,
    id: *const XmlSecTransformKlass,
    here: Here,
) -> bool {
    // SAFETY: by the caller's contract.
    unsafe {
        let transforms = &mut created(ctx).transforms;
        if !transforms.contains(&id) {
            transforms.push(id);
        }
        apply(ctx, here)
    }
}

/// Forgets the klasses the caller enabled for the nested encryption context of
/// `ctx`; the context there is enables every klass again.
///
/// # Safety
/// `ctx` is an initialized context.
pub(crate) unsafe fn clear_transforms(ctx: *mut XmlSecKeyInfoCtx) {
    // SAFETY: by the caller's contract; the nested context is the context's
    // own.
    unsafe {
        if let Some(kept) = existing(ctx) {
            kept.transforms.clear();
        }
        if let Some(enc) = (*ctx).enc_ctx.cast::<XmlSecEncCtx>().as_mut() {
            xmlSecTransformCtxEnabledTransformsClear(&raw mut enc.transform_ctx);
        }
    }
}

/// Gives `dst` the klasses `src` enables for the nested encryption context, in
/// place of its own. The nested context `dst` has loses the ones it took from
/// `dst`; [`apply`] gives it the new ones.
///
/// # Safety
/// `dst` and `src` are distinct initialized contexts.
pub(crate) unsafe fn copy_transforms(dst: *mut XmlSecKeyInfoCtx, src: *mut XmlSecKeyInfoCtx) {
    // SAFETY: by the caller's contract; the states are distinct as their
    // contexts are.
    unsafe {
        if !enabled_transforms(dst).is_empty() {
            clear_transforms(dst);
        }
        let given = enabled_transforms(src);
        if !given.is_empty() {
            created(dst).transforms.extend_from_slice(given);
        }
    }
}

/// Makes the klasses the caller enabled the ones the nested encryption context
/// of `ctx` enables, if there is one; `false` after a report at `here`.
/// Without any, the nested context keeps its own list: a caller of 1.3 writes
/// that list itself, and dropping it would enable what the caller left out.
///
/// The list selects klasses, a caller's own without a core algorithm
/// included, and only takes some away; the decryption policy the core
/// receives still admits or refuses every algorithm it leaves.
///
/// # Safety
/// `ctx` is an initialized context.
pub(crate) unsafe fn apply(ctx: *mut XmlSecKeyInfoCtx, here: Here) -> bool {
    // SAFETY: by the caller's contract; the nested context is the context's
    // own.
    unsafe {
        let klasses = enabled_transforms(ctx);
        let Some(enc) = (*ctx).enc_ctx.cast::<XmlSecEncCtx>().as_mut() else {
            return true;
        };
        if klasses.is_empty() {
            return true;
        }
        let nested = &raw mut enc.transform_ctx;
        xmlSecTransformCtxEnabledTransformsClear(nested);
        for &id in klasses {
            let added: c_int = xmlSecTransformCtxEnabledTransformsAdd(nested, id);
            if added < 0 {
                let name: *const c_char = (*id).name.cast();
                errors::internal(here, name, c"xmlSecTransformCtxEnabledTransformsAdd");
                return false;
            }
        }
    }
    true
}
