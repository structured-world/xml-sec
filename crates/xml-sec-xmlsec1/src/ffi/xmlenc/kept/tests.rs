//! The transforms a caller enables for the decryption of an `EncryptedKey`
//! reach the nested encryption context whenever it is created, and follow the
//! context through a copy of its preferences and a reset.

use super::super::super::accessors::{
    xmlSecKeyInfoCtxAddEncCtxEnabledTransform, xmlSecKeyInfoCtxClearEncCtxEnabledTransforms,
    xmlSecKeyInfoCtxGetEncCtxEnabledTransforms, xmlSecTransformCtxEnabledTransformsAdd,
    xmlSecTransformCtxEnabledTransformsGetAll,
};
use super::super::super::free;
use super::super::super::keyinfo::{
    XmlSecKeyInfoCtx, xmlSecKeyInfoCtxCopyUserPref, xmlSecKeyInfoCtxCreate,
    xmlSecKeyInfoCtxDestroy, xmlSecKeyInfoCtxReset,
};
use super::super::super::transforms::XmlSecTransformKlass;
use super::super::super::transforms::builtin::{base64, incl_c14n};
use super::super::XmlSecEncCtx;
use super::super::encrypted_key::xmlSecKeyInfoCtxCreateEncCtx;

/// The klasses of an array ending in null, which is released.
///
/// # Safety
/// `array` came from the library.
unsafe fn listed(array: *mut *const XmlSecTransformKlass) -> Vec<*const XmlSecTransformKlass> {
    assert!(!array.is_null());
    let mut klasses = Vec::new();
    // SAFETY: by the caller's contract.
    unsafe {
        let mut slot = array;
        while !(*slot).is_null() {
            klasses.push(*slot);
            slot = slot.add(1);
        }
        free(array.cast());
    }
    klasses
}

/// What `ctx` keeps, and what its nested encryption context enables.
///
/// # Safety
/// `ctx` is a live context with a nested one.
unsafe fn state(
    ctx: *mut XmlSecKeyInfoCtx,
) -> (
    Vec<*const XmlSecTransformKlass>,
    Vec<*const XmlSecTransformKlass>,
) {
    // SAFETY: by the caller's contract.
    unsafe {
        let nested = (*ctx).enc_ctx.cast::<XmlSecEncCtx>();
        assert!(!nested.is_null());
        (
            listed(xmlSecKeyInfoCtxGetEncCtxEnabledTransforms(ctx)),
            listed(xmlSecTransformCtxEnabledTransformsGetAll(
                &raw mut (*nested).transform_ctx,
            )),
        )
    }
}

#[test]
fn enabled_transforms_reach_the_nested_context_before_and_after_it_is_created() {
    let (first, second) = (base64(), incl_c14n());
    // SAFETY: a context created and destroyed here.
    unsafe {
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        assert_eq!(
            listed(xmlSecKeyInfoCtxGetEncCtxEnabledTransforms(ctx)),
            [] as [*const XmlSecTransformKlass; 0]
        );
        for _ in 0..2 {
            assert_eq!(xmlSecKeyInfoCtxAddEncCtxEnabledTransform(ctx, first), 0);
        }
        assert_eq!(xmlSecKeyInfoCtxCreateEncCtx(ctx), 0);
        assert_eq!(state(ctx), (vec![first], vec![first]));
        assert_eq!(xmlSecKeyInfoCtxAddEncCtxEnabledTransform(ctx, second), 0);
        assert_eq!(state(ctx), (vec![first, second], vec![first, second]));
        // The settings outlive a run.
        xmlSecKeyInfoCtxReset(ctx);
        assert_eq!(state(ctx), (vec![first, second], vec![first, second]));
        assert_eq!(xmlSecKeyInfoCtxClearEncCtxEnabledTransforms(ctx), 0);
        assert_eq!(state(ctx), (vec![], vec![]));
        xmlSecKeyInfoCtxDestroy(ctx);
    }
}

#[test]
fn a_copy_of_the_preferences_replaces_the_enabled_transforms() {
    let (given, replaced) = (base64(), incl_c14n());
    // SAFETY: contexts created and destroyed here.
    unsafe {
        let src = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        let dst = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        assert_eq!(xmlSecKeyInfoCtxCreateEncCtx(dst), 0);
        assert_eq!(xmlSecKeyInfoCtxAddEncCtxEnabledTransform(dst, replaced), 0);
        assert_eq!(xmlSecKeyInfoCtxAddEncCtxEnabledTransform(src, given), 0);
        assert_eq!(xmlSecKeyInfoCtxCopyUserPref(dst, src), 0);
        assert_eq!(state(dst), (vec![given], vec![given]));
        // The copy is the destination's own.
        assert_eq!(xmlSecKeyInfoCtxClearEncCtxEnabledTransforms(src), 0);
        assert_eq!(state(dst), (vec![given], vec![given]));
        // A source that names none leaves none.
        assert_eq!(xmlSecKeyInfoCtxCopyUserPref(dst, src), 0);
        assert_eq!(state(dst), (vec![], vec![]));
        xmlSecKeyInfoCtxDestroy(dst);
        xmlSecKeyInfoCtxDestroy(src);
    }
}

#[test]
fn a_list_written_into_the_nested_context_stays() {
    // A caller of 1.3 restricts the nested context itself: a copy from a
    // context that enables nothing through the 1.4 functions must not open it.
    let own = base64();
    // SAFETY: contexts created and destroyed here.
    unsafe {
        let src = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        let dst = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        assert_eq!(xmlSecKeyInfoCtxCreateEncCtx(dst), 0);
        let nested = &raw mut (*(*dst).enc_ctx.cast::<XmlSecEncCtx>()).transform_ctx;
        assert_eq!(xmlSecTransformCtxEnabledTransformsAdd(nested, own), 0);
        assert_eq!(xmlSecKeyInfoCtxCopyUserPref(dst, src), 0);
        assert_eq!(state(dst), (vec![], vec![own]));
        xmlSecKeyInfoCtxDestroy(dst);
        xmlSecKeyInfoCtxDestroy(src);
    }
}

#[test]
fn null_arguments_are_refused() {
    // SAFETY: null arguments, which the functions check.
    unsafe {
        let ctx = xmlSecKeyInfoCtxCreate(std::ptr::null_mut());
        let null = std::ptr::null_mut();
        assert_eq!(
            xmlSecKeyInfoCtxAddEncCtxEnabledTransform(null, base64()),
            -1
        );
        assert_eq!(
            xmlSecKeyInfoCtxAddEncCtxEnabledTransform(ctx, std::ptr::null()),
            -1
        );
        assert_eq!(xmlSecKeyInfoCtxClearEncCtxEnabledTransforms(null), -1);
        assert!(xmlSecKeyInfoCtxGetEncCtxEnabledTransforms(null).is_null());
        xmlSecKeyInfoCtxDestroy(ctx);
    }
}
