/* The functions libxmlsec1 1.4 reads and changes its objects with, as a
 * caller written for it uses them: keys, requirements, contexts, transforms,
 * managers, a signature signed and verified and data encrypted and decrypted
 * without touching a member, and the null arguments each function refuses.
 * Built against the libxmlsec1 master oracle and against this crate, both must
 * print the same; the release has none of them. */

#include <stdio.h>
#include <string.h>
#include <time.h>

#include "tree.h"
#include <xmlsec/xmlsec.h>
#include <xmlsec/app.h>
#include <xmlsec/buffer.h>
#include <xmlsec/errors.h>
#include <xmlsec/keyinfo.h>
#include <xmlsec/keys.h>
#include <xmlsec/keysdata.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/templates.h>
#include <xmlsec/transforms.h>
#include <xmlsec/xmldsig.h>
#include <xmlsec/xmlenc.h>
#include <xmlsec/xmltree.h>

#if XS_MASTER_BEHAVIOR

/* The refused condition is compared, not the function it is reported by: a
 * function may hand its arguments to the one that checks them. */
static void record(const char *file, int line, const char *func, const char *object,
                   const char *subject, int reason, const char *msg) {
    (void)file;
    (void)line;
    (void)func;
    (void)object;
    (void)msg;
    if (reason != XMLSEC_ERRORS_R_XMLSEC_FAILED) {
        printf("  report: %s reason=%d\n", subject != NULL ? subject : "(null)", reason);
    }
}

static const char *shown(const xmlChar *text) {
    return text != NULL ? (const char *)text : "(null)";
}

/* C leaves the order of evaluation of arguments and of the operands of ==
 * unspecified, so a call that changes an object is a statement of its own,
 * before what it changed is read. */
#define SET(call) printf("  %s = %d\n", #call, (call))
#define NUMBER(call) printf("  %s = %lu\n", #call, (unsigned long)(call))
#define SIGNED(call) printf("  %s = %ld\n", #call, (long)(call))
#define TEXT(call) printf("  %s = %s\n", #call, shown(call))
#define TRUE_IF(condition) printf("  %s: %s\n", #condition, (condition) ? "yes" : "no")

static xmlSecKeyPtr key_of(xmlSecKeyDataId id, xmlSecSize bits, const char *name) {
    xmlSecKeyPtr key = xmlSecKeyGenerate(id, bits, xmlSecKeyDataTypeSession);
    if (key != NULL && name != NULL) {
        xmlSecKeySetName(key, BAD_CAST name);
    }
    return key;
}

/* The modes by name: the library keeps the numbers the release gave them,
 * where master counts from xmlSecAllocModeInvalid. */
static const char *mode_name(xmlSecAllocMode mode) {
    switch (mode) {
    case xmlSecAllocModeExact:
        return "exact";
    case xmlSecAllocModeDouble:
        return "double";
    case xmlSecAllocModeOneAndHalf:
        return "one and a half";
    case xmlSecAllocModeInvalid:
        return "invalid";
    }
    return "unknown";
}

#define MODE(call) printf("  %s = %s\n", #call, mode_name(call))

static void allocation(void) {
    static const xmlSecAllocMode modes[] = {xmlSecAllocModeExact, xmlSecAllocModeDouble,
                                            xmlSecAllocModeOneAndHalf, xmlSecAllocModeInvalid};
    xmlSecAllocMode kept = xmlSecAllocModeGetDefault();
    xmlSecBufferPtr buffer;
    size_t ii;

    printf("allocation\n");
    for (ii = 0; ii < sizeof(modes) / sizeof(modes[0]); ++ii) {
        printf(" mode %s\n", mode_name(modes[ii]));
        NUMBER(xmlSecAllocModeGrowSize(modes[ii], 100, 10, 0));
        NUMBER(xmlSecAllocModeGrowSize(modes[ii], 100, 300, 0));
        NUMBER(xmlSecAllocModeGrowSize(modes[ii], 100, 10, 20));
        NUMBER(xmlSecAllocModeGrowSize(modes[ii], 0, 5, 0));
        NUMBER(xmlSecAllocModeGrowSize(modes[ii], XMLSEC_SIZE_MAX, 5, 0));
        NUMBER(xmlSecAllocModeGrowSize(modes[ii], 1, 0, 0));
        NUMBER(xmlSecAllocModeGrowSize(modes[ii], 1, 5, 4));
    }
    xmlSecAllocModeSetDefault(xmlSecAllocModeDouble);
    MODE(xmlSecAllocModeGetDefault());
    buffer = xmlSecBufferCreate(0);
    MODE(xmlSecBufferGetAllocMode(buffer));
    SET(xmlSecBufferSetAllocMode(buffer, xmlSecAllocModeOneAndHalf));
    MODE(xmlSecBufferGetAllocMode(buffer));
    SET(xmlSecBufferAppend(buffer, BAD_CAST "bytes", 5));
    xmlSecBufferClear(buffer);
    NUMBER(xmlSecBufferGetSize(buffer));
    xmlSecBufferDestroy(buffer);
    xmlSecAllocModeSetDefault(kept);
#ifndef XS_ORACLE
    /* `kept` is the mode of buffers. The library's lists start with their own,
     * the release's, which no function reads: double, from 64 items. */
    xmlSecPtrListSetDefaultAllocMode(xmlSecAllocModeDouble, 64);
#endif
}

static void keys(void) {
    xmlSecKeyPtr key = key_of(xmlSecKeyDataAesId, 128, "named");
    xmlSecKeyReqPtr req = xmlSecKeyReqCreate();

    printf("keys\n");
    NUMBER(xmlSecKeyGetUsage(key));
#if XS_RELEASE_API
    /* The member and the accessors are one value in both directions; silent,
     * since master has no public member to print. */
    key->usage = xmlSecKeyUsageSign;
    if (xmlSecKeyGetUsage(key) != xmlSecKeyUsageSign ||
        xmlSecKeySetUsage(key, xmlSecKeyUsageVerify) != 0 ||
        key->usage != xmlSecKeyUsageVerify) {
        printf("key->usage and its accessors differ\n");
    }
#endif
    SET(xmlSecKeySetUsage(key, xmlSecKeyUsageEncrypt));
    NUMBER(xmlSecKeyGetUsage(key));
    SET(xmlSecKeySetNotValidBeforeAfter(key, 1000, 2000));
    SIGNED(xmlSecKeyGetNotValidBefore(key));
    SIGNED(xmlSecKeyGetNotValidAfter(key));
    SET(xmlSecKeySetNotValidBeforeAfter(key, 3000, 2000));
    SIGNED(xmlSecKeyGetNotValidBefore(key));
    SET(xmlSecKeySetNotValidBeforeAfter(key, 3000, 0));
    NUMBER(xmlSecKeyGetDataSize(key));
    TRUE_IF(xmlSecKeyGetDataAt(key, 0) == NULL);
    SET(xmlSecKeyAdoptData(key, xmlSecKeyDataCreate(xmlSecKeyDataHmacId)));
    NUMBER(xmlSecKeyGetDataSize(key));
    TRUE_IF(xmlSecKeyDataGetId(xmlSecKeyGetDataAt(key, 0)) == xmlSecKeyDataHmacId);
    TRUE_IF(xmlSecKeyDataGetId(xmlSecKeyGetValue(key)) == xmlSecKeyDataAesId);

    TRUE_IF(xmlSecKeyReqGetKeyId(req) == xmlSecKeyDataIdUnknown);
    NUMBER(xmlSecKeyReqGetKeyType(req));
    NUMBER(xmlSecKeyReqGetKeyUsage(req));
    NUMBER(xmlSecKeyReqGetKeyBitsSize(req));
    SET(xmlSecKeyReqSetKeyId(req, xmlSecKeyDataAesId));
    SET(xmlSecKeyReqSetKeyType(req, xmlSecKeyDataTypeSymmetric));
    SET(xmlSecKeyReqSetKeyUsage(req, xmlSecKeyUsageEncrypt));
    SET(xmlSecKeyReqSetKeyBitsSize(req, 128));
    TRUE_IF(xmlSecKeyReqGetKeyId(req) == xmlSecKeyDataAesId);
    NUMBER(xmlSecKeyReqGetKeyType(req));
    NUMBER(xmlSecKeyReqGetKeyUsage(req));
    NUMBER(xmlSecKeyReqGetKeyBitsSize(req));
    SIGNED(xmlSecKeyReqMatchKey(req, key));
    SET(xmlSecKeyReqSetKeyBitsSize(req, 256));
    SIGNED(xmlSecKeyReqMatchKey(req, key));
    xmlSecKeyReqDestroy(req);

    xmlSecKeyClear(key);
    TEXT(xmlSecKeyGetName(key));
    TRUE_IF(xmlSecKeyGetValue(key) == NULL);
    NUMBER(xmlSecKeyGetDataSize(key));
    SIGNED(xmlSecKeyGetNotValidBefore(key));
    xmlSecKeyDestroy(key);
}

static int holds_data(const xmlSecKeyDataId *ids, xmlSecKeyDataId id) {
    for (; ids != NULL && *ids != NULL; ++ids) {
        if (*ids == id) {
            return 1;
        }
    }
    return 0;
}

static int holds_transform(const xmlSecTransformId *ids, xmlSecTransformId id) {
    for (; ids != NULL && *ids != NULL; ++ids) {
        if (*ids == id) {
            return 1;
        }
    }
    return 0;
}

static void klasses(void) {
    xmlSecKeyDataId *data;
    xmlSecTransformId *transforms;

    printf("klasses\n");
    TEXT(xmlSecKeyDataIdGetName(xmlSecKeyDataAesId));
    TEXT(xmlSecKeyDataIdGetHref(xmlSecKeyDataAesId));
    TEXT(xmlSecKeyDataIdGetName(xmlSecKeyDataNameId));
    TEXT(xmlSecKeyDataIdGetHref(xmlSecKeyDataNameId));
    TRUE_IF(xmlSecKeyDataIdsFindByName(BAD_CAST "aes", xmlSecKeyDataUsageAny) == xmlSecKeyDataAesId);
    TRUE_IF(xmlSecKeyDataIdsFindByName(BAD_CAST "nope", xmlSecKeyDataUsageAny) == NULL);
    data = xmlSecKeyDataIdsGetAllRegistered();
    TRUE_IF(holds_data(data, xmlSecKeyDataNameId));
    TRUE_IF(holds_data(data, xmlSecKeyDataValueId));
    xsFree(data);
    data = xmlSecKeyDataIdsGetAllEnabled();
    TRUE_IF(holds_data(data, xmlSecKeyDataNameId));
    /* KeyValue is registered and disabled. */
    TRUE_IF(holds_data(data, xmlSecKeyDataValueId));
    xsFree(data);

    TEXT(xmlSecTransformIdGetName(xmlSecTransformEnvelopedId));
    TEXT(xmlSecTransformIdGetHref(xmlSecTransformEnvelopedId));
    TEXT(xmlSecTransformIdGetHref(xmlSecTransformMemBufId));
    TRUE_IF(xmlSecTransformIdsFindByHref(xmlSecTransformIdGetHref(xmlSecTransformEnvelopedId),
                                         xmlSecTransformUsageDSigTransform) ==
            xmlSecTransformEnvelopedId);
    TRUE_IF(xmlSecTransformIdsFindByHref(xmlSecTransformIdGetHref(xmlSecTransformEnvelopedId),
                                         xmlSecTransformUsageDigestMethod) == NULL);
    TRUE_IF(xmlSecTransformIdsFindByName(xmlSecTransformIdGetName(xmlSecTransformSha256Id),
                                         xmlSecTransformUsageDigestMethod) ==
            xmlSecTransformSha256Id);
    TRUE_IF(xmlSecTransformIdsFindByName(BAD_CAST "nope", xmlSecTransformUsageAny) == NULL);
    transforms = xmlSecTransformIdsGetRegistered();
    TRUE_IF(holds_transform(transforms, xmlSecTransformSha256Id));
    TRUE_IF(holds_transform(transforms, xmlSecTransformMemBufId));
    xsFree(transforms);
    transforms = xmlSecTransformIdsGetEnabled();
    TRUE_IF(holds_transform(transforms, xmlSecTransformSha256Id));
    TRUE_IF(holds_transform(transforms, xmlSecTransformSha1Id));
    xsFree(transforms);

    /* The crypto library registers its weak algorithms disabled. */
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformChaCha20Id));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformChaCha20Poly1305Id));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformDhEsId));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformDsaSha1Id));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformDsaSha256Id));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformEcdsaSha1Id));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformHmacSha1Id));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformRsaPkcs1Id));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformRsaOaepId));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformRsaPssSha1Id));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformRsaSha1Id));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformSha1Id));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformCamellia128CbcId));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformCamellia192CbcId));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformCamellia256CbcId));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformKWCamellia128Id));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformX25519Id));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformX448Id));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformEcdsaSha224Id));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformEcdsaSha3_224Id));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformEcdsaSha256Id));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformHmacSha224Id));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformHmacSha256Id));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformRsaSha224Id));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformRsaPssSha224Id));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformRsaPssSha3_224Id));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformSha224Id));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformSha3_224Id));

    /* A klass is enabled when it is registered and not as disabled only;
     * registering it again as disabled leaves it enabled. */
    SIGNED(xmlSecKeyDataIdsIsEnabled(xmlSecKeyDataNameId));
    SIGNED(xmlSecKeyDataIdsIsEnabled(xmlSecKeyDataValueId));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformSha256Id));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformMemBufId));
    SET(xmlSecTransformIdsRegisterDisabled(xmlSecTransformMemBufId));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformMemBufId));
    SET(xmlSecTransformIdsRegisterDisabled(xmlSecTransformSha256Id));
    SIGNED(xmlSecTransformIdsIsEnabled(xmlSecTransformSha256Id));
    SIGNED(xmlSecBase64GetDefaultLineSize());
    xmlSecBase64SetDefaultLineSize(48);
    SIGNED(xmlSecBase64GetDefaultLineSize());
    xmlSecBase64SetDefaultLineSize(64);
}

static int callback_runs;

static int before_execute(xmlSecTransformCtxPtr ctx) {
    (void)ctx;
    ++callback_runs;
    return 0;
}

static void transform_context(void) {
    static char data[] = "caller's";
    xmlSecTransformCtxPtr ctx = xmlSecTransformCtxCreate();
    xmlSecTransformId *enabled;
    xmlSecTransformPtr first;
    xmlSecTransformPtr last;

    printf("transform context\n");
    NUMBER(xmlSecTransformCtxGetFlags(ctx));
    NUMBER(xmlSecTransformCtxGetEnabledUris(ctx));
    NUMBER(xmlSecTransformCtxGetMaxDepth(ctx));
    NUMBER(xmlSecTransformCtxGetMaxTransforms(ctx));
    NUMBER(xmlSecTransformCtxGetBinaryChunkSize(ctx));
    NUMBER(xmlSecTransformCtxGetUriReadBytesLimit(ctx));
    NUMBER(xmlSecTransformCtxGetXpathOpsLimit(ctx));
    SIGNED(xmlSecTransformCtxGetStatus(ctx));
    SET(xmlSecTransformCtxSetUserData(ctx, data));
    TRUE_IF(xmlSecTransformCtxGetUserData(ctx) == data);
    SET(xmlSecTransformCtxSetFlags(ctx, XMLSEC_TRANSFORMCTX_FLAGS_OPTIMIZE_FOR_MEMORY));
    NUMBER(xmlSecTransformCtxGetFlags(ctx));
    SET(xmlSecTransformCtxSetEnabledUris(ctx, xmlSecTransformUriTypeSameDocument));
    NUMBER(xmlSecTransformCtxGetEnabledUris(ctx));
    SET(xmlSecTransformCtxSetMaxDepth(ctx, 3));
    NUMBER(xmlSecTransformCtxGetMaxDepth(ctx));
    SET(xmlSecTransformCtxSetMaxTransforms(ctx, 4));
    NUMBER(xmlSecTransformCtxGetMaxTransforms(ctx));
    SET(xmlSecTransformCtxSetBinaryChunkSize(ctx, 0));
    SET(xmlSecTransformCtxSetBinaryChunkSize(ctx, 512));
    NUMBER(xmlSecTransformCtxGetBinaryChunkSize(ctx));
    SET(xmlSecTransformCtxSetUriReadBytesLimit(ctx, 5));
    NUMBER(xmlSecTransformCtxGetUriReadBytesLimit(ctx));
    SET(xmlSecTransformCtxSetXpathOpsLimit(ctx, 6));
    NUMBER(xmlSecTransformCtxGetXpathOpsLimit(ctx));
    SET(xmlSecTransformCtxSetPreExecCallback(ctx, before_execute));
    TRUE_IF(xmlSecTransformCtxGetPreExecCallback(ctx) == before_execute);

    enabled = xmlSecTransformCtxEnabledTransformsGetAll(ctx);
    TRUE_IF(enabled != NULL && enabled[0] == NULL);
    xsFree(enabled);
    SIGNED(xmlSecTransformCtxEnabledTransformsContains(ctx, xmlSecTransformSha256Id));
    SET(xmlSecTransformCtxEnabledTransformsAdd(ctx, xmlSecTransformSha256Id));
    SET(xmlSecTransformCtxEnabledTransformsAdd(ctx, xmlSecTransformSha256Id));
    SIGNED(xmlSecTransformCtxEnabledTransformsContains(ctx, xmlSecTransformSha256Id));
    SIGNED(xmlSecTransformCtxEnabledTransformsContains(ctx, xmlSecTransformSha512Id));
    enabled = xmlSecTransformCtxEnabledTransformsGetAll(ctx);
    TRUE_IF(enabled != NULL && enabled[0] == xmlSecTransformSha256Id && enabled[1] == NULL);
    xsFree(enabled);
    xmlSecTransformCtxEnabledTransformsClear(ctx);
    SIGNED(xmlSecTransformCtxEnabledTransformsContains(ctx, xmlSecTransformSha256Id));

    NUMBER(xmlSecTransformCtxExtraKeyDataGetSize(ctx));
    TRUE_IF(xmlSecTransformCtxExtraKeyDataGetAt(ctx, 0) == NULL);
    xmlSecTransformCtxExtraKeyDataClear(ctx);

    first = xmlSecTransformCtxCreateAndAppend(ctx, xmlSecTransformSha256Id);
    last = xmlSecTransformCtxCreateAndAppend(ctx, xmlSecTransformBase64Id);
    TRUE_IF(xmlSecTransformCtxGetFirst(ctx) == first);
    TRUE_IF(xmlSecTransformCtxGetLast(ctx) == last);
    TRUE_IF(xmlSecTransformGetNext(first) == last);
    TRUE_IF(xmlSecTransformGetPrev(last) == first);
    TRUE_IF(xmlSecTransformGetPrev(first) == NULL);
    TRUE_IF(xmlSecTransformGetId(first) == xmlSecTransformSha256Id);
    SIGNED(xmlSecTransformGetStatus(first));
    SIGNED(xmlSecTransformGetOperation(first));
    SET(xmlSecTransformSetFlags(last, 0x10));
    NUMBER(xmlSecTransformGetFlags(last));
    SET(xmlSecTransformCtxSetPreExecCallback(ctx, before_execute));
    xmlSecTransformCtxDestroy(ctx);

    ctx = xmlSecTransformCtxCreate();
    SET(xmlSecTransformCtxSetUri(ctx, BAD_CAST "#xpointer(id('part'))", NULL));
    TEXT(xmlSecTransformCtxGetUri(ctx));
    TEXT(xmlSecTransformCtxGetXptrExpr(ctx));
    xmlSecTransformCtxDestroy(ctx);
}

static void key_info_context(void) {
    static char data[] = "caller's";
    xmlSecKeysMngrPtr mngr = xmlSecKeysMngrCreate();
    xmlSecKeyInfoCtxPtr ctx = xmlSecKeyInfoCtxCreate(mngr);
    xmlSecKeyInfoCtxPtr copy;
    xmlSecKeyInfoCtxPtr bare;
    xmlSecTransformCtxPtr ensured;
    xmlSecKeyDataId *enabled;
    xmlSecTransformId *transforms;

    printf("key info context\n");
    TRUE_IF(xmlSecKeyInfoCtxGetKeysMngr(ctx) == mngr);
    SET(xmlSecKeyInfoCtxSetKeysMngr(ctx, NULL));
    TRUE_IF(xmlSecKeyInfoCtxGetKeysMngr(ctx) == NULL);
    SET(xmlSecKeyInfoCtxSetUserData(ctx, data));
    TRUE_IF(xmlSecKeyInfoCtxGetUserData(ctx) == data);
    NUMBER(xmlSecKeyInfoCtxGetFlags(ctx));
    SET(xmlSecKeyInfoCtxSetFlags(ctx, XMLSEC_KEYINFO_FLAGS_LAX_KEY_SEARCH));
    NUMBER(xmlSecKeyInfoCtxGetFlags(ctx));
    SIGNED(xmlSecKeyInfoCtxGetMode(ctx));
    SET(xmlSecKeyInfoCtxSetMode(ctx, xmlSecKeyInfoModeWrite));
    SIGNED(xmlSecKeyInfoCtxGetMode(ctx));
    SIGNED(xmlSecKeyInfoCtxGetOperation(ctx));
    SIGNED(xmlSecKeyInfoCtxGetBase64LineSize(ctx));
    SET(xmlSecKeyInfoCtxSetBase64LineSize(ctx, 1));
    SET(xmlSecKeyInfoCtxSetBase64LineSize(ctx, 48));
    SIGNED(xmlSecKeyInfoCtxGetBase64LineSize(ctx));
    NUMBER(xmlSecKeyInfoCtxGetMaxKeyInfoChildren(ctx));
    SET(xmlSecKeyInfoCtxSetMaxKeyInfoChildren(ctx, 7));
    NUMBER(xmlSecKeyInfoCtxGetMaxKeyInfoChildren(ctx));
    SIGNED(xmlSecKeyInfoCtxGetMaxRetrievalMethodLevel(ctx));
    SET(xmlSecKeyInfoCtxSetMaxRetrievalMethodLevel(ctx, -1));
    SET(xmlSecKeyInfoCtxSetMaxRetrievalMethodLevel(ctx, 2));
    SIGNED(xmlSecKeyInfoCtxGetMaxRetrievalMethodLevel(ctx));
    SIGNED(xmlSecKeyInfoCtxGetMaxKeyInfoReferenceLevel(ctx));
    SET(xmlSecKeyInfoCtxSetMaxKeyInfoReferenceLevel(ctx, 3));
    SIGNED(xmlSecKeyInfoCtxGetMaxKeyInfoReferenceLevel(ctx));
    SIGNED(xmlSecKeyInfoCtxGetMaxEncryptedKeyLevel(ctx));
    SET(xmlSecKeyInfoCtxSetMaxEncryptedKeyLevel(ctx, 4));
    SIGNED(xmlSecKeyInfoCtxGetMaxEncryptedKeyLevel(ctx));
    TRUE_IF(xmlSecKeyInfoCtxGetEncCtx(ctx) == NULL);
    NUMBER(xmlSecKeyInfoCtxGetEncCtxTransformCtxFlags(ctx));
    SET(xmlSecKeyInfoCtxSetEncCtxTransformCtxFlags(ctx, 0x20));
    NUMBER(xmlSecKeyInfoCtxGetEncCtxTransformCtxFlags(ctx));
    /* The encryption context of an EncryptedKey takes the flags. */
    SET(xmlSecKeyInfoCtxCreateEncCtx(ctx));
    NUMBER(xmlSecTransformCtxGetFlags(xmlSecEncCtxGetTransformCtx(xmlSecKeyInfoCtxGetEncCtx(ctx))));
    SET(xmlSecKeyInfoCtxSetEncCtxTransformCtxFlags(ctx, 0));
    NUMBER(xmlSecTransformCtxGetFlags(xmlSecEncCtxGetTransformCtx(xmlSecKeyInfoCtxGetEncCtx(ctx))));
    /* Copied preferences reach the encryption context the copy already has,
     * when the source has one to copy from. */
    copy = xmlSecKeyInfoCtxCreate(NULL);
    SET(xmlSecKeyInfoCtxCreateEncCtx(copy));
    SET(xmlSecKeyInfoCtxSetEncCtxTransformCtxFlags(ctx, 0x20));
    SET(xmlSecKeyInfoCtxCopyUserPref(copy, ctx));
    NUMBER(xmlSecKeyInfoCtxGetEncCtxTransformCtxFlags(copy));
    NUMBER(xmlSecTransformCtxGetFlags(xmlSecEncCtxGetTransformCtx(xmlSecKeyInfoCtxGetEncCtx(copy))));
    SIGNED(xmlSecEncCtxGetMode(xmlSecKeyInfoCtxGetEncCtx(copy)));
    bare = xmlSecKeyInfoCtxCreate(NULL);
    SET(xmlSecKeyInfoCtxCopyUserPref(copy, bare));
    NUMBER(xmlSecKeyInfoCtxGetEncCtxTransformCtxFlags(copy));
    NUMBER(xmlSecTransformCtxGetFlags(xmlSecEncCtxGetTransformCtx(xmlSecKeyInfoCtxGetEncCtx(copy))));
    xmlSecKeyInfoCtxDestroy(bare);
    xmlSecKeyInfoCtxDestroy(copy);
    SIGNED(xmlSecKeyInfoCtxGetCertsVerificationTime(ctx));
    SET(xmlSecKeyInfoCtxSetCertsVerificationTime(ctx, 12345));
    SIGNED(xmlSecKeyInfoCtxGetCertsVerificationTime(ctx));
    SIGNED(xmlSecKeyInfoCtxGetCertsVerificationDepth(ctx));
    SET(xmlSecKeyInfoCtxSetCertsVerificationDepth(ctx, -1));
    SET(xmlSecKeyInfoCtxSetCertsVerificationDepth(ctx, 5));
    SIGNED(xmlSecKeyInfoCtxGetCertsVerificationDepth(ctx));
    NUMBER(xmlSecKeyInfoCtxGetMaxX509DataChildren(ctx));
    SET(xmlSecKeyInfoCtxSetMaxX509DataChildren(ctx, 6));
    NUMBER(xmlSecKeyInfoCtxGetMaxX509DataChildren(ctx));
    SET(xmlSecKeyReqSetKeyUsage(xmlSecKeyInfoCtxGetKeyReq(ctx), xmlSecKeyUsageSign));
    NUMBER(xmlSecKeyReqGetKeyUsage(xmlSecKeyInfoCtxGetKeyReq(ctx)));

    /* Once ensured, the getter names the same context. */
    ensured = xmlSecKeyInfoCtxEnsureRetrievalMethodCtx(ctx);
    TRUE_IF(ensured != NULL && xmlSecKeyInfoCtxGetRetrievalMethodCtx(ctx) == ensured);
    ensured = xmlSecKeyInfoCtxEnsureKeyInfoReferenceCtx(ctx);
    TRUE_IF(ensured != NULL && xmlSecKeyInfoCtxGetKeyInfoReferenceCtx(ctx) == ensured);

    enabled = xmlSecKeyInfoCtxGetEnabledKeyData(ctx);
    TRUE_IF(enabled != NULL && enabled[0] == NULL);
    xsFree(enabled);
    SET(xmlSecKeyInfoCtxAddEnabledKeyData(ctx, xmlSecKeyDataNameId));
    SET(xmlSecKeyInfoCtxAddEnabledKeyData(ctx, xmlSecKeyDataValueId));
    SET(xmlSecKeyInfoCtxAddEnabledKeyData(ctx, NULL));
    enabled = xmlSecKeyInfoCtxGetEnabledKeyData(ctx);
    /* Master keeps them in a set, whose order is that of the addresses. */
    TRUE_IF(holds_data(enabled, xmlSecKeyDataNameId) &&
            holds_data(enabled, xmlSecKeyDataValueId) && enabled[2] == NULL);
    xsFree(enabled);
    SET(xmlSecKeyInfoCtxClearEnabledKeyData(ctx));
    enabled = xmlSecKeyInfoCtxGetEnabledKeyData(ctx);
    TRUE_IF(enabled != NULL && enabled[0] == NULL);
    xsFree(enabled);

    /* The transforms the encryption context of an EncryptedKey may use. */
    transforms = xmlSecKeyInfoCtxGetEncCtxEnabledTransforms(ctx);
    TRUE_IF(transforms != NULL && transforms[0] == NULL);
    xsFree(transforms);
    SET(xmlSecKeyInfoCtxAddEncCtxEnabledTransform(ctx, xmlSecTransformSha256Id));
    SET(xmlSecKeyInfoCtxAddEncCtxEnabledTransform(ctx, xmlSecTransformSha256Id));
    transforms = xmlSecKeyInfoCtxGetEncCtxEnabledTransforms(ctx);
    TRUE_IF(transforms != NULL && transforms[0] == xmlSecTransformSha256Id && transforms[1] == NULL);
    xsFree(transforms);
    SET(xmlSecKeyInfoCtxClearEncCtxEnabledTransforms(ctx));
    transforms = xmlSecKeyInfoCtxGetEncCtxEnabledTransforms(ctx);
    TRUE_IF(transforms != NULL && transforms[0] == NULL);
    xsFree(transforms);
    xmlSecKeyInfoCtxDestroy(ctx);
    xmlSecKeysMngrDestroy(mngr);
}

static void managers(void) {
    xmlSecKeysMngrPtr mngr = xmlSecKeysMngrCreate();
    xmlSecKeyStorePtr store = xmlSecKeyStoreCreate(xmlSecSimpleKeysStoreId);
    xmlSecKeyDataStorePtr data_store;
    xmlSecKeyPtr second;

    printf("managers\n");
    TRUE_IF(xmlSecKeyStoreGetId(store) == xmlSecSimpleKeysStoreId);
    TEXT(xmlSecKeyStoreIdGetName(xmlSecKeyStoreGetId(store)));
    /* A store holds one key of a name, and any number without one. */
    SET(xmlSecSimpleKeysStoreAdoptKey(store, key_of(xmlSecKeyDataAesId, 128, "same")));
    second = key_of(xmlSecKeyDataAesId, 256, "same");
    SET(xmlSecSimpleKeysStoreAdoptKey(store, second));
    xmlSecKeyDestroy(second);
    SET(xmlSecSimpleKeysStoreAdoptKey(store, key_of(xmlSecKeyDataAesId, 128, NULL)));
    SET(xmlSecSimpleKeysStoreAdoptKey(store, key_of(xmlSecKeyDataAesId, 128, NULL)));
    NUMBER(xmlSecPtrListGetSize(xmlSecSimpleKeysStoreGetKeys(store)));
    xmlSecKeyStoreDestroy(store);

    NUMBER(xmlSecKeysMngrDataStoresGetSize(mngr));
    data_store = xmlSecKeyDataStoreCreate(xmlSecX509StoreId);
    SET(xmlSecKeysMngrDataStoresAdopt(mngr, data_store));
    NUMBER(xmlSecKeysMngrDataStoresGetSize(mngr));
    TRUE_IF(xmlSecKeysMngrDataStoresGetAt(mngr, 0) == data_store);
    TRUE_IF(xmlSecKeysMngrDataStoresGet(mngr, xmlSecX509StoreId) == data_store);
    TRUE_IF(xmlSecKeyDataStoreGetId(data_store) == xmlSecX509StoreId);
    TRUE_IF(xmlSecKeyDataStoreIdGetName(xmlSecX509StoreId) != NULL);
    xmlSecKeysMngrDataStoresClear(mngr);
    NUMBER(xmlSecKeysMngrDataStoresGetSize(mngr));
    TRUE_IF(xmlSecKeysMngrDataStoresGet(mngr, xmlSecX509StoreId) == NULL);
    xmlSecKeysMngrDestroy(mngr);
    xmlSecKeyDataStoreDestroy(xmlSecKeyDataStoreCreate(xmlSecX509StoreId));
}

static void tree(void) {
    static const char text[] = "<r xmlns:a='urn:a' Id='root'><a:n Id='one'><n Id='two'/></a:n>"
                               "<a:m Id='three'/><n Id='four'/></r>";
    static const xmlChar *ids[] = {BAD_CAST "Id", NULL};
    xmlDocPtr doc = xsReadMemory(text, (int)strlen(text), "ids.xml", NULL, 0);

    printf("tree\n");
    TEXT((const xmlChar *)xmlSecNodeGetName(xsNodeGetChildren(xsDocGetRootElement(doc))));
    TEXT((const xmlChar *)xmlSecNodeGetName(NULL));
    SET(xmlSecAddIDsWithNodeName(doc, NULL, ids, BAD_CAST "n", BAD_CAST "urn:a"));
    TRUE_IF(xsGetID(doc, BAD_CAST "one") != NULL);
    TRUE_IF(xsGetID(doc, BAD_CAST "two") != NULL);
    TRUE_IF(xsGetID(doc, BAD_CAST "three") != NULL);
    TRUE_IF(xsGetID(doc, BAD_CAST "root") != NULL);
    SET(xmlSecAddIDsWithNodeName(doc, NULL, ids, BAD_CAST "n", NULL));
    TRUE_IF(xsGetID(doc, BAD_CAST "two") != NULL);
    TRUE_IF(xsGetID(doc, BAD_CAST "four") != NULL);
    TRUE_IF(xsGetID(doc, BAD_CAST "three") != NULL);
    SET(xmlSecAddIDsWithNodeName(doc, NULL, ids, NULL, NULL));
    xsFreeDoc(doc);
}

static xmlNodePtr first_named(xmlDocPtr doc, const xmlChar *name, const xmlChar *ns) {
    return xmlSecFindNode(xsDocGetRootElement(doc), name, ns);
}

static xmlSecKeyPtr hmac_key(void) {
    static const char bytes[] = "secret-of-thirty-two-octets-long";
    xmlSecKeyInfoCtxPtr ctx = xmlSecKeyInfoCtxCreate(NULL);
    xmlSecKeyPtr key = xmlSecKeyCreate();
    xmlSecKeyDataBinRead(xmlSecKeyDataHmacId, key, (const xmlSecByte *)bytes, sizeof(bytes) - 1,
                         ctx);
    xmlSecKeyInfoCtxDestroy(ctx);
    return key;
}

static void signature_settings(xmlSecDSigCtxPtr ctx) {
    static char data[] = "caller's";
    xmlSecTransformId *enabled;

    NUMBER(xmlSecDSigCtxGetFlags(ctx));
    SET(xmlSecDSigCtxSetFlags(ctx, XMLSEC_DSIG_FLAGS_STORE_SIGNEDINFO_REFERENCES));
    NUMBER(xmlSecDSigCtxGetFlags(ctx));
    SET(xmlSecDSigCtxSetUserData(ctx, data));
    TRUE_IF(xmlSecDSigCtxGetUserData(ctx) == data);
    NUMBER(xmlSecDSigCtxGetMaxReferences(ctx));
    SET(xmlSecDSigCtxSetMaxReferences(ctx, 3));
    NUMBER(xmlSecDSigCtxGetMaxReferences(ctx));
    NUMBER(xmlSecDSigCtxGetEnabledReferenceUris(ctx));
    SET(xmlSecDSigCtxSetEnabledReferenceUris(ctx, xmlSecTransformUriTypeEmpty));
    NUMBER(xmlSecDSigCtxGetEnabledReferenceUris(ctx));
    SET(xmlSecDSigCtxSetReferencePreExecuteCallback(ctx, before_execute));
    TRUE_IF(xmlSecDSigCtxGetReferencePreExecuteCallback(ctx) == before_execute);
    TRUE_IF(xmlSecDSigCtxGetDefSignMethodId(ctx) == NULL);
    SET(xmlSecDSigCtxSetDefSignMethodId(ctx, xmlSecTransformHmacSha256Id));
    TRUE_IF(xmlSecDSigCtxGetDefSignMethodId(ctx) == xmlSecTransformHmacSha256Id);
    SET(xmlSecDSigCtxSetDefC14NMethodId(ctx, xmlSecTransformExclC14NId));
    TRUE_IF(xmlSecDSigCtxGetDefC14NMethodId(ctx) == xmlSecTransformExclC14NId);
    SET(xmlSecDSigCtxSetDefDigestMethodId(ctx, xmlSecTransformSha256Id));
    TRUE_IF(xmlSecDSigCtxGetDefDigestMethodId(ctx) == xmlSecTransformSha256Id);

    enabled = xmlSecDSigCtxEnabledReferenceTransformsGetAll(ctx);
    TRUE_IF(enabled != NULL && enabled[0] == NULL);
    xsFree(enabled);
    SIGNED(xmlSecDSigCtxEnabledReferenceTransformsContains(ctx, xmlSecTransformEnvelopedId));
    SET(xmlSecDSigCtxEnabledReferenceTransformsAdd(ctx, xmlSecTransformEnvelopedId));
    SET(xmlSecDSigCtxEnabledReferenceTransformsAdd(ctx, xmlSecTransformEnvelopedId));
    SIGNED(xmlSecDSigCtxEnabledReferenceTransformsContains(ctx, xmlSecTransformEnvelopedId));
    enabled = xmlSecDSigCtxEnabledReferenceTransformsGetAll(ctx);
    TRUE_IF(enabled != NULL && enabled[0] == xmlSecTransformEnvelopedId && enabled[1] == NULL);
    xsFree(enabled);
    xmlSecDSigCtxEnabledReferenceTransformsClear(ctx);
    SIGNED(xmlSecDSigCtxEnabledReferenceTransformsContains(ctx, xmlSecTransformEnvelopedId));
    SET(xmlSecDSigCtxEnabledReferenceTransformsAdd(ctx, xmlSecTransformEnvelopedId));
    SET(xmlSecDSigCtxEnabledReferenceTransformsAdd(ctx, xmlSecTransformSha256Id));
    SET(xmlSecDSigCtxEnabledReferenceTransformsAdd(ctx, NULL));

    SET(xmlSecDSigCtxEnabledSignatureTransformsAdd(ctx, xmlSecTransformHmacSha512Id));
    SIGNED(xmlSecDSigCtxEnabledSignatureTransformsContains(ctx, xmlSecTransformHmacSha512Id));
    xmlSecDSigCtxEnabledSignatureTransformsClear(ctx);
    enabled = xmlSecDSigCtxEnabledSignatureTransformsGetAll(ctx);
    TRUE_IF(enabled != NULL && enabled[0] == NULL);
    xsFree(enabled);
    SET(xmlSecDSigCtxEnabledSignatureTransformsAdd(ctx, xmlSecTransformHmacSha256Id));
    SET(xmlSecDSigCtxEnabledSignatureTransformsAdd(ctx, xmlSecTransformExclC14NId));
    TRUE_IF(xmlSecDSigCtxGetKeyInfoReadCtx(ctx) != NULL);
    TRUE_IF(xmlSecDSigCtxGetKeyInfoWriteCtx(ctx) != xmlSecDSigCtxGetKeyInfoReadCtx(ctx));
    TRUE_IF(xmlSecDSigCtxGetTransformCtx(ctx) != NULL);
}

static void signature_outcome(xmlSecDSigCtxPtr ctx) {
    static char data[] = "reference's";
    xmlSecDSigReferenceCtxPtr reference = xmlSecDSigCtxSignedInfoReferencesGetAt(ctx, 0);

    SIGNED(xmlSecDSigCtxGetOperation(ctx));
    SIGNED(xmlSecDSigCtxGetStatus(ctx));
    SIGNED(xmlSecDSigCtxGetFailureReason(ctx));
    TEXT(xmlSecDSigCtxGetId(ctx));
    TRUE_IF(xmlSecDSigCtxGetSignKey(ctx) != NULL);
    TRUE_IF(xmlSecTransformGetId(xmlSecDSigCtxGetSignMethod(ctx)) == xmlSecTransformHmacSha256Id);
    TRUE_IF(xmlSecTransformGetId(xmlSecDSigCtxGetC14NMethod(ctx)) == xmlSecTransformExclC14NId);
    TRUE_IF(xmlSecDSigCtxGetSignValueNode(ctx) != NULL);
    NUMBER(xmlSecDSigCtxGetCurReferences(ctx));
    NUMBER(xmlSecDSigCtxSignedInfoReferencesGetSize(ctx));
    NUMBER(xmlSecDSigCtxManifestReferencesGetSize(ctx));
    TRUE_IF(xmlSecDSigCtxSignedInfoReferencesGetAt(ctx, 1) == NULL);
    TRUE_IF(xmlSecDSigCtxManifestReferencesGetAt(ctx, 0) == NULL);

    SIGNED(xmlSecDSigReferenceCtxGetStatus(reference));
    SIGNED(xmlSecDSigReferenceCtxGetOrigin(reference));
    TEXT(xmlSecDSigReferenceCtxGetUri(reference));
    TEXT(xmlSecDSigReferenceCtxGetId(reference));
    TEXT(xmlSecDSigReferenceCtxGetType(reference));
    TRUE_IF(xmlSecTransformGetId(xmlSecDSigReferenceCtxGetDigestMethod(reference)) ==
            xmlSecTransformSha256Id);
    TRUE_IF(xmlSecDSigReferenceCtxGetTransformCtx(reference) != NULL);
    TRUE_IF(xmlSecDSigReferenceCtxGetResult(reference) != NULL);
    SET(xmlSecDSigReferenceCtxSetUserData(reference, data));
    TRUE_IF(xmlSecDSigReferenceCtxGetUserData(reference) == data);
}

static void signature(void) {
    static const char text[] = "<doc>payload</doc>";
    xmlDocPtr doc = xsReadMemory(text, (int)strlen(text), "doc.xml", NULL, 0);
    xmlNodePtr tmpl =
        xmlSecTmplSignatureCreate(doc, xmlSecTransformExclC14NId, xmlSecTransformHmacSha256Id,
                                  BAD_CAST "sig");
    xmlNodePtr reference =
        xmlSecTmplSignatureAddReference(tmpl, xmlSecTransformSha256Id, BAD_CAST "ref", BAD_CAST "",
                                        BAD_CAST "urn:type");
    xmlSecDSigCtxPtr ctx = xmlSecDSigCtxCreate(NULL);

    printf("signature\n");
    xmlSecTmplReferenceAddTransform(reference, xmlSecTransformEnvelopedId);
    xsAddChild(xsDocGetRootElement(doc), tmpl);
    signature_settings(ctx);
    /* The context releases the key it held for the one it takes. */
    SET(xmlSecDSigCtxSetSignKey(ctx, hmac_key()));
    SET(xmlSecDSigCtxSetSignKey(ctx, hmac_key()));
    SET(xmlSecDSigCtxSign(ctx, first_named(doc, xmlSecNodeSignature, xmlSecDSigNs)));
    signature_outcome(ctx);
    TRUE_IF(xmlSecBufferGetSize(xmlSecDSigCtxGetResult(ctx)) > 0);
    /* A context that ran keeps the transforms it was allowed. */
    SET(xmlSecDSigCtxEnabledReferenceTransformsAdd(ctx, xmlSecTransformSha512Id));
    xmlSecDSigCtxDestroy(ctx);

    ctx = xmlSecDSigCtxCreate(NULL);
    signature_settings(ctx);
    SET(xmlSecDSigCtxSetSignKey(ctx, hmac_key()));
    SET(xmlSecDSigCtxVerify(ctx, first_named(doc, xmlSecNodeSignature, xmlSecDSigNs)));
    signature_outcome(ctx);
    TRUE_IF(callback_runs > 0);
    xmlSecDSigCtxDestroy(ctx);
    xsFreeDoc(doc);
}

static void encryption_outcome(xmlSecEncCtxPtr ctx) {
    SIGNED(xmlSecEncCtxGetOperation(ctx));
    SIGNED(xmlSecEncCtxGetFailureReason(ctx));
    SIGNED(xmlSecEncCtxGetResultReplaced(ctx));
    SIGNED(xmlSecEncCtxGetResultBase64Encoded(ctx));
    TEXT(xmlSecEncCtxGetId(ctx));
    TEXT(xmlSecEncCtxGetType(ctx));
    TEXT(xmlSecEncCtxGetMimeType(ctx));
    TEXT(xmlSecEncCtxGetEncoding(ctx));
    TEXT(xmlSecEncCtxGetRecipient(ctx));
    TEXT(xmlSecEncCtxGetCarriedKeyName(ctx));
    TRUE_IF(xmlSecTransformGetId(xmlSecEncCtxGetEncMethod(ctx)) == xmlSecTransformAes128CbcId);
    TRUE_IF(xmlSecEncCtxGetEncDataNode(ctx) != NULL);
    TRUE_IF(xmlSecEncCtxGetEncMethodNode(ctx) != NULL);
    TRUE_IF(xmlSecEncCtxGetKeyInfoNode(ctx) == NULL);
    TRUE_IF(xmlSecEncCtxGetCipherValueNode(ctx) != NULL);
    TRUE_IF(xmlSecEncCtxGetReplacedNodeList(ctx) == NULL);
}

static void encryption(void) {
    static const char plain[] = "plain text";
    static char data[] = "caller's";
    xmlDocPtr doc = xsNewDoc(BAD_CAST "1.0");
    xmlNodePtr tmpl = xmlSecTmplEncDataCreate(doc, xmlSecTransformAes128CbcId, BAD_CAST "enc", NULL,
                                              BAD_CAST "text/plain", BAD_CAST "urn:encoding");
    xmlSecEncCtxPtr ctx = xmlSecEncCtxCreate(NULL);
    xmlSecKeyPtr key = key_of(xmlSecKeyDataAesId, 128, "enc");
    xmlSecBufferPtr decrypted;

    printf("encryption\n");
    xsDocSetRootElement(doc, tmpl);
    xmlSecTmplEncDataEnsureCipherValue(tmpl);
    NUMBER(xmlSecEncCtxGetFlags(ctx));
    SET(xmlSecEncCtxSetFlags(ctx, XMLSEC_ENC_FLAGS_RETURN_REPLACED_NODE));
    NUMBER(xmlSecEncCtxGetFlags(ctx));
    SET(xmlSecEncCtxSetUserData(ctx, data));
    TRUE_IF(xmlSecEncCtxGetUserData(ctx) == data);
    SIGNED(xmlSecEncCtxGetMode(ctx));
    SET(xmlSecEncCtxSetMode(ctx, xmlSecEncCtxModeEncryptedKey));
    SIGNED(xmlSecEncCtxGetMode(ctx));
    SET(xmlSecEncCtxSetMode(ctx, xmlSecEncCtxModeEncryptedData));
    TRUE_IF(xmlSecEncCtxGetDefEncMethodId(ctx) == NULL);
    SET(xmlSecEncCtxSetDefEncMethodId(ctx, xmlSecTransformAes128CbcId));
    TRUE_IF(xmlSecEncCtxGetDefEncMethodId(ctx) == xmlSecTransformAes128CbcId);
    TRUE_IF(xmlSecEncCtxGetKeyInfoReadCtx(ctx) != NULL);
    TRUE_IF(xmlSecEncCtxGetKeyInfoWriteCtx(ctx) != xmlSecEncCtxGetKeyInfoReadCtx(ctx));
    SET(xmlSecEncCtxSetEncKey(ctx, xmlSecKeyDuplicate(key)));
    SET(xmlSecEncCtxSetEncKey(ctx, xmlSecKeyDuplicate(key)));
    TRUE_IF(xmlSecEncCtxGetEncKey(ctx) != NULL);
    SET(xmlSecEncCtxBinaryEncrypt(ctx, tmpl, (const xmlSecByte *)plain, sizeof(plain) - 1));
    encryption_outcome(ctx);
    xmlSecEncCtxDestroy(ctx);

    ctx = xmlSecEncCtxCreate(NULL);
    SET(xmlSecEncCtxSetEncKey(ctx, key));
    decrypted = xmlSecEncCtxDecryptToBuffer(ctx, tmpl);
    TRUE_IF(decrypted != NULL && xmlSecEncCtxGetResult(ctx) == decrypted);
    printf("  decrypted: %.*s\n", (int)xmlSecBufferGetSize(xmlSecEncCtxGetResult(ctx)),
           (const char *)xmlSecBufferGetData(xmlSecEncCtxGetResult(ctx)));
    encryption_outcome(ctx);
    xmlSecEncCtxDestroy(ctx);
    xsFreeDoc(doc);
}

/* Every function refuses a null object, reports it and returns the value its
 * type has for that. */
static void null_objects(void) {
    printf("null objects\n");
    MODE(xmlSecBufferGetAllocMode(NULL));
    SET(xmlSecBufferSetAllocMode(NULL, xmlSecAllocModeExact));
    xmlSecBufferClear(NULL);
    NUMBER(xmlSecKeyGetUsage(NULL));
    SET(xmlSecKeySetUsage(NULL, xmlSecKeyUsageAny));
    SIGNED(xmlSecKeyGetNotValidBefore(NULL));
    SIGNED(xmlSecKeyGetNotValidAfter(NULL));
    SET(xmlSecKeySetNotValidBeforeAfter(NULL, 0, 0));
    NUMBER(xmlSecKeyGetDataSize(NULL));
    TRUE_IF(xmlSecKeyGetDataAt(NULL, 0) == NULL);
    xmlSecKeyClear(NULL);
    xmlSecKeyReqDestroy(NULL);
    TRUE_IF(xmlSecKeyReqGetKeyId(NULL) == NULL);
    NUMBER(xmlSecKeyReqGetKeyType(NULL));
    NUMBER(xmlSecKeyReqGetKeyUsage(NULL));
    NUMBER(xmlSecKeyReqGetKeyBitsSize(NULL));
    SET(xmlSecKeyReqSetKeyBitsSize(NULL, 1));
    TRUE_IF(xmlSecKeyDataGetId(NULL) == NULL);
    TRUE_IF(xmlSecKeyDataIdGetName(NULL) == NULL);
    TRUE_IF(xmlSecKeyDataIdGetHref(NULL) == NULL);
    TRUE_IF(xmlSecKeyDataIdsFindByName(NULL, xmlSecKeyDataUsageAny) == NULL);
    TRUE_IF(xmlSecTransformIdGetName(NULL) == NULL);
    TRUE_IF(xmlSecTransformIdGetHref(NULL) == NULL);
    TRUE_IF(xmlSecTransformIdsFindByHref(NULL, xmlSecTransformUsageAny) == NULL);
    TRUE_IF(xmlSecTransformIdsFindByName(NULL, xmlSecTransformUsageAny) == NULL);
    SIGNED(xmlSecKeyDataIdsIsEnabled(NULL));
    SIGNED(xmlSecTransformIdsIsEnabled(NULL));
    SET(xmlSecTransformIdsRegisterDisabled(NULL));
    TRUE_IF(xmlSecTransformGetId(NULL) == NULL);
    SIGNED(xmlSecTransformGetStatus(NULL));
    SIGNED(xmlSecTransformGetOperation(NULL));
    NUMBER(xmlSecTransformGetFlags(NULL));
    SET(xmlSecTransformSetFlags(NULL, 0));
    TRUE_IF(xmlSecTransformGetNext(NULL) == NULL);
    TRUE_IF(xmlSecTransformGetPrev(NULL) == NULL);
    SIGNED(xmlSecTransformCtxGetStatus(NULL));
    NUMBER(xmlSecTransformCtxGetFlags(NULL));
    NUMBER(xmlSecTransformCtxGetEnabledUris(NULL));
    NUMBER(xmlSecTransformCtxGetMaxDepth(NULL));
    SET(xmlSecTransformCtxSetFlags(NULL, 0));
    SET(xmlSecTransformCtxEnabledTransformsAdd(NULL, xmlSecTransformSha256Id));
    SIGNED(xmlSecTransformCtxEnabledTransformsContains(NULL, xmlSecTransformSha256Id));
    xmlSecTransformCtxEnabledTransformsClear(NULL);
    TRUE_IF(xmlSecTransformCtxEnabledTransformsGetAll(NULL) == NULL);
    NUMBER(xmlSecTransformCtxExtraKeyDataGetSize(NULL));
    TRUE_IF(xmlSecTransformCtxExtraKeyDataGetAt(NULL, 0) == NULL);
    xmlSecTransformCtxExtraKeyDataClear(NULL);
    SIGNED(xmlSecKeyInfoCtxGetMode(NULL));
    SIGNED(xmlSecKeyInfoCtxGetOperation(NULL));
    SIGNED(xmlSecKeyInfoCtxGetBase64LineSize(NULL));
    SIGNED(xmlSecKeyInfoCtxGetMaxRetrievalMethodLevel(NULL));
    SIGNED(xmlSecKeyInfoCtxGetMaxKeyInfoReferenceLevel(NULL));
    SIGNED(xmlSecKeyInfoCtxGetMaxEncryptedKeyLevel(NULL));
    SIGNED(xmlSecKeyInfoCtxGetCertsVerificationDepth(NULL));
    SIGNED(xmlSecKeyInfoCtxGetCertsVerificationTime(NULL));
    TRUE_IF(xmlSecKeyInfoCtxGetKeyReq(NULL) == NULL);
    TRUE_IF(xmlSecKeyInfoCtxEnsureRetrievalMethodCtx(NULL) == NULL);
    TRUE_IF(xmlSecKeyInfoCtxGetEnabledKeyData(NULL) == NULL);
    SET(xmlSecKeyInfoCtxAddEnabledKeyData(NULL, xmlSecKeyDataNameId));
    SET(xmlSecKeyInfoCtxClearEnabledKeyData(NULL));
    SET(xmlSecKeyInfoCtxSetEncCtxTransformCtxFlags(NULL, 0));
    SET(xmlSecKeyInfoCtxAddEncCtxEnabledTransform(NULL, xmlSecTransformSha256Id));
    SET(xmlSecKeyInfoCtxClearEncCtxEnabledTransforms(NULL));
    TRUE_IF(xmlSecKeyInfoCtxGetEncCtxEnabledTransforms(NULL) == NULL);
    TRUE_IF(xmlSecKeyStoreGetId(NULL) == NULL);
    TRUE_IF(xmlSecKeyDataStoreGetId(NULL) == NULL);
    NUMBER(xmlSecKeysMngrDataStoresGetSize(NULL));
    TRUE_IF(xmlSecKeysMngrDataStoresGetAt(NULL, 0) == NULL);
    xmlSecKeysMngrDataStoresClear(NULL);
    SIGNED(xmlSecDSigCtxGetStatus(NULL));
    SIGNED(xmlSecDSigCtxGetFailureReason(NULL));
    SIGNED(xmlSecDSigCtxGetOperation(NULL));
    TRUE_IF(xmlSecDSigCtxGetKeyInfoReadCtx(NULL) == NULL);
    SET(xmlSecDSigCtxSetSignKey(NULL, NULL));
    SET(xmlSecDSigCtxEnabledReferenceTransformsAdd(NULL, xmlSecTransformSha256Id));
    SIGNED(xmlSecDSigCtxEnabledReferenceTransformsContains(NULL, xmlSecTransformSha256Id));
    xmlSecDSigCtxEnabledReferenceTransformsClear(NULL);
    TRUE_IF(xmlSecDSigCtxEnabledReferenceTransformsGetAll(NULL) == NULL);
    SET(xmlSecDSigCtxEnabledSignatureTransformsAdd(NULL, xmlSecTransformSha256Id));
    SIGNED(xmlSecDSigCtxEnabledSignatureTransformsContains(NULL, xmlSecTransformSha256Id));
    xmlSecDSigCtxEnabledSignatureTransformsClear(NULL);
    TRUE_IF(xmlSecDSigCtxEnabledSignatureTransformsGetAll(NULL) == NULL);
    SIGNED(xmlSecDSigReferenceCtxGetStatus(NULL));
    SIGNED(xmlSecDSigReferenceCtxGetOrigin(NULL));
    TRUE_IF(xmlSecDSigReferenceCtxGetUri(NULL) == NULL);
    SIGNED(xmlSecEncCtxGetMode(NULL));
    SIGNED(xmlSecEncCtxGetOperation(NULL));
    SIGNED(xmlSecEncCtxGetFailureReason(NULL));
    SIGNED(xmlSecEncCtxGetResultReplaced(NULL));
    SIGNED(xmlSecEncCtxGetResultBase64Encoded(NULL));
    SET(xmlSecEncCtxSetEncKey(NULL, NULL));
}

int main(void) {
    if (xmlSecInit() < 0 || xmlSecCryptoDLLoadLibrary(xmlSecGetDefaultCrypto()) < 0 ||
        xmlSecCryptoAppInit(NULL) < 0 || xmlSecCryptoInit() < 0) {
        printf("no crypto library\n");
        return 1;
    }
    XS_MASTER_BEGIN();
    xmlSecErrorsSetCallback(record);
    allocation();
    keys();
    klasses();
    transform_context();
    key_info_context();
    managers();
    tree();
    signature();
    encryption();
    null_objects();
    XS_MASTER_END();
    xmlSecErrorsSetCallback(NULL);
    xmlSecCryptoShutdown();
    xmlSecCryptoAppShutdown();
    xmlSecShutdown();
    printf("done\n");
    return 0;
}

#else /* XS_MASTER_BEHAVIOR */

int main(void) {
    printf("done\n");
    return 0;
}

#endif /* XS_MASTER_BEHAVIOR */
