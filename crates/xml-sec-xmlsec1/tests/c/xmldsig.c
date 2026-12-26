/* The signature context as a libxmlsec1 caller uses it: signing an
 * enveloped template with an HMAC key and an RSA key, verifying the signed
 * documents, a tampered payload, a tampered signature value, a missing key,
 * a node that is no Signature, the reference contexts it leaves, and the
 * buffers it keeps when asked. HMAC and RSA PKCS#1 v1.5 signatures are
 * deterministic, so both libraries write the same documents. Built against
 * the libxmlsec1 oracle with its default crypto library and against this
 * crate, both must print the same. */

#include <stdio.h>
#include <string.h>

#include "tree.h"
#include <xmlsec/xmlsec.h>
#include <xmlsec/errors.h>
#include <xmlsec/app.h>
#include <xmlsec/dl.h>
#include <xmlsec/io.h>
#include <xmlsec/keys.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/membuf.h>
#include <xmlsec/templates.h>
#include <xmlsec/transforms.h>
#include <xmlsec/xmldsig.h>
#include <xmlsec/xmltree.h>
#ifndef XS_ORACLE
#include <xmlsec/xs_resources.h>
#endif

#define RSA_KEY "tests/fixtures/keys/rsa/rsa-2048-key.pem"

/* Only the reason of a report is compared: the chain of reports above it
 * names the functions each library is built from. The whole report goes to
 * standard error. */
static void record(const char *file, int line, const char *func, const char *object,
                   const char *subject, int reason, const char *msg) {
    (void)file;
    (void)line;
    fprintf(stderr, "xmldsig: func=%s obj=%s subj=%s reason=%d msg=[%s]\n", func,
            object != NULL ? object : "(null)", subject != NULL ? subject : "(null)", reason,
            msg != NULL ? msg : "(null)");
    if (reason != XMLSEC_ERRORS_R_XMLSEC_FAILED) {
        printf("  report: reason=%d\n", reason);
    }
}

static const char secret[] = "secret-of-thirty-two-octets-long";

static const char payload[] =
    "<Envelope xmlns=\"urn:envelope\"><Data Id=\"data\">payload</Data></Envelope>";

static xmlSecKeyPtr hmac_key(void) {
    xmlSecKeyInfoCtxPtr ctx = xmlSecKeyInfoCtxCreate(NULL);
    xmlSecKeyPtr key = xmlSecKeyCreate();
    xmlSecKeyDataBinRead(xmlSecKeyDataHmacId, key, (const xmlSecByte *)secret,
                         sizeof(secret) - 1, ctx);
    xmlSecKeyInfoCtxDestroy(ctx);
    xmlSecKeySetName(key, BAD_CAST "hmac");
    return key;
}

static xmlSecKeyPtr rsa_key(void) {
    static xmlSecByte bytes[8192];
    size_t size;
    FILE *file = fopen(RSA_KEY, "rb");
    if (file == NULL) {
        return NULL;
    }
    size = fread(bytes, 1, sizeof(bytes), file);
    fclose(file);
    return xmlSecCryptoAppKeyLoadMemory(bytes, (xmlSecSize)size, xmlSecKeyDataFormatPem, NULL,
                                        NULL, NULL);
}

static void dump(const char *label, xmlDocPtr doc) {
    xmlChar *text = NULL;
    int size = 0;
    xsDocDumpMemory(doc, &text, &size);
    printf("%s: %.*s", label, size, (const char *)text);
    xsFree(text);
}

static void print_buffer(const char *label, xmlSecBufferPtr buffer) {
    if (buffer == NULL || xmlSecBufferGetData(buffer) == NULL) {
        printf("  %s: none\n", label);
        return;
    }
    printf("  %s: %.*s\n", label, (int)xmlSecBufferGetSize(buffer),
           (const char *)xmlSecBufferGetData(buffer));
}

/* The payload with an enveloped template signing #data with `method`, as the
 * donor's sign1 example: the chain ends in a node set, which both libraries
 * leave to the implicit Canonical XML 1.0 conversion and write nothing for. */
static xmlDocPtr signed_template(xmlSecTransformId method) {
    static const xmlChar *ids[] = {BAD_CAST "Id", NULL};
    xmlDocPtr doc = xsReadMemory(payload, (int)strlen(payload), "doc.xml", NULL, 0);
    xmlNodePtr signature = xmlSecTmplSignatureCreate(doc, xmlSecTransformExclC14NId, method, NULL);
    /* The payload's Id is an ID only once the caller registers it. */
    xsTestAddIDs(doc, ids);
    xmlNodePtr reference = xmlSecTmplSignatureAddReference(signature, xmlSecTransformSha256Id,
                                                           NULL, BAD_CAST "#data", NULL);
    xmlSecTmplReferenceAddTransform(reference, xmlSecTransformEnvelopedId);
    xmlSecAddChildNode(xsDocGetRootElement(doc), signature);
    return doc;
}

static xmlNodePtr signature_of(xmlDocPtr doc) {
    return xmlSecFindNode(xsDocGetRootElement(doc), xmlSecNodeSignature, xmlSecDSigNs);
}

static void references(xmlSecDSigCtxPtr ctx) {
    xmlSecSize i;
    for (i = 0; i < xmlSecPtrListGetSize(&(ctx->signedInfoReferences)); ++i) {
        xmlSecDSigReferenceCtxPtr reference =
            (xmlSecDSigReferenceCtxPtr)xmlSecPtrListGetItem(&(ctx->signedInfoReferences), i);
        printf("  reference %d: uri=%s status=%s origin=%d digest=%s\n", (int)i,
               reference->uri != NULL ? (const char *)reference->uri : "(null)",
               xmlSecDSigCtxGetStatusString(reference->status), (int)reference->origin,
               reference->digestMethod != NULL ? (const char *)reference->digestMethod->id->name
                                               : "(null)");
        /* The digest the operation left: its Base64 text after signing,
         * the computed digest after verifying. */
        printf("    result:");
        if (reference->result == NULL || xmlSecBufferGetData(reference->result) == NULL) {
            printf(" none");
        } else {
            xmlSecSize j;
            for (j = 0; j < xmlSecBufferGetSize(reference->result); ++j) {
                printf("%02x", xmlSecBufferGetData(reference->result)[j]);
            }
        }
        printf("\n");
    }
}

/* Signs a template of `method` with `key`, printing the outcome. */
static xmlDocPtr sign(const char *label, xmlSecTransformId method, xmlSecKeyPtr key) {
    xmlDocPtr doc = signed_template(method);
    xmlSecDSigCtxPtr ctx = xmlSecDSigCtxCreate(NULL);
    int ret;
    printf("%s\n", label);
    ctx->signKey = key;
    ret = xmlSecDSigCtxSign(ctx, signature_of(doc));
    printf("  sign: %d status=%s method=%s\n", ret, xmlSecDSigCtxGetStatusString(ctx->status),
           ctx->signMethod != NULL ? (const char *)ctx->signMethod->id->name : "(null)");
    references(ctx);
    dump("  signed", doc);
    xmlSecDSigCtxDestroy(ctx);
    return doc;
}

/* Verifies the signature of `doc` with `key` and the context `flags`. */
static void verify(const char *label, xmlDocPtr doc, xmlSecKeyPtr key, unsigned int flags) {
    xmlSecDSigCtxPtr ctx = xmlSecDSigCtxCreate(NULL);
    int ret;
    printf("%s\n", label);
    ctx->flags = flags;
    ctx->signKey = key;
    ret = xmlSecDSigCtxVerify(ctx, signature_of(doc));
    printf("  verify: %d status=%s reason=%s\n", ret, xmlSecDSigCtxGetStatusString(ctx->status),
           xmlSecDSigCtxGetFailureReasonString(ctx->failureReason));
    /* libxmlsec1 digests the references before it checks the signature
     * value; the library checks the value first and dereferences nothing
     * when it fails, so the references of a failed value are not compared. */
    if (ctx->failureReason != xmlSecDSigFailureReasonSignature) {
        references(ctx);
    }
    if ((flags & XMLSEC_DSIG_FLAGS_STORE_SIGNATURE) != 0) {
        print_buffer("pre-sign", xmlSecDSigCtxGetPreSignBuffer(ctx));
    }
    if ((flags & XMLSEC_DSIG_FLAGS_STORE_SIGNEDINFO_REFERENCES) != 0 &&
        xmlSecPtrListGetSize(&(ctx->signedInfoReferences)) > 0) {
        print_buffer("pre-digest",
                     xmlSecDSigReferenceCtxGetPreDigestBuffer(
                         (xmlSecDSigReferenceCtxPtr)xmlSecPtrListGetItem(
                             &(ctx->signedInfoReferences), 0)));
    }
    xmlSecDSigCtxDestroy(ctx);
}

/* Signs a template of `method` keeping the buffers the storage `flags` ask
 * for: the canonical SignedInfo and the first reference's digested bytes. */
static void sign_keeping(const char *label, unsigned int flags) {
    xmlDocPtr doc = signed_template(xmlSecTransformHmacSha256Id);
    xmlSecDSigCtxPtr ctx = xmlSecDSigCtxCreate(NULL);
    printf("%s\n", label);
    ctx->flags = flags;
    ctx->signKey = hmac_key();
    printf("  sign: %d\n", xmlSecDSigCtxSign(ctx, signature_of(doc)));
    print_buffer("pre-sign", xmlSecDSigCtxGetPreSignBuffer(ctx));
    print_buffer("pre-digest", xmlSecDSigReferenceCtxGetPreDigestBuffer(
                                   (xmlSecDSigReferenceCtxPtr)xmlSecPtrListGetItem(
                                       &(ctx->signedInfoReferences), 0)));
    xmlSecDSigCtxDestroy(ctx);
    xsFreeDoc(doc);
}

static int refuse_reference(xmlSecTransformCtxPtr ctx) {
    (void)ctx;
    return -1;
}

static int admit_reference(xmlSecTransformCtxPtr ctx) {
    (void)ctx;
    return 0;
}

/* Signs and verifies with a pre-execute callback the reference contexts
 * inherit: one that refuses stops the operation, one that admits does not. */
static void callbacks(void) {
    xmlDocPtr doc = signed_template(xmlSecTransformHmacSha256Id);
    xmlSecDSigCtxPtr ctx = xmlSecDSigCtxCreate(NULL);
    printf("pre-execute callback\n");
    ctx->transformCtx.preExecCallback = refuse_reference;
    ctx->signKey = hmac_key();
    printf("  refusing sign: %d\n", xmlSecDSigCtxSign(ctx, signature_of(doc)) < 0 ? -1 : 0);
    xmlSecDSigCtxDestroy(ctx);
    ctx = xmlSecDSigCtxCreate(NULL);
    ctx->transformCtx.preExecCallback = admit_reference;
    ctx->signKey = hmac_key();
    printf("  admitting sign: %d\n", xmlSecDSigCtxSign(ctx, signature_of(doc)));
    xmlSecDSigCtxDestroy(ctx);
    ctx = xmlSecDSigCtxCreate(NULL);
    ctx->transformCtx.preExecCallback = refuse_reference;
    ctx->signKey = hmac_key();
    printf("  refusing verify: %d\n", xmlSecDSigCtxVerify(ctx, signature_of(doc)) < 0 ? -1 : 0);
    xmlSecDSigCtxDestroy(ctx);
    ctx = xmlSecDSigCtxCreate(NULL);
    ctx->referencePreExecuteCallback = refuse_reference;
    ctx->signKey = hmac_key();
    printf("  refusing reference verify: %d\n",
           xmlSecDSigCtxVerify(ctx, signature_of(doc)) < 0 ? -1 : 0);
    xmlSecDSigCtxDestroy(ctx);
    ctx = xmlSecDSigCtxCreate(NULL);
    ctx->referencePreExecuteCallback = admit_reference;
    ctx->signKey = hmac_key();
    printf("  admitting reference verify: %d", xmlSecDSigCtxVerify(ctx, signature_of(doc)));
    printf(" status=%s\n", xmlSecDSigCtxGetStatusString(ctx->status));
    xmlSecDSigCtxDestroy(ctx);
    xsFreeDoc(doc);
}

static const char resource[] = "detached payload read through the caller's callbacks";
/* An XML resource a fragment selects in; xml:id is an ID without a DTD or a
 * registration in both libraries. */
static const char xml_resource[] =
    "<doc><a xml:id=\"target\">text<!--note--></a><b>outside</b></doc>";
static const char *resource_data = resource;
static size_t resource_position;

static int match_resource(const char *uri) {
    return strncmp(uri, "example:", 8) == 0;
}

/* The callbacks are asked for the resource, never its fragment. */
static void *open_resource(const char *uri) {
    resource_data = strcmp(uri, "example:doc.xml") == 0 ? xml_resource : resource;
    resource_position = 0;
    return &resource_position;
}

static int read_resource(void *context, char *buffer, int len) {
    size_t left = strlen(resource_data) - resource_position;
    size_t count = left < (size_t)len ? left : (size_t)len;
    (void)context;
    memcpy(buffer, resource_data + resource_position, count);
    resource_position += count;
    return (int)count;
}

static int close_resource(void *context) {
    (void)context;
    return 0;
}

/* A detached signature over a resource the caller's input callbacks read:
 * signed, then verified with the same callbacks. */
static void detached(void) {
    xmlDocPtr doc = xsNewDoc(BAD_CAST "1.0");
    xmlNodePtr signature =
        xmlSecTmplSignatureCreate(doc, xmlSecTransformExclC14NId, xmlSecTransformHmacSha256Id, NULL);
    xmlSecDSigCtxPtr ctx = xmlSecDSigCtxCreate(NULL);
    xsDocSetRootElement(doc, signature);
    xmlSecTmplSignatureAddReference(signature, xmlSecTransformSha256Id, NULL,
                                    BAD_CAST "example:payload", NULL);
    printf("detached\n");
    printf("  register: %d\n", xmlSecIORegisterCallbacks(match_resource, open_resource,
                                                         read_resource, close_resource));
    ctx->signKey = hmac_key();
    ctx->enabledReferenceUris = xmlSecTransformUriTypeAny;
    printf("  sign: %d\n", xmlSecDSigCtxSign(ctx, signature));
    dump("  signed", doc);
    xmlSecDSigCtxDestroy(ctx);
    ctx = xmlSecDSigCtxCreate(NULL);
    ctx->signKey = hmac_key();
    ctx->enabledReferenceUris = xmlSecTransformUriTypeAny;
    printf("  verify: %d", xmlSecDSigCtxVerify(ctx, signature));
    printf(" status=%s\n", xmlSecDSigCtxGetStatusString(ctx->status));
    xmlSecDSigCtxDestroy(ctx);
    xsFreeDoc(doc);
}

/* A reference to the element a bare-name fragment selects in an external
 * XML resource the callbacks read: the resource is parsed and the element,
 * without its comment, digested through the implicit Canonical XML 1.0. */
static void detached_fragment(void) {
    xmlDocPtr doc = xsNewDoc(BAD_CAST "1.0");
    xmlNodePtr signature =
        xmlSecTmplSignatureCreate(doc, xmlSecTransformExclC14NId, xmlSecTransformHmacSha256Id, NULL);
    xmlSecDSigCtxPtr ctx = xmlSecDSigCtxCreate(NULL);
    xsDocSetRootElement(doc, signature);
    xmlSecTmplSignatureAddReference(signature, xmlSecTransformSha256Id, NULL,
                                    BAD_CAST "example:doc.xml#target", NULL);
    printf("detached fragment\n");
    ctx->signKey = hmac_key();
    ctx->enabledReferenceUris = xmlSecTransformUriTypeAny;
    printf("  sign: %d\n", xmlSecDSigCtxSign(ctx, signature));
    dump("  signed", doc);
    xmlSecDSigCtxDestroy(ctx);
    ctx = xmlSecDSigCtxCreate(NULL);
    ctx->signKey = hmac_key();
    ctx->enabledReferenceUris = xmlSecTransformUriTypeAny;
    printf("  verify: %d", xmlSecDSigCtxVerify(ctx, signature));
    printf(" status=%s\n", xmlSecDSigCtxGetStatusString(ctx->status));
    xmlSecDSigCtxDestroy(ctx);
    xsFreeDoc(doc);
}

#ifndef XS_ORACLE
static int listed_count;

static int print_listed(void *userData, xsExternalResourceKind kind, xmlNodePtr element,
                        int throughRetrieved, const xmlChar *uri, const xmlChar *key) {
    xmlChar *name = xsNodeGetName(element);
    (void)userData;
    ++listed_count;
    printf("  listed: kind=%d element=%s through=%d uri=%s key=%s\n", (int)kind,
           (const char *)name, throughRetrieved, uri != NULL ? (const char *)uri : "(null)",
           (const char *)key);
    xsFree(name);
    return 0;
}
#endif

/* The detached signature of `detached`, its resource listed and added by the
 * caller instead of read through the input callbacks. libxmlsec1 has no such
 * functions: built against it, the program reads the same bytes through the
 * callbacks and prints the listing this library is expected to make, so the
 * signed documents and the listing are both compared. */
static void detached_added(void) {
    xmlDocPtr doc = xsNewDoc(BAD_CAST "1.0");
    xmlNodePtr signature =
        xmlSecTmplSignatureCreate(doc, xmlSecTransformExclC14NId, xmlSecTransformHmacSha256Id, NULL);
    xmlSecDSigCtxPtr ctx = xmlSecDSigCtxCreate(NULL);
    xsDocSetRootElement(doc, signature);
    xmlSecTmplSignatureAddReference(signature, xmlSecTransformSha256Id, NULL,
                                    BAD_CAST "example:payload", NULL);
    printf("detached added\n");
    ctx->signKey = hmac_key();
    ctx->enabledReferenceUris = xmlSecTransformUriTypeAny;
#ifdef XS_ORACLE
    printf("  listed: kind=3 element=Reference through=0 uri=example:payload "
           "key=example:payload\n");
    printf("  list: 0\n");
    printf("  add: 0\n");
    printf("  listed after adding: 0\n");
#else
    listed_count = 0;
    printf("  list: %d\n", xsDSigCtxListResources(ctx, signature, print_listed, NULL));
    printf("  add: %d\n", xsDSigCtxAddResource(ctx, BAD_CAST "example:payload",
                                               (const xmlSecByte *)resource,
                                               (xmlSecSize)(sizeof(resource) - 1)));
    listed_count = 0;
    xsDSigCtxListResources(ctx, signature, print_listed, NULL);
    printf("  listed after adding: %d\n", listed_count);
#endif
    printf("  sign: %d\n", xmlSecDSigCtxSign(ctx, signature));
    dump("  signed", doc);
    xmlSecDSigCtxDestroy(ctx);
    xsFreeDoc(doc);
}

/* A SignedInfo reference over a Manifest whose own reference covers the
 * payload: signing writes both digests. */
static void manifest(void) {
    static const xmlChar *ids[] = {BAD_CAST "Id", NULL};
    xmlDocPtr doc = xsReadMemory(payload, (int)strlen(payload), "doc.xml", NULL, 0);
    xmlNodePtr signature = xmlSecTmplSignatureCreate(doc, xmlSecTransformExclC14NId,
                                                     xmlSecTransformHmacSha256Id, NULL);
    xmlNodePtr object;
    xmlNodePtr list;
    xmlSecDSigCtxPtr ctx = xmlSecDSigCtxCreate(NULL);
    xmlSecAddChildNode(xsDocGetRootElement(doc), signature);
    /* Each chain ends in a node set, which neither library writes a
     * conversion for. */
    xmlSecTmplSignatureAddReference(signature, xmlSecTransformSha256Id, NULL, BAD_CAST "#manifest",
                                    BAD_CAST "http://www.w3.org/2000/09/xmldsig#Manifest");
    object = xmlSecTmplSignatureAddObject(signature, NULL, NULL, NULL);
    list = xmlSecTmplObjectAddManifest(object, BAD_CAST "manifest");
    xmlSecTmplManifestAddReference(list, xmlSecTransformSha256Id, NULL, BAD_CAST "#data", NULL);
    xsTestAddIDs(doc, ids);
    printf("manifest\n");
    ctx->signKey = hmac_key();
    printf("  sign: %d\n", xmlSecDSigCtxSign(ctx, signature));
    dump("  signed", doc);
    xmlSecDSigCtxDestroy(ctx);
    xsFreeDoc(doc);
}

/* Replaces the text of the first `name` element in `ns` of `doc`. */
static void tamper(xmlDocPtr doc, const xmlChar *name, const xmlChar *ns, const char *text) {
    xmlNodePtr node = xmlSecFindNode(xsDocGetRootElement(doc), name, ns);
    xsNodeSetContent(node, BAD_CAST text);
}

#define KEM_VECTORS "tests/fixtures/xmldsig/aleksey-xmldsig-01/"
#define MLKEM_KEYS "tests/fixtures/xmldsig/keys/ml-kem/"

/* The NUL-terminated bytes of the file at `path`; NULL when unreadable. */
static xmlSecByte *file_bytes(const char *path, size_t *size) {
    static xmlSecByte bytes[1 << 16];
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return NULL;
    }
    *size = fread(bytes, 1, sizeof(bytes) - 1, file);
    fclose(file);
    bytes[*size] = 0;
    return bytes;
}

/* A keys manager holding the ML-KEM key file `key` under `name`. */
static xmlSecKeysMngrPtr mlkem_manager(const char *key, const char *name) {
    char path[512];
    size_t size = 0;
    xmlSecByte *bytes;
    xmlSecKeyPtr loaded;
    xmlSecKeysMngrPtr mngr = xmlSecKeysMngrCreate();
    xmlSecCryptoAppDefaultKeysMngrInit(mngr);
    snprintf(path, sizeof(path), MLKEM_KEYS "%s", key);
    bytes = file_bytes(path, &size);
    if (bytes == NULL) {
        printf("  missing key file %s\n", key);
        return mngr;
    }
    loaded = xmlSecCryptoAppKeyLoadMemory(bytes, (xmlSecSize)size, xmlSecKeyDataFormatPem, NULL,
                                          NULL, NULL);
    if (loaded == NULL) {
        printf("  key %s not loaded\n", key);
        return mngr;
    }
    xmlSecKeySetName(loaded, BAD_CAST name);
    xmlSecCryptoAppDefaultKeysMngrAdoptKey(mngr, loaded);
    return mngr;
}

/* `file` of the donor's KEM signature vectors, read as a document with its
 * Object Id registered. */
static xmlDocPtr kem_document(const char *file) {
    static const xmlChar *ids[] = {BAD_CAST "Id", NULL};
    char path[512];
    xmlSecByte *bytes;
    xmlDocPtr doc;
    snprintf(path, sizeof(path), KEM_VECTORS "%s", file);
    bytes = file_bytes(path, &(size_t){0});
    if (bytes == NULL) {
        printf("  missing vector %s\n", file);
        return NULL;
    }
    doc = xsReadMemory((const char *)bytes, (int)strlen((const char *)bytes), "vector.xml", NULL, 0);
    xsTestAddIDs(doc, ids);
    return doc;
}

/* Verifies `doc` with the recipient's private key `key` named `name`: the
 * HMAC key is the secret its ML-KEM EncryptedKey decapsulates. */
static void kem_verify(xmlDocPtr doc, const char *key, const char *name) {
    xmlSecKeysMngrPtr mngr = mlkem_manager(key, name);
    xmlSecDSigCtxPtr ctx = xmlSecDSigCtxCreate(mngr);
    int ret = xmlSecDSigCtxVerify(ctx, signature_of(doc));
    printf("  verify: %d status=%s reason=%s\n", ret, xmlSecDSigCtxGetStatusString(ctx->status),
           xmlSecDSigCtxGetFailureReasonString(ctx->failureReason));
    xmlSecDSigCtxDestroy(ctx);
    xmlSecKeysMngrDestroy(mngr);
}

/* The donor's KEM signature vector `name`, verified with `key`. */
static void kem_signature_vector(const char *name, const char *key, const char *key_name) {
    char file[256];
    xmlDocPtr doc;
    printf("ml-kem signature vector %s\n", name);
    snprintf(file, sizeof(file), "%s.xml", name);
    doc = kem_document(file);
    if (doc == NULL) {
        return;
    }
    kem_verify(doc, key, key_name);
    xsFreeDoc(doc);
}

/* The donor's KEM signature template `name` signed for the recipient's
 * public key `public`, the HMAC key the secret its EncryptedKey
 * encapsulates, then verified with the private key `private`. The
 * ciphertext is fresh each time, so only outcomes print. */
static void kem_signature_round_trip(const char *name, const char *public, const char *private,
                                     const char *key_name) {
    char file[256];
    xmlDocPtr doc;
    xmlSecKeysMngrPtr mngr;
    xmlSecDSigCtxPtr ctx;
    int signed_;
    printf("ml-kem signature round trip %s\n", name);
    snprintf(file, sizeof(file), "%s.tmpl", name);
    doc = kem_document(file);
    if (doc == NULL) {
        return;
    }
    mngr = mlkem_manager(public, key_name);
    ctx = xmlSecDSigCtxCreate(mngr);
    /* The status is read after the signing, not in an argument list whose
     * order of evaluation C leaves open. */
    signed_ = xmlSecDSigCtxSign(ctx, signature_of(doc));
    printf("  sign: %d status=%s\n", signed_, xmlSecDSigCtxGetStatusString(ctx->status));
    xmlSecDSigCtxDestroy(ctx);
    xmlSecKeysMngrDestroy(mngr);
    kem_verify(doc, private, key_name);
    xsFreeDoc(doc);
}

/* Everything to the matching #endif before main() uses what only master has:
 * a build against the release compiles none of it. */
#if XS_MASTER_BEHAVIOR
/* A SignedInfo pre-execute callback that asks for absent DigestInfo
 * parameters on the chain it is given. */
static int allow_absent_params(xmlSecTransformCtxPtr ctx) {
    ctx->flags |= XMLSEC_TRANSFORMCTX_FLAGS_RSA_PKCS1_ALLOW_ABSENT_DIGEST_PARAMS;
    return 0;
}

/* The donor's RSA PKCS#1 v1.5 vector `name`, whose DigestInfo omits the
 * NULL digest parameters, verified with the RSA key under the signature
 * context's `flags`, the SignedInfo transform context's `transform_flags`
 * and its pre-execute `callback` when not NULL. */
static void absent_digest_params(const char *label, const char *name, unsigned int flags,
                                 unsigned int transform_flags,
                                 xmlSecTransformCtxPreExecuteCallback callback) {
    char file[256];
    xmlDocPtr doc;
    xmlSecDSigCtxPtr ctx;
    int ret;
    printf("%s\n", label);
    snprintf(file, sizeof(file), "%s.xml", name);
    doc = kem_document(file);
    if (doc == NULL) {
        return;
    }
    ctx = xmlSecDSigCtxCreate(NULL);
    ctx->flags = flags;
    ctx->transformCtx.flags = transform_flags;
    if (callback != NULL) {
        ctx->transformCtx.preExecCallback = callback;
    }
    ctx->signKey = rsa_key();
    ret = xmlSecDSigCtxVerify(ctx, signature_of(doc));
    printf("  verify: %d status=%s reason=%s\n", ret, xmlSecDSigCtxGetStatusString(ctx->status),
           xmlSecDSigCtxGetFailureReasonString(ctx->failureReason));
    xmlSecDSigCtxDestroy(ctx);
    xsFreeDoc(doc);
}

/* Signs two references of two transforms each under the context's limits on
 * references and on Transforms children; zero lifts a limit. */
static void limits(const char *label, xmlSecSize references_limit, xmlSecSize transforms_limit) {
    static const xmlChar *ids[] = {BAD_CAST "Id", NULL};
    xmlDocPtr doc = xsReadMemory(payload, (int)strlen(payload), "doc.xml", NULL, 0);
    xmlNodePtr signature = xmlSecTmplSignatureCreate(doc, xmlSecTransformExclC14NId,
                                                     xmlSecTransformHmacSha256Id, NULL);
    xmlSecDSigCtxPtr ctx = xmlSecDSigCtxCreate(NULL);
    int i;
    int ret;
    xsTestAddIDs(doc, ids);
    xmlSecAddChildNode(xsDocGetRootElement(doc), signature);
    for (i = 0; i < 2; ++i) {
        xmlNodePtr reference = xmlSecTmplSignatureAddReference(signature, xmlSecTransformSha256Id,
                                                               NULL, BAD_CAST "#data", NULL);
        xmlSecTmplReferenceAddTransform(reference, xmlSecTransformEnvelopedId);
        xmlSecTmplReferenceAddTransform(reference, xmlSecTransformExclC14NId);
    }
    printf("%s\n", label);
    printf("  defaults: references=%d transforms=%d\n", (int)ctx->maxReferences,
           (int)ctx->transformCtx.maxTransforms);
    ctx->maxReferences = references_limit;
    ctx->transformCtx.maxTransforms = transforms_limit;
    ctx->signKey = hmac_key();
    ret = xmlSecDSigCtxSign(ctx, signature_of(doc));
    printf("  sign: %d\n", ret < 0 ? -1 : ret);
    xmlSecDSigCtxDestroy(ctx);
    xsFreeDoc(doc);
}

/* Whether both libraries print `line` of a dump. The transform contexts are
 * not compared where they hold what running them leaves: libxmlsec1 marks
 * them finished and appends its Base64 and buffer transforms, the library's
 * core signs and verifies without running them. */
static int comparable(const char *line) {
    return strstr(line, "TRANSFORMS CTX (status=") == NULL &&
           strstr(line, "<TransformCtx status=") == NULL && strstr(line, "base64") == NULL &&
           strstr(line, "membuf-transform") == NULL;
}

/* Both debug dumps of `ctx`, its references' included, but for the lines
 * that are not comparable. */
static void debug_dumps(const char *label, xmlSecDSigCtxPtr ctx) {
    char line[1024];
    FILE *file = tmpfile();
    printf("%s\n", label);
    if (file == NULL) {
        printf("  no temporary file\n");
        return;
    }
    xmlSecDSigCtxDebugDump(ctx, file);
    xmlSecDSigCtxDebugXmlDump(ctx, file);
    rewind(file);
    while (fgets(line, sizeof(line), file) != NULL) {
        if (comparable(line)) {
            fputs(line, stdout);
        }
    }
    fclose(file);
}

/* The dumps of a transform without a URI and of a list of transforms. */
static void transform_dumps(void) {
    xmlSecTransformPtr transform = xmlSecTransformCreate(xmlSecTransformMemBufId);
    xmlSecDSigCtxPtr ctx = xmlSecDSigCtxCreate(NULL);
    printf("transform dumps\n");
    xmlSecTransformDebugDump(transform, stdout);
    xmlSecTransformDebugXmlDump(transform, stdout);
    xmlSecTransformDestroy(transform);
    xmlSecDSigCtxEnableReferenceTransform(ctx, xmlSecTransformExclC14NId);
    xmlSecDSigCtxEnableReferenceTransform(ctx, xmlSecTransformSha256Id);
    xmlSecTransformIdListDebugDump(ctx->enabledReferenceTransforms, stdout);
    xmlSecTransformIdListDebugXmlDump(ctx->enabledReferenceTransforms, stdout);
    xmlSecDSigCtxDestroy(ctx);
}

/* The debug dumps of a context that ran nothing, with a reference context of
 * it, of one that signed and of one that verified, both keeping their
 * buffers. */
static void dumps(void) {
    xmlDocPtr doc = signed_template(xmlSecTransformHmacSha256Id);
    xmlSecDSigCtxPtr ctx = xmlSecDSigCtxCreate(NULL);
    xmlSecDSigReferenceCtxPtr reference =
        xmlSecDSigReferenceCtxCreate(ctx, xmlSecDSigReferenceOriginSignedInfo);
    debug_dumps("dump of an unused context", ctx);
    xmlSecDSigReferenceCtxDebugDump(reference, stdout);
    xmlSecDSigReferenceCtxDebugXmlDump(reference, stdout);
    xmlSecDSigReferenceCtxDestroy(reference);
    xmlSecDSigCtxDestroy(ctx);

    ctx = xmlSecDSigCtxCreate(NULL);
    ctx->flags = XMLSEC_DSIG_FLAGS_STORE_SIGNATURE | XMLSEC_DSIG_FLAGS_STORE_SIGNEDINFO_REFERENCES;
    ctx->signKey = hmac_key();
    printf("  sign: %d\n", xmlSecDSigCtxSign(ctx, signature_of(doc)));
    debug_dumps("dump of a signing context", ctx);
    xmlSecDSigCtxDestroy(ctx);

    ctx = xmlSecDSigCtxCreate(NULL);
    ctx->flags = XMLSEC_DSIG_FLAGS_STORE_SIGNATURE | XMLSEC_DSIG_FLAGS_STORE_SIGNEDINFO_REFERENCES;
    ctx->signKey = hmac_key();
    printf("  verify: %d\n", xmlSecDSigCtxVerify(ctx, signature_of(doc)));
    debug_dumps("dump of a verifying context", ctx);
    xmlSecDSigCtxDestroy(ctx);
    xsFreeDoc(doc);
}
#endif /* XS_MASTER_BEHAVIOR */

int main(void) {
    xmlDocPtr doc;
    xmlSecDSigCtxPtr ctx;
    xmlSecKeysMngrPtr mngr;

    xmlSecErrorsSetCallback(record);
    if (xmlSecInit() < 0 || xmlSecCryptoDLLoadLibrary(xmlSecGetDefaultCrypto()) < 0) {
        printf("no default crypto library\n");
        return 1;
    }
    if (xmlSecCryptoAppInit(NULL) < 0 || xmlSecCryptoInit() < 0) {
        printf("crypto init failed\n");
        return 1;
    }

    sign_keeping("hmac sign keeping buffers", XMLSEC_DSIG_FLAGS_STORE_SIGNATURE |
                                                  XMLSEC_DSIG_FLAGS_STORE_SIGNEDINFO_REFERENCES);
    callbacks();
    detached();
    detached_added();
    detached_fragment();
    manifest();
    /* ML-KEM key transport is master's: the release reads none of these
     * keys. A runtime test keeps the functions compiled in both builds. */
    if (XS_MASTER_BEHAVIOR) {
    XS_MASTER_BEGIN();
    kem_signature_vector("enveloping-sha256-hmac-sha256-kt-ml-kem-512", "ml-kem-512-key.pem",
                         "TestKeyName-ml-kem-512");
    kem_signature_vector("enveloping-sha256-hmac-sha256-kt-ml-kem-768", "ml-kem-768-key.pem",
                         "TestKeyName-ml-kem-768");
    kem_signature_vector("enveloping-sha256-hmac-sha256-kt-ml-kem-1024", "ml-kem-1024-key.pem",
                         "TestKeyName-ml-kem-1024");
    kem_signature_round_trip("enveloping-sha256-hmac-sha256-kt-ml-kem-512", "ml-kem-512-pubkey.pem",
                             "ml-kem-512-key.pem", "TestKeyName-ml-kem-512");
    XS_MASTER_END();
    }
#if XS_MASTER_BEHAVIOR
    /* master accepts a DigestInfo without its NULL parameters only when the
     * signature context's flag, or the transform context's, asks for it. */
    XS_MASTER_BEGIN();
    absent_digest_params("absent digest params", "enveloping-sha256-rsa-sha256-absent-digest-params",
                         0, 0, NULL);
    absent_digest_params("absent digest params allowed",
                         "enveloping-sha256-rsa-sha256-absent-digest-params",
                         XMLSEC_DSIG_FLAGS_RSA_PKCS1_ALLOW_ABSENT_DIGEST_PARAMS, 0, NULL);
    absent_digest_params("absent digest params allowed by the transform context",
                         "enveloping-sha256-rsa-sha256-absent-digest-params", 0,
                         XMLSEC_TRANSFORMCTX_FLAGS_RSA_PKCS1_ALLOW_ABSENT_DIGEST_PARAMS, NULL);
    absent_digest_params("absent digest params allowed by a pre-execute callback",
                         "enveloping-sha256-rsa-sha256-absent-digest-params", 0, 0,
                         allow_absent_params);
    absent_digest_params("absent digest params with a wrong digest",
                         "enveloping-sha256-rsa-sha256-absent-digest-params-bad-digest",
                         XMLSEC_DSIG_FLAGS_RSA_PKCS1_ALLOW_ABSENT_DIGEST_PARAMS, 0, NULL);
    /* master bounds the references of a signature and the children of a
     * Transforms element. */
    limits("limits reached", 2, 2);
    limits("limits lifted", 0, 0);
    limits("references limit exceeded", 1, 2);
    limits("transforms limit exceeded", 2, 1);
    /* master prints the limits and names a context that ran nothing. */
    dumps();
    transform_dumps();
    XS_MASTER_END();
#endif /* XS_MASTER_BEHAVIOR */

    doc = sign("hmac sign", xmlSecTransformHmacSha256Id, hmac_key());
    verify("hmac verify", doc, hmac_key(), 0);
    verify("hmac verify keeping buffers", doc, hmac_key(),
           XMLSEC_DSIG_FLAGS_STORE_SIGNATURE | XMLSEC_DSIG_FLAGS_STORE_SIGNEDINFO_REFERENCES);
    tamper(doc, BAD_CAST "SignatureValue", xmlSecDSigNs, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
    verify("hmac tampered signature value", doc, hmac_key(), 0);
    xsFreeDoc(doc);

    doc = sign("rsa sign", xmlSecTransformRsaSha256Id, rsa_key());
    verify("rsa verify", doc, rsa_key(), 0);
    tamper(doc, BAD_CAST "Data", BAD_CAST "urn:envelope", "changed");
    verify("rsa tampered payload", doc, rsa_key(), 0);
    xsFreeDoc(doc);

    /* No key and a keys manager that has none. */
    doc = sign("hmac sign again", xmlSecTransformHmacSha256Id, hmac_key());
    mngr = xmlSecKeysMngrCreate();
    xmlSecCryptoAppDefaultKeysMngrInit(mngr);
    ctx = xmlSecDSigCtxCreate(mngr);
    printf("missing key\n");
    printf("  verify: %d", xmlSecDSigCtxVerify(ctx, signature_of(doc)));
    printf(" status=%s reason=%s\n", xmlSecDSigCtxGetStatusString(ctx->status),
           xmlSecDSigCtxGetFailureReasonString(ctx->failureReason));
    xmlSecDSigCtxDestroy(ctx);

    /* A node that is no Signature, and a context that already ran. */
    ctx = xmlSecDSigCtxCreate(NULL);
    ctx->signKey = hmac_key();
    printf("not a signature\n");
    printf("  verify: %d", xmlSecDSigCtxVerify(ctx, xsDocGetRootElement(doc)));
    printf(" status=%s\n", xmlSecDSigCtxGetStatusString(ctx->status));
    xmlSecDSigCtxDestroy(ctx);

    /* A context that signed holds the signature as its result and is
     * refused for a verification. */
    ctx = xmlSecDSigCtxCreate(NULL);
    ctx->signKey = hmac_key();
    printf("verify after sign\n");
    printf("  sign: %d", xmlSecDSigCtxSign(ctx, signature_of(doc)));
    printf(" result=%d\n", ctx->result != NULL);
    printf("  verify: %d\n", xmlSecDSigCtxVerify(ctx, signature_of(doc)));
    xmlSecDSigCtxDestroy(ctx);
    xmlSecKeysMngrDestroy(mngr);
    xsFreeDoc(doc);

    xmlSecCryptoShutdown();
    xmlSecCryptoAppShutdown();
    xmlSecShutdown();
    return 0;
}
