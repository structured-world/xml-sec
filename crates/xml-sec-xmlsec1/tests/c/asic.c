/* The signature file of an ASiC-E container (ETSI EN 319 162-1) as a
 * libxmlsec1 caller signs and verifies it: every file of the container is an
 * external Reference beside a same-document one, and the caller alone reads
 * the container. The table below is what its ZIP reader resolved each
 * Reference URI to; the input callbacks answer from it and from nothing
 * else, so a URI the container does not answer fails. Built against the
 * libxmlsec1 oracle and against this library, both must print the same. */

#include <stdio.h>
#include <string.h>

#include "tree.h"
#include <xmlsec/xmlsec.h>
#include <xmlsec/errors.h>
#include <xmlsec/app.h>
#include <xmlsec/dl.h>
#include <xmlsec/io.h>
#include <xmlsec/keys.h>
#include <xmlsec/templates.h>
#include <xmlsec/transforms.h>
#include <xmlsec/xmldsig.h>
#include <xmlsec/xmltree.h>
#ifndef XS_ORACLE
#include <xmlsec/xs_resources.h>
#endif

/* The chain of reports names the functions each library is built from; it
 * goes to standard error, which is not compared. */
static void record(const char *file, int line, const char *func, const char *object,
                   const char *subject, int reason, const char *msg) {
    (void)file;
    (void)line;
    fprintf(stderr, "asic: func=%s obj=%s subj=%s reason=%d msg=[%s]\n", func,
            object != NULL ? object : "(null)", subject != NULL ? subject : "(null)", reason,
            msg != NULL ? msg : "(null)");
}

/* A Reference URI and the bytes of the member it names: the member called
 * `%20` is written `%2520`, the one with a space `%20` (RFC 3986 2.4). */
struct member {
    const char *uri;
    const char *data;
};
static const struct member members[] = {
    {"contract.pdf", "%PDF contract"},
    {"annex/table.csv", "a;b\n"},
    {"test%20file.txt", "a space"},
    {"test%2520file.txt", "a literal escape"},
    {"%C3%B6%C3%A4.txt", "umlauts"},
};
#define MEMBERS (sizeof(members) / sizeof(members[0]))

/* The container serves this instead of its last member's bytes. */
static const char *replacement;

struct reading {
    const char *data;
    size_t position;
};
static struct reading current;

static const char *answer(const char *uri) {
    size_t i;
    for (i = 0; i < MEMBERS; ++i) {
        if (strcmp(members[i].uri, uri) == 0) {
            return i == MEMBERS - 1 && replacement != NULL ? replacement : members[i].data;
        }
    }
    return NULL;
}

static int match_member(const char *uri) {
    return answer(uri) != NULL;
}

static void *open_member(const char *uri) {
    printf("  open: %s\n", uri);
    current.data = answer(uri);
    current.position = 0;
    return &current;
}

#ifdef XS_ORACLE
/* Reads for the oracle what the library was given beforehand. */
static void *open_quietly(const char *uri) {
    current.data = answer(uri);
    current.position = 0;
    return &current;
}
#endif

static int read_member(void *context, char *buffer, int len) {
    struct reading *reading = (struct reading *)context;
    size_t left = strlen(reading->data) - reading->position;
    size_t count = left < (size_t)len ? left : (size_t)len;
    memcpy(buffer, reading->data + reading->position, count);
    reading->position += count;
    return (int)count;
}

static int close_member(void *context) {
    (void)context;
    return 0;
}

static xmlSecKeyPtr hmac_key(void) {
    static const char secret[] = "secret-of-thirty-two-octets-long";
    xmlSecKeyInfoCtxPtr ctx = xmlSecKeyInfoCtxCreate(NULL);
    xmlSecKeyPtr key = xmlSecKeyCreate();
    xmlSecKeyDataBinRead(xmlSecKeyDataHmacId, key, (const xmlSecByte *)secret,
                         sizeof(secret) - 1, ctx);
    xmlSecKeyInfoCtxDestroy(ctx);
    return key;
}

static xmlSecDSigCtxPtr context(xmlSecTransformUriType uris) {
    xmlSecDSigCtxPtr ctx = xmlSecDSigCtxCreate(NULL);
    ctx->signKey = hmac_key();
    ctx->enabledReferenceUris = uris;
    return ctx;
}

static xmlNodePtr signature_of(xmlDocPtr doc) {
    return xmlSecFindNode(xsDocGetRootElement(doc), xmlSecNodeSignature, xmlSecDSigNs);
}

/* A signature file whose template references `uris` and its own properties. */
static xmlDocPtr signature_file(const char *const *uris, size_t count) {
    static const char file[] =
        "<asic:XAdESSignatures xmlns:asic=\"http://uri.etsi.org/02918/v1.2.1#\">"
        "<Properties Id=\"properties\">signed</Properties></asic:XAdESSignatures>";
    static const xmlChar *ids[] = {BAD_CAST "Id", NULL};
    xmlDocPtr doc = xsReadMemory(file, (int)strlen(file), "signatures.xml", NULL, 0);
    xmlNodePtr signature =
        xmlSecTmplSignatureCreate(doc, xmlSecTransformExclC14NId, xmlSecTransformHmacSha256Id, NULL);
    size_t i;
    xsTestAddIDs(doc, ids);
    for (i = 0; i < count; ++i) {
        xmlSecTmplSignatureAddReference(signature, xmlSecTransformSha256Id, NULL,
                                        BAD_CAST uris[i], NULL);
    }
    xmlSecTmplSignatureAddReference(signature, xmlSecTransformSha256Id, NULL,
                                    BAD_CAST "#properties", NULL);
    xmlSecAddChildNode(xsDocGetRootElement(doc), signature);
    return doc;
}

static void dump(xmlDocPtr doc) {
    xmlChar *text = NULL;
    int size = 0;
    xsDocDumpMemory(doc, &text, &size);
    printf("  signed: %.*s", size, (const char *)text);
    xsFree(text);
}

/* Verifies the signature of `doc`, printing each Reference through the first
 * failed one: libxmlsec1 stops there, this library processes them all. */
static void verify(const char *label, xmlDocPtr doc, xmlSecTransformUriType uris) {
    xmlSecDSigCtxPtr ctx = context(uris);
    int ret;
    xmlSecSize i;
    printf("%s\n", label);
    ret = xmlSecDSigCtxVerify(ctx, signature_of(doc));
    printf("  verify: %d status=%s\n", ret < 0 ? -1 : 0, xmlSecDSigCtxGetStatusString(ctx->status));
    for (i = 0; ret == 0 && i < xmlSecPtrListGetSize(&(ctx->signedInfoReferences)); ++i) {
        xmlSecDSigReferenceCtxPtr reference =
            (xmlSecDSigReferenceCtxPtr)xmlSecPtrListGetItem(&(ctx->signedInfoReferences), i);
        printf("  reference: uri=%s status=%s\n", (const char *)reference->uri,
               xmlSecDSigCtxGetStatusString(reference->status));
        if (reference->status != xmlSecDSigStatusSucceeded) {
            break;
        }
    }
    xmlSecDSigCtxDestroy(ctx);
}

/* Every file of the container, each URI handed to the callbacks as written. */
static void container(void) {
    static const char *uris[MEMBERS];
    xmlSecDSigCtxPtr ctx = context(xmlSecTransformUriTypeAny);
    xmlDocPtr doc;
    size_t i;
    for (i = 0; i < MEMBERS; ++i) {
        uris[i] = members[i].uri;
    }
    doc = signature_file(uris, MEMBERS);
    printf("container\n");
    printf("  sign: %d\n", xmlSecDSigCtxSign(ctx, signature_of(doc)));
    dump(doc);
    xmlSecDSigCtxDestroy(ctx);

    verify("every member", doc, xmlSecTransformUriTypeAny);
    replacement = "replaced";
    verify("a changed member", doc, xmlSecTransformUriTypeAny);
    replacement = NULL;
    /* The container could answer; the caller did not allow it to. */
    verify("same-document only", doc,
           xmlSecTransformUriTypeEmpty | xmlSecTransformUriTypeSameDocument);
#if XS_MASTER_BEHAVIOR
    /* A relative name is a local file to master, a remote one to 1.3.13. */
    XS_MASTER_BEGIN();
    verify("local files", doc,
           xmlSecTransformUriTypeSameDocument | xmlSecTransformUriTypeLocal);
    XS_MASTER_END();
#endif
    xsFreeDoc(doc);
}

/* URIs the container has no member for: no other callback is registered, so
 * neither the host's files nor the network stand in for it. */
static void unanswered(void) {
    static const char *const uris[] = {
        "missing.txt",         "contract.pdf?version=2", "../contract.pdf",
        "file:///etc/passwd", "https://example.org/contract.pdf",
    };
    size_t i;
    for (i = 0; i < sizeof(uris) / sizeof(uris[0]); ++i) {
        xmlDocPtr doc = signature_file(&uris[i], 1);
        xmlSecDSigCtxPtr ctx = context(xmlSecTransformUriTypeAny);
        printf("unanswered %s\n", uris[i]);
        printf("  sign: %d\n", xmlSecDSigCtxSign(ctx, signature_of(doc)) < 0 ? -1 : 0);
        xmlSecDSigCtxDestroy(ctx);
        xsFreeDoc(doc);
    }
}

#ifndef XS_ORACLE
/* Adds the member each listed key names to the context `userData`. */
static int add_member(void *userData, xsExternalResourceKind kind, xmlNodePtr element,
                      int throughRetrieved, const xmlChar *uri, const xmlChar *key) {
    const char *data = answer((const char *)key);
    (void)kind;
    (void)element;
    (void)throughRetrieved;
    (void)uri;
    printf("  listed: %s\n", (const char *)key);
    return data == NULL ? -1
                        : xsDSigCtxAddResource((xmlSecDSigCtxPtr)userData, key,
                                               (const xmlSecByte *)data, (xmlSecSize)strlen(data));
}
#endif

/* The same files listed and supplied before signing and verifying. The
 * oracle has no such functions: it reads the callbacks, and the program
 * prints for it the listing this library is expected to make. */
static void supplied(void) {
    static const char *const uris[] = {"test%2520file.txt", "contract.pdf", "test%2520file.txt"};
    xmlDocPtr doc = signature_file(uris, 3);
    xmlSecDSigCtxPtr signing = context(xmlSecTransformUriTypeAny);
    xmlSecDSigCtxPtr verifying = context(xmlSecTransformUriTypeAny);
    int signed_ok;
    int verified;
    printf("supplied\n");
#ifdef XS_ORACLE
    printf("  listed: test%%2520file.txt\n  listed: contract.pdf\n");
    printf("  list: 0\n");
    xmlSecIOCleanupCallbacks();
    xmlSecIORegisterCallbacks(match_member, open_quietly, read_member, close_member);
#else
    printf("  list: %d\n", xsDSigCtxListResources(signing, signature_of(doc), add_member, signing));
    xsDSigCtxAddResource(verifying, BAD_CAST "contract.pdf",
                         (const xmlSecByte *)members[0].data,
                         (xmlSecSize)strlen(members[0].data));
    xsDSigCtxAddResource(verifying, BAD_CAST "test%2520file.txt",
                         (const xmlSecByte *)members[3].data,
                         (xmlSecSize)strlen(members[3].data));
#endif
    signed_ok = xmlSecDSigCtxSign(signing, signature_of(doc));
    printf("  sign: %d\n", signed_ok);
    dump(doc);
    verified = xmlSecDSigCtxVerify(verifying, signature_of(doc));
    printf("  verify: %d status=%s\n", verified, xmlSecDSigCtxGetStatusString(verifying->status));
    xmlSecDSigCtxDestroy(signing);
    xmlSecDSigCtxDestroy(verifying);

    /* Bytes a caller supplies do not permit the URI they answer. */
    verifying = context(xmlSecTransformUriTypeEmpty | xmlSecTransformUriTypeSameDocument);
#ifndef XS_ORACLE
    xsDSigCtxAddResource(verifying, BAD_CAST "contract.pdf",
                         (const xmlSecByte *)members[0].data,
                         (xmlSecSize)strlen(members[0].data));
    xsDSigCtxAddResource(verifying, BAD_CAST "test%2520file.txt",
                         (const xmlSecByte *)members[3].data,
                         (xmlSecSize)strlen(members[3].data));
#endif
    verified = xmlSecDSigCtxVerify(verifying, signature_of(doc));
    printf("  supplied but denied: %d status=%s\n", verified < 0 ? -1 : 0,
           xmlSecDSigCtxGetStatusString(verifying->status));
    xmlSecDSigCtxDestroy(verifying);
    xsFreeDoc(doc);
}

int main(void) {
    if (xmlSecInit() < 0 || xmlSecCryptoDLLoadLibrary(NULL) < 0 || xmlSecCryptoAppInit(NULL) < 0 ||
        xmlSecCryptoInit() < 0) {
        return 1;
    }
    xmlSecErrorsSetCallback(record);
    /* The default callbacks read the host's files. */
    xmlSecIOCleanupCallbacks();
    printf("register: %d\n",
           xmlSecIORegisterCallbacks(match_member, open_member, read_member, close_member));
    container();
    unanswered();
    supplied();
    xmlSecCryptoShutdown();
    xmlSecCryptoAppShutdown();
    xmlSecShutdown();
    return 0;
}
