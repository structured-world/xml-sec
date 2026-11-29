/* Transform klasses the caller registers, inside a signature: one built on
 * libxmlsec1's default push and pop methods with its own execute step, one
 * with its own push method, and one whose step fails. A template naming
 * them is signed with an HMAC key, verified, and verified again after the
 * payload changed. Built against the libxmlsec1 oracle and against this
 * crate, both must print the same. */

#include <stdio.h>
#include <string.h>

#include "tree.h"
#include <xmlsec/xmlsec.h>
#include <xmlsec/errors.h>
#include <xmlsec/app.h>
#include <xmlsec/dl.h>
#include <xmlsec/keys.h>
#include <xmlsec/templates.h>
#include <xmlsec/transforms.h>
#include <xmlsec/xmldsig.h>
#include <xmlsec/xmltree.h>

/* Only the reason of a report is compared: the chain of reports above it
 * names the functions each library is built from. */
static void record(const char *file, int line, const char *func, const char *object,
                   const char *subject, int reason, const char *msg) {
    (void)file;
    (void)line;
    fprintf(stderr, "custom: func=%s obj=%s subj=%s reason=%d msg=[%s]\n", func,
            object != NULL ? object : "(null)", subject != NULL ? subject : "(null)", reason,
            msg != NULL ? msg : "(null)");
    if (reason != XMLSEC_ERRORS_R_XMLSEC_FAILED) {
        printf("  report: reason=%d\n", reason);
    }
}

/* Keeps reports on standard error only: libxmlsec1 reports a failing step
 * also through libxml2's canonicalization output buffer, which this library
 * does not use, so only the outcome is compared. */
static void quiet(const char *file, int line, const char *func, const char *object,
                  const char *subject, int reason, const char *msg) {
    (void)file;
    (void)line;
    fprintf(stderr, "custom: func=%s obj=%s subj=%s reason=%d msg=[%s]\n", func,
            object != NULL ? object : "(null)", subject != NULL ? subject : "(null)", reason,
            msg != NULL ? msg : "(null)");
}

static const char secret[] = "secret-of-thirty-two-octets-long";

static const char payload[] = "<Envelope xmlns=\"urn:envelope\"><Data Id=\"data\">payload</Data>"
                              "<Note Id=\"note\">second</Note></Envelope>";

/* Reverses all of its input once the input ends, as a klass on the default
 * push and pop methods does its work in execute. */
static int reverse_execute(xmlSecTransformPtr transform, int last, xmlSecTransformCtxPtr ctx) {
    xmlSecBufferPtr in = &(transform->inBuf);
    xmlSecBufferPtr out = &(transform->outBuf);
    xmlSecSize size;
    xmlSecSize i;
    (void)ctx;
    if (transform->status == xmlSecTransformStatusNone) {
        transform->status = xmlSecTransformStatusWorking;
    }
    if (transform->status != xmlSecTransformStatusWorking || last == 0) {
        return 0;
    }
    size = xmlSecBufferGetSize(in);
    if (xmlSecBufferSetSize(out, size) < 0) {
        return -1;
    }
    for (i = 0; i < size; ++i) {
        xmlSecBufferGetData(out)[i] = xmlSecBufferGetData(in)[size - 1 - i];
    }
    xmlSecBufferRemoveHead(in, size);
    transform->status = xmlSecTransformStatusFinished;
    return 0;
}

static xmlSecTransformKlass reverse_klass = {
    sizeof(xmlSecTransformKlass),
    sizeof(xmlSecTransform),
    BAD_CAST "reverse",
    BAD_CAST "urn:test:reverse",
    xmlSecTransformUsageDSigTransform,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    xmlSecTransformDefaultGetDataType,
    xmlSecTransformDefaultPushBin,
    xmlSecTransformDefaultPopBin,
    NULL,
    NULL,
    reverse_execute,
    NULL,
    NULL,
};

/* Upper-cases each chunk as it arrives and pushes it on at once. */
static int upper_push(xmlSecTransformPtr transform, const xmlSecByte *data, xmlSecSize size,
                      int final, xmlSecTransformCtxPtr ctx) {
    xmlSecByte chunk[256];
    while (size > sizeof(chunk)) {
        if (upper_push(transform, data, sizeof(chunk), 0, ctx) < 0) {
            return -1;
        }
        data += sizeof(chunk);
        size -= sizeof(chunk);
    }
    for (xmlSecSize i = 0; i < size; ++i) {
        chunk[i] = (data[i] >= 'a' && data[i] <= 'z') ? (xmlSecByte)(data[i] - 'a' + 'A') : data[i];
    }
    if (transform->next == NULL) {
        return 0;
    }
    return xmlSecTransformPushBin(transform->next, chunk, size, final, ctx);
}

static xmlSecTransformKlass upper_klass = {
    sizeof(xmlSecTransformKlass),
    sizeof(xmlSecTransform),
    BAD_CAST "upper",
    BAD_CAST "urn:test:upper",
    xmlSecTransformUsageDSigTransform,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    xmlSecTransformDefaultGetDataType,
    upper_push,
    xmlSecTransformDefaultPopBin,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
};

/* Fails its step without a report of its own. */
static int fail_execute(xmlSecTransformPtr transform, int last, xmlSecTransformCtxPtr ctx) {
    (void)transform;
    (void)last;
    (void)ctx;
    return -1;
}

static xmlSecTransformKlass fail_klass = {
    sizeof(xmlSecTransformKlass),
    sizeof(xmlSecTransform),
    BAD_CAST "fail",
    BAD_CAST "urn:test:fail",
    xmlSecTransformUsageDSigTransform,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    xmlSecTransformDefaultGetDataType,
    xmlSecTransformDefaultPushBin,
    xmlSecTransformDefaultPopBin,
    NULL,
    NULL,
    fail_execute,
    NULL,
    NULL,
};

static xmlSecKeyPtr hmac_key(void) {
    xmlSecKeyInfoCtxPtr ctx = xmlSecKeyInfoCtxCreate(NULL);
    xmlSecKeyPtr key = xmlSecKeyCreate();
    xmlSecKeyDataBinRead(xmlSecKeyDataHmacId, key, (const xmlSecByte *)secret,
                         sizeof(secret) - 1, ctx);
    xmlSecKeyInfoCtxDestroy(ctx);
    return key;
}

static void dump(const char *label, xmlDocPtr doc) {
    xmlChar *text = NULL;
    int size = 0;
    xsDocDumpMemory(doc, &text, &size);
    printf("%s: %.*s", label, size, (const char *)text);
    xsFree(text);
}

static xmlNodePtr signature_of(xmlDocPtr doc) {
    return xmlSecFindNode(xsDocGetRootElement(doc), xmlSecNodeSignature, xmlSecDSigNs);
}

/* The payload with an enveloped template: #data through the enveloped
 * transform and `first`, #note through `second`; the node sets reach the
 * octet steps as their inclusive Canonical XML 1.0. */
static xmlDocPtr template_with(xmlSecTransformId first, xmlSecTransformId second) {
    static const xmlChar *ids[] = {BAD_CAST "Id", NULL};
    xmlDocPtr doc = xsReadMemory(payload, (int)strlen(payload), "doc.xml", NULL, 0);
    xmlNodePtr signature = xmlSecTmplSignatureCreate(doc, xmlSecTransformExclC14NId,
                                                     xmlSecTransformHmacSha256Id, NULL);
    xmlNodePtr reference;
    xmlSecAddIDs(doc, NULL, ids);
    reference = xmlSecTmplSignatureAddReference(signature, xmlSecTransformSha256Id, NULL,
                                                BAD_CAST "#data", NULL);
    xmlSecTmplReferenceAddTransform(reference, xmlSecTransformEnvelopedId);
    xmlSecTmplReferenceAddTransform(reference, first);
    reference = xmlSecTmplSignatureAddReference(signature, xmlSecTransformSha256Id, NULL,
                                                BAD_CAST "#note", NULL);
    xmlSecTmplReferenceAddTransform(reference, second);
    xmlSecAddChildNode(xsDocGetRootElement(doc), signature);
    return doc;
}

static int sign(xmlDocPtr doc) {
    xmlSecDSigCtxPtr ctx = xmlSecDSigCtxCreate(NULL);
    int ret;
    ctx->signKey = hmac_key();
    ret = xmlSecDSigCtxSign(ctx, signature_of(doc));
    xmlSecDSigCtxDestroy(ctx);
    return ret < 0 ? -1 : ret;
}

static void verify(const char *label, xmlDocPtr doc) {
    xmlSecDSigCtxPtr ctx = xmlSecDSigCtxCreate(NULL);
    int ret;
    ctx->signKey = hmac_key();
    ret = xmlSecDSigCtxVerify(ctx, signature_of(doc));
    printf("  %s: %d status=%s\n", label, ret < 0 ? -1 : ret,
           xmlSecDSigCtxGetStatusString(ctx->status));
    xmlSecDSigCtxDestroy(ctx);
}

int main(void) {
    xmlDocPtr doc;

    xmlSecErrorsSetCallback(record);
    if (xmlSecInit() < 0 || xmlSecCryptoDLLoadLibrary(xmlSecGetDefaultCrypto()) < 0) {
        printf("no default crypto library\n");
        return 1;
    }
    if (xmlSecCryptoAppInit(NULL) < 0 || xmlSecCryptoInit() < 0) {
        printf("crypto init failed\n");
        return 1;
    }
    printf("register: %d %d %d\n", xmlSecTransformIdsRegister(&reverse_klass),
           xmlSecTransformIdsRegister(&upper_klass), xmlSecTransformIdsRegister(&fail_klass));

    printf("custom klasses\n");
    doc = template_with(&reverse_klass, &upper_klass);
    printf("  sign: %d\n", sign(doc));
    dump("  signed", doc);
    verify("verify", doc);
    xsNodeSetContent(xmlSecFindNode(xsDocGetRootElement(doc), BAD_CAST "Note",
                                    BAD_CAST "urn:envelope"),
                     BAD_CAST "changed");
    verify("changed payload", doc);
    xsFreeDoc(doc);

    printf("failing klass\n");
    xmlSecErrorsSetCallback(quiet);
    doc = template_with(&reverse_klass, &fail_klass);
    printf("  sign: %d\n", sign(doc));
    xsFreeDoc(doc);
    xmlSecErrorsSetCallback(record);

    xmlSecCryptoShutdown();
    xmlSecCryptoAppShutdown();
    xmlSecShutdown();
    return 0;
}
