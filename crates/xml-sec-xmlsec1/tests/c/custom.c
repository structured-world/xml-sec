/* Transform klasses the caller registers, inside a signature: one built on
 * libxmlsec1's default push and pop methods with its own execute step, one
 * with its own push method, and one whose step fails. A template naming
 * them is signed with an HMAC key, verified, and verified again after the
 * payload changed; an EncryptedData whose CipherReference chain runs one is
 * decrypted. Built against the libxmlsec1 oracle and against this crate,
 * both must print the same. */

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
#include <xmlsec/base64.h>
#include <xmlsec/xmldsig.h>
#include <xmlsec/xmlenc.h>
#include <xmlsec/xmltree.h>
#ifndef XS_ORACLE
#include <xmlsec/xs_resources.h>
#endif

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

/* Gives the subtree of the document's Note element without comments, an
 * independent node set, whatever node set it is pushed. */
static int note_execute(xmlSecTransformPtr transform, int last, xmlSecTransformCtxPtr ctx) {
    xmlDocPtr doc;
    xmlNodePtr note;
    (void)last;
    (void)ctx;
    if (transform->inNodes == NULL) {
        return -1;
    }
    doc = transform->inNodes->doc;
    note = xmlSecFindNode(xsDocGetRootElement(doc), BAD_CAST "Note", BAD_CAST "urn:envelope");
    transform->outNodes = xmlSecNodeSetGetChildren(doc, note, 0, 0);
    return transform->outNodes != NULL ? 0 : -1;
}

static xmlSecTransformKlass note_klass = {
    sizeof(xmlSecTransformKlass),
    sizeof(xmlSecTransform),
    BAD_CAST "note",
    BAD_CAST "urn:test:note",
    xmlSecTransformUsageDSigTransform,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    xmlSecTransformDefaultGetDataType,
    NULL,
    NULL,
    xmlSecTransformDefaultPushXml,
    xmlSecTransformDefaultPopXml,
    note_execute,
    NULL,
    NULL,
};

/* Takes octets and gives the subtree of the document's Note element without
 * comments once its input ends; the document is the one its Transform
 * element was read from. */
typedef struct {
    xmlSecTransform transform;
    xmlDocPtr doc;
} binnote_object;

static int binnote_read(xmlSecTransformPtr transform, xmlNodePtr node, xmlSecTransformCtxPtr ctx) {
    (void)ctx;
    ((binnote_object *)transform)->doc = xsNodeGetDoc(node);
    return 0;
}

static int binnote_push_bin(xmlSecTransformPtr transform, const xmlSecByte *data, xmlSecSize size,
                            int final, xmlSecTransformCtxPtr ctx) {
    xmlDocPtr doc = ((binnote_object *)transform)->doc;
    xmlSecNodeSetPtr set;
    int ret;
    (void)data;
    (void)size;
    if (final == 0) {
        return 0;
    }
    if (doc == NULL || transform->next == NULL) {
        return -1;
    }
    set = xmlSecNodeSetGetChildren(
        doc, xmlSecFindNode(xsDocGetRootElement(doc), BAD_CAST "Note", BAD_CAST "urn:envelope"), 0,
        0);
    ret = xmlSecTransformPushXml(transform->next, set, ctx);
    xmlSecNodeSetDestroy(set);
    return ret;
}

static xmlSecTransformKlass binnote_klass = {
    sizeof(xmlSecTransformKlass),
    sizeof(binnote_object),
    BAD_CAST "binnote",
    BAD_CAST "urn:test:binnote",
    xmlSecTransformUsageDSigTransform,
    NULL,
    NULL,
    binnote_read,
    NULL,
    NULL,
    NULL,
    NULL,
    xmlSecTransformDefaultGetDataType,
    binnote_push_bin,
    NULL,
    NULL,
    xmlSecTransformDefaultPopXml,
    NULL,
    NULL,
    NULL,
};

/* Gives the node set it is pushed, as it is: its output is its input. */
static int pass_runs = 0;

static int pass_execute(xmlSecTransformPtr transform, int last, xmlSecTransformCtxPtr ctx) {
    (void)last;
    (void)ctx;
    ++pass_runs;
    transform->outNodes = transform->inNodes;
    return transform->inNodes != NULL ? 0 : -1;
}

static xmlSecTransformKlass pass_klass = {
    sizeof(xmlSecTransformKlass),
    sizeof(xmlSecTransform),
    BAD_CAST "pass",
    BAD_CAST "urn:test:pass",
    xmlSecTransformUsageDSigTransform,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    xmlSecTransformDefaultGetDataType,
    NULL,
    NULL,
    xmlSecTransformDefaultPushXml,
    xmlSecTransformDefaultPopXml,
    pass_execute,
    NULL,
    NULL,
};

/* Pushes the subtree of the Note element on with its own push method and
 * releases that set once the push returns, keeping no output nodes. */
static int forward_push_xml(xmlSecTransformPtr transform, xmlSecNodeSetPtr nodes,
                            xmlSecTransformCtxPtr ctx) {
    xmlDocPtr doc;
    xmlSecNodeSetPtr set;
    int ret;
    if (nodes == NULL || transform->next == NULL) {
        return -1;
    }
    doc = nodes->doc;
    set = xmlSecNodeSetGetChildren(
        doc, xmlSecFindNode(xsDocGetRootElement(doc), BAD_CAST "Note", BAD_CAST "urn:envelope"), 0,
        0);
    ret = xmlSecTransformPushXml(transform->next, set, ctx);
    xmlSecNodeSetDestroy(set);
    return ret;
}

static xmlSecTransformKlass forward_klass = {
    sizeof(xmlSecTransformKlass),
    sizeof(xmlSecTransform),
    BAD_CAST "forward",
    BAD_CAST "urn:test:forward",
    xmlSecTransformUsageDSigTransform,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    xmlSecTransformDefaultGetDataType,
    NULL,
    NULL,
    forward_push_xml,
    xmlSecTransformDefaultPopXml,
    NULL,
    NULL,
    NULL,
};

/* Takes octets and node sets and tells which it was pushed. */
static int dual_push_bin(xmlSecTransformPtr transform, const xmlSecByte *data, xmlSecSize size,
                         int final, xmlSecTransformCtxPtr ctx) {
    (void)data;
    (void)size;
    if (final == 0) {
        return 0;
    }
    return xmlSecTransformPushBin(transform->next, (const xmlSecByte *)"octets", 6, 1, ctx);
}

static int dual_push_xml(xmlSecTransformPtr transform, xmlSecNodeSetPtr nodes,
                         xmlSecTransformCtxPtr ctx) {
    (void)nodes;
    return xmlSecTransformPushBin(transform->next, (const xmlSecByte *)"nodes", 5, 1, ctx);
}

static xmlSecTransformKlass dual_klass = {
    sizeof(xmlSecTransformKlass),
    sizeof(xmlSecTransform),
    BAD_CAST "dual",
    BAD_CAST "urn:test:dual",
    xmlSecTransformUsageDSigTransform,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    xmlSecTransformDefaultGetDataType,
    dual_push_bin,
    xmlSecTransformDefaultPopBin,
    dual_push_xml,
    NULL,
    NULL,
    NULL,
    NULL,
};

/* Takes and gives octets and node sets, and passes on what it is pushed as
 * it was pushed: before a step taking node sets only, libxmlsec1 connects it
 * to that step directly, and a node set pushed to it travels on. */
static int relay_push_bin(xmlSecTransformPtr transform, const xmlSecByte *data, xmlSecSize size,
                          int final, xmlSecTransformCtxPtr ctx) {
    return xmlSecTransformPushBin(transform->next, data, size, final, ctx);
}

static int relay_push_xml(xmlSecTransformPtr transform, xmlSecNodeSetPtr nodes,
                          xmlSecTransformCtxPtr ctx) {
    return xmlSecTransformPushXml(transform->next, nodes, ctx);
}

static xmlSecTransformKlass relay_klass = {
    sizeof(xmlSecTransformKlass),
    sizeof(xmlSecTransform),
    BAD_CAST "relay",
    BAD_CAST "urn:test:relay",
    xmlSecTransformUsageDSigTransform,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    xmlSecTransformDefaultGetDataType,
    relay_push_bin,
    xmlSecTransformDefaultPopBin,
    relay_push_xml,
    xmlSecTransformDefaultPopXml,
    NULL,
    NULL,
    NULL,
};

/* Runs on the default node-set methods and gives no output nodes: the
 * default push refuses to pass nothing on rather than push an empty set. */
static int drop_execute(xmlSecTransformPtr transform, int last, xmlSecTransformCtxPtr ctx) {
    (void)transform;
    (void)last;
    (void)ctx;
    return 0;
}

static xmlSecTransformKlass drop_klass = {
    sizeof(xmlSecTransformKlass),
    sizeof(xmlSecTransform),
    BAD_CAST "drop",
    BAD_CAST "urn:test:drop",
    xmlSecTransformUsageDSigTransform,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    NULL,
    xmlSecTransformDefaultGetDataType,
    NULL,
    NULL,
    xmlSecTransformDefaultPushXml,
    xmlSecTransformDefaultPopXml,
    drop_execute,
    NULL,
    NULL,
};

/* Appends the salt its object holds in its tail, which a pre-execute
 * callback sets on the object the reference context read. */
typedef struct {
    xmlSecTransform transform;
    xmlSecByte salt;
} salted_object;

static int salted_execute(xmlSecTransformPtr transform, int last, xmlSecTransformCtxPtr ctx) {
    xmlSecBufferPtr in = &(transform->inBuf);
    xmlSecBufferPtr out = &(transform->outBuf);
    xmlSecByte salt = ((salted_object *)transform)->salt;
    (void)ctx;
    if (transform->status == xmlSecTransformStatusNone) {
        transform->status = xmlSecTransformStatusWorking;
    }
    if (transform->status != xmlSecTransformStatusWorking || last == 0) {
        return 0;
    }
    if (xmlSecBufferAppend(out, xmlSecBufferGetData(in), xmlSecBufferGetSize(in)) < 0 ||
        xmlSecBufferAppend(out, &salt, 1) < 0) {
        return -1;
    }
    xmlSecBufferRemoveHead(in, xmlSecBufferGetSize(in));
    transform->status = xmlSecTransformStatusFinished;
    return 0;
}

static xmlSecTransformKlass salted_klass = {
    sizeof(xmlSecTransformKlass),
    sizeof(salted_object),
    BAD_CAST "salted",
    BAD_CAST "urn:test:salted",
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
    salted_execute,
    NULL,
    NULL,
};

static int salt_references(xmlSecTransformCtxPtr ctx) {
    xmlSecTransformPtr transform;
    for (transform = ctx->first; transform != NULL; transform = transform->next) {
        if (transform->id == &salted_klass) {
            ((salted_object *)transform)->salt = (xmlSecByte)'Z';
        }
    }
    return 0;
}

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
    xsTestAddIDs(doc, ids);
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

/* The template of `template_with(&reverse_klass, &note_klass)` as
 * libxmlsec1 signs it with the HMAC key. */
static const char note_signed[] =
    "<Envelope xmlns=\"urn:envelope\"><Data Id=\"data\">payload</Data><Note "
    "Id=\"note\">second</Note><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\n"
    "<SignedInfo>\n"
    "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>\n"
    "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>\n"
    "<Reference URI=\"#data\">\n"
    "<Transforms>\n"
    "<Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/>\n"
    "<Transform Algorithm=\"urn:test:reverse\"/>\n"
    "</Transforms>\n"
    "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\n"
    "<DigestValue>zWqstY+8XxChcO1mj9AKwY4PhXThMk2UZzq1Yq4ZGj8=</DigestValue>\n"
    "</Reference>\n"
    "<Reference URI=\"#note\">\n"
    "<Transforms>\n"
    "<Transform Algorithm=\"urn:test:note\"/>\n"
    "</Transforms>\n"
    "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\n"
    "<DigestValue>jmX/dzkiBW0G+qSooF1O5Woivho+PzwPs7ny+oTpyl4=</DigestValue>\n"
    "</Reference>\n"
    "</SignedInfo>\n"
    "<SignatureValue>DJHymWS2Br6F5dBZVPBRhVWeYqTsSdi/hj+Qf9PAqYI=</SignatureValue>\n"
    "</Signature>\n"
    "</Envelope>";

/* #note through the binnote klass, which takes the octets of the node set and
 * gives the Note subtree, as libxmlsec1 signs it with the HMAC key. */
static const char binnote_signed[] =
    "<Envelope xmlns=\"urn:envelope\"><Data Id=\"data\">payload</Data><Note "
    "Id=\"note\">second</Note><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\n"
    "<SignedInfo>\n"
    "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>\n"
    "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>\n"
    "<Reference URI=\"#note\">\n"
    "<Transforms>\n"
    "<Transform Algorithm=\"urn:test:binnote\"/>\n"
    "</Transforms>\n"
    "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\n"
    "<DigestValue>jmX/dzkiBW0G+qSooF1O5Woivho+PzwPs7ny+oTpyl4=</DigestValue>\n"
    "</Reference>\n"
    "</SignedInfo>\n"
    "<SignatureValue>4M3k+s1JvUMtldrXXw7DQeBDD0QFy6pWxhsX69IjrA0=</SignatureValue>\n"
    "</Signature>\n"
    "</Envelope>";

/* The template of `template_with(&reverse_klass, &pass_klass)` as
 * libxmlsec1 signs it with the HMAC key. */
static const char pass_signed[] =
    "<Envelope xmlns=\"urn:envelope\"><Data Id=\"data\">payload</Data><Note "
    "Id=\"note\">second</Note><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\n"
    "<SignedInfo>\n"
    "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>\n"
    "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>\n"
    "<Reference URI=\"#data\">\n"
    "<Transforms>\n"
    "<Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/>\n"
    "<Transform Algorithm=\"urn:test:reverse\"/>\n"
    "</Transforms>\n"
    "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\n"
    "<DigestValue>zWqstY+8XxChcO1mj9AKwY4PhXThMk2UZzq1Yq4ZGj8=</DigestValue>\n"
    "</Reference>\n"
    "<Reference URI=\"#note\">\n"
    "<Transforms>\n"
    "<Transform Algorithm=\"urn:test:pass\"/>\n"
    "</Transforms>\n"
    "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\n"
    "<DigestValue>jmX/dzkiBW0G+qSooF1O5Woivho+PzwPs7ny+oTpyl4=</DigestValue>\n"
    "</Reference>\n"
    "</SignedInfo>\n"
    "<SignatureValue>UCbY8olkZoKUUPQh/Do5rw/kU6Cf3JTxdhr1GfFCqeg=</SignatureValue>\n"
    "</Signature>\n"
    "</Envelope>";

/* The template of `template_with(&dual_klass, &forward_klass)` as
 * libxmlsec1 signs it with the HMAC key. */
static const char pushed_signed[] =
    "<Envelope xmlns=\"urn:envelope\"><Data Id=\"data\">payload</Data><Note "
    "Id=\"note\">second</Note><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\n"
    "<SignedInfo>\n"
    "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>\n"
    "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>\n"
    "<Reference URI=\"#data\">\n"
    "<Transforms>\n"
    "<Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"/>\n"
    "<Transform Algorithm=\"urn:test:dual\"/>\n"
    "</Transforms>\n"
    "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\n"
    "<DigestValue>RZeOyymWv3jwfu1b4bRSod0vKpPto67bZvOe42zLKnk=</DigestValue>\n"
    "</Reference>\n"
    "<Reference URI=\"#note\">\n"
    "<Transforms>\n"
    "<Transform Algorithm=\"urn:test:forward\"/>\n"
    "</Transforms>\n"
    "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\n"
    "<DigestValue>jmX/dzkiBW0G+qSooF1O5Woivho+PzwPs7ny+oTpyl4=</DigestValue>\n"
    "</Reference>\n"
    "</SignedInfo>\n"
    "<SignatureValue>CK1AJjseny+6n/zpdFurO0gJnLVROEyVRUftz+zlLew=</SignatureValue>\n"
    "</Signature>\n"
    "</Envelope>";

/* #note through the relay klass and then the inclusive Canonical XML 1.0,
 * which takes node sets only, as libxmlsec1 signs it with the HMAC key. */
static const char relayed_signed[] =
    "<Envelope xmlns=\"urn:envelope\"><Data Id=\"data\">payload</Data><Note "
    "Id=\"note\">second</Note><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\n"
    "<SignedInfo>\n"
    "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>\n"
    "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>\n"
    "<Reference URI=\"#note\">\n"
    "<Transforms>\n"
    "<Transform Algorithm=\"urn:test:relay\"/>\n"
    "<Transform Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/>\n"
    "</Transforms>\n"
    "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\n"
    "<DigestValue>jmX/dzkiBW0G+qSooF1O5Woivho+PzwPs7ny+oTpyl4=</DigestValue>\n"
    "</Reference>\n"
    "</SignedInfo>\n"
    "<SignatureValue>AbZQ9xwHQrQuoe6qLXAl9PiQA7OAETX2xewzZuZNi4M=</SignatureValue>\n"
    "</Signature>\n"
    "</Envelope>";

/* #note through the relay klass and then the dual klass, which takes both
 * kinds and tells which it was pushed, as libxmlsec1 signs it with the HMAC
 * key: the dual klass is pushed the node set and digests "nodes". */
static const char relayed_dual_signed[] =
    "<Envelope xmlns=\"urn:envelope\"><Data Id=\"data\">payload</Data><Note "
    "Id=\"note\">second</Note><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\n"
    "<SignedInfo>\n"
    "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>\n"
    "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>\n"
    "<Reference URI=\"#note\">\n"
    "<Transforms>\n"
    "<Transform Algorithm=\"urn:test:relay\"/>\n"
    "<Transform Algorithm=\"urn:test:dual\"/>\n"
    "</Transforms>\n"
    "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\n"
    "<DigestValue>RZeOyymWv3jwfu1b4bRSod0vKpPto67bZvOe42zLKnk=</DigestValue>\n"
    "</Reference>\n"
    "</SignedInfo>\n"
    "<SignatureValue>VTMpBPCj8tDWW20vRMHXMJtlUttb2XqB6YdsYzuhS4g=</SignatureValue>\n"
    "</Signature>\n"
    "</Envelope>";

/* #note through the drop klass and then the inclusive Canonical XML 1.0,
 * with the HMAC of its SignedInfo; the chain fails before the digest. */
static const char dropped_signed[] =
    "<Envelope xmlns=\"urn:envelope\"><Data Id=\"data\">payload</Data><Note "
    "Id=\"note\">second</Note><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\n"
    "<SignedInfo>\n"
    "<CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"/>\n"
    "<SignatureMethod Algorithm=\"http://www.w3.org/2001/04/xmldsig-more#hmac-sha256\"/>\n"
    "<Reference URI=\"#note\">\n"
    "<Transforms>\n"
    "<Transform Algorithm=\"urn:test:drop\"/>\n"
    "<Transform Algorithm=\"http://www.w3.org/TR/2001/REC-xml-c14n-20010315\"/>\n"
    "</Transforms>\n"
    "<DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"/>\n"
    "<DigestValue>jmX/dzkiBW0G+qSooF1O5Woivho+PzwPs7ny+oTpyl4=</DigestValue>\n"
    "</Reference>\n"
    "</SignedInfo>\n"
    "<SignatureValue>GL0WpNeP1D6udO7A8IvLRoiGq6Fwf0Dsz88PuVG279I=</SignatureValue>\n"
    "</Signature>\n"
    "</Envelope>";

static const char aes[] = "sixteen-octets-k";

static xmlSecKeyPtr aes_key(void) {
    xmlSecKeyInfoCtxPtr ctx = xmlSecKeyInfoCtxCreate(NULL);
    xmlSecKeyPtr key = xmlSecKeyCreate();
    xmlSecKeyDataBinRead(xmlSecKeyDataAesId, key, (const xmlSecByte *)aes, sizeof(aes) - 1, ctx);
    xmlSecKeyInfoCtxDestroy(ctx);
    return key;
}

/* The Base64 text of `plaintext` encrypted under AES-128-CBC with its octets
 * reversed; the IV is random, so only the decryption's outcome prints. */
static xmlChar *reversed_ciphertext(const char *plaintext) {
    xmlDocPtr doc = xsNewDoc(BAD_CAST "1.0");
    xmlNodePtr tmpl =
        xmlSecTmplEncDataCreate(doc, xmlSecTransformAes128CbcId, NULL, NULL, NULL, NULL);
    xmlSecEncCtxPtr ctx = xmlSecEncCtxCreate(NULL);
    static xmlSecByte bytes[512];
    xmlSecSize size = 0;
    xmlChar *text;
    xsDocSetRootElement(doc, tmpl);
    xmlSecTmplEncDataEnsureCipherValue(tmpl);
    ctx->encKey = aes_key();
    printf("  encrypt: %d\n", xmlSecEncCtxBinaryEncrypt(ctx, tmpl, (const xmlSecByte *)plaintext,
                                                        (xmlSecSize)strlen(plaintext)));
    xmlSecEncCtxDestroy(ctx);
    text = xsNodeGetContent(xmlSecFindNode(tmpl, xmlSecNodeCipherValue, xmlSecEncNs));
    xmlSecBase64Decode_ex(text, bytes, sizeof(bytes), &size);
    xsFree(text);
    xsFreeDoc(doc);
    for (xmlSecSize i = 0; i < size / 2; ++i) {
        xmlSecByte swapped = bytes[i];
        bytes[i] = bytes[size - 1 - i];
        bytes[size - 1 - i] = swapped;
    }
    return xmlSecBase64Encode(bytes, size, 0);
}

/* An EncryptedData whose CipherReference names the Base64 text of #c,
 * holding the ciphertext reversed: Base64 decodes it and the reverse klass
 * restores it before the decryption. */
static void cipher_reference(void) {
    static const xmlChar *ids[] = {BAD_CAST "Id", NULL};
    char source[1024];
    xmlChar *text;
    xmlDocPtr doc;
    xmlNodePtr tmpl;
    xmlNodePtr reference;
    xmlSecEncCtxPtr ctx;
    xmlSecBufferPtr result;
    printf("cipher reference\n");
    text = reversed_ciphertext("caller klass plaintext");
    snprintf(source, sizeof(source), "<Envelope xmlns=\"urn:envelope\"><c Id=\"c\">%s</c></Envelope>",
             (const char *)text);
    xsFree(text);
    doc = xsReadMemory(source, (int)strlen(source), "enc.xml", NULL, 0);
    xsTestAddIDs(doc, ids);
    tmpl = xmlSecTmplEncDataCreate(doc, xmlSecTransformAes128CbcId, NULL, NULL, NULL, NULL);
    reference = xmlSecTmplEncDataEnsureCipherReference(tmpl, BAD_CAST "#c");
    xmlSecTmplCipherReferenceAddTransform(reference, xmlSecTransformBase64Id);
    xmlSecTmplCipherReferenceAddTransform(reference, &reverse_klass);
    xmlSecAddChildNode(xsDocGetRootElement(doc), tmpl);
    ctx = xmlSecEncCtxCreate(NULL);
    ctx->encKey = aes_key();
    result = xmlSecEncCtxDecryptToBuffer(ctx, tmpl);
    if (result == NULL) {
        printf("  decrypt: failed\n");
    } else {
        printf("  decrypt: %.*s\n", (int)xmlSecBufferGetSize(result),
               (const char *)xmlSecBufferGetData(result));
    }
    xmlSecEncCtxDestroy(ctx);
    xsFreeDoc(doc);
}

#ifndef XS_ORACLE
static int print_listed(void *userData, xsExternalResourceKind kind, xmlNodePtr element,
                        int throughRetrieved, const xmlChar *uri, const xmlChar *key) {
    xmlChar *name = xsNodeGetName(element);
    (void)userData;
    printf("  listed: kind=%d element=%s through=%d uri=%s key=%s\n", (int)kind,
           (const char *)name, throughRetrieved, uri != NULL ? (const char *)uri : "(null)",
           (const char *)key);
    xsFree(name);
    return 0;
}
#endif

/* External resources read through a registered klass are listed: a
 * Reference and a CipherReference whose chains run the reverse klass. The
 * listing reads them as the operations do, the klass included. libxmlsec1
 * has no listing: built against it, the program prints the listing this
 * library is expected to make. */
static void listed_through_klass(void) {
    static const char envelope[] = "<Envelope xmlns=\"urn:envelope\"/>";
    xmlDocPtr doc = xsReadMemory(envelope, (int)strlen(envelope), "listed.xml", NULL, 0);
    xmlNodePtr signature =
        xmlSecTmplSignatureCreate(doc, xmlSecTransformExclC14NId, xmlSecTransformHmacSha256Id, NULL);
    xmlNodePtr reference;
    xmlNodePtr tmpl;
    xmlSecDSigCtxPtr dsig = xmlSecDSigCtxCreate(NULL);
    xmlSecEncCtxPtr enc = xmlSecEncCtxCreate(NULL);
    printf("listed through a klass\n");
    xmlSecAddChildNode(xsDocGetRootElement(doc), signature);
    reference = xmlSecTmplSignatureAddReference(signature, xmlSecTransformSha256Id, NULL,
                                                BAD_CAST "example:payload", NULL);
    xmlSecTmplReferenceAddTransform(reference, &reverse_klass);
    dsig->enabledReferenceUris = xmlSecTransformUriTypeAny;
    tmpl = xmlSecTmplEncDataCreate(doc, xmlSecTransformAes128CbcId, NULL, NULL, NULL, NULL);
    reference = xmlSecTmplEncDataEnsureCipherReference(tmpl, BAD_CAST "example:cipher");
    xmlSecTmplCipherReferenceAddTransform(reference, &reverse_klass);
    xmlSecAddChildNode(xsDocGetRootElement(doc), tmpl);
    enc->encKey = aes_key();
    enc->transformCtx.enabledUris = xmlSecTransformUriTypeAny;
#ifdef XS_ORACLE
    printf("  listed: kind=3 element=Reference through=0 uri=example:payload "
           "key=example:payload\n");
    printf("  signing: 0\n");
    printf("  listed: kind=2 element=CipherReference through=0 uri=example:cipher "
           "key=example:cipher\n");
    printf("  decryption: 0\n");
#else
    printf("  signing: %d\n", xsDSigCtxListResources(dsig, signature, print_listed, NULL));
    printf("  decryption: %d\n", xsEncCtxListResources(enc, tmpl, print_listed, NULL));
#endif
    xmlSecEncCtxDestroy(enc);
    xmlSecDSigCtxDestroy(dsig);
    xsFreeDoc(doc);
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
    printf("register: %d %d %d %d %d %d\n", xmlSecTransformIdsRegister(&reverse_klass),
           xmlSecTransformIdsRegister(&upper_klass), xmlSecTransformIdsRegister(&fail_klass),
           xmlSecTransformIdsRegister(&note_klass), xmlSecTransformIdsRegister(&forward_klass),
           xmlSecTransformIdsRegister(&dual_klass));
    printf("register salted: %d\n", xmlSecTransformIdsRegister(&salted_klass));
    printf("register pass: %d\n", xmlSecTransformIdsRegister(&pass_klass));
    printf("register relay: %d\n", xmlSecTransformIdsRegister(&relay_klass));


    /* A node-set klass giving its input on: the reference context releases
     * the klass object, and the input set once, after the verification. */
    printf("pass-through klass\n");
    doc = xsReadMemory(pass_signed, (int)strlen(pass_signed), "pass.xml", NULL, 0);
    {
        static const xmlChar *ids[] = {BAD_CAST "Id", NULL};
        xsTestAddIDs(doc, ids);
    }
    verify("verify", doc);
    printf("  runs: %d\n", pass_runs);
    xsFreeDoc(doc);

    /* A pre-execute callback configures the object the reference context
     * read; the signing and the verification run that object. */
    printf("configured klass\n");
    doc = template_with(&reverse_klass, &salted_klass);
    {
        xmlSecDSigCtxPtr ctx = xmlSecDSigCtxCreate(NULL);
        int ret;
        ctx->signKey = hmac_key();
        ctx->referencePreExecuteCallback = salt_references;
        ret = xmlSecDSigCtxSign(ctx, signature_of(doc));
        printf("  sign: %d\n", ret < 0 ? -1 : ret);
        xmlSecDSigCtxDestroy(ctx);
        dump("  signed", doc);
        ctx = xmlSecDSigCtxCreate(NULL);
        ctx->signKey = hmac_key();
        ctx->referencePreExecuteCallback = salt_references;
        ret = xmlSecDSigCtxVerify(ctx, signature_of(doc));
        printf("  verify: %d status=%s\n", ret < 0 ? -1 : ret,
               xmlSecDSigCtxGetStatusString(ctx->status));
        xmlSecDSigCtxDestroy(ctx);
    }
    xsFreeDoc(doc);

    /* A klass taking octets and node sets after a node set, and a klass that
     * pushes a node set on with its own method, in a document libxmlsec1
     * signed. */
    printf("pushed node sets\n");
    doc = xsReadMemory(pushed_signed, (int)strlen(pushed_signed), "pushed.xml", NULL, 0);
    {
        static const xmlChar *ids[] = {BAD_CAST "Id", NULL};
        xsTestAddIDs(doc, ids);
    }
    verify("verify", doc);
    xsFreeDoc(doc);

    /* A klass giving octets and node sets before a step taking node sets
     * only, which libxmlsec1 connects to it directly: the node set it is
     * pushed reaches that step as a node set. */
    printf("relayed node set\n");
    doc = xsReadMemory(relayed_signed, (int)strlen(relayed_signed), "relayed.xml", NULL, 0);
    {
        static const xmlChar *ids[] = {BAD_CAST "Id", NULL};
        xsTestAddIDs(doc, ids);
    }
    verify("verify", doc);
    xsFreeDoc(doc);
    /* Before a klass taking both kinds, the node set travels on as well. */
    doc = xsReadMemory(relayed_dual_signed, (int)strlen(relayed_dual_signed), "relayed-dual.xml",
                       NULL, 0);
    {
        static const xmlChar *ids[] = {BAD_CAST "Id", NULL};
        xsTestAddIDs(doc, ids);
    }
    verify("verify before both kinds", doc);
    xsFreeDoc(doc);

    /* A node-set klass that gives no output nodes fails its step. */
    printf("no output nodes\n");
    printf("register drop: %d\n", xmlSecTransformIdsRegister(&drop_klass));
    doc = xsReadMemory(dropped_signed, (int)strlen(dropped_signed), "dropped.xml", NULL, 0);
    {
        static const xmlChar *ids[] = {BAD_CAST "Id", NULL};
        xsTestAddIDs(doc, ids);
    }
    /* master reports the step's failure as such; the release fails an
     * assertion on the missing nodes. */
#if XS_MASTER_BEHAVIOR
    XS_MASTER_BEGIN();
    verify("verify", doc);
    XS_MASTER_END();
#endif
    xsFreeDoc(doc);

    /* A document libxmlsec1 signed with the node-set klass: the library
     * runs node-set klasses when it verifies and decrypts, over a snapshot
     * of the tree, but not while it signs, when the core holds the tree. */
    printf("node-set klass\n");
    doc = xsReadMemory(note_signed, (int)strlen(note_signed), "note.xml", NULL, 0);
    {
        static const xmlChar *ids[] = {BAD_CAST "Id", NULL};
        xsTestAddIDs(doc, ids);
    }
    verify("verify", doc);
    xsNodeSetContent(xmlSecFindNode(xsDocGetRootElement(doc), BAD_CAST "Note",
                                    BAD_CAST "urn:envelope"),
                     BAD_CAST "changed");
    verify("changed note", doc);
    xsFreeDoc(doc);

    /* A klass taking octets and giving a node set of the document: the
     * library runs it when it verifies, over a snapshot of the tree. */
    printf("octets to node set\n");
    printf("register binnote: %d\n", xmlSecTransformIdsRegister(&binnote_klass));
    doc = xsReadMemory(binnote_signed, (int)strlen(binnote_signed), "binnote.xml", NULL, 0);
    {
        static const xmlChar *ids[] = {BAD_CAST "Id", NULL};
        xsTestAddIDs(doc, ids);
    }
    verify("verify", doc);
    xsNodeSetContent(xmlSecFindNode(xsDocGetRootElement(doc), BAD_CAST "Note",
                                    BAD_CAST "urn:envelope"),
                     BAD_CAST "changed");
    verify("changed note", doc);
    xsFreeDoc(doc);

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

    listed_through_klass();
    cipher_reference();

    xmlSecCryptoShutdown();
    xmlSecCryptoAppShutdown();
    xmlSecShutdown();
    return 0;
}
