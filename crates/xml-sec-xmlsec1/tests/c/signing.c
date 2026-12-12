/* The EdDSA, ML-DSA and SLH-DSA klasses as a libxmlsec1 caller uses them:
 * the key data each key file loads as and its size, the donor's signatures
 * verified with the public key, its templates signed with the private key
 * and verified, the contexts a method or a ds:Object carries, and the keys a
 * DEREncodedKeyValue holds. EdDSA signatures are deterministic, so both
 * libraries write the same documents; the ML-DSA and SLH-DSA ones are not,
 * so each library writes what it signs into the directory it is given, and
 * run with `verify` on the other's directory verifies it. Built against the
 * libxmlsec1 oracle with its default crypto library and against this crate,
 * both must print the same. */

#include <stdio.h>
#include <string.h>

#include "tree.h"
#include <xmlsec/xmlsec.h>
#include <xmlsec/errors.h>
#include <xmlsec/app.h>
#include <xmlsec/dl.h>
#include <xmlsec/keys.h>
#include <xmlsec/keysmngr.h>
#include <xmlsec/transforms.h>
#include <xmlsec/xmldsig.h>
#include <xmlsec/xmltree.h>

#define VECTORS "tests/fixtures/xmldsig/aleksey-xmldsig-01/"
#define KEYS "tests/fixtures/xmldsig/keys/"

/* Only the reason of a report is compared: the chain of reports above it
 * names the functions each library is built from. The whole report goes to
 * standard error. */
static void record(const char *file, int line, const char *func, const char *object,
                   const char *subject, int reason, const char *msg) {
    (void)file;
    (void)line;
    fprintf(stderr, "signing: func=%s obj=%s subj=%s reason=%d msg=[%s]\n", func,
            object != NULL ? object : "(null)", subject != NULL ? subject : "(null)", reason,
            msg != NULL ? msg : "(null)");
    if (reason != XMLSEC_ERRORS_R_XMLSEC_FAILED) {
        printf("  report: reason=%d\n", reason);
    }
}

/* A signature method: the stem of its donor files, the directory and stem
 * of its key files, and the name its documents give the key. */
struct method {
    const char *vector;
    const char *keys;
    const char *name;
};

static const struct method eddsa[] = {
    {"enveloped-sha256-eddsa-ed25519", "eddsa/eddsa-ed25519", "TestKeyName-eddsa-ed25519"},
    {"enveloped-sha256-eddsa-ed25519ph", "eddsa/eddsa-ed25519", "TestKeyName-eddsa-ed25519"},
    {"enveloped-sha256-eddsa-ed448", "eddsa/eddsa-ed448", "TestKeyName-eddsa-ed448"},
    {"enveloped-sha256-eddsa-ed448ph", "eddsa/eddsa-ed448", "TestKeyName-eddsa-ed448"},
};

/* Methods with a context, signed by the donor in SignatureMethod and in a
 * ds:Object. */
static const struct method contexts[] = {
    {"enveloped-sha256-eddsa-ed25519ctx", "eddsa/eddsa-ed25519", "TestKeyName-eddsa-ed25519"},
    {"enveloped-sha256-eddsa-ed25519ph", "eddsa/eddsa-ed25519", "TestKeyName-eddsa-ed25519"},
    {"enveloped-sha256-eddsa-ed448ph", "eddsa/eddsa-ed448", "TestKeyName-eddsa-ed448"},
    {"enveloped-sha512-mldsa44", "ml-dsa/ml-dsa-44", "TestKeyName-ml-dsa-44"},
    {"enveloped-sha512-mldsa65", "ml-dsa/ml-dsa-65", "TestKeyName-ml-dsa-65"},
    {"enveloped-sha512-mldsa87", "ml-dsa/ml-dsa-87", "TestKeyName-ml-dsa-87"},
    {"enveloped-sha512-slhdsa-sha2-128f", "slh-dsa/slh-dsa-sha2-128f",
     "TestKeyName-slh-dsa-sha2-128f"},
    {"enveloped-sha512-slhdsa-sha2-128s", "slh-dsa/slh-dsa-sha2-128s",
     "TestKeyName-slh-dsa-sha2-128s"},
    {"enveloped-sha512-slhdsa-sha2-192f", "slh-dsa/slh-dsa-sha2-192f",
     "TestKeyName-slh-dsa-sha2-192f"},
    {"enveloped-sha512-slhdsa-sha2-192s", "slh-dsa/slh-dsa-sha2-192s",
     "TestKeyName-slh-dsa-sha2-192s"},
    {"enveloped-sha512-slhdsa-sha2-256f", "slh-dsa/slh-dsa-sha2-256f",
     "TestKeyName-slh-dsa-sha2-256f"},
    {"enveloped-sha512-slhdsa-sha2-256s", "slh-dsa/slh-dsa-sha2-256s",
     "TestKeyName-slh-dsa-sha2-256s"},
};

/* The ML-DSA and SLH-DSA methods, the last of `contexts`. */
static const struct method *const post_quantum = contexts + 3;
static const size_t post_quantum_count = sizeof(contexts) / sizeof(contexts[0]) - 3;

/* What each library signs for the other to verify: the templates of every
 * ML-DSA set and the fast SLH-DSA sets, and an ML-DSA template with each
 * placement of a context. */
static const struct method exchanged[] = {
    {"enveloped-sha512-mldsa44", "ml-dsa/ml-dsa-44", "TestKeyName-ml-dsa-44"},
    {"enveloped-sha512-mldsa65", "ml-dsa/ml-dsa-65", "TestKeyName-ml-dsa-65"},
    {"enveloped-sha512-mldsa87", "ml-dsa/ml-dsa-87", "TestKeyName-ml-dsa-87"},
    {"enveloped-sha512-slhdsa-sha2-128f", "slh-dsa/slh-dsa-sha2-128f",
     "TestKeyName-slh-dsa-sha2-128f"},
    {"enveloped-sha512-slhdsa-sha2-192f", "slh-dsa/slh-dsa-sha2-192f",
     "TestKeyName-slh-dsa-sha2-192f"},
    {"enveloped-sha512-slhdsa-sha2-256f", "slh-dsa/slh-dsa-sha2-256f",
     "TestKeyName-slh-dsa-sha2-256f"},
    {"enveloped-sha512-mldsa44-with-signature-context", "ml-dsa/ml-dsa-44",
     "TestKeyName-ml-dsa-44"},
    {"enveloped-sha512-mldsa44-with-object-signature-context", "ml-dsa/ml-dsa-44",
     "TestKeyName-ml-dsa-44"},
};

/* The NUL-terminated bytes of the file at `path`; NULL when unreadable. */
static xmlSecByte *file_bytes(const char *path, size_t *size) {
    static xmlSecByte bytes[1 << 18];
    FILE *file = fopen(path, "rb");
    if (file == NULL) {
        return NULL;
    }
    *size = fread(bytes, 1, sizeof(bytes) - 1, file);
    fclose(file);
    bytes[*size] = 0;
    return bytes;
}

/* The key of the PEM file `KEYS<stem><suffix>.pem`, named `name`. */
static xmlSecKeyPtr key_file(const char *stem, const char *suffix, const char *name) {
    char path[512];
    size_t size = 0;
    xmlSecByte *bytes;
    xmlSecKeyPtr key;
    snprintf(path, sizeof(path), KEYS "%s%s.pem", stem, suffix);
    bytes = file_bytes(path, &size);
    if (bytes == NULL) {
        printf("  missing key file %s%s\n", stem, suffix);
        return NULL;
    }
    key = xmlSecCryptoAppKeyLoadMemory(bytes, (xmlSecSize)size, xmlSecKeyDataFormatPem, NULL,
                                       NULL, NULL);
    if (key == NULL) {
        printf("  key %s%s not loaded\n", stem, suffix);
        return NULL;
    }
    if (name != NULL) {
        xmlSecKeySetName(key, BAD_CAST name);
    }
    return key;
}

/* A keys manager holding the public key of `method`, or none. */
static xmlSecKeysMngrPtr manager(const struct method *method) {
    xmlSecKeysMngrPtr mngr = xmlSecKeysMngrCreate();
    xmlSecCryptoAppDefaultKeysMngrInit(mngr);
    if (method != NULL) {
        xmlSecKeyPtr key = key_file(method->keys, "-pubkey", method->name);
        if (key != NULL) {
            xmlSecCryptoAppDefaultKeysMngrAdoptKey(mngr, key);
        }
    }
    return mngr;
}

/* The document at `path`, its Id attributes registered. */
static xmlDocPtr document(const char *path) {
    static const xmlChar *ids[] = {BAD_CAST "Id", NULL};
    xmlSecByte *bytes = file_bytes(path, &(size_t){0});
    xmlDocPtr doc;
    if (bytes == NULL) {
        printf("  missing document %s\n", path);
        return NULL;
    }
    doc = xsReadMemory((const char *)bytes, (int)strlen((const char *)bytes), "signed.xml", NULL,
                       0);
    xsTestAddIDs(doc, ids);
    return doc;
}

static xmlNodePtr signature_of(xmlDocPtr doc) {
    return xmlSecFindNode(xsDocGetRootElement(doc), xmlSecNodeSignature, xmlSecDSigNs);
}

/* The cases whose outcome was not the expected one: a positive case whose
 * input is missing, or that does not sign, verify or write, and a negative
 * one that verifies. Any fails the program, so both sides failing alike
 * never passes the comparison. */
static int failures = 0;

/* Verifies `doc` with the public key of `method`, or, when `method` is NULL,
 * with the key its DEREncodedKeyValue holds, the only key data enabled as
 * the donor's runner enables it; whether the signature verified. */
static int verify(xmlDocPtr doc, const struct method *method) {
    xmlSecKeysMngrPtr mngr = manager(method);
    xmlSecDSigCtxPtr ctx = xmlSecDSigCtxCreate(mngr);
    int ret;
    int verified;
    if (method == NULL) {
        xmlSecPtrListAdd(&(ctx->keyInfoReadCtx.enabledKeyData),
                         (void *)xmlSecKeyDataDEREncodedKeyValueId);
        xmlSecPtrListAdd(&(ctx->keyInfoReadCtx.enabledKeyData), (void *)xmlSecKeyDataEdDSAId);
    }
    ret = xmlSecDSigCtxVerify(ctx, signature_of(doc));
    printf("  verify: %d status=%s reason=%s\n", ret, xmlSecDSigCtxGetStatusString(ctx->status),
           xmlSecDSigCtxGetFailureReasonString(ctx->failureReason));
    verified = ret == 0 && ctx->status == xmlSecDSigStatusSucceeded;
    xmlSecDSigCtxDestroy(ctx);
    xmlSecKeysMngrDestroy(mngr);
    return verified;
}

/* The donor's signature `VECTORS<stem>.xml`, verified as `method`'s; it must
 * verify when `valid`, and must not otherwise. */
static void vector(const char *stem, const struct method *method, int valid) {
    char path[512];
    xmlDocPtr doc;
    printf("vector %s\n", stem);
    snprintf(path, sizeof(path), VECTORS "%s.xml", stem);
    doc = document(path);
    if (doc == NULL) {
        ++failures;
        return;
    }
    if (verify(doc, method) != valid) {
        ++failures;
    }
    xsFreeDoc(doc);
}

/* The donor's template `VECTORS<stem>.tmpl` signed with the private key of
 * `method`; the document, or NULL when the template is missing, with
 * `*succeeded` set when the signing succeeded. */
static xmlDocPtr sign(const char *stem, const struct method *method, int *succeeded) {
    char path[512];
    xmlDocPtr doc;
    xmlSecDSigCtxPtr ctx;
    int ret;
    *succeeded = 0;
    snprintf(path, sizeof(path), VECTORS "%s.tmpl", stem);
    doc = document(path);
    if (doc == NULL) {
        return NULL;
    }
    ctx = xmlSecDSigCtxCreate(NULL);
    ctx->signKey = key_file(method->keys, "-key", method->name);
    /* The status is read after the signing, not in an argument list whose
     * order of evaluation C leaves open. */
    ret = xmlSecDSigCtxSign(ctx, signature_of(doc));
    printf("  sign: %d status=%s\n", ret, xmlSecDSigCtxGetStatusString(ctx->status));
    *succeeded = ret == 0 && ctx->status == xmlSecDSigStatusSucceeded;
    xmlSecDSigCtxDestroy(ctx);
    return doc;
}

static void dump(xmlDocPtr doc) {
    xmlChar *text = NULL;
    int size = 0;
    xsDocDumpMemory(doc, &text, &size);
    printf("  signed: %.*s", size, (const char *)text);
    xsFree(text);
}

/* Signs the template `stem` with `method`'s private key, verifies the result
 * with its public key, and prints it: EdDSA signs deterministically. Signing
 * and that verification must succeed. When `written` is not negative, the
 * result is also verified with the KeyInfo it carries, which must verify
 * when `written` is set and must not otherwise. */
static void deterministic(const char *stem, const struct method *method, int written) {
    xmlDocPtr doc;
    int succeeded;
    printf("sign %s\n", stem);
    doc = sign(stem, method, &succeeded);
    if (doc == NULL) {
        ++failures;
        return;
    }
    if (!succeeded || !verify(doc, method) || (written >= 0 && verify(doc, NULL) != written)) {
        ++failures;
    }
    dump(doc);
    xsFreeDoc(doc);
}

/* Signs the template of `method` with its private key, verifies the result
 * and writes it into `directory` for the other library; each step must
 * succeed. */
static void exchange(const struct method *method, const char *directory) {
    char path[512];
    xmlChar *text = NULL;
    int size = 0;
    int succeeded;
    int written;
    FILE *file;
    xmlDocPtr doc;
    printf("sign %s\n", method->vector);
    doc = sign(method->vector, method, &succeeded);
    if (doc == NULL) {
        ++failures;
        return;
    }
    if (!verify(doc, method) || !succeeded) {
        ++failures;
    }
    snprintf(path, sizeof(path), "%s/%s.xml", directory, method->vector);
    xsDocDumpMemory(doc, &text, &size);
    file = fopen(path, "wb");
    written = file != NULL && fwrite(text, 1, (size_t)size, file) == (size_t)size;
    /* A buffered write that fwrite reports complete may still fail when
     * fclose flushes it. */
    if (file != NULL && fclose(file) != 0) {
        written = 0;
    }
    if (!written) {
        printf("  not written\n");
        ++failures;
    }
    xsFree(text);
    xsFreeDoc(doc);
}

/* The key data the private and public key files of `method` load as. */
static void key_data(const struct method *method) {
    static const char *const suffixes[] = {"-key", "-pubkey"};
    size_t i;
    for (i = 0; i < 2; ++i) {
        xmlSecKeyPtr key = key_file(method->keys, suffixes[i], NULL);
        xmlSecKeyDataPtr value;
        if (key == NULL) {
            continue;
        }
        /* The type is left out: libxmlsec1 reports every OpenSSL 3 key as
         * private and public (its issue 588), the library what the key
         * holds. */
        value = xmlSecKeyGetValue(key);
        printf("%s%s: klass=%s usage=0x%x size=%u\n", method->keys, suffixes[i], value->id->name,
               value->id->usage, (unsigned int)xmlSecKeyDataGetSize(value));
        /* master names no href for these klasses; the release an
         * experimental one. */
        if (XS_MASTER_BEHAVIOR) {
            printf("master: href=%s\n",
                   value->id->href != NULL ? (const char *)value->id->href : "(null)");
        }
        xmlSecKeyDestroy(key);
    }
}

/* Verifies what the other library signed, in `directory`: every document
 * must be there and verify. */
static void verify_exchanged(const char *directory) {
    size_t i;
    for (i = 0; i < sizeof(exchanged) / sizeof(exchanged[0]); ++i) {
        char path[512];
        xmlDocPtr doc;
        printf("exchanged %s\n", exchanged[i].vector);
        snprintf(path, sizeof(path), "%s/%s.xml", directory, exchanged[i].vector);
        doc = document(path);
        if (doc == NULL) {
            ++failures;
            continue;
        }
        if (!verify(doc, &exchanged[i])) {
            ++failures;
        }
        xsFreeDoc(doc);
    }
}

int main(int argc, char **argv) {
    size_t i;

    xmlSecErrorsSetCallback(record);
    if (xmlSecInit() < 0 || xmlSecCryptoDLLoadLibrary(xmlSecGetDefaultCrypto()) < 0) {
        printf("no default crypto library\n");
        return 1;
    }
    if (xmlSecCryptoAppInit(NULL) < 0 || xmlSecCryptoInit() < 0) {
        printf("crypto init failed\n");
        return 1;
    }

    if (argc == 3 && strcmp(argv[1], "verify") == 0) {
        /* ML-DSA and SLH-DSA take master's URIs, which the release does not
         * read. */
        if (XS_MASTER_BEHAVIOR) {
        XS_MASTER_BEGIN();
        verify_exchanged(argv[2]);
        XS_MASTER_END();
        }
    } else {
        for (i = 0; i < 2; ++i) {
            key_data(&eddsa[2 * i]);
        }
        for (i = 0; i < sizeof(eddsa) / sizeof(eddsa[0]); ++i) {
            vector(eddsa[i].vector, &eddsa[i], 1);
            deterministic(eddsa[i].vector, &eddsa[i], -1);
        }

        /* The contexts are master's SignatureContext, ML-DSA and SLH-DSA
         * master's URIs, and an EdDSA key in a DEREncodedKeyValue master's:
         * the release reads none of them. */
        if (XS_MASTER_BEHAVIOR) {
        XS_MASTER_BEGIN();
        /* The key the document carries in a DEREncodedKeyValue verifies it. */
        vector("enveloping-sha256-eddsa-ed25519-der-encoded-key-value", NULL, 1);
        vector("enveloping-sha256-eddsa-ed448-der-encoded-key-value", NULL, 1);
        /* A key loaded from PEM carries no DER for the template's empty
         * DEREncodedKeyValue: master leaves it empty, so the signed document
         * names no key of its own. */
        deterministic("enveloping-sha256-eddsa-ed25519-der-encoded-key-value", &eddsa[0], 0);
        deterministic("enveloping-sha256-eddsa-ed448-der-encoded-key-value", &eddsa[2], 0);
        for (i = 0; i < post_quantum_count; ++i) {
            key_data(&post_quantum[i]);
            vector(post_quantum[i].vector, &post_quantum[i], 1);
        }
        for (i = 0; i < sizeof(contexts) / sizeof(contexts[0]); ++i) {
            char stem[256];
            snprintf(stem, sizeof(stem), "%s-with-signature-context", contexts[i].vector);
            vector(stem, &contexts[i], 1);
            snprintf(stem, sizeof(stem), "%s-with-object-signature-context", contexts[i].vector);
            vector(stem, &contexts[i], 1);
        }
        /* A signature may carry one context only. */
        vector("enveloped-sha512-mldsa44-with-two-signature-contexts-in-signature-method",
               &post_quantum[0], 0);
        vector("enveloped-sha512-mldsa44-with-two-signature-contexts-in-signature-method-and-object",
               &post_quantum[0], 0);
        vector("enveloped-sha512-slhdsa-sha2-128s-with-two-signature-contexts-in-objects",
               &post_quantum[4], 0);
        deterministic("enveloped-sha256-eddsa-ed25519ctx-with-signature-context", &contexts[0],
                      -1);
        deterministic("enveloped-sha256-eddsa-ed25519ctx-with-object-signature-context",
                      &contexts[0], -1);
        if (argc == 2) {
            for (i = 0; i < sizeof(exchanged) / sizeof(exchanged[0]); ++i) {
                exchange(&exchanged[i], argv[1]);
            }
        }
        XS_MASTER_END();
        }
    }

    xmlSecCryptoShutdown();
    xmlSecCryptoAppShutdown();
    xmlSecShutdown();
    if (failures != 0) {
        printf("%d cases failed\n", failures);
        return 1;
    }
    return 0;
}
