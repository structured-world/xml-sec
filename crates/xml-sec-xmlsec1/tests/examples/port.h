/* What a libxmlsec1 example program needs once it is ported to this library
 * under the generic source tier: the program reads each file itself and
 * passes the bytes to the memory entry point, and writes the documents it
 * dumps to memory. Each helper keeps the parameters and result of the call
 * it replaces, so the port is a rename of that call. */
#ifndef XS_EXAMPLE_PORT_H
#define XS_EXAMPLE_PORT_H

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>

#include <xs_tree.h>
#include <xmlsec/xmlsec.h>
#include <xmlsec/app.h>
#include <xmlsec/crypto.h>
#include <xmlsec/keys.h>
#include <xmlsec/transforms.h>

/* The bytes of `file`, allocated with malloc, and their count in `size`; NULL
 * when the file cannot be read. */
static inline unsigned char *portReadAll(const char *file, size_t *size) {
    FILE *in = fopen(file, "rb");
    unsigned char *data = NULL;
    size_t used = 0;
    size_t capacity = 0;
    size_t got;
    if (in == NULL) {
        return NULL;
    }
    do {
        if (used == capacity) {
            size_t grown = capacity == 0 ? 4096 : capacity * 2;
            unsigned char *larger = realloc(data, grown);
            if (larger == NULL) {
                free(data);
                fclose(in);
                return NULL;
            }
            data = larger;
            capacity = grown;
        }
        got = fread(data + used, 1, capacity - used, in);
        used += got;
    } while (got > 0);
    if (ferror(in)) {
        free(data);
        fclose(in);
        return NULL;
    }
    fclose(in);
    *size = used;
    return data;
}

/* xmlReadFile. */
static inline xmlDocPtr portReadFile(const char *file, const char *encoding, int options) {
    size_t size = 0;
    unsigned char *data = portReadAll(file, &size);
    xmlDocPtr doc = NULL;
    if (data != NULL && size <= INT_MAX) {
        doc = xsReadMemory((const char *)data, (int)size, file, encoding, options);
    }
    free(data);
    return doc;
}

/* xmlDocDump: the bytes written, or -1. */
static inline int portDocDump(FILE *out, xmlDocPtr doc) {
    xmlChar *text = NULL;
    int size = 0;
    int written = -1;
    xsDocDumpMemory(doc, &text, &size);
    if (text != NULL && size >= 0 && fwrite(text, 1, (size_t)size, out) == (size_t)size) {
        written = size;
    }
    xsFree(text);
    return written;
}

/* xmlSecCryptoAppKeyLoadEx: the memory loader reads the key type the bytes
 * hold, as libxmlsec1's does. */
static inline xmlSecKeyPtr portCryptoAppKeyLoadEx(const char *file, xmlSecKeyDataType type,
                                                  xmlSecKeyDataFormat format, const char *pwd,
                                                  void *pwdCallback, void *pwdCallbackCtx) {
    size_t size = 0;
    unsigned char *data = portReadAll(file, &size);
    xmlSecKeyPtr key = NULL;
    (void)type;
    if (data != NULL) {
        key = xmlSecCryptoAppKeyLoadMemory(data, (xmlSecSize)size, format, pwd, pwdCallback,
                                           pwdCallbackCtx);
    }
    free(data);
    return key;
}

/* xmlSecCryptoAppKeyCertLoad. */
static inline int portCryptoAppKeyCertLoad(xmlSecKeyPtr key, const char *file,
                                           xmlSecKeyDataFormat format) {
    size_t size = 0;
    unsigned char *data = portReadAll(file, &size);
    int result = -1;
    if (data != NULL) {
        result = xmlSecCryptoAppKeyCertLoadMemory(key, data, (xmlSecSize)size, format);
    }
    free(data);
    return result;
}

/* xmlSecCryptoAppKeysMngrCertLoad. */
static inline int portCryptoAppKeysMngrCertLoad(xmlSecKeysMngrPtr mngr, const char *file,
                                                xmlSecKeyDataFormat format,
                                                xmlSecKeyDataType type) {
    size_t size = 0;
    unsigned char *data = portReadAll(file, &size);
    int result = -1;
    if (data != NULL) {
        result = xmlSecCryptoAppKeysMngrCertLoadMemory(mngr, data, (xmlSecSize)size, format, type);
    }
    free(data);
    return result;
}

/* xmlSecCryptoInit. The library registers weak algorithms disabled, as master
 * does; a program written for the release, which enables them, enables the
 * ones its documents use. Against master it stays as the donor wrote it. */
static inline int portCryptoInit(void) {
    if (xmlSecCryptoInit() < 0) {
        return -1;
    }
#ifdef XS_ORACLE_RELEASE
    if (xmlSecTransformIdsRegister(xmlSecTransformSha1Id) < 0 ||
        xmlSecTransformIdsRegister(xmlSecTransformRsaSha1Id) < 0 ||
        xmlSecTransformIdsRegister(xmlSecTransformRsaPkcs1Id) < 0) {
        return -1;
    }
#endif
    return 0;
}

/* xmlSecKeyReadBinaryFile. */
static inline xmlSecKeyPtr portKeyReadBinaryFile(xmlSecKeyDataId dataId, const char *file) {
    size_t size = 0;
    unsigned char *data = portReadAll(file, &size);
    xmlSecKeyPtr key = NULL;
    if (data != NULL) {
        key = xmlSecKeyReadMemory(dataId, data, (xmlSecSize)size);
    }
    free(data);
    return key;
}

#endif /* XS_EXAMPLE_PORT_H */
