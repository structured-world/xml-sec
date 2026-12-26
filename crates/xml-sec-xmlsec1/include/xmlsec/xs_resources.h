/*
 * Caller-resolved external resources: functions this library offers beyond
 * libxmlsec1's interface.
 *
 * No function of this library fetches a resource a document names. Beside
 * the input callbacks (xmlsec/io.h), a caller may list what an operation of
 * a signature or encryption context reads from outside its document, read
 * those resources itself and add their bytes to the context, which uses them
 * before asking the input callbacks, in its KeyInfo work as well.
 *
 * An XSLT stylesheet's xsl:import, xsl:include and document() resources are
 * read the same way, under the library's XSLT read checks, by the URI the
 * stylesheet resolves. They are not listed: which one a stylesheet reads
 * is known only while it runs.
 *
 * Bytes an operation reads cannot change under it: adding bytes from a
 * callback of a running operation of the same context fails.
 *
 * Added bytes are held to the library policy's external-resource limits, as
 * bytes read through the callbacks are. A transform context's
 * uriReadBytesLimit bounds what its input URI transform reads: added bytes
 * that stand in for the callbacks at the head of a transform chain, as a
 * signature Reference's do, are read within it, while added bytes a
 * CipherReference or a stylesheet reads are handed to the operation without
 * that transform and are not.
 */
#ifndef __XS_RESOURCES_H__
#define __XS_RESOURCES_H__

#include <xmlsec/exports.h>
#include <xmlsec/xmlsec.h>
#include <xmlsec/xmldsig.h>
#include <xmlsec/xmlenc.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/*
 * The kind of element that names an external resource.
 */
typedef enum {
    xsExternalResourceRetrievalMethod = 0,
    xsExternalResourceKeyInfoReference = 1,
    xsExternalResourceCipherReference = 2,
    xsExternalResourceReference = 3
} xsExternalResourceKind;

/*
 * Called once per external resource an operation needs that the context has
 * no bytes for, on the first element in document order that names it. element is the element of the operation's tree that names
 * the resource or, when throughRetrieved is not 0, that retrieved the
 * external document naming it. uri is the URI attribute as element writes
 * it, or NULL for a resource a retrieved document names. key is the URI
 * resolved against the XML Base its element inherits, without a fragment:
 * the name the bytes are added under with xsDSigCtxAddResource or
 * xsEncCtxAddResource. The strings live for the call only.
 *
 * Returns 0 to go on, or a negative value to stop the listing, which then
 * fails.
 */
typedef int (*xsExternalResourceCallback)(void* userData,
                                          xsExternalResourceKind kind,
                                          xmlNodePtr element,
                                          int throughRetrieved,
                                          const xmlChar* uri,
                                          const xmlChar* key);

/*
 * Lists the external data signing the template tmpl with dsigCtx reads: the
 * external References of its SignedInfo, and of its Manifests unless the
 * context ignores them, under the library policy, the context's flags and
 * enabled reference URIs, their transforms read as signing reads them,
 * registered klasses included. A resource whose bytes were added is not
 * listed.
 *
 * Verification needs nothing from outside before the signature value
 * verified: the context reads KeyInfo itself, under the library policy's
 * same-document key retrieval, and reads a verified signature's References
 * only after its SignatureValue verified, from the added bytes first, then
 * through the input callbacks.
 *
 * Returns 0 on success or a negative value after an error report.
 */
XMLSEC_EXPORT int xsDSigCtxListResources(xmlSecDSigCtxPtr dsigCtx,
                                         xmlNodePtr tmpl,
                                         xsExternalResourceCallback callback,
                                         void* userData);

/*
 * Adds the dataSize bytes at data as the external resource key names (the
 * key a listing reports) for the operations of dsigCtx: signing reads them
 * in place of the input callbacks, verification after the signature value
 * verified. A later call for the same key replaces the bytes. The context
 * keeps its own copy until xmlSecDSigCtxFinalize or xmlSecDSigCtxDestroy.
 *
 * Returns 0 on success or a negative value after an error report.
 */
XMLSEC_EXPORT int xsDSigCtxAddResource(xmlSecDSigCtxPtr dsigCtx,
                                       const xmlChar* key,
                                       const xmlSecByte* data,
                                       xmlSecSize dataSize);

/*
 * Lists the external data decrypting the EncryptedData element node with
 * encCtx reads, under the library policy: its CipherReference, read as
 * decryption reads it (the context's enabled URI types, registered klasses
 * included), and, when the context has no encKey, the CipherReferences of
 * the EncryptedKeys its KeyInfo context reads. A resource whose bytes were
 * added is not listed.
 *
 * Returns 0 on success or a negative value after an error report.
 */
XMLSEC_EXPORT int xsEncCtxListResources(xmlSecEncCtxPtr encCtx,
                                        xmlNodePtr node,
                                        xsExternalResourceCallback callback,
                                        void* userData);

/*
 * Adds the dataSize bytes at data as the external resource key names (the
 * key a listing reports) for the decryptions of encCtx, read in place of the
 * input callbacks, an EncryptedKey's CipherReference included. A later call for the same key replaces the bytes. The
 * context keeps its own copy until xmlSecEncCtxReset or xmlSecEncCtxFinalize.
 *
 * Returns 0 on success or a negative value after an error report.
 */
XMLSEC_EXPORT int xsEncCtxAddResource(xmlSecEncCtxPtr encCtx,
                                      const xmlChar* key,
                                      const xmlSecByte* data,
                                      xmlSecSize dataSize);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* __XS_RESOURCES_H__ */
