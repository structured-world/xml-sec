/* The document tree the test programs use: our tree functions and XSLT
 * security preferences, or, when the program is built against the
 * libxmlsec1 oracle (XS_ORACLE), the libxml2 and libxslt functions and
 * fields each of them is shaped like. The programs are the
 * same source either way, so the comparison covers the tree functions too. */
#ifndef XS_TEST_TREE_H
#define XS_TEST_TREE_H

#ifdef XS_ORACLE

#include <libxml/parser.h>
#include <libxml/tree.h>
#include <libxml/xmlmemory.h>
#include <libxml/xmlIO.h>
#include <libxml/xpath.h>
#include <libxml/xpathInternals.h>

#include <libxml/xmlerror.h>
#include <libxml/valid.h>

#include <libxslt/security.h>
#define xsNewSecurityPrefs xsltNewSecurityPrefs
#define xsFreeSecurityPrefs xsltFreeSecurityPrefs
#define xsSetSecurityPrefs xsltSetSecurityPrefs
#define xsGetSecurityPrefs xsltGetSecurityPrefs
#define xsSetDefaultSecurityPrefs xsltSetDefaultSecurityPrefs
#define xsGetDefaultSecurityPrefs xsltGetDefaultSecurityPrefs
#define xsSecurityAllow xsltSecurityAllow
#define xsSecurityForbid xsltSecurityForbid

#define xsSetGenericErrorFunc xmlSetGenericErrorFunc
#define xsFree(mem) xmlFree(mem)
#define xsStrdup xmlStrdup
#define xsReadMemory xmlReadMemory
#define xsNewDoc xmlNewDoc
#define xsFreeDoc xmlFreeDoc
#define xsDocGetRootElement xmlDocGetRootElement
#define xsDocSetRootElement xmlDocSetRootElement
#define xsAddChild xmlAddChild
#define xsGetProp xmlGetProp
#define xsDocDumpMemory xmlDocDumpMemory
#define xsNewDocNode xmlNewDocNode
#define xsNodeGetContent xmlNodeGetContent
#define xsFreeNode xmlFreeNode
#define xsUnlinkNode xmlUnlinkNode
#define xsFreeNodeList xmlFreeNodeList
#define xsNewDocText xmlNewDocText
#define xsSearchNs xmlSearchNs
/* Only compared with NULL by the programs: an attribute against an element. */
#define xsGetID(doc, value) ((void *)xmlGetID(doc, value))
#define xsXPathNodeSetCreate xmlXPathNodeSetCreate
#define xsXPathNodeSetAdd xmlXPathNodeSetAdd
#define xsXPathNodeSetAddNs xmlXPathNodeSetAddNs
#define xsAllocOutputBuffer xmlAllocOutputBuffer
#define xsOutputBufferFlush xmlOutputBufferFlush
#define xsOutputBufferGetSize xmlOutputBufferGetSize
#define xsOutputBufferGetContent xmlOutputBufferGetContent
#define xsOutputBufferClose xmlOutputBufferClose

static inline xmlNodePtr xsNodeGetChildren(const xmlNode *node) {
    return node != NULL ? node->children : NULL;
}
static inline xmlNodePtr xsNodeGetNext(const xmlNode *node) {
    return node != NULL ? node->next : NULL;
}
/* libxml2's xmlNodeSetContent returns nothing before 2.13 and an int from
 * then on; a function gives one shape whatever the version, and a caller
 * that ignores the result compiles without a warning. */
static inline int xsNodeSetContent(xmlNodePtr node, const xmlChar *content) {
    xmlNodeSetContent(node, content);
    return 0;
}
static inline xmlNodePtr xsNodeGetPrev(const xmlNode *node) {
    return node != NULL ? node->prev : NULL;
}
static inline xmlNodePtr xsNodeGetLast(const xmlNode *node) {
    return node != NULL ? node->last : NULL;
}
static inline xmlChar *xsNodeGetNsPrefix(const xmlNode *node) {
    return node != NULL && node->ns != NULL && node->ns->prefix != NULL ? xmlStrdup(node->ns->prefix)
                                                                         : NULL;
}
static inline xmlNodePtr xsNodeGetParent(const xmlNode *node) {
    return node != NULL ? node->parent : NULL;
}
static inline xmlDocPtr xsNodeGetDoc(const xmlNode *node) {
    return node != NULL ? node->doc : NULL;
}
static inline int xsNodeGetType(const xmlNode *node) {
    return node != NULL ? (int)node->type : 0;
}
static inline xmlChar *xsNodeGetName(const xmlNode *node) {
    return node != NULL && node->name != NULL ? xmlStrdup(node->name) : NULL;
}
static inline xmlAttrPtr xsNodeGetProperties(const xmlNode *node) {
    return node != NULL && node->type == XML_ELEMENT_NODE ? node->properties : NULL;
}
static inline xmlAttrPtr xsAttrGetNext(const xmlAttr *attr) {
    return attr != NULL ? attr->next : NULL;
}
static inline xmlNsPtr xsNodeGetNsDef(const xmlNode *node) {
    return node != NULL && node->type == XML_ELEMENT_NODE ? node->nsDef : NULL;
}
static inline xmlNsPtr xsNsGetNext(const xmlNs *ns) {
    return ns != NULL ? ns->next : NULL;
}
static inline xmlChar *xsNsGetPrefix(const xmlNs *ns) {
    return ns != NULL && ns->prefix != NULL ? xmlStrdup(ns->prefix) : NULL;
}

#else /* XS_ORACLE */

#include <xs_tree.h>
#include <xs_xslt.h>

#endif /* XS_ORACLE */

/* The library behaves as libxmlsec1 master and has both its API and the newest
 * release's. A scenario only one of the two oracles can run, because master
 * changed the behavior, added the function or removed it, is left out against
 * the other. What it prints is a line starting with "master: " or "release: ",
 * or everything between the BEGIN and END of the build, which the comparison
 * with the other build leaves out. */
#ifdef XS_ORACLE_RELEASE
#define XS_MASTER_BEHAVIOR 0
#else
#define XS_MASTER_BEHAVIOR 1
#endif
#define XS_MASTER_BEGIN() printf("master: {\n")
#define XS_MASTER_END() printf("master: }\n")
#if defined(XS_ORACLE) && !defined(XS_ORACLE_RELEASE)
#define XS_RELEASE_API 0
#else
#define XS_RELEASE_API 1
#endif
#define XS_RELEASE_BEGIN() printf("release: {\n")
#define XS_RELEASE_END() printf("release: }\n")
/* The debug dumps print the fields of the release's structures, some of which
 * master's no longer have, so they are compared with the release's. */
#if XS_RELEASE_API
#define XS_RELEASE_DUMPS(...) \
    do { \
        XS_RELEASE_BEGIN(); \
        __VA_ARGS__; \
        XS_RELEASE_END(); \
        fflush(stdout); \
    } while (0)
#else
#define XS_RELEASE_DUMPS(...) ((void)0)
#endif

/* What 1.3 callers do on the lists of a context, whose type master changed. */
#if XS_RELEASE_API
#define xsTestEnableKeyData(ctx, id) \
    ((void)xmlSecPtrListAdd(&(ctx)->enabledKeyData, (xmlSecPtr)(id)))
#define xsTestEnableTransform(ctx, id) \
    ((void)xmlSecPtrListAdd(&(ctx)->enabledTransforms, (xmlSecPtr)(id)))
/* What the registries hold: lists in the release, sets in master. */
#define xsTestDataCount() xmlSecPtrListGetSize(xmlSecKeyDataIdsGet())
#define xsTestDataRegistered(id) xmlSecKeyDataIdListFind(xmlSecKeyDataIdsGet(), (id))
#define xsTestDataEnabled(id) xmlSecKeyDataIdListFind(xmlSecKeyDataIdsGetEnabled(), (id))
#define xsTestDataByNode(name, ns, usage) \
    xmlSecKeyDataIdListFindByNode(xmlSecKeyDataIdsGet(), (name), (ns), (usage))
#define xsTestDataByHref(href, usage) \
    xmlSecKeyDataIdListFindByHref(xmlSecKeyDataIdsGet(), (href), (usage))
#define xsTestEnabledDataByName(name, usage) \
    xmlSecKeyDataIdListFindByName(xmlSecKeyDataIdsGetEnabled(), (name), (usage))
#define xsTestTransformCount() xmlSecPtrListGetSize(xmlSecTransformIdsGet())
#define xsTestTransformRegistered(id) xmlSecTransformIdListFind(xmlSecTransformIdsGet(), (id))
#define xsTestTransformByHref(href, usage) \
    xmlSecTransformIdListFindByHref(xmlSecTransformIdsGet(), (href), (usage))
/* The function a report names as failed, by the name the library gives it:
 * master's for the lookup of a transform. */
#ifdef XS_ORACLE_RELEASE
#include <string.h>
static inline const char *xsTestReportSubject(const char *subject) {
    if (subject != NULL && strcmp(subject, "xmlSecTransformIdListFindByHref") == 0) {
        return "xmlSecTransformIdsFindByHref";
    }
    return subject;
}
#else
#define xsTestReportSubject(subject) (subject)
#endif
#else

/* The 1.3 API the test programs are written in, over a libxmlsec1 master
 * oracle: master keeps its structures in private headers and has given some
 * functions and fields other names. The library has both names; what it prints
 * through the 1.3 ones is compared with what master prints through its own. */
#include <string.h>

#include <xmlsec/xmlsec.h>
#include <xmlsec/private/base64.h>
#include <xmlsec/private/bn.h>
#include <xmlsec/private/buffer.h>
#include <xmlsec/private/dl.h>
#include <xmlsec/private/errors.h>
#include <xmlsec/private/io.h>
#include <xmlsec/private/keydata.h>
#include <xmlsec/private/keyinfo.h>
#include <xmlsec/private/keymngr.h>
#include <xmlsec/private/keys.h>
#include <xmlsec/private/list.h>
#include <xmlsec/private/nodeset.h>
#include <xmlsec/private/transforms.h>
#include <xmlsec/private/transforms_ctx.h>
#include <xmlsec/private/x509.h>
#include <xmlsec/private/xmldsig.h>
#include <xmlsec/private/xmlenc.h>
#include <xmlsec/private/xmltree.h>

/* Master has one mode for buffers and lists and no initial size. */
#define xmlSecBufferSetDefaultAllocMode(mode, size) xmlSecAllocModeSetDefault(mode)
#define xmlSecTransformKlassGetName xmlSecTransformIdGetName

#define xmlSecBufferEmpty xmlSecBufferClear
#define xmlSecPtrListEmpty xmlSecPtrListClear
#define xmlSecKeyEmpty xmlSecKeyClear
#define xmlSecDSigCtxEnableReferenceTransform xmlSecDSigCtxEnabledReferenceTransformsAdd
#define xmlSecDSigCtxEnableSignatureTransform xmlSecDSigCtxEnabledSignatureTransformsAdd
#define xmlSecKeysMngrAdoptDataStore xmlSecKeysMngrDataStoresAdopt
#define xmlSecKeysMngrGetDataStore xmlSecKeysMngrDataStoresGet

/* The name the library gives the inner function a report of master names: the
 * release's for the copy of a list. */
static inline const char *xsTestReportSubject(const char *subject) {
    if (subject != NULL && strcmp(subject, "xmlSecPtrListCopyAndReplace") == 0) {
        return "xmlSecPtrListCopy";
    }
    return subject;
}

#define xsTestDataCount() xmlSecPtrHashSetGetSize(xmlSecKeyDataIdsGet())
#define xsTestDataRegistered(id) xmlSecPtrHashSetContains(xmlSecKeyDataIdsGet(), (xmlSecPtr)(id))
#define xsTestDataEnabled(id) xmlSecKeyDataIdsIsEnabled(id)
#define xsTestDataByNode(name, ns, usage) xmlSecKeyDataIdsFindByNode((name), (ns), (usage))
#define xsTestDataByHref(href, usage) xmlSecKeyDataIdsFindByHref((href), (usage))
/* Master looks a name up among all the registered klasses. */
static inline xmlSecKeyDataId xsTestEnabledDataByName(const xmlChar *name,
                                                      xmlSecKeyDataUsage usage) {
    xmlSecKeyDataId id = xmlSecKeyDataIdsFindByName(name, usage);
    return id != NULL && xmlSecKeyDataIdsIsEnabled(id) == 1 ? id : NULL;
}
#define xsTestTransformCount() xmlSecPtrHashSetGetSize(xmlSecTransformIdsGet())
#define xsTestTransformRegistered(id) \
    xmlSecPtrHashSetContains(xmlSecTransformIdsGet(), (xmlSecPtr)(id))
#define xsTestTransformByHref(href, usage) xmlSecTransformIdsFindByHref((href), (usage))
#define xsTestEnableKeyData(ctx, id) ((void)xmlSecKeyInfoCtxAddEnabledKeyData((ctx), (id)))
#define xsTestEnableTransform(ctx, id) \
    ((void)xmlSecTransformCtxEnabledTransformsAdd((ctx), (id)))
#endif

/* Registers the ID attributes `ids`, in no namespace, in `doc`. */
#define xsTestAddIDs(doc, ids) ((void)xmlSecAddIDsWithNs((doc), NULL, (ids), NULL))

#endif /* XS_TEST_TREE_H */
