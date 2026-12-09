/* The XSLT transform and its security preferences as a libxmlsec1 caller
 * uses them: the preferences set before and while the library runs, and the
 * transform read from transform elements and run over a node set and over
 * octets. Built against the libxmlsec1 oracle and against this crate, both
 * must print the same results and statuses. */

#include <stdio.h>
#include <string.h>

#include "tree.h"
#include <xmlsec/xmlsec.h>
#include <xmlsec/xmltree.h>
#include <xmlsec/transforms.h>
#include <xmlsec/nodeset.h>
#include <xmlsec/buffer.h>

#define DSIG "http://www.w3.org/2000/09/xmldsig#"
#define XSL "http://www.w3.org/1999/XSL/Transform"
#define TRANSFORM "<ds:Transform Algorithm='http://www.w3.org/TR/1999/REC-xslt-19991116'>"
#define EXC_C14N "<ds:Transform Algorithm='http://www.w3.org/2001/10/xml-exc-c14n#'/>"

static const char document[] =
    "<root xmlns='urn:t' xmlns:t='urn:t'>"
    "<item v='1'>one</item><item v='2'>two</item>"
    "<ds:Signature xmlns:ds='" DSIG "'>"
    /* text output: the item values joined */
    "<g1>" TRANSFORM
    "<xsl:stylesheet version='1.0' xmlns:xsl='" XSL "' xmlns:t='urn:t'>"
    "<xsl:output method='text'/>"
    "<xsl:template match='/'><xsl:for-each select='//t:item'>"
    "<xsl:value-of select='@v'/>=<xsl:value-of select='.'/>;</xsl:for-each></xsl:template>"
    "</xsl:stylesheet></ds:Transform></g1>"
    /* XML output, canonicalized after the transform */
    "<g2>" TRANSFORM
    "<xsl:stylesheet version='1.0' xmlns:xsl='" XSL "' xmlns:t='urn:t'>"
    "<xsl:template match='/'><list><xsl:for-each select='//t:item'>"
    "<v n='{@v}'><xsl:value-of select='.'/></v></xsl:for-each></list></xsl:template>"
    "</xsl:stylesheet></ds:Transform>" EXC_C14N "</g2>"
    /* two stylesheet elements */
    "<g3>" TRANSFORM
    "<xsl:stylesheet version='1.0' xmlns:xsl='" XSL "'/>"
    "<xsl:stylesheet version='1.0' xmlns:xsl='" XSL "'/>"
    "</ds:Transform></g3>"
    /* no stylesheet at all */
    "<g4>" TRANSFORM "</ds:Transform></g4>"
    "</ds:Signature>"
    "</root>";

static void result(const char *label, xmlSecTransformCtxPtr ctx, int ret) {
    printf("%s: ret=%d status=%d", label, ret, ctx->status);
    if (ret == 0 && ctx->result != NULL) {
        printf(" [%.*s]", (int)xmlSecBufferGetSize(ctx->result), (const char *)xmlSecBufferGetData(ctx->result));
    }
    printf("\n");
}

/* Reads the transforms of group `name`, then runs them over the document's
 * node set and, when `octets` is given, over those octets. */
static void group(xmlDocPtr doc, const char *name, const char *octets) {
    xmlSecTransformCtxPtr ctx = xmlSecTransformCtxCreate();
    xmlNodePtr node = xmlSecFindNode(xsDocGetRootElement(doc), BAD_CAST name, BAD_CAST "urn:t");
    xmlSecNodeSetPtr nodes;
    int ret = xmlSecTransformCtxNodesListRead(ctx, node, xmlSecTransformUsageDSigTransform);
    printf("%s read: %d\n", name, ret);
    if (ret == 0) {
        nodes = xmlSecNodeSetGetChildren(doc, NULL, 1, 0);
        ret = xmlSecTransformCtxXmlExecute(ctx, nodes);
        result(name, ctx, ret);
        xmlSecNodeSetDestroy(nodes);
    }
    xmlSecTransformCtxDestroy(ctx);
    if (ret == 0 && octets != NULL) {
        ctx = xmlSecTransformCtxCreate();
        ret = xmlSecTransformCtxNodesListRead(ctx, node, xmlSecTransformUsageDSigTransform);
        if (ret == 0) {
            ret = xmlSecTransformCtxBinaryExecute(ctx, (const xmlSecByte *)octets, (xmlSecSize)strlen(octets));
        }
        result("octets", ctx, ret);
        xmlSecTransformCtxDestroy(ctx);
    }
}

/* A preference block that forbids every option. */
static xsltSecurityPrefsPtr forbidding(void) {
    xsltSecurityPrefsPtr sec = xsNewSecurityPrefs();
    xsSetSecurityPrefs(sec, XSLT_SECPREF_READ_FILE, xsSecurityForbid);
    xsSetSecurityPrefs(sec, XSLT_SECPREF_WRITE_FILE, xsSecurityForbid);
    xsSetSecurityPrefs(sec, XSLT_SECPREF_CREATE_DIRECTORY, xsSecurityForbid);
    xsSetSecurityPrefs(sec, XSLT_SECPREF_READ_NETWORK, xsSecurityForbid);
    xsSetSecurityPrefs(sec, XSLT_SECPREF_WRITE_NETWORK, xsSecurityForbid);
    return sec;
}

int main(void) {
    xsltSecurityPrefsPtr app = forbidding();
    xsltSecurityPrefsPtr extra = xsNewSecurityPrefs();
    xmlDocPtr doc;
    int unset, unknown, set, null_block;

    /* Each call is its own statement: C leaves the order of a call's
     * arguments unspecified, and a read must follow the write it checks. */
    unset = xsGetSecurityPrefs(extra, XSLT_SECPREF_READ_FILE) == NULL;
    unknown = xsSetSecurityPrefs(extra, (xsltSecurityOption)0, xsSecurityAllow);
    printf("new block: %d %d\n", unset, unknown);
    set = xsSetSecurityPrefs(extra, XSLT_SECPREF_READ_NETWORK, xsSecurityForbid);
    null_block = xsSetSecurityPrefs(NULL, XSLT_SECPREF_READ_FILE, xsSecurityForbid);
    printf("set: %d got forbid: %d null block: %d\n", set,
           xsGetSecurityPrefs(extra, XSLT_SECPREF_READ_NETWORK) == xsSecurityForbid, null_block);
    xsSetDefaultSecurityPrefs(app);
    printf("default before init: %d\n", xsGetDefaultSecurityPrefs() == app);

    printf("init: %d\n", xmlSecInit());
    /* Master installs the library's own block for its lifetime; the release
     * leaves the application's in place. */
#if XS_MASTER_BEHAVIOR
    printf("master: default while initialized: %d\n", xsGetDefaultSecurityPrefs() != app);
#endif
    xmlSecTransformXsltSetDefaultSecurityPrefs(app);
    printf("library block forbids: %d\n",
           xsGetSecurityPrefs(xsGetDefaultSecurityPrefs(), XSLT_SECPREF_READ_FILE) == xsSecurityForbid);
    printf("klass: %s %s %d\n", (const char *)xmlSecTransformXsltId->name,
           (const char *)xmlSecTransformXsltId->href, xmlSecTransformXsltId->usage);

    doc = xsReadMemory(document, (int)strlen(document), "doc.xml", NULL, 0);
    group(doc, "g1", "<root xmlns='urn:t'><item v='7'>seven</item></root>");
    group(doc, "g2", NULL);
    group(doc, "g3", NULL);
    group(doc, "g4", NULL);
    /* Empty octets: libxmlsec1 refuses an empty input. */
    {
        xmlSecTransformCtxPtr ctx = xmlSecTransformCtxCreate();
        xmlNodePtr node = xmlSecFindNode(xsDocGetRootElement(doc), BAD_CAST "g1", BAD_CAST "urn:t");
        int ret = xmlSecTransformCtxNodesListRead(ctx, node, xmlSecTransformUsageDSigTransform);
        if (ret == 0) {
            ret = xmlSecTransformCtxBinaryExecute(ctx, (const xmlSecByte *)"", 0);
        }
        result("empty octets", ctx, ret < 0 ? -1 : ret);
        xmlSecTransformCtxDestroy(ctx);
    }
    xsFreeDoc(doc);

    xmlSecShutdown();
    printf("default after shutdown: %d\n", xsGetDefaultSecurityPrefs() == app);
    xsSetDefaultSecurityPrefs(NULL);
    xsFreeSecurityPrefs(extra);
    xsFreeSecurityPrefs(app);
    printf("done\n");
    return 0;
}
