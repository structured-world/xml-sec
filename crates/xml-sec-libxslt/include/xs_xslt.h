/*
 * The XSLT security preferences of the libxmlsec1 surface: our own types
 * and functions shaped like libxslt's security.h, exported under the `xs`
 * prefix where libxslt has `xslt`.
 *
 * A program written against libxslt ports by renaming these calls
 * (xsltFoo -> xsFoo); the types and option names stay libxslt's. The
 * library reads no file or URL for a stylesheet, which is what a block that
 * forbids every option asks for: libxmlsec1 installs such a block for its
 * XSLT transform. xsltSecurityPrefsPtr is incomplete: C code never reads its
 * fields.
 */
#ifndef XS_XSLT_H
#define XS_XSLT_H

#ifdef __cplusplus
extern "C" {
#endif

/* The same declarations as libxslt's, kept out when its headers are
 * already included. */
#ifndef __XML_XSLT_INTERNALS_H__
typedef struct _xsltTransformContext xsltTransformContext;
typedef xsltTransformContext *xsltTransformContextPtr;
#endif /* __XML_XSLT_INTERNALS_H__ */

#ifndef __XML_XSLT_SECURITY_H__
typedef struct _xsltSecurityPrefs xsltSecurityPrefs;
typedef xsltSecurityPrefs *xsltSecurityPrefsPtr;

/* The kinds of access a stylesheet may ask for, libxslt's values. */
typedef enum {
    XSLT_SECPREF_READ_FILE = 1,
    XSLT_SECPREF_WRITE_FILE,
    XSLT_SECPREF_CREATE_DIRECTORY,
    XSLT_SECPREF_READ_NETWORK,
    XSLT_SECPREF_WRITE_NETWORK
} xsltSecurityOption;

/* A check of a path or URL: 0 forbids and any other value allows, as in
 * libxslt, so -1 (an error) allows the read too; a check that must refuse on
 * an error returns 0. The context is always NULL, so a check cannot tell a
 * stylesheet module load from a runtime document() read. */
typedef int (*xsltSecurityCheck)(xsltSecurityPrefsPtr sec, xsltTransformContextPtr ctxt,
                                 const char *value);
#endif /* __XML_XSLT_SECURITY_H__ */

/* A new block that restricts nothing, or NULL when memory is exhausted. */
xsltSecurityPrefsPtr xsNewSecurityPrefs(void);
/* Releases a block; NULL is ignored. */
void xsFreeSecurityPrefs(xsltSecurityPrefsPtr sec);
/* Sets the check of an option; a NULL check leaves it unrestricted. Returns
 * 0, or -1 for a NULL block or an unknown option. */
int xsSetSecurityPrefs(xsltSecurityPrefsPtr sec, xsltSecurityOption option, xsltSecurityCheck func);
/* The check of an option, NULL when it is unrestricted. */
xsltSecurityCheck xsGetSecurityPrefs(xsltSecurityPrefsPtr sec, xsltSecurityOption option);
/* Makes a block the application-wide default; the pointer is kept. */
void xsSetDefaultSecurityPrefs(xsltSecurityPrefsPtr sec);
/* The application-wide default block, NULL when none was set. */
xsltSecurityPrefsPtr xsGetDefaultSecurityPrefs(void);
/* The check that allows every access: returns 1. */
int xsSecurityAllow(xsltSecurityPrefsPtr sec, xsltTransformContextPtr ctxt, const char *value);
/* The check that forbids every access: returns 0. */
int xsSecurityForbid(xsltSecurityPrefsPtr sec, xsltTransformContextPtr ctxt, const char *value);

#ifdef __cplusplus
}
#endif

#endif /* XS_XSLT_H */
