/* The big-number API of bn.h as a libxmlsec1 caller uses it: lifetime and
 * data access, string conversions in every base, multiplication, division
 * and addition with their carries, borrows and refusals, the comparisons,
 * and node values in the three formats. Built against the libxmlsec1 oracle
 * and against this crate, both must print the same values, strings, trees
 * and reports. The scenarios master changed since its newest release (the
 * string limits, the canonical zero of a quotient, the null data check of a
 * comparison, how a node value replaces content, the zero prepended before a
 * set top bit) are master's. */

#include <stdio.h>
#include <string.h>

#include "tree.h"
#include <xmlsec/xmlsec.h>
#include <xmlsec/errors.h>
#include <xmlsec/bn.h>
/* The string limits are declared privately, for crypto libraries. */
#define XMLSEC_PRIVATE 1
#include <xmlsec/private.h>

static void record(const char *file, int line, const char *func, const char *object,
                   const char *subject, int reason, const char *msg) {
    (void)file;
    (void)line;
    printf("  report: func=%s obj=%s subj=%s reason=%d msg=[%s]\n", func,
           object != NULL ? object : "(null)", subject != NULL ? subject : "(null)", reason,
           msg != NULL ? msg : "(null)");
}

/* Prints the bytes of `bn` after `label`. */
static void show(const char *label, xmlSecBnPtr bn) {
    xmlSecSize size = xmlSecBnGetSize(bn);
    xmlSecByte *data = xmlSecBnGetData(bn);
    xmlSecSize ii;

    printf("%s: " XMLSEC_SIZE_FMT ":", label, size);
    for (ii = 0; ii < size; ++ii) {
        printf("%02x", data[ii]);
    }
    printf("\n");
}

static void set(xmlSecBnPtr bn, const xmlSecByte *data, xmlSecSize size) {
    if (xmlSecBnSetData(bn, data, size) < 0) {
        printf("set data failed\n");
    }
}

/* Reads `text` in `base` and prints the result and the value. */
static void from_string(xmlSecBnPtr bn, const char *text, xmlSecSize base) {
    int ret = xmlSecBnFromString(bn, BAD_CAST text, base);
    printf("from [%s] base " XMLSEC_SIZE_FMT ": %d\n", text, base, ret);
    if (ret == 0) {
        show("  value", bn);
    }
}

/* Writes `bn` in `base` and prints the string. */
static void to_string(xmlSecBnPtr bn, xmlSecSize base) {
    xmlChar *text = xmlSecBnToString(bn, base);
    printf("to base " XMLSEC_SIZE_FMT ": %s\n", base, text != NULL ? (const char *)text : "(null)");
    if (text != NULL) {
        xsFree(text);
    }
}

static void strings(void) {
    xmlSecBnPtr bn = xmlSecBnCreate(0);
    static const xmlSecByte bytes[] = { 0x00, 0x01, 0xab, 0xff };
    xmlChar *text;

    from_string(bn, "", 10);
    from_string(bn, " \t\r\n", 16);
    from_string(bn, "256", 10);
    from_string(bn, "00ff", 16);
    from_string(bn, "aBcDeF", 16);
    from_string(bn, "1 0 1\n1", 2);
    from_string(bn, "777", 8);
    from_string(bn, "18446744073709551616", 10);
    from_string(bn, "-1", 10);
    from_string(bn, "+1", 10);
    from_string(bn, "12a", 10);
    from_string(bn, "2", 2);
    from_string(bn, "g", 16);
    printf("base 1: %d\n", xmlSecBnFromString(bn, BAD_CAST "1", 1));
    printf("base 17: %d\n", xmlSecBnFromString(bn, BAD_CAST "1", 17));
    printf("null string: %d\n", xmlSecBnFromString(bn, NULL, 10));
    printf("null bn: %d\n", xmlSecBnFromString(NULL, BAD_CAST "1", 10));

    set(bn, bytes, sizeof(bytes));
    to_string(bn, 2);
    to_string(bn, 8);
    to_string(bn, 10);
    to_string(bn, 16);
    show("unchanged", bn);
    text = xmlSecBnToHexString(bn);
    printf("hex: %s\n", (const char *)text);
    xsFree(text);
    text = xmlSecBnToDecString(bn);
    printf("dec: %s\n", (const char *)text);
    xsFree(text);
    printf("hex in: %d\n", xmlSecBnFromHexString(bn, BAD_CAST "0FfE"));
    show("  value", bn);
    printf("dec in: %d\n", xmlSecBnFromDecString(bn, BAD_CAST "65535"));
    show("  value", bn);
    xmlSecBnZero(bn);
    show("zero", bn);
    to_string(bn, 10);
    set(bn, bytes, 1);
    to_string(bn, 16);
    printf("to base 1: %s\n", xmlSecBnToString(bn, 1) == NULL ? "(null)" : "text");
    printf("to base 17: %s\n", xmlSecBnToString(bn, 17) == NULL ? "(null)" : "text");
    printf("to null: %s\n", xmlSecBnToString(NULL, 10) == NULL ? "(null)" : "text");
    xmlSecBnDestroy(bn);
}

#if XS_MASTER_BEHAVIOR
/* A string of `count` copies of `ch`, in `out` of at least `count` + 1 bytes. */
static const char *repeated(char *out, char ch, size_t count) {
    memset(out, ch, count);
    out[count] = '\0';
    return out;
}
#endif

static void limits(void) {
#if XS_MASTER_BEHAVIOR
    /* master reads at most XMLSEC_BN_FROM_STRING_MAX_LEN characters and
     * writes values of at most XMLSEC_BN_TO_STRING_MAX_SIZE bytes. */
    static char text[XMLSEC_BN_FROM_STRING_MAX_LEN + 2];
    static xmlSecByte bytes[XMLSEC_BN_TO_STRING_MAX_SIZE + 1];
    xmlSecBnPtr bn = xmlSecBnCreate(0);
    xmlChar *out;

    XS_MASTER_BEGIN();
    printf("at length: %d\n",
           xmlSecBnFromString(bn, BAD_CAST repeated(text, '1', XMLSEC_BN_FROM_STRING_MAX_LEN), 2));
    printf("  size: " XMLSEC_SIZE_FMT "\n", xmlSecBnGetSize(bn));
    out = xmlSecBnToString(bn, 2);
    printf("  back: %s\n", (out != NULL && strcmp((const char *)out, text) == 0) ? "same" : "differs");
    xsFree(out);
    printf("over length: %d\n",
           xmlSecBnFromString(bn, BAD_CAST repeated(text, '1', XMLSEC_BN_FROM_STRING_MAX_LEN + 1), 2));
    memset(bytes, 0x5a, sizeof(bytes));
    set(bn, bytes, XMLSEC_BN_TO_STRING_MAX_SIZE);
    out = xmlSecBnToHexString(bn);
    printf("at size: " XMLSEC_SIZE_FMT " digits\n", out != NULL ? (xmlSecSize)strlen((const char *)out) : 0);
    xsFree(out);
    set(bn, bytes, sizeof(bytes));
    printf("over size: %s\n", xmlSecBnToHexString(bn) == NULL ? "(null)" : "text");
    xmlSecBnDestroy(bn);
    XS_MASTER_END();
#endif
}

/* Divides `bn` by `divider` and prints the result, the remainder and the
 * quotient. The remainder is read after the call returns: C leaves the order
 * in which a call's arguments are evaluated unspecified. */
static void divide(xmlSecBnPtr bn, int divider) {
    int mod = -1;
    int ret = xmlSecBnDiv(bn, divider, &mod);

    printf("div %d: %d mod %d\n", divider, ret, mod);
    show("  value", bn);
}

static void arithmetic(void) {
    xmlSecBn bn;
    static const xmlSecByte ff[] = { 0xff };
    static const xmlSecByte two_bytes[] = { 0x01, 0x00 };
    static const xmlSecByte padded[] = { 0x00, 0x00, 0x05 };
    static const xmlSecByte large[] = { 0x80, 0x00, 0x00, 0x00 };
    static const xmlSecByte five[] = { 0x05 };
    int mod = -1;

    printf("initialize: %d\n", xmlSecBnInitialize(&bn, 4));
    set(&bn, ff, sizeof(ff));
    printf("mul 2: %d\n", xmlSecBnMul(&bn, 2));
    show("  value", &bn);
    printf("mul 65536: %d\n", xmlSecBnMul(&bn, 65536));
    show("  value", &bn);
    printf("mul 1: %d\n", xmlSecBnMul(&bn, 1));
    show("  value", &bn);
    printf("mul 0: %d\n", xmlSecBnMul(&bn, 0));
    printf("mul -3: %d\n", xmlSecBnMul(&bn, -3));

    set(&bn, two_bytes, sizeof(two_bytes));
    divide(&bn, 2);
    divide(&bn, 3);
    printf("div 0: %d\n", xmlSecBnDiv(&bn, 0, &mod));
    printf("div null mod: %d\n", xmlSecBnDiv(&bn, 2, NULL));
#if XS_MASTER_BEHAVIOR
    /* master keeps a zero quotient as the canonical 0x00 byte and
     * normalizes a division by one. */
    XS_MASTER_BEGIN();
    divide(&bn, 100);
    set(&bn, padded, sizeof(padded));
    divide(&bn, 1);
    XS_MASTER_END();
#endif

    set(&bn, ff, sizeof(ff));
    printf("add 1: %d\n", xmlSecBnAdd(&bn, 1));
    show("  value", &bn);
    printf("add -1: %d\n", xmlSecBnAdd(&bn, -1));
    show("  value", &bn);
    printf("add -255: %d\n", xmlSecBnAdd(&bn, -255));
    show("  value", &bn);
    printf("add 0: %d\n", xmlSecBnAdd(&bn, 0));
    show("  value", &bn);
    printf("add 16909060: %d\n", xmlSecBnAdd(&bn, 16909060));
    show("  value", &bn);
    set(&bn, padded, sizeof(padded));
    printf("add -5 padded: %d\n", xmlSecBnAdd(&bn, -5));
    show("  value", &bn);
    set(&bn, five, sizeof(five));
    printf("add -6: %d\n", xmlSecBnAdd(&bn, -6));
    set(&bn, large, sizeof(large));
    printf("add INT_MIN: %d\n", xmlSecBnAdd(&bn, -2147483647 - 1));
    show("  value", &bn);

    set(&bn, two_bytes, sizeof(two_bytes));
    printf("reverse: %d\n", xmlSecBnReverse(&bn));
    show("  value", &bn);
#if XS_MASTER_BEHAVIOR
    {
        /* master adds the DER zero before a set top bit (X.690 8.3.2). */
        static const xmlSecByte top[] = { 0x80, 0x01 };
        static const xmlSecByte low[] = { 0x7f };

        XS_MASTER_BEGIN();
        set(&bn, top, sizeof(top));
        printf("prepend top: %d\n", xmlSecBnPrependZeroIfMsbSet(&bn));
        show("  value", &bn);
        set(&bn, low, sizeof(low));
        printf("prepend low: %d\n", xmlSecBnPrependZeroIfMsbSet(&bn));
        show("  value", &bn);
        xmlSecBnZero(&bn);
        printf("prepend empty: %d\n", xmlSecBnPrependZeroIfMsbSet(&bn));
        show("  value", &bn);
        XS_MASTER_END();
    }
#endif
    printf("mul null: %d\n", xmlSecBnMul(NULL, 2));
    printf("add null: %d\n", xmlSecBnAdd(NULL, 2));
    xmlSecBnFinalize(&bn);
}

/* Prints the sign of a comparison result, which is memcmp's. */
static const char *sign(int value) {
    return value < 0 ? "<" : (value > 0 ? ">" : "=");
}

static void comparisons(void) {
    xmlSecBnPtr bn = xmlSecBnCreate(4);
    static const xmlSecByte value[] = { 0x00, 0x00, 0x02, 0x01 };
    static const xmlSecByte same[] = { 0x02, 0x01 };
    static const xmlSecByte padded[] = { 0x00, 0x02, 0x01 };
    static const xmlSecByte more[] = { 0x02, 0x02 };
    static const xmlSecByte less[] = { 0x02, 0x00 };
    static const xmlSecByte longer[] = { 0x01, 0x00, 0x00 };
    static const xmlSecByte reversed[] = { 0x01, 0x02, 0x00, 0x00 };

    set(bn, value, sizeof(value));
    printf("compare same: %s\n", sign(xmlSecBnCompare(bn, same, sizeof(same))));
    printf("compare padded: %s\n", sign(xmlSecBnCompare(bn, padded, sizeof(padded))));
    printf("compare more: %s\n", sign(xmlSecBnCompare(bn, more, sizeof(more))));
    printf("compare less: %s\n", sign(xmlSecBnCompare(bn, less, sizeof(less))));
    printf("compare longer: %s\n", sign(xmlSecBnCompare(bn, longer, sizeof(longer))));
    printf("compare empty: %s\n", sign(xmlSecBnCompare(bn, NULL, 0)));
    printf("reverse same: %s\n", sign(xmlSecBnCompareReverse(bn, reversed, sizeof(reversed))));
    printf("reverse more: %s\n", sign(xmlSecBnCompareReverse(bn, more, sizeof(more))));
    printf("reverse less: %s\n", sign(xmlSecBnCompareReverse(bn, padded, sizeof(padded))));
#if XS_MASTER_BEHAVIOR
    /* master refuses a null pointer with a size. */
    XS_MASTER_BEGIN();
    printf("compare null: %d\n", xmlSecBnCompare(bn, NULL, 1));
    printf("reverse null: %d\n", xmlSecBnCompareReverse(bn, NULL, 1));
    XS_MASTER_END();
#endif
    xmlSecBnZero(bn);
    printf("empty compare empty: %s\n", sign(xmlSecBnCompare(bn, NULL, 0)));
    printf("empty compare zero: %s\n", sign(xmlSecBnCompare(bn, padded, 1)));
    printf("compare null bn: %d\n", xmlSecBnCompare(NULL, same, sizeof(same)));
    xmlSecBnDestroy(bn);
}

static xmlDocPtr parse(const char *text) {
    return xsReadMemory(text, (int)strlen(text), "t.xml", NULL, 0);
}

/* Prints `node`'s content, line feeds as "\n". */
static void content(const char *label, xmlNodePtr node) {
    xmlChar *text = xsNodeGetContent(node);
    const xmlChar *cur;

    printf("%s: [", label);
    for (cur = text; (cur != NULL) && (*cur != '\0'); ++cur) {
        if (*cur == '\n') {
            printf("\\n");
        } else {
            putchar(*cur);
        }
    }
    printf("]\n");
    xsFree(text);
}

static void read_node(xmlSecBnPtr bn, const char *xml, xmlSecBnFormat format, int reverse) {
    xmlDocPtr doc = parse(xml);
    int ret = xmlSecBnGetNodeValue(bn, xsDocGetRootElement(doc), format, reverse);

    printf("read %s format %d reverse %d: %d\n", xml, (int)format, reverse, ret);
    if (ret == 0) {
        show("  value", bn);
    }
    xsFreeDoc(doc);
}

static void write_node(xmlSecBnPtr bn, const char *xml, xmlSecBnFormat format, int reverse, int lines) {
    xmlDocPtr doc = parse(xml);
    int ret = xmlSecBnSetNodeValue(bn, xsDocGetRootElement(doc), format, reverse, lines);

    printf("write %s format %d reverse %d lines %d: %d\n", xml, (int)format, reverse, lines, ret);
    content("  content", xsDocGetRootElement(doc));
    show("  value", bn);
    xsFreeDoc(doc);
}

static void nodes(void) {
    xmlSecBnPtr bn = xmlSecBnCreate(0);
    static const xmlSecByte bytes[] = { 0x01, 0x02, 0xfe };
    xmlDocPtr doc;

    read_node(bn, "<v>AQL+</v>", xmlSecBnBase64, 0);
    read_node(bn, "<v>AQL+</v>", xmlSecBnBase64, 1);
    read_node(bn, "<v>\n  AQ\n  L+\n</v>", xmlSecBnBase64, 0);
    read_node(bn, "<v></v>", xmlSecBnBase64, 0);
    read_node(bn, "<v> 1 02 fe </v>", xmlSecBnHex, 0);
    read_node(bn, "<v>66302</v>", xmlSecBnDec, 0);
    read_node(bn, "<v>66302</v>", xmlSecBnDec, 1);
    read_node(bn, "<v></v>", xmlSecBnHex, 0);
    read_node(bn, "<v>xyz</v>", xmlSecBnHex, 0);
    read_node(bn, "<v>12</v>", (xmlSecBnFormat)7, 0);

    set(bn, bytes, sizeof(bytes));
    write_node(bn, "<v/>", xmlSecBnBase64, 0, 0);
    write_node(bn, "<v/>", xmlSecBnHex, 0, 0);
    write_node(bn, "<v/>", xmlSecBnDec, 0, 0);
    write_node(bn, "<v/>", xmlSecBnHex, 1, 0);
    set(bn, bytes, sizeof(bytes));
#if XS_MASTER_BEHAVIOR
    /* master replaces the node's content in every format, between line
     * feeds when asked, and checks the format before reversing. */
    XS_MASTER_BEGIN();
    write_node(bn, "<v>old</v>", xmlSecBnBase64, 0, 0);
    write_node(bn, "<v>old</v>", xmlSecBnHex, 0, 1);
    write_node(bn, "<v>old</v>", xmlSecBnBase64, 0, 1);
    write_node(bn, "<v>old</v>", (xmlSecBnFormat)7, 1, 0);
    doc = parse("<v>old</v>");
    printf("blob hex: %d\n",
           xmlSecBnBlobSetNodeValue(bytes, sizeof(bytes), xsDocGetRootElement(doc), xmlSecBnHex, 0, 1));
    content("  content", xsDocGetRootElement(doc));
    printf("blob dec reverse: %d\n",
           xmlSecBnBlobSetNodeValue(bytes, sizeof(bytes), xsDocGetRootElement(doc), xmlSecBnDec, 1, 0));
    content("  content", xsDocGetRootElement(doc));
    printf("blob empty: %d\n",
           xmlSecBnBlobSetNodeValue(NULL, 0, xsDocGetRootElement(doc), xmlSecBnBase64, 0, 0));
    content("  content", xsDocGetRootElement(doc));
    xsFreeDoc(doc);
    XS_MASTER_END();
#endif
    doc = parse("<v/>");
    printf("blob base64: %d\n",
           xmlSecBnBlobSetNodeValue(bytes, sizeof(bytes), xsDocGetRootElement(doc), xmlSecBnBase64, 0, 0));
    content("  content", xsDocGetRootElement(doc));
    printf("blob null: %d\n",
           xmlSecBnBlobSetNodeValue(NULL, 2, xsDocGetRootElement(doc), xmlSecBnHex, 0, 0));
    printf("blob null node: %d\n", xmlSecBnBlobSetNodeValue(bytes, sizeof(bytes), NULL, xmlSecBnHex, 0, 0));
    printf("read null node: %d\n", xmlSecBnGetNodeValue(bn, NULL, xmlSecBnHex, 0));
    printf("write null bn: %d\n", xmlSecBnSetNodeValue(NULL, xsDocGetRootElement(doc), xmlSecBnHex, 0, 0));
    xsFreeDoc(doc);
    xmlSecBnDestroy(bn);
}

int main(void) {
    xmlSecErrorsSetCallback(record);
    strings();
    limits();
    arithmetic();
    comparisons();
    nodes();
    printf("done\n");
    return 0;
}
