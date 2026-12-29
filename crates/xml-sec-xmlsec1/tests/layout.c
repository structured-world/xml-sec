/* Prints, one per line, the layout of the xmlsec1 structures this crate
 * creates or reads, as its own headers define them. The crate's tests compile
 * and run it and compare the output with the Rust declarations; the headers
 * themselves are compared with the libxmlsec1 oracle by the header check and
 * with its binary baseline by the C layout test. */

#include <stddef.h>
#include <stdio.h>
#include <xmlsec/xmlsec.h>
#include <xmlsec/buffer.h>
#include <xmlsec/list.h>
#include <xmlsec/nodeset.h>

static const size_t layout[] = {
    sizeof(xmlSecBuffer),
    offsetof(xmlSecBuffer, data),
    offsetof(xmlSecBuffer, size),
    offsetof(xmlSecBuffer, maxSize),
    offsetof(xmlSecBuffer, allocMode),
    offsetof(xmlSecBuffer, flags),
    sizeof(xmlSecAllocMode),
    xmlSecAllocModeExact,
    xmlSecAllocModeDouble,
    xmlSecAllocModeOneAndHalf,
    -(xmlSecAllocModeInvalid),
    sizeof(xmlSecPtrList),
    offsetof(xmlSecPtrList, id),
    offsetof(xmlSecPtrList, data),
    offsetof(xmlSecPtrList, use),
    offsetof(xmlSecPtrList, max),
    offsetof(xmlSecPtrList, allocMode),
    sizeof(struct _xmlSecPtrListKlass),
    offsetof(struct _xmlSecPtrListKlass, name),
    offsetof(struct _xmlSecPtrListKlass, duplicateItem),
    offsetof(struct _xmlSecPtrListKlass, destroyItem),
    offsetof(struct _xmlSecPtrListKlass, debugDumpItem),
    offsetof(struct _xmlSecPtrListKlass, debugXmlDumpItem),
    sizeof(xmlSecNodeSet),
    offsetof(xmlSecNodeSet, nodes),
    offsetof(xmlSecNodeSet, destroyNodes),
    offsetof(xmlSecNodeSet, doc),
    offsetof(xmlSecNodeSet, destroyDoc),
    offsetof(xmlSecNodeSet, type),
    offsetof(xmlSecNodeSet, op),
    offsetof(xmlSecNodeSet, next),
    offsetof(xmlSecNodeSet, prev),
    offsetof(xmlSecNodeSet, reserved),
    xmlSecNodeSetTreeWithoutCommentsInvert,
    xmlSecNodeSetList,
    xmlSecNodeSetUnion,
};

int main(void) {
    size_t index;
    for (index = 0; index < sizeof(layout) / sizeof(layout[0]); index++) {
        printf("%zu\n", layout[index]);
    }
    return 0;
}
