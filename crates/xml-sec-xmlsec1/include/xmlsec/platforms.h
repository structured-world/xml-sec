/* The platform macros under the name libxmlsec1 1.4 gives their header, and
 * the ones it added. */
#ifndef XMLSEC_PLATFORMS_H
#define XMLSEC_PLATFORMS_H

#include <xmlsec/exports.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/* Declared in this header since libxmlsec1 1.4; the 1.3 declarations above
 * and in the other headers stay as they are. */
#if !defined(XMLSEC_ATTRIBUTE_UNUSED)
#if defined(__has_attribute)
#if __has_attribute(unused)
# define XMLSEC_ATTRIBUTE_UNUSED __attribute__((unused))
#endif /* if __has_attribute(unused) */
#endif /* if defined(__has_attribute) */
#if !defined(XMLSEC_ATTRIBUTE_UNUSED)
# define XMLSEC_ATTRIBUTE_UNUSED
#endif /* if !defined(XMLSEC_ATTRIBUTE_UNUSED) */
#endif /* if !defined(XMLSEC_ATTRIBUTE_UNUSED) */
#if !defined(XMLSEC_DEPRECATED)
#if !defined(IN_XMLSEC) && !defined(IN_XMLSEC_CRYPTO)
#if defined(_MSC_VER)
# define XMLSEC_DEPRECATED __declspec(deprecated)
#elif defined(__has_attribute)
#if __has_attribute(deprecated)
# define XMLSEC_DEPRECATED __attribute__((deprecated))
#endif /* if __has_attribute(deprecated) */
#endif /* if defined(_MSC_VER) */
#endif /* if !defined(IN_XMLSEC) && !defined(IN_XMLSEC_CRYPTO) */
#if !defined(XMLSEC_DEPRECATED)
# define XMLSEC_DEPRECATED
#endif /* if !defined(XMLSEC_DEPRECATED) */
#endif /* if !defined(XMLSEC_DEPRECATED) */
#if !defined(XMLSEC_DEPRECATED_MEMBER)
#if !defined(IN_XMLSEC) && !defined(IN_XMLSEC_CRYPTO)
#if defined(__has_attribute)
#if __has_attribute(deprecated)
# define XMLSEC_DEPRECATED_MEMBER __attribute__((deprecated))
#endif /* if __has_attribute(deprecated) */
#endif /* if defined(__has_attribute) */
#endif /* if !defined(IN_XMLSEC) && !defined(IN_XMLSEC_CRYPTO) */
#if !defined(XMLSEC_DEPRECATED_MEMBER)
# define XMLSEC_DEPRECATED_MEMBER
#endif /* if !defined(XMLSEC_DEPRECATED_MEMBER) */
#endif /* if !defined(XMLSEC_DEPRECATED_MEMBER) */
#if !defined(XMLSEC_FUNCTION)
#if defined(_MSC_VER) && (_MSC_VER >= 1300)
# define XMLSEC_FUNCTION __FUNCTION__
#elif defined(__GNUC__)
# define XMLSEC_FUNCTION __func__
#else
# define XMLSEC_FUNCTION ""
#endif /* if defined(_MSC_VER) && (_MSC_VER >= 1300) */
#endif /* if !defined(XMLSEC_FUNCTION) */
#if !defined(XMLSEC_PRINTF_ATTRIBUTE)
#if defined(__has_attribute)
#if __has_attribute(format)
# define XMLSEC_PRINTF_ATTRIBUTE(string_index, first_to_check) __attribute__ ((format (printf, string_index, first_to_check)))
#endif /* if __has_attribute(format) */
#endif /* if defined(__has_attribute) */
#if !defined(XMLSEC_PRINTF_ATTRIBUTE)
# define XMLSEC_PRINTF_ATTRIBUTE(string_index, first_to_check)
#endif /* if !defined(XMLSEC_PRINTF_ATTRIBUTE) */
#endif /* if !defined(XMLSEC_PRINTF_ATTRIBUTE) */
#if !defined(XMLSEC_UNREFERENCED)
#define XMLSEC_UNREFERENCED(param) ((void)(param))
#endif /* if !defined(XMLSEC_UNREFERENCED) */

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_PLATFORMS_H */
