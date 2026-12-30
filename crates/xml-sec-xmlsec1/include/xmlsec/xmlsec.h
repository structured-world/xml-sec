/**
 * XML Security Library (http://www.aleksey.com/xmlsec).
 *
 * This is free software; see the Copyright file in the source distribution for precise wording.
 *
 * Copyright (C) 2002-2026 Aleksey Sanin <aleksey@aleksey.com>. All Rights Reserved.
 */
#ifndef XMLSEC_XMLSEC_H
#define XMLSEC_XMLSEC_H

/**
 * @defgroup xmlsec_core XML Security Core Library
 * @brief API reference for the xmlsec core library.
 */

#include <xs_tree.h>
#include <stdint.h>
#include <stddef.h>

#include <xmlsec/version.h>
#include <xmlsec/platforms.h>
#include <xmlsec/strings.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * @defgroup xmlsec_core_helpers XML Security Init/Shutdown
 * @ingroup xmlsec_core
 * @brief Library initialization, shutdown, configuration, and other helper functions and macros.
 * @{
 */

/**
 * @brief Marks a function as deprecated.
 */
#if !defined(XMLSEC_DEPRECATED)
#  if !defined(IN_XMLSEC) && !defined(IN_XMLSEC_CRYPTO)
#    if defined(__GNUC__) || defined(__clang__)
#      define XMLSEC_DEPRECATED __attribute__((deprecated))
#    elif defined(_MSC_VER)
#      define XMLSEC_DEPRECATED __declspec(deprecated)
#    else /* !defined(__GNUC__) && !defined(__clang__) && !defined(_MSC_VER) */
/* No deprecation attribute is available for this compiler; XMLSEC_DEPRECATED is a no-op. */
#      define XMLSEC_DEPRECATED
#    endif /* defined(__GNUC__) || defined(__clang__) */
#  else  /* !defined(IN_XMLSEC) && !defined(IN_XMLSEC_CRYPTO) */
#    define XMLSEC_DEPRECATED
#  endif /* !defined(IN_XMLSEC) && !defined(IN_XMLSEC_CRYPTO) */
#endif /* !defined(XMLSEC_DEPRECATED) */

/**
 * @brief Marks a struct member as deprecated. Not supported on MSVC because
 * it requires the attribute BEFORE the member declaration, which is not compatible
 * with the current usage.
 */
#ifndef XMLSEC_DEPRECATED_MEMBER
#  if !defined(IN_XMLSEC) && !defined(IN_XMLSEC_CRYPTO)
#   if (__GNUC__ * 100 + __GNUC_MINOR__) >= 301
#     define XMLSEC_DEPRECATED_MEMBER __attribute__((deprecated))
#   elif defined(__clang__)
#     define XMLSEC_DEPRECATED_MEMBER __attribute__((deprecated))
#   else /* !GNUC && !CLANG*/
#     define XMLSEC_DEPRECATED_MEMBER
#   endif /* !GNUC && !CLANG */
#  else  /* !defined(IN_XMLSEC) && !defined(IN_XMLSEC_CRYPTO) */
#   define XMLSEC_DEPRECATED_MEMBER
#  endif /* !defined(IN_XMLSEC) && !defined(IN_XMLSEC_CRYPTO) */
#endif /* XMLSEC_DEPRECATED_MEMBER */

/******************************************************************************
 *
 * Basic types to make ports to exotic platforms easier
 *
 *****************************************************************************/
/**
 * @brief Void pointer.
 */
typedef void*                                   xmlSecPtr;


/**
 * @brief The printf format specifier for size_t.
 * @details The only reason we need this is that MinGW doesn't recognize "%zu"
 * despite the fact that MSVC runtime supports it for 10+ years.
 */
#if defined(__MINGW64__)
#define XMLSEC_SIZE_T_FMT                      "%llu"
#elif defined(__MINGW32__)
#define XMLSEC_SIZE_T_FMT                      "%lu"
#else /* !defined(__MINGW64__) && !defined(__MINGW32__) */
#define XMLSEC_SIZE_T_FMT                      "%zu"
#endif /* defined(__MINGW64__) */

/**
 * @brief Size of something.
 */
typedef size_t                                  xmlSecSize;

/**
 * @brief The minimum value of #xmlSecSize (0).
 */
#define XMLSEC_SIZE_MIN                         ((xmlSecSize)0)
/**
 * @brief The maximum value of #xmlSecSize.
 */
#define XMLSEC_SIZE_MAX                         SIZE_MAX
/**
 * @brief The printf format specifier for #xmlSecSize.
 */
#define XMLSEC_SIZE_FMT                         XMLSEC_SIZE_T_FMT

/**
 * @brief One byte.
 */
typedef unsigned char                           xmlSecByte;

/******************************************************************************
 *
 * Forward declarations
 *
 *****************************************************************************/
typedef struct _xmlSecKeyData                   xmlSecKeyData, *xmlSecKeyDataPtr;
typedef struct _xmlSecKeyDataStore              xmlSecKeyDataStore, *xmlSecKeyDataStorePtr;
typedef struct _xmlSecKeyInfoCtx                xmlSecKeyInfoCtx, *xmlSecKeyInfoCtxPtr;
typedef struct _xmlSecKey                       xmlSecKey, *xmlSecKeyPtr;
typedef struct _xmlSecKeyStore                  xmlSecKeyStore, *xmlSecKeyStorePtr;
typedef struct _xmlSecKeysMngr                  xmlSecKeysMngr, *xmlSecKeysMngrPtr;
typedef struct _xmlSecTransform                 xmlSecTransform, *xmlSecTransformPtr;
typedef struct _xmlSecTransformCtx              xmlSecTransformCtx, *xmlSecTransformCtxPtr;

#ifndef XMLSEC_NO_XMLDSIG
typedef struct _xmlSecDSigCtx                   xmlSecDSigCtx, *xmlSecDSigCtxPtr;
#endif /* XMLSEC_NO_XMLDSIG */

#ifndef XMLSEC_NO_XMLENC
typedef struct _xmlSecEncCtx                    xmlSecEncCtx, *xmlSecEncCtxPtr;
#endif /* XMLSEC_NO_XMLENC */

XMLSEC_EXPORT int                               xmlSecInit              (void);
XMLSEC_EXPORT int                               xmlSecShutdown          (void);
XMLSEC_EXPORT const xmlChar *                   xmlSecGetDefaultCrypto  (void);

/* xmlSecSetExternalEntityLoader is not offered: the library loads no external entity. */
XMLSEC_EXPORT xmlSecSize                        xmlSecStrlen            (const xmlChar * str);
XMLSEC_EXPORT xmlChar *                         xmlSecPrintfOneString   (const xmlChar* tmpl,
                                                                         const xmlChar* str);



/******************************************************************************
 *
 * Version checking
 *
 *****************************************************************************/
/**
 * @brief Checks if the loaded library version exactly matches.
 * @details Macro. Returns 1 if the loaded xmlsec library version exactly matches
 * the one used to compile the caller, 0 if it does not.
 */
#define xmlSecCheckVersionExact()       \
    xmlSecCheckVersionExt(XMLSEC_VERSION_MAJOR, XMLSEC_VERSION_MINOR, XMLSEC_VERSION_SUBMINOR, xmlSecCheckVersionExactMatch)

/**
 * @brief Checks if the loaded library has the caller's minor version, at the same or a later subminor.
 * @details Macro. Compares version numbers only, not struct layouts: rebuild the caller with the library it runs against. Returns 1 if the loaded xmlsec library has the major and minor version, and at least the subminor version, of
 * the one used to compile the caller, 0 if it does not.
 */
#define xmlSecCheckVersion()    \
    xmlSecCheckVersionExt(XMLSEC_VERSION_MAJOR, XMLSEC_VERSION_MINOR, XMLSEC_VERSION_SUBMINOR, xmlSecCheckVersionABICompatible)

/**
 * @brief The xmlsec library version mode.
 */
typedef enum {
    xmlSecCheckVersionExactMatch = 0,  /**< the version should match exactly. */
    xmlSecCheckVersionABICompatible  /**< the major and minor versions should match exactly and the library subminor version should be greater than or equal to the required one; struct layouts are not compared. */
} xmlSecCheckVersionMode;

XMLSEC_EXPORT int       xmlSecCheckVersionExt   (int major,
                                                 int minor,
                                                 int subminor,
                                                 xmlSecCheckVersionMode mode);

/** @} */ /* xmlsec_core_helpers */

/* Declared in this header since libxmlsec1 1.4; the 1.3 declarations above
 * and in the other headers stay as they are. */
/**
 * @brief The memory allocation mode.
 * @details The memory allocation mode (used by xmlSecBuffer and xmlSecPtrList).
 */
typedef enum {
    xmlSecAllocModeExact = 0,   /**< the memory allocation mode that minimizes total allocated memory size. */
    xmlSecAllocModeDouble,      /**< the memory allocation mode that tries to minimize the number of malloc calls. */
    xmlSecAllocModeOneAndHalf,  /**< the memory allocation mode that grows by half of the current size. */
    xmlSecAllocModeInvalid = -1 /**< no allocation mode. */
} xmlSecAllocMode;
typedef struct _xmlSecBuffer                                    xmlSecBuffer,
                                                                *xmlSecBufferPtr;
typedef struct _xmlSecKeyReq                    xmlSecKeyReq, *xmlSecKeyReqPtr;
/**
 * @brief The X.509 key data value.
 */
typedef struct _xmlSecKeyX509DataValue                  xmlSecKeyX509DataValue, *xmlSecKeyX509DataValuePtr;
#ifndef XMLSEC_NO_XMLDSIG
typedef struct _xmlSecDSigReferenceCtx          xmlSecDSigReferenceCtx,
                                                *xmlSecDSigReferenceCtxPtr;
#endif /* ifndef XMLSEC_NO_XMLDSIG */
XMLSEC_EXPORT xmlSecAllocMode xmlSecAllocModeGetDefault(void);
XMLSEC_EXPORT xmlSecSize xmlSecAllocModeGrowSize(xmlSecAllocMode allocMode, xmlSecSize size, xmlSecSize minDelta, xmlSecSize maxDelta);
XMLSEC_EXPORT void xmlSecAllocModeSetDefault(xmlSecAllocMode allocMode);
#ifndef XMLSEC_NO_CRYPTO_DYNAMIC_LOADING
XMLSEC_EXPORT int xmlSecCryptoDLLoadLibrary(const xmlChar* crypto);
#endif /* ifndef XMLSEC_NO_CRYPTO_DYNAMIC_LOADING */

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* XMLSEC_XMLSEC_H */
