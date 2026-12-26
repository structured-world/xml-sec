# Installing the C Libraries

Two C libraries are installable packages, each with shared and static
libraries, headers, a pkg-config file, a CMake package and license notices:

| Package | Library | Headers | pkg-config / CMake |
| --- | --- | --- | --- |
| `xmlsec1-rs` | libxmlsec1-compatible C interface (`crates/xml-sec-xmlsec1`) | `xmlsec/*.h`, `xs_tree.h`, `xs_xslt.h` in `$includedir/xmlsec1-rs` | `xmlsec1-rs`, target `XmlSec1Rs::xmlsec1-rs` |
| `xml-sec` | clean C API (`crates/xml-sec-capi`) | `xml_sec.h` in `$includedir/xml-sec` | `xml-sec`, target `XmlSec::xml-sec` |
| `xml-sec-fips` | clean C API with the AWS-LC FIPS provider | `xml_sec.h` in `$includedir/xml-sec-fips` | `xml-sec-fips`, target `XmlSecFips::xml-sec-fips` |

## Building and Installing

The packages are built with [cargo-c](https://github.com/lu-zero/cargo-c)
(`cargo install cargo-c`). From the repository root:

```sh
cargo run -p xml-sec-tools -- package xmlsec1-rs --prefix /usr --libdir lib64 --destdir "$DESTDIR"
cargo run -p xml-sec-tools -- package xml-sec --prefix /usr --libdir lib64 --destdir "$DESTDIR"
```

The command runs `cargo cinstall`, so `--prefix`, `--libdir` (relative to the
prefix, for `lib64` or a multiarch directory), `--destdir` (staged installs)
and `--profile` (`release` by default; `dev` for a debug build, installed into
its own prefix) mean what they mean for cargo-c. It then installs what the
current cargo-c release does not write itself: the consumer defines in the
pkg-config file and the CMake package. `--check` builds and runs a consumer of
the installed package through pkg-config and through CMake.

`xml-sec-fips` builds the AWS-LC FIPS module, which needs CMake and Go
([crypto providers](crypto-providers.md)).

## Names and Versions

`xmlsec1-rs` is named apart from upstream libxmlsec1. Its version is the
libxmlsec1 version it implements and reports through `xmlSecCheckVersion`
(1.3.14), and its SONAME carries the major version: `libxmlsec1-rs.so.1`,
`libxmlsec1-rs.1.dylib`, `xmlsec1-rs.dll` with `xmlsec1-rs.dll.lib` (MSVC) or
`xmlsec1-rs.dll.a` (MinGW). `pkg-config --cflags xmlsec1-rs` gives the same
`XMLSEC_*` defines upstream's `xmlsec1.pc` gives for the features this build
has. The clean C API follows its crate version.

The binary interface of `xmlsec1-rs` is not stable yet: it follows the struct
layouts of libxmlsec1's development branch, and they change under the same
SONAME and the same reported version. Compile a program with the headers
installed with the library it runs with, and recompile it whenever that library
is replaced by another build, even one reporting the same version: a program
allocates context structs and reads their fields itself, so with the headers of
another build their size and field offsets can be wrong.

## Next to Upstream libxmlsec1

No installed file of `xmlsec1-rs` has a name upstream libxmlsec1 uses, so both
install into one prefix; a program chooses one through its pkg-config or CMake
name. One process loads only one of them, since both export the `xmlSec`
functions. The package does not take the `libxmlsec1` name: programs built
against upstream libxmlsec1 pass it libxml2 nodes, which this library does
not accept, so they are recompiled against `xmlsec1-rs`
([migration guide](migration-libxmlsec1.md)).

## License Notices

Each package installs into `$datadir/licenses/<package>/` the project's
`LICENSE` and `LICENSE-THIRD-PARTY`, the full notices of the vendored code
`LICENSE-THIRD-PARTY` names (`parser_xmloxide-LICENSE` and the like), the
libxmlsec1 header notice (`Copyright`, for `xmlsec1-rs`) and
`THIRD-PARTY-NOTICES`: every crate the library links, with its license
expression and the license, copyright and notice files it ships.

The static `xmlsec1-rs` CMake target defines `XMLSEC_STATIC=1`, which the
headers need on Windows to link without DLL imports; a pkg-config consumer of
the static library on Windows adds it itself, as with upstream libxmlsec1.
Reinstalling over an earlier installation replaces its CMake package.
