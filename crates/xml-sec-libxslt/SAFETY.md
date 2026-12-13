# Safety of the libxslt-shaped interfaces

`src/ffi.rs` is the crate's only code with `unsafe`. It is the C boundary: it
hands out security preference blocks, reads and writes the blocks C code
passes back, and keeps the application-wide default block.

## What callers guarantee

1. A block passed to a function is null or a live block `xsNewSecurityPrefs`
   returned, released once with `xsFreeSecurityPrefs`, as with libxslt's
   blocks.
2. A block set as the default stays live while it is the default; the
   library keeps the pointer, as libxslt does.
3. A check function passed to `xsSetSecurityPrefs` is null or a function of
   the `xsltSecurityCheck` type.
4. No call changes a block while another thread reads or changes it, as
   libxslt requires of its blocks.

## What the library checks

- A null block and a value that names no `xsltSecurityOption` are refused
  with -1 or null, as libxslt refuses them.
- The default block is kept in an atomic pointer, so setting it while another
  thread reads it is not a data race.
- `check_read` is the only caller of a check function. It calls the
  caller's function from the block it was handed, with the block pointer the
  caller gives it, a null transformation context and a value it built as a
  NUL-terminated string (or null) that outlives the call, as libxslt calls
  it; the function is the caller's (guarantee 3).
