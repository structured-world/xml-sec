# libxslt oracle corpus

`upstream/tests` is the complete test tree of the libxslt oracle, not a
curated fixture subset; `libxslt-fixtures --check` compares it with the
oracle checkout and names the commit it read.
It includes the core `runtest.c` suites, REC/REC2, EXSLT, XSLTMark, DocBook,
multiple-output, XInclude, xmlspec, fuzz inputs, dependencies, and golden files.

`cases.tsv` is generated from the suite directories registered by `runtest.c`.
`files.sha256` accounts for every upstream file and makes accidental corpus
truncation or fixture rewriting visible in CI. The original MIT license is in
`LICENSE`.
