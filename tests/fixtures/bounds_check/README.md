# Bounds-Check Fixture

This fixture provides a small code-only patch with no CVE metadata. The before
binary copies an externally supplied length into a fixed-size stack buffer. The
after binary rejects lengths larger than the destination.

Build both binaries with:

```sh
make -C tests/fixtures/bounds_check
```

Generated binaries are test artifacts and must not be committed.
