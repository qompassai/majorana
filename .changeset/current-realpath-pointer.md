---
"majorana": minor
---

Replace the `fleet/current` symlink flip with a plain-text `fleet/CURRENT` pointer file: a flip writes the new generation name to a temp file, fsyncs it, renames it over `CURRENT`, and fsyncs the directory. `seat`, `bench`, and `census` resolve the current generation by strictly parsing `CURRENT` and verifying the named generation directory exists; an unmigrated store (legacy symlink, no `CURRENT`) is refused with a named diagnostic instead of being guessed at.
