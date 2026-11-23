# Provenance and release review

This project was initially designed by studying [lad1337/esp-hole](https://github.com/lad1337/esp-hole) at commit `4672e534910c44d85a7a6c1760688615b53df6da`. Its protocol and implementation influenced the current generator. The project no longer requires compatibility with that firmware. No upstream C source files were identified in this repository during the initial review, but a complete line-by-line provenance audit has not been performed; do not describe the work as clean-room development.

The generator implements FNV-1a 64-bit in Python, a published algorithm described in the [FNV Internet-Draft](https://www.ietf.org/archive/id/draft-eastlake-fnv-35.html). Tests use known answers for short standard inputs. The current manifest, sorted 64-bit encoding, parser behavior, ignored-host list, numerical limits and earlier tests were informed by the original project. Distinctive upstream canary strings and domain-specific test vectors have been replaced. These changes alone do not establish that all concerns are resolved.

Before distributing a release:

- Review the parser, data structures, documentation, assets, history and tests for expressive copying and establish the origin of similarities. Obtain a written grant or license for any material that needs it. In particular, do not port original firmware source without permission or another valid basis.
- Define a project-owned protocol and its fixtures with explicit versioning before implementing the ESPHome node. Existing format number 1 and current storage limits are provisional; do not claim original-firmware compatibility.
- Audit all third-party lists, dependencies, icons and container images. [HaGeZi](https://github.com/hagezi/dns-blocklists) states its lists are GPL-3.0; consider obligations for downloaded, modified and distributed lists and generated hash artifacts in the intended deployment. Do not assume hashing removes those obligations. Record notices and sources as required.
- Have the appropriate rights holder choose and add a project license after reviewing contributors and third-party material. No project license is declared by this document.
- Obtain legal advice appropriate to the distribution and jurisdiction when needed. This file is an engineering record, not a legal determination.
