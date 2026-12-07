# keepgate-detect

Pure checks on what passes through keepgate: path and URL validators, schema validation, injection rules and secret detectors.

This is an internal crate of [keepgate](https://github.com/v3rysp3d/keepgate), a security gateway for the Model Context Protocol. It is published so that the `keepgate` binary can be installed from crates.io. Its API follows keepgate's needs and makes no stability promise before 1.0; depend on it only if you are prepared to pin the exact version.

Documentation: <https://docs.rs/keepgate-detect>. What keepgate does and does not protect against: the [README](https://github.com/v3rysp3d/keepgate#readme) and [SECURITY.md](https://github.com/v3rysp3d/keepgate/blob/main/SECURITY.md).

Licence: Apache-2.0.
