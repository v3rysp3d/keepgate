# keepgate-proxy

The rmcp glue for keepgate: message relay, tool-call mediation and stdio wrapping.

This is an internal crate of [keepgate](https://github.com/v3rysp3d/keepgate), a security gateway for the Model Context Protocol. It is published so that the `keepgate` binary can be installed from crates.io. Its API follows keepgate's needs and makes no stability promise before 1.0; depend on it only if you are prepared to pin the exact version.

Documentation: <https://docs.rs/keepgate-proxy>. What keepgate does and does not protect against: the [README](https://github.com/v3rysp3d/keepgate#readme) and [SECURITY.md](https://github.com/v3rysp3d/keepgate/blob/main/SECURITY.md).

Licence: Apache-2.0.
