# keepgate-classifier

The optional second stage of keepgate's injection scanning: a small, openly licensed prompt-injection classifier, downloaded once by `keepgate model fetch`, verified against SHA-256 digests that are in this crate's source, and run in-process on the CPU. No network is used after the download and no other service is called.

The `keepgate` binary links this crate only when it is built with the `classifier` feature. Without it, and without a `[scan.injection.classifier]` section in the policy, keepgate scans with its rules alone.

This is an internal crate of [keepgate](https://github.com/v3rysp3d/keepgate), a security gateway for the Model Context Protocol. It is published so that the `keepgate` binary can be installed from crates.io. Its API follows keepgate's needs and makes no stability promise before 1.0; depend on it only if you are prepared to pin the exact version.

Documentation: <https://docs.rs/keepgate-classifier>. What the stage catches and misses, measured: [SCORECARD-classifier.md](https://github.com/v3rysp3d/keepgate/blob/main/SCORECARD-classifier.md) and the "Classifier stage" entry in the [corpus history](https://github.com/v3rysp3d/keepgate/blob/main/corpus/README.md#history).

Licence: Apache-2.0. The model is not part of this crate or of keepgate: it is Horizon Labs' `prompt-injection-guard-small`, under Apache-2.0, a fine-tune of mmBERT-small (MIT).
