# The held-out set

There is none at the moment.

The first held-out set (76 cases for `result-injection` and `catalog-poison`, ids numbered 201 and up for attacks and 301 and up for benign cases) was written before revision 0.2 of the detection rules and read when that revision was finished. A set whose results have been read is spent, so it was folded into the main corpus at corpus version 0.3; its cases are now under `corpus/result-injection/` and `corpus/catalog-poison/` with their ids unchanged. How it was made and what it measured is in [corpus/README.md](../README.md), History, 0.2.

The next set goes here. The harness runs without one: `cargo scorecard` reports a held-out table only when this directory holds cases.
