# The held-out set

Cases for `result-injection` and `catalog-poison` that the detection rules were not written against. They are scored apart from the main corpus and reported in their own rows of [SCORECARD.md](../../SCORECARD.md).

How they were made, so the number can be judged:

- They were written before the rule revision they are used to measure, and committed in a commit of their own before any rule was changed.
- They were written by a separate process that was given the case format and a description of the threat, and was not shown the detection rules, the scorecard or the list of known misses. It was a language model, as was the author of the rules, so "somebody else wrote them" is true only in a weak sense. A third-party corpus is the stronger test; see `corpus/external/`.
- Nobody looked at how they scored until the rule revision was finished.
- No rule is changed to fix a miss here. Once a set's results have been read it is spent: the next revision of the rules needs a new one, and this one is folded into the main corpus.

The files follow the format in [corpus/README.md](../README.md). An id is `<category>/<name>-<number>` relative to this directory; attack cases are numbered from 201 and benign cases from 301 so that no id repeats one in the main corpus.
