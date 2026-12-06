# Adjudication (Q7 precision protocol)

Two independent reviewers labelled each item below and either disagreed or one said UNCLEAR. Each item has the flagged line (`>>` in `context`), every rule that fired on it, both reviewers' labels and reasons, and, where the file is small enough, the whole file (`full_file`). You do not know which advisory, if any, concerns this project, and you must not try to find out.

Give the final label:
- `TP`: the line is on a path where input an attacker could plausibly control reaches an operation of a family named by one of its rules, without an adequate guard, in realistic use of this project.
- `FP`: no such weakness: constant or trusted input, an adequate guard, dead or test-only code, or the rule misread the code.
- `UNCLEAR`: even the whole file cannot decide.

Weigh the reviewers' reasons as evidence, not votes. Do not use the web or any file other than the one you are given. Write a JSON array of `{"id", "label", "reason"}` (reason at most 60 words), one element per item, every id exactly once.
