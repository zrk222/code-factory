# Security lead labelling (Q7 precision protocol)

Each item is one line of code (marked `>>` in `context`, 30 lines either side) from an open-source project, with every static rule that fired on it: the rule id, its weakness family (CWE) and its message. You do not know which advisory, if any, concerns this project, and you must not try to find out.

Label each item:
- `TP`: the line is on a path where input an attacker could plausibly control reaches an operation of a family named by one of its rules, without an adequate guard, in realistic use of this project.
- `FP`: no such weakness: constant or trusted input, an adequate guard, dead or test-only code, or the rule misread the code.
- `UNCLEAR`: the shown context cannot decide.

Judge each item on its own code. Do not use the web or any file other than the one you are given. Write a JSON array of `{"id", "label", "reason"}` (reason at most 40 words), one element per item, every id exactly once.
