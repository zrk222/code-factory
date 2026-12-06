# Confirmed-line labelling (Q8 precision protocol)

Each item is one line of code (marked `>>` in `context`, 30 lines either side) from an open-source project, with the weakness families that reviewers suspected on it (`leads`). You do not know which advisory, if any, concerns this project, which tool or reviewer flagged the line, or how, and you must not try to find out.

Label each item:
- `TP`: the line is on a path where input an attacker could plausibly control reaches an operation of one of the listed families, without an adequate guard, in realistic use of this project.
- `FP`: no such weakness: constant or trusted input, an adequate guard, dead or test-only code, or the suspicion misreads the code.
- `UNCLEAR`: the shown context cannot decide.

Judge each item on its own code. Do not use the web or any file other than the one you are given. Write a JSON array of `{"id", "label", "reason"}` (reason at most 40 words), one element per item, every id exactly once.
