# Code Factory

Before you say code work is done:

1. Call `factory.audit_file` with every file you changed.
2. Fix each new finding with severity `error`, or tell the user why it is a false positive.
3. Give the result for each file. Quote `source_sha256` so it is clear which version was checked.

This check covers syntax, known security patterns and credentials. No findings does not prove the change is correct. Still run the project's tests.
