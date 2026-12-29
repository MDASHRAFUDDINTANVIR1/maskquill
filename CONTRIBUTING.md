# Contributing to MaskQuill

A short, invented example of a missed match is a useful first contribution. Write reports, documentation, code comments and demo text in English. Use Unicode escapes for non-ASCII digit fixtures.

## Report a matching issue

[Open an issue](https://github.com/MDASHRAFUDDINTANVIR1/maskquill/issues/new) with the Node version, synthetic input, expected result and actual result. Replace every identifying detail before posting. For a possible vulnerability see [SECURITY.md](SECURITY.md).

## Send a patch

1. Fork the repository and create a branch for one change.
2. Run `npm test` on Node.js 24 or later. No dependencies are needed.
3. Add a test that demonstrates the problem and a nearby case that should be left alone.
4. Update the matcher and its coverage notes. Run `npm test` and `npm run demo`.
5. Open a pull request explaining the change, possible false matches and test results.

Keep the core offline and free of telemetry. Never attach customer logs, live credentials or real support conversations. Review ideas respectfully and explain objections with reproducible examples.
