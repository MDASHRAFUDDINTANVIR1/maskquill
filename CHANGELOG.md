# Changelog

## Unreleased

- Allow callers to disable individual redaction categories for one call. All categories remain enabled by default.

- Add `redactWithSummary` and show category counts in the demos. Keep the original `redact` result unchanged.

- Mask labelled one-time codes in sign-in messages while preserving unrelated order numbers.

- Mask sensitive fields in nested JSON objects and arrays, including escaped and duplicate field names.

- Mask sensitive uppercase environment assignments, including exported variables and quoted values in pasted `.env` text.

- Mask private key blocks in pasted text, including incomplete blocks and keys with escaped line breaks.

- Mask values in Cookie and Set-Cookie header lines while keeping cookie names and response settings visible.

- Mask sensitive HTTP and HTTPS query values while preserving parameter order and unrelated settings.

- Mask likely standalone three-part JSON Web Tokens in logs and support messages.

- Mask colon-separated, hyphenated and dotted MAC addresses in network logs.

- Mask IPv4 and IPv6 addresses in text and URLs while preserving ports and paths.

- Mask likely payment card numbers with `[CARD]` after checking the digit pattern and Luhn checksum.

- Add English support, configuration and database demos. Keep regional digit detection and use English throughout the guides.

- Mask sensitive database URL query parameters while keeping other connection settings in order.

- Mask embedded credentials in PostgreSQL, MySQL, MongoDB and Redis URLs.

- Mask labelled access tokens and single-line Bearer and Basic credentials in Authorization and Proxy-Authorization headers.

- Mask labelled password and API key assignments with a fixed marker, preserving quotes and field names.

- Mask complete email addresses with internal apostrophes and reuse labels across domain capitalization changes.

- Recognize common spaced and hyphenated Bangladesh mobile numbers and skip hyphen-linked IDs.

- Added local email and Bangladesh mobile masking with per-call labels.
- Added a support ticket demo and regression tests.
- Documented coverage, privacy boundaries and contribution steps in the project guides.
