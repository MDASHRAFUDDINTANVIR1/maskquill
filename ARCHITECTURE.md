# How matching works

[Overview](README.md) · [Implementation](redact.ts) · [Tests](redact.test.ts)

1. Reserve any existing numbered email and phone labels in the input. Scan private key blocks before other rules. Search for the matching end label, emit one fixed marker and resume after the block. If no matching end exists, consume the remaining input. Mask standalone cookie headers before contact and URL matching so a cookie containing an email or link counts once. Split request cookies at semicolons and each pair at its first equals sign. For Set-Cookie, only the first pair is a cookie. Leave subsequent attributes for the ordinary matching rules.
2. Split HTTP, HTTPS and supported database URLs at the first question mark and their queries at literal ampersands. Decode names only. Check shared credential names plus a list specific to the scheme. For example, `code` is masked in web links and `user` in database links. Replace each recognized nonempty value once. Apply the regular matcher to the base URL, other parameters and surrounding text in order, sharing the same contact labels. A supported database URL consumes its scheme and userinfo through the @ delimiter. Replace the entire userinfo with one marker without decoding it. Continue scanning the remaining text. Bearer and Basic authorization credentials and labelled password, access token and API key values take priority over contact matches inside them. Use a fixed marker to avoid revealing which values repeat. An email match consumes the entire address, so a numeric mailbox stays inside one label.
3. Strip matched spaces and hyphens, convert Bangla phone digits to ASCII and remove the country prefix for comparison. For email, lowercase only the domain for comparison. For example, a@EXAMPLE.com and a@example.com share a label, while A@example.com gets a different one.
4. Reuse an existing label or allocate the next free number for that category.
5. Check remaining three-part token candidates before card and network patterns. Decode at most 4,096 base64url characters from the header and require a nonempty string in `alg`. Replace the entire match with `[JWT]`, including an empty signature when present. Leave the payload and signature undecoded.
6. Scan the remaining text for card numbers. Remove separators for the checksum only. Starting with the second digit from the right, double alternate digits and subtract nine from results above nine. Accept totals divisible by ten, excluding runs of one repeated digit. Replace each match with `[CARD]`. A number inside an already masked email or password contributes no extra match.
7. Find IPv4 and IPv6 candidates in the remaining text. Use `isIP` from `node:net` to check the syntax locally. Replace bracketed IPv6 hosts as a unit to avoid double brackets. A database URL can contribute separate matches for credentials and the host.
8. Match separated MAC addresses after IPv6 so six pairs inside an IPv6 address cannot split it. Require the same separator between all six pairs or accept three dotted groups of four hexadecimal digits. Leave compact identifiers and mixed separators unchanged.
9. Return the rewritten text and match count. The maps stay inside the function call.

## Design limits

The patterns match shapes, not the ownership or validity of an address or phone. Separate calls cannot link a person across messages. JavaScript garbage collection provides no secure-erasure guarantee.

Keep file handling, user interfaces and logging outside the core. When adding a detector, document overlap precedence and include a negative example.
