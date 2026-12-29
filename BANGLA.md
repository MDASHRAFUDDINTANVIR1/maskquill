# Bangladesh mobile number formats

[Quick start](README.md#quick-start) · [Coverage](README.md#coverage) · [Test cases](redact.test.ts)

MaskQuill compares mobile numbers after converting Bengali digits to ASCII, removing supported spaces and hyphens, and stripping the country prefix. This happens only during matching. The surrounding text stays intact.

## One contact, three formats

| Input in a single message | Output |
| --- | --- |
| `01700-000000` | `[PHONE_1]` |
| `+880 1700 000000` | `[PHONE_1]` |
| `017 0000 0000` | `[PHONE_1]` |
| `MQ-01700-000000` | `MQ-01700-000000` |

The last example looks like an order code. Review identifiers carefully because this rule can also skip a real number attached to a label by a hyphen.

## Try it locally

Run `npm run demo -- support` with Node.js 24 or later. The sample includes two forms of the same mobile number and one email address. Expect three matches and two unique labels.

The matcher checks number patterns only. It cannot verify ownership or whether a number is active.
