<p align="center">
  <img src="./maskquill.png" alt="MaskQuill — Hide sensitive data. Preserve the context." width="100%">
</p>

<h1 align="center">MaskQuill</h1>
<p align="center"><strong>Local text masking for AI prompts, support tickets and logs</strong></p>
<p align="center">TypeScript &nbsp; · &nbsp; Node.js 24+ &nbsp; · &nbsp; Zero runtime dependencies &nbsp; · &nbsp; Apache 2.0</p>

**Keep the order number. Mask the phone number.** MaskQuill scans text on your device. It labels repeated contacts consistently and hides supported passwords, access tokens and database credentials.

> [!IMPORTANT]
> **Early prototype.** Review the result before sharing. Names, street addresses and secrets outside supported formats can pass through unchanged. Use synthetic data while evaluating the toolkit.

[Example](#example) · [Quick start](#quick-start) · [Use cases](#use-cases) · [API](#api) · [Coverage](#coverage) · [Privacy](#privacy) · [Roadmap](ROADMAP.md) · [Contribute](CONTRIBUTING.md) · [Phone formats](BANGLA.md)

## Example

A support agent needs help drafting a reply. The ticket mentions the same phone number twice.

**Input** · Synthetic support ticket

```text
Can you check order MQ-42? Call 01700-000000 or email demo@example.com.
My international number is +8801700000000.
```

**Output** · Three matches, two distinct labels

```text
Can you check order MQ-42? Call [PHONE_1] or email [EMAIL_1].
My international number is [PHONE_1].
```

The order reference remains visible. If it could identify a customer, remove it manually.

## Quick start

Install [Node.js 24 or later](https://nodejs.org/) and Git. Run the example directly from the repository. No install step or API key is required.

```sh
git clone https://github.com/MDASHRAFUDDINTANVIR1/maskquill.git
cd maskquill
npm run demo
npm test
```

The default demo prints the masked ticket, `Matches: 3`, and the breakdown of one email and two phone matches. Try two more examples without entering any personal data.

| Command | What to look for |
| --- | --- |
| `npm run demo -- config` | The API key and bearer token disappear. Their labels stay visible. |
| `npm run demo -- database` | Credentials disappear. The database name and SSL setting remain. |

There is no published npm release yet.

## Use cases

| Task | What MaskQuill can help remove | What to check yourself |
| --- | --- | --- |
| Draft an AI prompt from a ticket | Contact emails and supported mobile numbers | Customer names and identifying details |
| Share a log excerpt in a bug report | Repeated email addresses | Tokens, headers, IPs and private URLs |
| Prepare a training example | Phone numbers written with either digit set | Unusual number formats, street addresses and order IDs |

## API

Save this as `try.ts` beside [redact.ts](redact.ts) and run `node try.ts`.

```ts
import { redact } from './redact.ts'

const result = redact('Reply to demo@example.com or demo@example.com.')
console.log(result.text)  // Reply to [EMAIL_1] or [EMAIL_1].
console.log(result.count) // 2
```

`redact(input: string)` returns a new string in `text` and the number of matched occurrences in `count`. A fresh call starts a fresh set of labels. Existing labels such as `[EMAIL_1]` are skipped when assigning new ones.

### Choose which categories to mask

All 15 categories are enabled by default. Pass a `disable` list to `redact` or `redactWithSummary` to change one call. For example, keep a test server address visible while masking a contact email.

~~~ts
import { redactWithSummary } from './redact.ts'

const result = redactWithSummary('192.0.2.8 demo@example.org', {
  disable: ['ip']
})
console.log(result.text)          // 192.0.2.8 [EMAIL_1]
console.log(result.summary.ip)    // 0
console.log(result.summary.email) // 1
~~~

Use the exact summary field names below. Unknown names raise a `TypeError`. Each call starts fresh. TypeScript callers can import the `RedactionOptions` and `RedactionCategory` types.

**Review the output before sharing.** Disabled rules can leave sensitive values visible. Other enabled rules still apply to the same text. For example, disabling `environment` alone can still leave `DB_PASSWORD` masked by `labelledSecret`.

### Count matches by category

Use `redactWithSummary` to see which rules changed the text. The original `redact` function still returns only `text` and `count`.

~~~ts
import { redactWithSummary } from './redact.ts'

const result = redactWithSummary('Order 123456, OTP 4321. Reply to demo@example.org.')
console.log(result.text)          // Order 123456, OTP [OTP]. Reply to [EMAIL_1].
console.log(result.count)         // 2
console.log(result.summary.otp)   // 1
console.log(result.summary.email) // 1
~~~

Each occurrence counts once, even when the same address appears twice. A cookie containing an email counts as a cookie. A masked credentials object counts as one JSON field. The summary contains only numeric counts, including zeros for unused categories. The demo prints only categories with matches.

| Group | Summary fields |
| --- | --- |
| Contacts and devices | `email`, `phone`, `ip`, `mac` |
| Configuration | `privateKey`, `jsonField`, `environment`, `labelledSecret` |
| Requests and connections | `cookie`, `authorization`, `databaseCredentials`, `queryParameter` |
| Tokens and payments | `jwt`, `otp`, `card` |

## Coverage

| Pattern | Current behavior |
| --- | --- |
| One-time codes | Mask 4–8 consecutive digits next to a recognized English label on the same line. |
| JSON fields | Mask recognized secrets in nested objects and arrays while keeping surrounding formatting. |
| Environment variables | Hide values of common uppercase secret names in pasted `.env` lines. |
| Private keys | Replace recognized private key blocks with `[REDACTED]`. |
| HTTP cookies | Hide values in standalone `Cookie` and `Set-Cookie` header lines. |
| Web links | Mask recognized sensitive query values in HTTP and HTTPS URLs. |
| JSON Web Tokens | Replace likely standalone three-part tokens with `[JWT]`. |
| MAC addresses | Replace six hexadecimal pairs separated by colons or hyphens, or three dotted groups of four, with `[MAC]`. |
| IP addresses | Replace IPv4 and IPv6 addresses with `[IP]`. Keep ports, paths and subnet lengths visible. |
| Payment cards | Replace likely card numbers with `[CARD]` when they pass the Luhn checksum. |
| Database URLs | Mask the username and password together in postgres, postgresql, mysql, mongodb, mongodb+srv, redis and rediss URLs. |
| Access tokens | Labelled values such as `access_token=demo`, `APP_ACCESS_TOKEN=demo` and `"accessToken":"demo"`. |
| Authorization headers | `Authorization: Bearer demo` becomes `Authorization: Bearer [REDACTED]`. Basic and Proxy-Authorization are also supported. Review other schemes, standalone tokens and multiline values manually. |
| Passwords and API keys | Single-line assignments such as `password=demo`, `API_KEY: demo` and `"apiKey":"demo"`. Values become `[REDACTED]` without a reusable identifier. |
| Email | Common ASCII addresses, including plus tags and internal apostrophes. Domain case is ignored when assigning labels. Mailbox case and tags stay distinct. |
| Bangladesh mobile | 11 digits starting with 013–019, optionally prefixed by 88 or +88. Examples include 01700-000000, 017 0000 0000 and +880 1700 000000. |
| Digit scripts | Bangla, English and mixed digits normalize to the same mobile number. |
| Unsupported | Unusual phone groupings, repeated spaces, phones attached to identifiers with a hyphen, internationalized emails, arbitrary secrets, PDFs and images. |

A number that looks like a phone may be an unrelated ID. A missed match may still be sensitive. [Read the matching rules](ARCHITECTURE.md) or [inspect the test cases](redact.test.ts).

### One-time codes

When sharing a sign-in message, keep the order reference and hide the verification code.

~~~text
Before   Order 123456, your OTP is 012345.
After    Order 123456, your OTP is [OTP].
~~~

MaskQuill recognizes labels such as `OTP`, `one-time code`, `verification code` and `login code`. It also recognizes phrases like `123456 is your OTP`. Password and JSON rules take priority and may use `[REDACTED]` instead.

Review unlabelled codes, codes split across lines or groups, and codes containing letters manually.

### JSON fields

Paste one complete JSON object or array. For example, a support ticket can include a request body with its page number intact.

~~~json
{"auth":{"clientSecret":"[REDACTED]"},"page":2}
~~~

The rule checks names such as `password`, `apiKey`, `token`, `refresh_token`, `clientSecret`, `privateKey`, `sessionId`, `pin`, `otp` and `credentials`. It replaces a matching string, number, object or array with the string `"[REDACTED]"`. An entire credentials object counts once. Empty strings, nulls and booleans stay unchanged.

Review custom names and JSON embedded in strings manually. Incomplete documents fall back to ordinary text matching. Other text rules still run, so review the output before using it as JSON.

### Environment variables

Paste one assignment per line. MaskQuill keeps ordinary settings visible so someone reviewing the configuration can still check the port or application mode.

~~~text
Before
PORT=8080
export APP_SECRET="demo # value"  # staging
BOT_TOKEN=sample==

After
PORT=8080
export APP_SECRET="[REDACTED]"  # staging
BOT_TOKEN=[REDACTED]
~~~

The rule recognizes uppercase names equal to or ending in an underscore followed by `PASSWORD`, `PASSWD`, `TOKEN`, `SECRET`, `API_KEY`, `SECRET_KEY`, `PRIVATE_KEY`, `SIGNING_KEY`, `ACCESS_KEY_ID` or `SECRET_ACCESS_KEY`.

Review custom names, comments and multiline values manually. MaskQuill processes pasted text without loading your environment or executing shell commands.

### Private keys

MaskQuill looks for matching uppercase `BEGIN` and `END` markers. It replaces the whole block, including both markers, without decoding the key.

~~~text
Before
-----BEGIN PRIVATE KEY-----
synthetic fixture
-----END PRIVATE KEY-----
Service started

After
[REDACTED]
Service started
~~~

Supported labels include `PRIVATE KEY`, `ENCRYPTED PRIVATE KEY`, RSA, EC, DSA and OpenSSH private keys, and `PGP PRIVATE KEY BLOCK`.

**If the matching end marker is missing, MaskQuill hides the rest of the input.** Check the output for missing context. Key material without a recognized opening marker needs manual review. Public keys and certificates are outside this rule.

### HTTP cookies

Share a request or response header while keeping cookie names and settings useful for troubleshooting.

~~~text
Before
Cookie: sid=demo; theme=dark
Set-Cookie: sid=demo; Path=/; Secure; HttpOnly

After
Cookie: sid=[REDACTED]; theme=[REDACTED]
Set-Cookie: sid=[REDACTED]; Path=/; Secure; HttpOnly
~~~

Each nonempty cookie value counts once. Request headers can contain several cookies. Put each response cookie on its own line. Review cookie names, response attributes, combined headers and headers embedded in commands or JSON manually.

### Web links

Keep the page number and section when sharing a troubleshooting link.

~~~text
Before   https://example.org/report?token=demo&page=2#summary
After    https://example.org/report?token=[REDACTED]&page=2#summary
~~~

Recognized names include `token`, `access_token`, `refresh_token`, `id_token`, `api_key`, `password`, `pass`, `pwd`, `secret`, `client_secret`, `session`, `session_id`, `code`, `sig`, `signature`, `X-Amz-Signature` and `X-Goog-Signature`. Names can be percent-encoded or mixed case. Each nonempty occurrence counts separately.

The rule masks every `code` value, including ordinary discount codes. Check relative links, embedded URLs, fragments, paths and custom parameter names manually.

### JSON Web Tokens

A token can appear in a support ticket without an Authorization header. This example uses a synthetic token.

~~~text
Before   session=eyJhbGciOiJkZW1vIn0.e30.demo
After    session=[JWT]
~~~

MaskQuill reads only the encoded header to look for an algorithm name. It never verifies the signature. Existing credential rules still use `[REDACTED]`. Review line-wrapped tokens, five-part tokens and encoded headers longer than 4,096 characters manually.

### MAC addresses

When sharing a router log, hide the device address and keep the event visible.

~~~text
Before   client=02:ab:cd:01:23:45 ip=192.0.2.8 event=connected
After    client=[MAC] ip=[IP] event=connected
~~~

MaskQuill also recognizes `02-AB-CD-01-23-45` and `02ab.cd01.2345`. Check compact values such as `02abcd012345` manually. They can also be ordinary identifiers.

### IP addresses

When sharing a connection error, keep the port and path so someone can reproduce the request.

~~~text
Before   Timeout at https://[2001:db8::1]:8443/status from 192.0.2.8
After    Timeout at https://[IP]:8443/status from [IP]
~~~

Each address counts once. Review the result before sharing. A bare version number such as `1.2.3.4` can look like IPv4. Hostnames and interface names are outside this rule.

### Payment cards

`Paid with 4242 4242 4242 4242` becomes `Paid with [CARD]`.

MaskQuill checks 13–19 ASCII digits written together, in groups of four with a possibly shorter final group, or in a 4–6–5 pattern. Groups can use single spaces or hyphens. Repeated single digits are ignored.

The checksum cannot confirm that a card exists. Some order numbers can pass it too. Review adjacent numbers, unusual spacing, typos, expiry dates and security codes manually.

### Database URLs

~~~text
Before   postgres://demo:sample@db.example:5432/shop
After    postgres://[REDACTED]@db.example:5432/shop
~~~

For example, `mysql://db/shop?password=demo&ssl=true` becomes `mysql://db/shop?password=[REDACTED]&ssl=true`.

Each nonempty sensitive query value counts separately. The matcher recognizes user, username, password, pass, pwd, sslpassword, token, access_token, refresh_token, api_key, secret and client_secret. It accepts mixed case, percent-encoded names and common hyphenated or camelCase variants. It preserves the order of ampersand-separated parameters.

Review the host, database name, unrecognized parameters and fragments before sharing. These may identify private systems or contain other secrets. This rule expects URL-encoded reserved characters in credentials. It does not cover every database connection format.

### Checking configuration snippets

Use quotes around values containing spaces, commas or semicolons. Unquoted values stop at the first of those separators or other whitespace. This rule can miss parts of a secret. Check multiline values, malformed quotes and unlabelled keys manually. The matcher reads text and does not parse a configuration file.

```text
Before   SERVICE_API_KEY=demo-key
After    SERVICE_API_KEY=[REDACTED]
```

## Privacy

The core runs in memory. It makes no network requests, writes no files and returns no lookup table. The demo prints the result to your terminal. Your editor, shell, clipboard and any service you paste into are outside the toolkit's control.

**Can I restore the original text?** The current API discards the mapping after each call. Keep your original separately if you need it.

**Can I use it in a browser?** The current demo runs in Node.js. A review interface is on the [roadmap](ROADMAP.md).

## Project links

[Contribution guide](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Changes](CHANGELOG.md) · [Report a bug](https://github.com/MDASHRAFUDDINTANVIR1/maskquill/issues/new)

Maintained by [Md Ashraf Uddin Tanvir](https://github.com/MDASHRAFUDDINTANVIR1). Licensed under [Apache 2.0](LICENSE).
