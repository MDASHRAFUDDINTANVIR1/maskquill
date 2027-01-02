import { isIP } from 'node:net'

// Require explicit context on the same line. Bare numbers often identify orders.
const otpLabel = String.raw`(?:otp(?:[ \t_-]+code)?|one[ \t-]+time[ \t-]+(?:password|code)|(?:verification|login)[ \t_-]+code)`
const otpDigits = String.raw`[0-9\u09e6-\u09ef]{4,8}`
const otpAfterLabel = new RegExp(
  String.raw`(?<![\p{L}\p{M}\p{N}_])(${otpLabel}(?:[ \t]+is)?(?:[ \t]*[:=][ \t]*|[ \t]+))${otpDigits}(?![\p{L}\p{M}\p{N}_-]|[./]\p{N})`, 'giu'
)
const otpBeforeLabel = new RegExp(
  String.raw`(?<![\p{L}\p{M}\p{N}_./-])${otpDigits}([ \t]+is[ \t]+your[ \t]+${otpLabel})(?![\p{L}\p{M}\p{N}_])`, 'giu'
)

// Bound header decoding and keep sentence punctuation outside the token.
const jwt = /(?<![\w.-])([A-Za-z0-9_-]{1,4096})\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*(?![\w-]|\.[\w-])/g

function hasJwtHeader(encoded: string): boolean {
  try {
    const header = JSON.parse(Buffer.from(encoded, 'base64url').toString('utf8'))
    return typeof header?.alg === 'string' && header.alg.trim().length > 0
  } catch {
    return false
  }
}

// Require one consistent separator. Skip compact IDs and slices of longer runs.
const macAddress = /(?<![\p{L}\p{M}\p{N}_.-])(?<!\b[a-f0-9]{2}:)(?:[a-f0-9]{2}([:-])(?:[a-f0-9]{2}\1){4}[a-f0-9]{2}|(?:[a-f0-9]{4}\.){2}[a-f0-9]{4})(?![\p{L}\p{M}\p{N}_:-]|\.[\p{L}\p{N}_])/giu

// Find bounded candidates only. Let Node validate octets and IPv6 compression.
const ipv4 = String.raw`(?:\d{1,3}\.){3}\d{1,3}`
const ipv6 = String.raw`[a-fA-F0-9]{0,4}:[a-fA-F0-9:]{0,38}:(?:${ipv4}|[a-fA-F0-9]{0,4})`
const ipAddress = new RegExp(
  String.raw`\[(${ipv6})\]|(?<![\p{L}\p{M}\p{N}_.])(?<!::)(${ipv6}|${ipv4})(?![\p{L}\p{M}\p{N}_]|\.[\p{L}\p{N}_])`, 'gu'
)

// The prototype handles common ASCII addresses and common BD mobile numbers.
// Reject partial hits inside longer identifiers and international email addresses.
const email = /(?<![\p{L}\p{M}\p{N}._%+@-])[a-z0-9_%+-]+(?:[.'][a-z0-9_%+-]+)*@(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}(?![\p{L}\p{M}\p{N}_@-]|\.[\p{L}\p{N}])/iu
// Accept 5+6, 5+3+3 and 3+4+4 groupings without joining lines or table columns.
// Avoid consuming the numeric part of hyphenated identifiers such as MQ-01700-000000.
const phone = /(?<![\p{L}\p{M}\p{N}_+])(?<![\p{L}\p{M}\p{N}_]-)(?:\+?[8\u09ee][8\u09ee][ -]?)?[0\u09e6][ -]?[1\u09e7][3-9\u09e9-\u09ef](?:[0-9\u09e6-\u09ef]{2}[ -]?[0-9\u09e6-\u09ef]{3}[ -]?[0-9\u09e6-\u09ef]{3}|[ -][0-9\u09e6-\u09ef]{4}[ -][0-9\u09e6-\u09ef]{4})(?!-?[\p{L}\p{M}\p{N}_])/u
// Match a labelled assignment as a unit so embedded emails cannot split its value.
// Keep horizontal whitespace and delimiters. Never cross a line to find a value.
const field = /(?<![\p{L}\p{M}\p{N}_])(["']?(?:[a-z0-9_-]{1,64}[_-])?(?:password|api[ _-]?key|access[ _-]?token)["']?[ \t]*[:=][ \t]*)/iu
const literal = /"(?:\\[^\r\n]|[^"\\\r\n])*"|'(?:\\[^\r\n]|[^'\\\r\n])*'|(?!["'])[^\s,;]+/u
// Keep the scheme visible and stop at the surrounding JSON or shell quote.
const auth = /(?<![\p{L}\p{M}\p{N}_])((?:proxy-)?authorization["']?[ \t]*[:=][ \t]*["']?(?:bearer|basic)[ \t]+)([^\s"',;]+)/iu
// Match userinfo before email or phone rules can consume part of the URI.
// Stop at the authority boundary and keep encoded characters opaque.
const database = /(?<![\w+.-])((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\/)([^\s/?#@"<>]+)@(?=[^\s/?#@"'<>])/iu
// Keep raw delimiters and encoding intact. Decode only names for comparison.
const urlQuery = /(?<![\w+.-])(?:https?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\/[^\s?#"'<>]*\?[^\s#"'<>]*/iu
const commonSecret = /^(?:password|pwd|pass|token|(?:access|refresh)[_-]?token|api[_-]?key|(?:client[_-]?)?secret)$/i
const databaseSecret = /^(?:user(?:name)?|sslpassword)$/i
const webSecret = /^(?:code|id[_-]?token|session(?:[_-]?id)?|sig(?:nature)?|x-(?:amz|goog)-signature)$/i

// Accept compact numbers, groups of four with a short final group, and 4-6-5.
// Keep the match bounded and avoid taking a slice of a longer identifier.
const card = /(?<![\p{L}\p{M}\p{N}_+])(?<![\p{L}\p{M}\p{N}_]-)(?:\d{13,19}|\d{4}(?:[ -]\d{4}){2}[ -](?:\d{4}[ -]\d{1,3}|\d{1,4})|\d{4}[ -]\d{6}[ -]\d{5})(?!-?[\p{L}\p{M}\p{N}_])/gu

function passesLuhn(digits: string): boolean {
  let sum = 0
  let double = false
  for (let i = digits.length - 1; i >= 0; i--) {
    let digit = Number(digits[i])
    if (double) digit *= 2
    sum += digit > 9 ? digit - 9 : digit
    double = !double
  }
  return sum % 10 === 0
}

function isSensitiveName(name: string, specific: RegExp): boolean {
  try {
    const decoded = decodeURIComponent(name)
    return commonSecret.test(decoded) || specific.test(decoded)
  } catch {
    return false
  }
}

const emptySummary = {
  email: 0, phone: 0, privateKey: 0, jsonField: 0, environment: 0,
  cookie: 0, databaseCredentials: 0, authorization: 0, labelledSecret: 0,
  queryParameter: 0, jwt: 0, card: 0, ip: 0, mac: 0, otp: 0
}

export type RedactionCategory = keyof typeof emptySummary
export type RedactionOptions = { disable?: readonly RedactionCategory[] }

function buildMatchers(disabled: ReadonlySet<RedactionCategory>) {
  // A never-matching prefix keeps capture positions stable while allowing
  // other rules to find matches inside a disabled field.
  const rule = (name: RedactionCategory, source: string) =>
    disabled.has(name) ? '(?!)' + source : source
  const candidates = new RegExp([
    rule('authorization', auth.source),
    rule('labelledSecret', field.source + '(' + literal.source + ')'),
    rule('email', '(' + email.source + ')'),
    rule('phone', phone.source),
    rule('databaseCredentials', database.source),
  ].join('|'), 'giu')
  const withQueries = new RegExp('(' + urlQuery.source + ')|' + candidates.source, 'giu')
  return { candidates, withQueries }
}

const defaultMatchers = buildMatchers(new Set<RedactionCategory>())

// Limit whole-line matching to conventional uppercase environment assignments.
const envAssignment = /^([ \t]*(?:export[ \t]+)?([A-Z_][A-Z0-9_]*)[ \t]*=[ \t]*)([^\r\n]*)/gm
const envSecret = /(?:^|_)(?:PASSWORD|PASSWD|SECRET|TOKEN|API_KEY|SECRET_KEY|PRIVATE_KEY|SIGNING_KEY|ACCESS_KEY_ID|SECRET_ACCESS_KEY)$/

const jsonSecret = /^(?:id[_-]?token|session[_-]?id|private[_-]?key|secret[_-]?key|credentials|pin|otp)$/i

// Validate first, then splice the original text to preserve duplicate keys,
// whitespace, escapes and the exact spelling of unrelated numbers.
function maskJson(input: string, enabled: boolean) {
  const unchanged = { text: input, count: 0, valid: false }
  if (!/^\s*[\[{]/.test(input)) return unchanged
  try {
    JSON.parse(input)
  } catch {
    return unchanged
  }

  if (!enabled) return { ...unchanged, valid: true }
  const tokens = /"(?:\\.|[^"\\])*"|[{}[\]:]|[^\s,{}[\]:"]+/g
  const parts: string[] = []
  let cursor = 0
  let sensitive = false
  let depth = 0
  let count = 0
  for (const match of input.matchAll(tokens)) {
    const value = match[0]
    const opens = value === '{' || value === '['
    if (depth) {
      if (opens) depth++
      if (value === '}' || value === ']') depth--
      if (!depth) cursor = match.index + 1
      continue
    }
    if (value === ':') continue
    if (!sensitive) {
      if (value.startsWith('"') && /^\s*:/.test(input.slice(match.index + value.length))) {
        const name = JSON.parse(value)
        sensitive = commonSecret.test(name) || jsonSecret.test(name)
      }
      continue
    }
    sensitive = false
    if (['null', 'true', 'false', '""', '"[REDACTED]"'].includes(value)) continue
    parts.push(input.slice(cursor, match.index), '"[REDACTED]"')
    count++
    if (opens) depth = 1
    else cursor = match.index + value.length
  }
  if (!count) return { ...unchanged, valid: true }
  parts.push(input.slice(cursor))
  return { text: parts.join(''), count, valid: true }
}

function maskLiteral(raw: string): string {
  const quote = raw.startsWith('"') || raw.startsWith("'") ? raw[0] : ''
  const inner = quote ? raw.slice(1, -1) : raw
  if (!inner || inner === '[REDACTED]') return raw
  return quote + '[REDACTED]' + quote
}

// Preserve mailbox spelling and tags. Fold only the domain for alias lookup.
function emailKey(address: string): string {
  const [mailbox, domain] = address.split('@')
  return mailbox + '@' + domain.toLowerCase()
}

function localNumber(value: string): string {
  return value.replace(/[ -]/g, '')
    .replace(/[\u09e6-\u09ef]/g, digit => String(digit.charCodeAt(0) - 0x09e6))
    .replace(/^\+?88/, '')
}

/** Keep the original two-field result for existing callers. */
export function redact(input: string, options?: RedactionOptions): { text: string; count: number } {
  const { text, count } = redactWithSummary(input, options)
  return { text, count }
}

/** Count masked occurrences by the rule that replaced them in this call. */
export function redactWithSummary(input: string, options: RedactionOptions = {}) {
  const aliases = { EMAIL: new Map<string, string>(), PHONE: new Map<string, string>() }
  const reserved = new Set(input.match(/\[(?:EMAIL|PHONE)_\d+\]/g))
  const next = { EMAIL: 1, PHONE: 1 }
  const summary = { ...emptySummary }
  const disabled = new Set(options.disable)
  for (const category of disabled) {
    if (!Object.hasOwn(summary, category)) throw new TypeError('Unknown redaction category')
  }
  const { candidates, withQueries } = disabled.size ? buildMatchers(disabled) : defaultMatchers

  // Find each matching end marker without decoding the key body.
  const beginKey = /-----BEGIN ((?:(?:RSA|EC|DSA|OPENSSH|ENCRYPTED) )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----/g
  const parts: string[] = []
  let cursor = 0
  let opening: RegExpExecArray | null
  while (!disabled.has('privateKey') && (opening = beginKey.exec(input)) !== null) {
    const closing = '-----END ' + opening[1] + '-----'
    const end = input.indexOf(closing, beginKey.lastIndex)
    parts.push(input.slice(cursor, opening.index), '[REDACTED]')
    summary.privateKey++
    // A truncated paste can still contain sensitive material.
    cursor = end < 0 ? input.length : end + closing.length
    beginKey.lastIndex = cursor
  }
  parts.push(input.slice(cursor))
  const withoutKeys = parts.join('')

  const json = maskJson(withoutKeys, !disabled.has('jsonField'))
  summary.jsonField = json.count
  const withoutEnv = disabled.has('environment') ? json.text : json.text.replace(envAssignment, (line, prefix: string, name: string, body: string) => {
    if (!envSecret.test(name) || !body || body.startsWith('#')) return line
    // A hash inside quotes belongs to the value. Preserve trailing comments.
    const quoted = /^("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*')(?=[ \t]*(?:#|$))/.exec(body)
    const startsQuoted = /^["']/.test(body)
    const end = quoted ? quoted[0].length : startsQuoted ? -1 : body.search(/[ \t]#/)
    const raw = body.slice(0, end < 0 ? body.length : end).trimEnd()
    if (!raw || raw === '[REDACTED]') return line
    const masked = quoted ? maskLiteral(raw) : '[REDACTED]'
    if (masked === raw) return line
    summary.environment++
    return prefix + masked + body.slice(raw.length)
  })

  // Request headers carry multiple cookies. A response sets one cookie per line.
  function maskCookie(pair: string): string {
    const equal = pair.indexOf('=')
    if (equal < 1 || !pair.slice(0, equal).trim()) return pair
    const value = pair.slice(equal + 1)
    const raw = value.trim()
    if (!raw) return pair
    const masked = maskLiteral(raw)
    if (raw === masked) return pair
    summary.cookie++
    return pair.slice(0, equal + 1) + value.replace(raw, masked)
  }

  const withoutCookies = disabled.has('cookie') ? withoutEnv : withoutEnv.replace(
    /^([ \t]*(set-)?cookie[ \t]*:)([^\r\n]*)/gim,
    (_, prefix: string, response: string | undefined, body: string) => {
      if (!response) return prefix + body.split(';').map(maskCookie).join(';')
      const end = body.indexOf(';')
      if (end < 0) return prefix + maskCookie(body)
      return prefix + maskCookie(body.slice(0, end)) + body.slice(end)
    }
  )

  function replaceMatch(
    value: string, header?: string, credential?: string,
    fieldName?: string, literalValue?: string, address?: string,
    scheme?: string, userinfo?: string
  ): string {
    if (scheme && userinfo) {
      if (userinfo === '[REDACTED]') return value
      summary.databaseCredentials++
      return scheme + '[REDACTED]@'
    }
    const prefix = header ?? fieldName
    const raw = credential ?? literalValue
    if (prefix && raw) {
      // The text matcher can include closing braces in an unquoted literal.
      if (json.valid && fieldName && /^(?:null|true|false)[}\]]*$/.test(raw)) return value
      const masked = maskLiteral(raw)
      if (masked !== raw) summary[header ? 'authorization' : 'labelledSecret']++
      return prefix + masked
    }
    const kind = address ? 'EMAIL' : 'PHONE'
    const key = address ? emailKey(address) : localNumber(value)
    const seen = aliases[kind]
    summary[address ? 'email' : 'phone']++
    const prior = seen.get(key)
    if (prior) return prior
    let alias: string
    do {
      alias = '[' + kind + '_' + next[kind]++ + ']'
    } while (reserved.has(alias))
    seen.set(key, alias)
    return alias
  }

  function maskParameter(part: string, specific: RegExp): string {
    const equal = part.indexOf('=')
    if (disabled.has('queryParameter') || equal < 1 || !isSensitiveName(part.slice(0, equal), specific)) {
      return part.replace(candidates, replaceMatch)
    }
    const raw = part.slice(equal + 1)
    if (!raw || raw === '[REDACTED]') return part
    summary.queryParameter++
    return part.slice(0, equal + 1) + '[REDACTED]'
  }

  // Process each query parameter separately so a password cannot swallow later options.
  const maskedInput = withoutCookies.replace(withQueries, (value: string, url: string | undefined, ...groups: (string | undefined)[]) => {
    if (!url) return replaceMatch(value, ...groups)
    const start = url.indexOf('?') + 1
    const base = url.slice(0, start).replace(candidates, replaceMatch)
    const specific = /^https?:/i.test(url) ? webSecret : databaseSecret
    return base + url.slice(start).split('&').map(part => maskParameter(part, specific)).join('&')
  })
  // A secret or contact already masked above counts only once.
  const withoutTokens = disabled.has('jwt') ? maskedInput : maskedInput.replace(jwt, (value, header: string) => {
    if (!hasJwtHeader(header)) return value
    summary.jwt++
    return '[JWT]'
  })
  const withoutCards = disabled.has('card') ? withoutTokens : withoutTokens.replace(card, value => {
    const digits = value.replace(/[ -]/g, '')
    if (/^(.)\1+$/.test(digits) || !passesLuhn(digits)) return value
    summary.card++
    return '[CARD]'
  })
  const withoutIPs = disabled.has('ip') ? withoutCards : withoutCards.replace(ipAddress, (value, bracketed, bare) => {
    if (!isIP(bracketed ?? bare)) return value
    summary.ip++
    return '[IP]'
  })
  const withoutMACs = disabled.has('mac') ? withoutIPs : withoutIPs.replace(macAddress, () => {
    summary.mac++
    return '[MAC]'
  })
  const text = disabled.has('otp') ? withoutMACs : withoutMACs.replace(otpAfterLabel, (_, prefix: string) => {
    summary.otp++
    return prefix + '[OTP]'
  }).replace(otpBeforeLabel, (_, suffix: string) => {
    summary.otp++
    return '[OTP]' + suffix
  })
  const count = Object.values(summary).reduce((total, n) => total + n, 0)
  return { text, count, summary }
}
