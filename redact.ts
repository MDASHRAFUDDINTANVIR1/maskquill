// The prototype handles common ASCII addresses and common BD mobile numbers.
// Reject partial hits inside longer identifiers and international email addresses.
const email = /(?<![\p{L}\p{M}\p{N}._%+@-])[a-z0-9_%+-]+(?:[.'][a-z0-9_%+-]+)*@(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}(?![\p{L}\p{M}\p{N}_@-]|\.[\p{L}\p{N}])/iu
// Accept 5+6, 5+3+3 and 3+4+4 groupings without joining lines or table columns.
// Avoid consuming the numeric part of hyphenated identifiers such as MQ-01700-000000.
const phone = /(?<![\p{L}\p{M}\p{N}_+])(?<![\p{L}\p{M}\p{N}_]-)(?:\+?[8৮][8৮][ -]?)?[0০][ -]?[1১][3-9৩-৯](?:[0-9০-৯]{2}[ -]?[0-9০-৯]{3}[ -]?[0-9০-৯]{3}|[ -][0-9০-৯]{4}[ -][0-9০-৯]{4})(?!-?[\p{L}\p{M}\p{N}_])/u
// Match a labelled assignment as a unit so embedded emails cannot split its value.
// Keep horizontal whitespace and delimiters. Never cross a line to find a value.
const field = /(?<![\p{L}\p{M}\p{N}_])(["']?(?:[a-z0-9_-]{1,64}[_-])?(?:password|api[ _-]?key|access[ _-]?token)["']?[ \t]*[:=][ \t]*)/iu
const literal = /"(?:\\[^\r\n]|[^"\\\r\n])*"|'(?:\\[^\r\n]|[^'\\\r\n])*'|(?!["'])[^\s,;]+/u
// Keep the scheme visible and stop at the surrounding JSON or shell quote.
const auth = /(?<![\p{L}\p{M}\p{N}_])((?:proxy-)?authorization["']?[ \t]*[:=][ \t]*["']?(?:bearer|basic)[ \t]+)([^\s"',;]+)/iu
// Match userinfo before email or phone rules can consume part of the URI.
// Stop at the authority boundary and keep encoded characters opaque.
const database = /(?<![\w+.-])((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?):\/\/)([^\s/?#@"<>]+)@(?=[^\s/?#@"'<>])/iu
const candidates = new RegExp([
  auth.source,
  field.source + '(' + literal.source + ')',
  '(' + email.source + ')',
  phone.source,
  database.source,
].join('|'), 'giu')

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
    .replace(/[০-৯]/g, digit => String(digit.charCodeAt(0) - 0x09e6))
    .replace(/^\+?88/, '')
}

/** Assign aliases only for this call. No input or lookup table is persisted. */
export function redact(input: string): { text: string; count: number } {
  const aliases = { EMAIL: new Map<string, string>(), PHONE: new Map<string, string>() }
  const reserved = new Set(input.match(/\[(?:EMAIL|PHONE)_\d+\]/g))
  const next = { EMAIL: 1, PHONE: 1 }
  let count = 0
  const text = input.replace(candidates, (
    value: string, header?: string, credential?: string,
    fieldName?: string, literalValue?: string, address?: string,
    scheme?: string, userinfo?: string
  ) => {
    if (scheme && userinfo) {
      if (userinfo === '[REDACTED]') return value
      count++
      return scheme + '[REDACTED]@'
    }
    const prefix = header ?? fieldName
    const raw = credential ?? literalValue
    if (prefix && raw) {
      const masked = maskLiteral(raw)
      if (masked !== raw) count++
      return prefix + masked
    }
    const kind = address ? 'EMAIL' : 'PHONE'
    const key = address ? emailKey(address) : localNumber(value)
    const seen = aliases[kind]
    count++
    const prior = seen.get(key)
    if (prior) return prior
    let alias: string
    do {
      alias = '[' + kind + '_' + next[kind]++ + ']'
    } while (reserved.has(alias))
    seen.set(key, alias)
    return alias
  })
  return { text, count }
}
