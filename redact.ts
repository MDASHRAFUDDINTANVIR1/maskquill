// The prototype handles common ASCII addresses and contiguous BD mobile numbers.
// Reject partial hits inside longer identifiers and international email addresses.
const email = /(?<![\p{L}\p{M}\p{N}._%+@-])[a-z0-9_%+-]+(?:\.[a-z0-9_%+-]+)*@(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}(?![\p{L}\p{M}\p{N}_@-]|\.[\p{L}\p{N}])/iu
const phone = /(?<![\p{L}\p{M}\p{N}_+])(?:\+?[8৮][8৮])?[0০][1১][3-9৩-৯][0-9০-৯]{8}(?![\p{L}\p{M}\p{N}_])/u
const candidates = new RegExp('(' + email.source + ')|' + phone.source, 'giu')

function localNumber(value: string): string {
  return value.replace(/[০-৯]/g, digit => String(digit.charCodeAt(0) - 0x09e6))
    .replace(/^\+?88/, '')
}

/** Assign aliases only for this call. No input or lookup table is persisted. */
export function redact(input: string): { text: string; count: number } {
  const aliases = { EMAIL: new Map<string, string>(), PHONE: new Map<string, string>() }
  const reserved = new Set(input.match(/\[(?:EMAIL|PHONE)_\d+\]/g))
  const next = { EMAIL: 1, PHONE: 1 }
  let count = 0
  const text = input.replace(candidates, (value: string, address?: string) => {
    const kind = address ? 'EMAIL' : 'PHONE'
    const key = address ?? localNumber(value)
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
