import { redactWithSummary } from './redact.ts'

const examples = new Map([
  ['support', "Can you check order MQ-42? Call 01700-000000 or email demo@example.com.\nMy international number is +8801700000000."],
  ['config', 'API_KEY=sample-key\nAuthorization: Bearer example-token'],
  ['database', 'mysql://demo:sample@db.example/shop?password=demo&ssl=true']
])

const selection = process.argv[2] ?? 'support'
const sample = examples.get(selection)

if (sample === undefined) {
  console.error('Choose a demo: support, config or database.')
  process.exitCode = 1
} else {
  const { text, count, summary } = redactWithSummary(sample)
  console.log(text)
  console.log('Matches:', count)
  for (const [category, occurrences] of Object.entries(summary)) {
    if (occurrences) console.log('  ' + category + ':', occurrences)
  }
}
