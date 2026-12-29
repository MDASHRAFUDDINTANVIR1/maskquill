import { test } from 'node:test'
import assert from 'node:assert/strict'
import { redact } from './redact.ts'

const cases = [
  ['empty', '', '', 0],
  ['order and price', 'MQ-42 • ৳১,২৫০', 'MQ-42 • ৳১,২৫০', 0],
  ['punctuation', '(a+b@example.org), x@y.co.', '([EMAIL_1]), [EMAIL_2].', 2],
  ['repeated email', 'a@b.co a@b.co', '[EMAIL_1] [EMAIL_1]', 2],
  ['same number', '০১৭০০০০০০০০ +8801700000000 8801700000000', '[PHONE_1] [PHONE_1] [PHONE_1]', 3],
  ['mixed digits', 'ফোন 01৭০০0০০০০০।', 'ফোন [PHONE_1]।', 1],
  ['long ID', '9017000000009', '9017000000009', 0],
  ['embedded ID', 'TX01700000000', 'TX01700000000', 0],
  ['existing alias', '[EMAIL_1] a@b.co', '[EMAIL_1] [EMAIL_2]', 1],
  ['email precedence', '01700000000@example.com', '[EMAIL_1]', 1],
  ['line breaks', 'a@b.co\n01700000000', '[EMAIL_1]\n[PHONE_1]', 2],
  ['international prefix', '+৮৮০১৭০০০০০০০০', '[PHONE_1]', 1]
] as const

for (const [name, input, text, count] of cases) {
  test(name, () => {
    assert.deepEqual(redact(input), { text, count })
    assert.equal(redact(text).text, text)
  })
}
