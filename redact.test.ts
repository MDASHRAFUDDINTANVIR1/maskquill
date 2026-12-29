import { test } from 'node:test'
import assert from 'node:assert/strict'
import { redact } from './redact.ts'

const cases = [
  ['bearer header', 'Authorization: Bearer demo.123-xyz', 'Authorization: Bearer [REDACTED]', 1],
  ['basic and tabs', 'authorization:\tbAsIc  demo+/==', 'authorization:\tbAsIc  [REDACTED]', 1],
  ['JSON header', '{"Authorization": "Bearer sample"}', '{"Authorization": "Bearer [REDACTED]"}', 1],
  ['quoted header line', "'Authorization: Bearer sample'", "'Authorization: Bearer [REDACTED]'", 1],
  ['proxy header', 'Proxy-Authorization: Basic sample==', 'Proxy-Authorization: Basic [REDACTED]', 1],
  ['environment token', 'APP_ACCESS_TOKEN=sample==', 'APP_ACCESS_TOKEN=[REDACTED]', 1],
  ['JSON token', '{"accessToken":"demo@example.com"}', '{"accessToken":"[REDACTED]"}', 1],
  ['token and phone', 'access-token: sample; 01700000000', 'access-token: [REDACTED]; [PHONE_1]', 2],
  ['two headers', 'Authorization: Bearer one\r\nAuthorization: Basic two', 'Authorization: Bearer [REDACTED]\r\nAuthorization: Basic [REDACTED]', 2],
  ['no cross-line capture', 'Authorization: Bearer\nKeep this', 'Authorization: Bearer\nKeep this', 0],
  ['no value', 'access_token=""', 'access_token=""', 0],
  ['header already masked', 'Authorization: Bearer [REDACTED]', 'Authorization: Bearer [REDACTED]', 0],
  ['unrelated fields', 'access_token_count=3 reauthorization: Bearer example', 'access_token_count=3 reauthorization: Bearer example', 0],
  ['password assignment', 'password=demo!42', 'password=[REDACTED]', 1],
  ['environment key', 'export SERVICE_API_KEY=demo-key==', 'export SERVICE_API_KEY=[REDACTED]', 1],
  ['quoted spaces', "Password : 'demo phrase'", "Password : '[REDACTED]'", 1],
  ['JSON fields', '{"apiKey":"demo","password":"test"}', '{"apiKey":"[REDACTED]","password":"[REDACTED]"}', 2],
  ['escaped quote', 'password="demo\\" text"', 'password="[REDACTED]"', 1],
  ['key header', 'X-API-Key: demo-token', 'X-API-Key: [REDACTED]', 1],
  ['Bangla context', 'নমুনা API key: পরীক্ষা', 'নমুনা API key: [REDACTED]', 1],
  ['secret precedence', 'password=demo@example.com email=a@b.co', 'password=[REDACTED] email=[EMAIL_1]', 2],
  ['field boundary', 'newpassword=ok api_key_count=3', 'newpassword=ok api_key_count=3', 0],
  ['empty assignments', 'password=""\nAPI_KEY=\nnext', 'password=""\nAPI_KEY=\nnext', 0],
  ['existing mask', 'password=[REDACTED]', 'password=[REDACTED]', 0],
  ['adjacent fields', 'password=demo;api_key=demo', 'password=[REDACTED];api_key=[REDACTED]', 2],
  ['no label', 'Please reset your password', 'Please reset your password', 0],
  ['internal apostrophe', "o'neil@example.com", '[EMAIL_1]', 1],
  ['quoted address', "'demo@example.com'", "'[EMAIL_1]'", 1],
  ['apostrophe and tag', "ইমেইল d'arcy.dev+shop@mail.example.org।", 'ইমেইল [EMAIL_1]।', 1],
  ['domain case', 'a@EXAMPLE.com a@example.COM', '[EMAIL_1] [EMAIL_1]', 2],
  ['mailbox case', 'A@example.com a@example.com', '[EMAIL_1] [EMAIL_2]', 2],
  ['distinct tags', 'a+x@example.com a+y@example.com', '[EMAIL_1] [EMAIL_2]', 2],
  ['reserved email number', "[EMAIL_1] o'neil@EXAMPLE.org o'neil@example.org", '[EMAIL_1] [EMAIL_2] [EMAIL_2]', 2],
  ['invalid dots', 'a..b@example.com', 'a..b@example.com', 0],
  ['local hyphen', '01700-000000', '[PHONE_1]', 1],
  ['same contact across scripts', '০১৭০০ ০০০০০০ / +880 1700 000000 / 01700000000', '[PHONE_1] / [PHONE_1] / [PHONE_1]', 3],
  ['mixed groups', 'ফোন +৮৮-০১৭০০-000-০০০।', 'ফোন [PHONE_1]।', 1],
  ['two contacts', '017 0000 0000, 01800 000000', '[PHONE_1], [PHONE_2]', 2],
  ['order code', 'MQ-01700-000000', 'MQ-01700-000000', 0],
  ['order suffix', '01700-000000-TX', '01700-000000-TX', 0],
  ['long group', '01700-0000009', '01700-0000009', 0],
  ['separate lines', '01700\n000000', '01700\n000000', 0],
  ['separate fields', '01700  000000', '01700  000000', 0],
  ['country code', '+88 01700-000000', '[PHONE_1]', 1],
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
