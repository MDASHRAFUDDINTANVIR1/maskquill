import { test } from 'node:test'
import assert from 'node:assert/strict'
import { redact } from './redact.ts'

const cases = [
  ['card in receipt', 'Paid (4242 4242 4242 4242).', 'Paid ([CARD]).', 1],
  ['two card formats', '4242424242424242, 4242-4242-4242-4242', '[CARD], [CARD]', 2],
  ['four six five grouping', '3782 822463 10005', '[CARD]', 1],
  ['short card', '4222222222222', '[CARD]', 1],
  ['long card', '4000 0000 0000 0000 006', '[CARD]', 1],
  ['failed checksum', '4242 4242 4242 4243', '4242 4242 4242 4243', 0],
  ['order IDs', 'MQ-4242424242424242 4242424242424242A', 'MQ-4242424242424242 4242424242424242A', 0],
  ['longer run', '42424242424242420000', '42424242424242420000', 0],
  ['placeholder digits', '0000000000000000', '0000000000000000', 0],
  ['separate lines', '4242 4242\n4242 4242', '4242 4242\n4242 4242', 0],
  ['secret and numeric mailbox first', 'password="4242 4242 4242 4242" 4242424242424242@example.com', 'password="[REDACTED]" [EMAIL_1]', 2],
  ['card with phone', '01700-000000 / 4242424242424242', '[PHONE_1] / [CARD]', 2],
  ['existing card marker', '[CARD]', '[CARD]', 0],
  ['whole secret takes precedence', 'password="mysql://db?a=1"', 'password="[REDACTED]"', 1],
  ['preserve options', 'postgres://db/a?password=demo&sslmode=require', 'postgres://db/a?password=[REDACTED]&sslmode=require', 1],
  ['both credential locations', 'mysql://u:p@db/a?user=demo&pwd=sample&port=3306', 'mysql://[REDACTED]@db/a?user=[REDACTED]&pwd=[REDACTED]&port=3306', 3],
  ['encoded key and value', 'mongodb+srv://db/a?%74oken=a%26b%3Dc&n=1', 'mongodb+srv://db/a?%74oken=[REDACTED]&n=1', 1],
  ['repeated names', 'redis://db?Token=a&TOKEN=b#top', 'redis://db?Token=[REDACTED]&TOKEN=[REDACTED]#top', 2],
  ['quoted config', 'URL="rediss://db?api_key=demo&tls=true"', 'URL="rediss://db?api_key=[REDACTED]&tls=true"', 1],
  ['blank and flag', 'mysql://db?password=&token&x=1', 'mysql://db?password=&token&x=1', 0],
  ['already masked query', 'postgres://db?password=[REDACTED]&n=1', 'postgres://db?password=[REDACTED]&n=1', 0],
  ['unrelated names', 'postgres://db?token_count=1&userMode=on&ssl=true', 'postgres://db?token_count=1&userMode=on&ssl=true', 0],
  ['malformed escape', 'mongodb://db?bad%=ok&accessToken=demo==', 'mongodb://db?bad%=ok&accessToken=[REDACTED]', 1],
  ['multiple links', 'redis://db?secret=x mysql://db?clientSecret=y', 'redis://db?secret=[REDACTED] mysql://db?clientSecret=[REDACTED]', 2],
  ['keep contact aliases', 'a@b.co mysql://db?email=a@b.co&username=x@y.co', '[EMAIL_1] mysql://db?email=[EMAIL_1]&username=[REDACTED]', 3],
  ['unrelated URL', 'https://example.org/?user=demo', 'https://example.org/?user=demo', 0],
  ['postgres URI', 'postgres://demo:sample@db.example:5432/shop', 'postgres://[REDACTED]@db.example:5432/shop', 1],
  ['encoded characters', 'postgresql://a%40b:p%2Fq%40x@localhost/app?sslmode=require', 'postgresql://[REDACTED]@localhost/app?sslmode=require', 1],
  ['quoted MySQL config', 'DATABASE_URL="mysql://user:demo@localhost/test"', 'DATABASE_URL="mysql://[REDACTED]@localhost/test"', 1],
  ['mongo replica set', 'mongodb://me:demo@db1,db2/app', 'mongodb://[REDACTED]@db1,db2/app', 1],
  ['mongo SRV', 'mongodb+srv://me:demo@cluster.example/app', 'mongodb+srv://[REDACTED]@cluster.example/app', 1],
  ['password only', 'redis://:sample@127.0.0.1:6379/0', 'redis://[REDACTED]@127.0.0.1:6379/0', 1],
  ['username only', 'rediss://demo@[::1]:6379', 'rediss://[REDACTED]@[::1]:6379', 1],
  ['multiple URLs', 'MYSQL://a:b@host/x postgres://a:b@host/y', 'MYSQL://[REDACTED]@host/x postgres://[REDACTED]@host/y', 2],
  ['no user info', 'postgresql://db.example:5432/app', 'postgresql://db.example:5432/app', 0],
  ['path delimiter', 'mysql://db/app@local', 'mysql://db/app@local', 0],
  ['query delimiter', 'mysql://db?tag=dev@local', 'mysql://db?tag=dev@local', 0],
  ['fragment delimiter', 'redis://db#dev@local', 'redis://db#dev@local', 0],
  ['no cross-line match', 'redis://demo\n@localhost', 'redis://demo\n@localhost', 0],
  ['masked credentials', 'mysql://[REDACTED]@localhost', 'mysql://[REDACTED]@localhost', 0],
  ['contacts beside URL', 'postgres://01700000000:demo@localhost a@b.co', 'postgres://[REDACTED]@localhost [EMAIL_1]', 2],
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
  ['API key with context', 'Sample API key: example', 'Sample API key: [REDACTED]', 1],
  ['secret precedence', 'password=demo@example.com email=a@b.co', 'password=[REDACTED] email=[EMAIL_1]', 2],
  ['field boundary', 'newpassword=ok api_key_count=3', 'newpassword=ok api_key_count=3', 0],
  ['empty assignments', 'password=""\nAPI_KEY=\nnext', 'password=""\nAPI_KEY=\nnext', 0],
  ['existing mask', 'password=[REDACTED]', 'password=[REDACTED]', 0],
  ['adjacent fields', 'password=demo;api_key=demo', 'password=[REDACTED];api_key=[REDACTED]', 2],
  ['no label', 'Please reset your password', 'Please reset your password', 0],
  ['internal apostrophe', "o'neil@example.com", '[EMAIL_1]', 1],
  ['quoted address', "'demo@example.com'", "'[EMAIL_1]'", 1],
  ['apostrophe and tag', "Email d'arcy.dev+shop@mail.example.org\u0964", 'Email [EMAIL_1]\u0964', 1],
  ['domain case', 'a@EXAMPLE.com a@example.COM', '[EMAIL_1] [EMAIL_1]', 2],
  ['mailbox case', 'A@example.com a@example.com', '[EMAIL_1] [EMAIL_2]', 2],
  ['distinct tags', 'a+x@example.com a+y@example.com', '[EMAIL_1] [EMAIL_2]', 2],
  ['reserved email number', "[EMAIL_1] o'neil@EXAMPLE.org o'neil@example.org", '[EMAIL_1] [EMAIL_2] [EMAIL_2]', 2],
  ['invalid dots', 'a..b@example.com', 'a..b@example.com', 0],
  ['local hyphen', '01700-000000', '[PHONE_1]', 1],
  ['same contact across scripts', '\u09e6\u09e7\u09ed\u09e6\u09e6 \u09e6\u09e6\u09e6\u09e6\u09e6\u09e6 / +880 1700 000000 / 01700000000', '[PHONE_1] / [PHONE_1] / [PHONE_1]', 3],
  ['mixed groups', 'Phone +\u09ee\u09ee-\u09e6\u09e7\u09ed\u09e6\u09e6-000-\u09e6\u09e6\u09e6\u0964', 'Phone [PHONE_1]\u0964', 1],
  ['two contacts', '017 0000 0000, 01800 000000', '[PHONE_1], [PHONE_2]', 2],
  ['order code', 'MQ-01700-000000', 'MQ-01700-000000', 0],
  ['order suffix', '01700-000000-TX', '01700-000000-TX', 0],
  ['long group', '01700-0000009', '01700-0000009', 0],
  ['separate lines', '01700\n000000', '01700\n000000', 0],
  ['separate fields', '01700  000000', '01700  000000', 0],
  ['country code', '+88 01700-000000', '[PHONE_1]', 1],
  ['empty', '', '', 0],
  ['order and price', 'MQ-42 • \u09f3\u09e7,\u09e8\u09eb\u09e6', 'MQ-42 • \u09f3\u09e7,\u09e8\u09eb\u09e6', 0],
  ['punctuation', '(a+b@example.org), x@y.co.', '([EMAIL_1]), [EMAIL_2].', 2],
  ['repeated email', 'a@b.co a@b.co', '[EMAIL_1] [EMAIL_1]', 2],
  ['same number', '\u09e6\u09e7\u09ed\u09e6\u09e6\u09e6\u09e6\u09e6\u09e6\u09e6\u09e6 +8801700000000 8801700000000', '[PHONE_1] [PHONE_1] [PHONE_1]', 3],
  ['mixed digits', 'Phone 01\u09ed\u09e6\u09e60\u09e6\u09e6\u09e6\u09e6\u09e6\u0964', 'Phone [PHONE_1]\u0964', 1],
  ['long ID', '9017000000009', '9017000000009', 0],
  ['embedded ID', 'TX01700000000', 'TX01700000000', 0],
  ['existing alias', '[EMAIL_1] a@b.co', '[EMAIL_1] [EMAIL_2]', 1],
  ['email precedence', '01700000000@example.com', '[EMAIL_1]', 1],
  ['line breaks', 'a@b.co\n01700000000', '[EMAIL_1]\n[PHONE_1]', 2],
  ['international prefix', '+\u09ee\u09ee\u09e6\u09e7\u09ed\u09e6\u09e6\u09e6\u09e6\u09e6\u09e6\u09e6\u09e6', '[PHONE_1]', 1]
] as const

for (const [name, input, text, count] of cases) {
  test(name, () => {
    assert.deepEqual(redact(input), { text, count })
    assert.equal(redact(text).text, text)
  })
}

test('English support demo keeps one label per contact', () => {
  assert.deepEqual(redact("Can you check order MQ-42? Call 01700-000000 or email demo@example.com.\nMy international number is +8801700000000."), {
    text: "Can you check order MQ-42? Call [PHONE_1] or email [EMAIL_1].\nMy international number is [PHONE_1].",
    count: 3
  })
})

test('Unicode text around a labelled value stays intact', () => {
  const prefix = '\u09a8\u09ae\u09c1\u09a8\u09be API key: '
  assert.deepEqual(redact(prefix + '\u09aa\u09b0\u09c0\u0995\u09cd\u09b7\u09be'), {
    text: prefix + '[REDACTED]',
    count: 1
  })
})
