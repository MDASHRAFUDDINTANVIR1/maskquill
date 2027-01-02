import { test } from 'node:test'
import assert from 'node:assert/strict'
import { redact, redactWithSummary } from './redact.ts'

const testHeader = Buffer.from(JSON.stringify({ alg: 'demo', typ: 'JWT' })).toString('base64url')
const token = testHeader + '.e30.demo_-AA'

const oversized = Buffer.from(JSON.stringify({ alg: 'demo', id: 'x'.repeat(4096) })).toString('base64url') + '.e30.demo'

const cases = [
  ['one time code', 'One-time code is 123456', 'One-time code is [OTP]', 1],
  ['OTP phone precedence', 'OTP: 01700000000', 'OTP: [PHONE_1]', 1],
  ['OTP with leading zero', 'Your OTP is 012345.', 'Your OTP is [OTP].', 1],
  ['short OTP', 'otp: 1234', 'otp: [OTP]', 1],
  ['long OTP', 'OTP_CODE=12345678', 'OTP_CODE=[OTP]', 1],
  ['one-time password', 'One-time password: 321098', 'One-time password: [REDACTED]', 1],
  ['verification code', 'Verification code is: 43210!', 'Verification code is: [OTP]!', 1],
  ['code before label', '123456 is your verification code.', '[OTP] is your verification code.', 1],
  ['code before OTP', '654321 is your OTP', '[OTP] is your OTP', 1],
  ['multiple codes', 'OTP=1234, login code: 456789', 'OTP=[OTP], login code: [OTP]', 2],
  ['regional digits', 'OTP: \u09e7\u09e8\u09e9\u09ea', 'OTP: [OTP]', 1],
  ['mixed digits', 'OTP: 12\u09e9\u09ea56', 'OTP: [OTP]', 1],
  ['OTP inside JSON', '{"otp":123456}', '{"otp":"[REDACTED]"}', 1],
  ['OTP inside password', 'password="OTP is 1234"', 'password="[REDACTED]"', 1],
  ['OTP with order', 'Order 123456, OTP 4321', 'Order 123456, OTP [OTP]', 1],
  ['unlabelled numbers', 'Order 123456, code 4567, 2027-01-02', 'Order 123456, code 4567, 2027-01-02', 0],
  ['OTP length limits', 'OTP 123 and OTP 123456789', 'OTP 123 and OTP 123456789', 0],
  ['OTP identifier', 'TOTP 123456 OTP 123456A', 'TOTP 123456 OTP 123456A', 0],
  ['OTP date and decimal', 'OTP 2027-01-02, OTP 1234.50', 'OTP 2027-01-02, OTP 1234.50', 0],
  ['OTP line break', 'OTP:\n123456', 'OTP:\n123456', 0],
  ['masked OTP', 'OTP: [OTP]', 'OTP: [OTP]', 0],
  ['plain text password remains sensitive', 'password=false, next', 'password=[REDACTED], next', 1],
  ['nested JSON secret', '{"app":{"clientSecret":"demo","port":80}}', '{"app":{"clientSecret":"[REDACTED]","port":80}}', 1],
  ['JSON arrays', '[{"token":"a"},{"refresh_token":"b"}]', '[{"token":"[REDACTED]"},{"refresh_token":"[REDACTED]"}]', 2],
  ['JSON formatting', '{\r\n  "sessionId" :\n "abc" , "n":1.00\r\n}', '{\r\n  "sessionId" :\n "[REDACTED]" , "n":1.00\r\n}', 1],
  ['JSON numeric PIN', '{"pin":1234,"retry":0}', '{"pin":"[REDACTED]","retry":0}', 1],
  ['JSON escaped name', '{"to\\u006ben":"demo"}', '{"to\\u006ben":"[REDACTED]"}', 1],
  ['JSON escaped value', '{"secret":"one\\"two\\\\three"}', '{"secret":"[REDACTED]"}', 1],
  ['JSON duplicate keys', '{"token":"a","token":"b"}', '{"token":"[REDACTED]","token":"[REDACTED]"}', 2],
  ['JSON unrelated fields', '{"tokenCount":5,"publicKey":"demo","code":200}', '{"tokenCount":5,"publicKey":"demo","code":200}', 0],
  ['JSON empty and masked', '{"token":"","secret":"[REDACTED]"}', '{"token":"","secret":"[REDACTED]"}', 0],
  ['JSON contact precedence', '{"secret":"a@example.org","to":"b@example.org"}', '{"secret":"[REDACTED]","to":"[EMAIL_1]"}', 2],
  ['JSON composite value', '{"credentials":[{"token":"demo"},"}"],"ok":true}', '{"credentials":"[REDACTED]","ok":true}', 1],
  ['JSON object value', '{"secret":{"a":[1,2]},"v":3}', '{"secret":"[REDACTED]","v":3}', 1],
  ['JSON text inside a string', '{"message":"\\"token\\":\\"demo\\""}', '{"message":"\\"token\\":\\"demo\\""}', 0],
  ['JSON null and false', '{"token":null,"secret":false}', '{"token":null,"secret":false}', 0],
  ['JSON malformed fallback', '{"note":"a@example.org"', '{"note":"[EMAIL_1]"', 1],
  ['JSON private key field', '{"private_key":"sample","idToken":"t"}', '{"private_key":"[REDACTED]","idToken":"[REDACTED]"}', 2],
  ['dotenv unfinished quote', 'APP_SECRET="sample # still private', 'APP_SECRET=[REDACTED]', 1],
  ['dotenv secret', 'JWT_SECRET=sample', 'JWT_SECRET=[REDACTED]', 1],
  ['dotenv export', '  export CLIENT_SECRET = "demo # value"  # keep', '  export CLIENT_SECRET = "[REDACTED]"  # keep', 1],
  ['dotenv single quotes', "SECRET_KEY='test phrase'", "SECRET_KEY='[REDACTED]'", 1],
  ['dotenv token padding', 'SERVICE_TOKEN=sample== # staging', 'SERVICE_TOKEN=[REDACTED] # staging', 1],
  ['dotenv unquoted spaces', 'DB_PASSWORD=two words', 'DB_PASSWORD=[REDACTED]', 1],
  ['dotenv hash inside value', 'APP_SECRET=one#two', 'APP_SECRET=[REDACTED]', 1],
  ['dotenv cloud credentials', 'AWS_ACCESS_KEY_ID=demo\r\nAWS_SECRET_ACCESS_KEY=sample', 'AWS_ACCESS_KEY_ID=[REDACTED]\r\nAWS_SECRET_ACCESS_KEY=[REDACTED]', 2],
  ['dotenv private key', 'APP_PRIVATE_KEY=fixture', 'APP_PRIVATE_KEY=[REDACTED]', 1],
  ['dotenv masked', 'SECRET=[REDACTED]\nTOKEN="[REDACTED]"', 'SECRET=[REDACTED]\nTOKEN="[REDACTED]"', 0],
  ['dotenv empty', 'TOKEN=\nAPP_SECRET=""\nPORT=3000', 'TOKEN=\nAPP_SECRET=""\nPORT=3000', 0],
  ['dotenv settings', 'NODE_ENV=production\nPORT=8080\nTOKEN_TTL=30\nPUBLIC_KEY=test', 'NODE_ENV=production\nPORT=8080\nTOKEN_TTL=30\nPUBLIC_KEY=test', 0],
  ['dotenv boundary', 'NOTASECRET=public\nAPP_SECRET_FILE=demo', 'NOTASECRET=public\nAPP_SECRET_FILE=demo', 0],
  ['dotenv contact priority', 'BOT_TOKEN=a@example.org\nUSER=b@example.org', 'BOT_TOKEN=[REDACTED]\nUSER=[EMAIL_1]', 2],
  ['dotenv URL priority', 'SESSION_SECRET=https://app.test/?token=x', 'SESSION_SECRET=[REDACTED]', 1],
  ['dotenv duplicate', 'TOKEN=a\nTOKEN=b', 'TOKEN=[REDACTED]\nTOKEN=[REDACTED]', 2],
  ['request cookies', 'Cookie: sid=demo; theme=dark', 'Cookie: sid=[REDACTED]; theme=[REDACTED]', 2],
  ['response attributes', 'Set-Cookie: sid=demo; Path=/; Secure; HttpOnly; SameSite=Lax', 'Set-Cookie: sid=[REDACTED]; Path=/; Secure; HttpOnly; SameSite=Lax', 1],
  ['expiry with comma', 'Set-Cookie: a=x; Expires=Wed, 21 Oct 2037 07:28:00 GMT', 'Set-Cookie: a=[REDACTED]; Expires=Wed, 21 Oct 2037 07:28:00 GMT', 1],
  ['mixed case and spacing', '  cOoKiE:\tsid = x== ;\tb=y ', '  cOoKiE:\tsid = [REDACTED] ;\tb=[REDACTED] ', 2],
  ['quoted cookie', 'Cookie: id="a=b"; blank=""', 'Cookie: id="[REDACTED]"; blank=""', 1],
  ['empty cookie removal', 'Set-Cookie: sid=; Max-Age=0', 'Set-Cookie: sid=; Max-Age=0', 0],
  ['masked cookies', 'Cookie: a=[REDACTED]; b="[REDACTED]"', 'Cookie: a=[REDACTED]; b="[REDACTED]"', 0],
  ['duplicate names', 'Cookie: a=1; a=2', 'Cookie: a=[REDACTED]; a=[REDACTED]', 2],
  ['separate response lines', 'Set-Cookie: id=x\r\nSet-Cookie: id=y\r\nAccept: text/plain', 'Set-Cookie: id=[REDACTED]\r\nSet-Cookie: id=[REDACTED]\r\nAccept: text/plain', 2],
  ['empty header', 'Cookie:\nnext=demo', 'Cookie:\nnext=demo', 0],
  ['unrelated header', 'X-Cookie: id=demo', 'X-Cookie: id=demo', 0],
  ['ordinary prose', 'Recipe for a cookie: time=12', 'Recipe for a cookie: time=12', 0],
  ['contact in cookie', 'Cookie: id=a@example.org\nb@example.org', 'Cookie: id=[REDACTED]\n[EMAIL_1]', 2],
  ['cookie URL', 'Cookie: last=https://example.org/?token=demo', 'Cookie: last=[REDACTED]', 1],
  ['cookie and authorization', 'Cookie: sid=x\nAuthorization: Bearer sample', 'Cookie: sid=[REDACTED]\nAuthorization: Bearer [REDACTED]', 2],
  ['request attribute-like names', 'Cookie: Path=/; SameSite=Lax', 'Cookie: Path=[REDACTED]; SameSite=[REDACTED]', 2],
  ['web token', 'https://example.org/?token=demo&page=2', 'https://example.org/?token=[REDACTED]&page=2', 1],
  ['web password preserves options', 'http://app.test/?password=demo&lang=en#view', 'http://app.test/?password=[REDACTED]&lang=en#view', 1],
  ['encoded web name and value', 'HTTPS://app.test/?%61pi_key=a%26b%3Dc&q=a+b', 'HTTPS://app.test/?%61pi_key=[REDACTED]&q=a+b', 1],
  ['repeated web keys', 'https://app.test/?token=a&Token=b&token=', 'https://app.test/?token=[REDACTED]&Token=[REDACTED]&token=', 2],
  ['web session and signature', 'https://app.test/?sessionId=x&sig=a==&n=1', 'https://app.test/?sessionId=[REDACTED]&sig=[REDACTED]&n=1', 2],
  ['signed link', 'https://app.test/a?X-Amz-Signature=demo&X-Amz-Expires=60', 'https://app.test/a?X-Amz-Signature=[REDACTED]&X-Amz-Expires=60', 1],
  ['callback', 'https://app.test/cb?code=x&client_secret=y&state=z', 'https://app.test/cb?code=[REDACTED]&client_secret=[REDACTED]&state=z', 2],
  ['web refresh and ID tokens', 'https://app.test/?refresh-token=x&id_token=y', 'https://app.test/?refresh-token=[REDACTED]&id_token=[REDACTED]', 2],
  ['malformed web key', 'https://app.test/?bad%=ok&token=x', 'https://app.test/?bad%=ok&token=[REDACTED]', 1],
  ['web flags and marker', 'https://app.test/?token&sig=&token=[REDACTED]', 'https://app.test/?token&sig=&token=[REDACTED]', 0],
  ['ordinary web keys', 'https://app.test/?user=demo&token_count=3&zipcode=4', 'https://app.test/?user=demo&token_count=3&zipcode=4', 0],
  ['database scope', 'redis://db?code=demo&user=test', 'redis://db?code=demo&user=[REDACTED]', 1],
  ['contact alias in query', 'https://app.test/?token=a@example.org&to=a@example.org a@example.org', 'https://app.test/?token=[REDACTED]&to=[EMAIL_1] [EMAIL_1]', 3],
  ['quoted web URL', 'url="https://app.test/?session=demo"', 'url="https://app.test/?session=[REDACTED]"', 1],
  ['whole web secret', 'password="https://app.test/?token=x"', 'password="[REDACTED]"', 1],
  ['two web links', 'https://a.test/?token=x http://b.test/?sig=y', 'https://a.test/?token=[REDACTED] http://b.test/?sig=[REDACTED]', 2],
  ['oversized header', oversized, oversized, 0],
  ['masked token marker', '[JWT]', '[JWT]', 0],
  ['standalone token', token, '[JWT]', 1],
  ['quoted token', '{"session":"' + token + '"}', '{"session":"[JWT]"}', 1],
  ['sentence punctuation', 'See ' + token + '.', 'See [JWT].', 1],
  ['repeated tokens', token + ', ' + token, '[JWT], [JWT]', 2],
  ['URL parameter', '/auth?t=' + token + '&page=2', '/auth?t=[JWT]&page=2', 1],
  ['authorization takes priority', 'Authorization: Bearer ' + token, 'Authorization: Bearer [REDACTED]', 1],
  ['label takes priority', 'access_token=' + token, 'access_token=[REDACTED]', 1],
  ['database takes priority', 'redis://host?token=' + token, 'redis://host?token=[REDACTED]', 1],
  ['token with IP', token + ' 192.0.2.5', '[JWT] [IP]', 2],
  ['header without type', 'eyJhbGciOiJkZW1vIn0.e30.demo', '[JWT]', 1],
  ['empty signature', 'eyJhbGciOiJub25lIn0.e30.', '[JWT]', 1],
  ['missing algorithm', 'e30.e30.demo', 'e30.e30.demo', 0],
  ['invalid header', 'eyJinvalid.e30.demo', 'eyJinvalid.e30.demo', 0],
  ['ordinary dotted text', 'example.test.org 1.2.3', 'example.test.org 1.2.3', 0],
  ['extra segment', token + '.extra', token + '.extra', 0],
  ['broken line', testHeader + '.e30.\ndemo', '[JWT]\ndemo', 1],
  ['MAC in a router log', 'client=02:ab:cd:01:23:45 ip=192.0.2.8', 'client=[MAC] ip=[IP]', 2],
  ['uppercase MAC', '02-AB-CD-01-23-45', '[MAC]', 1],
  ['dotted MAC', 'Seen (02aB.cD01.2345).', 'Seen ([MAC]).', 1],
  ['repeated MAC', '02:ab:cd:01:23:45, 02:ab:cd:01:23:45.', '[MAC], [MAC].', 2],
  ['no space after label', 'MAC:02:ab:cd:01:23:45', 'MAC:[MAC]', 1],
  ['numeric MAC', '02-00-00-00-00-01', '[MAC]', 1],
  ['MAC in secret', 'password="02:ab:cd:01:23:45"', 'password="[REDACTED]"', 1],
  ['MAC in mailbox', '02ab.cd01.2345@example.com', '[EMAIL_1]', 1],
  ['IPv6 before MAC', '2001:db8:02:ab:cd:01:23:45', '[IP]', 1],
  ['compact identifier', '02abcd012345', '02abcd012345', 0],
  ['mixed separators', '02:ab-cd:01:23:45', '02:ab-cd:01:23:45', 0],
  ['invalid hex', '02:ab:cg:01:23:45', '02:ab:cg:01:23:45', 0],
  ['seven groups', '02:ab:cd:01:23:45:67', '02:ab:cd:01:23:45:67', 0],
  ['long hyphenated ID', '02-ab-cd-01-23-45-67-89', '02-ab-cd-01-23-45-67-89', 0],
  ['dotted hostname', '02ab.cd01.2345.example', '02ab.cd01.2345.example', 0],
  ['embedded MAC', 'id_02:ab:cd:01:23:45', 'id_02:ab:cd:01:23:45', 0],
  ['existing MAC marker', '[MAC]', '[MAC]', 0],
  ['labelled IP', 'IP:192.0.2.8', 'IP:[IP]', 1],
  ['IPv6 subnet', '2001:db8::/32', '[IP]/32', 1],
  ['IPv4 endpoint', 'client=192.0.2.8:443', 'client=[IP]:443', 1],
  ['multiple addresses', '192.0.2.1, 192.0.2.1.', '[IP], [IP].', 2],
  ['IPv4 range', '198.51.100.0/24', '[IP]/24', 1],
  ['IPv6 compressed', 'from 2001:db8::a.', 'from [IP].', 1],
  ['IPv6 expanded', '2001:0DB8:0000:0000:0000:0000:0000:0001', '[IP]', 1],
  ['IPv6 loopback', 'local ::1', 'local [IP]', 1],
  ['IPv6 host', 'https://[2001:db8::1]:8443/a', 'https://[IP]:8443/a', 1],
  ['mapped address', '::ffff:192.0.2.42', '[IP]', 1],
  ['database address', 'mysql://demo:pass@192.0.2.3/db', 'mysql://[REDACTED]@[IP]/db', 2],
  ['secret takes priority', 'password="192.0.2.22"', 'password="[REDACTED]"', 1],
  ['invalid decimal parts', '256.0.0.1 192.00.2.1', '256.0.0.1 192.00.2.1', 0],
  ['embedded numbers', 'v1.2.3.4 1.2.3.4.5 192.0.2.1.test', 'v1.2.3.4 1.2.3.4.5 192.0.2.1.test', 0],
  ['time and malformed IPv6', '15:40:55 2001::db8::1', '15:40:55 2001::db8::1', 0],
  ['masked endpoint', '[IP]:443', '[IP]:443', 0],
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
  ['password only', 'redis://:sample@127.0.0.1:6379/0', 'redis://[REDACTED]@[IP]:6379/0', 2],
  ['username only', 'rediss://demo@[::1]:6379', 'rediss://[REDACTED]@[IP]:6379', 2],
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
    const result = redactWithSummary(input)
    assert.equal(result.text, text)
    assert.equal(Object.values(result.summary).reduce((sum, n) => sum + n, 0), count)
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

// Deliberately use plain text fixtures instead of key material.
function keyBlock(label: string, body = 'synthetic fixture'): string {
  return '-----BEGIN ' + label + '-----\n' + body + '\n-----END ' + label + '-----'
}

for (const label of ['PRIVATE KEY', 'ENCRYPTED PRIVATE KEY', 'RSA PRIVATE KEY',
  'EC PRIVATE KEY', 'DSA PRIVATE KEY', 'OPENSSH PRIVATE KEY', 'PGP PRIVATE KEY BLOCK']) {
  test('mask ' + label, () => {
    assert.deepEqual(redact('before\n' + keyBlock(label) + '\nafter'), {
      text: 'before\n[REDACTED]\nafter', count: 1
    })
  })
}

test('leave public material and ordinary prose intact', () => {
  const text = [keyBlock('PUBLIC KEY'), keyBlock('CERTIFICATE'), 'Rotate the private key.'].join('\n')
  assert.deepEqual(redact(text), { text, count: 0 })
})

test('separate blocks preserve intervening text and CRLF', () => {
  const block = keyBlock('PRIVATE KEY').replaceAll('\n', '\r\n')
  assert.deepEqual(redact(block + '\r\nkeep\r\n' + block), {
    text: '[REDACTED]\r\nkeep\r\n[REDACTED]', count: 2
  })
})

test('mask a block before scanning its contents for contacts', () => {
  const block = keyBlock('PGP PRIVATE KEY BLOCK', 'Comment: a@example.org\nfixture')
  assert.deepEqual(redact(block + '\nb@example.org'), { text: '[REDACTED]\n[EMAIL_1]', count: 2 })
})

test('escaped newlines in a quoted configuration value', () => {
  const input = JSON.stringify({ key: keyBlock('PRIVATE KEY') })
  const result = redact(input)
  assert.deepEqual(result, { text: '{"key":"[REDACTED]"}', count: 1 })
  assert.deepEqual(redact(result.text), { text: result.text, count: 0 })
})

test('a labelled secret counts only once', () => {
  assert.deepEqual(redact('password="' + keyBlock('PRIVATE KEY') + '"'), {
    text: 'password="[REDACTED]"', count: 1
  })
})

test('a missing end marker hides the remainder', () => {
  assert.deepEqual(redact('log\n-----BEGIN RSA PRIVATE KEY-----\nfixture'), {
    text: 'log\n[REDACTED]', count: 1
  })
})

test('a different end label cannot expose the rest of the key', () => {
  const text = '-----BEGIN EC PRIVATE KEY-----\n-----END RSA PRIVATE KEY-----\nfixture'
  assert.deepEqual(redact(text), { text: '[REDACTED]', count: 1 })
})

test('a lone end marker does not hide later text', () => {
  const text = '-----END PRIVATE KEY-----\nkeep'
  assert.deepEqual(redact(text), { text, count: 0 })
})

test('JSON password and API key placeholders remain valid JSON', () => {
  const text = '{"password":null,"apiKey":false,"accessToken":true}'
  assert.deepEqual(redact(text), { text, count: 0 })
})

test('JSON output parses after masking nested credentials', () => {
  const input = { items: [{ password: 1234 }, { credentials: { token: 'demo' } }], page: 2 }
  const result = redact(JSON.stringify(input, null, 2))
  assert.deepEqual(JSON.parse(result.text), {
    items: [{ password: '[REDACTED]' }, { credentials: '[REDACTED]' }], page: 2
  })
  assert.equal(result.count, 2)
})

test('summary counts repeated contacts and both OTP word orders', () => {
  const result = redactWithSummary('a@example.org a@example.org OTP 1234, 4321 is your OTP')
  assert.equal(result.summary.email, 2)
  assert.equal(result.summary.otp, 2)
  assert.equal(result.count, 4)
})

test('summary contains only fixed categories and numeric counts', () => {
  const result = redactWithSummary([
    '01700-000000 192.0.2.8 02:ab:cd:01:23:45 4242424242424242',
    'Cookie: sid=demo; visitor=demo@example.org',
    'Authorization: Bearer demo',
    'password=sample',
    'APP_SECRET=demo',
    'mysql://demo:sample@db.test/shop?password=demo',
    'eyJhbGciOiJkZW1vIn0.e30.demo',
    keyBlock('PRIVATE KEY')
  ].join('\n'))
  assert.deepEqual(result.summary, {
    email: 0, phone: 1, privateKey: 1, jsonField: 0, environment: 1,
    cookie: 2, databaseCredentials: 1, authorization: 1, labelledSecret: 1,
    queryParameter: 1, jwt: 1, card: 1, ip: 1, mac: 1, otp: 0
  })
  assert.equal(result.count, 13)
})

test('a masked JSON object counts once without counting nested secrets', () => {
  const result = redactWithSummary('{"credentials":{"password":"demo","otp":1234}}')
  assert.equal(result.summary.jsonField, 1)
  assert.equal(result.count, 1)
})

test('summary resets between calls and ignores existing markers', () => {
  const first = redactWithSummary('demo@example.org')
  const second = redactWithSummary(first.text)
  assert.equal(second.count, 0)
  assert.ok(Object.values(second.summary).every(n => n === 0))
  assert.equal(first.summary.email, 1)
})

const categoryExamples = {
  email: 'demo@example.org',
  phone: '01700-000000',
  privateKey: keyBlock('PRIVATE KEY'),
  jsonField: '{"pin":1234}',
  environment: 'APP_SECRET=demo',
  cookie: 'Cookie: sid=demo',
  databaseCredentials: 'redis://demo:sample@localhost',
  authorization: 'Authorization: Bearer demo',
  labelledSecret: 'password=sample',
  queryParameter: 'https://example.org/?token=demo',
  jwt: token,
  card: '4242424242424242',
  ip: '192.0.2.8',
  mac: '02:ab:cd:01:23:45',
  otp: 'OTP 123456'
}

const categories = Object.keys(categoryExamples) as (keyof typeof categoryExamples)[]
for (const category of categories) {
  test('disable only ' + category + ' for one call', () => {
    const input = categoryExamples[category]
    const options = { disable: [category] }
    assert.deepEqual(redact(input, options), { text: input, count: 0 })
    const result = redactWithSummary(input, options)
    assert.equal(result.summary[category], 0)
    assert.equal(result.count, 0)
    assert.equal(redactWithSummary(input).summary[category], 1)
  })
}

test('disabled fields still allow enabled contact rules', () => {
  const result = redactWithSummary('password=demo@example.org', { disable: ['labelledSecret'] })
  assert.equal(result.text, 'password=[EMAIL_1]')
  assert.equal(result.summary.email, 1)
  assert.equal(result.summary.labelledSecret, 0)
})

test('disabling contact rules keeps credential masking active', () => {
  assert.deepEqual(redact('demo@example.org password=demo@example.org OTP 123456', {
    disable: ['email', 'otp']
  }), { text: 'demo@example.org password=[REDACTED] OTP 123456', count: 1 })
})

test('disabling every category preserves the original text', () => {
  const input = Object.values(categoryExamples).join('\n')
  assert.deepEqual(redact(input, { disable: categories }), { text: input, count: 0 })
})

test('reject unknown categories from JavaScript callers', () => {
  assert.throws(() => redact('example', { disable: ['unknown' as never] }), TypeError)
})
