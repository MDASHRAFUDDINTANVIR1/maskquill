import { redact } from './redact.ts'

const ticket = 'অর্ডার MQ-42। ফোন ০১৭০০০০০০০০। Email demo@example.com. Call +8801700000000.'
const { text, count } = redact(ticket)
console.log(text)
console.log('Matches:', count)
