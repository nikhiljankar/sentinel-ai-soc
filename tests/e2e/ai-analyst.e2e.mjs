// Browser end-to-end test for M6 (AI Analyst): evidence-grounded advice in alert details and on
// the AI Analyst page, through the real gateway (policy, validation, audit). The model is the
// stand-in tests/e2e/fake_llm.py; on the VM the same path uses a real local Ollama model.
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { tmpdir } from 'node:os'
const { chromium } = createRequire(import.meta.url)('playwright')

const [url, tokensFile, screenshot] = process.argv.slice(2)
const tokens = JSON.parse(readFileSync(tokensFile, 'utf8'))
const collector = JSON.parse(readFileSync(join(dirname(tokensFile), 'collector.json'), 'utf8'))
const results = []
const check = (name, ok) => { results.push([name, ok]); console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}`) }

const base = Math.floor(Date.now() / 1000) - 120
const work = mkdtempSync(join(tmpdir(), 'sentinel-e2e-ai-'))
writeFileSync(join(work, 'journal.json'), [1, 2, 3, 4, 5].map(i => JSON.stringify({ MESSAGE: `Failed password for root from 203.0.113.66 port ${6000 + i} ssh2`,
  SYSLOG_IDENTIFIER: 'sshd-session', _HOSTNAME: 'e2e-vm', __CURSOR: `s=ai;i=${i}`, __REALTIME_TIMESTAMP: String((base + i * 5) * 1_000_000) })).join('\n') + '\n')

const browser = await chromium.launch()
const page = await browser.newPage({ viewport: { width: 1400, height: 1000 } })
const pageErrors = []
page.on('pageerror', error => pageErrors.push(error.message))
page.on('console', message => { if (message.type() === 'error' && !message.text().startsWith('Failed to load resource')) pageErrors.push(message.text()) })

async function signIn(user, hash) {
  await page.goto(`${url}/#${hash}`)
  await page.getByLabel('Tenant ID').fill('tenant_default')
  await page.getByLabel('Access token').fill(tokens[user])
  await page.getByRole('button', { name: 'Sign in' }).click()
}

try {
  const output = execFileSync(process.env.E2E_PYTHON, [join(process.env.E2E_ROOT, 'tools/collector/ssh_collector.py'),
    '--api', process.env.E2E_API, '--tenant', 'tenant_default', '--key-id', collector.key_id,
    '--private-key-file', collector.key_file, '--input-file', join(work, 'journal.json')], { encoding: 'utf8' })
  check('collector sends the brute-force pattern', output.includes('accepted=5'))

  await signIn('user_analyst', 'threat-detection')
  await page.locator('section.panel').first().getByRole('cell', { name: 'Brute-force login attempts from one source' }).click()
  const drawer = page.getByRole('dialog', { name: 'Alert details' })
  await drawer.getByText('Model: local-analyst (ollama)').waitFor()
  check('alert details offer the tenant-approved local model', true)
  await drawer.getByRole('button', { name: 'Explain with AI' }).click()
  const result = drawer.getByLabel('AI analysis')
  await result.waitFor()
  check('AI explanation is shown', await result.getByText(/Stand-in analysis of \d+ evidence items/).isVisible())
  check('explanation cites evidence and states confidence', await result.getByText(/Confidence 70% .* evidence: alert/).isVisible())
  check('explanation is labelled as advice to verify', await result.getByText('Verify before acting; a person makes every decision.').isVisible())
  await drawer.getByRole('button', { name: 'Close', exact: true }).click()

  await page.goto(`${url}/#ai-analyst`)
  await page.getByRole('heading', { name: 'Ask about your security data' }).waitFor()
  await page.getByRole('button', { name: 'Ask AI' }).waitFor()  // rendered only after evidence loaded
  const items = Number((await page.getByText(/^\d+ ITEMS$/).textContent()).split(' ')[0])
  check('AI Analyst page lists the evidence it will send (alerts + events)', items >= 6)
  await page.getByRole('button', { name: 'Ask AI' }).click()
  await page.getByLabel('AI analysis').waitFor()
  check('AI Analyst page answers from the listed evidence', await page.getByLabel('AI analysis').getByText(/Stand-in analysis of \d+ evidence items/).isVisible())
  if (screenshot) await page.screenshot({ path: screenshot, fullPage: true })

  const audit = await page.request.get(`${url}/api/v1/tenants/tenant_default/audit-events?limit=500`,
    { headers: { Authorization: `Bearer ${tokens.user_admin}`, 'X-Tenant-ID': 'tenant_default' } })
  const auditText = await audit.text()
  const aiAudits = (auditText.match(/"ai\.analysis"/g) ?? []).length
  check('every AI request is recorded in the audit trail (2)', audit.ok() && aiAudits === 2)
  check('no page errors', pageErrors.length === 0)
  if (pageErrors.length) console.log(pageErrors.join('\n'))
} catch (error) {
  check(`unexpected error: ${error.message.split('\n')[0]}`, false)
} finally {
  await browser.close()
}
const failed = results.filter(([, ok]) => !ok).length
console.log(`\n${results.length - failed} passed, ${failed} failed`)
process.exit(failed ? 1 : 0)
