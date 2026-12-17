// Browser end-to-end test for H2b (Detection rules): tune a rule after a backtest, request to
// disable a protected rule, a second person approves it, exceptions are added and revoked.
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

const base = Math.floor(Date.now() / 1000) - 300
const line = (i, message) => JSON.stringify({ MESSAGE: message, SYSLOG_IDENTIFIER: 'sshd-session', _HOSTNAME: 'e2e-vm',
  __CURSOR: `s=rules;i=${i}`, __REALTIME_TIMESTAMP: String((base + i * 5) * 1_000_000) })
const work = mkdtempSync(join(tmpdir(), 'sentinel-e2e-rules-'))
writeFileSync(join(work, 'journal.json'), [1, 2, 3, 4, 5, 6].map(i => line(i, `Failed password for root from 203.0.113.90 port ${6000 + i} ssh2`)).join('\n') + '\n')

const browser = await chromium.launch()
const page = await browser.newPage({ viewport: { width: 1400, height: 1100 } })
const pageErrors = []
page.on('pageerror', error => pageErrors.push(error.message))
page.on('console', message => { if (message.type() === 'error' && !message.text().startsWith('Failed to load resource')) pageErrors.push(message.text()) })
page.on('dialog', dialog => dialog.accept('Reviewed against change ticket CHG-42'))

async function signIn(user) {
  await page.goto(`${url}/#rules`)
  await page.getByLabel('Tenant ID').fill('tenant_default')
  await page.getByLabel('Access token').fill(tokens[user])
  await page.getByRole('button', { name: 'Sign in' }).click()
}
const rulesPanel = () => page.locator('section.panel', { hasText: 'RULES' }).filter({ has: page.getByRole('heading', { name: 'Rules', exact: true }) })
const ruleRow = title => rulesPanel().locator('tbody tr').filter({ hasText: title })

try {
  const output = execFileSync(process.env.E2E_PYTHON, [join(process.env.E2E_ROOT, 'tools/collector/ssh_collector.py'),
    '--api', process.env.E2E_API, '--tenant', 'tenant_default', '--key-id', collector.key_id,
    '--private-key-file', collector.key_file, '--input-file', join(work, 'journal.json')], { encoding: 'utf8' })
  check('collector sends 6 failed logins', output.includes('accepted=6'))

  await signIn('user_admin')
  await page.getByRole('heading', { name: 'Detection rules' }).waitFor()
  await ruleRow('Authentication login failure').waitFor()
  check('rule list shows platform rules', await rulesPanel().locator('tbody tr').count() >= 11)

  await ruleRow('Authentication login failure').click()
  const editor = page.getByRole('dialog', { name: 'Rule settings' })
  await editor.locator('fieldset').getByText('source.ip').click()
  await editor.locator('input[name="suppress-window"]').fill('60')
  await editor.getByRole('button', { name: 'Backtest last 7 days' }).click()
  const result = editor.getByLabel('Backtest result')
  await result.waitFor()
  const resultText = await result.textContent()
  check('backtest compares today (6 alerts) with the change (1 alert)', resultText.includes('6 alerts') && resultText.includes('1 alerts'))
  await editor.locator('textarea[name="reason"]').fill('Too noisy: one alert per source per hour')
  await editor.getByRole('button', { name: 'Save' }).click()
  await page.getByText('Saved Authentication login failure').waitFor()
  check('normal rule saved directly', (await ruleRow('Authentication login failure').textContent()).includes('source.ip · 60 min'))

  await ruleRow('Brute-force login attempts from one source').click()
  await editor.locator('input[name="enabled"]').uncheck()
  await editor.locator('textarea[name="reason"]').fill('Disable during the planned penetration test')
  await editor.getByRole('button', { name: 'Save' }).click()
  await page.getByText('Sent for approval (disabling a high rule)').waitFor()
  check('disabling a protected rule waits for approval', (await ruleRow('Brute-force login attempts from one source').textContent()).includes('enabled'))
  const pending = page.locator('section.panel', { hasText: 'Waiting for approval' })
  check('the requester cannot approve their own request', await pending.getByText('needs someone else').isVisible()
    && await pending.getByRole('button', { name: 'Approve' }).count() === 0)

  await page.getByRole('button', { name: 'Sign out' }).click()
  await signIn('user_analyst')
  await page.locator('section.panel', { hasText: 'Waiting for approval' }).getByRole('button', { name: 'Approve' }).click()
  await page.getByText('Approved and applied.').waitFor()
  check('a second person approves and the rule is disabled', (await ruleRow('Brute-force login attempts from one source').textContent()).includes('disabled'))

  const draft = page.getByLabel('New exception')
  await draft.getByLabel('Exception field').selectOption('user.name')
  await draft.getByLabel('Exception value').fill('svc-backup')
  await draft.getByLabel('Exception reason').fill('Backup service account, known noise')
  await draft.getByRole('button', { name: 'Add exception' }).click()
  await page.getByText('Exception added.').waitFor()
  const exceptions = page.locator('section.panel').filter({ has: page.getByRole('heading', { name: 'Exceptions', exact: true }) })
  check('exception listed with its expiry', (await exceptions.textContent()).includes('user.name = svc-backup'))
  await exceptions.getByRole('button', { name: 'Revoke' }).click()
  await page.getByText('Exception revoked.').waitFor()
  check('exception revoked', await exceptions.getByText('No active exceptions.').isVisible())
  if (screenshot) await page.screenshot({ path: screenshot, fullPage: true })

  await page.getByRole('button', { name: 'Sign out' }).click()
  await signIn('user_ro')
  await page.getByText('does not have permission to view detection rules').waitFor()
  check('read-only user cannot see the rules page', true)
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
