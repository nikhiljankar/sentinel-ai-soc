// Browser end-to-end test for M5 (Incident Response): alert -> case -> recommendation ->
// approval by a DIFFERENT person -> case closed. Run through tests/e2e/run.sh.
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
const line = (i, message) => JSON.stringify({ MESSAGE: message, SYSLOG_IDENTIFIER: 'sshd-session', _HOSTNAME: 'e2e-vm',
  __CURSOR: `s=ir;i=${i}`, __REALTIME_TIMESTAMP: String((base + i * 5) * 1_000_000) })
const work = mkdtempSync(join(tmpdir(), 'sentinel-e2e-ir-'))
writeFileSync(join(work, 'journal.json'), [1, 2, 3, 4, 5].map(i => line(i, `Failed password for root from 203.0.113.66 port ${6000 + i} ssh2`)).join('\n') + '\n')

const browser = await chromium.launch()
const page = await browser.newPage({ viewport: { width: 1400, height: 1000 } })
page.on('dialog', dialog => dialog.accept())
const pageErrors = []
page.on('pageerror', error => pageErrors.push(error.message))
page.on('console', message => { if (message.type() === 'error' && !message.text().startsWith('Failed to load resource')) pageErrors.push(message.text()) })

async function signIn(user, hash) {
  await page.goto(`${url}/#${hash}`)
  await page.getByLabel('Tenant ID').fill('tenant_default')
  await page.getByLabel('Access token').fill(tokens[user])
  await page.getByRole('button', { name: 'Sign in' }).click()
}
const CASE_TITLE = 'Brute-force login attempts from one source from 203.0.113.66'

try {
  const output = execFileSync(process.env.E2E_PYTHON, [join(process.env.E2E_ROOT, 'tools/collector/ssh_collector.py'),
    '--api', process.env.E2E_API, '--tenant', 'tenant_default', '--key-id', collector.key_id,
    '--private-key-file', collector.key_file, '--input-file', join(work, 'journal.json')], { encoding: 'utf8' })
  check('collector sends the brute-force pattern', output.includes('accepted=5'))

  // Analyst opens a case from the alert
  await signIn('user_analyst', 'threat-detection')
  const queue = page.locator('section.panel').first()
  await queue.getByRole('cell', { name: 'Brute-force login attempts from one source' }).click()
  await page.getByRole('dialog', { name: 'Alert details' }).getByRole('button', { name: 'Open a case' }).click()
  await page.getByRole('heading', { name: 'Cases' }).waitFor()
  await page.getByRole('cell', { name: CASE_TITLE }).waitFor()
  check('"Open a case" creates an open case and switches to Incident Response', true)
  await page.getByRole('cell', { name: CASE_TITLE }).click()
  let drawer = page.getByRole('dialog', { name: 'Case details' })
  await drawer.getByText('Brute-force login attempts from one source (new)').waitFor()
  check('the alert is linked to the case', true)
  check('case is open', await drawer.locator('.badge', { hasText: 'open' }).first().isVisible())

  await drawer.locator('textarea[name="recommendation"]').fill('Block 203.0.113.66 at the firewall and reset the root password')
  await drawer.getByRole('button', { name: 'Submit recommendation' }).click()
  await drawer.getByText('awaiting approval').waitFor()
  check('recommendation recorded and awaiting approval', true)
  check('author is told a different person must approve', await drawer.getByText('A different person must approve this').isVisible())
  check('author cannot approve own recommendation', await drawer.getByRole('button', { name: 'Approve' }).count() === 0)
  await drawer.getByRole('button', { name: 'Close', exact: true }).click()

  // Admin approves (second person), then closes the case
  await page.getByRole('button', { name: 'Sign out' }).click()
  await signIn('user_admin', 'incident-response')
  await page.getByRole('cell', { name: CASE_TITLE }).click()
  drawer = page.getByRole('dialog', { name: 'Case details' })
  await drawer.getByLabel('Approval reason').fill('Verified attack pattern; firewall change approved')
  await drawer.getByRole('button', { name: 'Approve' }).click()
  await drawer.getByText('approved by user_admin').waitFor()
  check('a second person approves the recommendation', true)
  await drawer.getByRole('button', { name: 'Close case' }).click()
  check('closing without a reason is refused', await drawer.getByText('Enter a reason for this change.').isVisible())
  await drawer.locator('textarea[name="case-reason"]').fill('Source blocked, password reset, no compromise found')
  await drawer.getByRole('button', { name: 'Close case' }).click()
  await drawer.getByRole('button', { name: 'Reopen' }).waitFor()
  check('case is closed and can be reopened', true)
  await drawer.getByRole('button', { name: 'Close', exact: true }).click()
  await page.waitForTimeout(300)
  check('closed case leaves the active list', await page.getByRole('cell', { name: CASE_TITLE }).count() === 0)
  await page.getByLabel('Case status').selectOption('closed')
  await page.getByRole('cell', { name: CASE_TITLE }).waitFor()
  check('closed case is found under Closed', true)
  if (screenshot) await page.screenshot({ path: screenshot, fullPage: true })

  await page.getByRole('button', { name: 'Sign out' }).click()
  await signIn('user_ro', 'incident-response')
  await page.getByText('does not have permission to view cases').waitFor()
  check('read-only user cannot view cases', true)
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
