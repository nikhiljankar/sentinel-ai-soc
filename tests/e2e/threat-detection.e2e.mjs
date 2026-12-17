// Browser end-to-end test for M4 (Detection): a brute-force pattern sent by the real
// collector raises behavior alerts; an analyst triages one with an audited reason.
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
  __CURSOR: `s=bf;i=${i}`, __REALTIME_TIMESTAMP: String((base + i * 5) * 1_000_000) })
const journal = [1, 2, 3, 4, 5, 6].map(i => line(i, `Failed password for root from 203.0.113.66 port ${6000 + i} ssh2`))
journal.push(line(7, 'Accepted password for root from 203.0.113.66 port 6100 ssh2'))
const work = mkdtempSync(join(tmpdir(), 'sentinel-e2e-bf-'))
writeFileSync(join(work, 'journal.json'), journal.join('\n') + '\n')

const browser = await chromium.launch()
const page = await browser.newPage({ viewport: { width: 1400, height: 1000 } })
const pageErrors = []
page.on('pageerror', error => pageErrors.push(error.message))
page.on('console', message => { if (message.type() === 'error' && !message.text().startsWith('Failed to load resource')) pageErrors.push(message.text()) })

async function signIn(user) {
  await page.goto(`${url}/#threat-detection`)
  await page.getByLabel('Tenant ID').fill('tenant_default')
  await page.getByLabel('Access token').fill(tokens[user])
  await page.getByRole('button', { name: 'Sign in' }).click()
}

try {
  const output = execFileSync(process.env.E2E_PYTHON, [join(process.env.E2E_ROOT, 'tools/collector/ssh_collector.py'),
    '--api', process.env.E2E_API, '--tenant', 'tenant_default', '--key-id', collector.key_id,
    '--private-key-file', collector.key_file, '--input-file', join(work, 'journal.json')], { encoding: 'utf8' })
  check('collector sends the 7-event attack pattern', output.includes('accepted=7'))

  await signIn('user_analyst')
  await page.getByRole('heading', { name: 'Alerts' }).waitFor()
  const queue = page.locator('section.panel').first()
  await queue.getByRole('cell', { name: 'Successful login after repeated failures' }).waitFor()
  check('critical "success after failures" alert is listed', true)
  check('one high brute-force alert is listed', await queue.getByRole('cell', { name: 'Brute-force login attempts from one source' }).count() === 1)
  check('severity summary shows 1 critical and 1 high', await page.getByText('1 critical').isVisible() && await page.getByText('1 high').isVisible())
  const firstRow = queue.locator('tbody tr').first()
  check('most severe alert is first', (await firstRow.textContent()).includes('Successful login after repeated failures'))
  check('alert shows the attacker IP and user', (await firstRow.textContent()).includes('203.0.113.66') && (await firstRow.textContent()).includes('root'))
  const catalog = await (await fetch(`${process.env.E2E_API}/api/v1/tenants/tenant_default/detection-rules`, {
    headers: { Authorization: `Bearer ${tokens.user_analyst}`, 'X-Tenant-ID': 'tenant_default' } })).json()
  check(`rule catalog lists all ${catalog.rules.length} rules`, catalog.rules.length >= 30 && await page.getByText(`${catalog.rules.length} RULES`).isVisible())

  await queue.getByRole('cell', { name: 'Successful login after repeated failures' }).click()
  const drawer = page.getByRole('dialog', { name: 'Alert details' })
  await drawer.waitFor()
  check('details explain why it fired (failure count)', await drawer.getByText('behavior.count').isVisible())
  await drawer.getByRole('button', { name: 'Acknowledge' }).click()
  check('a decision without a reason is refused', await drawer.getByText('Enter a reason for this decision.').isVisible())
  await drawer.locator('textarea[name="reason"]').fill('Investigating: matches brute-force burst from same IP')
  await drawer.getByRole('button', { name: 'Acknowledge' }).click()
  await drawer.getByRole('button', { name: 'Resolve' }).waitFor()
  check('acknowledge moves the alert to acknowledged', await drawer.getByText('acknowledged').first().isVisible())
  await drawer.getByText('Investigating: matches brute-force burst from same IP').waitFor()
  check('history records the reason and analyst', await drawer.getByText('Investigating: matches brute-force burst from same IP').isVisible()
    && await drawer.getByText('by user_analyst').isVisible())
  await drawer.locator('textarea[name="reason"]').fill('Confirmed test activity; password changed')
  await drawer.getByRole('button', { name: 'Resolve' }).click()
  await drawer.getByRole('button', { name: 'Reopen' }).waitFor()
  check('resolve moves the alert to resolved', true)
  await drawer.getByRole('button', { name: 'Close' }).click()
  await page.waitForTimeout(300)
  check('resolved alert leaves the open queue', await queue.getByRole('cell', { name: 'Successful login after repeated failures' }).count() === 0)
  if (screenshot) await page.screenshot({ path: screenshot, fullPage: true })

  await page.getByRole('button', { name: 'Sign out' }).click()
  await signIn('user_ro')
  await page.getByText('does not have permission to view alerts').waitFor()
  check('read-only user cannot view alerts', true)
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
