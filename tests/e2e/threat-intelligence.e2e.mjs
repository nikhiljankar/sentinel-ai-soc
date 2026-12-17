// Browser end-to-end test for W2.1 (Threat Intelligence): an analyst imports an indicator,
// the real collector sends an event from that IP, a high alert is raised, the indicator is
// revoked, and a read-only user can view but not change anything.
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
const BAD_IP = '203.0.113.99'

const work = mkdtempSync(join(tmpdir(), 'sentinel-e2e-ti-'))
writeFileSync(join(work, 'journal.json'), JSON.stringify({ MESSAGE: `Failed password for admin from ${BAD_IP} port 7001 ssh2`,
  SYSLOG_IDENTIFIER: 'sshd-session', _HOSTNAME: 'e2e-vm', __CURSOR: 's=ti;i=1',
  __REALTIME_TIMESTAMP: String((Math.floor(Date.now() / 1000) - 30) * 1_000_000) }) + '\n')

const browser = await chromium.launch()
const page = await browser.newPage({ viewport: { width: 1400, height: 1000 } })
const pageErrors = []
page.on('pageerror', error => pageErrors.push(error.message))
page.on('console', message => { if (message.type() === 'error' && !message.text().startsWith('Failed to load resource')) pageErrors.push(message.text()) })
page.on('dialog', dialog => dialog.accept('False positive: lab address'))

async function signIn(user, hash) {
  await page.goto(`${url}/#${hash}`)
  await page.getByLabel('Tenant ID').fill('tenant_default')
  await page.getByLabel('Access token').fill(tokens[user])
  await page.getByRole('button', { name: 'Sign in' }).click()
}

try {
  await signIn('user_analyst', 'threat-intelligence')
  await page.getByRole('heading', { name: 'Indicators', exact: true }).waitFor()
  await page.getByText('abuse.ch Feodo Tracker').waitFor()
  check('page lists both built-in feeds', await page.getByText('abuse.ch Feodo Tracker').isVisible() && await page.getByText('abuse.ch URLhaus (last 30 days)').isVisible())

  const box = page.locator('textarea[name="indicators"]')
  await box.fill(`ip ${BAD_IP}\nthis is not an indicator`)
  await page.getByRole('button', { name: 'Import' }).click()
  check('a list with an unreadable line is refused', await page.getByText('Cannot read 1 line(s)').isVisible())
  await box.fill(`# lab test\nip ${BAD_IP}\ndomain C2.Example.NET`)
  await page.getByRole('button', { name: 'Import' }).click()
  await page.getByText('Imported 2 indicators').waitFor()
  check('analyst imports 2 indicators', true)
  const list = page.locator('section.panel').last()
  await list.getByRole('cell', { name: BAD_IP }).waitFor()
  check('domain is stored normalized (lower case)', await list.getByRole('cell', { name: 'c2.example.net' }).isVisible())

  await page.getByRole('button', { name: 'Sync now' }).first().click()
  await page.locator('section.panel').first().getByText(/succeeded|failed/).first().waitFor({ timeout: 45000 })
  check('feed sync records its result (succeeded, or failed with a reason)', true)

  const output = execFileSync(process.env.E2E_PYTHON, [join(process.env.E2E_ROOT, 'tools/collector/ssh_collector.py'),
    '--api', process.env.E2E_API, '--tenant', 'tenant_default', '--key-id', collector.key_id,
    '--private-key-file', collector.key_file, '--input-file', join(work, 'journal.json')], { encoding: 'utf8' })
  check('collector sends an event from the indicator IP', output.includes('accepted=1'))

  await page.goto(`${url}/#threat-detection`)
  const queue = page.locator('section.panel').first()
  const alertCell = queue.getByRole('cell', { name: 'Event matches a threat intelligence indicator' })
  await alertCell.waitFor()
  const row = queue.locator('tbody tr').filter({ hasText: 'Event matches a threat intelligence indicator' })
  check('high threat-intel alert is raised with the source IP', (await row.textContent()).includes('high') && (await row.textContent()).includes(BAD_IP))
  await alertCell.click()
  const drawer = page.getByRole('dialog', { name: 'Alert details' })
  check('alert details show the matched indicator field', await drawer.getByText('intel.source.ip').isVisible())
  await drawer.getByRole('button', { name: 'Close' }).click()

  await page.goto(`${url}/#threat-intelligence`)
  const target = page.locator('section.panel').last().locator('tbody tr').filter({ hasText: BAD_IP })
  await target.waitFor()
  await target.getByRole('button', { name: 'Revoke' }).click()
  await page.getByText(`Revoked ${BAD_IP}`).waitFor()
  check('analyst revokes the indicator with a reason', true)
  check('revoked indicator leaves the active list', await page.locator('section.panel').last().getByRole('cell', { name: BAD_IP }).count() === 0)
  if (screenshot) await page.screenshot({ path: screenshot, fullPage: true })

  await page.getByRole('button', { name: 'Sign out' }).click()
  await signIn('user_ro', 'threat-intelligence')
  await page.getByRole('cell', { name: 'c2.example.net' }).waitFor()
  check('read-only user can view indicators', true)
  check('read-only user has no import, sync or revoke controls',
    await page.getByRole('button', { name: 'Import' }).count() === 0 && await page.getByRole('button', { name: 'Sync now' }).count() === 0
    && await page.getByRole('button', { name: 'Revoke' }).count() === 0)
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
