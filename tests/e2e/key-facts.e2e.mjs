// Browser end-to-end test for H2 (Key facts): a brute force from a threat-intel IP against a
// known server shows who / from where / which machine / related alerts / timeline in the alert
// and event details.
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
const api = (path, body) => fetch(`${process.env.E2E_API}/api/v1/tenants/tenant_default${path}`, { method: 'POST',
  headers: { Authorization: `Bearer ${tokens.user_admin}`, 'X-Tenant-ID': 'tenant_default', 'Content-Type': 'application/json' },
  body: JSON.stringify(body) })

const base = Math.floor(Date.now() / 1000) - 120
const line = (i, message) => JSON.stringify({ MESSAGE: message, SYSLOG_IDENTIFIER: 'sshd-session', _HOSTNAME: 'e2e-vm',
  __CURSOR: `s=kf;i=${i}`, __REALTIME_TIMESTAMP: String((base + i * 5) * 1_000_000) })
const journal = [1, 2, 3, 4, 5].map(i => line(i, `Failed password for root from 203.0.113.66 port ${6000 + i} ssh2`))
const work = mkdtempSync(join(tmpdir(), 'sentinel-e2e-kf-'))
writeFileSync(join(work, 'journal.json'), journal.join('\n') + '\n')

const browser = await chromium.launch()
const page = await browser.newPage({ viewport: { width: 1400, height: 1200 } })
const pageErrors = []
page.on('pageerror', error => pageErrors.push(error.message))
page.on('console', message => { if (message.type() === 'error' && !message.text().startsWith('Failed to load resource')) pageErrors.push(message.text()) })

try {
  const asset = await api('/assets', { asset_type: 'server', name: 'e2e-vm', hostname: 'e2e-vm', criticality: 'critical', environment: 'production', owner_team: 'soc' })
  const assetId = (await asset.json()).id
  await api('/threat-intel/indicators/import', { source: 'analyst', indicators: [{ type: 'ip', value: '203.0.113.66', confidence: 95 }] })
  await api('/vulnerabilities/import', { asset_id: assetId, scanner: 'trivy', report: { Results: [{ Vulnerabilities: [
    { VulnerabilityID: 'CVE-2024-3094', PkgName: 'xz-utils', Severity: 'CRITICAL' }] }] } })
  check('test asset, indicator and scan prepared', asset.status === 201)
  const output = execFileSync(process.env.E2E_PYTHON, [join(process.env.E2E_ROOT, 'tools/collector/ssh_collector.py'),
    '--api', process.env.E2E_API, '--tenant', 'tenant_default', '--key-id', collector.key_id,
    '--private-key-file', collector.key_file, '--input-file', join(work, 'journal.json')], { encoding: 'utf8' })
  check('collector sends the attack', output.includes('accepted=5'))

  await page.goto(`${url}/#threat-detection`)
  await page.getByLabel('Tenant ID').fill('tenant_default')
  await page.getByLabel('Access token').fill(tokens.user_analyst)
  await page.getByRole('button', { name: 'Sign in' }).click()
  const queue = page.locator('section.panel').first()
  await queue.getByRole('cell', { name: 'Brute-force login attempts from one source' }).click()
  const facts = page.getByRole('region', { name: 'Key facts' })
  await facts.getByText('Related alerts (24 h)').waitFor()
  const text = await facts.textContent()
  check('who: root is flagged privileged', text.includes('root') && text.includes('privileged'))
  check('from: IP with its type and threat-intel match', text.includes('203.0.113.66') && text.includes('documentation') && text.includes('threat intel: analyst 95%'))
  check('from: 24 h activity counted', text.includes('5 failed'))
  check('machine: linked asset with criticality, environment, owner', text.includes('e2e-vm') && text.includes('critical') && text.includes('production') && text.includes('soc'))
  check('machine: open vulnerabilities shown', text.includes('1 open vulnerabilities') && text.includes('1 critical/high'))
  check('related alerts grouped by rule (threat-intel ×5, info collapsed)', text.includes('Event matches a threat intelligence indicator ×5') && text.includes('informational alerts'))
  check('timeline lists the attempts', (await facts.locator('h3', { hasText: 'Timeline' }).count()) === 1 && (text.match(/Failed password|SSH login failed|failed/gi) ?? []).length >= 5)
  if (screenshot) await page.screenshot({ path: screenshot, fullPage: true })
  await page.getByRole('button', { name: 'Close' }).click()

  await page.goto(`${url}/#security-operations`)
  await page.locator('tbody tr').filter({ hasText: '203.0.113.66' }).first().click()
  const eventFacts = page.getByRole('dialog', { name: 'Event details' }).getByRole('region', { name: 'Key facts' })
  await eventFacts.getByText('Machine', { exact: true }).waitFor()
  check('event details show Key facts too', (await eventFacts.textContent()).includes('e2e-vm'))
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
