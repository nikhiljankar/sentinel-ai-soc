// Browser end-to-end test for the Network Security domain: genuine Suricata output (nmap scan, sqlmap request,
// "returned root" response, DNS lookup of a known-bad domain) goes through the Suricata collector; the analyst sees
// one port-scan alert with real totals, IDS alerts with the signature and MITRE technique, and a threat-intel match.
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { tmpdir } from 'node:os'
const { chromium } = createRequire(import.meta.url)('playwright')

const [url, tokensFile, screenshot] = process.argv.slice(2)
const tokens = JSON.parse(readFileSync(tokensFile, 'utf8'))
const collector = JSON.parse(readFileSync(join(dirname(tokensFile), 'collector-suricata.json'), 'utf8'))
const results = []
const check = (name, ok) => { results.push([name, ok]); console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}`) }

// Move the capture's timestamps to "two minutes ago", keeping their spacing.
const sample = readFileSync(join(process.env.E2E_ROOT, 'tests/fixtures/suricata_eve_sample.json'), 'utf8')
const first = Date.parse(sample.match(/"timestamp":"([^"]+)"/)[1].replace(/\+0000$/, 'Z'))
const shift = Date.now() - 120000 - first
const shifted = sample.replace(/(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6})\+0000/g, (_m, t) => {
  const d = new Date(Date.parse(t.slice(0, 23) + 'Z') + shift)
  return d.toISOString().replace('Z', '') + t.slice(23) + '+0000'
})
const work = mkdtempSync(join(tmpdir(), 'sentinel-e2e-net-'))
writeFileSync(join(work, 'eve.json'), shifted)

const browser = await chromium.launch()
const page = await browser.newPage({ viewport: { width: 1400, height: 1200 } })
const pageErrors = []
page.on('pageerror', error => pageErrors.push(error.message))
page.on('console', message => { if (message.type() === 'error' && !message.text().startsWith('Failed to load resource')) pageErrors.push(message.text()) })

try {
  const intel = await fetch(`${process.env.E2E_API}/api/v1/tenants/tenant_default/threat-intel/indicators/import`, { method: 'POST',
    headers: { Authorization: `Bearer ${tokens.user_admin}`, 'X-Tenant-ID': 'tenant_default', 'Content-Type': 'application/json' },
    body: JSON.stringify({ source: 'analyst', indicators: [{ type: 'domain', value: 'evil-c2.example.net', confidence: 90 }] }) })
  check('known-bad domain imported as threat intel', intel.status === 201)
  const output = execFileSync(process.env.E2E_PYTHON, [join(process.env.E2E_ROOT, 'tools/collector/suricata_collector.py'),
    '--api', process.env.E2E_API, '--tenant', 'tenant_default', '--key-id', collector.key_id,
    '--private-key-file', collector.key_file, '--sensor', 'ubuntu-sensor', '--input-file', join(work, 'eve.json')], { encoding: 'utf8' })
  check('collector sends 7 events from 311 records (scan summarised)', output.includes('accepted=7') && output.includes('rejected=0'))

  await page.goto(`${url}/#threat-detection`)
  await page.getByLabel('Tenant ID').fill('tenant_default')
  await page.getByLabel('Access token').fill(tokens.user_analyst)
  await page.getByRole('button', { name: 'Sign in' }).click()
  const queue = page.locator('section.panel').first()
  for (const title of ['Port scan or host sweep', 'Network attack signature', 'Event matches a threat intelligence indicator'])
    check(`alert raised: ${title}`, await queue.getByRole('cell', { name: title, exact: true }).first().waitFor({ timeout: 10000 }).then(() => true, () => false))

  await queue.getByRole('cell', { name: 'Port scan or host sweep' }).first().click()
  let facts = page.getByRole('region', { name: 'Key facts' })
  await facts.getByText('Network', { exact: true }).waitFor()
  let text = await facts.textContent()
  check('scan: 300 ports from Kali to Ubuntu (target machine)', text.includes('300 ports on 1 host(s)') && text.includes('192.168.159.145') && text.includes('Target machine192.168.159.142'))
  await page.getByRole('button', { name: 'Close' }).click()

  const signature = queue.getByRole('row').filter({ hasText: 'Network attack signature' })
  const rows = await signature.count()
  let sawSqlmap = false
  for (let i = 0; i < rows && !sawSqlmap; i++) {
    await signature.nth(i).click()
    facts = page.getByRole('region', { name: 'Key facts' })
    await facts.getByText('Network', { exact: true }).waitFor()
    text = await facts.textContent()
    sawSqlmap = text.includes('ET SCAN Sqlmap SQL Injection Scan') && text.includes('MITRE T1595') && text.includes('sqlmap/1.7.2')
    if (screenshot && sawSqlmap) await page.screenshot({ path: screenshot, fullPage: true })
    await page.getByRole('button', { name: 'Close' }).click()
  }
  check('IDS alert: signature, MITRE technique and the attacker user agent', sawSqlmap)

  await page.goto(`${url}/#network`)
  await page.getByRole('heading', { name: 'Network', exact: true }).waitFor()
  const metrics = page.getByLabel('Network activity')
  await metrics.getByText('Signature alerts').waitFor()
  const pageText = await page.locator('.page-content').textContent()
  check('Network page: activity counts, scan row, signatures, domains, TLS sites',
    pageText.includes('ET SCAN Sqlmap SQL Injection Scan') && pageText.includes('evil-c2.example.net') &&
    pageText.includes('c2.example.test') && pageText.includes('port scan') && pageText.includes('192.168.159.145'))
  check('Network page: alerts by rule', pageText.includes('Port scan or host sweep') && pageText.includes('Network attack signature'))
  if (screenshot) await page.screenshot({ path: screenshot.replace('.png', '-page.png'), fullPage: true })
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
