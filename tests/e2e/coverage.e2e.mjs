// Browser end-to-end test for H4 part 2: the MITRE ATT&CK coverage page. Network-sensor output (sqlmap signature
// tagged T1595, a port scan -> T1046) makes those techniques "detected"; rules show as "covered"; gaps are listed.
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
const sample = readFileSync(join(process.env.E2E_ROOT, 'tests/fixtures/suricata_eve_sample.json'), 'utf8')
const first = Date.parse(sample.match(/"timestamp":"([^"]+)"/)[1].replace(/\+0000$/, 'Z'))
const shift = Date.now() - 120000 - first
const shifted = sample.replace(/(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6})\+0000/g, (_m, t) =>
  new Date(Date.parse(t.slice(0, 23) + 'Z') + shift).toISOString().replace('Z', '') + t.slice(23) + '+0000')
const work = mkdtempSync(join(tmpdir(), 'sentinel-e2e-cov-'))
writeFileSync(join(work, 'eve.json'), shifted)

const browser = await chromium.launch()
const page = await browser.newPage({ viewport: { width: 1500, height: 1200 } })
const pageErrors = []
page.on('pageerror', error => pageErrors.push(error.message))
page.on('console', message => { if (message.type() === 'error' && !message.text().startsWith('Failed to load resource')) pageErrors.push(message.text()) })
try {
  execFileSync(process.env.E2E_PYTHON, [join(process.env.E2E_ROOT, 'tools/collector/suricata_collector.py'), '--api', process.env.E2E_API,
    '--tenant', 'tenant_default', '--key-id', collector.key_id, '--private-key-file', collector.key_file, '--input-file', join(work, 'eve.json')])
  await page.goto(`${url}/#coverage`)
  await page.getByLabel('Tenant ID').fill('tenant_default')
  await page.getByLabel('Access token').fill(tokens.user_analyst)
  await page.getByRole('button', { name: 'Sign in' }).click()
  await page.getByRole('heading', { name: 'ATT&CK coverage' }).waitFor()
  const summary = await page.getByLabel('Coverage summary').textContent()
  check('summary: techniques covered out of the reference set', /Techniques covered\s*\d+ \/ \d+/.test(summary))
  const matrix = page.getByRole('table', { name: 'ATT&CK matrix' })
  check('14 tactics shown', await matrix.getByRole('columnheader').count() >= 14)
  const scanning = matrix.getByRole('cell', { name: /T1595/ }).first()
  check('T1595 Active Scanning detected (from the sqlmap signature)', (await scanning.getAttribute('class')).includes('coverage-detected'))
  check('T1046 Network Service Discovery detected (port scan)', (await matrix.getByRole('cell', { name: /T1046/ }).first().getAttribute('class')).includes('coverage-detected'))
  await matrix.getByRole('cell', { name: /T1059/ }).first().click()
  let detail = await page.locator('section.panel').last().textContent()
  check('T1059: covered by the shell and PowerShell rules', detail.includes('Reverse shell command') && detail.includes('Encoded PowerShell command'))
  await matrix.getByRole('cell', { name: /T1041/ }).first().click()
  detail = await page.locator('section.panel').last().textContent()
  check('T1041 exfiltration over C2 shown as a gap', detail.includes('No SENTINEL rule detects this technique yet'))
  if (screenshot) await page.screenshot({ path: screenshot, fullPage: true })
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
