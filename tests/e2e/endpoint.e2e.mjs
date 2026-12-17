// Browser end-to-end test for H3.1 (Linux endpoint telemetry): a real auditd log captured while
// running attack-like commands goes through the auditd collector; the process rules raise alerts;
// the alert's Key facts show the program, its parent and the user; the Rules page shows MITRE IDs.
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { tmpdir } from 'node:os'
const { chromium } = createRequire(import.meta.url)('playwright')

const [url, tokensFile, screenshot] = process.argv.slice(2)
const tokens = JSON.parse(readFileSync(tokensFile, 'utf8'))
const collector = JSON.parse(readFileSync(join(dirname(tokensFile), 'collector-auditd.json'), 'utf8'))
const results = []
const check = (name, ok) => { results.push([name, ok]); console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}`) }

// Shift the captured audit timestamps to "a few minutes ago" so the test never ages out.
const sample = readFileSync(join(process.env.E2E_ROOT, 'tests/fixtures/auditd_sample.txt'), 'utf8')
const first = Number(sample.match(/audit\((\d+)\./)[1])
const shift = Math.floor(Date.now() / 1000) - 300 - first
const work = mkdtempSync(join(tmpdir(), 'sentinel-e2e-auditd-'))
writeFileSync(join(work, 'audit.log'), sample.replace(/audit\((\d+)\./g, (_m, ts) => `audit(${Number(ts) + shift}.`))

const browser = await chromium.launch()
const page = await browser.newPage({ viewport: { width: 1400, height: 1200 } })
const pageErrors = []
page.on('pageerror', error => pageErrors.push(error.message))
page.on('console', message => { if (message.type() === 'error' && !message.text().startsWith('Failed to load resource')) pageErrors.push(message.text()) })

try {
  const output = execFileSync(process.env.E2E_PYTHON, [join(process.env.E2E_ROOT, 'tools/collector/auditd_collector.py'),
    '--api', process.env.E2E_API, '--tenant', 'tenant_default', '--key-id', collector.key_id,
    '--private-key-file', collector.key_file, '--host', 'e2e-vm', '--input-file', join(work, 'audit.log')], { encoding: 'utf8' })
  const accepted = Number((output.match(/accepted=(\d+)/) ?? [])[1] ?? 0)
  check(`auditd collector sends the captured events (accepted=${accepted})`, accepted >= 20 && output.includes('rejected=0'))

  await page.goto(`${url}/#threat-detection`)
  await page.getByLabel('Tenant ID').fill('tenant_default')
  await page.getByLabel('Access token').fill(tokens.user_analyst)
  await page.getByRole('button', { name: 'Sign in' }).click()
  const queue = page.locator('section.panel').first()
  for (const title of ['Reverse shell command', 'Download and execute', 'Local account or sudo file changed', 'Audit configuration changed'])
    check(`alert raised: ${title}`, await queue.getByRole('cell', { name: title }).first().waitFor({ timeout: 10000 }).then(() => true, () => false))
  await queue.getByRole('cell', { name: 'Program run from a temporary folder' }).first().click()
  const facts = page.getByRole('region', { name: 'Key facts' })
  await facts.getByText('Program', { exact: true }).waitFor()
  const text = await facts.textContent()
  check('program: command line and temp-folder warning', text.includes('/tmp/.hidden_tool --beacon') && text.includes('runs from a temporary folder'))
  check('program: started by bash', text.includes('Started by') && text.includes('bash'))
  check('who: the lab user', text.includes('labuser'))
  check('machine: e2e-vm', text.includes('e2e-vm'))
  if (screenshot) await page.screenshot({ path: screenshot, fullPage: true })
  await page.getByRole('button', { name: 'Close' }).click()

  await page.goto(`${url}/#rules`)
  await page.getByRole('heading', { name: 'Detection rules' }).waitFor()
  await page.locator('tbody tr').filter({ hasText: 'Reverse shell command' }).first().click()
  const editor = page.getByRole('dialog', { name: 'Rule settings' })
  await editor.getByText('MITRE T1059.004').waitFor()
  check('rules page shows the MITRE technique', true)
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
