// Browser end-to-end test for H3.2 (Windows endpoint telemetry): Windows Security and Sysmon events go
// through the Windows collector; brute force, credential dumping and other rules raise alerts; Key facts
// show the logon type, the attacker's computer name, the elevated program and its hash.
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { dirname, join } from 'node:path'
import { tmpdir } from 'node:os'
const { chromium } = createRequire(import.meta.url)('playwright')

const [url, tokensFile, screenshot] = process.argv.slice(2)
const tokens = JSON.parse(readFileSync(tokensFile, 'utf8'))
const collector = JSON.parse(readFileSync(join(dirname(tokensFile), 'collector-windows.json'), 'utf8'))
const results = []
const check = (name, ok) => { results.push([name, ok]); console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}`) }

// Move the sample's event times to "a few minutes ago", 5 seconds apart, keeping their order.
const sample = readFileSync(join(process.env.E2E_ROOT, 'tests/fixtures/windows_events_sample.xml'), 'utf8')
let i = 0
const start = Date.now() - 5 * 60 * 1000
const shifted = sample.replace(/SystemTime='[^']+'/g, () => `SystemTime='${new Date(start + (i++) * 5000).toISOString()}'`)
const work = mkdtempSync(join(tmpdir(), 'sentinel-e2e-win-'))
writeFileSync(join(work, 'events.xml'), shifted)

const browser = await chromium.launch()
const page = await browser.newPage({ viewport: { width: 1400, height: 1200 } })
const pageErrors = []
page.on('pageerror', error => pageErrors.push(error.message))
page.on('console', message => { if (message.type() === 'error' && !message.text().startsWith('Failed to load resource')) pageErrors.push(message.text()) })

try {
  const output = execFileSync(process.env.E2E_PYTHON, [join(process.env.E2E_ROOT, 'tools/collector/windows_collector.py'),
    '--api', process.env.E2E_API, '--tenant', 'tenant_default', '--key-id', collector.key_id,
    '--private-key-file', collector.key_file, '--input-file', join(work, 'events.xml')], { encoding: 'utf8' })
  check('Windows collector sends 27 events and skips 2', output.includes('accepted=27') && output.includes('skipped=2') && output.includes('rejected=0'))

  await page.goto(`${url}/#threat-detection`)
  await page.getByLabel('Tenant ID').fill('tenant_default')
  await page.getByLabel('Access token').fill(tokens.user_analyst)
  await page.getByRole('button', { name: 'Sign in' }).click()
  const queue = page.locator('section.panel').first()
  for (const title of ['Credential dumping (LSASS)', 'Backups or recovery deleted', 'Office document started a shell',
    'Encoded PowerShell command', 'Windows event log cleared', 'Antivirus detected a threat', 'PowerShell download and run', 'Successful login after repeated failures', 'Privileged role granted'])
    check(`alert raised: ${title}`, await queue.getByRole('cell', { name: title }).first().waitFor({ timeout: 10000 }).then(() => true, () => false))

  await queue.getByRole('cell', { name: 'Successful login after repeated failures' }).first().click()
  let facts = page.getByRole('region', { name: 'Key facts' })
  await facts.getByText('How', { exact: true }).waitFor()
  let text = await facts.textContent()
  check('logon: attacker IP, computer name and logon type', text.includes('192.168.56.66') && text.includes('kali') && text.includes('network (file share, remote tool)'))
  await page.getByRole('button', { name: 'Close' }).click()

  await queue.getByRole('cell', { name: 'Credential dumping (LSASS)' }).first().click()
  facts = page.getByRole('region', { name: 'Key facts' })
  await facts.getByText('Program', { exact: true }).waitFor()
  text = await facts.textContent()
  check('program: command, elevated, hash and parent', text.includes('comsvcs.dll') && text.includes('elevated (high)') && text.includes('ab'.repeat(32)) && text.includes('cmd.exe'))
  await page.getByRole('button', { name: 'Close' }).click()

  await queue.getByRole('cell', { name: 'Encoded PowerShell command' }).first().click()
  facts = page.getByRole('region', { name: 'Key facts' })
  const decoded = facts.getByLabel('Decoded command')
  await decoded.waitFor()
  text = await facts.textContent()
  check('encoded PowerShell decoded as text, with warnings', (await decoded.textContent()) === 'IEX (New-Object Net.WebClient)' &&
    text.includes('runs text as code (Invoke-Expression)') && text.includes('never run'))
  const alertDrawer = page.getByRole('dialog').first()
  await alertDrawer.locator('dt', { hasText: 'Triggering event' }).locator('xpath=following-sibling::dd').getByRole('button').click()
  const eventDrawer = page.getByRole('dialog', { name: 'Event details' })
  await eventDrawer.waitFor()
  const eventText = await eventDrawer.textContent()
  check('triggering event opens the full event', eventText.includes('process.command_line') && eventText.includes('powershell.exe'))
  if (screenshot) await page.screenshot({ path: screenshot, fullPage: true })
  await eventDrawer.getByRole('button', { name: 'Close' }).click()
  check('closing the event returns to the alert', await eventDrawer.count() === 0 && await page.getByRole('region', { name: 'Key facts' }).count() === 1)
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
