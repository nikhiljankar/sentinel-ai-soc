// Browser end-to-end test for M3 (SIEM): the real SSH collector sends signed events,
// and the Security Operations page shows them. Run through tests/e2e/run.sh.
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

// Real OpenSSH journal entries (journalctl -o json), timestamped now.
const now = Date.now() * 1000
const entry = (offset, message, identifier = 'sshd-session') => JSON.stringify({ MESSAGE: message, SYSLOG_IDENTIFIER: identifier,
  _HOSTNAME: 'e2e-vm', _PID: '4242', __CURSOR: `s=e2e;i=${offset}`, __REALTIME_TIMESTAMP: String(now - (10 - offset) * 1_000_000) })
const journal = [
  entry(1, 'Invalid user admin from 203.0.113.9 port 51020'),
  entry(2, 'Failed password for invalid user admin from 203.0.113.9 port 51020 ssh2'),
  entry(3, 'Failed password for invalid user admin from 203.0.113.9 port 51021 ssh2'),
  entry(4, 'Connection closed by 203.0.113.9 port 51021 [preauth]'),
  entry(5, 'Accepted publickey for ubuntu from 192.0.2.10 port 40000 ssh2: ED25519 SHA256:abc'),
].join('\n')
const work = mkdtempSync(join(tmpdir(), 'sentinel-e2e-journal-'))
writeFileSync(join(work, 'journal.json'), journal + '\n')
const runCollector = () => execFileSync(process.env.E2E_PYTHON, [join(process.env.E2E_ROOT, 'tools/collector/ssh_collector.py'),
  '--api', process.env.E2E_API, '--tenant', 'tenant_default', '--key-id', collector.key_id,
  '--private-key-file', collector.key_file, '--input-file', join(work, 'journal.json')], { encoding: 'utf8' })

const browser = await chromium.launch()
const page = await browser.newPage({ viewport: { width: 1400, height: 900 } })
const pageErrors = []
page.on('pageerror', error => pageErrors.push(error.message))
page.on('console', message => { if (message.type() === 'error' && !message.text().startsWith('Failed to load resource')) pageErrors.push(message.text()) })

async function signIn(user) {
  await page.goto(`${url}/#security-operations`)
  await page.getByLabel('Tenant ID').fill('tenant_default')
  await page.getByLabel('Access token').fill(tokens[user])
  await page.getByRole('button', { name: 'Sign in' }).click()
}

try {
  const first = runCollector()
  check('collector sends 4 SSH events and skips the unrelated line', first.includes('accepted=4') && first.includes('skipped=1'))
  const second = runCollector()
  check('re-running the collector creates no duplicates', second.includes('accepted=0') && second.includes('duplicate=4'))

  await signIn('user_analyst')
  await page.getByRole('heading', { name: 'Security events' }).waitFor()
  await page.getByText('SSH login failed for admin from 203.0.113.9 (password)').first().waitFor()
  check('analyst sees the events in the live feed', true)
  check('feed counts 4 events and 3 failures', await page.getByText('4 events · 3 failures').isVisible())
  check('successful login is shown', await page.getByText('SSH login succeeded for ubuntu from 192.0.2.10 (publickey)').isVisible())
  check('user and source IP columns are filled', await page.getByRole('cell', { name: '203.0.113.9' }).first().isVisible()
    && await page.getByRole('cell', { name: 'admin', exact: true }).first().isVisible())

  await page.getByText('SSH login attempt for unknown user admin from 203.0.113.9').click()
  const drawer = page.getByRole('dialog', { name: 'Event details' })
  await drawer.waitFor()
  check('event details show source fields', await drawer.getByText('ssh.invalid_user').isVisible()
    && await drawer.getByText('e2e-vm').first().isVisible())
  await drawer.getByRole('button', { name: 'Close' }).click()

  await page.getByLabel('Time range').selectOption('1')
  await page.getByText('4 events · 3 failures').waitFor()
  check('time range filter keeps recent events', true)
  if (screenshot) await page.screenshot({ path: screenshot, fullPage: true })

  await page.getByRole('button', { name: 'Sign out' }).click()
  await signIn('user_ro')
  await page.getByText('does not have permission to view security events').waitFor()
  check('read-only user cannot read security events', true)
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
