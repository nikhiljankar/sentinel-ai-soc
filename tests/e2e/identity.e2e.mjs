// Browser end-to-end test for W2.3 (Identity & Access): the real Keycloak collector sends a
// distributed attack on one account, a Keycloak lockout and an admin-role grant; the analyst
// sees the identity alerts and per-account failures; a read-only user has no access.
import { execFileSync } from 'node:child_process'
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { createRequire } from 'node:module'
import { randomUUID } from 'node:crypto'
import { dirname, join } from 'node:path'
import { tmpdir } from 'node:os'
const { chromium } = createRequire(import.meta.url)('playwright')

const [url, tokensFile, screenshot] = process.argv.slice(2)
const tokens = JSON.parse(readFileSync(tokensFile, 'utf8'))
const collector = JSON.parse(readFileSync(join(dirname(tokensFile), 'collector-keycloak.json'), 'utf8'))
const results = []
const check = (name, ok) => { results.push([name, ok]); console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}`) }

const t0 = Date.now() - 120_000
const login = (i, ip, error) => ({ id: randomUUID(), time: t0 + i * 1000, type: 'LOGIN_ERROR', clientId: 'sentinel-cli',
  userId: randomUUID(), ipAddress: ip, error, details: { username: 'carol', grant_type: 'password' } })
const events = ['203.0.113.21', '203.0.113.22', '203.0.113.23', '203.0.113.21', '203.0.113.22']
  .map((ip, i) => login(i, ip, i === 4 ? 'user_temporarily_disabled' : 'invalid_user_credentials'))
events.push({ id: randomUUID(), time: t0 + 9000, operationType: 'CREATE', resourceType: 'CLIENT_ROLE_MAPPING',
  resourcePath: `users/${randomUUID()}/role-mappings/clients/${randomUUID()}`,
  authDetails: { userId: randomUUID(), ipAddress: '198.51.100.7' }, representation: JSON.stringify([{ name: 'realm-admin' }]) })
const work = mkdtempSync(join(tmpdir(), 'sentinel-e2e-idp-'))
writeFileSync(join(work, 'events.json'), JSON.stringify(events))

const browser = await chromium.launch()
const page = await browser.newPage({ viewport: { width: 1400, height: 1100 } })
const pageErrors = []
page.on('pageerror', error => pageErrors.push(error.message))
page.on('console', message => { if (message.type() === 'error' && !message.text().startsWith('Failed to load resource')) pageErrors.push(message.text()) })

async function signIn(user) {
  await page.goto(`${url}/#identity`)
  await page.getByLabel('Tenant ID').fill('tenant_default')
  await page.getByLabel('Access token').fill(tokens[user])
  await page.getByRole('button', { name: 'Sign in' }).click()
}

try {
  const output = execFileSync(process.env.E2E_PYTHON, [join(process.env.E2E_ROOT, 'tools/collector/keycloak_collector.py'),
    '--api', process.env.E2E_API, '--tenant', 'tenant_default', '--key-id', collector.key_id,
    '--private-key-file', collector.key_file, '--input-file', join(work, 'events.json')], { encoding: 'utf8' })
  check('Keycloak collector sends 6 events', output.includes('accepted=6'))

  await signIn('user_analyst')
  await page.getByRole('heading', { name: 'Identity', exact: true }).waitFor()
  const alertsPanel = page.locator('section.panel', { hasText: 'Identity alerts' })
  await alertsPanel.getByRole('cell', { name: 'One account attacked from several sources' }).waitFor()
  check('distributed attack on one account raises a high alert',
    (await alertsPanel.locator('tbody tr').filter({ hasText: 'One account attacked from several sources' }).textContent()).includes('high'))
  check('privileged role grant raises a high alert',
    (await alertsPanel.locator('tbody tr').filter({ hasText: 'Privileged role granted' }).textContent()).includes('high'))
  check('only meaningful alerts are listed (no per-failure info alerts)', await alertsPanel.locator('tbody tr').count() === 2)
  check('overview counts 5 failed sign-ins and 1 locked account',
    await page.getByText('5 failed sign-ins').isVisible() && await page.getByText('1 accounts locked by Keycloak').isVisible())
  const carol = page.locator('section.panel', { hasText: 'Failed sign-ins by account' }).locator('tbody tr').filter({ hasText: 'carol' })
  const row = await carol.textContent()
  check('per-account table shows 5 failures from 3 IPs and the lock', row.includes('5') && row.includes('203.0.113.23') && row.includes('locked'))
  check('recent events list the role grant', await page.getByText('Keycloak role realm-admin granted to user').isVisible())
  if (screenshot) await page.screenshot({ path: screenshot, fullPage: true })

  await page.goto(`${url}/#threat-detection`)
  await page.locator('section.panel').first().getByRole('cell', { name: 'Privileged role granted' }).waitFor()
  check('identity alerts are triaged on the Threat Detection page', true)
  

  await page.getByRole('button', { name: 'Sign out' }).click()
  await signIn('user_ro')
  await page.getByText('does not have permission to view identity events').waitFor()
  check('read-only user cannot view identity events', true)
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
