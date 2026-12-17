// Browser end-to-end test for M1 (sign-in) and M2 (Asset Management).
// Runs against tests/e2e/e2e_server.py through the Vite dev server.
// Usage: node tests/e2e/assets.e2e.mjs <dashboard-url> <tokens.json> [screenshot.png]
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
// require() also resolves a globally installed Playwright (NODE_PATH); ESM import would not.
const { chromium } = createRequire(import.meta.url)('playwright')

const [url, tokensFile, screenshot] = process.argv.slice(2)
const tokens = JSON.parse(readFileSync(tokensFile, 'utf8'))
const results = []
const check = (name, ok) => { results.push([name, ok]); console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}`) }

const browser = await chromium.launch()
const page = await browser.newPage({ viewport: { width: 1400, height: 900 } })
page.on('dialog', dialog => dialog.accept())
const consoleErrors = []
// Expected HTTP 401/404 responses are logged by the browser as resource errors; only count script errors.
page.on('console', message => { if (message.type() === 'error' && !message.text().startsWith('Failed to load resource')) consoleErrors.push(message.text()) })
page.on('pageerror', error => consoleErrors.push(error.message))

async function signIn(user) {
  await page.goto(`${url}/#assets`)
  await page.getByLabel('Tenant ID').fill('tenant_default')
  await page.getByLabel('Access token').fill(tokens[user])
  await page.getByRole('button', { name: 'Sign in' }).click()
  await page.getByRole('heading', { name: 'Asset inventory' }).waitFor()
}

try {
  // M1: sign-in gate and session
  await page.goto(`${url}/#assets`)
  check('signed-out users see the sign-in form, not data', await page.getByRole('heading', { name: 'Sign in to SENTINEL AI' }).isVisible())
  await page.getByLabel('Tenant ID').fill('tenant_default')
  await page.getByLabel('Access token').fill('not-a-real-token')
  await page.getByRole('button', { name: 'Sign in' }).click()
  await page.getByRole('alert').waitFor()
  check('an invalid token is rejected', (await page.getByRole('alert').textContent()).length > 0)
  await signIn('user_admin')
  check('admin signs in and sees the tenant in the top bar', await page.getByText('Tenant tenant_default').isVisible())

  // M2: empty state, then create
  await page.getByText('No assets match').waitFor()
  check('another tenant’s asset is not visible', !(await page.getByText('other-tenant-secret-host').isVisible()))
  await page.getByRole('button', { name: 'Add asset' }).click()
  await page.locator('input[name="name"]').fill('web-01')
  await page.locator('select[name="asset_type"]').selectOption('server')
  await page.locator('select[name="criticality"]').selectOption('high')
  await page.locator('input[name="environment"]').fill('production')
  await page.locator('input[name="hostname"]').fill('web-01.example.com')
  await page.locator('input[name="tags"]').fill('linux, web')
  await page.getByRole('button', { name: 'Create asset' }).click()
  await page.getByRole('cell', { name: 'web-01', exact: true }).waitFor()
  check('a new asset is created and listed', true)
  check('the inventory count updates', await page.getByText('1 asset', { exact: true }).isVisible())

  // filters
  await page.getByLabel('Criticality').selectOption('low')
  await page.getByRole('button', { name: 'Apply' }).click()
  await page.getByText('No assets match').waitFor()
  check('filtering by criticality excludes non-matching assets', true)
  await page.getByLabel('Criticality').selectOption('')
  await page.getByLabel('Search assets').fill('web-01')
  await page.getByRole('button', { name: 'Apply' }).click()
  await page.getByRole('cell', { name: 'web-01', exact: true }).waitFor()
  check('search finds the asset', true)

  // details, edit with optimistic version, retire
  await page.getByRole('cell', { name: 'web-01', exact: true }).click()
  const drawer = page.getByRole('dialog', { name: 'Asset web-01' })
  await drawer.waitFor()
  check('details show the hostname', await drawer.getByText('web-01.example.com').first().isVisible())
  await drawer.getByRole('button', { name: 'Edit' }).click()
  await drawer.locator('input[name="environment"]').fill('staging')
  await drawer.locator('select[name="lifecycle_state"]').selectOption('under_maintenance')
  await drawer.getByRole('button', { name: 'Save changes' }).click()
  await drawer.getByText('staging').waitFor()
  check('edits are saved (environment staging, version 2)', await drawer.getByText('under maintenance').first().isVisible()
    && await drawer.locator('dd', { hasText: /^2$/ }).isVisible())
  await drawer.getByRole('button', { name: 'Retire' }).click()
  await drawer.getByText('decommissioned').first().waitFor()
  check('retire marks the asset decommissioned', true)
  check('a retired asset can no longer be edited', !(await drawer.getByRole('button', { name: 'Edit' }).isVisible()))
  await drawer.getByRole('button', { name: 'Close' }).click()
  if (screenshot) await page.screenshot({ path: screenshot, fullPage: true })

  // sign out, then read-only user
  await page.getByRole('button', { name: 'Sign out' }).click()
  await page.getByRole('heading', { name: 'Sign in to SENTINEL AI' }).waitFor()
  check('sign-out returns to the sign-in form', true)
  await signIn('user_ro')
  await page.getByRole('cell', { name: 'web-01', exact: true }).waitFor()
  check('read-only user can view assets', true)
  check('read-only user has no “Add asset” button', !(await page.getByRole('button', { name: 'Add asset' }).isVisible()))
  await page.getByRole('cell', { name: 'web-01', exact: true }).click()
  check('read-only user has no Edit or Retire actions', !(await page.getByRole('button', { name: 'Edit' }).isVisible())
    && !(await page.getByRole('button', { name: 'Retire' }).isVisible()))
  check('no browser console errors', consoleErrors.length === 0)
  if (consoleErrors.length) console.log(consoleErrors.join('\n'))
} catch (error) {
  check(`unexpected error: ${error.message.split('\n')[0]}`, false)
} finally {
  await browser.close()
}
const failed = results.filter(([, ok]) => !ok).length
console.log(`\n${results.length - failed} passed, ${failed} failed`)
process.exit(failed ? 1 : 0)
