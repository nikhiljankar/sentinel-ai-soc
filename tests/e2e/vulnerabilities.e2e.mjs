// Browser end-to-end test for W2.2 (Vulnerability management): an analyst imports a Trivy scan
// for an asset, sees it ranked by risk, re-scans so a patched CVE is closed, and a read-only
// user can view but not import or sync.
import { readFileSync } from 'node:fs'
import { createRequire } from 'node:module'
const { chromium } = createRequire(import.meta.url)('playwright')

const [url, tokensFile, screenshot] = process.argv.slice(2)
const tokens = JSON.parse(readFileSync(tokensFile, 'utf8'))
const results = []
const check = (name, ok) => { results.push([name, ok]); console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}`) }
const vuln = (cve, pkg, severity, score) => ({ VulnerabilityID: cve, PkgName: pkg, InstalledVersion: '1.0', FixedVersion: '1.1',
  Severity: severity, Title: `${cve} test`, CVSS: { nvd: { V3Score: score } } })
const trivy = (...vulns) => JSON.stringify({ ArtifactName: 'web-e2e', Results: [{ Target: 'os', Vulnerabilities: vulns }] })

const browser = await chromium.launch()
const page = await browser.newPage({ viewport: { width: 1400, height: 1100 } })
const pageErrors = []
page.on('pageerror', error => pageErrors.push(error.message))
page.on('console', message => { if (message.type() === 'error' && !message.text().startsWith('Failed to load resource')) pageErrors.push(message.text()) })

async function signIn(user) {
  await page.goto(`${url}/#vulnerabilities`)
  await page.getByLabel('Tenant ID').fill('tenant_default')
  await page.getByLabel('Access token').fill(tokens[user])
  await page.getByRole('button', { name: 'Sign in' }).click()
}

try {
  const created = await fetch(`${process.env.E2E_API}/api/v1/tenants/tenant_default/assets`, { method: 'POST',
    headers: { Authorization: `Bearer ${tokens.user_admin}`, 'X-Tenant-ID': 'tenant_default', 'Content-Type': 'application/json' },
    body: JSON.stringify({ asset_type: 'server', name: 'web-e2e', criticality: 'high' }) })
  check('test asset created through the API', created.status === 201)

  await signIn('user_analyst')
  await page.getByRole('heading', { name: 'Vulnerabilities', exact: true }).waitFor()
  await page.getByLabel('Asset').locator('option', { hasText: 'web-e2e' }).waitFor({ state: 'attached' })
  const box = page.locator('textarea[name="report"]')
  await box.fill('{not json')
  await page.getByRole('button', { name: 'Import scan' }).click()
  check('invalid JSON is refused with a hint', await page.getByText('The scan is not valid JSON').isVisible())

  await box.fill(trivy(vuln('CVE-2024-3094', 'xz-utils', 'CRITICAL', 10), vuln('CVE-2023-4863', 'libwebp', 'HIGH', 8.8)))
  await page.getByRole('button', { name: 'Import scan' }).click()
  await page.getByText('Scan imported: 2 vulnerabilities (2 new').waitFor()
  check('analyst imports a 2-CVE scan', true)
  const riskPanel = page.locator('section.panel', { hasText: 'Assets by risk' })
  const riskRow = riskPanel.locator('tbody tr').filter({ hasText: 'web-e2e' })
  await riskRow.waitFor()
  check('asset is ranked with risk 15.2 (10 × 1.5 for high criticality + 0.2)', (await riskRow.textContent()).includes('15.2'))
  const findings = page.locator('section.panel', { hasText: 'Findings' }).last()
  check('most severe CVE is listed first', (await findings.locator('tbody tr').first().textContent()).includes('CVE-2024-3094'))

  await page.getByRole('button', { name: 'Sync CISA KEV' }).click()
  await page.getByText(/CISA KEV synced|CISA KEV sync failed/).waitFor({ timeout: 45000 })
  check('KEV sync reports its result (synced, or failed with a reason)', true)

  await box.fill(trivy(vuln('CVE-2024-3094', 'xz-utils', 'CRITICAL', 10)))
  await page.getByRole('button', { name: 'Import scan' }).click()
  await page.getByText('1 fixed since last scan').waitFor()
  check('re-scan closes the patched CVE', true)
  await page.getByLabel('Status').selectOption('fixed')
  await findings.getByText('CVE-2023-4863').waitFor()
  check('patched CVE appears under Fixed', true)
  if (screenshot) await page.screenshot({ path: screenshot, fullPage: true })

  await page.getByRole('button', { name: 'Sign out' }).click()
  await signIn('user_ro')
  await page.locator('section.panel', { hasText: 'Findings' }).last().getByText('CVE-2024-3094').waitFor()
  check('read-only user can view findings', true)
  check('read-only user has no import or sync controls',
    await page.getByRole('button', { name: 'Import scan' }).count() === 0 && await page.getByRole('button', { name: 'Sync CISA KEV' }).count() === 0)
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
