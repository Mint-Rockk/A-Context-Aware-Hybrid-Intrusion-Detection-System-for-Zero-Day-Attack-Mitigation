import { expect, test } from '@playwright/test'

async function login(page: import('@playwright/test').Page) {
  await page.addInitScript(() => {
    localStorage.setItem('vigilix_access_token', 'e2e-token')
    localStorage.setItem('vigilix_role', 'admin')
  })
  await page.goto('/')
  await expect(page.getByText('VIGILIX')).toBeVisible()
}

test('navigation shell renders', async ({ page }) => {
  await login(page)
  await expect(page.getByText('VIGILIX')).toBeVisible()
  await expect(page.getByRole('link', { name: 'Dashboard' })).toBeVisible()
})

test('analyze page renders result section', async ({ page }) => {
  await login(page)
  await page.goto('/analyze')
  await expect(page.getByText('Live Analyze')).toBeVisible()
  await expect(page.getByText('Analyze Result')).toBeVisible()
})

test('upload page renders controls', async ({ page }) => {
  await login(page)
  await page.goto('/upload')
  await expect(page.getByText('Dataset Upload')).toBeVisible()
  await expect(page.getByText('Upload Dataset')).toBeVisible()
})
