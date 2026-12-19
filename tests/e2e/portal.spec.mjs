import { test, expect } from '@playwright/test';

test.describe('TrapGuard Public Portal Cross-Browser E2E (#484, #981)', () => {
  test('homepage renders, theme toggles dark/light, and install modal works', async ({ page }) => {
    await page.goto('/');
    await expect(page).toHaveTitle(/TrapGuard/i);

    const themeBtn = page.locator('#tg-theme-btn');
    if (await themeBtn.count()) {
      await themeBtn.click();
      await expect(page.locator('body')).toHaveClass(/tp-dark/);
      await themeBtn.click();
      await expect(page.locator('body')).not.toHaveClass(/tp-dark/);
    }

    const installTrigger = page.locator('a[onclick*="tgOpenInstall"], button[onclick*="tgOpenInstall"]').first();
    if (await installTrigger.count()) {
      await installTrigger.click();
      await expect(page.locator('#tg-install-modal')).toBeVisible();
      await page.keyboard.press('Escape');
      await expect(page.locator('#tg-install-modal')).toBeHidden();
    }
  });

  test('/status displays RUM Web Vitals & Anonymous Global Telemetry', async ({ page }) => {
    const res = await page.goto('/status');
    expect(res?.status()).toBe(200);
    await expect(page.getByText('Anonymous Global Fleet Telemetry')).toBeVisible();
    await expect(page.getByText('Core Web Vitals (RUM P75)')).toBeVisible();
  });

  test('/live-proxies and /rules render cleanly with zero console errors', async ({ page }) => {
    const errors = [];
    page.on('pageerror', (e) => errors.push(String(e)));

    const r1 = await page.goto('/live-proxies');
    expect(r1?.status()).toBe(200);
    await expect(page.getByText('Verify Proxy Type')).toBeVisible();

    const r2 = await page.goto('/rules');
    expect(r2?.status()).toBe(200);
    expect(errors).toEqual([]);
  });
});
