import { createHash } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { expect, test } from '@playwright/test';

function sha256(buf: Buffer): string {
  return createHash('sha256').update(buf).digest('hex');
}

test('register, confirm recovery key, upload, reload locks vault, login, download, delete', async ({
  page
}) => {
  const email = `e2e-${Date.now()}@example.com`;
  const password = 'e2e-strong-password-2026!';
  const content = Buffer.from('Hello zero-knowledge distributed Vault E2E!');
  const expectedHash = sha256(content);

  await page.goto('/');
  await page.getByRole('button', { name: 'Create account' }).click();
  await page.getByLabel('Email').fill(email);
  await page.getByLabel(/^Password \(/).fill(password);
  await page.getByLabel('Confirm password').fill(password);
  await page.getByLabel('Accept Terms of Service').check();
  await page.getByRole('button', { name: 'Continue' }).click();

  // Recovery key shown once
  const recoveryBox = page.getByLabel('Recovery key', { exact: true });
  await expect(recoveryBox).toBeVisible();
  const recoveryKeyText = (await recoveryBox.textContent())?.trim() ?? '';
  expect(recoveryKeyText.split('-')).toHaveLength(8);

  const finishBtn = page.getByRole('button', { name: 'Complete registration' });
  await expect(finishBtn).toBeDisabled();
  await page.getByRole('checkbox').check();
  await expect(finishBtn).toBeEnabled();
  await finishBtn.click();

  // Should land on files screen
  await expect(page.getByRole('heading', { name: 'Your files' })).toBeVisible();

  // Upload a binary file via hidden input
  const fileInput = page.locator('input[type="file"]');
  await fileInput.setInputFiles({
    name: 'e2e-sample.txt',
    mimeType: 'text/plain',
    buffer: content
  });
  const fileNameCell = page.locator('td.col-name', { hasText: 'e2e-sample.txt' });
  await expect(fileNameCell).toBeVisible();

  // Verify no keys leaked into localStorage or sessionStorage
  const storageKeys = await page.evaluate(() => ({
    local: Object.keys(window.localStorage),
    session: Object.keys(window.sessionStorage)
  }));
  expect(storageKeys.local).toHaveLength(0);
  expect(storageKeys.session).toHaveLength(0);

  // Page reload requires login again
  await page.reload();
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();

  // Sign back in and download
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Password').fill(password);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await expect(fileNameCell).toBeVisible();

  const downloadPromise = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Download' }).click();
  const download = await downloadPromise;
  const path = await download.path();
  expect(path).toBeTruthy();
  const downloadedBuf = await readFile(path!);
  expect(sha256(downloadedBuf)).toBe(expectedHash);

  // Mobile viewport sanity check (table cells switch to display: block at <= 640px)
  await page.setViewportSize({ width: 390, height: 844 });
  await expect(fileNameCell).toBeVisible();

  // Delete file
  page.once('dialog', (dialog) => dialog.accept());
  await page.getByRole('button', { name: 'Delete' }).click();
  await expect(page.getByText('No files uploaded yet.')).toBeVisible();

  // Logout
  await page.getByRole('button', { name: 'Log out' }).click();
  await expect(page.getByRole('heading', { name: 'Sign in' })).toBeVisible();
});
