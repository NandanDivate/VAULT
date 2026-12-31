import React, { useCallback, useEffect, useRef, useState } from 'react';
import { MAX_FILE_SIZE_BYTES, MIN_PASSWORD_LENGTH } from '@vault/shared';
import { ApiError, api } from './api';
import {
  changeAccountPassword,
  decryptFileList,
  downloadDecryptedFile,
  loginWithPassword,
  prepareRegistration,
  recoverAccount,
  uploadEncryptedFile,
  type DecryptedFileItem,
  type VaultSession
} from './cryptoClient';

type Screen = 'login' | 'register' | 'recovery' | 'files' | 'settings';

function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB'];
  const exp = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / 1024 ** exp;
  return `${exp === 0 ? val : val.toFixed(val < 10 ? 2 : 1)} ${units[exp]}`;
}

function LockIcon() {
  return (
    <svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <rect x="3" y="11" width="18" height="11" rx="2" ry="2" />
      <path d="M7 11V7a5 5 0 0 1 10 0v4" />
    </svg>
  );
}

export function App() {
  const [screen, setScreen] = useState<Screen>('login');
  const [session, setSession] = useState<VaultSession | null>(null);

  // Global status banners
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  // Auth form fields
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [recoveryInput, setRecoveryInput] = useState('');
  const [shownRecoveryKey, setShownRecoveryKey] = useState<string | null>(null);
  const [recoveryConfirmed, setRecoveryConfirmed] = useState(false);
  const [pendingRegPayload, setPendingRegPayload] = useState<Awaited<ReturnType<typeof prepareRegistration>> | null>(null);

  // Files state
  const [files, setFiles] = useState<DecryptedFileItem[]>([]);
  const [usedBytes, setUsedBytes] = useState(0);
  const [quotaBytes, setQuotaBytes] = useState(1024 * 1024 * 1024);
  const [maxFileSizeBytes, setMaxFileSizeBytes] = useState(MAX_FILE_SIZE_BYTES);
  const [progress, setProgress] = useState<{ label: string; percent: number } | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const fileInputRef = useRef<HTMLInputElement | null>(null);

  // Settings form
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [newPasswordConfirm, setNewPasswordConfirm] = useState('');

  const clearFeedback = () => {
    setError(null);
    setNotice(null);
  };

  const refreshFiles = useCallback(async (activeSession: VaultSession) => {
    const [me, list] = await Promise.all([api.me(), api.listFiles()]);
    setUsedBytes(me.usedBytes);
    setQuotaBytes(me.quotaBytes);
    setMaxFileSizeBytes(me.maxFileSizeBytes);
    const decrypted = await decryptFileList(activeSession, list.files);
    setFiles(decrypted);
  }, []);

  useEffect(() => {
    if (session && screen === 'files') {
      refreshFiles(session).catch((err) => {
        if (err instanceof ApiError && err.status === 401) {
          setSession(null);
          setScreen('login');
          setError('Session expired. Please log in again.');
        } else {
          setError(err instanceof Error ? err.message : 'Failed to load files');
        }
      });
    }
  }, [session, screen, refreshFiles]);

  const handleLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    clearFeedback();
    setBusy(true);
    try {
      const nextSession = await loginWithPassword(email, password);
      setPassword('');
      setSession(nextSession);
      setScreen('files');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Login failed');
    } finally {
      setBusy(false);
    }
  };

  const handleStartRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    clearFeedback();
    if (password.length < MIN_PASSWORD_LENGTH) {
      setError(`Password must be at least ${MIN_PASSWORD_LENGTH} characters.`);
      return;
    }
    if (password !== confirmPassword) {
      setError('Passwords do not match.');
      return;
    }
    setBusy(true);
    try {
      const prepared = await prepareRegistration(email, password);
      setPendingRegPayload(prepared);
      setShownRecoveryKey(prepared.recoveryKeyFormatted);
      setRecoveryConfirmed(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to prepare registration');
    } finally {
      setBusy(false);
    }
  };

  const handleFinishRegister = async () => {
    if (!pendingRegPayload || !recoveryConfirmed) return;
    clearFeedback();
    setBusy(true);
    try {
      await api.register({
        userId: pendingRegPayload.userId,
        email: pendingRegPayload.email,
        salt: pendingRegPayload.salt,
        kdfParams: pendingRegPayload.kdfParams,
        authKey: pendingRegPayload.authKey,
        wrappedVaultKey: pendingRegPayload.wrappedVaultKey,
        recoveryWrappedKey: pendingRegPayload.recoveryWrappedKey,
        recoveryAuth: pendingRegPayload.recoveryAuth
      });
      const nextSession = await loginWithPassword(pendingRegPayload.email, password);
      setPassword('');
      setConfirmPassword('');
      setPendingRegPayload(null);
      setShownRecoveryKey(null);
      setRecoveryConfirmed(false);
      setSession(nextSession);
      setScreen('files');
      setNotice('Account created. All files are end-to-end encrypted in your browser.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Registration failed');
    } finally {
      setBusy(false);
    }
  };

  const handleRecovery = async (e: React.FormEvent) => {
    e.preventDefault();
    clearFeedback();
    if (newPassword.length < MIN_PASSWORD_LENGTH) {
      setError(`New password must be at least ${MIN_PASSWORD_LENGTH} characters.`);
      return;
    }
    if (newPassword !== newPasswordConfirm) {
      setError('New passwords do not match.');
      return;
    }
    setBusy(true);
    try {
      const res = await recoverAccount(email, recoveryInput, newPassword);
      setRecoveryInput('');
      setNewPassword('');
      setNewPasswordConfirm('');
      setShownRecoveryKey(res.newRecoveryKeyFormatted);
      setRecoveryConfirmed(false);
      setNotice('Account recovered and all previous sessions were revoked. Save your new recovery key.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Recovery failed');
    } finally {
      setBusy(false);
    }
  };

  const handleLogout = async () => {
    clearFeedback();
    try {
      await api.logout();
    } catch {
      // Ignore network errors on logout
    }
    setSession(null);
    setFiles([]);
    setScreen('login');
  };

  const handleUpload = async (file: File) => {
    if (!session || busy) return;
    clearFeedback();
    setBusy(true);
    try {
      await uploadEncryptedFile(session, file, maxFileSizeBytes, (info) => {
        setProgress({ label: info.phase, percent: info.percent });
      });
      setProgress(null);
      setNotice(`Uploaded "${file.name}" securely.`);
      await refreshFiles(session);
    } catch (err) {
      setProgress(null);
      setError(err instanceof Error ? err.message : 'Upload failed');
    } finally {
      setBusy(false);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const handleDownload = async (item: DecryptedFileItem) => {
    if (!session || busy) return;
    clearFeedback();
    setBusy(true);
    try {
      await downloadDecryptedFile(session, item.summary.id, (info) => {
        setProgress({ label: info.phase, percent: info.percent });
      });
      setProgress(null);
    } catch (err) {
      setProgress(null);
      setError(
        err instanceof Error
          ? `Download aborted (nothing saved): ${err.message}`
          : 'Download failed; nothing saved.'
      );
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (item: DecryptedFileItem) => {
    if (!session || busy) return;
    if (!window.confirm(`Delete "${item.metadata.filename}" permanently?`)) return;
    clearFeedback();
    setBusy(true);
    try {
      await api.deleteFile(item.summary.id);
      setNotice(`Deleted "${item.metadata.filename}".`);
      await refreshFiles(session);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Delete failed');
    } finally {
      setBusy(false);
    }
  };

  const handlePasswordChange = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!session) return;
    clearFeedback();
    if (newPassword.length < MIN_PASSWORD_LENGTH) {
      setError(`New password must be at least ${MIN_PASSWORD_LENGTH} characters.`);
      return;
    }
    if (newPassword !== newPasswordConfirm) {
      setError('New passwords do not match.');
      return;
    }
    setBusy(true);
    try {
      const { newWrappedVaultKey } = await changeAccountPassword(
        session,
        currentPassword,
        newPassword
      );
      setSession({ ...session, wrappedVaultKey: newWrappedVaultKey });
      setCurrentPassword('');
      setNewPassword('');
      setNewPasswordConfirm('');
      setNotice('Password updated. All other sessions were revoked. Your files were not re-encrypted.');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Password change failed');
    } finally {
      setBusy(false);
    }
  };

  const copyRecoveryKey = async () => {
    if (!shownRecoveryKey) return;
    try {
      await navigator.clipboard.writeText(shownRecoveryKey);
      setNotice('Recovery key copied to clipboard.');
    } catch {
      setError('Could not copy automatically. Please select and copy the key manually.');
    }
  };

  // Unauthenticated screens
  if (!session) {
    return (
      <div className="app-shell">
        <main className="auth-wrapper">
          <div className="auth-card">
            <div className="brand">
              <div className="brand-badge">
                <LockIcon />
              </div>
              <div>
                <p className="brand-title">Vault</p>
                <p className="brand-subtitle">Zero-knowledge distributed storage</p>
              </div>
            </div>

            {error && <div className="alert alert-error" role="alert">{error}</div>}
            {notice && <div className="alert alert-success" role="status">{notice}</div>}

            {screen === 'login' && (
              <form onSubmit={handleLogin}>
                <h1>Sign in</h1>
                <p className="muted">Your password never leaves your browser. Keys exist only in memory.</p>
                <div className="field">
                  <label htmlFor="login-email">Email</label>
                  <input
                    id="login-email"
                    type="email"
                    required
                    autoComplete="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="login-password">Password</label>
                  <input
                    id="login-password"
                    type="password"
                    required
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                </div>
                <button type="submit" className="btn btn-primary btn-full" disabled={busy}>
                  {busy ? 'Deriving key…' : 'Sign in'}
                </button>
                <div className="auth-links">
                  <button
                    type="button"
                    className="link-btn"
                    onClick={() => {
                      clearFeedback();
                      setScreen('register');
                    }}
                  >
                    Create account
                  </button>
                  <button
                    type="button"
                    className="link-btn"
                    onClick={() => {
                      clearFeedback();
                      setShownRecoveryKey(null);
                      setScreen('recovery');
                    }}
                  >
                    Recover account
                  </button>
                </div>
              </form>
            )}

            {screen === 'register' && !pendingRegPayload && (
              <form onSubmit={handleStartRegister}>
                <h1>Create account</h1>
                <p className="muted">Use at least {MIN_PASSWORD_LENGTH} characters. A recovery key will be shown once.</p>
                <div className="alert alert-warning">
                  Losing both your password and recovery key permanently loses access to all files.
                </div>
                <div className="field">
                  <label htmlFor="reg-email">Email</label>
                  <input
                    id="reg-email"
                    type="email"
                    required
                    autoComplete="email"
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="reg-password">Password (min {MIN_PASSWORD_LENGTH} chars)</label>
                  <input
                    id="reg-password"
                    type="password"
                    required
                    minLength={MIN_PASSWORD_LENGTH}
                    autoComplete="new-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="reg-confirm">Confirm password</label>
                  <input
                    id="reg-confirm"
                    type="password"
                    required
                    minLength={MIN_PASSWORD_LENGTH}
                    autoComplete="new-password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                  />
                </div>
                <button type="submit" className="btn btn-primary btn-full" disabled={busy}>
                  {busy ? 'Generating encrypted keys…' : 'Continue'}
                </button>
                <div className="auth-links">
                  <button
                    type="button"
                    className="link-btn"
                    onClick={() => {
                      clearFeedback();
                      setScreen('login');
                    }}
                  >
                    Back to sign in
                  </button>
                </div>
              </form>
            )}

            {screen === 'register' && pendingRegPayload && shownRecoveryKey && (
              <div>
                <h1>Save your recovery key</h1>
                <div className="alert alert-warning">
                  This key is shown <strong>only once</strong>. Losing both your password and recovery key permanently loses your files.
                </div>
                <div className="recovery-box" aria-label="Recovery key">{shownRecoveryKey}</div>
                <button type="button" className="btn btn-secondary btn-full" onClick={copyRecoveryKey}>
                  Copy recovery key
                </button>
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={recoveryConfirmed}
                    onChange={(e) => setRecoveryConfirmed(e.target.checked)}
                  />
                  <span>I have saved my recovery key in a safe place outside this browser.</span>
                </label>
                <button
                  type="button"
                  className="btn btn-primary btn-full"
                  disabled={!recoveryConfirmed || busy}
                  onClick={handleFinishRegister}
                >
                  {busy ? 'Creating account…' : 'Complete registration'}
                </button>
              </div>
            )}

            {screen === 'recovery' && !shownRecoveryKey && (
              <form onSubmit={handleRecovery}>
                <h1>Recover account</h1>
                <p className="muted">Enter your email, recovery key, and a new password.</p>
                <div className="field">
                  <label htmlFor="rec-email">Email</label>
                  <input
                    id="rec-email"
                    type="email"
                    required
                    value={email}
                    onChange={(e) => setEmail(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="rec-key">Recovery key</label>
                  <textarea
                    id="rec-key"
                    className="mono"
                    rows={2}
                    required
                    placeholder="XXXXXXXX-XXXXXXXX-..."
                    value={recoveryInput}
                    onChange={(e) => setRecoveryInput(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="rec-pw">New password (min {MIN_PASSWORD_LENGTH} chars)</label>
                  <input
                    id="rec-pw"
                    type="password"
                    required
                    minLength={MIN_PASSWORD_LENGTH}
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                  />
                </div>
                <div className="field">
                  <label htmlFor="rec-pw2">Confirm new password</label>
                  <input
                    id="rec-pw2"
                    type="password"
                    required
                    minLength={MIN_PASSWORD_LENGTH}
                    value={newPasswordConfirm}
                    onChange={(e) => setNewPasswordConfirm(e.target.value)}
                  />
                </div>
                <button type="submit" className="btn btn-primary btn-full" disabled={busy}>
                  {busy ? 'Recovering account…' : 'Reset password'}
                </button>
                <div className="auth-links">
                  <button
                    type="button"
                    className="link-btn"
                    onClick={() => {
                      clearFeedback();
                      setScreen('login');
                    }}
                  >
                    Back to sign in
                  </button>
                </div>
              </form>
            )}

            {screen === 'recovery' && shownRecoveryKey && (
              <div>
                <h1>Save your new recovery key</h1>
                <div className="alert alert-warning">
                  Your old recovery key no longer works. Losing both your password and this new recovery key permanently loses your files.
                </div>
                <div className="recovery-box">{shownRecoveryKey}</div>
                <button type="button" className="btn btn-secondary btn-full" onClick={copyRecoveryKey}>
                  Copy new recovery key
                </button>
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={recoveryConfirmed}
                    onChange={(e) => setRecoveryConfirmed(e.target.checked)}
                  />
                  <span>I have saved my new recovery key securely.</span>
                </label>
                <button
                  type="button"
                  className="btn btn-primary btn-full"
                  disabled={!recoveryConfirmed}
                  onClick={() => {
                    setShownRecoveryKey(null);
                    setRecoveryConfirmed(false);
                    clearFeedback();
                    setScreen('login');
                  }}
                >
                  Continue to sign in
                </button>
              </div>
            )}
          </div>
        </main>
      </div>
    );
  }

  // Authenticated shell
  const quotaPct = quotaBytes > 0 ? Math.min(100, Math.round((usedBytes / quotaBytes) * 100)) : 0;

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-inner">
          <div className="brand" style={{ marginBottom: 0 }}>
            <div className="brand-badge">
              <LockIcon />
            </div>
            <span className="brand-title">Vault</span>
          </div>
          <nav className="topbar-nav">
            <span className="user-pill" title={session.email}>{session.email}</span>
            <button
              type="button"
              className={`btn btn-sm ${screen === 'files' ? 'btn-primary' : 'btn-secondary'}`}
              onClick={() => {
                clearFeedback();
                setScreen('files');
              }}
            >
              Files
            </button>
            <button
              type="button"
              className={`btn btn-sm ${screen === 'settings' ? 'btn-primary' : 'btn-secondary'}`}
              onClick={() => {
                clearFeedback();
                setScreen('settings');
              }}
            >
              Settings
            </button>
            <button type="button" className="btn btn-sm btn-secondary" onClick={handleLogout}>
              Log out
            </button>
          </nav>
        </div>
      </header>

      <main className="container">
        {error && <div className="alert alert-error" role="alert">{error}</div>}
        {notice && <div className="alert alert-success" role="status">{notice}</div>}

        {progress && (
          <div className="card" aria-live="polite">
            <div className="quota-row">
              <span>{progress.label}</span>
              <span>{progress.percent}%</span>
            </div>
            <div className="progress-track">
              <div className="progress-fill" style={{ width: `${progress.percent}%` }} />
            </div>
          </div>
        )}

        {screen === 'files' && (
          <>
            <section className="card">
              <div className="quota-row">
                <span>Encrypted storage used</span>
                <span>{formatBytes(usedBytes)} / {formatBytes(quotaBytes)} ({quotaPct}%)</span>
              </div>
              <div className="progress-track">
                <div className="progress-fill" style={{ width: `${quotaPct}%` }} />
              </div>
            </section>

            <section className="card">
              <h2>Upload file</h2>
              <p className="muted">
                Files are split into 4 MiB chunks, padded, and encrypted with AES-256-GCM in your browser (max {formatBytes(maxFileSizeBytes)}).
              </p>
              <div
                className={`dropzone ${dragActive ? 'active' : ''}`}
                onClick={() => fileInputRef.current?.click()}
                onDragOver={(e) => {
                  e.preventDefault();
                  setDragActive(true);
                }}
                onDragLeave={() => setDragActive(false)}
                onDrop={(e) => {
                  e.preventDefault();
                  setDragActive(false);
                  const dropped = e.dataTransfer.files[0];
                  if (dropped) void handleUpload(dropped);
                }}
              >
                <input
                  ref={fileInputRef}
                  type="file"
                  disabled={busy}
                  onChange={(e) => {
                    const chosen = e.target.files?.[0];
                    if (chosen) void handleUpload(chosen);
                  }}
                />
                <p style={{ margin: '0 0 0.35rem', fontWeight: 600 }}>
                  {busy ? 'Working…' : 'Tap to choose a file or drop it here'}
                </p>
                <p style={{ margin: 0, fontSize: '0.82rem', color: 'var(--text-muted)' }}>
                  Any file type supported, including 0-byte files.
                </p>
              </div>
            </section>

            <section className="card">
              <h2>Your files</h2>
              {files.length === 0 ? (
                <div className="empty-state">No files uploaded yet.</div>
              ) : (
                <div className="file-list">
                  {files.map((item) => (
                    <div className="file-row" key={item.summary.id}>
                      <div className="file-info">
                        <div className="file-name">{item.metadata.filename}</div>
                        <div className="file-meta">
                          {formatBytes(item.metadata.size)} · {item.metadata.chunkCount} chunk{item.metadata.chunkCount === 1 ? '' : 's'} · {new Date(item.summary.createdAt).toLocaleString()}
                        </div>
                      </div>
                      <div className="file-actions">
                        <button
                          type="button"
                          className="btn btn-sm btn-primary"
                          disabled={busy || Boolean(item.error)}
                          onClick={() => void handleDownload(item)}
                        >
                          Download
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          disabled={busy}
                          onClick={() => void handleDelete(item)}
                        >
                          Delete
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </section>
          </>
        )}

        {screen === 'settings' && (
          <section className="card" style={{ maxWidth: 520, margin: '0 auto' }}>
            <h2>Change password</h2>
            <p className="muted">
              Changing your password re-wraps your vault key only. Existing encrypted files do not need to be re-encrypted.
            </p>
            <div className="alert alert-warning">
              Remember: losing both your password and recovery key permanently loses access to your files.
            </div>
            <form onSubmit={handlePasswordChange}>
              <div className="field">
                <label htmlFor="cur-pw">Current password</label>
                <input
                  id="cur-pw"
                  type="password"
                  required
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="new-pw">New password (min {MIN_PASSWORD_LENGTH} chars)</label>
                <input
                  id="new-pw"
                  type="password"
                  required
                  minLength={MIN_PASSWORD_LENGTH}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                />
              </div>
              <div className="field">
                <label htmlFor="new-pw2">Confirm new password</label>
                <input
                  id="new-pw2"
                  type="password"
                  required
                  minLength={MIN_PASSWORD_LENGTH}
                  value={newPasswordConfirm}
                  onChange={(e) => setNewPasswordConfirm(e.target.value)}
                />
              </div>
              <button type="submit" className="btn btn-primary btn-full" disabled={busy}>
                {busy ? 'Re-wrapping vault key…' : 'Update password'}
              </button>
            </form>
          </section>
        )}

        <p className="footer-note">
          Keys remain strictly in memory. Reloading this page locks the vault and requires sign-in again.
        </p>
      </main>
    </div>
  );
}
