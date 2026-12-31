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
  const [pendingRegPayload, setPendingRegPayload] = useState<Awaited<
    ReturnType<typeof prepareRegistration>
  > | null>(null);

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
      setNotice('Account created. Encryption keys remain strictly in memory.');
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
      setNotice('Account recovered. All prior sessions were revoked.');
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
      setNotice(`Uploaded "${file.name}".`);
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
      setNotice('Password updated. Prior sessions were revoked. Existing files were not re-encrypted.');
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
      setError('Could not copy automatically. Select and copy the key manually.');
    }
  };

  if (!session) {
    return (
      <div className="app-shell">
        <main className="auth-wrapper">
          <div className="auth-card">
            <div className="brand-header">
              <p className="wordmark">Vault</p>
              <p className="wordmark-sub">Encrypted Storage</p>
            </div>

            {error && (
              <div className="alert alert-error" role="alert">
                {error}
              </div>
            )}
            {notice && (
              <div className="alert alert-success" role="status">
                {notice}
              </div>
            )}

            {screen === 'login' && (
              <form onSubmit={handleLogin}>
                <h1>Sign in</h1>
                <p className="muted">
                  Keys are derived client-side and kept in memory only.
                </p>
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
                  {busy ? 'Deriving key...' : 'Sign in'}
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
                <p className="muted">
                  Minimum {MIN_PASSWORD_LENGTH} characters. A recovery key is generated once.
                </p>
                <div className="alert alert-warning">
                  Losing both your password and recovery key permanently loses access to your files.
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
                  {busy ? 'Generating keys...' : 'Continue'}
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
                <h1>Save recovery key</h1>
                <div className="alert alert-warning">
                  Shown <strong>once</strong>. Losing both your password and recovery key permanently loses your files.
                </div>
                <div className="recovery-box" aria-label="Recovery key">
                  {shownRecoveryKey}
                </div>
                <button type="button" className="btn btn-secondary btn-full" onClick={copyRecoveryKey}>
                  Copy recovery key
                </button>
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={recoveryConfirmed}
                    onChange={(e) => setRecoveryConfirmed(e.target.checked)}
                  />
                  <span>I have saved this recovery key outside this browser.</span>
                </label>
                <button
                  type="button"
                  className="btn btn-primary btn-full"
                  disabled={!recoveryConfirmed || busy}
                  onClick={handleFinishRegister}
                >
                  {busy ? 'Creating account...' : 'Complete registration'}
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
                  {busy ? 'Recovering...' : 'Reset password'}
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
                <h1>Save new recovery key</h1>
                <div className="alert alert-warning">
                  Your old recovery key is invalidated. Losing both your password and this key permanently loses your files.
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
                  <span>I have saved this new recovery key securely.</span>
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

  const quotaPct = quotaBytes > 0 ? Math.min(100, Math.round((usedBytes / quotaBytes) * 100)) : 0;

  return (
    <div className="app-shell">
      <header className="topbar">
        <div className="topbar-inner">
          <span className="wordmark">Vault</span>
          <nav className="topbar-nav">
            <span className="account-label" title={session.email}>
              {session.email}
            </span>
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
        {error && (
          <div className="alert alert-error" role="alert">
            {error}
          </div>
        )}
        {notice && (
          <div className="alert alert-success" role="status">
            {notice}
          </div>
        )}

        {progress && (
          <div className="panel" aria-live="polite">
            <div className="status-row">
              <span>{progress.label}</span>
              <span className="status-value">{progress.percent}%</span>
            </div>
            <div className="progress-track">
              <div className="progress-fill" style={{ width: `${progress.percent}%` }} />
            </div>
          </div>
        )}

        {screen === 'files' && (
          <>
            <section className="panel">
              <div className="status-row">
                <span>Storage quota</span>
                <span className="status-value">
                  {formatBytes(usedBytes)} / {formatBytes(quotaBytes)} ({quotaPct}%)
                </span>
              </div>
              <div className="progress-track">
                <div className="progress-fill" style={{ width: `${quotaPct}%` }} />
              </div>
            </section>

            <section className="panel">
              <div className="panel-header">
                <h2>Upload</h2>
                <span className="col-mono">Max {formatBytes(maxFileSizeBytes)} · 4 MiB AES-256-GCM chunks</span>
              </div>
              <div
                className={`upload-row ${dragActive ? 'active' : ''}`}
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
                <div>
                  <p className="upload-title">
                    {busy ? 'Operation in progress...' : 'Drop a file here or select from disk'}
                  </p>
                  <p className="upload-sub">
                    Encrypted client-side before transmission. Any file type, including 0 bytes.
                  </p>
                </div>
                <button
                  type="button"
                  className="btn btn-secondary btn-sm"
                  disabled={busy}
                  onClick={(e) => {
                    e.stopPropagation();
                    fileInputRef.current?.click();
                  }}
                >
                  Choose file
                </button>
              </div>
            </section>

            <section className="panel">
              <div className="panel-header">
                <h2>Your files</h2>
                <span className="col-mono">
                  {files.length} {files.length === 1 ? 'object' : 'objects'}
                </span>
              </div>
              {files.length === 0 ? (
                <div className="empty-state">No files uploaded yet.</div>
              ) : (
                <div className="table-wrap">
                  <table className="file-table">
                    <thead>
                      <tr>
                        <th>Filename</th>
                        <th>Size</th>
                        <th>Chunks</th>
                        <th>Uploaded</th>
                        <th style={{ textAlign: 'right' }}>Actions</th>
                      </tr>
                    </thead>
                    <tbody>
                      {files.map((item) => (
                        <tr key={item.summary.id}>
                          <td className="col-name">{item.metadata.filename}</td>
                          <td className="col-mono">{formatBytes(item.metadata.size)}</td>
                          <td className="col-mono">{item.metadata.chunkCount}</td>
                          <td className="col-mono">
                            {new Date(item.summary.createdAt).toLocaleString()}
                          </td>
                          <td className="col-actions">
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
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </section>
          </>
        )}

        {screen === 'settings' && (
          <section className="panel" style={{ maxWidth: 520, margin: '0 auto' }}>
            <div className="panel-header">
              <h2>Change password</h2>
            </div>
            <p className="muted">
              Re-wraps your vault key only. Stored encrypted chunks are not re-encrypted.
            </p>
            <div className="alert alert-warning">
              Losing both your password and recovery key permanently loses access to your files.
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
                {busy ? 'Re-wrapping key...' : 'Update password'}
              </button>
            </form>
          </section>
        )}

        <p className="footer-note">
          Encryption keys exist in memory only. Reloading this page locks the vault and requires sign-in.
        </p>
      </main>
    </div>
  );
}
