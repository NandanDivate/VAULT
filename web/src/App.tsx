import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { MAX_FILE_SIZE_BYTES, MIN_PASSWORD_LENGTH } from '@vault/shared';
import { ApiError, api } from './api';
import {
  changeAccountPassword,
  decryptFileList,
  downloadDecryptedFile,
  loginWithPassword,
  prepareRegistration,
  recoverAccount,
  renameEncryptedFile,
  uploadEncryptedFile,
  type DecryptedFileItem,
  type VaultSession
} from './cryptoClient';
import { LegalPage, type LegalPageId } from './LegalPages';
import { AdminPanel } from './AdminPanel';

type Screen = 'login' | 'register' | 'recovery' | 'files' | 'settings' | 'admin';
type SortMode = 'date-desc' | 'name-asc' | 'size-desc';

const LEGAL_HASH_MAP: Record<string, LegalPageId> = {
  '#/privacy': 'privacy',
  '#/terms': 'terms',
  '#/cookies': 'cookies',
  '#/acceptable-use': 'acceptable-use',
  '#/security': 'security'
};

function parseLegalHash(): LegalPageId | null {
  return LEGAL_HASH_MAP[window.location.hash] ?? null;
}

function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB'];
  const exp = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / 1024 ** exp;
  return `${exp === 0 ? val : val.toFixed(val < 10 ? 2 : 1)} ${units[exp]}`;
}

export function App() {
  const [screen, setScreen] = useState<Screen>('login');
  const [legalPage, setLegalPage] = useState<LegalPageId | null>(() => parseLegalHash());
  const [session, setSession] = useState<VaultSession | null>(null);
  const [registrationEnabled, setRegistrationEnabled] = useState(true);
  const [termsAccepted, setTermsAccepted] = useState(false);
  const [isAdmin, setIsAdmin] = useState(false);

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
  const [quotaBytes, setQuotaBytes] = useState(500 * 1024 * 1024);
  const [poolUsedBytesRounded, setPoolUsedBytesRounded] = useState(0);
  const [poolQuotaBytes, setPoolQuotaBytes] = useState(5_000_000_000);
  const [maxFileSizeBytes, setMaxFileSizeBytes] = useState(MAX_FILE_SIZE_BYTES);
  const [progress, setProgress] = useState<{ label: string; percent: number } | null>(null);
  const [dragActive, setDragActive] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [sortMode, setSortMode] = useState<SortMode>('date-desc');
  const [renamingId, setRenamingId] = useState<string | null>(null);
  const [renameDraft, setRenameDraft] = useState('');
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const abortRef = useRef<AbortController | null>(null);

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
    setPoolUsedBytesRounded(me.poolUsedBytesRounded);
    setPoolQuotaBytes(me.poolQuotaBytes);
    setMaxFileSizeBytes(me.maxFileSizeBytes);
    setIsAdmin(Boolean(me.isAdmin));
    const decrypted = await decryptFileList(activeSession, list.files);
    setFiles(decrypted);
  }, []);

  useEffect(() => {
    api
      .authConfig()
      .then((cfg) => setRegistrationEnabled(cfg.registrationEnabled))
      .catch(() => {});
    const onHashChange = () => setLegalPage(parseLegalHash());
    window.addEventListener('hashchange', onHashChange);
    return () => window.removeEventListener('hashchange', onHashChange);
  }, []);

  const openLegal = (page: LegalPageId) => {
    window.location.hash = `#/${page}`;
    setLegalPage(page);
    window.scrollTo(0, 0);
  };

  const closeLegal = () => {
    if (window.location.hash) {
      window.history.replaceState(null, '', window.location.pathname + window.location.search);
    }
    setLegalPage(null);
  };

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
    if (!termsAccepted) {
      setError('Please accept the Terms of Service and Acceptable Use Policy to continue.');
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
    setIsAdmin(false);
    setScreen('login');
  };

  const handleUpload = async (file: File) => {
    if (!session || busy) return;
    clearFeedback();
    const controller = new AbortController();
    abortRef.current = controller;
    setBusy(true);
    try {
      await uploadEncryptedFile(
        session,
        file,
        maxFileSizeBytes,
        (info) => {
          setProgress({ label: info.phase, percent: info.percent });
        },
        controller.signal
      );
      setProgress(null);
      setNotice(`Uploaded "${file.name}".`);
      await refreshFiles(session);
    } catch (err) {
      setProgress(null);
      if (err instanceof DOMException && err.name === 'AbortError') {
        setNotice('Upload cancelled.');
      } else {
        setError(err instanceof Error ? err.message : 'Upload failed');
      }
    } finally {
      abortRef.current = null;
      setBusy(false);
      if (fileInputRef.current) fileInputRef.current.value = '';
    }
  };

  const handleDownload = async (item: DecryptedFileItem) => {
    if (!session || busy) return;
    clearFeedback();
    const controller = new AbortController();
    abortRef.current = controller;
    setBusy(true);
    try {
      await downloadDecryptedFile(
        session,
        item.summary.id,
        (info) => {
          setProgress({ label: info.phase, percent: info.percent });
        },
        controller.signal
      );
      setProgress(null);
    } catch (err) {
      setProgress(null);
      if (err instanceof DOMException && err.name === 'AbortError') {
        setNotice('Download cancelled. Nothing was saved.');
      } else {
        setError(
          err instanceof Error
            ? `Download aborted (nothing saved): ${err.message}`
            : 'Download failed; nothing saved.'
        );
      }
    } finally {
      abortRef.current = null;
      setBusy(false);
    }
  };

  const handleCancelTransfer = () => {
    abortRef.current?.abort();
  };

  const handleRenameSubmit = async (item: DecryptedFileItem) => {
    if (!session || busy) return;
    const trimmed = renameDraft.trim();
    if (!trimmed || trimmed === item.metadata.filename) {
      setRenamingId(null);
      return;
    }
    clearFeedback();
    setBusy(true);
    try {
      await renameEncryptedFile(session, item, trimmed);
      setRenamingId(null);
      setRenameDraft('');
      setNotice(`Renamed to "${trimmed}".`);
      await refreshFiles(session);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Rename failed');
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

  const downloadRecoveryKey = () => {
    if (!shownRecoveryKey) return;
    const text = [
      'VAULT RECOVERY KEY',
      '==================',
      `Account: ${email || 'your Vault account'}`,
      `Generated: ${new Date().toISOString()}`,
      '',
      shownRecoveryKey,
      '',
      'Store this file offline in a secure location.',
      'Losing both your password and this recovery key permanently loses access to all files.'
    ].join('\n');
    const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'vault-recovery-key.txt';
    a.rel = 'noopener noreferrer';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 5000);
    setNotice('Downloaded vault-recovery-key.txt. Keep it offline and safe.');
  };

  const visibleFiles = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const filtered = q
      ? files.filter((f) => f.metadata.filename.toLowerCase().includes(q))
      : files;
    const sorted = [...filtered];
    if (sortMode === 'name-asc') {
      sorted.sort((a, b) => a.metadata.filename.localeCompare(b.metadata.filename));
    } else if (sortMode === 'size-desc') {
      sorted.sort((a, b) => b.metadata.size - a.metadata.size);
    } else {
      sorted.sort(
        (a, b) =>
          new Date(b.summary.createdAt).getTime() - new Date(a.summary.createdAt).getTime()
      );
    }
    return sorted;
  }, [files, searchQuery, sortMode]);

  const legalFooter = (
    <footer className="site-footer">
      <nav className="footer-links" aria-label="Legal">
        <button type="button" className="link-btn" onClick={() => openLegal('privacy')}>
          Privacy Policy
        </button>
        <button type="button" className="link-btn" onClick={() => openLegal('terms')}>
          Terms of Service
        </button>
        <button type="button" className="link-btn" onClick={() => openLegal('cookies')}>
          Cookie Policy
        </button>
        <button type="button" className="link-btn" onClick={() => openLegal('acceptable-use')}>
          Acceptable Use
        </button>
        <button type="button" className="link-btn" onClick={() => openLegal('security')}>
          Security
        </button>
      </nav>
      <span className="footer-meta">Strictly necessary session cookie only · No tracking or analytics</span>
    </footer>
  );

  if (legalPage) {
    return (
      <div className="app-shell">
        <header className="topbar">
          <div className="topbar-inner">
            <button
              type="button"
              className="wordmark wordmark-btn"
              onClick={closeLegal}
            >
              Vault
            </button>
            <button type="button" className="btn btn-sm btn-secondary" onClick={closeLegal}>
              Return to app
            </button>
          </div>
        </header>
        <LegalPage page={legalPage} onBack={closeLegal} onNavigate={openLegal} />
        {legalFooter}
      </div>
    );
  }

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
                  {registrationEnabled ? (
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
                  ) : (
                    <span className="muted" style={{ margin: 0 }}>
                      Registration closed
                    </span>
                  )}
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
                <label className="checkbox-row">
                  <input
                    type="checkbox"
                    checked={termsAccepted}
                    onChange={(e) => setTermsAccepted(e.target.checked)}
                    aria-label="Accept Terms of Service"
                  />
                  <span>
                    I agree to the{' '}
                    <button
                      type="button"
                      className="link-btn"
                      onClick={() => openLegal('terms')}
                    >
                      Terms of Service
                    </button>{' '}
                    and{' '}
                    <button
                      type="button"
                      className="link-btn"
                      onClick={() => openLegal('acceptable-use')}
                    >
                      Acceptable Use Policy
                    </button>
                    , and have read the{' '}
                    <button
                      type="button"
                      className="link-btn"
                      onClick={() => openLegal('privacy')}
                    >
                      Privacy Policy
                    </button>
                    .
                  </span>
                </label>
                <button
                  type="submit"
                  className="btn btn-primary btn-full"
                  disabled={busy || !termsAccepted}
                >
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
                <div className="btn-group">
                  <button type="button" className="btn btn-secondary" onClick={copyRecoveryKey}>
                    Copy key
                  </button>
                  <button type="button" className="btn btn-secondary" onClick={downloadRecoveryKey}>
                    Download .txt
                  </button>
                </div>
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
                <div className="btn-group">
                  <button type="button" className="btn btn-secondary" onClick={copyRecoveryKey}>
                    Copy key
                  </button>
                  <button type="button" className="btn btn-secondary" onClick={downloadRecoveryKey}>
                    Download .txt
                  </button>
                </div>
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
        {legalFooter}
      </div>
    );
  }

  const quotaPct = quotaBytes > 0 ? Math.min(100, Math.round((usedBytes / quotaBytes) * 100)) : 0;
  const poolPct =
    poolQuotaBytes > 0 ? Math.min(100, Math.round((poolUsedBytesRounded / poolQuotaBytes) * 100)) : 0;
  const poolFreeApproxBytes = Math.max(0, poolQuotaBytes - poolUsedBytesRounded);
  const formatDecimalGB = (bytes: number) => `${(bytes / 1_000_000_000).toFixed(1)} GB`;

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
            {isAdmin && (
              <button
                type="button"
                className={`btn btn-sm ${screen === 'admin' ? 'btn-primary' : 'btn-secondary'}`}
                onClick={() => {
                  clearFeedback();
                  setScreen('admin');
                }}
              >
                Status
              </button>
            )}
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
            <div className="progress-head">
              <div className="status-row">
                <span>{progress.label}</span>
                <span className="status-value">{progress.percent}%</span>
              </div>
              {abortRef.current && (
                <button
                  type="button"
                  className="btn btn-sm btn-danger"
                  onClick={handleCancelTransfer}
                >
                  Cancel
                </button>
              )}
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
                <span>Your storage quota</span>
                <span className="status-value">
                  {formatBytes(usedBytes)} / {formatBytes(quotaBytes)} ({quotaPct}%)
                </span>
              </div>
              <div className="progress-track">
                <div className="progress-fill" style={{ width: `${quotaPct}%` }} />
              </div>

              <div className="quota-divider" />

              <div className="status-row">
                <span>Shared free pool (rounded)</span>
                <span className="status-value">
                  ~{formatDecimalGB(poolFreeApproxBytes)} free of {formatDecimalGB(poolQuotaBytes)} ({poolPct}% used)
                </span>
              </div>
              <div className="progress-track">
                <div
                  className={`progress-fill ${poolPct >= 90 ? 'progress-fill-warn' : ''}`}
                  style={{ width: `${poolPct}%` }}
                />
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
                <div className="toolbar">
                  <input
                    type="search"
                    placeholder="Filter filenames..."
                    aria-label="Filter filenames"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                  />
                  <select
                    aria-label="Sort files"
                    value={sortMode}
                    onChange={(e) => setSortMode(e.target.value as SortMode)}
                  >
                    <option value="date-desc">Newest first</option>
                    <option value="name-asc">Name A–Z</option>
                    <option value="size-desc">Largest first</option>
                  </select>
                  <span className="col-mono">
                    {visibleFiles.length} / {files.length}
                  </span>
                </div>
              </div>
              {files.length === 0 ? (
                <div className="empty-state">No files uploaded yet.</div>
              ) : visibleFiles.length === 0 ? (
                <div className="empty-state">No files match "{searchQuery}".</div>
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
                      {visibleFiles.map((item) => (
                        <tr key={item.summary.id}>
                          <td className="col-name">
                            {renamingId === item.summary.id ? (
                              <form
                                className="inline-rename"
                                onSubmit={(e) => {
                                  e.preventDefault();
                                  void handleRenameSubmit(item);
                                }}
                              >
                                <input
                                  type="text"
                                  aria-label="New filename"
                                  value={renameDraft}
                                  autoFocus
                                  onChange={(e) => setRenameDraft(e.target.value)}
                                />
                                <button type="submit" className="btn btn-sm btn-primary" disabled={busy}>
                                  Save
                                </button>
                                <button
                                  type="button"
                                  className="btn btn-sm btn-secondary"
                                  onClick={() => {
                                    setRenamingId(null);
                                    setRenameDraft('');
                                  }}
                                >
                                  Cancel
                                </button>
                              </form>
                            ) : (
                              item.metadata.filename
                            )}
                          </td>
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
                              className="btn btn-sm btn-secondary"
                              disabled={busy || Boolean(item.error)}
                              onClick={() => {
                                setRenamingId(item.summary.id);
                                setRenameDraft(item.metadata.filename);
                              }}
                            >
                              Rename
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

        {screen === 'admin' && isAdmin && <AdminPanel />}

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
      {legalFooter}
    </div>
  );
}
