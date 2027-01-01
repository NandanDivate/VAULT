import React from 'react';

export type LegalPageId = 'privacy' | 'terms' | 'cookies' | 'acceptable-use' | 'security';

export const LEGAL_LAST_UPDATED = 'January 1, 2027';

interface LegalViewProps {
  page: LegalPageId;
  onBack: () => void;
  onNavigate: (page: LegalPageId) => void;
}

const CONTACT_EMAIL = '[contact@yourdomain.com]';
const ABUSE_EMAIL = '[abuse@yourdomain.com]';
const OPERATOR_NAME = '[Operator Name]';
const JURISDICTION = '[Your Country / State]';

export function LegalPage({ page, onBack, onNavigate }: LegalViewProps) {
  return (
    <main className="container">
      <div className="panel legal-panel">
        <div className="panel-header">
          <div className="legal-nav">
            <button type="button" className="btn btn-sm btn-secondary" onClick={onBack}>
              Back
            </button>
            <span className="col-mono">Last updated: {LEGAL_LAST_UPDATED}</span>
          </div>
          <nav className="legal-tabs" aria-label="Legal documents">
            <button
              type="button"
              className={`link-btn ${page === 'privacy' ? 'active-link' : ''}`}
              onClick={() => onNavigate('privacy')}
            >
              Privacy
            </button>
            <button
              type="button"
              className={`link-btn ${page === 'terms' ? 'active-link' : ''}`}
              onClick={() => onNavigate('terms')}
            >
              Terms
            </button>
            <button
              type="button"
              className={`link-btn ${page === 'cookies' ? 'active-link' : ''}`}
              onClick={() => onNavigate('cookies')}
            >
              Cookies
            </button>
            <button
              type="button"
              className={`link-btn ${page === 'acceptable-use' ? 'active-link' : ''}`}
              onClick={() => onNavigate('acceptable-use')}
            >
              Acceptable Use
            </button>
            <button
              type="button"
              className={`link-btn ${page === 'security' ? 'active-link' : ''}`}
              onClick={() => onNavigate('security')}
            >
              Security
            </button>
          </nav>
        </div>

        <article className="legal-doc">
          <div className="alert alert-warning">
            <strong>Template notice:</strong> Replace the bracketed placeholders (
            <code>{OPERATOR_NAME}</code>, <code>{CONTACT_EMAIL}</code>,{' '}
            <code>{ABUSE_EMAIL}</code>, <code>{JURISDICTION}</code>) with your real details
            and have a qualified lawyer review these policies before operating commercially.
          </div>

          {page === 'privacy' && <PrivacyContent />}
          {page === 'terms' && <TermsContent />}
          {page === 'cookies' && <CookiesContent />}
          {page === 'acceptable-use' && <AcceptableUseContent />}
          {page === 'security' && <SecurityContent />}
        </article>
      </div>
    </main>
  );
}

function PrivacyContent() {
  return (
    <>
      <h1>Privacy Policy</h1>
      <p>
        This Privacy Policy explains what information <strong>{OPERATOR_NAME}</strong>{' '}
        (&ldquo;we&rdquo;, &ldquo;us&rdquo;) collects and does <em>not</em> collect when you
        use Vault.
      </p>

      <h2>1. Zero-Knowledge Design (What We Cannot See)</h2>
      <p>
        All encryption and decryption happen locally inside your web browser before data is
        transmitted. We <strong>never</strong> receive, store, or have access to:
      </p>
      <ul>
        <li>Your plaintext password or recovery key</li>
        <li>Your unwrapped encryption keys (<code>vaultKey</code>, <code>fileKey</code>, <code>kek</code>)</li>
        <li>Your decrypted file contents</li>
        <li>Your filenames, MIME types, or exact unpadded file sizes</li>
      </ul>

      <h2>2. Information We Do Collect</h2>
      <ul>
        <li>
          <strong>Account information:</strong> Your email address, a per-user random salt,
          key-derivation parameters, server-side Argon2id hashes of derived authentication
          tokens (<code>authKey</code> and <code>recoveryAuth</code>), and encrypted wrapped
          key blobs.
        </li>
        <li>
          <strong>Encrypted storage metadata:</strong> Random UUID file identifiers, random
          32-hex chunk identifiers, SHA-256 hashes of encrypted chunks, padded chunk sizes,
          chunk counts, upload status, and timestamps.
        </li>
        <li>
          <strong>Session &amp; security data:</strong> A SHA-256 hash of your session cookie
          token (never the raw token), session creation/expiry timestamps, and your IP address
          processed temporarily in memory solely for rate limiting and abuse prevention.
        </li>
        <li>
          <strong>Operational logs:</strong> Standard HTTP error/request metadata (excluding
          passwords, filenames, and file contents).
        </li>
      </ul>

      <h2>3. How We Use Information</h2>
      <p>
        We use collected data only to authenticate your account, store and return your
        encrypted chunks, enforce storage quotas and rate limits, maintain service reliability,
        and comply with valid legal obligations. We do <strong>not</strong> sell your data,
        run advertising, or use third-party analytics or behavioral tracking.
      </p>

      <h2>4. Infrastructure &amp; Sub-Processors</h2>
      <p>Depending on the deployment, Vault may rely on the following infrastructure providers:</p>
      <ul>
        <li>
          <strong>Cloudflare</strong> (Pages hosting and HTTPS proxy routing)
        </li>
        <li>
          <strong>Render</strong> (API server compute)
        </li>
        <li>
          <strong>Neon</strong> (PostgreSQL database and encrypted object storage)
        </li>
        <li>
          Optional independent S3-compatible providers (such as Cloudflare R2 or Backblaze B2)
          when multi-backend replication is enabled
        </li>
      </ul>

      <h2>5. Data Retention &amp; Deletion</h2>
      <ul>
        <li>
          <strong>Files:</strong> Deleting a file removes it from your listing immediately and
          queues deletion of all encrypted chunk copies from storage.
        </li>
        <li>
          <strong>Incomplete uploads:</strong> Unfinished uploads are removed after 24 hours.
        </li>
        <li>
          <strong>Sessions:</strong> Sessions expire after 30 minutes of inactivity or 12 hours
          total, and are deleted on logout, password change, or account recovery.
        </li>
        <li>
          <strong>Account deletion:</strong> You may request full account deletion by emailing{' '}
          <code>{CONTACT_EMAIL}</code> from your registered email address.
        </li>
      </ul>

      <h2>6. Your Rights &amp; Contact</h2>
      <p>
        Depending on your location (including under GDPR, CCPA, or India&apos;s DPDP Act), you
        may have the right to access, export, correct, or delete your personal data (such as
        your account email). You can download your own files anytime while signed in. For
        privacy requests, contact <code>{CONTACT_EMAIL}</code>.
      </p>
    </>
  );
}

function TermsContent() {
  return (
    <>
      <h1>Terms of Service</h1>
      <p>
        By creating an account or using Vault, operated by <strong>{OPERATOR_NAME}</strong>,
        you agree to these Terms of Service and our Acceptable Use Policy.
      </p>

      <h2>1. Zero-Knowledge Responsibility &amp; Data Loss</h2>
      <p>
        Because Vault is zero-knowledge encrypted, <strong>we cannot reset your password or
        decrypt your files</strong>. If you lose both your password and your one-time recovery
        key, your data is <strong>permanently and irreversibly lost</strong>. You are solely
        responsible for saving your password and recovery key securely and keeping your own
        offline backups of important files.
      </p>

      <h2>2. Service Availability &amp; Quotas</h2>
      <p>
        Vault is provided as a best-effort service subject to per-user storage quotas, maximum
        file size limits, account caps, and shared pool storage limits. On free-tier hosting,
        the service may sleep when inactive, experience delayed wake-up times, or be
        temporarily unavailable. We may modify limits, suspend new registrations, or discontinue
        the service with reasonable notice where practicable.
      </p>

      <h2>3. User Conduct &amp; Content</h2>
      <p>
        You retain ownership of everything you upload. You agree to follow our Acceptable Use
        Policy and not upload or store unlawful content or interfere with the service. Because
        files are encrypted client-side, we cannot inspect file contents; however, we reserve
        the right to suspend or terminate accounts for Terms violations, abuse, excessive
        automated traffic, or valid legal orders.
      </p>

      <h2>4. Eligibility</h2>
      <p>
        You must be at least 13 years old (or the minimum age required to consent to online
        services in your country) to use Vault.
      </p>

      <h2>5. Disclaimer of Warranties</h2>
      <p>
        THE SERVICE IS PROVIDED &ldquo;AS IS&rdquo; AND &ldquo;AS AVAILABLE&rdquo; WITHOUT
        WARRANTIES OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING MERCHANTABILITY, FITNESS FOR A
        PARTICULAR PURPOSE, NON-INFRINGEMENT, UNINTERRUPTED AVAILABILITY, OR ZERO DATA LOSS.
      </p>

      <h2>6. Limitation of Liability</h2>
      <p>
        TO THE MAXIMUM EXTENT PERMITTED BY LAW, <strong>{OPERATOR_NAME}</strong> SHALL NOT BE
        LIABLE FOR ANY INDIRECT, INCIDENTAL, SPECIAL, CONSEQUENTIAL, OR PUNITIVE DAMAGES, OR
        ANY LOSS OF DATA, FILES, PROFITS, OR ACCESS (INCLUDING LOSS CAUSED BY FORGOTTEN
        PASSWORDS, LOST RECOVERY KEYS, SERVICE OUTAGES, OR DATABASE FAILURE).
      </p>

      <h2>7. Governing Law &amp; Changes</h2>
      <p>
        These Terms are governed by the laws of <strong>{JURISDICTION}</strong>. We may update
        these Terms periodically by updating the date at the top of this page. Continued use
        after updates constitutes acceptance. Questions: <code>{CONTACT_EMAIL}</code>.
      </p>
    </>
  );
}

function CookiesContent() {
  return (
    <>
      <h1>Cookie Policy</h1>
      <p>
        Vault uses <strong>only one strictly necessary authentication cookie</strong>. We do
        not use advertising cookies, analytics cookies, tracking pixels, fingerprinting, or
        third-party cookies.
      </p>

      <div className="table-wrap" style={{ margin: '1rem 0' }}>
        <table className="file-table">
          <thead>
            <tr>
              <th>Cookie Name</th>
              <th>Purpose</th>
              <th>Flags</th>
              <th>Duration</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td className="col-mono">vault_session</td>
              <td>Keeps you signed in to your account (stores random token only; DB holds SHA-256 hash).</td>
              <td className="col-mono">HttpOnly, Secure, SameSite=Strict</td>
              <td className="col-mono">30 min idle / 12 hr max</td>
            </tr>
          </tbody>
        </table>
      </div>

      <h2>Browser Storage</h2>
      <p>
        Vault does <strong>not</strong> store encryption keys, passwords, filenames, or user
        data in <code>localStorage</code>, <code>sessionStorage</code>, or{' '}
        <code>IndexedDB</code>. Decryption keys exist solely in browser memory and are cleared
        when you close or reload the tab.
      </p>

      <h2>Managing Cookies</h2>
      <p>
        Because <code>vault_session</code> is strictly necessary to authenticate requests,
        Vault cannot function if you block cookies for this domain. You can clear it anytime by
        clicking <strong>Log out</strong> or clearing site data in your browser settings.
      </p>
    </>
  );
}

function AcceptableUseContent() {
  return (
    <>
      <h1>Acceptable Use Policy &amp; Abuse Reporting</h1>
      <p>
        You may not use Vault to store, distribute, or facilitate any of the following:
      </p>
      <ul>
        <li>Child sexual abuse material (CSAM) or exploitation of minors</li>
        <li>Malware, ransomware, viruses, phishing payloads, or exploit kits</li>
        <li>Content that violates applicable criminal laws or infringes copyrights/IP rights</li>
        <li>
          Attempts to attack, scrape, denial-of-service, bypass rate limits, circumvent storage
          quotas, or probe other users&apos; accounts
        </li>
        <li>Automated bulk storage abuse or creating large numbers of throwaway accounts</li>
      </ul>

      <h2>Reporting Abuse or Legal Requests</h2>
      <p>
        Because Vault encrypts files client-side, we cannot browse or verify encrypted file
        contents. However, we review credible abuse reports, copyright/takedown notices
        (including DMCA notices), and valid legal orders directed to an account email or
        identifier.
      </p>
      <p>
        Send reports (including the relevant account identifier, legal basis, and contact
        details) to <code>{ABUSE_EMAIL}</code>.
      </p>
    </>
  );
}

function SecurityContent() {
  return (
    <>
      <h1>Security &amp; Responsible Disclosure</h1>
      <h2>How Vault Protects Your Data</h2>
      <ul>
        <li>
          <strong>Client-side cryptography:</strong> Argon2id (64 MiB, 3 iterations) runs in a
          Web Worker; files and metadata are encrypted with AES-256-GCM (128-bit tag, fresh
          random 12-byte IV) and canonical length-prefixed AAD.
        </li>
        <li>
          <strong>Strict web hardening:</strong> Strict Content Security Policy (
          <code>default-src &apos;self&apos;</code> plus <code>&apos;wasm-unsafe-eval&apos;</code>),
          HSTS, <code>X-Content-Type-Options: nosniff</code>, <code>Referrer-Policy: no-referrer</code>,
          <code>X-Frame-Options: DENY</code>, and CSRF <code>Origin</code> checks.
        </li>
        <li>
          <strong>Zero third-party scripts:</strong> No external fonts, trackers, or CDNs.
        </li>
      </ul>

      <h2>Known Architectural Limitations</h2>
      <ul>
        <li>
          As a web application, a compromised server could serve modified JavaScript capable of
          intercepting passwords or keys during login.
        </li>
        <li>
          The server can observe account email addresses, padded sizes, chunk counts, access
          timestamps, and client IPs (for rate limiting).
        </li>
        <li>
          The coordinator API and PostgreSQL database remain single points of failure in the
          default deployment.
        </li>
      </ul>

      <h2>Report a Vulnerability</h2>
      <p>
        If you discover a security vulnerability, please report it privately to{' '}
        <code>{CONTACT_EMAIL}</code> with reproduction steps before disclosing publicly. Do not
        access, alter, or delete other users&apos; data while testing.
      </p>
    </>
  );
}
