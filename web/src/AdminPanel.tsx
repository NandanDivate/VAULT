import React, { useCallback, useEffect, useState } from 'react';
import { api, type AdminStatusResponse } from './api';

function formatBytes(bytes: number): string {
  if (bytes === 0) return '0 B';
  const units = ['B', 'KiB', 'MiB', 'GiB'];
  const exp = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / 1024 ** exp;
  return `${exp === 0 ? val : val.toFixed(val < 10 ? 2 : 1)} ${units[exp]}`;
}

export function AdminPanel() {
  const [data, setData] = useState<AdminStatusResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await api.adminStatus());
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load status');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleDeleteUser = async (id: string, email: string) => {
    if (!window.confirm(`Permanently delete account "${email}" and all its encrypted chunks?`)) {
      return;
    }
    setBusyId(id);
    setError(null);
    setNotice(null);
    try {
      const res = await api.adminDeleteUser(id);
      setNotice(
        res.status === 'deleted'
          ? `Deleted account "${email}" and all stored chunks.`
          : `Locked account "${email}" (${res.pendingReplicas} replica deletes pending).`
      );
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to delete account');
    } finally {
      setBusyId(null);
    }
  };

  if (loading && !data) {
    return (
      <section className="panel">
        <p className="muted" style={{ margin: 0 }}>Loading owner status...</p>
      </section>
    );
  }

  return (
    <>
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

      {data && (
        <>
          <section className="panel">
            <div className="panel-header">
              <h2>System overview</h2>
              <button
                type="button"
                className="btn btn-sm btn-secondary"
                disabled={loading}
                onClick={() => void load()}
              >
                {loading ? 'Refreshing...' : 'Refresh'}
              </button>
            </div>
            <div className="metrics-grid">
              <div className="metric-box">
                <div className="metric-label">Accounts</div>
                <div className="metric-value">
                  {data.overview.totalAccounts}
                  {data.overview.maxAccounts > 0 ? ` / ${data.overview.maxAccounts}` : ''}
                </div>
              </div>
              <div className="metric-box">
                <div className="metric-label">Pool used (exact)</div>
                <div className="metric-value">
                  {formatBytes(data.overview.totalUsedBytes)} /{' '}
                  {(data.overview.totalStorageBytes / 1_000_000_000).toFixed(1)} GB
                </div>
              </div>
              <div className="metric-box">
                <div className="metric-label">Active sessions</div>
                <div className="metric-value">{data.overview.activeSessions}</div>
              </div>
              <div className="metric-box">
                <div className="metric-label">Files (ready / pending / deleting)</div>
                <div className="metric-value">
                  {data.overview.files.ready} / {data.overview.files.pending} /{' '}
                  {data.overview.files.deleting}
                </div>
              </div>
              <div className="metric-box">
                <div className="metric-label">Total chunks</div>
                <div className="metric-value">{data.overview.totalChunks}</div>
              </div>
              <div className="metric-box">
                <div className="metric-label">Registration</div>
                <div className="metric-value">
                  {data.overview.registrationEnabled ? 'Open' : 'Closed'}
                </div>
              </div>
            </div>
          </section>

          <section className="panel">
            <div className="panel-header">
              <h2>Active runtime config</h2>
              <span className="col-mono">Zero secrets exposed</span>
            </div>
            <div className="table-wrap">
              <table className="file-table">
                <tbody>
                  <tr>
                    <td className="col-name">Storage backend</td>
                    <td className="col-mono">
                      {data.config.storageBackend} (replicas: {data.config.replicaCount}, min write:{' '}
                      {data.config.minWriteReplicas})
                    </td>
                  </tr>
                  <tr>
                    <td className="col-name">Background scrubbing</td>
                    <td className="col-mono">
                      budget: {data.config.scrubByteBudgetBytes} B · allowS3Scrub:{' '}
                      {String(data.config.allowS3Scrub)} · interval:{' '}
                      {Math.round(data.config.scrubIntervalMs / 1000)}s
                    </td>
                  </tr>
                  <tr>
                    <td className="col-name">Heartbeat / repair intervals</td>
                    <td className="col-mono">
                      heartbeat: {Math.round(data.config.heartbeatIntervalMs / 1000)}s · dead after:{' '}
                      {Math.round(data.config.nodeDeadAfterMs / 1000)}s · repair:{' '}
                      {Math.round(data.config.repairIntervalMs / 1000)}s
                    </td>
                  </tr>
                  <tr>
                    <td className="col-name">Quotas</td>
                    <td className="col-mono">
                      per-user: {formatBytes(data.config.userQuotaBytes)} · max file:{' '}
                      {formatBytes(data.config.maxFileSizeBytes)}
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>
          </section>

          <section className="panel">
            <div className="panel-header">
              <h2>Storage nodes</h2>
              <span className="col-mono">{data.nodes.length} configured</span>
            </div>
            <div className="table-wrap">
              <table className="file-table">
                <thead>
                  <tr>
                    <th>Node ID</th>
                    <th>Status</th>
                    <th>Last heartbeat</th>
                    <th>Replicas (ok / corrupt / missing / del)</th>
                  </tr>
                </thead>
                <tbody>
                  {data.nodes.map((node) => (
                    <tr key={node.id}>
                      <td className="col-name">{node.id}</td>
                      <td className="col-mono">{node.status}</td>
                      <td className="col-mono">
                        {node.lastHeartbeat
                          ? new Date(node.lastHeartbeat).toLocaleString()
                          : 'never'}
                      </td>
                      <td className="col-mono">
                        {node.replicas.healthy} / {node.replicas.corrupt} /{' '}
                        {node.replicas.missing} / {node.replicas.deleting}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>

          <section className="panel">
            <div className="panel-header">
              <h2>Accounts</h2>
              <span className="col-mono">Metadata only · zero plaintext</span>
            </div>
            <div className="table-wrap">
              <table className="file-table">
                <thead>
                  <tr>
                    <th>Email</th>
                    <th>Files</th>
                    <th>Used</th>
                    <th>Sessions</th>
                    <th>Created</th>
                    <th style={{ textAlign: 'right' }}>Action</th>
                  </tr>
                </thead>
                <tbody>
                  {data.users.map((user) => (
                    <tr key={user.id}>
                      <td className="col-name">
                        {user.email}
                        {user.isSelf ? ' (you)' : ''}
                      </td>
                      <td className="col-mono">{user.fileCount}</td>
                      <td className="col-mono">{formatBytes(user.usedBytes)}</td>
                      <td className="col-mono">{user.sessionCount}</td>
                      <td className="col-mono">
                        {new Date(user.createdAt).toLocaleDateString()}
                      </td>
                      <td className="col-actions">
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          disabled={user.isSelf || busyId === user.id}
                          onClick={() => void handleDeleteUser(user.id, user.email)}
                        >
                          {busyId === user.id ? 'Deleting...' : 'Delete'}
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        </>
      )}
    </>
  );
}
