import { useCallback, useEffect, useState, type FormEvent } from 'react'
import './App.css'

type Server = { id: string; name: string; host: string; hostname?: string; kind?: string; os?: string; status?: string; created_at?: string }
type EnrollmentToken = { token: string; expires_at: string }
const API_BASE = (import.meta.env.VITE_API_BASE_URL || 'http://localhost:8080/api/v1').replace(/\/$/, '')

async function api<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE}${path}`, {
    ...init,
    credentials: 'include',
    headers: { 'Content-Type': 'application/json', ...init?.headers },
  })
  const body = await response.json().catch(() => ({}))
  if (!response.ok) throw new Error(body.error || `Request failed (${response.status})`)
  return body as T
}

function Header() {
  return <header className="topbar"><a className="brand" href="/">HostKit</a><a className="muted-link" href="/servers">Servers</a></header>
}

function CopyButton({ value, label }: { value: string; label: string }) {
  const [copied, setCopied] = useState(false)
  async function copy() {
    try { await navigator.clipboard.writeText(value); setCopied(true); window.setTimeout(() => setCopied(false), 1600) }
    catch { setCopied(false) }
  }
  return <button type="button" className="copy-button" onClick={() => void copy()} aria-label={`Copy ${label}`} title={copied ? 'Copied' : `Copy ${label}`}>
    {copied ? <svg viewBox="0 0 20 20" aria-hidden="true"><path d="m4 10 4 4 8-8" /></svg> : <svg viewBox="0 0 20 20" aria-hidden="true"><rect x="7" y="7" width="9" height="10" rx="1.5" /><path d="M13 7V5a1.5 1.5 0 0 0-1.5-1.5h-6A1.5 1.5 0 0 0 4 5v8a1.5 1.5 0 0 0 1.5 1.5H7" /></svg>}
  </button>
}

function Home() {
  return <main className="shell"><Header /><section className="hero"><p className="eyebrow">INFRASTRUCTURE, AT A GLANCE</p><h1>Your servers.<br />One clear view.</h1><p className="lead">Monitor and manage your HostKit machines from one place.</p><a className="button primary" href="/servers">View servers <span aria-hidden="true">→</span></a></section></main>
}

function ServersPage() {
  const [servers, setServers] = useState<Server[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState('')
  const load = useCallback(async () => {
    setLoading(true); setError('')
    try { setServers(await api<Server[]>('/servers')) }
    catch (err) { setError(err instanceof Error ? err.message : 'Could not load servers') }
    finally { setLoading(false) }
  }, [])
  useEffect(() => { void load() }, [load])
  return <main className="shell"><Header /><div className="page-heading"><div><p className="eyebrow">INFRASTRUCTURE</p><h1>Servers</h1><p className="lead">Manage the machines connected to HostKit.</p></div><a className="button primary" href="/servers/new">＋ Add server</a></div>
    <section className="panel">{loading ? <p className="panel-message muted">Loading servers…</p> : error ? <div className="panel-message"><p className="error">{error}</p><button className="text-button" onClick={() => void load()}>Try again</button></div> : servers.length === 0 ? <div className="empty"><div className="empty-icon">▤</div><h2>No servers yet</h2><p className="muted">Add a server to start receiving health and performance data.</p><a className="button primary" href="/servers/new">Add your first server</a></div> : <div className="table-wrap"><table><thead><tr><th>Server</th><th>Host</th><th>Type</th><th>Status</th><th /></tr></thead><tbody>{servers.map((server) => <tr key={server.id}><td className="strong">{server.name}</td><td>{server.host || server.hostname || 'Pending enrollment'}</td><td>{server.kind || '—'}</td><td><span className="badge">{server.status || 'Pending'}</span></td><td className="align-right"><a className="text-link" href={`/servers/details?id=${encodeURIComponent(server.id)}`}>Details →</a></td></tr>)}</tbody></table></div>}</section>
  </main>
}

function NewServerPage() {
  const [name, setName] = useState('')
  const [kind, setKind] = useState('vps')
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const [created, setCreated] = useState<{ server: Server; token?: EnrollmentToken } | null>(null)
  async function issueToken(server: Server) {
    setBusy(true); setError('')
    try { const token = await api<EnrollmentToken>(`/servers/${server.id}/one-time-tokens`, { method: 'POST', body: '{}' }); setCreated({ server, token }) }
    catch (err) { setError(err instanceof Error ? err.message : 'Server created, but enrollment token could not be issued') }
    finally { setBusy(false) }
  }
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusy(true); setError('')
    try { const server = await api<Server>('/servers', { method: 'POST', body: JSON.stringify({ name, kind }) }); setCreated({ server }); await issueToken(server) }
    catch (err) { setError(err instanceof Error ? err.message : 'Could not create the server') }
    finally { setBusy(false) }
  }
  const apiOrigin = API_BASE.replace(/\/api\/v1\/?$/, '')
  const command = created?.token ? `sudo SERVER_API_URL=${apiOrigin} hostkit-agent -enroll ${created.token.token}` : ''
  return <main className="shell"><Header /><div className="narrow"><p className="eyebrow">SERVER SETUP</p><h1>Add a server</h1><p className="lead">Register the machine, then enroll its HostKit agent.</p>
    {created ? <section className="panel success-panel"><p className="success-label">Server created</p><h2>{created.server.name}</h2>{created.token ? <><p className="credential-intro">Copy the one time enrollment token or the full command below. The token expires in 15 minutes and can only be used once.</p><div className="credential-block"><div><span className="credential-label">One time enrollment token</span><code className="credential-value">{created.token.token}</code></div><CopyButton value={created.token.token} label="enrollment token" /></div><div className="credential-block command-block"><div><span className="credential-label">Install the HostKit agent</span><code className="credential-value">{command}</code></div><CopyButton value={command} label="install command" /></div><p className="muted credential-help">Run the command on the server as root.</p></> : <><p>The server record is ready, but an enrollment token could not be issued.</p>{error && <p className="error" role="alert">{error}</p>}<button disabled={busy} className="button secondary" onClick={() => void issueToken(created.server)}>{busy ? 'Requesting…' : 'Try token again'}</button></>}<p className="after-link"><a className="text-link" href={`/servers/details?id=${encodeURIComponent(created.server.id)}`}>View server details →</a></p></section> : <form className="panel form-panel" onSubmit={submit}>
      <label>Server name<input required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} placeholder="Production web 01" /></label>
      <label>Server type<select value={kind} onChange={(e) => setKind(e.target.value)}><option value="vps">VPS</option><option value="dedicated">Dedicated</option><option value="cloud">Cloud</option><option value="other">Other</option></select></label>
      {error && <p className="error" role="alert">{error}</p>}<div className="form-actions"><a className="button secondary" href="/servers">Cancel</a><button disabled={busy} className="button primary">{busy ? 'Creating…' : 'Create server'}</button></div>
    </form>}
  </div></main>
}

function DetailsPage() {
  const [id, setId] = useState('')
  const [server, setServer] = useState<Server | null>(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(true)
  useEffect(() => { setId(new URLSearchParams(window.location.search).get('id') || '') }, [])
  useEffect(() => {
    if (!id) { setLoading(false); return }
    let cancelled = false
    api<Server>(`/servers/${encodeURIComponent(id)}`).then((value) => { if (!cancelled) setServer(value) }).catch((err: unknown) => { if (!cancelled) setError(err instanceof Error ? err.message : 'Could not load server') }).finally(() => { if (!cancelled) setLoading(false) })
    return () => { cancelled = true }
  }, [id])
  return <main className="shell"><Header />{loading ? <p className="panel-message muted">Loading server…</p> : error || !id ? <section className="panel panel-message"><h2>{error ? 'Could not load server' : 'Server ID missing'}</h2><p className="muted">{error || 'Open this page from the servers list to view a server.'}</p><a className="text-link" href="/servers">Go to servers →</a></section> : server && <><div className="page-heading detail-heading"><div><p className="eyebrow">SERVER DETAILS</p><h1>{server.name}</h1><p className="lead">{server.host || server.hostname || 'Waiting for agent enrollment'}</p></div><span className="badge">{server.status || 'Pending enrollment'}</span></div><section className="panel"><h2 className="panel-title">Overview</h2><dl className="details-grid">{[['Server ID', server.id], ['Host', server.host || server.hostname || 'Pending enrollment'], ['Type', server.kind || '—'], ['Operating system', server.os || 'Not reported'], ['Created', server.created_at ? new Date(server.created_at).toLocaleString() : '—']].map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value}</dd></div>)}</dl></section><section className="panel enrollment"><h2>Agent enrollment</h2><p className="muted">To connect the agent or replace an expired enrollment token, create a fresh token from Add server.</p><a className="text-link" href="/servers/new">Add another server →</a></section></>}</main>
}

export default function App() {
  const path = window.location.pathname.replace(/\/$/, '') || '/'
  if (path === '/servers') return <ServersPage />
  if (path === '/servers/new') return <NewServerPage />
  if (path === '/servers/details') return <DetailsPage />
  return <Home />
}
