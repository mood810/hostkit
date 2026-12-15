"use client";

import Link from "next/link";
import { FormEvent, useState } from "react";
import { API_BASE, api, type Server } from "../../lib/api";

type TokenResult = { token: string; expires_at: string; warning?: string };

export default function NewServerPage() {
  const [name, setName] = useState("");
  const [host, setHost] = useState("");
  const [kind, setKind] = useState("vps");
  const [os, setOs] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [created, setCreated] = useState<{ server: Server; token?: TokenResult } | null>(null);
  async function issueToken(server: Server) {
    setBusy(true); setError("");
    try {
      const token = await api<TokenResult>(`/servers/${server.id}/one-time-tokens`, { method: "POST", body: "{}" });
      setCreated({ server, token });
    } catch (err) { setError(err instanceof Error ? err.message : "Server created, but enrollment token could not be issued"); }
    finally { setBusy(false); }
  }
  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault(); setBusy(true); setError("");
    try {
      const server = await api<Server>("/servers", { method: "POST", body: JSON.stringify({ name, host, kind, os }) });
      setCreated({ server });
      await issueToken(server);
    } catch (err) { setError(err instanceof Error ? err.message : "Could not create the server"); }
    finally { setBusy(false); }
  }
  const apiOrigin = API_BASE.replace(/\/api\/v1\/?$/, "");
  const command = created?.token ? `sudo SERVER_API_URL=${apiOrigin} hostkit-agent -enroll ${created.token.token}` : "";

  return <main className="min-h-screen bg-slate-950 text-slate-100"><div className="mx-auto max-w-3xl px-6 py-8"><header className="flex justify-between"><Link href="/" className="font-bold">HostKit</Link><Link href="/servers" className="text-sm text-slate-400 hover:text-white">← All servers</Link></header>
    <div className="mt-14"><p className="text-sm text-cyan-400">SERVER SETUP</p><h1 className="mt-2 text-4xl font-semibold">Add a server</h1><p className="mt-3 text-slate-400">Register the machine, then enroll its HostKit agent.</p></div>
    {created ? <section className="mt-8 rounded-xl border border-emerald-900 bg-emerald-950/30 p-6"><p className="text-sm font-semibold text-emerald-300">Server created</p><h2 className="mt-2 text-2xl font-semibold">{created.server.name}</h2>{created.token ? <><p className="mt-2 text-sm text-slate-300">Run this command on the server as root. This one time token expires in 15 minutes and can only be used once.</p><pre className="mt-5 overflow-x-auto rounded-lg bg-slate-950 p-4 text-sm text-cyan-200"><code>{command}</code></pre><button onClick={() => void navigator.clipboard.writeText(command)} className="mt-3 rounded-md border border-slate-700 px-3 py-2 text-sm hover:bg-slate-800">Copy command</button></> : <><p className="mt-2 text-sm text-slate-300">The server record is ready, but an enrollment token could not be issued.</p>{error && <p role="alert" className="mt-3 text-sm text-rose-300">{error}</p>}<button disabled={busy} onClick={() => void issueToken(created.server)} className="mt-4 rounded-lg border border-slate-700 px-4 py-2 text-sm disabled:opacity-60">{busy ? "Requesting…" : "Try token again"}</button></>}<div className="mt-6"><Link href={`/servers/details?id=${encodeURIComponent(created.server.id)}`} className="text-sm text-cyan-300">View server details →</Link></div></section> : <form onSubmit={submit} className="mt-8 space-y-5 rounded-xl border border-slate-800 bg-slate-900/60 p-6">
      <label className="block"><span className="text-sm font-medium">Display name</span><input required maxLength={100} value={name} onChange={(e) => setName(e.target.value)} placeholder="Production web 01" className="mt-2 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2.5 outline-none focus:border-cyan-400" /></label>
      <label className="block"><span className="text-sm font-medium">Host or IP</span><input required value={host} onChange={(e) => setHost(e.target.value)} placeholder="web-01.example.com" className="mt-2 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2.5 outline-none focus:border-cyan-400" /></label>
      <div className="grid gap-5 sm:grid-cols-2"><label className="block"><span className="text-sm font-medium">Server type</span><select value={kind} onChange={(e) => setKind(e.target.value)} className="mt-2 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2.5"><option value="vps">VPS</option><option value="dedicated">Dedicated</option><option value="cloud">Cloud</option><option value="other">Other</option></select></label><label className="block"><span className="text-sm font-medium">Operating system <span className="text-slate-500">(optional)</span></span><input value={os} onChange={(e) => setOs(e.target.value)} placeholder="Ubuntu 24.04" className="mt-2 w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2.5 outline-none focus:border-cyan-400" /></label></div>
      {error && <p role="alert" className="text-sm text-rose-300">{error}</p>}<div className="flex justify-end gap-3 pt-2"><Link href="/servers" className="rounded-lg border border-slate-700 px-4 py-2.5 text-sm">Cancel</Link><button disabled={busy} className="rounded-lg bg-cyan-400 px-4 py-2.5 text-sm font-semibold text-slate-950 disabled:opacity-60">{busy ? "Creating…" : "Create server"}</button></div>
    </form>}
  </div></main>;
}
