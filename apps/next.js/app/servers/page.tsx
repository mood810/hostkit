"use client";

import Link from "next/link";
import { useCallback, useEffect, useState } from "react";
import { api, type Server } from "../lib/api";

export default function ServersPage() {
  const [servers, setServers] = useState<Server[]>([]);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  const load = useCallback(async () => {
    setLoading(true); setError("");
    try { setServers(await api<Server[]>("/servers")); }
    catch (err) { setError(err instanceof Error ? err.message : "Could not load servers"); }
    finally { setLoading(false); }
  }, []);
  useEffect(() => { void load(); }, [load]);

  return <main className="min-h-screen bg-slate-950 text-slate-100"><div className="mx-auto max-w-6xl px-6 py-8">
    <header className="flex items-center justify-between"><Link href="/" className="font-bold">HostKit</Link><span className="text-sm text-slate-400">Infrastructure</span></header>
    <div className="mt-14 flex flex-wrap items-end justify-between gap-4"><div><p className="text-sm text-cyan-400">INFRASTRUCTURE</p><h1 className="mt-2 text-4xl font-semibold tracking-tight">Servers</h1><p className="mt-2 text-slate-400">Manage the machines connected to HostKit.</p></div><Link href="/servers/new" className="rounded-lg bg-cyan-400 px-4 py-2.5 text-sm font-semibold text-slate-950 hover:bg-cyan-300">＋ Add server</Link></div>
    <div className="mt-8 overflow-hidden rounded-xl border border-slate-800 bg-slate-900/60">
      {loading ? <p className="p-8 text-slate-400">Loading servers…</p> : error ? <div className="p-8"><p className="text-rose-300">{error}</p><button onClick={() => void load()} className="mt-3 text-sm text-cyan-300">Try again</button></div> : servers.length === 0 ? <div className="px-6 py-16 text-center"><div className="text-3xl">▤</div><h2 className="mt-4 text-lg font-semibold">No servers yet</h2><p className="mt-2 text-sm text-slate-400">Add a server to start receiving health and performance data.</p><Link href="/servers/new" className="mt-6 inline-block rounded-lg bg-cyan-400 px-4 py-2.5 text-sm font-semibold text-slate-950">Add your first server</Link></div> : <div className="overflow-x-auto"><table className="w-full text-left text-sm"><thead className="border-b border-slate-800 text-xs uppercase tracking-wide text-slate-500"><tr><th className="px-6 py-4">Server</th><th className="px-6 py-4">Host</th><th className="px-6 py-4">Type</th><th className="px-6 py-4">Status</th><th className="px-6 py-4"></th></tr></thead><tbody>{servers.map((server) => <tr key={server.id} className="border-b border-slate-800/70 last:border-0"><td className="px-6 py-4 font-medium">{server.name}</td><td className="px-6 py-4 text-slate-400">{server.host}</td><td className="px-6 py-4 text-slate-400">{server.kind || "—"}</td><td className="px-6 py-4"><span className="rounded-full bg-slate-800 px-2.5 py-1 text-xs text-slate-300">{server.status || "Pending"}</span></td><td className="px-6 py-4 text-right"><Link className="text-cyan-300 hover:text-cyan-200" href={`/servers/details?id=${encodeURIComponent(server.id)}`}>Details →</Link></td></tr>)}</tbody></table></div>}
    </div>
  </div></main>;
}
