"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { api, type Server } from "../../lib/api";

export default function ServerDetailsPage() {
  const [id, setId] = useState("");
  const [server, setServer] = useState<Server | null>(null);
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(true);
  useEffect(() => { setId(new URLSearchParams(window.location.search).get("id") || ""); }, []);
  useEffect(() => {
    if (!id) { if (typeof window !== "undefined") setLoading(false); return; }
    let cancelled = false;
    api<Server>(`/servers/${encodeURIComponent(id)}`).then((value) => { if (!cancelled) setServer(value); }).catch((err: unknown) => { if (!cancelled) setError(err instanceof Error ? err.message : "Could not load server"); }).finally(() => { if (!cancelled) setLoading(false); });
    return () => { cancelled = true; };
  }, [id]);

  return <main className="min-h-screen bg-slate-950 text-slate-100"><div className="mx-auto max-w-5xl px-6 py-8"><header className="flex justify-between"><Link href="/" className="font-bold">HostKit</Link><Link href="/servers" className="text-sm text-slate-400 hover:text-white">← All servers</Link></header>
    {loading ? <p className="mt-16 text-slate-400">Loading server…</p> : error || !id ? <section className="mt-16 rounded-xl border border-slate-800 bg-slate-900 p-8"><h1 className="text-2xl font-semibold">{error ? "Could not load server" : "Server ID missing"}</h1><p className="mt-2 text-slate-400">{error || "Open this page from the servers list to view a server."}</p><Link href="/servers" className="mt-5 inline-block text-cyan-300">Go to servers →</Link></section> : server && <>
      <div className="mt-14 flex flex-wrap items-end justify-between gap-4"><div><p className="text-sm text-cyan-400">SERVER DETAILS</p><h1 className="mt-2 text-4xl font-semibold tracking-tight">{server.name}</h1><p className="mt-2 text-slate-400">{server.host}</p></div><span className="rounded-full bg-slate-800 px-3 py-1.5 text-sm text-slate-300">{server.status || "Pending enrollment"}</span></div>
      <section className="mt-8 rounded-xl border border-slate-800 bg-slate-900/60"><h2 className="border-b border-slate-800 px-6 py-4 font-semibold">Overview</h2><dl className="grid gap-x-8 gap-y-6 p-6 sm:grid-cols-2">{[["Server ID", server.id], ["Host", server.host], ["Type", server.kind || "—"], ["Operating system", server.os || "Not reported"], ["Created", server.created_at ? new Date(server.created_at).toLocaleString() : "—"]].map(([label, value]) => <div key={label}><dt className="text-xs uppercase tracking-wide text-slate-500">{label}</dt><dd className="mt-1 break-all text-sm text-slate-200">{value}</dd></div>)}</dl></section>
      <section className="mt-6 rounded-xl border border-slate-800 bg-slate-900/60 p-6"><h2 className="font-semibold">Agent enrollment</h2><p className="mt-2 text-sm leading-6 text-slate-400">To connect the agent or replace an expired enrollment token, start from Add server and create a fresh one time token.</p><Link href="/servers/new" className="mt-4 inline-block text-sm text-cyan-300">Add another server →</Link></section>
    </>}
  </div></main>;
}
