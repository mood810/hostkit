import Link from "next/link";

export default function Home() {
  return <main className="min-h-screen bg-slate-950 text-slate-100">
    <div className="mx-auto flex max-w-6xl items-center justify-between px-6 py-6"><Link href="/servers" className="text-lg font-bold tracking-tight">HostKit</Link><Link href="/servers" className="text-sm text-slate-300 hover:text-white">Servers</Link></div>
    <section className="mx-auto max-w-6xl px-6 py-24"><p className="mb-4 text-sm font-semibold uppercase tracking-[.2em] text-cyan-400">Infrastructure, at a glance</p><h1 className="max-w-2xl text-5xl font-semibold tracking-tight sm:text-6xl">Your servers.<br/>One clear view.</h1><p className="mt-6 max-w-xl text-lg leading-8 text-slate-400">Monitor and manage your HostKit machines from one place.</p><Link href="/servers" className="mt-9 inline-flex rounded-lg bg-cyan-400 px-5 py-3 font-semibold text-slate-950 hover:bg-cyan-300">View servers <span aria-hidden="true" className="ml-2">→</span></Link></section>
  </main>;
}
