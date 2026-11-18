"use client";
import * as React from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Activity, BarChart3, Bell, Boxes, Building2, ClipboardList, FileText, Globe, KeyRound, LayoutDashboard, LogOut, Mail,
  Menu, Plug, Radar, ScrollText, Search, Settings, ShieldAlert, ShieldCheck, Users, X,
} from "lucide-react";
import { Toaster } from "sonner";
import { api } from "@/lib/api";
import { MeContext, type Me } from "@/lib/auth";
import { useApi, useDebounced } from "@/lib/hooks";
import { cn, timeAgo } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Dropdown, DropdownContent, DropdownItem, DropdownLabel, DropdownSeparator, DropdownTrigger } from "@/components/ui/dropdown";
import { Loading } from "@/components/common";

const NAV = [
  { group: "Overview", items: [
    { href: "/", label: "Dashboard", icon: LayoutDashboard },
  ]},
  { group: "Reconnaissance", items: [
    { href: "/domains", label: "Website Discovery", icon: Globe },
    { href: "/assets", label: "Asset Intelligence", icon: Boxes },
    { href: "/api-exposure", label: "API Exposure", icon: Plug },
    { href: "/secrets", label: "Secret Exposure", icon: KeyRound },
    { href: "/security", label: "Security Analysis", icon: ShieldCheck },
    { href: "/companies", label: "Company Intelligence", icon: Building2 },
  ]},
  { group: "Operations", items: [
    { href: "/findings", label: "Vulnerability Mgmt", icon: ShieldAlert },
    { href: "/assessments", label: "Assessments", icon: Activity },
    { href: "/reports", label: "Reports", icon: FileText },
    { href: "/prospects", label: "Prospects (CRM)", icon: BarChart3 },
    { href: "/outreach", label: "Outreach", icon: Mail },
    { href: "/monitoring", label: "Monitoring", icon: Radar },
  ]},
  { group: "Administration", items: [
    { href: "/settings", label: "Settings", icon: Settings },
    { href: "/audit-logs", label: "Audit Logs", icon: ScrollText },
  ]},
];

function GlobalSearch() {
  const [q, setQ] = React.useState("");
  const [open, setOpen] = React.useState(false);
  const dq = useDebounced(q, 250);
  const { data } = useApi<any[]>(dq.length >= 2 ? `/search?q=${encodeURIComponent(dq)}` : null);
  const router = useRouter();
  const ref = React.useRef<HTMLDivElement>(null);
  React.useEffect(() => {
    const h = (e: MouseEvent) => ref.current && !ref.current.contains(e.target as Node) && setOpen(false);
    document.addEventListener("mousedown", h);
    return () => document.removeEventListener("mousedown", h);
  }, []);
  return (
    <div ref={ref} className="relative w-full max-w-md">
      <Search className="pointer-events-none absolute left-2.5 top-2.5 size-4 text-muted-foreground" />
      <Input value={q} onChange={(e) => { setQ(e.target.value); setOpen(true); }} onFocus={() => setOpen(true)}
        placeholder="Search domains, companies, endpoints, findings, technologies…" className="pl-8" aria-label="Global search" />
      {open && dq.length >= 2 && (
        <div className="absolute z-50 mt-1 max-h-96 w-full overflow-y-auto rounded-md border bg-popover p-1 shadow-xl">
          {!data ? <div className="p-3 text-xs text-muted-foreground">Searching…</div> :
            data.length === 0 ? <div className="p-3 text-xs text-muted-foreground">No matches</div> :
              data.map((r, i) => (
                <button key={i} className="flex w-full items-center justify-between gap-3 rounded-sm px-2 py-1.5 text-left text-sm hover:bg-accent"
                  onClick={() => { setOpen(false); setQ(""); router.push(r.href); }}>
                  <span className="truncate">{r.label}</span>
                  <span className="shrink-0 text-[11px] text-muted-foreground">{r.type}{r.sub ? ` · ${r.sub}` : ""}</span>
                </button>
              ))}
        </div>
      )}
    </div>
  );
}

function Notifications() {
  const { data: count, reload } = useApi<{ count: number }>("/notifications/unread-count");
  const { data, reload: reloadList } = useApi<any>("/notifications?page_size=8");
  React.useEffect(() => { const t = setInterval(reload, 30000); return () => clearInterval(t); }, [reload]);
  const router = useRouter();
  return (
    <Dropdown onOpenChange={(o) => o && reloadList()}>
      <DropdownTrigger asChild>
        <Button variant="ghost" size="icon" aria-label="Notifications" className="relative">
          <Bell />
          {!!count?.count && <span className="absolute right-1 top-1 min-w-4 rounded-full bg-rose-500 px-1 text-[10px] font-bold leading-4 text-white">{count.count}</span>}
        </Button>
      </DropdownTrigger>
      <DropdownContent className="w-96">
        <div className="flex items-center justify-between px-2 py-1.5">
          <DropdownLabel className="p-0">Notifications</DropdownLabel>
          <button className="text-xs text-primary" onClick={async () => { await api("/notifications/read-all", { method: "POST" }); reload(); reloadList(); }}>Mark all read</button>
        </div>
        <DropdownSeparator />
        {(data?.items || []).length === 0 && <div className="p-3 text-xs text-muted-foreground">No notifications</div>}
        {(data?.items || []).map((n: any) => (
          <DropdownItem key={n.id} className="flex-col items-start gap-0.5" onSelect={async () => {
            await api(`/notifications/${n.id}/read`, { method: "POST" }); reload(); if (n.link) router.push(n.link);
          }}>
            <span className={cn("text-sm", !n.read && "font-semibold")}>{n.title}</span>
            {n.message && <span className="line-clamp-2 text-xs text-muted-foreground">{n.message}</span>}
            <span className="text-[10px] text-muted-foreground">{timeAgo(n.created_at)}</span>
          </DropdownItem>
        ))}
      </DropdownContent>
    </Dropdown>
  );
}

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const [me, setMe] = React.useState<Me | null>(null);
  const [mobile, setMobile] = React.useState(false);
  React.useEffect(() => {
    api<Me>("/auth/me").then(setMe).catch(() => {});
  }, []);
  React.useEffect(() => setMobile(false), [pathname]);
  if (!me) return <div className="grid h-screen place-items-center"><Loading text="Signing in" /></div>;

  const nav = (
    <nav className="flex flex-col gap-5 p-3">
      {NAV.map((g) => (
        <div key={g.group}>
          <div className="px-2 pb-1.5 text-[10px] font-semibold uppercase tracking-widest text-muted-foreground/70">{g.group}</div>
          {g.items.map((it) => {
            const active = it.href === "/" ? pathname === "/" : pathname.startsWith(it.href);
            return (
              <Link key={it.href} href={it.href}
                className={cn("flex items-center gap-2.5 rounded-md px-2 py-1.5 text-sm text-muted-foreground transition hover:bg-accent hover:text-foreground",
                  active && "bg-primary/10 text-primary hover:bg-primary/15 hover:text-primary")}>
                <it.icon className="size-4" /> {it.label}
              </Link>
            );
          })}
        </div>
      ))}
    </nav>
  );

  return (
    <MeContext.Provider value={me}>
      <div className="flex min-h-screen">
        <aside className="sticky top-0 hidden h-screen w-60 shrink-0 overflow-y-auto border-r bg-card/40 lg:block">
          <Link href="/" className="flex items-center gap-2 px-5 py-4">
            <div className="grid size-7 place-items-center rounded-md bg-primary/15 text-primary"><ShieldAlert className="size-4" /></div>
            <div className="text-sm font-semibold tracking-tight">Exposure<span className="text-primary">Hunter</span></div>
          </Link>
          {nav}
        </aside>
        {mobile && (
          <div className="fixed inset-0 z-50 bg-black/60 lg:hidden" onClick={() => setMobile(false)}>
            <aside className="h-full w-64 overflow-y-auto border-r bg-card" onClick={(e) => e.stopPropagation()}>
              <div className="flex items-center justify-between px-4 py-3"><span className="text-sm font-semibold">ExposureHunter</span>
                <Button variant="ghost" size="icon" aria-label="Close menu" onClick={() => setMobile(false)}><X /></Button></div>
              {nav}
            </aside>
          </div>
        )}
        <div className="flex min-w-0 flex-1 flex-col">
          <header className="sticky top-0 z-40 flex h-14 items-center gap-3 border-b bg-background/80 px-4 backdrop-blur">
            <Button variant="ghost" size="icon" className="lg:hidden" aria-label="Open menu" onClick={() => setMobile(true)}><Menu /></Button>
            <GlobalSearch />
            <div className="ml-auto flex items-center gap-1">
              <Notifications />
              <Dropdown>
                <DropdownTrigger asChild>
                  <Button variant="ghost" className="gap-2 px-2">
                    <div className="grid size-7 place-items-center rounded-full bg-primary/15 text-xs font-semibold text-primary">{(me.full_name || me.email)[0]?.toUpperCase()}</div>
                    <span className="hidden text-sm sm:inline">{me.full_name || me.email}</span>
                  </Button>
                </DropdownTrigger>
                <DropdownContent>
                  <DropdownLabel>{me.email}<br /><span className="capitalize">{me.role}</span></DropdownLabel>
                  <DropdownSeparator />
                  <DropdownItem onSelect={() => router.push("/settings")}><Users className="size-4" /> Account & settings</DropdownItem>
                  <DropdownItem onSelect={() => router.push("/audit-logs")}><ClipboardList className="size-4" /> Audit logs</DropdownItem>
                  <DropdownSeparator />
                  <DropdownItem onSelect={async () => { await api("/auth/logout", { method: "POST" }).catch(() => {}); window.location.href = "/login"; }}>
                    <LogOut className="size-4" /> Sign out
                  </DropdownItem>
                </DropdownContent>
              </Dropdown>
            </div>
          </header>
          <main className="bg-grid flex-1 px-4 py-6 sm:px-6 lg:px-8">{children}</main>
        </div>
      </div>
      <Toaster theme="dark" position="bottom-right" richColors />
    </MeContext.Provider>
  );
}
