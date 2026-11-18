"use client";
import * as React from "react";
import { AlertTriangle, ChevronLeft, ChevronRight, Inbox, Loader2 } from "lucide-react";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card } from "@/components/ui/card";
import { cn, label } from "@/lib/utils";

const SEV: Record<string, string> = {
  critical: "bg-rose-500/15 text-rose-300 border-rose-500/30",
  high: "bg-orange-500/15 text-orange-300 border-orange-500/30",
  medium: "bg-yellow-500/15 text-yellow-200 border-yellow-500/30",
  low: "bg-sky-500/15 text-sky-300 border-sky-500/30",
  informational: "bg-slate-500/15 text-slate-300 border-slate-500/30",
};
export const SEV_COLOR: Record<string, string> = {
  critical: "#f43f5e", high: "#fb923c", medium: "#facc15", low: "#60a5fa", informational: "#94a3b8",
};

export function SeverityBadge({ s }: { s?: string | null }) {
  if (!s) return <span className="text-muted-foreground">—</span>;
  return <span className={cn("inline-flex rounded-full border px-2 py-0.5 text-[11px] font-semibold uppercase tracking-wide", SEV[s])}>{s === "informational" ? "info" : s}</span>;
}

export function ConfidenceBadge({ c, labelText }: { c?: number | null; labelText?: string | null }) {
  if (c === undefined || c === null) return <span className="text-muted-foreground">—</span>;
  const l = labelText || (c >= 0.75 ? "High" : c >= 0.5 ? "Medium" : "Low");
  const v = l === "High" ? "success" : l === "Medium" ? "warning" : "outline";
  return <Badge variant={v as any} title={`Confidence ${c.toFixed(2)}`}>{l} · {Math.round(c * 100)}%</Badge>;
}

const CLS: Record<string, [string, any]> = {
  confirmed_misconfiguration: ["Confirmed misconfiguration", "danger"],
  potential_exposure: ["Potential exposure", "warning"],
  unverified_indicator: ["Unverified indicator", "outline"],
  informational: ["Informational", "secondary"],
};
export function ClassificationBadge({ c }: { c?: string | null }) {
  if (!c) return null;
  const [t, v] = CLS[c] || [label(c), "outline"];
  return <Badge variant={v}>{t}</Badge>;
}

const STATUS: Record<string, any> = {
  open: "warning", in_review: "default", confirmed: "danger", false_positive: "secondary", remediated: "success", accepted_risk: "outline",
  authorized: "success", pending: "warning", expired: "danger", revoked: "secondary", completed: "success", running: "default", queued: "outline",
  failed: "danger", blocked: "danger", draft: "outline", pending_approval: "warning", approved: "success", rejected: "danger", sent: "default",
  requires_manual_verification: "warning", confirmed_exposure: "danger", final: "success",
};
export function StatusBadge({ s }: { s?: string | null }) {
  if (!s) return null;
  return <Badge variant={STATUS[s] || "outline"}>{label(s)}</Badge>;
}

export function PageHeader({ title, description, icon: Icon, actions }: { title: string; description?: string; icon?: any; actions?: React.ReactNode }) {
  return (
    <div className="mb-6 flex flex-col gap-3 sm:flex-row sm:items-end sm:justify-between">
      <div className="flex items-start gap-3">
        {Icon && (
          <div className="mt-0.5 rounded-lg border bg-card p-2 text-primary">
            <Icon className="size-5" />
          </div>
        )}
        <div>
          <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
          {description && <p className="mt-1 max-w-3xl text-sm text-muted-foreground">{description}</p>}
        </div>
      </div>
      {actions && <div className="flex flex-wrap gap-2">{actions}</div>}
    </div>
  );
}

export function Loading({ text = "Loading" }: { text?: string }) {
  return (
    <div className="flex items-center gap-2 p-8 text-sm text-muted-foreground">
      <Loader2 className="size-4 animate-spin" /> {text}…
    </div>
  );
}

export function ErrorBox({ error }: { error?: string }) {
  if (!error) return null;
  return (
    <div className="flex items-start gap-2 rounded-md border border-rose-500/30 bg-rose-500/10 p-3 text-sm text-rose-200" role="alert">
      <AlertTriangle className="mt-0.5 size-4 shrink-0" /> <span>{error}</span>
    </div>
  );
}

export function Empty({ title, hint, action }: { title: string; hint?: string; action?: React.ReactNode }) {
  return (
    <div className="flex flex-col items-center gap-2 px-6 py-14 text-center">
      <Inbox className="size-8 text-muted-foreground/60" />
      <div className="text-sm font-medium">{title}</div>
      {hint && <div className="max-w-md text-xs text-muted-foreground">{hint}</div>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export function StatCard({ title, value, icon: Icon, tone = "default", hint }: { title: string; value: React.ReactNode; icon?: any; tone?: string; hint?: string }) {
  const tones: Record<string, string> = {
    default: "text-primary", danger: "text-rose-400", warning: "text-amber-300", success: "text-emerald-400", info: "text-sky-400",
  };
  return (
    <Card className="p-4">
      <div className="flex items-start justify-between gap-2">
        <div className="text-[11px] font-medium uppercase tracking-wide text-muted-foreground">{title}</div>
        {Icon && <Icon className={cn("size-4", tones[tone])} />}
      </div>
      <div className="mt-2 text-2xl font-semibold tabular-nums">{value}</div>
      {hint && <div className="mt-1 text-[11px] text-muted-foreground">{hint}</div>}
    </Card>
  );
}

export function Pagination({ page, pageSize, total, onPage }: { page: number; pageSize: number; total: number; onPage: (p: number) => void }) {
  const pages = Math.max(1, Math.ceil(total / pageSize));
  return (
    <div className="flex items-center justify-between gap-2 border-t px-3 py-2 text-xs text-muted-foreground">
      <span>
        {total === 0 ? "No results" : `${(page - 1) * pageSize + 1}–${Math.min(total, page * pageSize)} of ${total}`}
      </span>
      <div className="flex items-center gap-1">
        <Button variant="ghost" size="icon" aria-label="Previous page" disabled={page <= 1} onClick={() => onPage(page - 1)}>
          <ChevronLeft />
        </Button>
        <span className="tabular-nums">
          {page} / {pages}
        </span>
        <Button variant="ghost" size="icon" aria-label="Next page" disabled={page >= pages} onClick={() => onPage(page + 1)}>
          <ChevronRight />
        </Button>
      </div>
    </div>
  );
}

export function KV({ k, v, mono }: { k: string; v: React.ReactNode; mono?: boolean }) {
  return (
    <div className="grid grid-cols-[150px_1fr] gap-3 border-b py-2 text-sm last:border-0">
      <div className="text-muted-foreground">{k}</div>
      <div className={cn("min-w-0 break-words", mono && "font-mono text-xs")}>{v ?? "—"}</div>
    </div>
  );
}

export function Field({ label: l, children, hint }: { label: string; children: React.ReactNode; hint?: string }) {
  return (
    <label className="flex flex-col gap-1.5">
      <span className="text-xs font-medium text-muted-foreground">{l}</span>
      {children}
      {hint && <span className="text-[11px] text-muted-foreground/80">{hint}</span>}
    </label>
  );
}

export function Code({ children }: { children: React.ReactNode }) {
  return <pre className="whitespace-pre-wrap break-all rounded-md border bg-background/70 p-3 font-mono text-xs leading-relaxed text-slate-300">{children}</pre>;
}
