"use client";
import * as React from "react";
import Link from "next/link";
import { toast } from "sonner";
import { Play, Plus, Radar, Trash2 } from "lucide-react";
import { api } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { canEdit, useMe } from "@/lib/auth";
import { fmtDate, timeAgo } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/select";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { DataTable } from "@/components/data-table";
import { Field, PageHeader, StatusBadge } from "@/components/common";

export default function Monitoring() {
  const me = useMe();
  const { data, loading, error, reload } = useApi<any>("/monitoring?page_size=200");
  const { data: domains } = useApi<any>("/domains?page_size=200");
  const [open, setOpen] = React.useState(false);
  const [domain, setDomain] = React.useState("");
  const [freq, setFreq] = React.useState("weekly");
  const eligible = (domains?.items || []).filter((d: any) => d.scope_valid && d.permitted_methods.includes("monitoring") && !(data?.items || []).some((j: any) => j.domain_id === d.id));
  async function create() {
    try { await api("/monitoring", { body: { domain_id: domain, frequency: freq } }); toast.success("Monitoring enabled"); setOpen(false); reload(); }
    catch (e: any) { toast.error(e.message); }
  }
  async function act(j: any, what: string, val?: any) {
    try {
      if (what === "run") { const r = await api(`/monitoring/${j.id}/run`, { method: "POST" }); toast.success("Monitoring run queued"); window.location.href = `/assessments/${r.assessment_id}`; return; }
      if (what === "toggle") await api(`/monitoring/${j.id}`, { method: "PATCH", body: { enabled: !j.enabled } });
      if (what === "freq") await api(`/monitoring/${j.id}`, { method: "PATCH", body: { frequency: val } });
      if (what === "delete") { if (!confirm("Delete this monitoring job?")) return; await api(`/monitoring/${j.id}`, { method: "DELETE" }); }
      reload();
    } catch (e: any) { toast.error(e.message); }
  }
  return (
    <div className="mx-auto max-w-7xl">
      <PageHeader title="Monitoring" icon={Radar}
        description="Scheduled passive re-scans of authorized domains. Changes in security headers, TLS certificates, referenced API URLs, public scripts and exposure indicators trigger notifications. Unchanged scripts are skipped via ETag/Last-Modified, requests are paced per domain, and runs stop automatically when authorization expires."
        actions={canEdit(me) && <Button onClick={() => setOpen(true)}><Plus /> Add monitoring</Button>} />
      <DataTable rows={data?.items} loading={loading} error={error} emptyTitle="No monitoring jobs" emptyHint="Domains need the 'Scheduled monitoring' method in their scope."
        columns={[
          { key: "domain", header: "Domain", cell: (j: any) => <Link className="font-medium hover:text-primary" href={`/domains/${j.domain_id}`}>{j.domain}</Link> },
          { key: "freq", header: "Frequency", cell: (j: any) => canEdit(me) ? <Select value={j.frequency} onChange={(v) => act(j, "freq", v)} className="min-w-28" options={["daily", "weekly", "monthly"].map((f) => ({ value: f, label: f }))} /> : j.frequency },
          { key: "state", header: "State", cell: (j: any) => j.scope_problems.length ? <span className="text-xs text-amber-300">{j.scope_problems[0]}</span> : <StatusBadge s={j.enabled ? "authorized" : "revoked"} /> },
          { key: "next", header: "Next run", cell: (j: any) => <span className="text-xs">{j.enabled ? fmtDate(j.next_run_at, true) : "paused"}</span> },
          { key: "last", header: "Last run", cell: (j: any) => <span className="text-xs text-muted-foreground">{timeAgo(j.last_run_at)} {j.last_status && `· ${j.last_status}`}</span> },
          { key: "changes", header: "Last changes", cell: (j: any) => <span className="line-clamp-2 max-w-72 text-xs text-muted-foreground">{(j.last_changes || []).join("; ") || "—"}</span> },
          { key: "act", header: "", cell: (j: any) => canEdit(me) && <div className="flex gap-1">
            <Button size="sm" variant="ghost" onClick={() => act(j, "toggle")}>{j.enabled ? "Pause" : "Resume"}</Button>
            <Button size="icon" variant="ghost" aria-label="Run now" disabled={!!j.scope_problems.length} onClick={() => act(j, "run")}><Play /></Button>
            <Button size="icon" variant="ghost" aria-label="Delete" onClick={() => act(j, "delete")}><Trash2 /></Button></div> },
        ]} />
      <Dialog open={open} onOpenChange={setOpen}>
        <DialogContent>
          <DialogHeader><DialogTitle>Add monitoring</DialogTitle><DialogDescription>Only domains whose scope permits monitoring are listed.</DialogDescription></DialogHeader>
          <Field label="Domain"><Select value={domain} onChange={setDomain} placeholder={eligible.length ? "Select domain" : "No eligible domains"} options={eligible.map((d: any) => ({ value: d.id, label: d.domain }))} /></Field>
          <Field label="Frequency"><Select value={freq} onChange={setFreq} options={["daily", "weekly", "monthly"].map((f) => ({ value: f, label: f }))} /></Field>
          <DialogFooter><Button variant="ghost" onClick={() => setOpen(false)}>Cancel</Button><Button disabled={!domain} onClick={create}>Enable</Button></DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
