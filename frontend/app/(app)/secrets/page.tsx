"use client";
import * as React from "react";
import { Suspense } from "react";
import { useSearchParams } from "next/navigation";
import { toast } from "sonner";
import { KeyRound, ShieldOff, Trash2 } from "lucide-react";
import { api, qs } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { canEdit, isAdmin, useMe } from "@/lib/auth";
import { fmtDate, label } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Select } from "@/components/ui/select";
import { Dialog, DialogContent, DialogDescription, DialogFooter, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { DataTable } from "@/components/data-table";
import { Code, ConfidenceBadge, KV, PageHeader, SeverityBadge, StatusBadge } from "@/components/common";

const CATS = ["cloud_credential", "api_key", "access_token", "jwt", "bearer_token", "private_key", "database_connection", "smtp_credential", "oauth_secret", "webhook_secret", "password"];

function Secrets() {
  const me = useMe();
  const sp = useSearchParams();
  const [cat, setCat] = React.useState("");
  const [status, setStatus] = React.useState("");
  const [page, setPage] = React.useState(1);
  const [sel, setSel] = React.useState<any>(null);
  const { data, loading, error, reload } = useApi<any>(`/secrets${qs({ category: cat, status, domain_id: sp.get("domain_id"), page, page_size: 25 })}`);

  async function setSecretStatus(s: string) {
    try {
      const r = await api(`/secrets/${sel.id}`, { method: "PATCH", body: { status: s } });
      setSel(r);
      toast.success("Status updated");
      reload();
    } catch (e: any) { toast.error(e.message); }
  }
  async function purge() {
    if (!confirm("Permanently purge this record? Encrypted evidence is overwritten, then deleted.")) return;
    try {
      await api(`/secrets/${sel.id}`, { method: "DELETE" });
      toast.success("Purged");
      setSel(null);
      reload();
    } catch (e: any) { toast.error(e.message); }
  }

  return (
    <div className="mx-auto max-w-7xl">
      <PageHeader title="Secret Exposure" icon={KeyRound}
        description="Strings in public files that match credential patterns. Values are never stored, displayed, validated or used: only a redacted form and a keyed fingerprint are kept, and metadata is encrypted at rest. Every match requires manual verification." />
      <div className="mb-4 flex items-start gap-2 rounded-md border border-sky-500/30 bg-sky-500/10 p-3 text-xs text-sky-200">
        <ShieldOff className="mt-0.5 size-4 shrink-0" />
        To verify a match, ask the organization to check it in their own systems. Do not copy values from the public file or test them.
      </div>
      <DataTable rows={data?.items} loading={loading} error={error} total={data?.total} page={page} pageSize={25} onPage={setPage}
        onRowClick={setSel} emptyTitle="No potential secrets found"
        toolbar={<>
          <Select value={cat} onChange={(v) => { setCat(v); setPage(1); }} placeholder="All categories" options={[{ value: "", label: "All categories" }, ...CATS.map((c) => ({ value: c, label: label(c) }))]} />
          <Select value={status} onChange={(v) => { setStatus(v); setPage(1); }} placeholder="All statuses" options={[{ value: "", label: "All statuses" }, ...["requires_manual_verification", "confirmed_exposure", "false_positive", "remediated"].map((s) => ({ value: s, label: label(s) }))]} />
        </>}
        columns={[
          { key: "cat", header: "Category", cell: (r: any) => <div><div className="font-medium">{r.rule_name || label(r.category)}</div><div className="text-xs text-muted-foreground">{label(r.category)}</div></div> },
          { key: "ev", header: "Redacted evidence", cell: (r: any) => <span className="font-mono text-xs">{r.redacted_evidence.length > 32 ? r.redacted_evidence.slice(0, 32) + "…" : r.redacted_evidence}</span> },
          { key: "sev", header: "Severity", cell: (r: any) => <SeverityBadge s={r.severity} /> },
          { key: "conf", header: "Confidence", sortValue: (r: any) => r.confidence, cell: (r: any) => <ConfidenceBadge c={r.confidence} labelText={r.confidence_label} /> },
          { key: "file", header: "Source", cell: (r: any) => <span className="font-mono text-[11px]">{r.domain}/{r.file_name}{r.line_number ? `:${r.line_number}` : ""}</span> },
          { key: "status", header: "Status", cell: (r: any) => <StatusBadge s={r.status} /> },
          { key: "det", header: "Detected", cell: (r: any) => <span className="text-xs text-muted-foreground">{fmtDate(r.detected_at)}</span> },
        ]} />
      <Dialog open={!!sel} onOpenChange={(o) => !o && setSel(null)}>
        <DialogContent wide>
          {sel && (<>
            <DialogHeader>
              <DialogTitle>Possible {sel.rule_name || label(sel.category)}</DialogTitle>
              <DialogDescription>Status: requires manual verification unless changed below. Shown values are redacted.</DialogDescription>
            </DialogHeader>
            <div>
              <KV k="Source URL" v={<span className="break-all font-mono text-xs">{sel.source_url}</span>} />
              <KV k="File / line" v={`${sel.file_name}${sel.line_number ? ` line ${sel.line_number}` : ""}`} />
              <KV k="Evidence" v={sel.redacted_evidence} mono />
              <KV k="Fingerprint" v={`${sel.fingerprint}… (HMAC-SHA256)`} mono />
              <KV k="Confidence" v={<span><ConfidenceBadge c={sel.confidence} labelText={sel.confidence_label} /> {sel.reasons?.join(", ")}</span>} />
              <KV k="Shape" v={`${sel.length} characters, entropy ${sel.entropy}`} />
              <KV k="Severity" v={<SeverityBadge s={sel.severity} />} />
              <KV k="Detected" v={fmtDate(sel.detected_at, true)} />
            </div>
            <div><div className="mb-1 text-xs font-medium text-muted-foreground">Context (redacted)</div><Code>{sel.context}</Code></div>
            <div><div className="mb-1 text-xs font-medium text-muted-foreground">Recommended remediation</div><p className="text-sm">{sel.remediation}</p></div>
            <DialogFooter className="sm:justify-between">
              {isAdmin(me) ? <Button variant="ghost" className="text-rose-300" onClick={purge}><Trash2 /> Secure delete</Button> : <span />}
              {canEdit(me) && (
                <div className="flex flex-wrap gap-2">
                  <Button variant="outline" onClick={() => setSecretStatus("false_positive")}>False positive</Button>
                  <Button variant="outline" onClick={() => setSecretStatus("remediated")}>Remediated</Button>
                  <Button onClick={() => setSecretStatus("confirmed_exposure")}>Confirmed by organization</Button>
                </div>
              )}
            </DialogFooter>
          </>)}
        </DialogContent>
      </Dialog>
    </div>
  );
}
export default function Page() { return <Suspense><Secrets /></Suspense>; }
