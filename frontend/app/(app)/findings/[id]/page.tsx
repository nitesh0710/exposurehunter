"use client";
import * as React from "react";
import Link from "next/link";
import { useParams } from "next/navigation";
import { toast } from "sonner";
import { ShieldAlert } from "lucide-react";
import { api } from "@/lib/api";
import { useApi } from "@/lib/hooks";
import { canEdit, useMe } from "@/lib/auth";
import { fmtDate, label } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Textarea } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ClassificationBadge, Code, ConfidenceBadge, ErrorBox, KV, Loading, PageHeader, SeverityBadge, StatusBadge } from "@/components/common";

export default function FindingDetail() {
  const { id } = useParams<{ id: string }>();
  const me = useMe();
  const { data: f, error, setData } = useApi<any>(`/findings/${id}`);
  const [notes, setNotes] = React.useState<string | null>(null);
  if (error) return <ErrorBox error={error} />;
  if (!f) return <Loading />;
  async function patch(body: any) {
    try {
      const r = await api(`/findings/${id}`, { method: "PATCH", body });
      setData(r);
      toast.success("Saved");
    } catch (e: any) { toast.error(e.message); }
  }
  return (
    <div className="mx-auto max-w-5xl">
      <PageHeader title={f.title} icon={ShieldAlert} description={`${f.domain} · ${f.category} · check ${f.check_id}`} />
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <SeverityBadge s={f.severity} /><ClassificationBadge c={f.classification} /><ConfidenceBadge c={f.confidence} labelText={f.confidence_label} /><StatusBadge s={f.status} />
      </div>
      <div className="grid gap-4 lg:grid-cols-3">
        <div className="flex flex-col gap-4 lg:col-span-2">
          <Card><CardHeader><CardTitle>Description</CardTitle></CardHeader><CardContent><p className="text-sm">{f.description}</p></CardContent></Card>
          <Card><CardHeader><CardTitle>Evidence (redacted)</CardTitle></CardHeader><CardContent><Code>{f.evidence || "—"}</Code>
            {f.affected_url && <div className="mt-2 break-all text-xs text-muted-foreground">Affected: {f.affected_url}</div>}</CardContent></Card>
          <Card><CardHeader><CardTitle>Business impact</CardTitle></CardHeader><CardContent><p className="text-sm">{f.business_impact}</p></CardContent></Card>
          <Card><CardHeader><CardTitle>Recommended remediation</CardTitle></CardHeader><CardContent><p className="text-sm">{f.remediation}</p>
            {f.references?.length > 0 && <ul className="mt-3 list-disc pl-5 text-xs">{f.references.map((r: string) => <li key={r}><a className="text-primary" href={r} target="_blank" rel="noreferrer noopener">{r}</a></li>)}</ul>}</CardContent></Card>
        </div>
        <div className="flex flex-col gap-4">
          <Card>
            <CardHeader><CardTitle>Triage</CardTitle></CardHeader>
            <CardContent className="flex flex-col gap-3">
              <Select value={f.status} onChange={(v) => patch({ status: v })} options={["open", "in_review", "confirmed", "false_positive", "remediated", "accepted_risk"].map((s) => ({ value: s, label: label(s) }))} />
              <Select value={f.severity} onChange={(v) => patch({ severity: v })} options={["critical", "high", "medium", "low", "informational"].filter((s) => !(f.category === "api" && s === "critical")).map((s) => ({ value: s, label: `Severity: ${s}` }))} />
              {canEdit(me) && (<>
                <Textarea rows={4} placeholder="Reviewer notes (verification steps, owner response…)" value={notes ?? f.reviewer_notes ?? ""} onChange={(e) => setNotes(e.target.value)} />
                <Button size="sm" onClick={() => patch({ reviewer_notes: notes ?? "" })}>Save notes</Button>
              </>)}
            </CardContent>
          </Card>
          <Card>
            <CardHeader><CardTitle>Timeline</CardTitle></CardHeader>
            <CardContent>
              <KV k="First seen" v={fmtDate(f.first_seen_at, true)} />
              <KV k="Last seen" v={fmtDate(f.last_seen_at, true)} />
              <KV k="Resolved" v={fmtDate(f.resolved_at, true)} />
              <div className="mt-3 flex flex-col gap-1.5">
                <Link className="text-xs text-primary" href={`/domains/${f.domain_id}`}>Open domain</Link>
                {f.related_secret_id && <Link className="text-xs text-primary" href={`/secrets?domain_id=${f.domain_id}`}>Open potential secret</Link>}
              </div>
            </CardContent>
          </Card>
        </div>
      </div>
    </div>
  );
}
