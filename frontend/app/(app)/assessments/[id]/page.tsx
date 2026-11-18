"use client";
import Link from "next/link";
import { useParams } from "next/navigation";
import { Activity, FileText } from "lucide-react";
import { useApi, usePolling } from "@/lib/hooks";
import { fmtDate, label } from "@/lib/utils";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card";
import { ErrorBox, KV, Loading, PageHeader, StatusBadge } from "@/components/common";

export default function AssessmentDetail() {
  const { id } = useParams<{ id: string }>();
  const { data: a, error, reload } = useApi<any>(`/assessments/${id}`);
  usePolling(reload, 2500, !!a && ["queued", "running"].includes(a.status));
  if (error) return <ErrorBox error={error} />;
  if (!a) return <Loading />;
  return (
    <div className="mx-auto max-w-6xl">
      <PageHeader title={a.name} icon={Activity} description={`${a.organization_name} · ${a.trigger} assessment`}
        actions={a.status === "completed" && <Button asChild><Link href={`/reports?new=1&org=${a.organization_id}&assessment=${a.id}`}><FileText /> Generate report</Link></Button>} />
      <div className="grid gap-4 lg:grid-cols-3">
        <Card>
          <CardHeader><CardTitle>Summary</CardTitle></CardHeader>
          <CardContent>
            <KV k="Status" v={<StatusBadge s={a.status} />} />
            <KV k="Started" v={fmtDate(a.started_at, true)} />
            <KV k="Completed" v={fmtDate(a.completed_at, true)} />
            <KV k="Methods" v={a.requested_methods.join(", ")} />
            {a.summary?.findings !== undefined && (<>
              <KV k="Checks reported" v={a.summary.findings} />
              <KV k="New items" v={a.summary.new} />
              <KV k="New potential secrets" v={a.summary.secrets} />
              <KV k="API references" v={a.summary.endpoints} />
              <KV k="HTTP requests" v={a.summary.requests} />
            </>)}
            {a.error && <div className="mt-2"><ErrorBox error={a.error} /></div>}
          </CardContent>
        </Card>
        <Card className="lg:col-span-2">
          <CardHeader><CardTitle>Scope snapshot</CardTitle></CardHeader>
          <CardContent className="flex flex-col gap-3">
            {a.scopes.map((s: any) => (
              <div key={s.domain} className="rounded-md border p-3 text-sm">
                <div className="flex items-center justify-between"><span className="font-medium">{s.domain}</span>{s.result?.blocked && <StatusBadge s="blocked" />}</div>
                <div className="mt-1 text-xs text-muted-foreground">{label(s.basis)} · ref {s.reference || "—"} · expires {fmtDate(s.expiration_date)} · {s.methods.join(", ")}</div>
                {s.result?.problems && <div className="mt-1 text-xs text-amber-300">{s.result.problems.join("; ")}</div>}
                {s.result?.requests !== undefined && <div className="mt-1 text-xs">{s.result.requests} requests · {s.result.files} files · {s.result.findings} checks · {s.result.new} new</div>}
                {s.result?.error && <div className="mt-1 text-xs text-rose-300">{s.result.error}</div>}
              </div>
            ))}
          </CardContent>
        </Card>
        <Card className="lg:col-span-3">
          <CardHeader><CardTitle>Log</CardTitle></CardHeader>
          <CardContent>
            {a.log.length === 0 ? <div className="text-sm text-muted-foreground">{a.status === "queued" ? "Waiting for a worker…" : "No log entries"}</div> : (
              <ol className="flex flex-col gap-1 font-mono text-xs">
                {a.log.map((l: any, i: number) => <li key={i}><span className="text-muted-foreground">{new Date(l.t).toLocaleTimeString()}</span> {l.msg}</li>)}
              </ol>
            )}
            {(a.summary?.changes || []).length > 0 && (<div className="mt-4"><div className="mb-1 text-xs font-medium">New or changed</div>
              <ul className="list-disc pl-5 text-xs text-muted-foreground">{a.summary.changes.map((c: string, i: number) => <li key={i}>{c}</li>)}</ul></div>)}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
