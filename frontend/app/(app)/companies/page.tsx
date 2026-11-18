"use client";
import * as React from "react";
import { Building2, ExternalLink } from "lucide-react";
import { qs } from "@/lib/api";
import { useApi, useDebounced } from "@/lib/hooks";
import { fmtDate, label } from "@/lib/utils";
import { Input } from "@/components/ui/input";
import { Select } from "@/components/ui/select";
import { Badge } from "@/components/ui/badge";
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from "@/components/ui/dialog";
import { DataTable } from "@/components/data-table";
import { ConfidenceBadge, KV, PageHeader } from "@/components/common";

function Conf({ c }: { c?: number }) {
  return c === undefined ? null : <span className="ml-2 align-middle"><ConfidenceBadge c={c} /></span>;
}

export default function Companies() {
  const [q, setQ] = React.useState("");
  const [industry, setIndustry] = React.useState("");
  const [country, setCountry] = React.useState("");
  const [page, setPage] = React.useState(1);
  const [sel, setSel] = React.useState<any>(null);
  const dq = useDebounced(q);
  const { data: opts } = useApi<any>("/filters/options");
  const { data, loading, error } = useApi<any>(`/companies${qs({ q: dq, industry, country, page, page_size: 25 })}`);
  const fc = sel?.field_confidence || {};
  return (
    <div className="mx-auto max-w-7xl">
      <PageHeader title="Company Intelligence" icon={Building2}
        description="Organization profiles built from each company's own public website and security.txt. Only role mailboxes (info@, security@…) on the organization's domain are kept; personal contact details are not collected." />
      <DataTable rows={data?.items} loading={loading} error={error} total={data?.total} page={page} pageSize={25} onPage={setPage} onRowClick={setSel}
        emptyTitle="No company profiles yet" emptyHint="Profiles are built during assessments."
        toolbar={<>
          <Input value={q} onChange={(e) => { setQ(e.target.value); setPage(1); }} placeholder="Search company, website, email…" className="max-w-xs" />
          <Select value={industry} onChange={(v) => { setIndustry(v); setPage(1); }} placeholder="Industry" options={[{ value: "", label: "All industries" }, ...(opts?.industries || []).map((x: string) => ({ value: x, label: x }))]} />
          <Select value={country} onChange={(v) => { setCountry(v); setPage(1); }} placeholder="Country" options={[{ value: "", label: "All countries" }, ...(opts?.countries || []).map((x: string) => ({ value: x, label: x }))]} />
        </>}
        columns={[
          { key: "name", header: "Company", cell: (r: any) => <div><div className="font-medium">{r.company_name || "—"}</div><div className="text-xs text-muted-foreground">{r.website}</div></div> },
          { key: "ind", header: "Industry", cell: (r: any) => <span className="text-xs">{r.industry || "—"}</span> },
          { key: "country", header: "Country", cell: (r: any) => <span className="text-xs">{r.country || "—"}</span> },
          { key: "email", header: "Business email", cell: (r: any) => <span className="text-xs">{r.business_email || "—"}</span> },
          { key: "sec", header: "Security contact", cell: (r: any) => { const c = r.security_contacts.find((x: any) => x.preferred) || r.security_contacts[0]; return c ? <span className="text-xs">{c.value} <Badge variant="outline">{label(c.type)}</Badge></span> : <span className="text-xs text-muted-foreground">none found</span>; } },
          { key: "vdp", header: "Disclosure policy", cell: (r: any) => r.vdp_url ? <Badge variant="success">Published</Badge> : <Badge variant="outline">None</Badge> },
        ]} />
      <Dialog open={!!sel} onOpenChange={(o) => !o && setSel(null)}>
        <DialogContent wide>
          {sel && (<>
            <DialogHeader><DialogTitle>{sel.company_name || sel.website}</DialogTitle>
              <DialogDescription>Each field shows how confident the extraction is. Verify before relying on it.</DialogDescription></DialogHeader>
            <div>
              <KV k="Company name" v={<>{sel.company_name}<Conf c={fc.company_name} /></>} />
              <KV k="Website" v={sel.website} />
              <KV k="Industry" v={<>{sel.industry || "—"}<Conf c={fc.industry} /></>} />
              <KV k="Description" v={<>{sel.description || "—"}<Conf c={fc.description} /></>} />
              <KV k="Business email" v={<>{sel.business_email || "—"}<Conf c={fc.business_email} /></>} />
              <KV k="Contact page" v={sel.contact_page ? <a className="text-primary" href={sel.contact_page} target="_blank" rel="noreferrer noopener">{sel.contact_page}</a> : "—"} />
              <KV k="Disclosure policy" v={sel.vdp_url ? <><a className="text-primary" href={sel.vdp_url} target="_blank" rel="noreferrer noopener">{sel.vdp_url}</a><Conf c={fc.vdp_url} /></> : "—"} />
              <KV k="LinkedIn" v={sel.linkedin_url ? <><a className="inline-flex items-center gap-1 text-primary" href={sel.linkedin_url} target="_blank" rel="noreferrer noopener">{sel.linkedin_url}<ExternalLink className="size-3" /></a><Conf c={fc.linkedin_url} /></> : "—"} />
              <KV k="Country" v={<>{sel.country || "—"}<Conf c={fc.country} /></>} />
              <KV k="Address" v={<>{sel.address || "—"}<Conf c={fc.address} /></>} />
              <KV k="security.txt" v={sel.security_txt?.contact ? `${sel.security_txt.contact.join(", ")}${sel.security_txt.expires ? ` · expires ${fmtDate(sel.security_txt.expires)}` : ""}` : "Not published"} />
              <KV k="Security contacts" v={sel.security_contacts.length ? <ul className="flex flex-col gap-1">{sel.security_contacts.map((c: any, i: number) => <li key={i} className="text-xs">{c.value} <Badge variant="outline">{label(c.type)}</Badge> <ConfidenceBadge c={c.confidence} />{c.preferred && <Badge className="ml-1">preferred</Badge>}</li>)}</ul> : "None found"} />
              <KV k="Sources" v={<div className="text-xs text-muted-foreground">{Object.entries(sel.sources || {}).map(([k, v]) => `${label(k)}: ${v}`).join(" · ")}</div>} />
            </div>
          </>)}
        </DialogContent>
      </Dialog>
    </div>
  );
}
