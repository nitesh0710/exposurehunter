"use client";
import Link from "next/link";
import {
  Area, AreaChart, Bar, BarChart, CartesianGrid, Cell, Legend, Line, LineChart, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis,
} from "recharts";
import {
  Activity, AlertOctagon, AlertTriangle, CheckCircle2, ClipboardCheck, FileText, Globe, Handshake, LayoutDashboard, Mail, ScanSearch, ShieldAlert,
} from "lucide-react";
import { useApi } from "@/lib/hooks";
import { label, timeAgo } from "@/lib/utils";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { ErrorBox, Loading, PageHeader, SEV_COLOR, StatCard } from "@/components/common";

const tip = { contentStyle: { background: "#0e182c", border: "1px solid #1c2a44", borderRadius: 8, fontSize: 12 }, labelStyle: { color: "#cbd5e1" } };
const axis = { stroke: "#5b6b86", fontSize: 11, tickLine: false, axisLine: false };
const STATUS_COLORS = ["#facc15", "#22d3ee", "#f43f5e", "#64748b", "#34d399", "#a78bfa"];

export default function Dashboard() {
  const { data, error } = useApi<any>("/dashboard?days=30");
  if (error) return <ErrorBox error={error} />;
  if (!data) return <Loading />;
  const c = data.cards;
  const timeline = data.timeline.map((t: any) => ({ ...t, day: t.date.slice(5) }));
  return (
    <div className="mx-auto max-w-7xl">
      <PageHeader title="Dashboard" icon={LayoutDashboard} description="Security exposure across authorized domains. Automated observations require human verification." />
      <div className="grid grid-cols-2 gap-3 md:grid-cols-3 xl:grid-cols-5">
        <StatCard title="Authorized domains" value={c.authorized_domains} icon={Globe} />
        <StatCard title="Websites analyzed" value={c.websites_analyzed} icon={ScanSearch} tone="info" />
        <StatCard title="Potential exposures" value={c.potential_exposures} icon={AlertTriangle} tone="warning" hint="Need manual verification" />
        <StatCard title="Confirmed misconfigs" value={c.confirmed_misconfigurations} icon={CheckCircle2} tone="info" />
        <StatCard title="High severity" value={c.high_severity} icon={AlertOctagon} tone="danger" hint="High + critical, open" />
        <StatCard title="Medium severity" value={c.medium_severity} icon={ShieldAlert} tone="warning" />
        <StatCard title="Pending reviews" value={c.pending_reviews} icon={ClipboardCheck} tone="warning" />
        <StatCard title="Reports generated" value={c.reports_generated} icon={FileText} />
        <StatCard title="Companies contacted" value={c.companies_contacted} icon={Mail} tone="info" />
        <StatCard title="Authorized engagements" value={c.authorized_engagements} icon={Handshake} tone="success" />
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-3">
        <Card>
          <CardHeader><CardTitle>Findings by severity</CardTitle><CardDescription>Open findings</CardDescription></CardHeader>
          <CardContent className="h-56">
            <ResponsiveContainer>
              <BarChart data={data.by_severity}>
                <CartesianGrid stroke="#16223a" vertical={false} />
                <XAxis dataKey="severity" {...axis} tickFormatter={(s) => (s === "informational" ? "info" : s)} />
                <YAxis {...axis} allowDecimals={false} width={28} />
                <Tooltip {...tip} cursor={{ fill: "rgba(148,163,184,0.06)" }} />
                <Bar dataKey="count" radius={[4, 4, 0, 0]}>
                  {data.by_severity.map((s: any) => <Cell key={s.severity} fill={SEV_COLOR[s.severity]} />)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
        <Card>
          <CardHeader><CardTitle>Findings by category</CardTitle><CardDescription>Open findings</CardDescription></CardHeader>
          <CardContent className="h-56">
            <ResponsiveContainer>
              <BarChart data={data.by_category} layout="vertical" margin={{ left: 10 }}>
                <CartesianGrid stroke="#16223a" horizontal={false} />
                <XAxis type="number" {...axis} allowDecimals={false} />
                <YAxis type="category" dataKey="category" {...axis} width={80} />
                <Tooltip {...tip} cursor={{ fill: "rgba(148,163,184,0.06)" }} />
                <Bar dataKey="count" fill="#22d3ee" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
        <Card>
          <CardHeader><CardTitle>Remediation status</CardTitle><CardDescription>Non-informational findings</CardDescription></CardHeader>
          <CardContent className="h-56">
            <ResponsiveContainer>
              <PieChart>
                <Pie data={data.remediation.filter((r: any) => r.count)} dataKey="count" nameKey="status" innerRadius={45} outerRadius={72} paddingAngle={data.remediation.filter((r: any) => r.count).length > 1 ? 2 : 0}>
                  {data.remediation.filter((r: any) => r.count).map((r: any, i: number) => <Cell key={r.status} fill={STATUS_COLORS[i % STATUS_COLORS.length]} />)}
                </Pie>
                <Tooltip {...tip} formatter={(v: any, n: any) => [v, label(n)]} />
                <Legend formatter={(v) => <span className="text-xs text-slate-300">{label(v)}</span>} iconSize={8} />
              </PieChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader><CardTitle>Websites analyzed over time</CardTitle><CardDescription>Completed assessments per day, last 30 days</CardDescription></CardHeader>
          <CardContent className="h-56">
            <ResponsiveContainer>
              <LineChart data={timeline}>
                <CartesianGrid stroke="#16223a" vertical={false} />
                <XAxis dataKey="day" {...axis} interval={4} />
                <YAxis {...axis} allowDecimals={false} width={28} />
                <Tooltip {...tip} />
                <Line type="monotone" dataKey="assessments" stroke="#22d3ee" strokeWidth={2} dot={false} />
              </LineChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
        <Card>
          <CardHeader><CardTitle>Exposure trends</CardTitle><CardDescription>New non-informational findings vs. resolved</CardDescription></CardHeader>
          <CardContent className="h-56">
            <ResponsiveContainer>
              <AreaChart data={timeline}>
                <CartesianGrid stroke="#16223a" vertical={false} />
                <XAxis dataKey="day" {...axis} interval={4} />
                <YAxis {...axis} allowDecimals={false} width={28} />
                <Tooltip {...tip} />
                <Area type="monotone" dataKey="new_exposures" name="New" stroke="#fb923c" fill="#fb923c33" />
                <Area type="monotone" dataKey="resolved" name="Resolved" stroke="#34d399" fill="#34d39933" />
                <Legend formatter={(v) => <span className="text-xs text-slate-300">{v}</span>} iconSize={8} />
              </AreaChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
      </div>

      <div className="mt-4 grid gap-4 lg:grid-cols-5">
        <Card className="lg:col-span-3">
          <CardHeader><CardTitle>Outreach pipeline</CardTitle><CardDescription>Prospects by stage</CardDescription></CardHeader>
          <CardContent className="h-64">
            <ResponsiveContainer>
              <BarChart data={data.pipeline} layout="vertical" margin={{ left: 30 }}>
                <CartesianGrid stroke="#16223a" horizontal={false} />
                <XAxis type="number" {...axis} allowDecimals={false} />
                <YAxis type="category" dataKey="stage" {...axis} width={140} tickFormatter={label} />
                <Tooltip {...tip} labelFormatter={(l: any) => label(String(l))} cursor={{ fill: "rgba(148,163,184,0.06)" }} />
                <Bar dataKey="count" fill="#818cf8" radius={[0, 4, 4, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </CardContent>
        </Card>
        <Card className="lg:col-span-2">
          <CardHeader><CardTitle className="flex items-center gap-2"><Activity className="size-4 text-primary" /> Recent activity</CardTitle></CardHeader>
          <CardContent>
            {data.recent_activity.length === 0 ? <div className="text-sm text-muted-foreground">No activity yet. <Link href="/domains" className="text-primary">Add an authorized domain</Link> to start.</div> : (
              <ul className="flex flex-col gap-2.5">
                {data.recent_activity.map((a: any) => (
                  <li key={a.id} className="flex items-start justify-between gap-3 text-sm">
                    <div className="min-w-0">
                      <div className="truncate">{label(a.action.replace(".", " · "))}</div>
                      <div className="truncate text-xs text-muted-foreground">{a.user_email || "system"}{a.details?.domain ? ` · ${a.details.domain}` : ""}</div>
                    </div>
                    <span className="shrink-0 text-xs text-muted-foreground">{timeAgo(a.created_at)}</span>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      </div>
    </div>
  );
}
