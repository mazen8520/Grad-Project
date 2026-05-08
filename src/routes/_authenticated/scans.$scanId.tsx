import { createFileRoute, Link } from "@tanstack/react-router";
import { useEffect, useEffectEvent, useRef, useState, type FormEvent, type ReactNode } from "react";
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle2,
  Clock,
  Loader2,
  RefreshCw,
  Send,
  Sparkles,
} from "lucide-react";
import { useAuth } from "@/hooks/use-auth";
import { analyzeScan, chatWithScan } from "@/lib/ai.functions";
import { getScan } from "@/lib/scans.functions";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { ScrollArea } from "@/components/ui/scroll-area";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { toast } from "sonner";

export const Route = createFileRoute("/_authenticated/scans/$scanId")({
  component: ScanDetail,
});

const SEVERITY_ORDER: Record<FindingSeverity, number> = {
  CRITICAL: 0,
  HIGH: 1,
  MEDIUM: 2,
  LOW: 3,
  INFO: 4,
};

const HEADER_REMEDIATIONS: Record<string, string> = {
  "content-security-policy":
    "Define a restrictive Content-Security-Policy so only trusted scripts, styles, frames, and images can load.",
  "strict-transport-security":
    "Redirect all traffic to HTTPS and add Strict-Transport-Security after HTTPS is fully enforced.",
  "x-frame-options": "Send X-Frame-Options: DENY or SAMEORIGIN to reduce clickjacking exposure.",
  "x-content-type-options":
    "Send X-Content-Type-Options: nosniff so browsers do not MIME-sniff responses.",
  "referrer-policy":
    "Set Referrer-Policy to a restrictive value such as strict-origin-when-cross-origin.",
  "permissions-policy":
    "Set Permissions-Policy to disable browser features your app does not need.",
};

type Scan = {
  id: string;
  url: string;
  status: string;
  depth: string | null;
  raw_report: RawReport | null;
  ai_analysis: { markdown?: string } | null;
  ai_remediation: { markdown?: string } | null;
  summary: ScanSummary | null;
  error: string | null;
  created_at: string;
  updated_at: string;
};

type ScanSummary = {
  headline?: string;
  total?: number;
  risk_score?: number;
  critical?: number;
  high?: number;
  medium?: number;
  low?: number;
};

type ChatMsg = { role: "user" | "assistant"; content: string };
type FindingSeverity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

type Finding = {
  id: string;
  source: string;
  severity: FindingSeverity;
  title: string;
  description?: string;
  location?: string;
  rule_id?: string;
  snippet?: string;
  remediation?: string;
  references: string[];
  evidence: string[];
  metadata?: Record<string, string>;
};

type RawReport = {
  findings?: unknown[];
  semgrep?: { results?: unknown[] };
  bandit?: { results?: unknown[] };
  http_probe?: {
    url?: string;
    error?: string;
    status_code?: number;
    headers?: Record<string, string>;
    missing_security_headers?: string[];
  };
  timings?: Record<string, unknown>;
};

function ScanDetail() {
  const { scanId } = Route.useParams();
  const { session, loading: authLoading } = useAuth();
  const [scan, setScan] = useState<Scan | null>(null);
  const [loading, setLoading] = useState(true);
  const [analyzing, setAnalyzing] = useState(false);
  const [loadError, setLoadError] = useState<string | null>(null);

  const load = useEffectEvent(async () => {
    if (!session?.access_token) {
      if (!authLoading) {
        setScan(null);
        setLoadError("Your session expired. Sign in again and retry.");
        setLoading(false);
      }
      return;
    }

    try {
      const data = await getScan({
        data: { scan_id: scanId },
        headers: { Authorization: `Bearer ${session.access_token}` },
      });
      setScan(data as Scan);
      setLoadError(null);
    } catch (err) {
      setScan(null);
      setLoadError(err instanceof Error ? err.message : "Unable to load this scan");
    } finally {
      setLoading(false);
    }
  });

  useEffect(() => {
    load();
  }, [authLoading, load, scanId, session?.access_token]);

  useEffect(() => {
    if (!scan) return;
    if (scan.status === "completed" || scan.status === "failed") return;
    const t = setInterval(load, 4000);
    return () => clearInterval(t);
  }, [load, scan]);

  const runAnalyze = async () => {
    if (!session?.access_token) {
      toast.error("Your session expired. Sign in again and retry.");
      return;
    }

    setAnalyzing(true);
    try {
      await analyzeScan({
        data: { scan_id: scanId },
        headers: { Authorization: `Bearer ${session.access_token}` },
      });
      toast.success("AI analysis updated");
      load();
    } catch (e) {
      toast.error(e instanceof Error ? e.message : "Analysis failed");
    } finally {
      setAnalyzing(false);
    }
  };

  if (loading || !scan) {
    if (loadError) {
      return (
        <div className="rounded-2xl border border-destructive/40 bg-destructive/10 p-8 text-center text-destructive shadow-card">
          <AlertCircle className="mx-auto h-8 w-8" />
          <h2 className="mt-4 text-lg font-semibold">Unable to load this scan</h2>
          <p className="mt-2 text-sm">{loadError}</p>
        </div>
      );
    }

    return (
      <div className="flex items-center justify-center py-24 text-muted-foreground">
        <Loader2 className="mr-2 h-5 w-5 animate-spin" /> Loading scan...
      </div>
    );
  }

  const findings = getFindings(scan.url, scan.raw_report);
  const summary = findings.length > 0 ? summarizeFindings(findings) : scan.summary;

  return (
    <div className="space-y-6">
      <Link
        to="/dashboard"
        className="inline-flex items-center gap-1 text-sm text-muted-foreground hover:text-foreground"
      >
        <ArrowLeft className="h-4 w-4" /> Back to scans
      </Link>

      <header className="rounded-2xl border border-border bg-card p-6 shadow-card">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="min-w-0 flex-1">
            <StatusBadge status={scan.status} />
            <h1 className="mt-3 break-all font-mono text-xl font-semibold">{scan.url}</h1>
            <p className="mt-1 text-sm text-muted-foreground">
              Started {new Date(scan.created_at).toLocaleString()} · depth: {scan.depth ?? "single"}
            </p>
            {scan.error && (
              <div className="mt-3 flex items-start gap-2 rounded-lg border border-destructive/40 bg-destructive/10 p-3 text-sm text-destructive">
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" /> {scan.error}
              </div>
            )}
          </div>
          {scan.status === "completed" && (
            <Button variant="outline" onClick={runAnalyze} disabled={analyzing}>
              {analyzing ? (
                <Loader2 className="mr-2 h-4 w-4 animate-spin" />
              ) : (
                <Sparkles className="mr-2 h-4 w-4" />
              )}
              Re-run AI analysis
            </Button>
          )}
        </div>

        {summary && (
          <div className="mt-6">
            <div className="grid grid-cols-2 gap-3 md:grid-cols-6">
              <Stat label="Risk" value={summary.risk_score ?? "—"} accent />
              <Stat label="Total" value={summary.total ?? 0} />
              <Stat label="Critical" value={summary.critical ?? 0} tone="destructive" />
              <Stat label="High" value={summary.high ?? 0} tone="warning" />
              <Stat label="Medium" value={summary.medium ?? 0} />
              <Stat label="Low" value={summary.low ?? 0} />
            </div>
            {summary.headline ? (
              <p className="mt-3 text-sm text-muted-foreground">{summary.headline}</p>
            ) : null}
          </div>
        )}
      </header>

      {scan.status === "completed" ? (
        <Tabs defaultValue={findings.length > 0 ? "findings" : "analysis"} className="w-full">
          <TabsList>
            <TabsTrigger value="findings">Findings</TabsTrigger>
            <TabsTrigger value="analysis">AI Analysis</TabsTrigger>
            <TabsTrigger value="remediation">Remediation</TabsTrigger>
            <TabsTrigger value="chat">Chat</TabsTrigger>
            <TabsTrigger value="raw">Raw report</TabsTrigger>
          </TabsList>
          <TabsContent value="findings">
            <FindingsPanel findings={findings} />
          </TabsContent>
          <TabsContent value="analysis">
            <MarkdownPanel
              content={scan.ai_analysis?.markdown}
              empty="No AI analysis yet. Click 'Re-run AI analysis'."
              onAnalyze={runAnalyze}
              analyzing={analyzing}
            />
          </TabsContent>
          <TabsContent value="remediation">
            <MarkdownPanel
              content={scan.ai_remediation?.markdown}
              empty="No remediation suggestions yet."
              onAnalyze={runAnalyze}
              analyzing={analyzing}
            />
          </TabsContent>
          <TabsContent value="chat">
            <ChatPanel scanId={scanId} accessToken={session?.access_token} />
          </TabsContent>
          <TabsContent value="raw">
            <pre className="max-h-[600px] overflow-auto rounded-xl border border-border bg-card p-4 font-mono text-xs">
              {JSON.stringify(scan.raw_report ?? {}, null, 2)}
            </pre>
          </TabsContent>
        </Tabs>
      ) : (
        <div className="rounded-2xl border border-border bg-card p-12 text-center shadow-card">
          <Loader2 className="mx-auto h-8 w-8 animate-spin text-primary" />
          <h3 className="mt-4 text-lg font-semibold">Scan in progress</h3>
          <p className="mt-1 text-sm text-muted-foreground">
            Live updates will appear automatically.
          </p>
        </div>
      )}
    </div>
  );
}

function StatusBadge({ status }: { status: string }) {
  const map: Record<string, { icon: ReactNode; cls: string; label: string }> = {
    pending: {
      icon: <Clock className="h-3 w-3" />,
      cls: "bg-muted text-muted-foreground",
      label: "Pending",
    },
    scanning: {
      icon: <Loader2 className="h-3 w-3 animate-spin" />,
      cls: "bg-primary/15 text-primary",
      label: "Scanning",
    },
    completed: {
      icon: <CheckCircle2 className="h-3 w-3" />,
      cls: "bg-success/15 text-success",
      label: "Completed",
    },
    failed: {
      icon: <AlertCircle className="h-3 w-3" />,
      cls: "bg-destructive/15 text-destructive",
      label: "Failed",
    },
  };
  const v = map[status] ?? map.pending;
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-medium ${v.cls}`}
    >
      {v.icon} {v.label}
    </span>
  );
}

function Stat({
  label,
  value,
  tone,
  accent,
}: {
  label: string;
  value: number | string;
  tone?: "destructive" | "warning";
  accent?: boolean;
}) {
  const cls = accent
    ? "border-primary/40 bg-primary/10 text-primary"
    : tone === "destructive"
      ? "border-destructive/40 bg-destructive/10 text-destructive"
      : tone === "warning"
        ? "border-warning/40 bg-warning/10 text-warning-foreground"
        : "border-border bg-muted/50";
  return (
    <div className={`rounded-xl border p-4 ${cls}`}>
      <div className="text-xs uppercase tracking-wide opacity-70">{label}</div>
      <div className="mt-1 text-2xl font-bold">{value}</div>
    </div>
  );
}

function FindingsPanel({ findings }: { findings: Finding[] }) {
  if (findings.length === 0) {
    return (
      <div className="rounded-2xl border border-dashed border-border bg-card/50 p-12 text-center">
        <CheckCircle2 className="mx-auto h-8 w-8 text-success" />
        <p className="mt-3 text-sm text-muted-foreground">
          No structured findings were produced for this scan.
        </p>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="rounded-2xl border border-border bg-card p-4 text-sm text-muted-foreground shadow-card">
        These findings come directly from the scanner output. The AI tabs are advisory and do not
        change the actual scan results.
      </div>
      {findings.map((finding) => (
        <article
          key={finding.id}
          className="rounded-2xl border border-border bg-card p-6 shadow-card"
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="min-w-0 flex-1">
              <div className="flex flex-wrap gap-2">
                <SeverityBadge severity={finding.severity} />
                <Badge variant="outline">{finding.source}</Badge>
                {finding.rule_id ? <Badge variant="outline">{finding.rule_id}</Badge> : null}
              </div>
              <h3 className="mt-3 text-lg font-semibold">{finding.title}</h3>
              {finding.location ? (
                <p className="mt-1 break-all font-mono text-xs text-muted-foreground">
                  {finding.location}
                </p>
              ) : null}
            </div>
          </div>

          {finding.description ? (
            <p className="mt-4 text-sm leading-6 text-foreground/90">{finding.description}</p>
          ) : null}

          {finding.evidence.length > 0 ? (
            <section className="mt-5">
              <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                Evidence
              </h4>
              <ul className="mt-2 space-y-1 text-sm text-foreground/90">
                {finding.evidence.map((item, index) => (
                  <li key={index}>• {item}</li>
                ))}
              </ul>
            </section>
          ) : null}

          {finding.snippet ? (
            <section className="mt-5">
              <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                Code Or Response Snippet
              </h4>
              <pre className="mt-2 overflow-auto rounded-xl border border-border bg-background p-4 font-mono text-xs">
                {finding.snippet}
              </pre>
            </section>
          ) : null}

          {finding.remediation ? (
            <section className="mt-5">
              <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                Remediation
              </h4>
              <p className="mt-2 text-sm leading-6 text-foreground/90">{finding.remediation}</p>
            </section>
          ) : null}

          {finding.metadata && Object.keys(finding.metadata).length > 0 ? (
            <section className="mt-5">
              <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                Hardening Hints
              </h4>
              <ul className="mt-2 space-y-1 text-sm text-foreground/90">
                {Object.entries(finding.metadata).map(([key, value]) => (
                  <li key={key}>
                    • {key}: {value}
                  </li>
                ))}
              </ul>
            </section>
          ) : null}

          {finding.references.length > 0 ? (
            <section className="mt-5">
              <h4 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                References
              </h4>
              <div className="mt-2 flex flex-wrap gap-2">
                {finding.references.map((reference) =>
                  /^https?:\/\//i.test(reference) ? (
                    <a
                      key={reference}
                      href={reference}
                      target="_blank"
                      rel="noreferrer"
                      className="rounded-full border border-border px-3 py-1 text-xs text-primary hover:bg-primary/10"
                    >
                      {reference}
                    </a>
                  ) : (
                    <Badge key={reference} variant="outline">
                      {reference}
                    </Badge>
                  ),
                )}
              </div>
            </section>
          ) : null}
        </article>
      ))}
    </div>
  );
}

function SeverityBadge({ severity }: { severity: FindingSeverity }) {
  const cls =
    severity === "CRITICAL"
      ? "border-destructive/40 bg-destructive/10 text-destructive"
      : severity === "HIGH"
        ? "border-warning/40 bg-warning/10 text-warning-foreground"
        : severity === "MEDIUM"
          ? "border-primary/40 bg-primary/10 text-primary"
          : "border-border bg-muted/60 text-muted-foreground";

  return (
    <span className={`inline-flex rounded-full border px-2.5 py-1 text-xs font-medium ${cls}`}>
      {severity}
    </span>
  );
}

function MarkdownPanel({
  content,
  empty,
  onAnalyze,
  analyzing,
}: {
  content?: string;
  empty: string;
  onAnalyze: () => void;
  analyzing: boolean;
}) {
  if (!content) {
    return (
      <div className="rounded-2xl border border-dashed border-border bg-card/50 p-12 text-center">
        <Sparkles className="mx-auto h-8 w-8 text-primary" />
        <p className="mt-3 text-sm text-muted-foreground">{empty}</p>
        <Button className="mt-4" onClick={onAnalyze} disabled={analyzing}>
          {analyzing ? (
            <Loader2 className="mr-2 h-4 w-4 animate-spin" />
          ) : (
            <RefreshCw className="mr-2 h-4 w-4" />
          )}
          Run analysis
        </Button>
      </div>
    );
  }
  return (
    <article className="prose prose-invert max-w-none rounded-2xl border border-border bg-card p-6 shadow-card prose-headings:font-semibold prose-headings:text-foreground prose-p:text-foreground/90 prose-code:text-primary prose-pre:bg-background prose-strong:text-foreground">
      <pre className="whitespace-pre-wrap font-sans text-sm leading-relaxed">{content}</pre>
    </article>
  );
}

function ChatPanel({ scanId, accessToken }: { scanId: string; accessToken?: string }) {
  const [messages, setMessages] = useState<ChatMsg[]>([]);
  const [input, setInput] = useState("");
  const [sending, setSending] = useState(false);
  const scrollRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    scrollRef.current?.scrollTo({ top: scrollRef.current.scrollHeight, behavior: "smooth" });
  }, [messages]);

  const onSend = async (e: FormEvent) => {
    e.preventDefault();
    const text = input.trim();
    if (!text || sending) return;
    if (!accessToken) {
      toast.error("Your session expired. Sign in again and retry.");
      return;
    }
    const next: ChatMsg[] = [...messages, { role: "user", content: text }];
    setMessages(next);
    setInput("");
    setSending(true);
    try {
      const { reply } = await chatWithScan({
        data: { scan_id: scanId, messages: next },
        headers: { Authorization: `Bearer ${accessToken}` },
      });
      setMessages([...next, { role: "assistant", content: reply }]);
    } catch (err) {
      toast.error(err instanceof Error ? err.message : "Chat failed");
      setMessages(messages);
      setInput(text);
    } finally {
      setSending(false);
    }
  };

  return (
    <div className="flex h-[600px] flex-col rounded-2xl border border-border bg-card shadow-card">
      <ScrollArea className="flex-1 p-6" ref={scrollRef as never}>
        {messages.length === 0 ? (
          <div className="flex h-full flex-col items-center justify-center text-center text-sm text-muted-foreground">
            <Sparkles className="h-8 w-8 text-primary" />
            <p className="mt-3">
              Ask anything about this scan — findings, fixes, severity, exploitability...
            </p>
          </div>
        ) : (
          <div className="space-y-4">
            {messages.map((m, i) => (
              <div
                key={i}
                className={`flex ${m.role === "user" ? "justify-end" : "justify-start"}`}
              >
                <div
                  className={`max-w-[85%] whitespace-pre-wrap rounded-2xl px-4 py-2.5 text-sm ${m.role === "user" ? "bg-primary text-primary-foreground" : "bg-muted"}`}
                >
                  {m.content}
                </div>
              </div>
            ))}
            {sending && (
              <div className="flex justify-start">
                <div className="rounded-2xl bg-muted px-4 py-2.5">
                  <Loader2 className="h-4 w-4 animate-spin text-muted-foreground" />
                </div>
              </div>
            )}
          </div>
        )}
      </ScrollArea>
      <form onSubmit={onSend} className="flex gap-2 border-t border-border p-4">
        <Input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask about a finding..."
          disabled={sending}
        />
        <Button type="submit" disabled={sending || !input.trim()}>
          <Send className="h-4 w-4" />
        </Button>
      </form>
    </div>
  );
}

function getFindings(scanUrl: string, rawReport: RawReport | null): Finding[] {
  if (!rawReport) return [];

  const structured = Array.isArray(rawReport.findings)
    ? rawReport.findings.map(toFinding).filter((finding): finding is Finding => finding !== null)
    : [];
  if (structured.length > 0) {
    return sortFindings(structured);
  }

  const findings: Finding[] = [];
  const probe = rawReport.http_probe;
  if (probe) {
    if (probe.error) {
      findings.push({
        id: "http-probe-error",
        source: "http_probe",
        severity: "MEDIUM",
        title: "HTTP probe failed",
        description: "The scanner could not complete a basic HTTP request to the target.",
        location: scanUrl,
        remediation:
          "Verify the target URL, DNS resolution, TLS settings, and any firewall rules blocking the request.",
        references: [],
        evidence: [probe.error],
      });
    } else {
      if (typeof probe.status_code === "number" && probe.status_code >= 500) {
        findings.push({
          id: `http-status-${probe.status_code}`,
          source: "http_probe",
          severity: "HIGH",
          title: `Server returned HTTP ${probe.status_code}`,
          description:
            "The target returned a server-side error to a basic request, which suggests unstable or failing application behavior.",
          location: scanUrl,
          remediation:
            "Review application and server logs for the failing request and make the route return a controlled response.",
          references: [],
          evidence: [`Observed status code: ${probe.status_code}`],
        });
      } else if (typeof probe.status_code === "number" && probe.status_code >= 400) {
        findings.push({
          id: `http-status-${probe.status_code}`,
          source: "http_probe",
          severity: "MEDIUM",
          title: `Server returned HTTP ${probe.status_code}`,
          description: "The target returned a client-visible error to a basic request.",
          location: scanUrl,
          remediation: "Verify the route is intended to be public and responds consistently.",
          references: [],
          evidence: [`Observed status code: ${probe.status_code}`],
        });
      }

      for (const header of probe.missing_security_headers ?? []) {
        findings.push({
          id: `missing-header-${header}`,
          source: "http_probe",
          severity: "LOW",
          title: `Missing ${formatHeaderName(header)} header`,
          description: `The response does not include the ${formatHeaderName(header)} security header.`,
          location: scanUrl,
          remediation:
            HEADER_REMEDIATIONS[header] ??
            `Add ${formatHeaderName(header)} to the HTTP response and verify it is returned consistently.`,
          references: [],
          evidence: [`Header not present in the response: ${formatHeaderName(header)}`],
        });
      }

      const headers = Object.entries(probe.headers ?? {}).reduce<Record<string, string>>(
        (acc, [key, value]) => {
          acc[key.toLowerCase()] = value;
          return acc;
        },
        {},
      );
      const disclosed = ["server", "x-powered-by", "x-aspnet-version"].filter(
        (name) => headers[name],
      );
      if (disclosed.length > 0) {
        findings.push({
          id: "technology-disclosure-headers",
          source: "http_probe",
          severity: "LOW",
          title: "Technology disclosure headers exposed",
          description:
            "The response exposes web server or framework details that make fingerprinting easier for attackers.",
          location: scanUrl,
          remediation:
            "Strip framework and version headers in production responses at the app, reverse proxy, or web server layer.",
          references: [],
          evidence: disclosed.map((name) => `${formatHeaderName(name)}: ${headers[name]}`),
          metadata: {
            Server: "Hide or generalize the Server header.",
            "X-Powered-By": "Disable X-Powered-By in production.",
            "X-AspNet-Version": "Remove X-AspNet-Version from responses.",
          },
        });
      }

      if (/^http:\/\//i.test(scanUrl)) {
        findings.push({
          id: "plain-http",
          source: "http_probe",
          severity: "MEDIUM",
          title: "Target uses plain HTTP",
          description:
            "The target is served over HTTP, so traffic can be intercepted or modified in transit.",
          location: scanUrl,
          remediation:
            "Serve the application over HTTPS, redirect HTTP to HTTPS, and add Strict-Transport-Security after validation.",
          references: [],
          evidence: ["Scanned URL scheme: http"],
        });
      }
    }
  }

  const semgrepResults = rawReport.semgrep?.results ?? [];
  semgrepResults.forEach((result, index) => {
    if (!isRecord(result)) return;
    const extra = isRecord(result.extra) ? result.extra : null;
    const metadata = extra && isRecord(extra.metadata) ? extra.metadata : null;
    const start = isRecord(result.start) ? result.start : null;
    const references = [
      ...toStringArray(metadata?.references),
      ...toStringArray(metadata?.cwe),
      ...toStringArray(metadata?.owasp),
    ];
    findings.push({
      id: `semgrep-${index + 1}`,
      source: "semgrep",
      severity: normalizeSeverity(asString(extra?.severity)),
      title: asString(extra?.message) ?? asString(result.check_id) ?? "Semgrep finding",
      description:
        asString(metadata?.description) ??
        asString(extra?.message) ??
        "Potential issue reported by Semgrep.",
      location: formatLocation(asString(result.path), toNumber(start?.line)),
      rule_id: asString(result.check_id) ?? undefined,
      snippet: trimSnippet(asString(extra?.lines)),
      remediation:
        asString(metadata?.fix) ??
        asString(metadata?.remediation) ??
        "Review the affected code path and apply the Semgrep recommendation before merging.",
      references,
      evidence: [
        ...(asString(result.check_id) ? [`Rule: ${asString(result.check_id)}`] : []),
        ...(formatLocation(asString(result.path), toNumber(start?.line))
          ? [`Location: ${formatLocation(asString(result.path), toNumber(start?.line))}`]
          : []),
      ],
    });
  });

  const banditResults = rawReport.bandit?.results ?? [];
  banditResults.forEach((result, index) => {
    if (!isRecord(result)) return;
    const location = formatLocation(asString(result.filename), toNumber(result.line_number));
    findings.push({
      id: `bandit-${index + 1}`,
      source: "bandit",
      severity: normalizeSeverity(asString(result.issue_severity), "LOW"),
      title: asString(result.test_name) ?? asString(result.test_id) ?? "Bandit finding",
      description:
        asString(result.issue_text) ?? "Potentially unsafe Python pattern reported by Bandit.",
      location,
      rule_id: asString(result.test_id) ?? undefined,
      snippet: trimSnippet(asString(result.code)),
      remediation:
        "Replace the unsafe pattern or API usage and verify the fix with a targeted test.",
      references: toStringArray(result.more_info),
      evidence: [
        ...(asString(result.issue_confidence)
          ? [`Confidence: ${asString(result.issue_confidence)}`]
          : []),
        ...(location ? [`Location: ${location}`] : []),
      ],
    });
  });

  return sortFindings(findings);
}

function summarizeFindings(findings: Finding[]): ScanSummary {
  const counts: Record<FindingSeverity, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
    INFO: 0,
  };

  findings.forEach((finding) => {
    counts[finding.severity] += 1;
  });

  const total = counts.CRITICAL + counts.HIGH + counts.MEDIUM + counts.LOW + counts.INFO;
  const riskScore = Math.min(
    100,
    counts.CRITICAL * 25 + counts.HIGH * 10 + counts.MEDIUM * 4 + counts.LOW,
  );

  return {
    total,
    critical: counts.CRITICAL,
    high: counts.HIGH,
    medium: counts.MEDIUM,
    low: counts.LOW,
    risk_score: riskScore,
    headline:
      total === 0
        ? "No findings detected"
        : `${total} findings (${counts.CRITICAL} critical, ${counts.HIGH} high)`,
  };
}

function toFinding(value: unknown): Finding | null {
  if (!isRecord(value)) return null;
  const title = asString(value.title);
  if (!title) return null;

  const metadata =
    isRecord(value.metadata) && Object.keys(value.metadata).length > 0
      ? Object.fromEntries(
          Object.entries(value.metadata)
            .map(([key, item]) => [key, asString(item)])
            .filter((entry): entry is [string, string] => Boolean(entry[1])),
        )
      : undefined;

  return {
    id: asString(value.id) ?? cryptoSafeId(title),
    source: asString(value.source) ?? "scanner",
    severity: normalizeSeverity(asString(value.severity)),
    title,
    description: asString(value.description) ?? undefined,
    location: asString(value.location) ?? undefined,
    rule_id: asString(value.rule_id) ?? undefined,
    snippet: trimSnippet(asString(value.snippet)),
    remediation: asString(value.remediation) ?? undefined,
    references: toStringArray(value.references),
    evidence: toStringArray(value.evidence),
    metadata,
  };
}

function sortFindings(findings: Finding[]): Finding[] {
  return [...findings].sort((left, right) => {
    const sevDiff = SEVERITY_ORDER[left.severity] - SEVERITY_ORDER[right.severity];
    if (sevDiff !== 0) return sevDiff;
    return left.title.localeCompare(right.title);
  });
}

function normalizeSeverity(
  value?: string | null,
  fallback: FindingSeverity = "INFO",
): FindingSeverity {
  const severity = value?.toUpperCase();
  if (severity === "ERROR") return "HIGH";
  if (severity === "WARNING") return "MEDIUM";
  if (
    severity === "CRITICAL" ||
    severity === "HIGH" ||
    severity === "MEDIUM" ||
    severity === "LOW" ||
    severity === "INFO"
  ) {
    return severity;
  }
  return fallback;
}

function formatHeaderName(name: string): string {
  return name
    .split("-")
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join("-");
}

function formatLocation(path?: string | null, line?: number | null): string | undefined {
  if (!path) return undefined;
  return line ? `${path}:${line}` : path;
}

function trimSnippet(value?: string | null): string | undefined {
  const text = value?.trim();
  return text ? text.slice(0, 4000) : undefined;
}

function toStringArray(value: unknown): string[] {
  if (Array.isArray(value)) {
    return value.map((item) => asString(item)).filter((item): item is string => Boolean(item));
  }
  const single = asString(value);
  return single ? [single] : [];
}

function asString(value: unknown): string | null {
  return typeof value === "string" && value.trim() ? value.trim() : null;
}

function toNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function cryptoSafeId(value: string): string {
  return value.toLowerCase().replace(/[^a-z0-9]+/g, "-");
}
