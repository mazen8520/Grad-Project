import { createServerFn } from "@tanstack/react-start";
import { requireSupabaseAuth } from "@/integrations/supabase/auth-middleware";
import { z } from "zod";

const GATEWAY_URL = "https://api.groq.com/openai/v1/chat/completions";
const MODEL = process.env.GROQ_MODEL || "llama-3.3-70b-versatile";
const ANALYSIS_MARKER = "## Remediation Plan";
const MAX_REPORT_CHARS = 18_000;
const MAX_CHAT_CONTEXT_CHARS = 12_000;
const MAX_CHAT_MESSAGE_CHARS = 1_200;
const MAX_CHAT_MESSAGES = 8;

type ChatMessage = { role: string; content: string };
type JsonRecord = Record<string, unknown>;

async function callModel(messages: ChatMessage[], maxTokens = 1_200) {
  const key = process.env.GROQ_API_KEY;
  if (!key) throw new Error("GROQ_API_KEY not configured");

  const res = await fetch(GATEWAY_URL, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${key}`,
      "Content-Type": "application/json",
    },
    body: JSON.stringify({
      model: MODEL,
      messages,
      max_tokens: maxTokens,
      temperature: 0.2,
    }),
  });

  if (res.status === 413 || res.status === 429) {
    throw new Error("Groq rate limit hit. The scan context was too large; try again shortly.");
  }
  if (res.status === 401 || res.status === 403) {
    throw new Error("Groq API rejected the request. Check GROQ_API_KEY.");
  }
  if (!res.ok) {
    const t = await res.text().catch(() => "");
    throw new Error(`Groq API error ${res.status}: ${t}`);
  }
  const data = await res.json();
  return (data.choices?.[0]?.message?.content ?? "") as string;
}

function isRecord(value: unknown): value is JsonRecord {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function truncateText(value: unknown, maxChars: number) {
  if (typeof value !== "string") return value;
  return value.length > maxChars ? `${value.slice(0, maxChars)}\n[truncated]` : value;
}

function summarizeFinding(value: unknown) {
  if (!isRecord(value)) return value;

  return {
    id: value.id,
    source: value.source,
    severity: value.severity,
    title: value.title,
    description: truncateText(value.description, 900),
    location: value.location,
    rule_id: value.rule_id,
    snippet: truncateText(value.snippet, 900),
    remediation: truncateText(value.remediation, 700),
    references: Array.isArray(value.references) ? value.references.slice(0, 6) : value.references,
    evidence: Array.isArray(value.evidence)
      ? value.evidence.map((item) => truncateText(item, 350)).slice(0, 8)
      : value.evidence,
  };
}

function compactReport(rawReport: unknown) {
  if (!isRecord(rawReport)) return {};

  const findings = Array.isArray(rawReport.findings)
    ? rawReport.findings.map(summarizeFinding).slice(0, 30)
    : [];
  const semgrepResults =
    isRecord(rawReport.semgrep) && Array.isArray(rawReport.semgrep.results)
      ? rawReport.semgrep.results.slice(0, 12).map((result) => {
          if (!isRecord(result)) return result;
          const extra = isRecord(result.extra) ? result.extra : {};
          const metadata = isRecord(extra.metadata) ? extra.metadata : {};
          const start = isRecord(result.start) ? result.start : {};
          return {
            check_id: result.check_id,
            path: result.path,
            line: start.line,
            severity: extra.severity,
            message: extra.message,
            lines: truncateText(extra.lines, 900),
            cwe: metadata.cwe,
            owasp: metadata.owasp,
            references: Array.isArray(metadata.references)
              ? metadata.references.slice(0, 4)
              : metadata.references,
          };
        })
      : [];
  const banditResults =
    isRecord(rawReport.bandit) && Array.isArray(rawReport.bandit.results)
      ? rawReport.bandit.results.slice(0, 12).map((result) => {
          if (!isRecord(result)) return result;
          return {
            test_id: result.test_id,
            test_name: result.test_name,
            issue_severity: result.issue_severity,
            issue_confidence: result.issue_confidence,
            issue_text: truncateText(result.issue_text, 700),
            filename: result.filename,
            line_number: result.line_number,
            code: truncateText(result.code, 700),
            more_info: result.more_info,
          };
        })
      : [];

  return {
    summary: rawReport.summary,
    findings,
    http_probe: rawReport.http_probe,
    web_scan: isRecord(rawReport.web_scan)
      ? {
          targets: Array.isArray(rawReport.web_scan.targets)
            ? rawReport.web_scan.targets.slice(0, 12)
            : [],
          findings: Array.isArray(rawReport.web_scan.findings)
            ? rawReport.web_scan.findings.map(summarizeFinding).slice(0, 20)
            : [],
        }
      : undefined,
    semgrep: { results: semgrepResults },
    bandit: { results: banditResults },
    timings: rawReport.timings,
  };
}

function stringifyForPrompt(value: unknown, maxChars: number) {
  const text = JSON.stringify(value, null, 2);
  return text.length > maxChars ? `${text.slice(0, maxChars)}\n[truncated]` : text;
}

function splitAnalysisResponse(markdown: string) {
  const index = markdown.indexOf(ANALYSIS_MARKER);
  if (index === -1) {
    return {
      analysisText: markdown,
      remediationText:
        "No separate remediation section was returned. Re-run analysis to regenerate it.",
    };
  }

  return {
    analysisText: markdown.slice(0, index).trim(),
    remediationText: markdown.slice(index).trim(),
  };
}

function recentChatMessages(
  messages: Array<{ role: "user" | "assistant"; content: string }>,
): ChatMessage[] {
  return messages.slice(-MAX_CHAT_MESSAGES).map((message) => ({
    role: message.role,
    content:
      message.content.length > MAX_CHAT_MESSAGE_CHARS
        ? `${message.content.slice(0, MAX_CHAT_MESSAGE_CHARS)}\n[truncated]`
        : message.content,
  }));
}

/** Analyze a scan's raw report and persist ai_analysis + ai_remediation. */
export const analyzeScan = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((input) => z.object({ scan_id: z.string().uuid() }).parse(input))
  .handler(async ({ data, context }) => {
    const { supabase } = context;
    const { data: scan, error } = await supabase
      .from("scans")
      .select("id, url, raw_report")
      .eq("id", data.scan_id)
      .single();
    if (error || !scan) throw new Error("Scan not found");

    const reportStr = stringifyForPrompt(compactReport(scan.raw_report), MAX_REPORT_CHARS);

    const combinedText = await callModel(
      [
        {
          role: "system",
          content:
            "You are a senior security engineer. Analyze the provided compact scan JSON report, which may include Semgrep, Bandit, web, and HTTP findings. Output concise Markdown. Start with ## Executive Summary, then ## Key Findings, ## Severity Breakdown, ## Risk Notes, and finally ## Remediation Plan. Be specific about finding ids, paths, line numbers, HTTP evidence, and CWE/OWASP categories when present.",
        },
        { role: "user", content: `URL: ${scan.url}\n\nCompact report JSON:\n${reportStr}` },
      ],
      1_600,
    );

    const { analysisText, remediationText } = splitAnalysisResponse(combinedText);

    const { error: upErr } = await supabase
      .from("scans")
      .update({
        ai_analysis: { markdown: analysisText },
        ai_remediation: { markdown: remediationText },
        updated_at: new Date().toISOString(),
      })
      .eq("id", data.scan_id);
    if (upErr) throw new Error(upErr.message);

    return { ok: true };
  });

/** Per-scan chat assistant. */
export const chatWithScan = createServerFn({ method: "POST" })
  .middleware([requireSupabaseAuth])
  .inputValidator((input) =>
    z
      .object({
        scan_id: z.string().uuid(),
        messages: z
          .array(
            z.object({ role: z.enum(["user", "assistant"]), content: z.string().min(1).max(4000) }),
          )
          .min(1)
          .max(40),
      })
      .parse(input),
  )
  .handler(async ({ data, context }) => {
    const { supabase } = context;
    const { data: scan, error } = await supabase
      .from("scans")
      .select("url, raw_report, ai_analysis, summary")
      .eq("id", data.scan_id)
      .single();
    if (error || !scan) throw new Error("Scan not found");

    const ctx = stringifyForPrompt(
      {
        url: scan.url,
        summary: scan.summary,
        analysis: scan.ai_analysis,
        report: compactReport(scan.raw_report),
      },
      MAX_CHAT_CONTEXT_CHARS,
    );

    const reply = await callModel(
      [
        {
          role: "system",
          content:
            "You are VulnScan's security assistant. Answer questions about THIS scan only, using the provided context. Be concise, technical, and cite findings by id/path when relevant. Use Markdown.",
        },
        { role: "user", content: `Scan context:\n${ctx}` },
        ...recentChatMessages(data.messages),
      ],
      900,
    );

    return { reply };
  });
