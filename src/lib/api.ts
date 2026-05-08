const DEV_LOCAL_API_URL = "http://localhost:8000";
const LOCAL_HOSTNAMES = new Set(["localhost", "127.0.0.1"]);

function resolveApiUrl() {
  if (
    import.meta.env.DEV &&
    typeof window !== "undefined" &&
    LOCAL_HOSTNAMES.has(window.location.hostname)
  ) {
    return DEV_LOCAL_API_URL;
  }

  return (import.meta.env.VITE_API_URL as string | undefined) || DEV_LOCAL_API_URL;
}

export const API_URL = resolveApiUrl();

export async function startScan(payload: {
  scan_id: string;
  user_id: string;
  url: string;
  depth?: string;
  access_token: string;
}) {
  const res = await fetch(`${API_URL}/scan`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  if (!res.ok) {
    const t = await res.text().catch(() => "");
    throw new Error(`Scanner error ${res.status}: ${t || res.statusText}`);
  }
  return res.json();
}
