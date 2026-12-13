/**
 * Stellar RPC endpoints with failover. The first URL is primary; the rest are
 * fallbacks (another provider, or a managed one). Every endpoint must serve
 * the configured network: with fallbacks configured, each endpoint's
 * `getNetwork` passphrase is checked before it is used, so failover never
 * lands on a misconfigured endpoint (e.g. mainnet).
 *
 * - `call()` fails over per request on network errors, HTTP 5xx and 429, and
 *   remembers the last endpoint that answered.
 * - `pickHealthy()` returns the first endpoint whose `getHealth` is
 *   "healthy", for the upstream client, which takes a single URL.
 */
import { PrivateError } from "./errors.js";

type Fetch = typeof fetch;

export interface RpcPool {
  readonly urls: readonly string[];
  call<T>(method: string, params?: unknown): Promise<T>;
  pickHealthy(): Promise<string>;
}

export function rpcUrlList(primary: string, extra: readonly string[] = []): string[] {
  const out: string[] = [];
  for (const u of [primary, ...extra]) {
    const v = u?.trim();
    if (v && !out.includes(v)) out.push(v);
  }
  if (!out.length) throw new PrivateError("INVALID_INPUT", "At least one Stellar RPC URL is required.");
  return out;
}

class Retryable extends Error {}

export function createRpcPool(urls: readonly string[], networkPassphrase: string, fetchImpl: Fetch = (...a) => fetch(...a)): RpcPool {
  const verified = new Map<string, Promise<boolean>>();
  let preferred = 0;

  async function post<T>(url: string, method: string, params?: unknown): Promise<T> {
    let res: Response;
    try {
      res = await fetchImpl(url, { method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, ...(params === undefined ? {} : { params }) }) });
    } catch (cause) { throw new Retryable(`unreachable: ${String((cause as Error)?.message ?? cause)}`); }
    if (res.status >= 500 || res.status === 429) throw new Retryable(`HTTP ${res.status}`);
    const body = await res.json().catch(() => ({})) as { result?: T; error?: { message: string } };
    if (!res.ok || body.error || body.result === undefined) {
      throw new PrivateError("NETWORK", `Stellar RPC ${method} failed: ${body.error?.message ?? res.status}`);
    }
    return body.result;
  }

  /** The endpoint serves our network (checked once per endpoint; a failed check is retried later). */
  function onOurNetwork(url: string): Promise<boolean> {
    // One endpoint means no failover: it is the configured RPC, as before.
    if (urls.length === 1) return Promise.resolve(true);
    let p = verified.get(url);
    if (!p) {
      p = post<{ passphrase: string }>(url, "getNetwork").then((n) => n.passphrase === networkPassphrase);
      verified.set(url, p);
      p.catch(() => verified.delete(url));
    }
    return p;
  }

  const order = () => urls.map((_, i) => (preferred + i) % urls.length);

  return {
    urls,
    async call<T>(method: string, params?: unknown): Promise<T> {
      const failures: string[] = [];
      for (const i of order()) {
        const url = urls[i]!;
        try {
          if (!(await onOurNetwork(url))) { failures.push(`${url}: wrong network`); continue; }
          const result = await post<T>(url, method, params);
          preferred = i;
          return result;
        } catch (e) {
          if (e instanceof Retryable) { failures.push(`${url}: ${e.message}`); continue; }
          throw e;
        }
      }
      throw new PrivateError("NETWORK", `Stellar RPC is unreachable (${failures.join("; ")}).`);
    },
    async pickHealthy(): Promise<string> {
      for (const i of order()) {
        const url = urls[i]!;
        try {
          if (!(await onOurNetwork(url))) continue;
          const h = await post<{ status: string }>(url, "getHealth");
          if (h.status === "healthy") { preferred = i; return url; }
        } catch { /* next endpoint */ }
      }
      return urls[preferred]!; // none answered: let the operation report the failure
    },
  };
}
