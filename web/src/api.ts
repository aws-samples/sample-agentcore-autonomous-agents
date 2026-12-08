// SPDX-License-Identifier: MIT-0
/**
 * Typed client for the job API (docs/CONTRACT.md §6), reached through the local signing proxy.
 *
 * Every URL here is a **same-origin relative path**. The dashboard is served by
 * `forge dashboard` on `http://127.0.0.1:<port>` (§8.1), which also proxies `/api/*` to the
 * stage's API Gateway and SigV4-signs each call with the operator's own AWS credentials. So:
 *
 *   * There is no absolute API URL in this bundle, and no `Authorization` header — the browser
 *     never sees an AWS credential, a JWT, or the API's hostname. One built artifact works
 *     against every stage because the proxy decides which stage it is talking to.
 *   * `mode: 'same-origin'` is set explicitly, so a mistake that turned one of these paths into
 *     an absolute URL fails the fetch instead of quietly reaching the internet. There is no CORS
 *     preflight to worry about either; the API has CORS disabled on purpose (§6).
 *   * The only credential is the per-launch local token, taken from `localToken.ts` at send time.
 *     Read the banner in that file before touching anything token-related.
 *
 * Bootstrap wiring comes from `GET /local-config` (§8.1) — the proxy's own answer, derived from
 * SSM — rather than a `config.json` baked into a hosted bundle. Nothing in it is secret.
 */
import { localTokenHeaders } from './localToken';
import {
  type CancelResponse,
  type EventPage,
  type HarnessInfo,
  type Job,
  type JobPage,
  type ListJobsQuery,
} from './types';

/** Where the proxy mounts the forwarded §6 routes. */
const API_PREFIX = '/api';

/** The proxy's own bootstrap route (§8.1). */
const LOCAL_CONFIG_PATH = '/local-config';

/**
 * What the operator must do when the proxy rejects the token. There is deliberately no
 * re-authentication path in the browser: the token is per-launch and lives only in memory, so
 * the only recovery is a new launch.
 */
const RESTART_HINT = 'The local session expired — restart `forge dashboard`.';

/** `GET /local-config` (§8.1). Public wiring only; the proxy never puts a secret in here. */
export interface LocalConfig {
  /** Deployment stage this proxy is pointed at, e.g. `dev`. */
  stage: string;
  /** AWS region of that stage. */
  region: string;
  /** App name token from §1, e.g. `agent-forge`. */
  app: string;
  /** The upstream API base the proxy signs for. Shown for orientation; never fetched directly. */
  apiUrl: string;
}

const REQUIRED_CONFIG_KEYS = ['stage', 'region', 'app', 'apiUrl'] as const;

export class ConfigError extends Error {}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(message: string, status: number, code: string) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
  }
}

/**
 * Read `GET /local-config` from the proxy.
 *
 * A 403 here means the same thing it means anywhere else — the token was missing or stale — and
 * gets the same actionable message rather than a bare status code.
 */
export async function loadLocalConfig(signal?: AbortSignal): Promise<LocalConfig> {
  let response: Response;
  try {
    response = await send('GET', LOCAL_CONFIG_PATH, signal);
  } catch (cause) {
    if (cause instanceof ApiError) {
      throw new ConfigError(`Could not reach the local dashboard server: ${cause.message}`);
    }
    throw cause;
  }
  if (response.status === 403) {
    throw new ConfigError(RESTART_HINT);
  }
  if (!response.ok) {
    throw new ConfigError(`${LOCAL_CONFIG_PATH} returned HTTP ${response.status}.`);
  }

  const parsed: unknown = await response.json().catch(() => null);
  if (parsed === null || typeof parsed !== 'object') {
    throw new ConfigError(`${LOCAL_CONFIG_PATH} is not a JSON object.`);
  }
  const candidate = parsed as Partial<Record<keyof LocalConfig, unknown>>;
  const missing = REQUIRED_CONFIG_KEYS.filter(
    (key) => typeof candidate[key] !== 'string' || candidate[key] === '',
  );
  if (missing.length > 0) {
    throw new ConfigError(`${LOCAL_CONFIG_PATH} is missing: ${missing.join(', ')}.`);
  }
  return {
    stage: String(candidate.stage),
    region: String(candidate.region),
    app: String(candidate.app),
    apiUrl: String(candidate.apiUrl).replace(/\/+$/, ''),
  };
}

export class ForgeApi {
  // --- §6 routes, as seen through the proxy's `/api` mount ------------------------------------

  listJobs(query: ListJobsQuery = {}, signal?: AbortSignal): Promise<JobPage> {
    return this.request<JobPage>('GET', '/jobs', { query, signal });
  }

  getJob(jobId: string, signal?: AbortSignal): Promise<Job> {
    // Presigned artifact links are opt-in on the API (§6) because they embed credentials.
    // This interactive detail view is exactly the caller they exist for, so it asks for them;
    // non-interactive callers (CLI status in CI, scripts) default to a response safe to log.
    return this.request<Job>('GET', `/jobs/${encodeURIComponent(jobId)}`, {
      query: { artifacts: 'true' },
      signal,
    });
  }

  listEvents(
    jobId: string,
    options: { since?: number; limit?: number } = {},
    signal?: AbortSignal,
  ): Promise<EventPage> {
    return this.request<EventPage>('GET', `/jobs/${encodeURIComponent(jobId)}/events`, {
      query: options,
      signal,
    });
  }

  /**
   * The dashboard's only write, and the only mutation the proxy forwards at all (§8.2), which is
   * what bounds the damage a leaked token could do. 202 + the status the record moved to.
   */
  cancelJob(jobId: string): Promise<CancelResponse> {
    return this.request<CancelResponse>('POST', `/jobs/${encodeURIComponent(jobId)}/cancel`);
  }

  listHarnesses(signal?: AbortSignal): Promise<{ items: HarnessInfo[] }> {
    return this.request<{ items: HarnessInfo[] }>('GET', '/harnesses', { signal });
  }

  // --- transport ------------------------------------------------------------------------------

  /**
   * One request. No retry and no re-authentication loop.
   *
   * The hosted dashboard used to answer a 401 with a silent token refresh. Nothing like that is
   * possible or wanted here: a 403 from the proxy means the per-launch token is gone, and the
   * token only ever existed in this page's memory, so there is nothing to refresh *from*. Saying
   * so and stopping is strictly better than a retry storm against a local listener.
   */
  private async request<T>(
    method: 'GET' | 'POST',
    path: string,
    options: {
      query?: Record<string, string | number | undefined>;
      signal?: AbortSignal;
    } = {},
  ): Promise<T> {
    const response = await send(
      method,
      API_PREFIX + path + queryString(options.query),
      options.signal,
    );

    if (response.status === 403) {
      throw new ApiError(RESTART_HINT, 403, 'LOCAL_TOKEN_REJECTED');
    }
    if (!response.ok) {
      throw await readError(response);
    }
    if (response.status === 204) {
      return {} as T;
    }
    return (await response.json()) as T;
  }
}

/**
 * The one place a request leaves this bundle.
 *
 * `credentials: 'omit'` because the proxy authenticates with the header, never a cookie — and a
 * cookie is precisely what §8.2 forbids the token from becoming. `referrerPolicy: 'no-referrer'`
 * is belt-and-braces for the same reason as the URL stripping in `localToken.ts`.
 */
async function send(
  method: string,
  url: string,
  signal?: AbortSignal,
): Promise<Response> {
  try {
    return await fetch(url, {
      method,
      headers: { Accept: 'application/json', ...localTokenHeaders() },
      credentials: 'omit',
      mode: 'same-origin',
      cache: 'no-store',
      referrerPolicy: 'no-referrer',
      ...(signal ? { signal } : {}),
    });
  } catch (cause) {
    if (cause instanceof DOMException && cause.name === 'AbortError') {
      throw cause;
    }
    throw new ApiError(
      `Could not reach the local dashboard server ` +
        `(${cause instanceof Error ? cause.message : 'network error'}). ` +
        `Is \`forge dashboard\` still running?`,
      0,
      'NETWORK_ERROR',
    );
  }
}

function queryString(query: Record<string, string | number | undefined> | undefined): string {
  if (!query) {
    return '';
  }
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(query)) {
    if (value !== undefined && value !== '') {
      params.set(key, String(value));
    }
  }
  const encoded = params.toString();
  return encoded ? `?${encoded}` : '';
}

/** Unpack the contract's `{"error":{"code","message"}}` envelope, tolerating anything else. */
async function readError(response: Response): Promise<ApiError> {
  let code = 'HTTP_ERROR';
  let message = response.statusText || `HTTP ${response.status}`;
  try {
    const body: unknown = await response.json();
    if (body !== null && typeof body === 'object' && 'error' in body) {
      const error = (body as { error: unknown }).error;
      if (error !== null && typeof error === 'object') {
        const fields = error as { code?: unknown; message?: unknown };
        code = typeof fields.code === 'string' ? fields.code : code;
        message = typeof fields.message === 'string' ? fields.message : message;
      }
    }
  } catch {
    // A non-JSON error body (a gateway's HTML page, say) leaves the status text in place.
  }
  return new ApiError(message, response.status, code);
}
