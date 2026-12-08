// SPDX-License-Identifier: MIT-0
/**
 * The wire shapes of the job API, mirroring docs/CONTRACT.md §2 and §6.
 *
 * Fields are optional exactly where the contract says they are written later in a job's life
 * (`startedAt`, `result`, `usage`, ...), so the compiler forces the UI to handle a job that has
 * not got there yet. Nothing here is a class or a validator: the API is the authority on shape,
 * and a dashboard that refuses to render an unexpected field is worse than one that ignores it.
 *
 * This file is free of React and of the DOM on purpose — it is also where the small amount of
 * presentation metadata derived from the contract (the status enum's labels and glyphs) lives,
 * so the three views cannot disagree about what `TIMED_OUT` looks like.
 */

// --- §2.2 status enum -----------------------------------------------------------------------

export const JOB_STATUSES = [
  'PENDING',
  'DISPATCHING',
  'RUNNING',
  'SUCCEEDED',
  'FAILED',
  'TIMED_OUT',
  'CANCELLED',
] as const;

export type JobStatus = (typeof JOB_STATUSES)[number];

/** Non-terminal statuses, in the order the pipeline moves through them. */
export const ACTIVE_STATUSES = ['PENDING', 'DISPATCHING', 'RUNNING'] as const;

/** Terminal statuses: the record will never change again. */
export const TERMINAL_STATUSES = ['SUCCEEDED', 'FAILED', 'TIMED_OUT', 'CANCELLED'] as const;

const TERMINAL_SET: ReadonlySet<string> = new Set(TERMINAL_STATUSES);

export function isTerminal(status: string): boolean {
  return TERMINAL_SET.has(status);
}

// --- §2.3 event types -----------------------------------------------------------------------

export const EVENT_TYPES = [
  'JOB_ACCEPTED',
  'DISPATCHED',
  'WORKSPACE_READY',
  'HARNESS_STARTED',
  'TASK_STARTED',
  'TASK_COMPLETED',
  'TOOL_USED',
  'TOOL_DENIED',
  'COMMIT_PUSHED',
  'PR_OPENED',
  'PR_UPDATED',
  'HARNESS_FINISHED',
  'ERROR',
  'HEARTBEAT',
  'CANCEL_REQUESTED',
] as const;

export type EventType = (typeof EVENT_TYPES)[number];

// --- §2.1 job record ------------------------------------------------------------------------

export type HarnessName = 'claude' | 'codex' | 'kiro';

export interface JobProgress {
  totalTasks?: number;
  completedTasks?: number;
  currentTask?: string;
}

export interface JobResult {
  prUrl?: string;
  commitSha?: string;
  filesChanged?: number;
  summary?: string;
  /** The agent's structured self-report (§4.5/§4.6): {status, summary, details}. */
  outcome?: { status?: string; summary?: string; details?: Record<string, unknown> } | null;
}

export interface JobUsage {
  inputTokens?: number;
  outputTokens?: number;
  /** The slice of `inputTokens` served from prompt cache (§2.1). Absent on older records. */
  cacheReadInputTokens?: number;
  /** The slice of `inputTokens` written to the prompt cache (§2.1). Absent on older records. */
  cacheCreationInputTokens?: number;
  /** Decimal-as-string on the wire (§2.1), so cents survive the trip through DynamoDB. */
  costUsd?: string;
  /** Cumulative spend of the whole resumed session this job belongs to (§2.1). Absent on older records. */
  sessionCostUsd?: string;
  durationSec?: number;
}

export interface JobErrorInfo {
  code?: string;
  message?: string;
  retryable?: boolean;
}

/**
 * The job META item. `status` is widened to `string` because the dashboard must keep rendering
 * if the platform ships a new status before the bundle is rebuilt; `STATUS_META` falls back.
 */
export interface Job {
  jobId: string;
  status: JobStatus | string;
  harness?: HarnessName | string;
  model?: string;
  prompt?: string;
  repo?: string;
  baseRef?: string;
  workBranch?: string;
  specPath?: string;
  createdAt?: string;
  startedAt?: string;
  finishedAt?: string;
  createdBy?: string;
  runtimeSessionId?: string;
  runtimeArn?: string;
  progress?: JobProgress;
  result?: JobResult;
  usage?: JobUsage;
  error?: JobErrorInfo;
  artifactPrefix?: string;
  attempt?: number;
  /**
   * Not part of §2.1: `GET /jobs/{jobId}?artifacts=true` adds presigned links to whatever the
   * job wrote to S3 (§3), keyed by file name, so the browser never touches the artifacts bucket
   * itself. Opt-in on the API (§6) because the links embed credentials; this interactive view
   * requests them, so its behaviour is unchanged.
   */
  artifacts?: Record<string, string>;
}

export interface JobEvent {
  seq: number;
  at?: string;
  type?: EventType | string;
  message?: string;
  data?: Record<string, unknown>;
}

// --- §6 responses ---------------------------------------------------------------------------

export interface JobPage {
  items: Job[];
  cursor?: string | null;
}

export interface EventPage {
  items: JobEvent[];
  lastSeq?: number;
}

/**
 * `GET /harnesses` (§6). `configured` is the advisory readiness flag of §9.3: the API derives it
 * from the `forge:credential-state` tag on the harness secret, never from the secret's value, so
 * it means "someone ran `forge configure`" and not "the key in there works right now".
 *
 * Optional, and **absent means `true`** — read it through `isConfigured` rather than directly. A
 * stage whose API predates the flag, and a harness with no secret to populate at all (`claude`,
 * which authenticates to Bedrock with its runtime role), both omit it, and in neither case
 * should the dashboard imply something is unconfigured.
 */
export interface HarnessInfo {
  name: string;
  deployed: boolean;
  defaultModel: string;
  configured?: boolean;
}

export function isConfigured(harness: HarnessInfo): boolean {
  return harness.configured ?? true;
}

export interface CancelResponse {
  status: JobStatus | string;
}

/**
 * `GET /jobs` query string. A type alias rather than an interface so TypeScript gives it an
 * implicit index signature and it can be handed straight to the client's query encoder.
 */
export type ListJobsQuery = {
  status?: JobStatus;
  repo?: string;
  harness?: string;
  limit?: number;
  cursor?: string;
};

// --- presentation metadata ------------------------------------------------------------------

export interface StatusMeta {
  label: string;
  /**
   * A glyph, so status is never conveyed by colour alone (WCAG 1.4.1). Rendered
   * `aria-hidden` next to the text label, which is the accessible name.
   */
  glyph: string;
  /** CSS tone class; `styles.css` varies lightness and border style, not just hue. */
  tone: string;
}

const UNKNOWN_STATUS: StatusMeta = { label: 'UNKNOWN', glyph: '?', tone: 'unknown' };

const STATUS_META_BY_STATUS: Record<string, StatusMeta> = {
  PENDING: { label: 'Pending', glyph: '◻', tone: 'pending' },
  DISPATCHING: { label: 'Dispatching', glyph: '◷', tone: 'dispatching' },
  RUNNING: { label: 'Running', glyph: '▶', tone: 'running' },
  SUCCEEDED: { label: 'Succeeded', glyph: '✔', tone: 'succeeded' },
  FAILED: { label: 'Failed', glyph: '✖', tone: 'failed' },
  TIMED_OUT: { label: 'Timed out', glyph: '⏱', tone: 'timedout' },
  CANCELLED: { label: 'Cancelled', glyph: '⊘', tone: 'cancelled' },
};

export function statusMeta(status: string): StatusMeta {
  return STATUS_META_BY_STATUS[status] ?? { ...UNKNOWN_STATUS, label: status || 'Unknown' };
}

/** Event types that deserve to stand out in the timeline. */
const EVENT_TONE: Record<string, string> = {
  ERROR: 'failed',
  PR_OPENED: 'succeeded',
  PR_UPDATED: 'succeeded',
  HARNESS_FINISHED: 'succeeded',
  COMMIT_PUSHED: 'running',
  CANCEL_REQUESTED: 'cancelled',
  HEARTBEAT: 'muted',
};

export function eventTone(type: string | undefined): string {
  return (type && EVENT_TONE[type]) || 'neutral';
}

// --- formatting -----------------------------------------------------------------------------

/** Milliseconds a job has been running, or ran for. `undefined` if it never started. */
export function elapsedMs(job: Job, now: number): number | undefined {
  const start = parseIso(job.startedAt ?? job.createdAt);
  if (start === undefined) {
    return undefined;
  }
  const end = parseIso(job.finishedAt) ?? (isTerminal(job.status) ? start : now);
  return Math.max(0, end - start);
}

export function parseIso(value: string | undefined): number | undefined {
  if (!value) {
    return undefined;
  }
  const parsed = Date.parse(value);
  return Number.isNaN(parsed) ? undefined : parsed;
}

/** Compact duration: `42s`, `7m 12s`, `3h 04m`. */
export function formatDuration(ms: number | undefined): string {
  if (ms === undefined) {
    return '—';
  }
  const totalSeconds = Math.floor(ms / 1000);
  const hours = Math.floor(totalSeconds / 3600);
  const minutes = Math.floor((totalSeconds % 3600) / 60);
  const seconds = totalSeconds % 60;
  if (hours > 0) {
    return `${hours}h ${String(minutes).padStart(2, '0')}m`;
  }
  if (minutes > 0) {
    return `${minutes}m ${String(seconds).padStart(2, '0')}s`;
  }
  return `${seconds}s`;
}

export function formatCost(costUsd: string | undefined): string {
  const value = Number.parseFloat(costUsd ?? '');
  return Number.isFinite(value) ? `$${value.toFixed(2)}` : '—';
}

export function formatTokens(count: number | undefined): string {
  if (count === undefined) {
    return '—';
  }
  if (count >= 1_000_000) {
    return `${(count / 1_000_000).toFixed(1)}M`;
  }
  if (count >= 1_000) {
    return `${(count / 1_000).toFixed(1)}k`;
  }
  return String(count);
}

export function formatTime(value: string | undefined): string {
  const parsed = parseIso(value);
  return parsed === undefined ? '—' : new Date(parsed).toLocaleTimeString();
}

export function formatDateTime(value: string | undefined): string {
  const parsed = parseIso(value);
  return parsed === undefined ? '—' : new Date(parsed).toLocaleString();
}

/** `ab12cd34` — enough of a UUID to recognise a job, short enough to fit on a card. */
export function shortJobId(jobId: string): string {
  return jobId.slice(0, 8);
}
