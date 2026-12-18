import axios from 'axios';

// Overridable at build time (frontend/Dockerfile ARG); defaults to the compose port mapping.
export const API_BASE: string = import.meta.env.VITE_API_BASE ?? 'http://localhost:8000';

const http = axios.create({ baseURL: API_BASE });

/* ---------- shapes (mirror src/api/main.py) ---------- */

export type TaskStatus = 'queued' | 'running' | 'completed' | 'failed';

export interface Hop {
  url: string;
  status_code?: number | null;
  mechanism: string; // http_3xx | meta_refresh | js_location | client_navigation | meta_refresh_code | js_location_code | js_obfuscation | clickfix_lure | page_behavior | yara_match | static_analysis | origin
  headers?: Record<string, string>; // the engine stores response headers (Location etc.)
  evidence?: string | null;
}

export interface ArtifactEntry {
  name: string;
  rel_path: string; // relative to the task folder, e.g. screenshots/landing_*.png
}

/** One browser profile's own view of the URL (the requested one first). `error`: its page failed. */
export interface ProfileVariant {
  profile: string;
  requested?: boolean;
  final_url?: string | null;
  malicious_score?: number; // that profile's own score, before the job folds them together
  redirects?: number;
  decisive?: string[];
  raw_error?: string | null;
  error?: string;
}

/** Set when profiles landed on different registrable domains (src/intelligence/scorer.py combine). */
export interface Cloaking {
  landings: Record<string, string>; // profile -> landing apex ('' when its page never loaded)
  common: string; // the landing most profiles got
  steered: string[]; // profiles that landed elsewhere
  suspicious: string[]; // profiles whose own page scored Suspicious or worse
}

/* ---------- site quick check (mirror src/scanner/site_findings.py and site_report.py) ---------- */

export type SiteVerdict = 'compromised' | 'suspicious' | 'partly_checked' | 'clean' | 'couldnt_check';
export type FindingSeverity = 'compromised' | 'suspicious';
/** served: the HTML the server sent; rendered: added while the page loaded; frame: in an embedded frame;
 *  script: in a script file; null: unknown (no served HTML) or not a code finding. */
export type FindingOrigin = 'served' | 'rendered' | 'frame' | 'script' | 'runtime';
export type LoadState = 'checked' | 'partial' | 'not_checked';
export type LoadReason = 'budget' | 'timeout' | 'load_failed' | 'challenge' | 'refused';

/** A window of page-supplied text around a match; offsets are code points into `text`. */
export interface Snippet {
  text: string;
  match_start: number;
  match_end: number;
  line: number | null; // 1-based; null when the snippet is evidence, not code (e.g. where visitors land)
}

export interface SiteFindingDetails {
  rule: string | null;
  signature_id: number | null;
  mechanism: string;
  profiles: string[];
  screenshots: string[]; // rel paths under the task folder
  sources?: string[]; // page source folders (rel paths, e.g. pages/0/default/source) of the loads behind it; absent in older reports
  scoring: string[];
  initiator: string | null;
  offsite?: boolean; // code on the page a visitor was sent to on another site; `pages` are the owner's pages that sent them
  script_hashes?: string[]; // SHA-256 of the kept scripts the finding rests on (at most 10); absent in older reports
  frames?: string[]; // card_inputs: the URLs of the code that inserted the card fields ("" = code with no file), at most 10
  first_unknown?: string; // card_inputs: the first of those frames that is outside code ("" when none is named)
  // the checkout test run's findings (src/scanner/site_findings.py _checkout_signals), kind-specific extras
  other_requests?: CheckoutRequestHit[]; // card_exfil, card_exfil_self: the requests after the first, whose fields are on the details itself
  other_requests_more?: number;
  covered_by?: string; // place_order_covered
  method?: string; // card_inputs_after_method: the payment method just chosen
  card_inputs_at_load?: number;
  card_inputs_after?: number;
  hidden_provider?: string;
  via?: string; // card_read
  reads?: number;
}

/** One request that carried the test card number (card_exfil, card_exfil_self). Page-supplied text. */
export interface CheckoutRequestHit {
  host: string;
  url: string;
  method: string;
  phase: string;
  encoding: string;
}

export interface SiteFinding {
  id: string;
  severity: FindingSeverity;
  kind: string; // yara | injection | flagged_script | runtime_code | card_inputs | card_exfil | card_exfil_self | card_read | place_order_covered | card_inputs_after_method | clipboard | download | browser_lock | cloaking | offsite_homepage | page_score
  message: string;
  snippet: Snippet | null;
  origin: FindingOrigin | null;
  visitors: string[];
  all_visitors: boolean;
  pages: string[];
  pages_more: number;
  loaded_by: string[];
  loaded_by_more: number;
  loaded: string[];
  loaded_more: number;
  details: SiteFindingDetails;
}

/** One place the owner has to fix something: a page URL or a script URL. */
export interface SiteBlock {
  location: string;
  location_kind: 'page' | 'script';
  findings: SiteFinding[];
  findings_more: number;
  probe?: boolean; // located at the 404 probe URL (the site's "page not found" page)
}

export interface ExternalScriptUrl {
  url: string;
  pages: string[];
  profiles: string[];
  how: 'html' | 'script';
  injected_by: string | null; // the injecting script's URL, or "inline on <page>"
  in_frame: string | null; // the frame's host when requested inside a frame
  finding: boolean; // tied to a finding
}

export interface ExternalScriptHost {
  host: string;
  your_domain: boolean;
  urls: ExternalScriptUrl[];
}

export interface SiteLoad {
  profile: string;
  state: LoadState;
  reason: LoadReason | null;
  status: number | null;
  screenshot: string | null; // rel path under the task folder
  score: number | null;
  landing: string | null;
}

export interface SiteCheckedPage {
  index: number; // 0 = the homepage
  url: string;
  probe?: boolean; // the 404 probe (/mandacaru-<hex>/; reports from before the rename carry /pnakotic-): the site's "page not found" page
  checkout?: boolean; // a WooCommerce store's checkout page (picked, or added), wherever it landed
  // src/scanner/site_report.py _checkout_landing: where the checkout page's first usable load ended (null when not the checkout page, or no usable load)
  checkout_state?: 'loaded' | 'redirected' | 'not_found' | null; // not_found: a 4xx; redirected: another path (an empty cart sends visitors to the cart)
  checkout_landing?: string | null; // redirected: where it landed
  checkout_status?: number | null; // that load's HTTP status
  // src/scanner/site_report.py _card_fields; none of these is a finding
  card_fields?: boolean; // the page has card inputs of its own (served, or added by the store's or a known vendor's code)
  card_fields_unchecked?: boolean; // whose code added its card inputs couldn't be checked on some load
  card_fields_vendors?: string[]; // known vendors (Hotjar, ...) whose code added card inputs
  loads: SiteLoad[];
}

export interface SiteChecked {
  pages: SiteCheckedPage[];
  rules: number; // YARA rule files loaded; 0 = not configured
  scripts_scanned: number;
  frames_scanned: number;
  not_checked: number;
  total: number;
}

export interface SiteReportData {
  site: string;
  entered: string;
  redirected_from: string | null;
  verdict: { verdict: SiteVerdict; label: string; summary: string; rules_loaded: boolean };
  blocks: SiteBlock[];
  blocks_more: number; // blocks past the 50-block cap, plus blocks the 200-finding cap left empty
  findings_more_total?: number; // findings dropped by the report-wide 200-finding cap (not in any block's findings_more)
  external_scripts: { hosts: ExternalScriptHost[]; hosts_more: number; urls_more: number };
  checked: SiteChecked;
  blocked_hosts: string[];
  notes: string[];
  // a CDN bot check kept some loads out (src/scanner/site_report.py challenge_summary); null when none did
  challenge?: SiteChallenge | null;
  // the checkout test run (src/scanner/site_report.py checkout_section); null or absent unless it was requested
  checkout?: SiteCheckout | null;
  wordpress?: { state: 'incomplete' | 'complete'; mode: WordPressMode; reason: string;
    components?: Array<{ kind: string; slug: string; version: string | null; source?: string; check_state?: string;
      vulnerabilities?: Array<{ id: string | null; title: string | null; description?: string | null; severity: string | null;
        fixed_in: string | null; status: 'affected' | 'uncertain' }> }> } | null;
}

export type WordPressMode = 'passive' | 'broad';

export type CheckoutState = 'ran' | 'stopped' | 'skipped' | 'not_finished' | 'not_woocommerce';

export interface CheckoutStep {
  step: string; // product | cart | checkout | methods | fill | guard | click
  ok: boolean;
  why: string; // page-influenced; for a stopped step it can be the stop code itself (then `reason` has the words)
}

/** The driver's record without its snapshots (src/scanner/checkout_check.py). Only the keys the dashboard reads are typed. */
export interface CheckoutRecord {
  steps: CheckoutStep[];
  stopped?: string | null;
  method?: string | null;
  clicked?: boolean;
  card_typed?: boolean;
  card_last4?: string | null;
  [key: string]: unknown;
}

export type CheckoutChange = 'new' | 'changed' | 'unchanged' | 'first' | 'gone';

/** One script the checkout page loaded. Everything here is page-supplied text. */
export interface CheckoutScript {
  url: string;
  host: string;
  group: 'other' | 'own';
  label: string;
  vendor: string | null;
  loaded_by: string;
  after_method: boolean;
  sha256: string | null;
  change: CheckoutChange;
  ver_from?: string | null; // a changed script whose only difference is its ?ver= (null: it had none, or has none now)
  ver_to?: string | null;
  finding: boolean; // tied to a finding
}

export interface CheckoutChanges {
  new: number;
  changed: number;
  gone: number;
  first_check: boolean; // true only when the site had no earlier checkout run that ran
  comparison_failed?: boolean; // an earlier run exists but couldn't be compared with
}

export interface CheckoutConditions {
  visitor: string; // 'default' = a desktop visitor
  method: string;
  card_typed: boolean;
  card_last4: string | null;
  clicked: boolean;
  // what the click did; absent in reports made before it was recorded
  place_order?: 'order_blocked' | 'no_order_request' | 'not_clicked' | 'clicked';
  // typed: into the page's own card inputs; provider: the chosen method's card form is the provider's frame
  card_form?: 'typed' | 'provider' | 'none';
}

export interface SiteCheckout {
  requested: boolean;
  state: CheckoutState;
  reason: string | null; // the backend's own words for a skip or a stop
  version: { version?: string; parts?: number[]; source?: string } | null;
  record: CheckoutRecord | null;
  notes: string[]; // why Place Order wasn't clicked or sent no order request, and that the card-read check is incomplete
  summary: string | null; // the no-theft line; only for a run that ran with no checkout finding
  scripts: CheckoutScript[]; // display list: other websites first; includes the gone ones
  scripts_raw: unknown[]; // stored for the next run's comparison; never displayed
  scripts_more: number;
  changes: CheckoutChanges | null; // set by the worker; null only in reports made before it did
  compared_with: string | null; // the job id of the earlier checkout run
  conditions: CheckoutConditions;
  blocked_requests: number;
}

export interface SiteChallenge {
  vendor: 'cloudflare' | 'ddos-guard' | 'incapsula' | 'wpcloud' | null;
  loads: number; // loads the check kept out
  of: number; // loads in the whole check
  homepage: boolean; // one of them was the homepage
}

/** Identical in /tasks (list) and /tasks/{id}/results — the API returns one shape. */
export interface ScanResultData {
  kind?: 'url' | 'site';
  final_url: string | null;
  malicious_score: number; // 0..1
  is_redirect_chain_detected: boolean;
  hops: Hop[];
  artifacts: { artifacts?: ArtifactEntry[] };
  findings?: string[];
  decisive?: string[]; // findings that settle the verdict alone (score forced to 1); also first in findings
  variants?: ProfileVariant[]; // empty unless the probe compared profiles
  cloaking?: Cloaking | null;
  yara?: { rules: number; buffers: number; bytes: number; budget_exhausted: boolean; scripts_dropped?: number } | null;
  raw_error?: string | null;
  site?: SiteReportData | null; // site surveys only
  cleanup_url?: string; // site surveys only
}

/** url: a URL probe; site: a site survey; paste: script text or a script URL from the paste box (no result row). */
export type JobKind = 'url' | 'site' | 'paste';

export interface TaskState {
  task_id: string;
  status: TaskStatus;
  kind: JobKind;
  target_url: string; // a paste: "" for pasted text, the script URL for a pasted URL
  profile?: string | null;
  client?: string | null; // /tasks only: the API client that started the probe; null for dashboard jobs
  error?: string | null;
  created_at?: string | null; // ISO timestamp from the API
  result?: ScanResultData | null;
}

/** What is left of a scan or paste the 30-day purge deleted: what was scanned and when, nothing it found
 *  (src/api/scripts.py expired_record). `/tasks/{id}/status`, `/results` and `/scripts` answer 410 with it. */
export interface ExpiredScan {
  expired: true;
  task_id: string;
  kind: JobKind;
  target_url: string | null; // null for a pasted text, whose text was deleted with it
  profile: string | null;
  site_host: string | null;
  compare: boolean; // a URL probe that compared visitor profiles
  checkout: boolean; // a site survey that ran the checkout test
  wordpress_mode?: WordPressMode;
  created_at: string | null;
  expired_at: string | null;
}

/* ---------- kept scripts and their JSDecoder analyses (mirror src/api/scripts.py) ---------- */

/** pending/running: not finished; the rest are final. `failed` is a run that broke, never "could not read". */
export type AnalysisState =
  | 'pending'
  | 'running'
  | 'read'
  | 'nothing_recognised'
  | 'partly_read'
  | 'could_not_read'
  | 'too_large'
  | 'failed';

/** external, inline, runtime, document; paste for a paste job's one script. */
export type ScriptKind = 'external' | 'inline' | 'runtime' | 'document' | 'paste';

/** One place a scan saw a kept script. Every string here is page-supplied. */
export interface ScriptOccurrence {
  kind: ScriptKind;
  url: string | null; // the script's URL (external), else its document's
  page_url: string | null;
  profile: string | null;
  phase: string | null; // load | click
  final_url: string | null;
  start_line: number | null; // inline blocks: 0-based
  start_column: number | null;
  caller: string | null; // runtime code: the frame that built it, as the page reported it
  cut_from: number | null; // the original length when the kept body was cut
}

/** JSDecoder's severities; plain text in the dashboard, never the scanner's verdict pills. */
export type JsSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface AnalysisSummary {
  state: AnalysisState;
  build: string;
  stale: boolean; // made by another JSDecoder build than the one this server runs
  findings: Array<{ id: string; severity: JsSeverity | string | null }>;
  hosts: string[]; // recovered hosts (attacker text: defang before showing)
  obfuscation: boolean;
  error: string | null;
}

export interface ScriptRow {
  sha256: string;
  size: number;
  kinds: ScriptKind[];
  occurrences: ScriptOccurrence[];
  differing: boolean; // its URL served other code to other loads of this scan
  cut_from: number | null;
  scanner_marks: string[]; // yara:<rule>, runtime_code, injection, obfuscator:<marker>
  scanner_finding: boolean;
  obfuscation: boolean;
  site_count: number; // distinct registered domains among unexpired scans that ran it
  analysis: AnalysisSummary | null;
}

export type NotKeptReason = 'page_cap' | 'byte_budget' | 'too_large' | 'body_unavailable' | 'stage_budget' | 'replaced';

export interface NotKeptScript {
  kind: ScriptKind;
  url: string | null;
  caller: string | null;
  page_url: string | null;
  profile: string | null;
  reason: NotKeptReason | string | null;
  size: number | null;
}

export interface ScriptsJob {
  task_id: string;
  kind: JobKind;
  status: TaskStatus;
  error: string | null;
  target_url: string;
  created_at: string | null;
}

export interface ScanScripts {
  job: ScriptsJob;
  build: string | null; // the JSDecoder build this server runs; null when it isn't installed
  notes: { partial: boolean; missing_loads: number; before_scripts_were_kept: boolean };
  // not_kept_more: not-kept entries past the 200 listed per load, counted but not in `not_kept`
  // (optional: responses from before it was added don't carry it)
  counts: { scripts: number; analysed: number; pending: number; not_kept: number; not_kept_more?: number };
  filtering: boolean;
  scripts: ScriptRow[];
  common: ScriptRow[]; // ran unchanged on many sites; empty while a filter is on
  not_kept: NotKeptScript[];
}

export type ScriptSort = 'page' | 'findings' | 'size' | 'scanner';

export interface ScriptFilters {
  finding?: string | null; // one JSDecoder finding id
  obfuscation?: boolean | null;
  host?: string | null;
  scanner?: boolean | null;
  hide_small_inline?: boolean;
  sort?: ScriptSort;
}

/** One occurrence of a JSDecoder finding. Attacker text: render as text only. */
export interface JsOccurrence {
  line?: number;
  column?: number;
  snippet?: string;
  detail?: string;
  layer?: number;
}

export interface JsFinding {
  id: string;
  severity?: string;
  title?: string;
  description?: string;
  location?: { line?: number; column?: number };
  evidence?: { snippet?: string; occurrences?: JsOccurrence[] };
}

export interface JsLayer {
  depth?: number;
  via?: string;
  line?: number;
  code?: string;
}

export interface JsEmulationEvent {
  kind?: string;
  url?: string;
  method?: string;
  body?: string;
  code?: string;
  html?: string;
  sensitive?: string[];
}

/** JSDecoder's JSON report, stored without its risk and score. Only the fields the page reads are typed. */
export interface JsReport {
  findings?: JsFinding[];
  indicators?: { urls?: string[]; websocketUrls?: string[]; domains?: string[]; ipAddresses?: string[] };
  deobfuscated?: { code?: string; changed?: boolean; layers?: JsLayer[] };
  verdict?: { confidence?: string; reasons?: string[] };
  emulation?: { ran?: boolean; stopped?: string; truncated?: boolean; events?: JsEmulationEvent[]; diagnostics?: string[] };
  mandacaru?: { not_utf8?: boolean };
}

export interface ScriptAnalysisData {
  state: AnalysisState;
  build: string;
  stale: boolean;
  report: JsReport | null;
  error: string | null;
  updated_at: string | null;
}

export interface ScriptEmulation {
  referrer: string; // "none", the search referrer URL, or the scanned page's URL
  state: AnalysisState;
  report: JsReport | null;
  error: string | null;
  updated_at: string | null;
}

export interface ScriptDetail {
  sha256: string;
  size: number;
  job: { task_id: string; kind: JobKind; status: TaskStatus; target_url: string; site: string | null; created_at: string | null };
  occurrences: ScriptOccurrence[];
  cut_from: number | null;
  scanner_marks: string[];
  scanner_finding: boolean;
  build: string | null;
  refreshing: boolean; // opening it queued an analysis by this server's build
  analysis: ScriptAnalysisData | null;
  emulations: ScriptEmulation[];
  source: string | null; // the script's text, only when JSDecoder couldn't read it or it was too large
}

export type EmulateReferrer = 'none' | 'search' | 'page';

/* ---------- errors ---------- */

/** The expired-scan record of a 410, else null. */
export function expiredFrom(err: unknown): ExpiredScan | null {
  const res = err && typeof err === 'object' && 'response' in err ? (err as { response?: { status?: number; data?: { detail?: unknown } } }).response : undefined;
  if (res?.status !== 410) return null;
  const d = res.data?.detail;
  return d && typeof d === 'object' && (d as { expired?: unknown }).expired === true ? (d as ExpiredScan) : null;
}

export function statusOf(err: unknown): number | null {
  const res = err && typeof err === 'object' && 'response' in err ? (err as { response?: { status?: number } }).response : undefined;
  return typeof res?.status === 'number' ? res.status : null;
}

export function detailOf(err: unknown): unknown {
  return err && typeof err === 'object' && 'response' in err
    ? (err as { response?: { data?: { detail?: unknown } } }).response?.data?.detail
    : null;
}

/* ---------- endpoints ---------- */

export type AlertFilter = 'flagged' | 'compromised';

/** `before`: a `created_at` from the previous page, to page back through the 30 days kept. */
export async function listTasks(limit = 20, before?: string | null, alert?: AlertFilter): Promise<TaskState[]> {
  // through params, so the "+00:00" of the timestamp is encoded and not read as a space
  const params: Record<string, string | number> = { limit };
  if (before) params.before = before;
  if (alert) params.alert = alert;
  const res = await http.get('/tasks', { params });
  return (res.data.tasks ?? []) as TaskState[];
}

export async function startScan(url: string, profile: string, compareProfiles?: boolean): Promise<string> {
  const res = await http.post('/scan', compareProfiles === undefined ? { url, profile } : { url, profile, compare_profiles: compareProfiles });
  return res.data.task_id as string;
}

/** The paste box: script text, or one script URL the worker fetches. */
export async function startPaste(input: { text: string } | { url: string }): Promise<{ task_id: string; status: TaskStatus; sha256?: string }> {
  const res = await http.post('/paste', input);
  return res.data as { task_id: string; status: TaskStatus; sha256?: string };
}

export async function scanScripts(taskId: string, filters: ScriptFilters = {}): Promise<ScanScripts> {
  const params: Record<string, string> = {};
  if (filters.finding) params.finding = filters.finding;
  if (filters.obfuscation != null) params.obfuscation = String(filters.obfuscation);
  if (filters.host) params.host = filters.host;
  if (filters.scanner != null) params.scanner = String(filters.scanner);
  if (filters.hide_small_inline) params.hide_small_inline = 'true';
  if (filters.sort && filters.sort !== 'page') params.sort = filters.sort;
  const res = await http.get(`/tasks/${taskId}/scripts`, { params });
  return res.data as ScanScripts;
}

export async function scriptDetail(sha: string, jobId: string): Promise<ScriptDetail> {
  const res = await http.get(`/scripts/${sha}`, { params: { job: jobId } });
  return res.data as ScriptDetail;
}

export async function emulateScript(sha: string, referrer: EmulateReferrer, jobId?: string): Promise<{ status: 'queued' | 'already'; referrer: string }> {
  const res = await http.post(`/scripts/${sha}/emulate`, referrer === 'page' && jobId ? { referrer, job: jobId } : { referrer });
  return res.data as { status: 'queued' | 'already'; referrer: string };
}

export async function retryAnalysis(sha: string): Promise<void> {
  await http.post(`/scripts/${sha}/analyse`);
}

/** Served as a plain-text attachment; linked with `download`, never opened in the page. */
export function rawScriptUrl(sha: string): string {
  return `${API_BASE}/scripts/${sha}/raw`;
}

/** `site`: a bare host or a URL; the API normalises it to the homepage. */
export async function startSiteScan(site: string, checkout = false, wordpressMode: WordPressMode = 'passive'): Promise<string> {
  // `checkout` is sent only when ticked: it adds a product to the cart of a WooCommerce store.
  const res = await http.post('/site-scan', { site, ...(checkout ? { checkout: true } : {}),
    ...(wordpressMode === 'broad' ? { wordpress_mode: wordpressMode } : {}) });
  return res.data.task_id as string;
}

/** Throws on 410 (an expired scan: read it with `expiredFrom`) and 404. */
export async function taskStatus(taskId: string): Promise<{ status: TaskStatus; error?: string | null; kind?: JobKind }> {
  const res = await http.get(`/tasks/${taskId}/status`);
  return { status: res.data.status, error: res.data.error ?? null, kind: res.data.kind };
}

export async function taskResults(taskId: string): Promise<ScanResultData> {
  const res = await http.get(`/tasks/${taskId}/results`);
  return res.data.result as ScanResultData;
}

/**
 * One job opened by its link when it isn't among the loaded pages (a bookmark, a shared link, an
 * older scan). `/tasks/{id}/status` carries no target or date, so the job block of its scripts list
 * supplies them, and a completed scan's results come from `/results`. Throws like `taskStatus`.
 */
export async function fetchJob(taskId: string): Promise<TaskState> {
  const { job } = await scanScripts(taskId);
  const task: TaskState = {
    task_id: job.task_id,
    status: job.status,
    kind: job.kind,
    target_url: job.target_url,
    error: job.error,
    created_at: job.created_at,
  };
  if (job.status === 'completed' && job.kind !== 'paste') task.result = await taskResults(taskId);
  return task;
}

export function artifactUrl(taskId: string, relPath: string): string {
  return `${API_BASE}/tasks/${taskId}/artifacts/${relPath}`;
}
