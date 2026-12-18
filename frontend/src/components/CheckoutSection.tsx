import React from 'react';
import type { CheckoutChange, CheckoutScript, CheckoutStep, SiteCheckout } from '../lib/api';
import { API_BASE } from '../lib/api';
import { profileLabel } from '../lib/format';
import { JOB_ID, scriptHash, SHA256 } from '../lib/route';
import type { KeptScripts } from './ScriptsTab';

/**
 * The checkout test run's section of the site report. The backend words its own lines (`reason`,
 * `notes`, `summary`): they are shown as they come. Everything in `record` and `scripts` is
 * page-supplied, so it is rendered as text nodes only and no href is built from it.
 * The honest line is never "clean": it says what was seen, then under which conditions.
 */

const FIRST_RUN = 'This is the first checkout check for this site; the next one will show what changed.';
const NOT_COMPARED = "Couldn't compare with the previous checkout check.";
const NO_CARD_PROVIDER = 'No test card was entered: the card form belongs to the payment provider';
const NO_CARD = 'No test card was entered';

// States the backend has no wording for (it sends `reason: null`).
const NOT_WOOCOMMERCE = "This site doesn't look like a WooCommerce store, so there was no checkout to test.";
const NOT_FINISHED = "The checkout test didn't finish; its coverage is incomplete.";
const STOPPED = 'The checkout test stopped before it finished.';

const STEP_LABELS: Record<string, string> = {
  product: 'Found a product',
  cart: 'Added it to the cart',
  checkout: 'Opened the checkout',
  methods: 'Chose a payment method',
  fill: 'Filled in the form',
  guard: 'Turned on the order guard',
  click: 'Clicked Place Order',
};

function plural(n: number, noun: string): string {
  return `${n} ${noun}${n === 1 ? '' : 's'}`;
}

function Title({ children }: { children: React.ReactNode }) {
  return <p className="text-[15px] font-semibold text-ink m-0 mb-2.5">{children}</p>;
}

function SubTitle({ children, meta }: { children: React.ReactNode; meta?: string }) {
  return (
    <p className="text-[13px] text-muted m-0 mb-1.5">
      <span className="text-ink">{children}</span>
      {meta ? <span> · {meta}</span> : null}
    </p>
  );
}

/* ---------- what the check did ---------- */

function Steps({ steps, stopped, reason }: { steps: CheckoutStep[]; stopped: string | null; reason: string | null }) {
  if (steps.length === 0) return null;
  return (
    <div>
      <SubTitle>What the check did</SubTitle>
      <ul className="m-0 p-0 list-none space-y-0.5">
        {steps.map((s, i) => {
          // a stop's own step carries the stop code as its reason; the section has its words
          const why = s.why && stopped && s.why === stopped ? reason ?? '' : s.why;
          return (
            <li key={i} className="flex items-baseline gap-2 text-[13px]">
              <span className="text-ink w-[168px] flex-none">{STEP_LABELS[s.step] ?? s.step}</span>
              <span className={`${s.ok ? 'text-muted' : 'text-warning'} min-w-0 break-words`}>
                {s.ok ? 'done' : "didn't happen"}
                {why ? <span className="text-muted"> · {why}</span> : null}
              </span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

/* ---------- the honest line and its conditions ---------- */

const PLACE_ORDER: Record<string, string> = {
  order_blocked: 'clicked; the order request was blocked',
  no_order_request: 'clicked; no order request was sent',
  clicked: 'clicked',
  not_clicked: 'not clicked',
};

/** What the click did, from the backend's reading; a report made before it existed reads the record. */
function placeOrder(c: SiteCheckout['conditions'], record: SiteCheckout['record']): string {
  if (c.place_order && PLACE_ORDER[c.place_order]) return PLACE_ORDER[c.place_order];
  if (!c.clicked) return PLACE_ORDER.not_clicked;
  if (record?.order_request_failed === true) return PLACE_ORDER.order_blocked;
  if (record?.no_submit === true) return PLACE_ORDER.no_order_request;
  return PLACE_ORDER.clicked;
}

function Conditions({ c, record }: { c: SiteCheckout['conditions']; record: SiteCheckout['record'] }) {
  const visitor = c.visitor === 'default' ? 'desktop visitor' : profileLabel(c.visitor);
  const rows: Array<[string, React.ReactNode]> = [
    ['Visitor', visitor],
    ...(c.method ? ([['Payment method', <span key="m" className="font-mono text-[12px] break-all">{c.method}</span>]] as Array<[string, React.ReactNode]>) : []),
    [
      'Test card',
      c.card_typed ? (
        c.card_last4 ? (
          <>
            ending <span className="font-mono num text-[12px]">{c.card_last4}</span>
          </>
        ) : (
          'entered'
        )
      ) : c.card_form === 'provider' ? (
        NO_CARD_PROVIDER
      ) : (
        NO_CARD
      ),
    ],
    ['Place Order', placeOrder(c, record)],
  ];
  return (
    <dl className="m-0 mt-1.5 space-y-0.5 text-[13px]">
      {rows.map(([k, v]) => (
        <div key={k} className="grid grid-cols-[112px_minmax(0,1fr)] gap-3">
          <dt className="text-faint">{k}</dt>
          <dd className="m-0 min-w-0 text-muted break-words">{v}</dd>
        </div>
      ))}
    </dl>
  );
}

/* ---------- scripts ---------- */

const MARKERS: Partial<Record<CheckoutChange, { word: string; tone: string }>> = {
  new: { word: 'New', tone: 'text-accent-ink border-accent/60' },
  changed: { word: 'Changed', tone: 'text-warning border-warning/50' },
  gone: { word: 'Gone', tone: 'text-muted border-line' },
};

function ScriptRow({ s, kept }: { s: CheckoutScript; kept: KeptScripts | null }) {
  const marker = MARKERS[s.change];
  const kind = s.vendor || (s.label && s.label !== 'own' ? s.label : null);
  const ver = s.change === 'changed' && (s.ver_from != null || s.ver_to != null);
  // the entry's hash is of the body as loaded; it links only when the survey kept that same body
  const sha = typeof s.sha256 === 'string' && SHA256.test(s.sha256) && kept?.rows.has(s.sha256) ? s.sha256 : null;
  return (
    <li className={`px-4 py-2 border-b border-rule last:border-b-0 ${s.finding ? 'shadow-[inset_1px_0_0_var(--accent)]' : ''}`}>
      <div className="flex items-baseline gap-2.5">
        {marker ? (
          <span className={`flex-none text-[12px] leading-none px-2 py-1 rounded-full border ${marker.tone}`}>{marker.word}</span>
        ) : null}
        <p className="font-mono text-[12px] text-muted m-0 break-all min-w-0">{s.url}</p>
        {sha && kept ? (
          <a
            href={scriptHash(kept.jobId, sha, 'report')}
            className="ml-auto flex-none text-[12px] text-accent-ink hover:text-ink border-b border-accent/40 hover:border-accent transition-colors"
          >
            Analysis
          </a>
        ) : null}
      </div>
      <p className="text-[12px] text-faint m-0 mt-0.5 break-words">
        {[
          kind,
          s.loaded_by === 'html' ? 'in the page HTML' : s.loaded_by === 'inline' ? 'added by an inline script' : null,
          s.after_method ? 'loaded after a payment method was chosen' : null,
          s.finding ? 'tied to a finding' : null,
        ]
          .filter(Boolean)
          .join(' · ')}
        {s.loaded_by && s.loaded_by !== 'html' && s.loaded_by !== 'inline' ? (
          <>
            {' · added by '}
            <span className="font-mono break-all">{s.loaded_by}</span>
          </>
        ) : null}
        {ver ? (
          <>
            {' · ver '}
            <span className="font-mono">{s.ver_from ?? 'none'}</span> → <span className="font-mono">{s.ver_to ?? 'none'}</span>
          </>
        ) : null}
      </p>
    </li>
  );
}

function ScriptGroup({ title, scripts, kept }: { title: string; scripts: CheckoutScript[]; kept: KeptScripts | null }) {
  if (scripts.length === 0) return null;
  return (
    <div>
      <SubTitle meta={plural(scripts.length, 'script')}>{title}</SubTitle>
      <ul className="m-0 p-0 list-none border border-line rounded-card overflow-hidden">
        {scripts.map((s, i) => (
          <ScriptRow key={`${i}:${s.url}`} s={s} kept={kept} />
        ))}
      </ul>
    </div>
  );
}


/** "Compared with the check of <date>" when the page already knows that job's date; else the job itself, linked
 *  to the API's results (the dashboard has no page per job). */
function ComparedWith({ id, date }: { id: string; date: string | null | undefined }) {
  const when = date && !Number.isNaN(new Date(date).getTime()) ? new Date(date).toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' }) : null;
  return (
    <p className="text-[13px] text-muted m-0">
      Compared with the check of{' '}
      {when ? (
        <span className="text-ink">{when}</span>
      ) : JOB_ID.test(id) ? (
        <a href={`${API_BASE}/tasks/${id}/results`} target="_blank" rel="noreferrer" className="font-mono text-[12px] text-ink border-b border-accent/40 hover:border-accent transition-colors">
          {id.slice(0, 8)}
        </a>
      ) : null}
    </p>
  );
}

function Scripts({ checkout, comparedDate, kept }: { checkout: SiteCheckout; comparedDate?: string | null; kept: KeptScripts | null }) {
  const scripts = checkout.scripts ?? [];
  const other = scripts.filter((s) => s.group !== 'own');
  const own = scripts.filter((s) => s.group === 'own');
  // only the worker's explicit word: an older report (changes null) or a failed comparison is never "the first"
  const first = checkout.state === 'ran' && checkout.compared_with == null && checkout.changes?.first_check === true;
  const failed = checkout.state === 'ran' && checkout.changes?.comparison_failed === true;
  if (scripts.length === 0 && !first && !failed && !checkout.compared_with) return null;
  return (
    <div className="flex flex-col gap-3">
      <SubTitle>Checkout scripts</SubTitle>
      {first ? <p className="text-[13px] text-muted m-0">{FIRST_RUN}</p> : null}
      {failed ? <p className="text-[13px] text-muted m-0">{NOT_COMPARED}</p> : null}
      {checkout.compared_with ? <ComparedWith id={checkout.compared_with} date={comparedDate} /> : null}
      {checkout.changes && !checkout.changes.first_check && !checkout.changes.comparison_failed && checkout.compared_with ? (
        <p className="text-[13px] text-muted m-0">
          {plural(checkout.changes.new, 'new script')} · {plural(checkout.changes.changed, 'changed script')} · {checkout.changes.gone} gone
        </p>
      ) : null}
      <ScriptGroup title="Other websites" scripts={other} kept={kept} />
      <ScriptGroup title="Your site" scripts={own} kept={kept} />
      {checkout.scripts_more > 0 ? <p className="text-[12px] text-faint m-0">and {plural(checkout.scripts_more, 'more script')} not listed</p> : null}
    </div>
  );
}

/* ---------- the section ---------- */

export default function CheckoutSection({
  checkout,
  comparedDate,
  kept = null,
}: {
  checkout: SiteCheckout;
  comparedDate?: string | null;
  kept?: KeptScripts | null; // the survey's kept scripts: an entry whose body was kept links to its analysis
}) {
  const { state } = checkout;
  const reason = checkout.reason;
  const record = checkout.record;
  const ranOrStopped = state === 'ran' || state === 'stopped';
  const checkoutUrl = typeof record?.checkout_url === 'string' ? record.checkout_url : null;
  const line =
    state === 'skipped' ? reason ?? 'The checkout test was skipped.' : state === 'not_woocommerce' ? NOT_WOOCOMMERCE : state === 'not_finished' ? NOT_FINISHED : state === 'stopped' ? reason ?? STOPPED : null;

  return (
    <div>
      <Title>Checkout</Title>
      <div className="border border-line rounded-card px-4 py-3 flex flex-col gap-4">
        {line ? <p className="text-[14px] text-ink m-0 break-words">{line}</p> : null}
        {ranOrStopped ? <Steps steps={record?.steps ?? []} stopped={record?.stopped ?? null} reason={reason} /> : null}
        {state === 'stopped' && checkoutUrl ? <p className="text-[13px] text-muted m-0 break-all">Checkout URL: <span className="font-mono">{checkoutUrl}</span></p> : null}
        {state === 'stopped' && record?.stopped ? <p className="text-[13px] text-muted m-0 break-words">Stop code: <span className="font-mono">{record.stopped}</span></p> : null}
        {state === 'ran' ? (
          <div>
            {checkout.summary ? <p className="text-[14px] text-ink m-0">{checkout.summary}</p> : null}
            <Conditions c={checkout.conditions} record={record} />
          </div>
        ) : null}
        {ranOrStopped && (checkout.notes ?? []).length > 0 ? (
          <ul className="m-0 p-0 list-none space-y-0.5">
            {checkout.notes.map((n, i) => (
              <li key={i} className="text-[13px] text-muted break-words">
                {n}
              </li>
            ))}
          </ul>
        ) : null}
        {ranOrStopped ? <Scripts checkout={checkout} comparedDate={comparedDate} kept={kept} /> : null}
      </div>
    </div>
  );
}
