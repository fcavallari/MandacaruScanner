import React, { useState } from 'react';

export type PasteInput = { text: string } | { url: string };

type As = 'text' | 'url';

const AS: Array<{ value: As; label: string }> = [
  { value: 'text', label: 'Text' },
  { value: 'url', label: 'URL' },
];

/**
 * The paste box: script text, or one script URL. Text is kept as the paste's one script and
 * analysed at once; a URL is fetched by a scan worker behind the egress proxy, never by this page
 * or the API. Either way the analysis page opens with no scan context. The field keeps the
 * #probe-target id so "/" focuses it.
 */
export default function PasteBox({
  onSubmit,
  button,
  error: FormError,
}: {
  onSubmit: (input: PasteInput) => Promise<string | null>;
  button: (busy: boolean) => React.ReactNode;
  error: (props: { error: string }) => React.ReactElement;
}) {
  const [as, setAs] = useState<As>('text');
  const [text, setText] = useState('');
  const [url, setUrl] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const value = as === 'text' ? text : url.trim();

  return (
    <form
      onSubmit={async (e) => {
        e.preventDefault();
        if (!value || busy) return;
        setBusy(true);
        setError(null);
        const err = await onSubmit(as === 'text' ? { text } : { url: value });
        setBusy(false);
        if (err) setError(err);
        else if (as === 'text') setText('');
        else setUrl('');
      }}
    >
      <div className="flex items-center gap-4 px-1 mb-2.5">
        <div role="radiogroup" aria-label="What to paste" className="flex items-center gap-1">
          {AS.map((a) => {
            const on = a.value === as;
            return (
              <button
                key={a.value}
                type="button"
                role="radio"
                aria-checked={on}
                onClick={() => {
                  setAs(a.value);
                  setError(null);
                }}
                className={`h-[26px] px-3 rounded-full border text-[13px] cursor-pointer transition-colors
                  ${on ? 'border-accent text-ink bg-active' : 'border-control text-muted bg-transparent hover:text-ink'}`}
              >
                {a.label}
              </button>
            );
          })}
        </div>
        <span className="text-[12px] text-faint">
          {as === 'text' ? 'Script text, up to 2 MiB.' : 'One script URL; the scanner fetches it, this page never does.'}
        </span>
      </div>
      <div className="flex flex-wrap sm:flex-nowrap gap-2.5 items-start">
        {as === 'text' ? (
          <textarea
            id="probe-target"
            spellCheck={false}
            autoComplete="off"
            value={text}
            onChange={(e) => {
              setText(e.target.value);
              if (error) setError(null);
            }}
            onKeyDown={(e) => {
              if (e.key === 'Escape') e.currentTarget.blur();
            }}
            placeholder="paste a script to read"
            aria-label="Script text"
            aria-invalid={error ? true : undefined}
            aria-describedby={error ? 'scan-form-error' : undefined}
            rows={6}
            className={`basis-full sm:basis-auto sm:flex-1 min-w-0 bg-ground border rounded-card px-3.5 py-2.5 font-mono text-[13px] leading-[1.6] text-ink placeholder:text-faint outline-none focus:border-accent transition-colors resize-y whitespace-pre overflow-auto ${error ? 'border-negative' : 'border-control'}`}
          />
        ) : (
          <div className="relative basis-full sm:basis-auto sm:flex-1 min-w-0">
            <span aria-hidden="true" className="absolute left-3.5 top-1/2 -translate-y-1/2 font-mono text-[14px] leading-none text-accent-ink pointer-events-none select-none">
              &gt;
            </span>
            <input
              id="probe-target"
              type="text"
              inputMode="url"
              spellCheck={false}
              autoComplete="off"
              autoCapitalize="off"
              value={url}
              onChange={(e) => {
                setUrl(e.target.value);
                if (error) setError(null);
              }}
              onKeyDown={(e) => {
                if (e.key === 'Escape') e.currentTarget.blur();
              }}
              placeholder="https://example.com/script.js"
              aria-label="Script URL"
              aria-invalid={error ? true : undefined}
              aria-describedby={error ? 'scan-form-error' : undefined}
              className={`h-[44px] sm:h-[40px] w-full bg-ground border rounded-full outline-none focus:border-accent transition-colors pl-9 pr-4 font-mono text-[15px] text-ink placeholder:text-faint ${error ? 'border-negative' : 'border-control'}`}
            />
          </div>
        )}
        {button(busy)}
      </div>
      {error ? <FormError error={error} /> : null}
    </form>
  );
}
