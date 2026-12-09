// Section 5c: the SOC analyst console.
//
// In manual response mode the engine stops containing anything by itself and queues
// each incident here instead. The analyst sees the anomaly score and the feature
// evidence -- never the ground truth -- and the clock keeps running while they decide,
// so hesitation shows up in the run and not just in the score.

const PLAY_META = {
  escalate: ['shield-plus', '#ef4444', 'Full response'],
  isolate: ['circle-minus', '#f59e0b', 'Isolate'],
  contain: ['brick-wall', '#60a5fa', 'Contain'],
  patch: ['bandage', '#60a5fa', 'Patch'],
  dismiss: ['circle-x', '#94a3b8', 'Dismiss'],
};

const VERDICT_META = {
  correct: ['#10b981', 'correct'],
  partial: ['#f59e0b', 'partial'],
  ok: ['#60a5fa', 'no harm'],
  miss: ['#ef4444', 'missed'],
  costly: ['#ef4444', 'costly'],
};

const MODES = [
  ['auto', 'Automatic', 'The playbook contains every alert by itself.'],
  ['manual', 'Analyst (you)', 'Alerts queue here and wait for your call.'],
  ['off', 'No response', 'Nothing is contained. Watch the attacker run.'],
];

// One queued alert, with everything the analyst is allowed to know.
function AlertCard({ item, onPlay, busy }) {
  const ev = item.evidence || {};
  const contributions = ev.contributions || [];
  const hot = item.score >= 0.85;
  return (
    <div className="rounded-xl border-0.75 border-white/10 bg-white/[.03] p-3.5">
      <div className="flex items-start gap-3">
        <span className="h-9 w-9 shrink-0 rounded-full grid place-items-center"
              style={{ background: (hot ? '#ef4444' : '#f59e0b') + '22', color: hot ? '#ef4444' : '#f59e0b' }}>
          <Icon name="siren" />
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex items-baseline gap-2 flex-wrap">
            <span className="text-[14px] font-semibold text-white">{item.label}</span>
            <span className="mono text-[10.5px] text-white/40">{item.ip} · {item.zone}</span>
            {item.repeat > 1 && (
              <Pill color="#ef4444" className="text-[10px]">alert #{item.repeat}</Pill>
            )}
          </div>
          <div className="mt-1 flex items-center gap-3 flex-wrap">
            <span className="mono text-[11px]" style={{ color: hot ? '#ef4444' : '#f59e0b' }}>
              anomaly {item.score.toFixed(2)}
            </span>
            <span className="mono text-[11px] text-white/40">criticality {item.criticality}</span>
            <span className="mono text-[11px]" style={{ color: item.waited >= 3 ? '#ef4444' : '#94a3b8' }}>
              waiting {item.waited} tick{item.waited === 1 ? '' : 's'}
            </span>
          </div>
        </div>
      </div>

      {/* what quarantining this host would actually cost */}
      <div className="mt-3 grid sm:grid-cols-2 gap-2">
        <div className="rounded-lg bg-black/30 px-2.5 py-2">
          <div className="eyebrow text-white/40">Workload at stake</div>
          <div className="text-[12px] text-white/80 mt-0.5">
            {item.services.length
              ? item.services.join(', ')
              : <span className="text-white/35">nothing business-critical</span>}
          </div>
        </div>
        <div className="rounded-lg bg-black/30 px-2.5 py-2">
          <div className="eyebrow text-white/40">Predicted next hop</div>
          <div className="text-[12px] text-white/80 mt-0.5">
            {item.predicted_next || <span className="text-white/35">no onward route</span>}
          </div>
        </div>
      </div>

      {/* occlusion attribution: the real evidence behind the verdict */}
      {contributions.length > 0 && (
        <div className="mt-2 rounded-lg bg-black/30 px-2.5 py-2">
          <div className="eyebrow text-white/40">Why it fired</div>
          <div className="mt-1 space-y-0.5">
            {contributions.slice(0, 3).map((c) => (
              <div key={c.feature} className="mono text-[10.5px] flex gap-2">
                <span className="text-white/70 w-[92px] shrink-0">{c.feature}</span>
                <span className="text-amber-300">{c.value}</span>
                <span className="text-white/30">vs typical {c.typical}</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* the plays */}
      <div className="mt-3 flex flex-wrap gap-1.5">
        {item.options.map((o) => {
          const [icon, color] = PLAY_META[o.id] || ['zap', '#fff'];
          return (
            <button key={o.id} disabled={busy} onClick={() => onPlay(item.node, o.id)}
              title={o.blurb + '  (downtime: ' + o.downtime + ')'}
              className={cn('flex items-center gap-1.5 rounded-lg px-2.5 py-1.5 text-[11.5px] border-0.75 transition-all',
                busy ? 'opacity-40 cursor-wait' : 'hover:-translate-y-0.5 hover:bg-white/10')}
              style={{ borderColor: color + '55', color }}>
              <Icon name={icon} className="text-[11px]" />{o.short}
            </button>
          );
        })}
      </div>
    </div>
  );
}

// Containment and cost kept on separate axes, each against the automatic playbook.
function Scorecard({ sc }) {
  if (!sc || !sc.handled) {
    return <div className="text-[12px] text-slate-500 py-8 text-center">{sc ? sc.verdict_text : 'No data yet.'}</div>;
  }
  const cheaper = sc.auto_cost > 0 && sc.cost < sc.auto_cost;
  const rows = [
    ['Threat contained', `${sc.containment}%`, `${sc.auto_containment}%`,
      sc.containment >= sc.auto_containment - 2 ? '#10b981' : '#ef4444'],
    ['Availability spent', sc.cost, sc.auto_cost, cheaper ? '#10b981' : '#f59e0b'],
  ];
  return (
    <div>
      <div className="flex items-center gap-3">
        <div className="h-14 w-14 rounded-full grid place-items-center border-2 shrink-0"
             style={{ borderColor: sc.grade[0] === 'A' ? '#10b981' : sc.grade === 'F' ? '#ef4444' : '#f59e0b' }}>
          <span className="headline text-2xl"
                style={{ color: sc.grade[0] === 'A' ? '#10b981' : sc.grade === 'F' ? '#ef4444' : '#f59e0b' }}>
            {sc.grade}
          </span>
        </div>
        <div className="min-w-0">
          <div className="text-[12px] text-white/80 leading-snug">{sc.verdict_text}</div>
        </div>
      </div>

      <div className="mt-3 space-y-2">
        {rows.map(([label, you, auto, color]) => (
          <div key={label} className="rounded-lg bg-black/30 px-3 py-2">
            <div className="flex items-baseline justify-between">
              <span className="eyebrow text-white/40">{label}</span>
              <span className="mono text-[11px] text-white/35">playbook {auto}</span>
            </div>
            <div className="mono text-[17px] mt-0.5" style={{ color }}>{you}</div>
          </div>
        ))}
      </div>

      <div className="mt-3 grid grid-cols-3 gap-2 text-center">
        {[['handled', sc.handled, '#94a3b8'], ['missed', sc.missed, '#ef4444'],
          ['needless', sc.needless, '#f59e0b']].map(([k, v, c]) => (
          <div key={k} className="rounded-lg bg-black/30 py-1.5">
            <div className="mono text-[15px]" style={{ color: c }}>{v}</div>
            <div className="eyebrow text-white/35">{k}</div>
          </div>
        ))}
      </div>

      <div className="mt-3 max-h-40 overflow-auto space-y-1">
        {sc.calls.map((c, i) => {
          const [vc, vl] = VERDICT_META[c.verdict] || ['#94a3b8', c.verdict];
          return (
            <div key={c.tick + c.node + i} className="row-in flex items-center gap-2 mono text-[10.5px]">
              <span className="text-slate-500 w-7 shrink-0">t{c.tick}</span>
              <span className="text-slate-300 flex-1 truncate">{c.label}</span>
              <span className="text-white/50">{c.play_label}</span>
              <span style={{ color: vc }}>{vl}</span>
            </div>
          );
        })}
      </div>
    </div>
  );
}

function SectionSOC({ state, actions }) {
  const [busy, setBusy] = React.useState(false);
  const con = state.console || {};
  const mode = con.mode || 'auto';
  const queue = con.queue || [];

  const play = async (node, p) => {
    setBusy(true);
    try { await actions.decide(node, p); } finally { setBusy(false); }
  };

  return (
    <Section id="soc" num="5c" title="SOC analyst console" icon="user-cog"
      subtitle="Switch the response mode to Analyst and the engine stops defending itself. Every incident queues here with its evidence and waits for your decision, while the adversary keeps taking its turn each tick."
      right={<Pill color={mode === 'manual' ? '#f59e0b' : mode === 'auto' ? '#10b981' : '#94a3b8'}
                   pulse={mode === 'manual' && queue.length > 0}>
        {mode === 'manual' ? (queue.length ? `${queue.length} awaiting you` : 'analyst mode') : `${mode} mode`}
      </Pill>}>

      <div className="grid lg:grid-cols-[1.4fr_1fr] gap-4">
        <div className="space-y-4">
          <SubPanel title="Who responds" icon="toggle-left">
            <div className="grid sm:grid-cols-3 gap-2">
              {MODES.map(([id, label, desc]) => (
                <button key={id} onClick={() => actions.config({ response_mode: id })}
                  className={cn('rounded-xl px-3 py-2.5 text-left border-0.75 transition-all',
                    mode === id ? 'bg-white/10 border-white/40' : 'bg-white/[.02] border-white/10 hover:bg-white/[.06]')}>
                  <div className="text-[13px] font-semibold text-white">{label}</div>
                  <div className="text-[10.5px] text-white/50 leading-snug mt-0.5">{desc}</div>
                </button>
              ))}
            </div>
          </SubPanel>

          <SubPanel title="Alert queue" icon="inbox"
            right={queue.length ? <Pill color="#ef4444" pulse>{queue.length}</Pill> : null}>
            {mode !== 'manual' ? (
              <div className="text-[12px] text-slate-500 py-10 text-center">
                Response mode is <b className="text-slate-300">{mode}</b>.
                Switch to <b className="text-slate-300">Analyst (you)</b> above to take the decisions yourself.
              </div>
            ) : queue.length === 0 ? (
              <div className="text-[12px] text-slate-500 py-10 text-center">
                Queue is clear. Launch an attack and alerts will arrive here
                once they clear the {state.config.latency}-tick approval delay.
              </div>
            ) : (
              <div className="space-y-2.5">
                {queue.map((item) => (
                  <AlertCard key={item.node + item.repeat} item={item} onPlay={play} busy={busy} />
                ))}
              </div>
            )}
          </SubPanel>
        </div>

        <div className="space-y-4">
          <SubPanel title="Your scorecard vs the playbook" icon="award">
            <Scorecard sc={con.scorecard} />
          </SubPanel>

          <SubPanel title="Resolved" icon="check-check">
            <div className="max-h-36 overflow-auto space-y-1 mono text-[10.5px]">
              {(con.resolved || []).length ? con.resolved.map((r, i) => (
                <div key={r.tick + r.node + i} className="flex gap-2">
                  <span className="text-slate-500 w-7 shrink-0">t{r.tick}</span>
                  <span className="text-slate-300 flex-1 truncate">{r.label}</span>
                  <span className="text-white/40">{r.outcome}</span>
                </div>
              )) : <div className="text-slate-500">nothing resolved without quarantine yet</div>}
            </div>
          </SubPanel>
        </div>
      </div>
    </Section>
  );
}
