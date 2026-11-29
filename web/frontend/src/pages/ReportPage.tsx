import { useEffect, useMemo, useState, type CSSProperties } from 'react';
import { Link } from 'react-router-dom';
import { EmptyState, ErrorState, LoadingState } from '../components/ui';
import { api } from '../lib/api';
import type { ReportFinding, ScanReport, SeverityKey } from '../lib/reportTypes';

type StoredReport = {
  id: string;
  run_id: string;
  target: string | null;
  overall_severity: string | null;
  report_html: string | null;
  generated_at: string;
  report_json: ScanReport | null;
};

/** Same five levels, colours and wording as core/reporting/schema.py. */
function levelFor(report: ScanReport, key: SeverityKey) {
  return report.severity_scale.find((level) => level.key === key) ?? report.severity_scale[report.severity_scale.length - 1];
}

function sevStyle(colour: string): CSSProperties {
  return { '--c': /^#[\da-f]{6}$/i.test(colour) ? colour : '#64748b' } as CSSProperties;
}

function duration(seconds: number): string {
  if (seconds < 60) return `${seconds}s`;
  const minutes = Math.floor(seconds / 60);
  const rest = seconds % 60;
  if (minutes < 60) return `${minutes}m ${rest}s`;
  return `${Math.floor(minutes / 60)}h ${minutes % 60}m`;
}

function dateLabel(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return `${date.toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })}, ${date.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })}`;
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (character) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[character] ?? character);
}

function buildHtml(report: ScanReport): string {
  const body = `<h1>Security assessment report</h1>
      <p><strong>Target:</strong> ${escapeHtml(report.target)}</p>
      <p><strong>Generated:</strong> ${escapeHtml(report.generated_at)} · <strong>Run:</strong> ${escapeHtml(report.run_id)}</p>
      <p><strong>Overall:</strong> ${escapeHtml(report.overall.label)}</p>
      <h2>Executive summary</h2><p>${escapeHtml(report.executive_summary)}</p>
      <h2>Finding totals</h2><ul>${report.severity_scale.map((level) => `<li>${escapeHtml(level.label)}: ${report.counts[level.key]}</li>`).join('')}<li>Total: ${report.counts.total}</li></ul>
      <h2>Findings</h2>${report.findings.map((finding) => `
        <article><h3>${escapeHtml(finding.severity)} · ${escapeHtml(finding.name)}</h3>
          <p><strong>Tool:</strong> ${escapeHtml(finding.tool)} · <strong>URL:</strong> ${escapeHtml(finding.url)}</p>
          <h4>What it is</h4><p>${escapeHtml(finding.summary)}</p>
          <h4>Why it matters</h4><p>${escapeHtml(finding.why_it_matters)}</p>
          <h4>How to fix it</h4><p>${escapeHtml(finding.mitigation)}</p>
          ${finding.technical_note ? `<p><strong>Technical note:</strong> ${escapeHtml(finding.technical_note)}</p>` : ''}
          ${finding.evidence ? `<pre>${escapeHtml(finding.evidence)}</pre>` : ''}
        </article>`).join('')}`
      + `<h2>Tool coverage</h2><p>${escapeHtml(report.coverage_note)}</p><ul>${report.tools.map((tool) => `<li>${escapeHtml(tool.name)} · ${escapeHtml(tool.status)} · ${tool.count} findings · ${escapeHtml(tool.detail)}</li>`).join('')}</ul>
        <p>AI-assisted text; verify before acting. Schema ${escapeHtml(report.schema_version)}.</p>`;
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Security assessment report</title><style>body{font:16px/1.6 sans-serif;max-width:900px;margin:2rem auto;padding:0 1rem;color:#17212b}pre{white-space:pre-wrap;overflow-wrap:anywhere}article{border-top:1px solid #bbb;padding:1rem 0}h1,h2,h3{line-height:1.25} @media print{body{margin:0;max-width:none}}</style></head><body>${body}</body></html>`;
}

function downloadText(fileName: string, type: string, contents: string) {
  const url = URL.createObjectURL(new Blob([contents], { type }));
  const link = document.createElement('a');
  link.href = url;
  link.download = fileName;
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function SeverityPill({ report, finding }: { report: ScanReport; finding: ReportFinding }) {
  const level = levelFor(report, finding.severity_key);
  return (
    <span className="rp-badge" style={sevStyle(level.colour)}>
      <span aria-hidden="true">{level.icon}</span> {finding.severity}
    </span>
  );
}

function FindingCard({ report, finding, technical }: { report: ScanReport; finding: ReportFinding; technical: boolean }) {
  const level = levelFor(report, finding.severity_key);
  return (
    <details className="rp-card" style={sevStyle(level.colour)}>
      <summary>
        <SeverityPill report={report} finding={finding} />
        <span className="rp-card-title">{finding.name}</span>
        <span className="rp-card-meta">
          <code>{finding.tool}</code> · {finding.url}
        </span>
        {finding.text_source === 'fallback' && <span className="rp-auto">auto-text</span>}
      </summary>
      <div className="rp-card-body">
        <h4>What it is</h4>
        <p>{finding.summary}</p>
        <h4>Why it matters</h4>
        <p>{finding.why_it_matters || level.meaning}</p>
        <div className="rp-fix">
          <h4>How to fix it</h4>
          <p>{finding.mitigation}</p>
        </div>
        {technical && (finding.technical_note || finding.evidence) && (
          <div className="rp-technical">
            {finding.technical_note && <><h4>Technical note</h4><p>{finding.technical_note}</p></>}
            {finding.evidence && <><h4>Evidence</h4><pre>{finding.evidence}</pre></>}
          </div>
        )}
      </div>
    </details>
  );
}

export function ReportPage({ reportId }: { reportId: string }) {
  const [stored, setStored] = useState<StoredReport | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [revision, setRevision] = useState(0);
  const [severity, setSeverity] = useState<'all' | SeverityKey>('all');
  const [technical, setTechnical] = useState(false);
  const report = stored?.report_json ?? null;
  const findings = useMemo(
    () => report ? [...report.findings].sort((a, b) => a.severity_rank - b.severity_rank || a.name.localeCompare(b.name)) : [],
    [report],
  );
  const shown = useMemo(
    () => (severity === 'all' ? findings : findings.filter((finding) => finding.severity_key === severity)),
    [findings, severity],
  );

  useEffect(() => {
    let active = true;
    setLoading(true);
    setError('');
    api.get<{ report: StoredReport }>(`/reports/${encodeURIComponent(reportId)}`)
      .then((result) => { if (active) setStored(result.report); })
      .catch((caught: Error) => { if (active) setError(caught.message); })
      .finally(() => { if (active) setLoading(false); });
    return () => { active = false; };
  }, [reportId, revision]);

  useEffect(() => {
    const openAll = () => {
      document.querySelectorAll<HTMLDetailsElement>('.rp-card').forEach((card) => { card.open = true; });
    };
    window.addEventListener('beforeprint', openAll);
    return () => window.removeEventListener('beforeprint', openAll);
  }, []);

  if (loading) return <LoadingState label="Loading report" />;
  if (error) return <ErrorState message={error} onRetry={() => setRevision((value) => value + 1)} />;
  if (!stored) return <EmptyState title="This report was not found." />;

  const fileStem = `penflow-report-${stored.run_id.replace(/[^a-z\d._-]/gi, '_')}`;
  const actions = <>
    <button
      className="button button-secondary"
      onClick={() => downloadText(`${fileStem}.html`, 'text/html;charset=utf-8', stored.report_html ?? (report ? buildHtml(report) : ''))}
    >Download HTML</button>
    <button className="button button-secondary" onClick={() => window.print()}>Print / save as PDF</button>
  </>;

  if (!report) {
    return (
      <div className="rp">
        <header className="app-page-header">
          <div><span className="eyebrow">WORKSPACE / REPORTS</span><h1>Security test report</h1><p>Run {stored.run_id} · {dateLabel(stored.generated_at)}</p></div>
          <div className="hero-actions">{actions}</div>
        </header>
        <article className="panel report-content">
          <h2>Report data unavailable</h2>
          <p>This record has no structured report data, so the findings cannot be shown here. Download the stored HTML report instead.</p>
        </article>
        <p><Link to="/app/reports">Back to reports</Link></p>
      </div>
    );
  }

  const overall = report.overall;
  const ran = report.tools.filter((tool) => tool.status === 'ok').length;

  return (
    <div className="rp">
      <header className="app-page-header">
        <div>
          <span className="eyebrow">WORKSPACE / REPORT</span>
          <h1>Security assessment report</h1>
          <p>
            Engine report for {report.target}. Rendered from the structured report stored by the backend.
          </p>
        </div>
        <div className="hero-actions">{actions}</div>
      </header>

      <section className="rp-cover">
        <span className="rp-brand">PenflowAI</span>
        <h2>Security assessment report</h2>
        <p className="rp-target">{report.target}</p>
        <p className="rp-meta">
          {dateLabel(report.generated_at)} · Duration {duration(report.duration_seconds)} · Run {report.run_id}
        </p>
        <span className="rp-overall" style={sevStyle(overall.colour)}>
          <span aria-hidden="true">{overall.icon}</span> {overall.label}
        </span>
      </section>

      <section className="panel">
        <h2>Executive summary</h2>
        <p>{report.executive_summary}</p>
        <ul className="rp-facts">
          <li>Total findings <strong>{report.counts.total}</strong></li>
          <li>Critical <strong>{report.counts.critical}</strong></li>
          <li>High <strong>{report.counts.high}</strong></li>
          <li>Tools that ran <strong>{ran} of {report.tools.length}</strong></li>
        </ul>
      </section>

      <section className="panel">
        <h2>Severity scale</h2>
        <div className="rp-scale">
          {report.severity_scale.map((level) => (
            <div key={level.key} className={`rp-seg${level.key === overall.key ? ' is-overall' : ''}`} style={sevStyle(level.colour)}>
              <span className="rp-seg-bar" aria-hidden="true" />
              {level.key === overall.key && <span className="rp-marker">Overall</span>}
              <span className="rp-seg-count">{report.counts[level.key]}</span>
              <span className="rp-seg-label">{level.label}</span>
            </div>
          ))}
        </div>
        <ul className="rp-legend">
          {report.severity_scale.map((level) => (
            <li key={level.key}>
              <span className="rp-dot" style={sevStyle(level.colour)} aria-hidden="true" />
              <span>
                <strong>{level.label}</strong> — {level.meaning} <span className="rp-muted">({level.fix})</span>
              </span>
            </li>
          ))}
        </ul>
      </section>

      <section className="panel rp-controls">
        <div className="rp-chips" role="group" aria-label="Filter findings by severity">
          <button type="button" className="rp-chip" aria-pressed={severity === 'all'} onClick={() => setSeverity('all')}>
            All ({report.counts.total})
          </button>
          {report.severity_scale.map((level) => (
            <button
              key={level.key}
              type="button"
              className="rp-chip"
              aria-pressed={severity === level.key}
              onClick={() => setSeverity(level.key)}
            >
              {level.label} ({report.counts[level.key]})
            </button>
          ))}
        </div>
        <label className="rp-toggle">
          <input type="checkbox" checked={technical} onChange={(event) => setTechnical(event.target.checked)} />
          Show technical detail
        </label>
      </section>

      <section className="panel">
        <h2>Findings</h2>
        <p className="small" aria-live="polite">Showing {shown.length} of {findings.length} findings</p>
        {shown.length === 0 ? (
          <p className="small">
            {findings.length === 0
              ? 'No findings were produced. Check the tool coverage section below.'
              : 'No findings at this severity. Choose “All” to see the rest.'}
          </p>
        ) : (
          shown.map((finding) => (
            <FindingCard key={finding.id} report={report} finding={finding} technical={technical} />
          ))
        )}
      </section>

      <section className="panel">
        <h2>Tool coverage</h2>
        <p>{report.coverage_note}</p>
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr><th scope="col">Tool</th><th scope="col">Status</th><th scope="col">Findings</th><th scope="col">Detail</th></tr>
            </thead>
            <tbody>
              {report.tools.map((tool) => (
                <tr key={tool.name}>
                  <td><strong>{tool.name}</strong></td>
                  <td>{tool.status}</td>
                  <td>{tool.count}</td>
                  <td>{tool.detail || '—'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <footer className="rp-footer">
        <p>
          AI-assisted text, verify before acting. Generated by PenflowAI (schema {report.schema_version}).
          {!report.ai.used && ' AI text was not used for this report.'}
        </p>
        <p><Link to="/app/reports">Back to reports</Link></p>
      </footer>
    </div>
  );
}
