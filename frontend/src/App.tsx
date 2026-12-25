import { useState } from 'react'
import {
  Activity, AlertTriangle, ArrowRight, CheckCircle2, Cloud,
  Database, Download, FileText, Globe, Layers3, LoaderCircle,
  LockKeyhole, Network, ScanSearch, Shield, ShieldCheck,
  Zap,
} from 'lucide-react'

type Risk = {
  level?: string
  score?: number
  likelihood?: number
  impact?: number
}

type Finding = {
  component?: string
  stride_category?: string
  threat?: string
  threat_name?: string
  title?: string
  description?: string
  mitigation?: string
  risk_rationale?: string
  risk?: Risk
}

type AnalysisResult = {
  application_name: string
  cloud_provider: string
  components_analyzed: number
  total_threats: number
  risk_summary: Record<string, number>
  findings: Finding[]
  markdown_report: string
}

const components = [
  { id: 'public_api', name: 'Public API', description: 'Internet-facing endpoints', icon: Globe },
  { id: 'database_pii', name: 'Sensitive Database', description: 'Databases containing personal data', icon: Database },
  { id: 'cross_border_data', name: 'Cross-border Data', description: 'Data stored across regions', icon: Network },
  { id: 'admin_portal', name: 'Admin Portal', description: 'Privileged management interface', icon: LockKeyhole },
]

const riskStyles: Record<string, string> = {
  Critical: 'bg-red-500/15 text-red-300 border-red-500/30',
  High: 'bg-orange-500/15 text-orange-300 border-orange-500/30',
  Medium: 'bg-yellow-500/15 text-yellow-200 border-yellow-500/30',
  Low: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
}

function App() {
  const [applicationName, setApplicationName] = useState('Banking API')
  const [cloudProvider, setCloudProvider] = useState('GCP')
  const [selected, setSelected] = useState<string[]>([
    'public_api', 'database_pii', 'admin_portal',
  ])
  const [result, setResult] = useState<AnalysisResult | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const toggleComponent = (id: string) => {
    setSelected(current =>
      current.includes(id)
        ? current.filter(item => item !== id)
        : [...current, id],
    )
  }

  const analyze = async () => {
    setError('')
    setResult(null)

    if (!applicationName.trim()) {
      setError('Please enter an application name.')
      return
    }
    if (selected.length === 0) {
      setError('Select at least one architecture component.')
      return
    }

    setLoading(true)
    try {
      const response = await fetch('/api/v1/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          application_name: applicationName.trim(),
          cloud_provider: cloudProvider,
          components: selected,
        }),
      })

      const data = await response.json()
      if (!response.ok) {
        throw new Error(
          typeof data.detail === 'string'
            ? data.detail
            : 'The analysis request was rejected.',
        )
      }
      setResult(data as AnalysisResult)
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : 'Unable to connect to the API. Check that the backend is running on port 8000.',
      )
    } finally {
      setLoading(false)
    }
  }

  const downloadReport = () => {
    if (!result) return
    const blob = new Blob([result.markdown_report], {
      type: 'text/markdown;charset=utf-8',
    })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `${applicationName.trim().replace(/[^a-z0-9_-]/gi, '_')}_threat_model.md`
    link.click()
    URL.revokeObjectURL(url)
  }

  const riskCount = (level: string) => result?.risk_summary?.[level] ?? 0

  return (
    <div className="min-h-screen">
      <header className="border-b border-slate-800 bg-[#0b1220]/90">
        <div className="mx-auto flex max-w-7xl items-center justify-between px-5 py-4 lg:px-8">
          <div className="flex items-center gap-3">
            <div className="rounded-xl bg-blue-500/15 p-2.5 text-blue-400">
              <ShieldCheck size={25} />
            </div>
            <div>
              <div className="text-lg font-bold tracking-tight text-white">
                STRIDE <span className="text-blue-400">Security Lab</span>
              </div>
              <div className="text-xs text-slate-500">Cloud threat modeling workspace</div>
            </div>
          </div>
          <div className="hidden items-center gap-2 rounded-full border border-emerald-500/20 bg-emerald-500/10 px-3 py-1.5 text-xs text-emerald-300 sm:flex">
            <span className="h-2 w-2 rounded-full bg-emerald-400" />
            Threat engine ready
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-7xl px-5 py-8 lg:px-8">
        <section className="mb-8">
          <div className="mb-3 flex items-center gap-2 text-xs font-semibold uppercase tracking-[.18em] text-blue-400">
            <Zap size={14} /> Security analysis platform
          </div>
          <div className="flex flex-col justify-between gap-4 md:flex-row md:items-end">
            <div>
              <h1 className="text-3xl font-bold tracking-tight text-white md:text-4xl">
                Threat modeling, <span className="text-blue-400">made actionable.</span>
              </h1>
              <p className="mt-3 max-w-2xl text-sm leading-6 text-slate-400">
                Map your application components, identify potential STRIDE threats,
                and review risk-based security recommendations.
              </p>
            </div>
            <div className="flex items-center gap-2 text-xs text-slate-500">
              <Activity size={15} className="text-blue-400" />
              Rule-based analysis engine
            </div>
          </div>
        </section>

        <div className="grid gap-6 lg:grid-cols-[380px_minmax(0,1fr)]">
          <section className="panel h-fit p-5">
            <div className="mb-5 flex items-center gap-3">
              <div className="rounded-lg bg-blue-500/15 p-2 text-blue-400">
                <Layers3 size={19} />
              </div>
              <div>
                <h2 className="font-semibold text-white">Architecture setup</h2>
                <p className="text-xs text-slate-500">Define your application scope</p>
              </div>
            </div>

            <label className="mb-2 block text-sm font-medium text-slate-300">
              Application name
            </label>
            <input
              className="field mb-4"
              value={applicationName}
              onChange={event => setApplicationName(event.target.value)}
              maxLength={100}
              placeholder="e.g. Customer Banking API"
            />

            <label className="mb-2 block text-sm font-medium text-slate-300">
              Cloud provider
            </label>
            <select
              className="field mb-6"
              value={cloudProvider}
              onChange={event => setCloudProvider(event.target.value)}
            >
              <option value="GCP">Google Cloud Platform</option>
              <option value="AWS">Amazon Web Services</option>
              <option value="Azure">Microsoft Azure</option>
              <option value="Multi-cloud">Multi-cloud</option>
              <option value="Other">Other / On-premises</option>
            </select>

            <div className="mb-3 flex items-center justify-between">
              <label className="text-sm font-medium text-slate-300">
                Architecture components
              </label>
              <span className="text-xs text-blue-400">{selected.length} selected</span>
            </div>

            <div className="space-y-2">
              {components.map(component => {
                const Icon = component.icon
                const active = selected.includes(component.id)
                return (
                  <button
                    type="button"
                    key={component.id}
                    onClick={() => toggleComponent(component.id)}
                    aria-pressed={active}
                    className={`component-option flex w-full items-center gap-3 text-left ${active ? 'selected' : ''}`}
                  >
                    <div className={`rounded-lg p-2 ${active ? 'bg-blue-500/20 text-blue-300' : 'bg-slate-800 text-slate-400'}`}>
                      <Icon size={18} />
                    </div>
                    <div className="min-w-0 flex-1">
                      <div className="text-sm font-medium text-slate-200">{component.name}</div>
                      <div className="mt-0.5 text-xs text-slate-500">{component.description}</div>
                    </div>
                    <div className={`flex h-5 w-5 items-center justify-center rounded border ${active ? 'border-blue-400 bg-blue-500 text-white' : 'border-slate-600'}`}>
                      {active && <CheckCircle2 size={15} />}
                    </div>
                  </button>
                )
              })}
            </div>

            <button
              type="button"
              onClick={analyze}
              disabled={loading}
              className="primary-button mt-6 flex w-full items-center justify-center gap-2"
            >
              {loading ? <LoaderCircle size={18} className="animate-spin" /> : <ScanSearch size={18} />}
              {loading ? 'Analyzing architecture...' : 'Run STRIDE analysis'}
              {!loading && <ArrowRight size={17} />}
            </button>

            {error && (
              <div role="alert" className="mt-4 flex gap-2 rounded-lg border border-red-500/30 bg-red-500/10 p-3 text-sm text-red-300">
                <AlertTriangle size={17} className="mt-0.5 shrink-0" />
                <span>{error}</span>
              </div>
            )}
          </section>

          <section className="min-w-0 space-y-5">
            {!result && (
              <div className="panel flex min-h-[430px] flex-col items-center justify-center px-6 py-12 text-center">
                <div className="mb-5 rounded-2xl border border-blue-500/20 bg-blue-500/10 p-5 text-blue-400">
                  <Shield size={42} strokeWidth={1.5} />
                </div>
                <h2 className="text-xl font-semibold text-white">Your security overview starts here</h2>
                <p className="mt-2 max-w-md text-sm leading-6 text-slate-400">
                  Configure your architecture and run an analysis to see potential
                  threats, risk ratings, and recommended mitigations.
                </p>
                <div className="mt-8 grid w-full max-w-lg grid-cols-3 gap-3">
                  <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                    <Cloud className="mx-auto mb-2 text-blue-400" size={20} />
                    <div className="text-xs text-slate-400">Cloud scope</div>
                  </div>
                  <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                    <ScanSearch className="mx-auto mb-2 text-blue-400" size={20} />
                    <div className="text-xs text-slate-400">STRIDE analysis</div>
                  </div>
                  <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-3">
                    <FileText className="mx-auto mb-2 text-blue-400" size={20} />
                    <div className="text-xs text-slate-400">Report export</div>
                  </div>
                </div>
              </div>
            )}

            {result && (
              <>
                <div className="flex flex-col justify-between gap-3 sm:flex-row sm:items-center">
                  <div>
                    <div className="text-xs font-semibold uppercase tracking-wider text-emerald-400">
                      <CheckCircle2 className="mr-1 inline" size={14} />
                      Analysis complete
                    </div>
                    <h2 className="mt-1 text-xl font-bold text-white">{result.application_name}</h2>
                    <p className="mt-1 text-xs text-slate-500">
                      {result.cloud_provider} · {result.components_analyzed} components analyzed
                    </p>
                  </div>
                  <button
                    type="button"
                    onClick={downloadReport}
                    className="flex items-center justify-center gap-2 rounded-lg border border-slate-700 px-4 py-2.5 text-sm font-medium text-slate-200 hover:border-blue-500 hover:text-white"
                  >
                    <Download size={16} /> Download report
                  </button>
                </div>

                <div className="grid grid-cols-2 gap-3 xl:grid-cols-4">
                  {[
                    { name: 'Critical', count: riskCount('Critical'), color: 'text-red-300', icon: AlertTriangle },
                    { name: 'High', count: riskCount('High'), color: 'text-orange-300', icon: AlertTriangle },
                    { name: 'Medium', count: riskCount('Medium'), color: 'text-yellow-200', icon: Activity },
                    { name: 'Low', count: riskCount('Low'), color: 'text-emerald-300', icon: CheckCircle2 },
                  ].map(item => {
                    const Icon = item.icon
                    return (
                      <div className="panel p-4" key={item.name}>
                        <div className="flex items-center justify-between">
                          <span className="text-xs text-slate-400">{item.name} risk</span>
                          <Icon size={16} className={item.color} />
                        </div>
                        <div className={`mt-2 text-3xl font-bold ${item.color}`}>{item.count}</div>
                      </div>
                    )
                  })}
                </div>

                <div className="panel p-5">
                  <div className="mb-4 flex items-center justify-between">
                    <div>
                      <h3 className="font-semibold text-white">Threat findings</h3>
                      <p className="mt-1 text-xs text-slate-500">
                        {result.total_threats} potential threats identified by the rules engine
                      </p>
                    </div>
                    <span className="rounded-full bg-blue-500/10 px-3 py-1 text-xs text-blue-300">
                      STRIDE
                    </span>
                  </div>

                  <div className="space-y-3">
                    {result.findings.map((finding, index) => {
                      const level = finding.risk?.level ?? 'Unrated'
                      const riskClass = riskStyles[level] ?? 'bg-slate-700/40 text-slate-300 border-slate-600'
                      const title = finding.threat ?? finding.threat_name ?? finding.title ?? finding.stride_category ?? 'Potential threat'
                      return (
                        <article className="rounded-xl border border-slate-800 bg-[#0a1220] p-4" key={`${finding.component ?? 'component'}-${index}`}>
                          <div className="flex flex-wrap items-start justify-between gap-3">
                            <div>
                              <div className="mb-1 text-xs text-blue-400">
                                {finding.component ?? 'Architecture component'}
                                {finding.stride_category ? ` · ${finding.stride_category}` : ''}
                              </div>
                              <h4 className="font-semibold text-slate-100">{title}</h4>
                            </div>
                            <span className={`rounded-full border px-2.5 py-1 text-xs font-semibold ${riskClass}`}>
                              {level} {finding.risk?.score !== undefined ? `· ${finding.risk.score}/25` : ''}
                            </span>
                          </div>
                          {finding.description && (
                            <p className="mt-3 text-sm leading-6 text-slate-400">{finding.description}</p>
                          )}
                          {finding.risk && (
                            <div className="mt-3 flex flex-wrap gap-3 text-xs text-slate-500">
                              {finding.risk.likelihood !== undefined && <span>Likelihood: {finding.risk.likelihood}/5</span>}
                              {finding.risk.impact !== undefined && <span>Impact: {finding.risk.impact}/5</span>}
                            </div>
                          )}
                          {finding.risk_rationale && (
                            <p className="mt-2 text-xs leading-5 text-slate-500">
                              Risk rationale: {finding.risk_rationale}
                            </p>
                          )}
                          {finding.mitigation && (
                            <div className="mt-4 rounded-lg border border-emerald-500/15 bg-emerald-500/5 p-3">
                              <div className="mb-1 flex items-center gap-2 text-xs font-semibold text-emerald-300">
                                <ShieldCheck size={14} /> Recommended mitigation
                              </div>
                              <p className="text-sm leading-6 text-slate-300">{finding.mitigation}</p>
                            </div>
                          )}
                        </article>
                      )
                    })}
                  </div>
                </div>
              </>
            )}
          </section>
        </div>

        <footer className="mt-10 flex flex-col justify-between gap-2 border-t border-slate-800 pt-5 text-xs text-slate-600 sm:flex-row">
          <span>STRIDE Security Lab · Threat modeling workspace</span>
          <span>Rule-based assessment · Findings require security review</span>
        </footer>
      </main>
    </div>
  )
}

export default App
