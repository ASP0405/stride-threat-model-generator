import { useCallback, useMemo, useState } from 'react'
import {
  ReactFlow,
  Background,
  Controls,
  MiniMap,
  Panel,
  addEdge,
  useEdgesState,
  useNodesState,
  Handle,
  Position,
  type Node,
  type Edge,
  type Connection,
} from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import {
  Shield, Plus, Play, Download, Server, Database,
  Globe, Lock, Loader2, CheckCircle2, AlertTriangle,
} from 'lucide-react'

type ArchitectureNodeData = {
  label: string
  description: string
  componentId: string
  icon: string
}

const componentDefinitions = [
  {
    id: 'public_api',
    label: 'Public API',
    description: 'Internet-facing API',
    icon: 'globe',
    position: { x: 100, y: 100 },
  },
  {
    id: 'database_pii',
    label: 'Database',
    description: 'Stores sensitive data',
    icon: 'database',
    position: { x: 450, y: 100 },
  },
  {
    id: 'admin_portal',
    label: 'Admin Portal',
    description: 'Privileged management interface',
    icon: 'lock',
    position: { x: 100, y: 320 },
  },
  {
    id: 'cross_border_data',
    label: 'Cross-border Data',
    description: 'Regional data transfer',
    icon: 'server',
    position: { x: 450, y: 320 },
  },
]

function ArchitectureNode({ data }: { data: ArchitectureNodeData }) {
  const Icon =
    data.icon === 'database' ? Database :
    data.icon === 'lock' ? Lock :
    data.icon === 'server' ? Server : Globe

  return (
    <div className="w-52 rounded-xl border border-cyan-500/40 bg-slate-900 p-4 shadow-xl">
      <Handle type="target" position={Position.Left} className="!bg-cyan-400" />
      <div className="flex items-center gap-3">
        <div className="rounded-lg bg-cyan-500/15 p-2 text-cyan-400">
          <Icon size={21} />
        </div>
        <div>
          <div className="font-semibold text-white">{data.label}</div>
          <div className="text-xs text-slate-400">{data.description}</div>
        </div>
      </div>
      <div className="mt-3 text-xs text-cyan-400">STRIDE component</div>
      <Handle type="source" position={Position.Right} className="!bg-cyan-400" />
    </div>
  )
}

const nodeTypes = { architecture: ArchitectureNode }

const initialNodes: Node<ArchitectureNodeData>[] = [
  {
    id: 'public_api',
    type: 'architecture',
    position: { x: 100, y: 100 },
    data: {
      label: 'Public API',
      description: 'Internet-facing API',
      componentId: 'public_api',
      icon: 'globe',
    },
  },
  {
    id: 'database_pii',
    type: 'architecture',
    position: { x: 450, y: 100 },
    data: {
      label: 'Database',
      description: 'Stores sensitive data',
      componentId: 'database_pii',
      icon: 'database',
    },
  },
  {
    id: 'admin_portal',
    type: 'architecture',
    position: { x: 100, y: 320 },
    data: {
      label: 'Admin Portal',
      description: 'Privileged management interface',
      componentId: 'admin_portal',
      icon: 'lock',
    },
  },
]

type ArchitectureEdge = Edge<{ crossesTrustBoundary?: boolean }>

const initialEdges: ArchitectureEdge[] = [
  {
    id: 'api-database',
    source: 'public_api',
    target: 'database_pii',
    animated: true,
    data: { crossesTrustBoundary: false },
    style: { stroke: '#22d3ee', strokeWidth: 2 },
  },
]

type Finding = {
  [key: string]: unknown
}

type AnalysisResult = {
  application_name: string
  cloud_provider: string
  components_analyzed: number
  data_flows_analyzed: number
  trust_boundary_crossings: number
  total_threats: number
  risk_summary: Record<string, number>
  findings: Finding[]
  markdown_report: string
}

function App() {
  const [nodes, setNodes, onNodesChange] = useNodesState(initialNodes)
  const [edges, setEdges, onEdgesChange] = useEdgesState(initialEdges)
  const [applicationName, setApplicationName] = useState('Banking API')
  const [cloudProvider, setCloudProvider] = useState('GCP')
  const [result, setResult] = useState<AnalysisResult | null>(null)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState('')

  const onConnect = useCallback(
    (connection: Connection) =>
      setEdges((current) =>
        addEdge(
          {
            ...connection,
            animated: true,
            data: { crossesTrustBoundary: false },
            style: { stroke: '#22d3ee', strokeWidth: 2 },
          },
          current,
        ),
      ),
    [setEdges],
  )

  const addComponent = (definition: typeof componentDefinitions[number]) => {
    if (nodes.some((node) => node.id === definition.id)) return

    const newNode: Node<ArchitectureNodeData> = {
      id: definition.id,
      type: 'architecture',
      position: {
        x: definition.position.x + Math.random() * 80,
        y: definition.position.y + Math.random() * 80,
      },
      data: {
        label: definition.label,
        description: definition.description,
        componentId: definition.id,
        icon: definition.icon,
      },
    }

    setNodes((current) => [...current, newNode])
  }

  const selectedComponents = useMemo(
    () =>
      nodes
        .map((node) => node.data.componentId as string)
        .filter(Boolean),
    [nodes],
  )

  const runAnalysis = async () => {
    if (!applicationName.trim()) {
      setError('Please enter an application name.')
      return
    }

    if (selectedComponents.length === 0) {
      setError('Add at least one architecture component.')
      return
    }

    setLoading(true)
    setError('')
    setResult(null)

    try {
      const response = await fetch('/api/v1/analyze', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          application_name: applicationName,
          cloud_provider: cloudProvider,
          components: selectedComponents,
          data_flows: edges.map((edge) => ({
            source: edge.source,
            target: edge.target,
            crosses_trust_boundary: Boolean(edge.data?.crossesTrustBoundary),
          })),
        }),
      })

      const data = await response.json()

      if (!response.ok) {
        throw new Error(data.detail || 'Analysis failed.')
      }

      setResult(data)
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Could not connect to the API.')
    } finally {
      setLoading(false)
    }
  }

  const downloadReport = () => {
    if (!result) return

    const blob = new Blob([result.markdown_report], {
      type: 'text/markdown',
    })
    const url = URL.createObjectURL(blob)
    const link = document.createElement('a')
    link.href = url
    link.download = `${applicationName.toLowerCase().replace(/[^a-z0-9]+/g, '-')}-threat-model.md`
    link.click()
    URL.revokeObjectURL(url)
  }

  const findingTitle = (finding: Finding) =>
    String(finding.stride_category ?? 'Potential threat')

  const findingDescription = (finding: Finding) =>
    String(finding.threat ?? finding.description ?? '')

  const riskDetails = (finding: Finding) =>
    (finding.risk ?? {}) as Record<string, unknown>

  const riskLevel = (finding: Finding) =>
    String(riskDetails(finding).level ?? 'Unrated')


  return (
    <main className="min-h-screen bg-[#080d19] text-slate-100">
      <header className="border-b border-slate-800 bg-[#0c1424] px-6 py-4">
        <div className="mx-auto flex max-w-[1500px] items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="rounded-xl bg-cyan-500/15 p-2 text-cyan-400">
              <Shield size={25} />
            </div>
            <div>
              <h1 className="text-xl font-bold">STRIDE Security Lab</h1>
              <p className="text-xs text-slate-400">Architecture threat modeling platform</p>
            </div>
          </div>
          <div className="rounded-full border border-emerald-500/30 px-3 py-1 text-xs text-emerald-400">
            API integration enabled
          </div>
        </div>
      </header>

      <div className="mx-auto max-w-[1500px] space-y-6 p-6">
        <section>
          <p className="text-sm font-semibold uppercase tracking-widest text-cyan-400">
            Phase 6 · Trust Boundary Analysis
          </p>
          <h2 className="mt-2 text-3xl font-bold">Design your system architecture</h2>
          <p className="mt-2 text-slate-400">
            Add components, connect data flows, and run STRIDE threat analysis.
          </p>
        </section>

        <section className="grid gap-4 md:grid-cols-2">
          <label className="text-sm text-slate-300">
            Application name
            <input
              value={applicationName}
              onChange={(event) => setApplicationName(event.target.value)}
              className="field mt-2 w-full"
              placeholder="My application"
            />
          </label>
          <label className="text-sm text-slate-300">
            Cloud provider
            <select
              value={cloudProvider}
              onChange={(event) => setCloudProvider(event.target.value)}
              className="field mt-2 w-full"
            >
              <option>GCP</option>
              <option>AWS</option>
              <option>Azure</option>
              <option>Multi-cloud</option>
              <option>Other</option>
            </select>
          </label>
        </section>

        <section className="panel p-4">
          <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
            <div>
              <h3 className="font-semibold">Architecture components</h3>
              <p className="text-xs text-slate-400">
                Select components to add them to your canvas.
              </p>
            </div>
            <span className="text-xs text-cyan-400">
              {nodes.length} component(s) on canvas
            </span>
          </div>

          <div className="flex flex-wrap gap-2">
            {componentDefinitions.map((component) => {
              const added = nodes.some((node) => node.id === component.id)
              return (
                <button
                  key={component.id}
                  onClick={() => addComponent(component)}
                  disabled={added}
                  className="component-option flex items-center gap-2 disabled:cursor-not-allowed disabled:opacity-40"
                >
                  <Plus size={15} />
                  {component.label}
                  {added && <CheckCircle2 size={14} />}
                </button>
              )
            })}
          </div>
        </section>

        <section className="panel overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 p-4">
            <div>
              <h3 className="font-semibold">System architecture canvas</h3>
              <p className="text-xs text-slate-400">
                Drag nodes, connect handles, then click a connection to toggle its trust-boundary status.
              </p>
            </div>
            <button
              onClick={() => {
                setNodes(initialNodes)
                setEdges(initialEdges)
                setResult(null)
              }}
              className="component-option"
            >
              Reset canvas
            </button>
          </div>

          <div className="h-[540px] bg-[#080d19]">
            <ReactFlow
              nodes={nodes}
              edges={edges}
              nodeTypes={nodeTypes}
              onNodesChange={onNodesChange}
              onEdgesChange={onEdgesChange}
              onConnect={onConnect}
              onEdgeClick={(_, clickedEdge) => {
                const crossesBoundary = !Boolean(clickedEdge.data?.crossesTrustBoundary)
                setEdges((current) => current.map((edge) =>
                  edge.id === clickedEdge.id
                    ? {
                        ...edge,
                        data: { ...edge.data, crossesTrustBoundary: crossesBoundary },
                        label: crossesBoundary ? 'Trust boundary' : undefined,
                        labelStyle: { fill: '#f97316', fontWeight: 600 },
                        style: {
                          ...edge.style,
                          stroke: crossesBoundary ? '#f97316' : '#22d3ee',
                        },
                      }
                    : edge
                ))
              }}
              fitView
            >
              <Background color="#263449" gap={22} />
              <Controls />
              <MiniMap
                nodeColor="#0891b2"
                maskColor="rgba(8, 13, 25, 0.7)"
              />
              <Panel position="top-right">
                <div className="rounded-lg border border-slate-700 bg-slate-900/90 px-3 py-2 text-xs text-slate-300">
                  {edges.length} data flow(s) · {edges.filter((edge) => Boolean(edge.data?.crossesTrustBoundary)).length} trust-boundary crossing(s)
                  <div className="mt-1 text-orange-400">Orange = crosses trust boundary</div>
                </div>
              </Panel>
            </ReactFlow>
          </div>
        </section>

        <section className="flex flex-wrap items-center justify-between gap-4">
          <p className="text-sm text-slate-400">
            {selectedComponents.length} components will be analyzed.
          </p>
          <button
            onClick={runAnalysis}
            disabled={loading}
            className="primary-button flex items-center gap-2 disabled:opacity-60"
          >
            {loading ? <Loader2 className="animate-spin" size={18} /> : <Play size={18} />}
            {loading ? 'Analyzing architecture...' : 'Run STRIDE analysis'}
          </button>
        </section>

        {error && (
          <div className="rounded-xl border border-red-500/30 bg-red-500/10 p-4 text-sm text-red-300">
            <AlertTriangle className="mr-2 inline" size={17} />
            {error}
          </div>
        )}

        {result && (
          <section className="space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <div className="flex items-center gap-2 text-emerald-400">
                  <CheckCircle2 size={19} />
                  <span className="text-sm font-semibold">Analysis complete</span>
                </div>
                <h3 className="mt-2 text-2xl font-bold">{result.application_name}</h3>
                <p className="text-sm text-slate-400">
                  {result.cloud_provider} · {result.total_threats} potential threats · {result.components_analyzed} components · {result.data_flows_analyzed} data flows · {result.trust_boundary_crossings} trust-boundary crossings
                </p>
              </div>
              <button
                onClick={downloadReport}
                className="component-option flex items-center gap-2"
              >
                <Download size={16} />
                Download Markdown report
              </button>
            </div>

            <div className="grid grid-cols-2 gap-3 md:grid-cols-4">
              {['Critical', 'High', 'Medium', 'Low'].map((level) => (
                <div key={level} className="panel p-4">
                  <p className="text-sm text-slate-400">{level}</p>
                  <p className="mt-2 text-3xl font-bold">
                    {result.risk_summary?.[level] ?? 0}
                  </p>
                </div>
              ))}
            </div>

            <div className="space-y-3">
              <h3 className="text-lg font-semibold">Identified threats</h3>
              {result.findings.map((finding, index) => (
                <article key={index} className="panel space-y-3 p-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <h4 className="font-semibold">{findingTitle(finding)}</h4>
                      <p className="mt-1 text-xs text-slate-400">
                        {String(finding.component ?? finding.component_id ?? '')}
                      </p>
                    </div>
                    <span className="rounded-full border border-cyan-500/30 px-3 py-1 text-xs text-cyan-300">
                      {riskLevel(finding)}
                    </span>
                  </div>
                  <p className="text-sm text-slate-300">{findingDescription(finding)}</p>
                  {Array.isArray(finding.countermeasures) && (
                    <div className="text-sm text-slate-300">
                      <strong className="text-cyan-400">Recommended countermeasures:</strong>
                      <ul className="mt-2 list-disc space-y-1 pl-5">
                        {(finding.countermeasures as string[]).map((item, itemIndex) => (
                          <li key={itemIndex}>{item}</li>
                        ))}
                      </ul>
                    </div>
                  )}
                  {finding.risk_rationale != null && (
                    <p className="text-sm text-slate-400">
                      <strong className="text-cyan-400">Risk rationale:</strong>{' '}
                      {String(finding.risk_rationale)}
                    </p>
                  )}
                  <p className="text-xs text-slate-500">
                    Likelihood: {String(riskDetails(finding).likelihood ?? 'N/A')} / 5
                    {' · '}
                    Impact: {String(riskDetails(finding).impact ?? 'N/A')} / 5
                    {' · '}
                    Score: {String(riskDetails(finding).score ?? 'N/A')} / 25
                  </p>
                </article>
              ))}
            </div>

            <p className="text-xs text-slate-500">
              Risk scores use predefined illustrative assessments. Findings are potential threats,
              not confirmed vulnerabilities or results of code or cloud infrastructure scanning.
            </p>
          </section>
        )}
      </div>
    </main>
  )
}

export default App
