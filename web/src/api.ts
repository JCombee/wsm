// The dashboard's API client. Every state-changing request carries the
// session's CSRF token; the server also checks Origin (ADR 0016).

let csrf = ''

export class ApiError extends Error {
  constructor(public status: number, message: string) {
    super(message)
  }
}

export interface Status {
  logged_in: boolean
  enrolled: boolean
  csrf_token?: string
}

export async function status(): Promise<Status> {
  const r = await fetch('/auth/status', { credentials: 'same-origin' })
  const st = (await r.json()) as Status
  csrf = st.csrf_token ?? ''
  return st
}

// csrfToken returns the session's CSRF token, for requests outside /api.
export function csrfToken(): string {
  return csrf
}

async function call<T>(method: string, path: string, body?: unknown, prefix = '/api', extra: Record<string, string> = {}): Promise<T> {
  const headers: Record<string, string> = { ...extra }
  if (method !== 'GET') headers['X-WSM-CSRF'] = csrf
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  const r = await fetch(prefix + path, {
    method,
    headers,
    credentials: 'same-origin',
    // A string body is sent as is: step-up binds the exact bytes.
    body: body === undefined ? undefined : typeof body === 'string' ? body : JSON.stringify(body),
  })
  if (r.status === 204) return undefined as T
  const text = await r.text()
  let data: any = undefined
  try {
    data = text ? JSON.parse(text) : undefined
  } catch {
    data = { error: text }
  }
  if (!r.ok) throw new ApiError(r.status, data?.error ?? r.statusText)
  return data as T
}

export const get = <T>(path: string) => call<T>('GET', path)
export const post = <T>(path: string, body?: unknown) => call<T>('POST', path, body)
export const put = <T>(path: string, body?: unknown) => call<T>('PUT', path, body)
export const del = <T>(path: string) => call<T>('DELETE', path)

// withStepUp sends a state-changing request with a step-up token (ADR 0030).
export const withStepUp = <T>(method: string, path: string, token: string, body?: unknown) =>
  call<T>(method, path, body, '/api', { 'X-WSM-Step-Up': token })

// getText fetches a text response, such as a diff. The caller shows it as
// text only (invariant 11).
export async function getText(path: string): Promise<{ text: string; truncated: boolean }> {
  const r = await fetch('/api' + path, { credentials: 'same-origin' })
  const text = await r.text()
  if (!r.ok) {
    let msg = r.statusText
    try {
      msg = JSON.parse(text).error ?? msg
    } catch {
      /* not JSON */
    }
    throw new ApiError(r.status, msg)
  }
  return { text, truncated: r.headers.get('X-Wsm-Truncated') === '1' }
}

export interface ConfigChange {
  path: string
  old: string
  new: string
}

export interface ConfigApplied {
  changes: ConfigChange[]
  no_changes: boolean
  dry_run: boolean
  old_revision: string
  new_revision: string
}

// getConfig reads a project's config document (ADR 0034) as text, with its
// revision.
export async function getConfig(project: string): Promise<{ yaml: string; revision: string }> {
  const r = await fetch(`/api/v1/projects/${enc(project)}/config`, { credentials: 'same-origin' })
  const text = await r.text()
  if (!r.ok) {
    let msg = r.statusText
    try {
      msg = JSON.parse(text).error ?? msg
    } catch {
      /* not JSON */
    }
    throw new ApiError(r.status, msg)
  }
  return { yaml: text, revision: r.headers.get('X-Config-Revision') ?? '' }
}

// applyConfig sends a config document as the exact text given, so a step-up
// token can be bound to it. A dry run needs no token.
export const applyConfig = (project: string, body: string, revision: string, dryRun: boolean, token = '') =>
  call<ConfigApplied>('PUT', `/v1/projects/${enc(project)}/config${dryRun ? '?dry_run=1' : ''}`, body, '/api',
    token ? { 'If-Match': revision, 'X-WSM-Step-Up': token } : { 'If-Match': revision })

// The overview of GET /v1/overview (ADR 0034): how everything is connected
// and what really runs. A part that could not be read has `unavailable`.
export interface UnitStatus {
  name: string
  active_state: string
  sub_state: string
  result: string
  since: string
}

export interface OverviewContainer {
  name: string
  state: string
  exit_code: number
  started_at?: string
}

export interface OverviewSandbox {
  slug: string
  status: string
  origin: string
  branch?: string
  preview_url?: string
  drift: boolean
  drift_reasons?: string[]
  pod: { name: string; state: string; containers?: OverviewContainer[]; unavailable?: string }
}

export interface OverviewBlock {
  block: string
  profile: string
  instances: { tag: string; address: string; port: number; state: string }[]
  used_by: string[]
}

export interface OverviewProject {
  slug: string
  name: string
  image: { ref: string; present: boolean; id?: string; unavailable?: string }
  sandbox_count: number
  max_sandboxes: number
  app_port?: number
  repo?: { url: string; branch: string; mirror_present: boolean }
  custody: boolean
  control_room?: {
    pod_enabled: boolean
    board_url?: string
    tenant_socket_open: boolean
    units?: UnitStatus[]
    unavailable?: string
  }
  sandboxes: OverviewSandbox[]
  services: OverviewBlock[]
  services_unavailable?: string
}

export interface Overview {
  projects: OverviewProject[]
}

export async function logout() {
  await call('POST', '/auth/logout', undefined, '')
}

export interface Project {
  id: string
  slug: string
  name: string
  linux_user: string
  linux_uid: number
  image_source: string
  image: string
  cpu_millis: number
  mem_bytes: number
  pids_limit: number
  repo_url?: string
  base_branch?: string
  app_port?: number
  created_at: string
}

export interface Sandbox {
  id: string
  project: string
  slug: string
  status: string
  pod: string
  branch?: string
  preview_url?: string
  // drift says the sandbox runs from an older state of its project; the
  // reasons are image, limits, app_port, env, spec or unknown (ADR 0034).
  drift: boolean
  drift_reasons?: string[]
  created_at: string
}

export interface PushRequest {
  id: string
  sandbox: string
  branch: string
  repo: string
  remote_branch: string
  state: string
  detail: string
  comment?: string
  bundle_bytes: number
  agent_tip?: string
  signed_tip?: string
  commits: number
  paths: number
  symlinks: number
  sensitive: string[] | null
  created_at: string
  updated_at: string
}

export interface Custody {
  committer_name?: string
  committer_email?: string
  signing_key?: string
  sensitive: string[]
  default: boolean
}

export interface Entry {
  name: string
  type: 'file' | 'dir' | 'symlink' | 'other'
  size: number
  mode: number
  mtime: number
}

export interface Enabled {
  block: string
  tag: string
  host: string
  port: number
  user?: string
  database?: string
}

export interface Block {
  block: string
  profile: string
  tags: string[]
}

export interface Service {
  block: string
  tag: string
  address: string
  port: number
  state: string
  version?: string
}

export interface AuditEvent {
  seq: number
  ts: string
  actor: string
  sandbox_id?: string
  tool: string
  args: string
  result: string
  detail?: string
  hash: string
}

export const enc = encodeURIComponent

export function sandboxPath(project: string, sandbox: string) {
  return `/v1/projects/${enc(project)}/sandboxes/${enc(sandbox)}`
}

// Base64 helpers for file contents, which JSON carries as base64.
export function b64ToBytes(b64: string): Uint8Array {
  const bin = atob(b64)
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

export function bytesToB64(bytes: Uint8Array): string {
  let bin = ''
  for (let i = 0; i < bytes.length; i += 0x8000) {
    bin += String.fromCharCode(...bytes.subarray(i, i + 0x8000))
  }
  return btoa(bin)
}
