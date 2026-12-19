<script setup lang="ts">
// The mini-MR: a project's push requests, the diff of one in review as
// plain text, and approve (with step-up) or request changes. Everything
// here except the owner's own input comes from a sandbox: it is shown as
// text only, never as HTML (invariant 11).
import { computed, onMounted, reactive, ref } from 'vue'
import { get, getText, post, withStepUp, csrfToken, enc, type Custody, type Project, type PushRequest } from '../api'
import { stepUp, sha256Hex } from '../webauthn'
import { navigate } from '../router'

const props = defineProps<{ project: string }>()
const proj = ref<Project | null>(null)
const pushes = ref<PushRequest[]>([])
const custody = ref<Custody | null>(null)
const err = ref('')
const busy = ref('')
const open = ref<PushRequest | null>(null)
const diff = ref<{ text: string; truncated: boolean } | null>(null)
const comment = ref('')
const base = computed(() => `/v1/projects/${enc(props.project)}`)

async function load() {
  try {
    const all = await get<Project[]>('/v1/projects')
    proj.value = all.find((p) => p.slug === props.project) ?? null
    pushes.value = await get<PushRequest[]>(`${base.value}/pushes`)
    custody.value = await get<Custody>(`${base.value}/custody`)
    if (open.value) open.value = pushes.value.find((p) => p.id === open.value!.id) ?? null
  } catch (e) {
    err.value = e instanceof Error ? e.message : String(e)
  }
}
onMounted(load)

async function run(label: string, fn: () => Promise<unknown>) {
  busy.value = label
  err.value = ''
  try {
    await fn()
  } catch (e) {
    err.value = `${label}: ${e instanceof Error ? e.message : e}`
  } finally {
    busy.value = ''
    await load()
  }
}

async function show(p: PushRequest) {
  open.value = p
  diff.value = null
  comment.value = ''
  if (p.state !== 'review') return
  try {
    diff.value = await getText(`${base.value}/pushes/${enc(p.id)}/diff`)
  } catch (e) {
    err.value = `diff: ${e instanceof Error ? e.message : e}`
  }
}

// approve binds the step-up to the request and the re-signed tip shown.
function approve(p: PushRequest) {
  return run(`approve ${p.id}`, async () => {
    if (!proj.value || !p.signed_tip) throw new Error('nothing to approve')
    const token = await stepUp(`push_approve:${proj.value.id}:${p.id}:${p.signed_tip}`, csrfToken())
    await withStepUp('POST', `${base.value}/pushes/${enc(p.id)}/approve`, token)
    diff.value = null
  })
}

function requestChanges(p: PushRequest) {
  return run(`changes ${p.id}`, async () => {
    await post(`${base.value}/pushes/${enc(p.id)}/changes`, { comment: comment.value })
    diff.value = null
  })
}

const form = reactive({ name: '', email: '', sensitive: '', useDefault: false, show: false })
function editCustody() {
  const c = custody.value
  form.name = c?.committer_name ?? ''
  form.email = c?.committer_email ?? ''
  form.sensitive = c && !c.default ? c.sensitive.join('\n') : ''
  form.useDefault = !!c?.default
  form.show = true
}

// saveCustody binds the step-up to the exact body it sends.
function saveCustody() {
  return run('custody', async () => {
    if (!proj.value) throw new Error('no project')
    const req: Record<string, unknown> = { committer_name: form.name, committer_email: form.email }
    const list = form.sensitive.split('\n').map((l) => l.trim()).filter(Boolean)
    if (form.useDefault) req.default_sensitive = true
    else if (list.length) req.sensitive = list
    const body = JSON.stringify(req)
    const token = await stepUp(`custody:${proj.value.id}:${await sha256Hex(body)}`, csrfToken())
    await withStepUp('PUT', `${base.value}/custody`, token, body)
    form.show = false
  })
}

const short = (sha?: string) => (sha ? sha.slice(0, 12) : '')
</script>

<template>
  <div class="row" style="justify-content: space-between">
    <h1>Push requests <span class="muted mono">{{ project }}</span></h1>
    <a @click="navigate('/projects')">Back to projects</a>
  </div>
  <p v-if="busy" class="muted">{{ busy }}…</p>
  <p v-if="err" class="error">{{ err }}</p>

  <div class="card">
    <h2>Custody</h2>
    <p v-if="custody && !custody.signing_key" class="muted">Not set up yet: set the committer to create the signing key.</p>
    <p v-if="custody?.committer_email" class="mono">{{ custody.committer_name }} &lt;{{ custody.committer_email }}&gt;</p>
    <p v-if="custody?.signing_key" class="mono" style="word-break: break-all">{{ custody.signing_key }}</p>
    <p v-if="custody" class="muted">
      Sensitive paths{{ custody.default ? ' (default)' : '' }}: <span class="mono">{{ custody.sensitive.join(', ') }}</span>
    </p>
    <button v-if="!form.show" @click="editCustody">Change (needs your passkey)</button>
    <template v-else>
      <label><span>Committer name</span><input v-model="form.name" /></label>
      <label><span>Committer e-mail</span><input v-model="form.email" size="40" /></label>
      <label><span>Default sensitive paths</span><input v-model="form.useDefault" type="checkbox" /></label>
      <label v-if="!form.useDefault"><span>Sensitive paths (one per line; empty keeps the list)</span>
        <textarea v-model="form.sensitive" rows="6"></textarea></label>
      <div class="row">
        <button class="primary" :disabled="!!busy" @click="saveCustody">Save with passkey</button>
        <button @click="form.show = false">Cancel</button>
      </div>
    </template>
  </div>

  <div class="card">
    <table>
      <thead><tr><th>Request</th><th>Sandbox</th><th>Branch</th><th>State</th><th>Commits</th><th>Sensitive</th><th>Updated</th></tr></thead>
      <tbody>
        <tr v-for="p in pushes" :key="p.id" :class="{ active: open?.id === p.id }">
          <td><a class="mono" @click="show(p)">{{ p.id }}</a></td>
          <td class="mono">{{ p.sandbox }}</td>
          <td class="mono">{{ p.branch }} → {{ p.remote_branch }}</td>
          <td :class="p.state === 'pushed' || p.state === 'up_to_date' ? 'status-running' : p.state === 'review' ? '' : 'status-failed'">{{ p.state }}</td>
          <td>{{ p.commits }}</td>
          <td class="mono">{{ (p.sensitive ?? []).join(', ') }}</td>
          <td class="mono">{{ p.updated_at.replace('T', ' ').slice(0, 19) }}</td>
        </tr>
      </tbody>
    </table>
    <p v-if="!pushes.length" class="muted">No push requests yet. Agents ask for one with the MCP tool push_request.</p>
  </div>

  <div v-if="open" class="card">
    <h2>{{ open.id }} <span class="muted">{{ open.state }}</span></h2>
    <p>{{ open.detail }}</p>
    <p v-if="open.comment" class="muted">Your comment: {{ open.comment }}</p>
    <p class="mono">agent tip {{ short(open.agent_tip) }} · re-signed tip {{ short(open.signed_tip) }} · {{ open.paths }} paths · {{ open.symlinks }} symlinks</p>
    <template v-if="open.state === 'review'">
      <p v-if="diff?.truncated" class="error">The diff is truncated.</p>
      <pre class="mono" style="max-height: 60vh; overflow: auto; white-space: pre; background: #f6f6f6; padding: .6rem">{{ diff?.text ?? 'loading…' }}</pre>
      <p class="muted">Approving pushes exactly re-signed tip <span class="mono">{{ open.signed_tip }}</span> to {{ open.remote_branch }}.</p>
      <div class="row">
        <button class="primary" :disabled="!!busy" @click="approve(open)">Approve with passkey</button>
        <input v-model="comment" placeholder="what should change" size="40" maxlength="2000" />
        <button :disabled="!!busy || !comment" @click="requestChanges(open)">Request changes</button>
      </div>
    </template>
  </div>
</template>
