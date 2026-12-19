<script setup lang="ts">
// A project's whole ceiling as one YAML document (ADR 0034). "Compare" is
// a dry run; "Apply" needs a passkey step-up bound to the exact text.
// Everything shown here is text, never HTML (invariant 11).
import { computed, onMounted, ref } from 'vue'
import { get, getConfig, applyConfig, csrfToken, enc, type ConfigApplied, type Project } from '../api'
import { stepUp, sha256Hex } from '../webauthn'
import { navigate } from '../router'
import Monaco from '../components/Monaco.vue'

const props = defineProps<{ project: string }>()
const proj = ref<Project | null>(null)
const yaml = ref('')
const revision = ref('')
const loaded = ref(false)
const dirty = ref(false)
const editor = ref<InstanceType<typeof Monaco>>()
const busy = ref('')
const err = ref('')
const result = ref<ConfigApplied | null>(null)

// A refused document comes back as "path: message; path: message": show one
// error per line.
const errLines = computed(() => err.value.split('; ').filter(Boolean))

async function load() {
  err.value = ''
  try {
    const all = await get<Project[]>('/v1/projects')
    proj.value = all.find((p) => p.slug === props.project) ?? null
    const c = await getConfig(props.project)
    yaml.value = c.yaml
    revision.value = c.revision
    loaded.value = true
  } catch (e) {
    err.value = e instanceof Error ? e.message : String(e)
  }
}
onMounted(load)

function current(): string {
  return editor.value?.value() ?? yaml.value
}

async function run(label: string, fn: () => Promise<void>) {
  busy.value = label
  err.value = ''
  try {
    await fn()
  } catch (e) {
    err.value = e instanceof Error ? e.message : String(e)
  } finally {
    busy.value = ''
  }
}

function compare() {
  return run('compare', async () => {
    result.value = await applyConfig(props.project, current(), revision.value, true)
  })
}

function apply() {
  return run('apply', async () => {
    if (!proj.value) throw new Error('project not found')
    const body = current()
    const token = await stepUp(`config:${proj.value.id}:${await sha256Hex(body)}`, csrfToken())
    result.value = await applyConfig(props.project, body, revision.value, false, token)
    // Show the canonical form and the new revision.
    await load()
  })
}
</script>

<template>
  <div class="row" style="justify-content: space-between">
    <h1><a @click="navigate('/projects')">{{ project }}</a> / config</h1>
    <button @click="load">Reload</button>
  </div>
  <p class="muted">
    The project's ceiling as one YAML document. Reference: docs/reference/project-config. Revision
    <span class="mono">{{ revision.slice(0, 12) }}</span>. Sandboxes that exist keep what they were made with.
  </p>
  <div v-if="errLines.length" class="error">
    <div v-for="(l, i) in errLines" :key="i">{{ l }}</div>
  </div>
  <Monaco v-if="loaded" ref="editor" :value="yaml" path="config.yaml" @dirty="dirty = $event" @save="apply" />
  <div class="row" style="margin-top: .6rem">
    <button :disabled="!!busy || !loaded" @click="compare">Compare</button>
    <button class="primary" :disabled="!!busy || !loaded" @click="apply">Apply (passkey)</button>
    <span v-if="busy" class="muted">{{ busy }}…</span>
    <span v-if="dirty" class="muted">unsaved changes</span>
  </div>
  <div v-if="result" class="card">
    <h2>{{ result.no_changes ? 'No changes' : result.dry_run ? 'Would change' : 'Changed' }}</h2>
    <pre v-if="result.changes.length" class="mono">{{ result.changes.map((c) => `${c.path}: ${JSON.stringify(c.old)} -> ${JSON.stringify(c.new)}`).join('\n') }}</pre>
  </div>
</template>
