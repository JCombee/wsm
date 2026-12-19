<script setup lang="ts">
// The overview: per project how everything is connected and what really
// runs (ADR 0034). Everything is rendered as text, with the state as a word
// next to its colour; nothing from a sandbox is ever rendered as HTML
// (invariant 11). It refreshes every 10 seconds while the tab is visible.
import { onBeforeUnmount, onMounted, ref } from 'vue'
import { get, enc, type Overview } from '../api'
import { navigate } from '../router'

const ov = ref<Overview | null>(null)
const err = ref('')
const loading = ref(false)
const updated = ref('')
let timer: ReturnType<typeof setInterval> | undefined

async function load() {
  if (loading.value) return
  loading.value = true
  try {
    ov.value = await get<Overview>('/v1/overview')
    err.value = ''
    updated.value = new Date().toLocaleTimeString()
  } catch (e) {
    err.value = e instanceof Error ? e.message : String(e)
  } finally {
    loading.value = false
  }
}

function tick() {
  if (document.visibilityState === 'visible') load()
}

onMounted(() => {
  load()
  timer = setInterval(tick, 10000)
  document.addEventListener('visibilitychange', tick)
})
onBeforeUnmount(() => {
  clearInterval(timer)
  document.removeEventListener('visibilitychange', tick)
})

// tone maps a state word to one of five colour classes. The word itself is
// always shown too.
function tone(state: string): string {
  switch (state) {
    case 'running':
    case 'active':
    case 'ready':
    case 'present':
      return 'ok'
    case 'created':
    case 'stopped':
    case 'exited':
    case 'inactive':
    case 'configured':
    case 'initialized':
    case 'paused':
      return 'idle'
    case 'failed':
    case 'error':
    case 'dead':
    case 'degraded':
    case 'down':
    case 'missing':
      return 'bad'
    default:
      return 'unknown'
  }
}
</script>

<template>
  <div class="row" style="justify-content: space-between">
    <h1>Overview</h1>
    <div class="row">
      <span class="muted">{{ updated ? `updated ${updated}` : '' }}</span>
      <button :disabled="loading" @click="load">Refresh</button>
    </div>
  </div>
  <p v-if="err" class="error">{{ err }}</p>
  <p v-else-if="!ov" class="muted">loading…</p>
  <p v-else-if="!ov.projects.length" class="muted">No projects yet.</p>

  <div v-for="p in ov?.projects ?? []" :key="p.slug" class="card">
    <h2>
      <a @click="navigate(`/projects`)">{{ p.name }}</a> <span class="muted mono">{{ p.slug }}</span>
    </h2>
    <ul class="tree">
      <li>
        Image <span class="mono">{{ p.image.ref }}</span>:
        <span v-if="p.image.unavailable" class="st unknown">unavailable ({{ p.image.unavailable }})</span>
        <span v-else-if="p.image.present" class="st ok">present</span>
        <span v-else class="st bad">not present (run "wsm project image {{ p.slug }}")</span>
      </li>
      <li>
        Sandboxes {{ p.sandbox_count }} of at most {{ p.max_sandboxes }}
        <template v-if="p.app_port"> · app port {{ p.app_port }}</template>
        <template v-if="p.repo">
          · repository <span class="mono">{{ p.repo.url }}</span> ({{ p.repo.branch }}), mirror
          {{ p.repo.mirror_present ? 'present' : 'not made yet' }}, custody {{ p.custody ? 'set up' : 'not set up' }}
        </template>
      </li>

      <li>
        Control room
        <template v-if="!p.control_room"><span class="st idle">none</span></template>
        <template v-else>
          · pod {{ p.control_room.pod_enabled ? 'enabled' : 'not enabled' }} · tenant socket
          {{ p.control_room.tenant_socket_open ? 'open' : 'closed' }}
          <template v-if="p.control_room.board_url">
            · board <a :href="p.control_room.board_url" target="_blank" rel="noopener noreferrer">{{ p.control_room.board_url }}</a>
          </template>
          <span v-if="p.control_room.unavailable" class="st unknown"> · units unavailable ({{ p.control_room.unavailable }})</span>
          <ul class="tree">
            <li v-for="u in p.control_room.units ?? []" :key="u.name">
              <span class="mono">{{ u.name }}</span>
              <span :class="['st', tone(u.active_state)]"> {{ u.active_state }}/{{ u.sub_state }}</span>
              <span v-if="u.result && u.result !== 'success'" class="st bad"> result {{ u.result }}</span>
              <span v-if="u.since" class="muted"> since {{ u.since }}</span>
            </li>
          </ul>
        </template>
      </li>

      <li>
        Sandboxes
        <span v-if="!p.sandboxes.length" class="st idle">none</span>
        <ul class="tree">
          <li v-for="s in p.sandboxes" :key="s.slug">
            <a @click="navigate(`/p/${enc(p.slug)}/s/${enc(s.slug)}`)">{{ s.slug }}</a>
            <span class="muted"> ({{ s.origin }})</span>
            · database <span :class="['st', tone(s.status)]">{{ s.status }}</span>
            · pod <span :class="['st', tone(s.pod.state)]">{{ s.pod.state }}</span>
            <span v-if="s.pod.unavailable" class="muted"> ({{ s.pod.unavailable }})</span>
            <span v-if="s.drift" class="st bad"> · drift: {{ (s.drift_reasons ?? []).join(', ') }}</span>
            <template v-if="s.preview_url">
              · <a :href="s.preview_url" target="_blank" rel="noopener noreferrer">preview</a>
            </template>
            <ul v-if="s.pod.containers?.length" class="tree">
              <li v-for="c in s.pod.containers" :key="c.name">
                <span class="mono">{{ c.name }}</span>
                <span :class="['st', tone(c.state)]"> {{ c.state }}</span>
                <span v-if="c.state === 'exited'" class="muted"> exit code {{ c.exit_code }}</span>
                <span v-if="c.started_at" class="muted"> since {{ c.started_at }}</span>
              </li>
            </ul>
            <ul v-if="p.services.some((b) => b.used_by.includes(s.slug))" class="tree">
              <li v-for="b in p.services.filter((b) => b.used_by.includes(s.slug))" :key="b.block">
                uses <span class="mono">{{ b.block }}</span>
              </li>
            </ul>
          </li>
        </ul>
      </li>

      <li>
        Services allowed
        <span v-if="p.services_unavailable" class="st unknown"> · state unavailable ({{ p.services_unavailable }})</span>
        <span v-if="!p.services.length" class="st idle">none</span>
        <ul class="tree">
          <li v-for="b in p.services" :key="b.block">
            <span class="mono">{{ b.block }}</span> ({{ b.profile }})
            <span v-if="!b.instances.length" class="muted"> runs inside each sandbox</span>
            <span v-for="i in b.instances" :key="i.tag">
              · tag {{ i.tag }}
              <template v-if="i.port"><span class="mono">{{ i.address }}:{{ i.port }}</span></template>
              <span :class="['st', tone(i.state)]"> {{ i.state }}</span>
            </span>
            <span v-if="b.used_by.length" class="muted"> · used by {{ b.used_by.join(', ') }}</span>
          </li>
        </ul>
      </li>
    </ul>
  </div>
</template>

<style scoped>
.tree { list-style: none; margin: .2rem 0 .2rem .4rem; padding-left: .9rem; border-left: 1px solid var(--line); }
.tree li { margin: .25rem 0; }
.st.ok { color: var(--ok); }
.st.bad { color: var(--bad); }
.st.idle { color: var(--muted, #888); }
.st.unknown { color: #b7791f; }
</style>
