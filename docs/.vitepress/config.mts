import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { defineConfig } from 'vitepress'

// docs/plan/ is the internal (Dutch) planning and stays off the site.
const docsDir = join(__dirname, '..')

// adrSidebar lists docs/adr/NNNN-*.md by the title on their first line.
function adrSidebar() {
  return readdirSync(join(docsDir, 'adr'))
    .filter((f) => /^\d{4}-.*\.md$/.test(f))
    .sort()
    .map((f) => {
      const first = readFileSync(join(docsDir, 'adr', f), 'utf8').split('\n')[0]
      return { text: first.replace(/^#\s*/, ''), link: `/adr/${f.replace(/\.md$/, '')}` }
    })
}

export default defineConfig({
  title: 'wsm',
  description: 'Self-hosted, isolated development sandboxes for AI coding agents',
  base: '/wsm/',
  srcExclude: ['plan/**'],
  cleanUrls: true,
  lastUpdated: true,
  head: [['meta', { name: 'theme-color', content: '#3c8772' }]],
  themeConfig: {
    nav: [
      { text: 'Guide', link: '/guide/introduction' },
      { text: 'Reference', link: '/reference/cli' },
      { text: 'Security', link: '/security' },
      { text: 'Decisions', link: '/adr/' },
    ],
    sidebar: {
      '/adr/': [{ text: 'Architecture decisions', link: '/adr/', items: adrSidebar() }],
      '/': [
        {
          text: 'Guide',
          items: [
            { text: 'Introduction', link: '/guide/introduction' },
            { text: 'Install', link: '/guide/install' },
            { text: 'Domains and TLS', link: '/guide/domains-and-tls' },
            { text: 'First project', link: '/guide/first-project' },
            { text: 'Paperclip', link: '/guide/paperclip' },
            { text: 'Dashboard and previews', link: '/dashboard' },
            { text: 'Agents and MCP', link: '/guide/agents' },
            { text: 'Admin MCP', link: '/guide/admin-mcp' },
            { text: 'Services', link: '/guide/services' },
            { text: 'Workspace images', link: '/guide/images' },
            { text: 'Troubleshooting', link: '/guide/troubleshooting' },
          ],
        },
        {
          text: 'Reference',
          items: [
            { text: 'CLI', link: '/reference/cli' },
            { text: 'Configuration', link: '/reference/config' },
            { text: 'Project config', link: '/reference/project-config' },
            { text: 'MCP tools', link: '/reference/mcp' },
          ],
        },
        { text: 'Security model', link: '/security' },
        { text: 'Architecture decisions', link: '/adr/' },
      ],
    },
    search: { provider: 'local' },
    socialLinks: [{ icon: 'github', link: 'https://github.com/JCombee/wsm' }],
    editLink: {
      pattern: 'https://github.com/JCombee/wsm/edit/main/docs/:path',
      text: 'Edit this page on GitHub',
    },
    outline: 'deep',
  },
})
