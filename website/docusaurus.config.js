// @ts-check
import fs from 'node:fs';
import path from 'node:path';
import versions from './versions.json';

const repo = 'https://github.com/packstation/packstation';
const docs = path.resolve(__dirname, '../docs');

// The pages in docs/ are also read on GitHub. Two things are written differently there.

// "> [!NOTE]" becomes a note of the site.
function callouts() {
  const walk = (node) => {
    for (const child of node.children ?? []) walk(child);
    if (node.type !== 'blockquote') return;
    const first = node.children[0]?.children?.[0];
    const match = first?.type === 'text' && /^\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*/.exec(first.value);
    if (!match) return;
    first.value = first.value.slice(match[0].length);
    node.type = 'containerDirective';
    node.name = { NOTE: 'note', TIP: 'tip', IMPORTANT: 'info', WARNING: 'warning', CAUTION: 'danger' }[match[1]];
    node.attributes = {};
    const title = match[1][0] + match[1].slice(1).toLowerCase();
    node.children.unshift({ type: 'paragraph', data: { directiveLabel: true }, children: [{ type: 'text', value: title }] });
  };
  return walk;
}

// A link to a file outside docs/ goes to the repository.
function repositoryLinks() {
  const walk = (node, dir) => {
    for (const child of node.children ?? []) walk(child, dir);
    if (node.type !== 'link' || !node.url.startsWith('../')) return;
    const target = path.relative(path.dirname(docs), path.resolve(dir, node.url));
    node.url = `${repo}/blob/main/${target}`;
  };
  return (tree, file) => walk(tree, path.dirname(file.path));
}

// llms.txt lists the pages of the latest release for language models, see https://llmstxt.org: the sidebar, with the first
// sentence of each page.
// The links go to the Markdown files.
function llms() {
  const copy = `versioned_docs/version-${versions[0]}`;
  const { docs: sidebar } = JSON.parse(fs.readFileSync(path.join(__dirname, `versioned_sidebars/version-${versions[0]}-sidebars.json`), 'utf8'));
  const raw = repo.replace('github.com', 'raw.githubusercontent.com') + `/main/website/${copy}`;
  const entry = (item) => {
    const id = item.id ?? item;
    const text = fs.readFileSync(path.join(__dirname, copy, `${id}.md`), 'utf8');
    const title = item.label ?? /^# (.+)$/m.exec(text)[1];
    const paragraph = text.split(/\n{2,}/).find((p) => /^[A-Z`]/.test(p)) ?? '';
    const sentence = /^.*?[.:](?=\s|$)/s.exec(paragraph)?.[0] ?? '';
    return `- [${title}](${raw}/${id}.md): ${sentence.replace(/\[([^\]]+)\]\([^)]+\)/g, '$1').replace(/\s+/g, ' ')}`;
  };
  return {
    name: 'llms',
    async postBuild({ outDir, siteConfig }) {
      const parts = sidebar.map((s) => (s.items ? `\n## ${s.label}\n\n${s.items.map(entry).join('\n')}` : entry(s)));
      fs.writeFileSync(path.join(outDir, 'llms.txt'), `# ${siteConfig.title}\n\n> ${siteConfig.tagline}\n\n${parts.join('\n')}\n`);
    },
  };
}

// One code theme for light and dark: the colours are variables in src/custom.css.
const codeTheme = {
  plain: { color: 'var(--text)', backgroundColor: 'var(--paper-2)' },
  styles: [
    { types: ['comment', 'prolog'], style: { color: 'var(--muted)' } },
    { types: ['string', 'attr-value', 'url'], style: { color: 'var(--code-string)' } },
    { types: ['number', 'boolean'], style: { color: 'var(--code-number)' } },
    { types: ['property', 'attr-name', 'atrule', 'tag', 'key', 'function'], style: { color: 'var(--accent-ink)' } },
    { types: ['punctuation', 'operator'], style: { color: 'var(--muted)' } },
  ],
};

/** @type {import('@docusaurus/types').Config} */
export default {
  title: 'Packstation',
  tagline: 'A secure file gateway.',
  favicon: 'logo.svg',
  url: 'https://packstation.github.io',
  baseUrl: '/packstation/',
  organizationName: 'packstation',
  projectName: 'packstation',
  // Without this, the default styles win over src/custom.css when they are built for older browsers.
  future: { v4: { removeLegacyPostBuildHeadAttribute: true, useCssCascadeLayers: false }, faster: true },

  onBrokenLinks: 'throw',
  onBrokenAnchors: 'throw',
  markdown: { format: 'detect', hooks: { onBrokenMarkdownLinks: 'throw' } },

  presets: [
    [
      'classic',
      /** @type {import('@docusaurus/preset-classic').Options} */
      ({
        docs: {
          path: '../docs',
          routeBasePath: '/',
          sidebarPath: './sidebars.js',
          // docs/ is the next release. scripts/docs-version.sh copies the guides of a release.
          versions: { current: { label: 'Next', noIndex: true } },
          editUrl: ({ version, docPath }) => `${repo}/edit/main/${version === 'current' ? 'docs' : `website/versioned_docs/version-${version}`}/${docPath}`,
          beforeDefaultRemarkPlugins: [callouts, repositoryLinks],
        },
        blog: false,
        theme: { customCss: './src/custom.css' },
      }),
    ],
  ],

  plugins: [llms],

  themes: [
    [
      '@easyops-cn/docusaurus-search-local',
      // forceIgnoreNoIndex: the search also finds the guides for the next release, which search engines leave out.
      { hashed: true, docsDir: '../docs', docsRouteBasePath: '/', indexBlog: false, highlightSearchTermsOnTargetPage: true, forceIgnoreNoIndex: true },
    ],
  ],

  themeConfig:
    /** @type {import('@docusaurus/preset-classic').ThemeConfig} */
    ({
      colorMode: { respectPrefersColorScheme: true },
      navbar: {
        title: 'Packstation',
        logo: { alt: '', src: 'logo.svg', width: 24, height: 24 },
        items: [
          { type: 'docsVersionDropdown', position: 'right' },
          { href: repo, label: 'GitHub', position: 'right' },
        ],
      },
      prism: { theme: codeTheme, darkTheme: codeTheme, additionalLanguages: ['bash', 'json', 'yaml', 'nginx'] },
    }),
};
