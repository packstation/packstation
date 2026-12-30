// @ts-check
const section = (label, items) => ({ type: 'category', label, collapsible: false, items });

/** @type {import('@docusaurus/plugin-content-docs').SidebarsConfig} */
export default {
  docs: [
    { type: 'doc', id: 'README', label: 'Overview' },
    section('Set up', ['getting-started', 'deployment', 'kubernetes', 'compose', 'closed-networks', 'configuration', 'sign-in', 'workers', 'custom-scanners']),
    section('Use', ['uploads', 'files', 'release-queue', 'downloads']),
    section('Administer', ['roles', 'policy', 'compliance-form', 'audit-events', 'monitoring', 'backup', 'debugging', 'trust', 'security']),
    section('Develop', ['architecture', 'development', 'api']),
  ],
};
