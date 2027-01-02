// @ts-check
const section = (label, items) => ({ type: 'category', label, collapsible: false, items });

/** @type {import('@docusaurus/plugin-content-docs').SidebarsConfig} */
export default {
  docs: [
    { type: 'doc', id: 'README', label: 'Overview' },
    section('Getting started', ['getting-started']),
    section('Installation', ['deployment', 'kubernetes', 'compose', 'podman', 'reverse-proxy', 'database', 'closed-networks']),
    section('Sign-in', ['sign-in', 'openid-connect', 'keycloak', 'entra-id', 'dex', 'several-providers', 'ldap', 'local-users', 'change-provider']),
    section('Users and roles', ['roles', 'groups', 'service-accounts', 'block-users']),
    section('Files', ['uploads', 'my-parcels', 'downloads', 'shipments']),
    section('Policy and scanning', ['policy', 'forms', 'workers', 'clamav', 'custom-scanners']),
    section('Operations', ['backup', 'update', 'monitoring', 'audit-events', 'debugging', 'ca', 'after-a-compromise']),
    section('Reference', ['configuration', 'commands', 'limitations', 'api', 'architecture', 'trust']),
    section('Project', ['development', 'security']),
  ],
};
