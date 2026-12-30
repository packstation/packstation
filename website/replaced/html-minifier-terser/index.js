// Docusaurus loads html-minifier-terser, but this site uses the minifier of @docusaurus/faster instead. There is no version without
// known vulnerabilities. Remove this directory when Docusaurus no longer needs the package.
exports.minify = () => {
  throw new Error('html-minifier-terser is not installed, see website/replaced');
};
