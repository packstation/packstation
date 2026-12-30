// domutils 4 without the functions that moved to domhandler. The search of the site (cheerio) still expects them here.
// Remove this directory when cheerio uses domutils 4.
const { hasChildren, isCDATA, isComment, isDocument, isTag, isText } = require('domhandler');

module.exports = { ...require('domutils-4'), hasChildren, isCDATA, isComment, isDocument, isTag, isText };
