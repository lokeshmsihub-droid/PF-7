#!/usr/bin/env node
/**
 * JavaScript & TypeScript AST Extraction Bridge.
 * Uses Babel Parser to generate ESTree-compliant AST with exact source locations.
 */
const fs = require('fs');
const path = require('path');

let babelParser;
const possibleBabelPaths = [
  path.resolve(__dirname, '../../../../frontend/node_modules/@babel/parser'),
  path.resolve(__dirname, '../../../frontend/node_modules/@babel/parser'),
  '@babel/parser'
];

for (const p of possibleBabelPaths) {
  try {
    babelParser = require(p);
    break;
  } catch (e) {}
}

if (!babelParser) {
  process.stderr.write("Error: @babel/parser could not be loaded.\n");
  process.exit(1);
}

function parseCode(sourceCode, filename) {
  try {
    const isTS = filename.endsWith('.ts') || filename.endsWith('.tsx');
    const isJSX = filename.endsWith('.jsx') || filename.endsWith('.tsx') || isTS;
    const plugins = ['decorators-legacy', 'classProperties', 'objectRestSpread', 'asyncGenerators'];
    if (isTS) plugins.push('typescript');
    if (isJSX) plugins.push('jsx');

    const ast = babelParser.parse(sourceCode, {
      sourceType: 'module',
      tokens: true,
      plugins: plugins,
      ranges: true,
      errorRecovery: true
    });
    return { success: true, ast: ast.program };
  } catch (err) {
    return { success: false, error: err.message };
  }
}

const targetFile = process.argv[2];
if (!targetFile) {
  process.stderr.write("Usage: node js_parser_bridge.js <filepath>\n");
  process.exit(1);
}

try {
  const content = fs.readFileSync(targetFile, 'utf8');
  const result = parseCode(content, targetFile);
  process.stdout.write(JSON.stringify(result));
} catch (e) {
  process.stderr.write(e.message + "\n");
  process.exit(1);
}
