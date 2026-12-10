/*
 * SonarQube SBOM Visualization Plugin
 * Copyright (C) 2024-present Mathias Conradt
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * ---
 * This file is a derivative work of CycloneDX Sunshine:
 *   https://github.com/CycloneDX/Sunshine
 *
 * Original Python implementation copyright (c) OWASP Foundation.
 * All Rights Reserved. Licensed under the Apache License, Version 2.0.
 *
 * The visualization algorithms (CycloneDX parsing, sunburst chart data
 * construction, severity mapping, dependency graph traversal) were ported
 * from Python to JavaScript. The original logic and data structures are
 * preserved; adaptations were made for the SonarQube plugin environment.
 */

// Bootstrap base URL from current page URL pattern; overridden by sonar.core.serverBaseURL after first fetch
let _baseUrl = (function () {
  const path = globalThis.location.pathname;
  const markers = ['/administration/extension/', '/admin/extension/', '/project/extension/', '/portfolio/extension/'];
  for (const marker of markers) {
    const idx = path.indexOf(marker);
    if (idx !== -1) return path.substring(0, idx);
  }
  return '';
}());

function getBaseUrl() { return _baseUrl; }

function resolveBaseUrl() {
  return fetch(_baseUrl + '/api/settings/values?keys=sonar.core.serverBaseURL', {
    headers: { 'X-Requested-With': 'XMLHttpRequest' }
  })
    .then(function (r) { return r.json(); })
    .then(function (data) {
      const setting = (data.settings || []).find(function (s) { return s.key === 'sonar.core.serverBaseURL'; });
      if (setting?.value && (setting.value.startsWith('http://') || setting.value.startsWith('https://'))) {
        const extracted = new URL(setting.value).pathname.replace(/\/$/, '');
        if (extracted) { _baseUrl = extracted; }  // only override if non-empty path (e.g. /e); root deployments return '' — keep URL-pattern result
      }
    })
    .catch(function () {});
}

function rowMatches(row, terms) {
  return terms.every(function (term, ci) {
    return !term || (row.search[ci] || '').includes(term);
  });
}

const _cdxSunshineProjectHandler = function (options) {
  const el = options.el;
  // S6582 — use optional chaining instead of a && a.b
  const projectKey = options.component?.key ||
    new URLSearchParams(globalThis.location.search).get('id');
  const qualifier = options.component?.qualifier || '';

  let injectedStyle = null;

  function injectStyles() {
    injectedStyle = document.createElement('style');
    injectedStyle.textContent = [
      /* theme palette — light by default, dark when SonarQube sets html[data-echoes-theme="dark"] */
      '.sbomviz, .sbomviz-notice {',
      '  --sv-panel: #fff; --sv-border: #ddd; --sv-title: #3e4357; --sv-muted: #666;',
      '  --sv-hint: #888; --sv-faint: #999; --sv-th-bg: #f5f5f5; --sv-cell-border: #e0e0e0;',
      '  --sv-row-alt: #fafafa; --sv-input-bg: #fff; --sv-input-border: #ccc;',
      '  --sv-hover: #e8f0fe; --sv-btn-hover: #f0f0f0; --sv-primary: #1C538E;',
      '  --sv-error-bg: #f8d7da; --sv-error-text: #721c24;',
      '  --sv-empty-bg: #fff8e1; --sv-empty-text: #5f4500; --sv-empty-border: #ffe8a3;',
      '  --sv-notice-bg: #d1ecf1; --sv-notice-text: #0c5460; --sv-license: #333;',
      '  --sv-spinner: #ccc; --sv-spinner-top: #888;',
      '  --sv-chart-border: #fff; --sv-tooltip-bg: #fff; --sv-tooltip-text: #666; }',
      'html[data-echoes-theme="dark"] .sbomviz, html[data-echoes-theme="dark"] .sbomviz-notice {',
      '  --sv-panel: #2a2f40; --sv-border: #3e4357; --sv-title: #e1e6f3; --sv-muted: #c5cddf;',
      '  --sv-hint: #a6adc2; --sv-faint: #a6adc2; --sv-th-bg: #3e4357; --sv-cell-border: #3e4357;',
      '  --sv-row-alt: #2f3446; --sv-input-bg: #1d212f; --sv-input-border: #637192;',
      '  --sv-hover: #3e4357; --sv-btn-hover: #3e4357; --sv-primary: #5d6cd0;',
      '  --sv-error-bg: rgba(253, 162, 155, .2); --sv-error-text: #fda29b;',
      '  --sv-empty-bg: rgba(250, 220, 121, .15); --sv-empty-text: #fef5d0; --sv-empty-border: rgba(250, 220, 121, .35);',
      '  --sv-notice-bg: rgba(143, 202, 234, .2); --sv-notice-text: #8fcaea; --sv-license: #c5cddf;',
      '  --sv-spinner: #637192; --sv-spinner-top: #c5cddf;',
      '  --sv-chart-border: #2a2f40; --sv-tooltip-bg: #1d212f; --sv-tooltip-text: #e1e6f3; }',
      /* layout — fills available height and scrolls vertically, no horizontal overflow */
      '.sbomviz { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;',
      '  box-sizing: border-box; width: 100%; overflow-x: hidden; }',
      '.sbomviz *, .sbomviz *::before, .sbomviz *::after { box-sizing: border-box; }',
      '.sbomviz-section { background: var(--sv-panel); border: 1px solid var(--sv-border); border-radius: 4px;',
      '  padding: 12px; margin-bottom: 16px; min-width: 0; }',
      '.sbomviz-title { color: var(--sv-title); margin: 16px 0 8px; font-size: 1.1em; font-weight: 600; }',
      '.sbomviz-loading { text-align: center; padding: 40px 0; color: var(--sv-muted); }',
      '.sbomviz-error { background: var(--sv-error-bg); color: var(--sv-error-text); border-radius: 4px; padding: 12px 16px; }',
      '.sbomviz-empty { background: var(--sv-empty-bg); color: var(--sv-empty-text); border: 1px solid var(--sv-empty-border);',
      '  border-radius: 4px; padding: 14px 18px; font-size: 14px; }',
      '.sv-hint { font-size: 11px; color: var(--sv-hint); margin: 4px 0 8px; }',
      '.sv-footer { font-size: 11px; color: var(--sv-faint); margin-top: 8px; }',
      /* chart — height relative to viewport so it fits without fixed overflow */
      '.sbomviz-chart { width: 100%; height: 60vh; min-height: 400px; }',
      /* table wrapper scrolls horizontally but outer section does not */
      '.sbomviz-tbl-wrap { overflow-x: auto; width: 100%; }',
      /* radio toggles */
      '.sbomviz-radio-group { margin: 8px 0 4px; }',
      '.sbomviz-radio-group label { margin-right: 24px; cursor: pointer; }',
      '.sbomviz-radio-group input { margin-right: 6px; cursor: pointer; }',
      /* badges */
      '.sv-badge { display: inline-block; padding: .2em .5em; font-size: .75em; font-weight: 700;',
      '  line-height: 1; text-align: center; white-space: nowrap; vertical-align: baseline;',
      '  border-radius: .375rem; color: #fff; margin: 1px; }',
      '.sv-critical { background: #a10a0a; }',
      '.sv-high     { background: #ff4633; }',
      '.sv-medium   { background: #ff9335; }',
      '.sv-low      { background: #fccd58; color: #333 !important; }',
      '.sv-info     { background: #7dd491; color: #333 !important; }',
      '.sv-transitive { background: #9fc5e8; color: #333 !important; }',
      '.sv-direct    { background: #4a9eff; color: #fff; }',
      '.sv-clean    { background: #bcbcbc; color: #333 !important; }',
      '.sv-license  { background: transparent; border: 1px solid var(--sv-license); color: var(--sv-license); }',
      '.sv-opaque   { opacity: 0.5; }',
      /* table */
      '.sbomviz-tbl { border-collapse: collapse; width: 100%; font-size: 13px; }',
      '.sbomviz-tbl th { background: var(--sv-th-bg); border: 1px solid var(--sv-border); padding: 6px 8px;',
      '  text-align: left; font-weight: 600; white-space: nowrap; }',
      '.sbomviz-tbl td { border: 1px solid var(--sv-cell-border); padding: 5px 8px; vertical-align: top; }',
      '.sbomviz-tbl tr:nth-child(even) td { background: var(--sv-row-alt); }',
      /* search row */
      '.sbomviz-tbl .sv-search-row th { background: var(--sv-panel); }',
      '.sbomviz-tbl .sv-search-row input { width: 100%; padding: 3px 6px; border: 1px solid var(--sv-input-border);',
      '  border-radius: 3px; font-size: 12px; box-sizing: border-box; background: var(--sv-input-bg); color: inherit; }',
      /* summary counters */
      '.sv-summary-cnt { display: inline-block; margin-right: 8px; }',
      /* pagination */
      '.sv-page-ctrl { margin: 8px 0; display: flex; gap: 4px; align-items: center; flex-wrap: wrap; }',
      '.sv-page-ctrl button { padding: 3px 10px; border: 1px solid var(--sv-input-border); background: var(--sv-input-bg);',
      '  color: inherit; border-radius: 3px; cursor: pointer; font-size: 12px; }',
      '.sv-page-ctrl button:hover { background: var(--sv-hover); }',
      '.sv-page-ctrl button:disabled { opacity: 0.5; cursor: default; }',
      '.sv-page-ctrl button.sv-active { background: var(--sv-primary); color: #fff; border-color: var(--sv-primary); }',
      '.sv-page-ctrl .sv-page-info { font-size: 12px; color: var(--sv-muted); margin-left: 4px; }',
      /* color legend */
      '.sv-legend { font-size: 12px; margin: 6px 0 12px; }',
      '.sv-legend span { margin-right: 14px; }',
      /* branch selector */
      '.sv-branch-bar { display: flex; align-items: center; gap: 8px; margin-bottom: 12px; font-size: 13px; }',
      '.sv-branch-bar label { font-weight: 600; color: var(--sv-title); }',
      '.sv-branch-bar select { padding: 4px 8px; border: 1px solid var(--sv-input-border); border-radius: 4px;',
      '  font-size: 13px; background: var(--sv-input-bg); color: inherit; cursor: pointer; }',
      '.sv-refresh-btn { margin-left: auto; padding: 4px 12px; font-size: 12px; cursor: pointer;',
      '  border: 1px solid var(--sv-input-border); border-radius: 4px; background: var(--sv-input-bg); color: var(--sv-title); }',
      '.sv-refresh-btn:hover { background: var(--sv-btn-hover); }',
      /* spinner */
      '.sv-spinner { display: inline-block; width: 13px; height: 13px; margin-left: 8px;',
      '  border: 2px solid var(--sv-spinner); border-top-color: var(--sv-spinner-top); border-radius: 50%;',
      '  animation: sv-spin 0.8s linear infinite; vertical-align: middle; }',
      '@keyframes sv-spin { to { transform: rotate(360deg); } }',
      /* chart section header row: legend left, timestamp right */
      '.sv-chart-header { display: flex; align-items: center; justify-content: space-between;',
      '  flex-wrap: wrap; gap: 8px; margin-bottom: 4px; }',
      '.sv-generated-at { font-size: 11px; color: var(--sv-faint); white-space: nowrap; }',
      '.sbomviz-notice { background: var(--sv-notice-bg); color: var(--sv-notice-text); border-radius: 4px;',
      '  padding: 14px 18px; font-size: 14px; margin: 16px; }'
    ].join('\n');
    document.head.appendChild(injectedStyle);
  }

  injectStyles();

  // Only available for projects (TRK), not portfolios (VW, SVW) or applications (APP)
  const PROJECT_QUALIFIERS = ['TRK', 'BRC'];
  if (qualifier && !PROJECT_QUALIFIERS.includes(qualifier)) {
    el.innerHTML = '<div class="sbomviz-notice">' +
      'SBOM Visualization is available for projects only. ' +
      'Navigate to a project to view the SBOM visualization.' +
      '</div>';
    return function () { el.innerHTML = ''; if (injectedStyle) injectedStyle.remove(); };
  }

  // CSS follows the theme on its own; echarts colors must be re-applied when the user switches theme
  const themeObserver = new MutationObserver(applyChartTheme);
  themeObserver.observe(document.documentElement, { attributes: true, attributeFilter: ['data-echoes-theme'] });

  // make the extension container itself scroll vertically and not overflow horizontally
  el.style.overflowY = 'auto';
  el.style.overflowX = 'hidden';
  el.style.padding   = '16px';
  el.innerHTML = '<div class="sbomviz"><div class="sbomviz-loading">Loading SBOM data… <span class="sv-spinner"></span></div></div>';

  // S7761 — use .dataset instead of setAttribute('data-...')
  // load bundled echarts (served from same origin — allowed by CSP script-src 'self')
  function loadEcharts() {
    if (globalThis.echarts) return Promise.resolve();
    return new Promise(function (resolve, reject) {
      const existing = document.querySelector('script[data-sbomviz-echarts]');
      if (existing) { existing.addEventListener('load', resolve); existing.addEventListener('error', reject); return; }
      const s = document.createElement('script');
      s.src = getBaseUrl() + '/static/cdxsunshine/echarts.min.js';
      s.dataset.sbomvizEcharts = '1';
      s.addEventListener('load', resolve);
      s.addEventListener('error', function () { reject(new Error('Failed to load echarts')); });
      document.head.appendChild(s);
    });
  }

  let selectedBranch = null;
  const NOT_ANALYZED_MESSAGE = 'This project has not been analyzed yet. Run a project analysis first, then refresh this page.';
  const NO_DEPENDENCY_SCAN_MESSAGE = 'No dependency scan data is available for this project branch yet. Run an analysis with dependency scanning enabled, then refresh this page.';

  function fetchSbomData(branch, noCache) {
    let url = getBaseUrl() + '/api/cdxsunshine/data?projectKey=' + encodeURIComponent(projectKey);
    if (branch) url += '&branch=' + encodeURIComponent(branch);
    if (noCache) url += '&noCache=true';
    return fetch(url, { headers: { 'X-Requested-With': 'XMLHttpRequest' } })
      .then(function (r) {
        return r.text().then(function (body) {
          let data = {};
          if (body) {
            try {
              data = JSON.parse(body);
            } catch (e) {
              throw new Error('Unexpected response from SBOM Visualization API: ' + e.message);
            }
          }
          if (!r.ok) {
            throw new Error(data.error || data.message || ('HTTP ' + r.status + ' from SBOM Visualization API.'));
          }
          return data;
        });
      });
  }

  function loadAndRender(branch, noCache) {
    const vizDiv = document.getElementById('sbomviz-viz');
    if (vizDiv) vizDiv.innerHTML = '<div class="sbomviz-loading">Loading SBOM data… <span class="sv-spinner"></span></div>';

    Promise.all([loadEcharts(), fetchSbomData(branch, noCache)])
      .then(function (results) {
        const data = results[1];
        if (vizDiv) {
          if (data.error) {
            vizDiv.innerHTML = '<div class="sbomviz-error"><strong>Error:</strong> ' + escHtml(data.error) + '</div>';
            return;
          }
          if (data.unavailable || !isRenderableSbom(data.sbom)) {
            vizDiv.innerHTML = emptyStateHtml(data.message || NO_DEPENDENCY_SCAN_MESSAGE);
            return;
          }
          return renderSunshine(vizDiv, data.sbom, projectKey, data.generatedAt || null, data.lastAnalysisDate || null, data.largeGraphLimits || null);
        }
      })
      .catch(function (e) {
        if (vizDiv) vizDiv.innerHTML = '<div class="sbomviz-error">Failed to load: ' + escHtml(e.message) + '</div>';
      });
  }

  // resolve authoritative base URL from sonar.core.serverBaseURL, then fetch branches
  // void — resolveBaseUrl swallows its own errors and the chain below ends with .catch
  // S9381 — flat chain: return the branches fetch instead of nesting it inside .then
  void resolveBaseUrl()
    .then(function () {
      return fetch(getBaseUrl() + '/api/cdxsunshine/branches?projectKey=' + encodeURIComponent(projectKey), {
        headers: { 'X-Requested-With': 'XMLHttpRequest' }
      });
    })
    .then(function (r) { return r.json(); })
    .then(function (data) {
      if (data.error) {
        el.innerHTML = '<div class="sbomviz"><div class="sbomviz-error"><strong>Error:</strong> ' + escHtml(data.error) + '</div></div>';
        return;
      }

      const branches = (data.branches || []).sort(function (a, b) {
        if (a.isMain) return -1;
        if (b.isMain) return 1;
        return a.name.localeCompare(b.name);
      });

      if (branches.length === 0) {
        el.innerHTML = '<div class="sbomviz">' + emptyStateHtml(NOT_ANALYZED_MESSAGE) + '</div>';
        return;
      }

      const defaultBranch = branches.find(function (b) { return b.isMain; });
      if (defaultBranch) {
        selectedBranch = defaultBranch.name;
      } else if (branches[0]) {
        selectedBranch = branches[0].name;
      } else {
        selectedBranch = null;
      }

      // S3358 — extracted nested ternary into if/else
      let branchBarHtml = '';
      const options = branches.map(function (b) {
        return '<option value="' + escHtml(b.name) + '"' +
          (b.name === selectedBranch ? ' selected' : '') + '>' +
          escHtml(b.name) + (b.isMain ? ' (default)' : '') + '</option>';
      }).join('');
      branchBarHtml = '<div class="sv-branch-bar">' +
        '<label for="sbomviz-branch-select">Branch:</label>' +
        '<select id="sbomviz-branch-select">' + options + '</select>' +
        '<button class="sv-refresh-btn" id="sbomviz-refresh-btn">↺ Refresh</button>' +
        '</div>';

      el.innerHTML = '<div class="sbomviz">' +
        branchBarHtml +
        '<div id="sbomviz-viz"><div class="sbomviz-loading">Loading SBOM data… <span class="sv-spinner"></span></div></div>' +
        '</div>';

      const select = document.getElementById('sbomviz-branch-select');
      if (select) {
        select.addEventListener('change', function () {
          selectedBranch = this.value;
          loadAndRender(selectedBranch);
        });
      }

      const refreshBtn = document.getElementById('sbomviz-refresh-btn');
      if (refreshBtn) {
        refreshBtn.addEventListener('click', function () {
          loadAndRender(selectedBranch, true);
        });
      }

      loadAndRender(selectedBranch);
    })
    .catch(function () {
      // branches fetch failed — fall back to default branch
      el.innerHTML = '<div class="sbomviz">' +
        '<div id="sbomviz-viz"><div class="sbomviz-loading">Loading SBOM data… <span class="sv-spinner"></span></div></div>' +
        '</div>';
      loadAndRender(null);
    });

  return function () {
    el.innerHTML = '';
    // S7762 — use .remove() instead of parentNode.removeChild()
    // S6582 — use optional chaining
    injectedStyle?.remove();
    themeObserver.disconnect();
    activeCharts.clear();
  };
};
window.registerExtension('cdxsunshine/project', _cdxSunshineProjectHandler);

// ─── helpers ─────────────────────────────────────────────────────────────────

function escHtml(s) {
  if (s == null) return '';
  // S7781 — use replaceAll() over replace() with global regex
  return String(s)
    .replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;').replaceAll("'", '&#039;');
}

function capitalize(s) { return s ? s.charAt(0).toUpperCase() + s.slice(1) : ''; }

function emptyStateHtml(message) {
  return '<div class="sbomviz-empty">' + escHtml(message) + '</div>';
}

function isArrayField(data, field) {
  return Array.isArray(data?.[field]);
}

function isRenderableSbom(data) {
  if (!data || typeof data !== 'object') return false;
  const hasMetadataComponent = !!data.metadata?.component;
  const hasComponents = isArrayField(data, 'components') && data.components.length > 0;
  const hasServices = isArrayField(data, 'services') && data.services.length > 0;
  return hasMetadataComponent || hasComponents || hasServices;
}

// ─── severity constants ───────────────────────────────────────────────────────

const VALID_SEVERITIES = {
  critical: 4, high: 3, medium: 2, low: 1,
  info: 0, information: 0, unknown: -1, clean: -2
};
const PREFERRED_METHODS = ['CVSSv4', 'CVSSv31', 'CVSSv3', 'CVSSv2', 'OWASP', 'SSVC', 'other'];

const STYLES = {
  critical:    { color: '#a10a0a', borderWidth: 2 },
  high:        { color: '#ff4633', borderWidth: 2 },
  medium:      { color: '#ff9335', borderWidth: 2 },
  low:         { color: '#fccd58', borderWidth: 2 },
  information: { color: '#7dd491', borderWidth: 2 },
  info:        { color: '#7dd491', borderWidth: 2 },
  clean:       { color: '#bcbcbc', borderWidth: 2 },
  unknown:     { color: '#7dd491', borderWidth: 2 },
  transitive:  { color: '#9fc5e8', borderWidth: 2 },
  direct:      { color: '#4a9eff', borderWidth: 2 }
};

const LARGE_GRAPH_COMPONENT_LIMIT = 5000;
const LARGE_GRAPH_EDGE_LIMIT = 15000;
const MAX_CELL_BADGES = 100;

function badgeClass(sev, hasTransitive) {
  if (sev === 'critical')   return 'sv-badge sv-critical';
  if (sev === 'high')       return 'sv-badge sv-high';
  if (sev === 'medium')     return 'sv-badge sv-medium';
  if (sev === 'low')        return 'sv-badge sv-low';
  if (sev === 'information' || sev === 'info' || sev === 'unknown') return 'sv-badge sv-info';
  if (hasTransitive)        return 'sv-badge sv-transitive';
  return 'sv-badge sv-clean';
}

// ─── vulnerability parsing ────────────────────────────────────────────────────

function getSeverityByScore(score) {
  // S7773 — use Number.parseFloat over parseFloat
  score = Number.parseFloat(score);
  if (score >= 9) return 'critical';
  if (score >= 7) return 'high';
  if (score >= 4) return 'medium';
  if (score > 0)  return 'low';
  return 'information';
}

// S3776 — extracted helpers to reduce cognitive complexity of parseVulnerabilityData
function extractRatingBySeverity(rating) {
  if (rating.severity && rating.severity.toLowerCase() in VALID_SEVERITIES) {
    const sev = rating.severity.toLowerCase() === 'info' ? 'information' : rating.severity.toLowerCase();
    const score = rating.score == null ? 0 : Number.parseFloat(rating.score);
    const vector = rating.vector || '-';
    return { severity: sev, score, vector };
  }
  return null;
}

function extractRatingByScore(rating) {
  if (rating.score != null) {
    return {
      severity: getSeverityByScore(rating.score),
      score: Number.parseFloat(rating.score),
      vector: rating.vector || '-'
    };
  }
  return null;
}

// S3776 — extracted from parseVulnerabilityData: try each PREFERRED_METHODS in order
function findRatingByPreferredMethod(ratings) {
  if (!Array.isArray(ratings)) return null;
  for (const method of PREFERRED_METHODS) {
    for (const rating of ratings) {
      if (rating.method !== method) continue;
      const bySev = extractRatingBySeverity(rating);
      if (bySev) return bySev;
      const byScore = extractRatingByScore(rating);
      if (byScore) return byScore;
    }
  }
  return null;
}

// S3776 — extracted from parseVulnerabilityData: fallback scan without method preference
function findRatingFallback(ratings) {
  if (!Array.isArray(ratings)) return null;
  for (const r of ratings) {
    const bySev = extractRatingBySeverity(r);
    if (bySev) return bySev;
    const byScore = extractRatingByScore(r);
    if (byScore) return byScore;
  }
  return null;
}

function parseVulnerabilityData(vuln) {
  const vulnId = vuln.id || 'UNKNOWN';
  let result = null;
  if (vuln.ratings?.length > 0) {
    result = findRatingByPreferredMethod(vuln.ratings) || findRatingFallback(vuln.ratings);
  }
  const vulnSeverity = result ? result.severity : 'information';
  const vulnScore    = result ? result.score    : 0;
  const vulnVector   = result ? result.vector   : '-';
  return { id: vulnId, severity: vulnSeverity, score: vulnScore, vector: vulnVector };
}

// ─── license parsing ──────────────────────────────────────────────────────────

function parseLicenses(comp) {
  const lics = new Set();
  if (!Array.isArray(comp.licenses)) return lics;
  comp.licenses.forEach(function (l) {
    // S6582 — use optional chaining
    if (l.license?.id)   { lics.add(l.license.id); return; }
    if (l.license?.name) { lics.add(l.license.name); return; }
    if (l.expression)    { lics.add(l.expression); }
  });
  return lics;
}

// ─── CycloneDX parsing ───────────────────────────────────────────────────────

function mkComp(c) {
  return {
    name: c.name || '(unknown)', version: c.version || '-', type: c.type || '-',
    license: parseLicenses(c),
    depends_on: new Set(), dependency_of: new Set(),
    vulnerabilities: [], transitive_vulnerabilities: [],
    max_vulnerability_severity: 'clean', has_transitive_vulnerabilities: false, visited: false
  };
}

function mkFake(ref) {
  return {
    name: ref, version: '-', type: '-', license: new Set(),
    depends_on: new Set(), dependency_of: new Set(),
    vulnerabilities: [], transitive_vulnerabilities: [],
    max_vulnerability_severity: 'clean', has_transitive_vulnerabilities: false, visited: false
  };
}

function refOf(c) { return c['bom-ref'] || (c.name + '@' + (c.version || '')); }

function vulnUniq(arr, vd) {
  return arr.some(function (v) { return v.id === vd.id && v.severity === vd.severity && v.score === vd.score; });
}

function parseJsonData(data) {
  const components = {};

  if (data.metadata?.component) {
    const mc = data.metadata.component;
    components[refOf(mc)] = mkComp(mc);
  }

  ['components', 'services'].forEach(function (key) {
    if (!Array.isArray(data[key])) return;
    data[key].forEach(function (c) { components[refOf(c)] = mkComp(c); });
  });

  if (Array.isArray(data.dependencies)) {
    data.dependencies.forEach(function (dep) {
      const ref = dep.ref;
      if (!components[ref]) components[ref] = mkFake(ref);
      (Array.isArray(dep.dependsOn) ? dep.dependsOn : []).forEach(function (child) {
        if (!components[child]) components[child] = mkFake(child);
        components[ref].depends_on.add(child);
        components[child].dependency_of.add(ref);
      });
    });
  }

  ['components', 'services'].forEach(function (key) {
    if (!Array.isArray(data[key])) return;
    data[key].forEach(function (c) {
      const ref = refOf(c);
      // inner deps
      (Array.isArray(c.dependencies) ? c.dependencies : []).forEach(function (dep) {
        const child = dep.ref;
        if (!components[child]) components[child] = mkFake(child);
        components[ref].depends_on.add(child);
        components[child].dependency_of.add(ref);
      });
      // component-level vulnerabilities
      (Array.isArray(c.vulnerabilities) ? c.vulnerabilities : []).forEach(function (v) {
        const vd = parseVulnerabilityData(v);
        if (!vulnUniq(components[ref].vulnerabilities, vd)) components[ref].vulnerabilities.push(vd);
        if (VALID_SEVERITIES[vd.severity] > VALID_SEVERITIES[components[ref].max_vulnerability_severity]) {
          components[ref].max_vulnerability_severity = vd.severity;
        }
      });
    });
  });

  // top-level vulnerabilities
  (Array.isArray(data.vulnerabilities) ? data.vulnerabilities : []).forEach(function (v) {
    const vd = parseVulnerabilityData(v);
    (Array.isArray(v.affects) ? v.affects : []).forEach(function (a) {
      const ref = a.ref;
      if (!components[ref]) components[ref] = mkFake(ref);
      if (!vulnUniq(components[ref].vulnerabilities, vd)) components[ref].vulnerabilities.push(vd);
      if (VALID_SEVERITIES[vd.severity] > VALID_SEVERITIES[components[ref].max_vulnerability_severity]) {
        components[ref].max_vulnerability_severity = vd.severity;
      }
    });
  });

  return components;
}

function parseMetadata(data) {
  const info = {};
  if (data.metadata?.component) {
    const mc = data.metadata.component;
    const mc_info = {};
    if (mc.type)    mc_info['Type']    = mc.type;
    if (mc.name)    mc_info['Name']    = mc.name;
    if (mc.version) mc_info['Version'] = mc.version;
    if (mc.purl)    mc_info['PURL']    = mc.purl;
    info['Main Component'] = mc_info;
  }
  if (data.specVersion) info['Spec Version'] = data.specVersion;
  return info;
}

// ─── purge duplicates ─────────────────────────────────────────────────────────

function purgeComponents(components) {
  const seen = {}, doubles = {};
  Object.keys(components).forEach(function (ref) {
    const c = components[ref];
    const id = (c.name || '-') + '--' + (c.version || '-');
    if (seen[id]) doubles[ref] = seen[id]; else seen[id] = ref;
  });
  Object.keys(doubles).forEach(function (dRef) {
    const oRef = doubles[dRef];
    delete components[dRef];
    Object.keys(components).forEach(function (ref) {
      const c = components[ref];
      if (c.dependency_of.has(dRef)) { c.dependency_of.delete(dRef); c.dependency_of.add(oRef); }
      if (c.depends_on.has(dRef))    { c.depends_on.delete(dRef);    c.depends_on.add(oRef); }
    });
  });
}

// ─── echarts sunburst data ────────────────────────────────────────────────────

function determineStyle(c, isDirect) {
  if (c.max_vulnerability_severity !== 'clean') return STYLES[c.max_vulnerability_severity] || STYLES.clean;
  if (isDirect) return STYLES.direct;   // direct dep with no direct vuln → dedicated color
  if (c.has_transitive_vulnerabilities) return STYLES.transitive;
  return STYLES.clean;
}

function chartName(c) {
  let n = escHtml(c.name) + (c.version === '-' ? '' : ' <b>' + escHtml(c.version) + '</b>');
  const vulns = c.vulnerabilities.slice().sort(function (a, b) {
    return (VALID_SEVERITIES[b.severity] || 0) - (VALID_SEVERITIES[a.severity] || 0);
  });
  if (vulns.length) {
    n += '<br><br>Vulnerabilities:<br>';
    vulns.slice(0, 10).forEach(function (v) { n += '<li style="margin-left:1.2em">' + escHtml(v.id) + ' (' + escHtml(capitalize(v.severity)) + ')</li>'; });
    if (vulns.length > 10) n += '<li style="margin-left:1.2em">...</li>';
  }
  const lics = Array.from(c.license);
  if (lics.length) {
    if (!vulns.length) n += '<br>';
    n += '<br>License:<br>';
    lics.slice(0, 10).forEach(function (l) { n += '<li style="margin-left:1.2em">' + escHtml(l) + '</li>'; });
    if (lics.length > 10) n += '<li style="margin-left:1.2em">...</li>';
  }
  return n;
}

function addTransitive(comp, list) {
  list.forEach(function (v) { if (!vulnUniq(comp.transitive_vulnerabilities, v)) comp.transitive_vulnerabilities.push(v); });
}

function getChildren(components, comp, parents, depth) {
  const isDirect = depth === 0;
  const children = [];
  let value = 0;
  let hasVuln = comp.vulnerabilities.length > 0;
  comp.depends_on.forEach(function (childRef) {
    if (!components[childRef]) return;
    const child = components[childRef];
    child.visited = true;
    if (parents.includes(childRef)) {
      children.push({ name: chartName(child), children: [], value: 1, itemStyle: determineStyle(child, isDirect) });
      value += 1; return;
    }
    const r = getChildren(components, child, parents.concat([childRef]), depth + 1);
    if (child.vulnerabilities.length || child.has_transitive_vulnerabilities || r.hasVuln) {
      comp.has_transitive_vulnerabilities = true;
      addTransitive(comp, child.vulnerabilities);
      addTransitive(comp, child.transitive_vulnerabilities);
      hasVuln = true;
    }
    value += r.value;
    children.push({ name: chartName(child), children: r.children, value: r.value, itemStyle: determineStyle(child, isDirect) });
  });
  if (value === 0) value = 1;
  return { children: children, value: value, hasVuln: hasVuln };
}

function addRoot(components, comp, data, ref) {
  comp.visited = true;
  const r = getChildren(components, comp, [ref], 0);
  if (r.hasVuln) {
    comp.has_transitive_vulnerabilities = true;
    comp.depends_on.forEach(function (cr) {
      if (!components[cr]) return;
      addTransitive(comp, components[cr].vulnerabilities);
      addTransitive(comp, components[cr].transitive_vulnerabilities);
    });
  }
  // root node: never show as transitive-affected (it IS the project, not a dependency)
  const rootStyle = comp.max_vulnerability_severity === 'clean'
    ? STYLES.clean
    : (STYLES[comp.max_vulnerability_severity] || STYLES.clean);
  data.push({ name: chartName(comp), children: r.children, value: r.value, itemStyle: rootStyle });
}

function buildEchartsData(components) {
  const data = [];
  Object.keys(components).forEach(function (ref) {
    if (components[ref].dependency_of.size === 0) addRoot(components, components[ref], data, ref);
  });
  Object.keys(components).forEach(function (ref) {
    if (!components[ref].visited) addRoot(components, components[ref], data, ref);
  });
  return data;
}

function deepCopy(components) {
  const copy = {};
  Object.keys(components).forEach(function (ref) {
    const c = components[ref];
    copy[ref] = {
      name: c.name, version: c.version, type: c.type, license: new Set(c.license),
      depends_on: new Set(c.depends_on), dependency_of: new Set(c.dependency_of),
      vulnerabilities: c.vulnerabilities.map(function (v) { return { ...v }; }),
      transitive_vulnerabilities: [],
      max_vulnerability_severity: c.max_vulnerability_severity,
      has_transitive_vulnerabilities: false, visited: false
    };
  });
  return copy;
}

function vulnOnlyComponents(components) {
  const vulnRefs = new Set();
  Object.keys(components).forEach(function (ref) {
    const c = components[ref];
    if (c.vulnerabilities.length || c.has_transitive_vulnerabilities) vulnRefs.add(ref);
  });
  const result = {};
  vulnRefs.forEach(function (ref) {
    const c = components[ref];
    result[ref] = { ...c,
      license: new Set(c.license),
      depends_on:    new Set(Array.from(c.depends_on).filter(function (r) { return vulnRefs.has(r); })),
      dependency_of: new Set(Array.from(c.dependency_of).filter(function (r) { return vulnRefs.has(r); })),
      vulnerabilities: c.vulnerabilities.slice(),
      transitive_vulnerabilities: c.transitive_vulnerabilities.slice(),
      visited: false
    };
  });
  return result;
}

// ─── stats ────────────────────────────────────────────────────────────────────

function incrementSeverityCount(cnt, severity) {
  if (severity === 'critical')     cnt.critical++;
  else if (severity === 'high')   cnt.high++;
  else if (severity === 'medium') cnt.medium++;
  else if (severity === 'low')    cnt.low++;
  else                             cnt.info++;
}

function addVulnEntry(vulns, cnt, vd, dirRef, tranRef) {
  const key = vd.id + '-' + vd.severity + '-' + vd.score;
  if (vulns[key]) {
    if (dirRef)  vulns[key].directly_vulnerable_components.add(dirRef);
    if (tranRef) vulns[key].transitively_vulnerable_components.add(tranRef);
  } else {
    vulns[key] = { id: vd.id, severity: vd.severity, score: vd.score, vector: vd.vector,
      directly_vulnerable_components: new Set(), transitively_vulnerable_components: new Set() };
    incrementSeverityCount(cnt, vd.severity);
    if (dirRef)  vulns[key].directly_vulnerable_components.add(dirRef);
    if (tranRef) vulns[key].transitively_vulnerable_components.add(tranRef);
  }
}

function parseVulnerabilities(components) {
  const vulns = {}, cnt = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  Object.keys(components).forEach(function (ref) {
    const c = components[ref];
    c.vulnerabilities.forEach(function (vd) { addVulnEntry(vulns, cnt, vd, ref, null); });
    c.transitive_vulnerabilities.forEach(function (vd) { addVulnEntry(vulns, cnt, vd, null, ref); });
  });
  return { vulns: vulns, critical: cnt.critical, high: cnt.high, medium: cnt.medium, low: cnt.low, info: cnt.info };
}

function countDependencyEdges(components) {
  let edges = 0;
  Object.keys(components).forEach(function (ref) {
    edges += components[ref].depends_on.size;
  });
  return edges;
}

// ─── HTML table helpers ───────────────────────────────────────────────────────

function compBadge(c) {
  const cls = badgeClass(c.max_vulnerability_severity, c.has_transitive_vulnerabilities);
  return '<span class="' + cls + '">' + escHtml(c.name) +
    (c.version === '-' ? '' : ' ' + escHtml(c.version)) + '</span>';
}

function compText(c) {
  return (c.name || '') + (c.version === '-' ? '' : ' ' + (c.version || ''));
}

function refsText(refs, components) {
  return refs.map(function (r) { return components[r] ? compText(components[r]) : r; }).join(' ');
}

function refsBadgesHtml(refs, components) {
  const shown = refs.slice(0, MAX_CELL_BADGES).map(function (r) {
    return components[r] ? compBadge(components[r]) : escHtml(r);
  });
  if (refs.length > MAX_CELL_BADGES) {
    shown.push('<span class="sv-badge sv-clean">+' + (refs.length - MAX_CELL_BADGES) + ' more</span>');
  }
  return shown.join('<br>');
}

function vulnText(list) {
  return list.map(function (v) { return v.id + ' ' + v.severity + ' ' + v.score; }).join(' ');
}

function vulnBadgesHtml(list) {
  return list.slice().sort(function (a, b) {
    return (VALID_SEVERITIES[b.severity] || 0) - (VALID_SEVERITIES[a.severity] || 0);
  }).map(function (v) {
    return '<span class="' + badgeClass(v.severity, false) + '">' +
      escHtml(capitalize(v.severity)) + ' → ' + escHtml(v.id) + '</span>';
  }).join('<br>');
}

// sortable, paginated, searchable table builder
function buildTable(id, headers, rows, searchable) {
  let thead = '<thead><tr>' + headers.map(function (h) {
    return '<th>' + h + '</th>';
  }).join('') + '</tr>';
  if (searchable) {
    thead += '<tr class="sv-search-row">' + headers.map(function () {
      return '<th><input type="text" placeholder="Search…"></th>';
    }).join('') + '</tr>';
  }
  thead += '</thead>';
  const tbody = '<tbody>' + rows.join('') + '</tbody>';
  return '<table id="' + id + '" class="sbomviz-tbl">' + thead + tbody + '</table>';
}

function rowMatchesTerms(row, terms) {
  const cells = row.querySelectorAll('td');
  return terms.every(function (term, ci) {
    if (!term) return true;
    return cells[ci]?.textContent.toLowerCase().includes(term);
  });
}

function paginateTable(tableId) {
  const table = document.getElementById(tableId);
  if (!table) return;
  const allRows = Array.from(table.querySelectorAll('tbody tr'));
  const pageSize = 15;
  let currentPage = 1;
  let filtered = allRows;

  function render() {
    const start = (currentPage - 1) * pageSize;
    allRows.forEach(function (r) { r.style.display = 'none'; });
    filtered.slice(start, start + pageSize).forEach(function (r) { r.style.display = ''; });
    renderPager();
  }

  const pager = document.createElement('div');
  pager.className = 'sv-page-ctrl';
  table.parentNode.insertBefore(pager, table.nextSibling);

  function renderPager() {
    pager.innerHTML = '';
    const totalPages = Math.ceil(filtered.length / pageSize) || 1;
    const info = document.createElement('span');
    info.className = 'sv-page-info';
    const start = filtered.length === 0 ? 0 : (currentPage - 1) * pageSize + 1;
    const end = Math.min(currentPage * pageSize, filtered.length);
    info.textContent = start + '–' + end + ' of ' + filtered.length;
    pager.appendChild(info);
    for (let p = 1; p <= totalPages; p++) {
      const btn = document.createElement('button');
      btn.textContent = p;
      if (p === currentPage) btn.className = 'sv-active';
      btn.addEventListener('click', function () { currentPage = p; render(); });
      pager.appendChild(btn);
    }
  }

  const searchInputs = table.querySelectorAll('.sv-search-row input');
  searchInputs.forEach(function (input) {
    input.addEventListener('input', function () {
      const terms = Array.from(searchInputs).map(function (i) { return i.value.trim().toLowerCase(); });
      filtered = allRows.filter(function (row) { return rowMatchesTerms(row, terms); });
      currentPage = 1;
      render();
    });
  });

  render();
}

function buildVirtualTableShell(id, headers, searchable) {
  let thead = '<thead><tr>' + headers.map(function (h) {
    return '<th>' + h + '</th>';
  }).join('') + '</tr>';
  if (searchable) {
    thead += '<tr class="sv-search-row">' + headers.map(function () {
      return '<th><input type="text" placeholder="Search…"></th>';
    }).join('') + '</tr>';
  }
  thead += '</thead>';
  return '<div class="sbomviz-tbl-wrap">' +
    '<table id="' + id + '" class="sbomviz-tbl">' + thead + '<tbody></tbody></table>' +
    '<div id="' + id + '-pager" class="sv-page-ctrl"></div>' +
    '</div>';
}

function renderVirtualTable(id, rows) {
  const table = document.getElementById(id);
  if (!table) return;
  const tbody = table.querySelector('tbody');
  const pager = document.getElementById(id + '-pager');
  const searchInputs = Array.from(table.querySelectorAll('.sv-search-row input'));
  const pageSize = 15;
  let currentPage = 1;
  let filtered = rows;

  function addPagerButton(label, page, disabled, active) {
    const btn = document.createElement('button');
    btn.textContent = label;
    if (active) btn.className = 'sv-active';
    btn.disabled = disabled;
    btn.addEventListener('click', function () {
      currentPage = page;
      render();
    });
    pager.appendChild(btn);
  }

  function renderPager() {
    pager.innerHTML = '';
    const totalPages = Math.ceil(filtered.length / pageSize) || 1;
    const info = document.createElement('span');
    info.className = 'sv-page-info';
    const start = filtered.length === 0 ? 0 : (currentPage - 1) * pageSize + 1;
    const end = Math.min(currentPage * pageSize, filtered.length);
    info.textContent = start + '–' + end + ' of ' + filtered.length;
    pager.appendChild(info);

    addPagerButton('Prev', Math.max(1, currentPage - 1), currentPage === 1, false);
    const first = Math.max(1, currentPage - 2);
    const last = Math.min(totalPages, currentPage + 2);
    if (first > 1) {
      addPagerButton('1', 1, false, currentPage === 1);
      if (first > 2) {
        const gap = document.createElement('span');
        gap.className = 'sv-page-info';
        gap.textContent = '...';
        pager.appendChild(gap);
      }
    }
    for (let p = first; p <= last; p++) {
      addPagerButton(String(p), p, false, p === currentPage);
    }
    if (last < totalPages) {
      if (last < totalPages - 1) {
        const gap = document.createElement('span');
        gap.className = 'sv-page-info';
        gap.textContent = '...';
        pager.appendChild(gap);
      }
      addPagerButton(String(totalPages), totalPages, false, currentPage === totalPages);
    }
    addPagerButton('Next', Math.min(totalPages, currentPage + 1), currentPage === totalPages, false);
  }

  function render() {
    const start = (currentPage - 1) * pageSize;
    tbody.innerHTML = filtered.slice(start, start + pageSize).map(function (row) {
      const cells = typeof row.cells === 'function' ? row.cells() : row.cells;
      return '<tr>' + cells.map(function (cell) { return '<td>' + cell + '</td>'; }).join('') + '</tr>';
    }).join('');
    renderPager();
  }

  searchInputs.forEach(function (input) {
    input.addEventListener('input', function () {
      const terms = searchInputs.map(function (i) { return i.value.trim().toLowerCase(); });
      filtered = rows.filter(function (row) { return rowMatches(row, terms); });
      currentPage = 1;
      render();
    });
  });

  render();
}

// ─── renderer ────────────────────────────────────────────────────────────────

// charts of the current render, re-themed when SonarQube switches between light and dark mode
const activeCharts = new Set();

// theme colors come from the --sv-* CSS variables so CSS stays the single source of truth
function chartThemeOpts(dom) {
  const css = getComputedStyle(dom);
  function cssVar(name) { return css.getPropertyValue(name).trim(); }
  return {
    tooltip: { backgroundColor: cssVar('--sv-tooltip-bg'), textStyle: { color: cssVar('--sv-tooltip-text') } },
    series: [{ itemStyle: { borderColor: cssVar('--sv-chart-border') } }]
  };
}

function applyChartTheme() {
  activeCharts.forEach(function (chart) {
    if (!chart.isDisposed()) chart.setOption(chartThemeOpts(chart.getDom()));
  });
}

// S7721 — defined at module scope so it is not recreated on every renderSunshine call
function chartOpts(data, dom) {
  const theme = chartThemeOpts(dom);
  return {
    animation: false,
    tooltip: { ...theme.tooltip, formatter: function (p) { return p.name; } },
    series: {
      radius: ['15%', '100%'], type: 'sunburst', sort: undefined,
      emphasis: { focus: 'ancestor' }, data: data,
      itemStyle: theme.series[0].itemStyle,
      label: { rotate: 'radial', show: false }, levels: []
    }
  };
}

function validLimit(value, fallback) {
  const parsed = Number.parseInt(value, 10);
  return parsed > 0 ? parsed : fallback;
}

function renderSunshine(el, sbomData, projectName, generatedAt, lastAnalysisDate, largeGraphLimits) {
  if (!isRenderableSbom(sbomData)) {
    el.innerHTML = emptyStateHtml('No dependency scan data is available for this project branch yet.');
    return;
  }

  const components = parseJsonData(sbomData);
  purgeComponents(components);

  const componentLimit = validLimit(largeGraphLimits?.componentLimit, LARGE_GRAPH_COMPONENT_LIMIT);
  const edgeLimit = validLimit(largeGraphLimits?.edgeLimit, LARGE_GRAPH_EDGE_LIMIT);
  const compKeys = Object.keys(components);
  const edgeCount = countDependencyEdges(components);
  const largeGraph = compKeys.length > componentLimit || edgeCount > edgeLimit;
  let echartsAll = [];

  if (!largeGraph) {
    const allCopy = deepCopy(components);
    echartsAll = buildEchartsData(allCopy);

    // propagate transitive state back
    Object.keys(allCopy).forEach(function (ref) {
      if (components[ref]) {
        components[ref].has_transitive_vulnerabilities = allCopy[ref].has_transitive_vulnerabilities;
        components[ref].transitive_vulnerabilities = allCopy[ref].transitive_vulnerabilities;
        components[ref].visited = allCopy[ref].visited;
      }
    });
  }

  const stats = parseVulnerabilities(components);
  const vulnKeys = Object.keys(stats.vulns);
  if (compKeys.length === 0 || (!largeGraph && echartsAll.length === 0)) {
    el.innerHTML = emptyStateHtml('No dependency scan data is available for this project branch yet.');
    return;
  }

  const compTableHtml = buildVirtualTableShell('sbomviz-comp-tbl',
    ['Component', 'Depends on', 'Dependency of', 'Direct vulns', 'Transitive vulns', 'License'],
    true);
  const vulnTableHtml = buildVirtualTableShell('sbomviz-vuln-tbl',
    ['Vulnerability', 'Severity', 'Score', 'Vector', 'Directly vulnerable', 'Transitively vulnerable'],
    true);
  const lastScanLabel = lastAnalysisDate
    ? escHtml(new Date(lastAnalysisDate).toLocaleString())
    : 'n/a';
  const generatedAtLabel = generatedAt
    ? escHtml(new Date(generatedAt).toLocaleString())
    : 'n/a';
  const chartSectionHtml = largeGraph
    ? '<div class="sbomviz-section">' +
      '<div class="sv-chart-header">' +
      '<div class="sv-legend">' +
      '<span><span class="sv-badge sv-critical">&nbsp;</span> Critical</span>' +
      '<span><span class="sv-badge sv-high">&nbsp;</span> High</span>' +
      '<span><span class="sv-badge sv-medium">&nbsp;</span> Medium</span>' +
      '<span><span class="sv-badge sv-low">&nbsp;</span> Low</span>' +
      '<span><span class="sv-badge sv-info">&nbsp;</span> Info</span>' +
      '<span><span class="sv-badge sv-clean">&nbsp;</span> Clean</span>' +
      '</div>' +
      '<span class="sv-generated-at">' +
        'Last scan: ' + lastScanLabel +
        '&ensp;|&ensp;' +
        'Generated: ' + generatedAtLabel +
      '</span>' +
      '</div>' +
      '<div class="sbomviz-empty">' +
      'Dependency chart disabled for this large project (' + compKeys.length + ' components, ' + edgeCount + ' dependency relationships; configured limits: ' +
      componentLimit + ' components, ' + edgeLimit + ' relationships). ' +
      'The sunburst chart expands dependency paths into chart nodes and can exceed browser memory on graphs of this size. Use the searchable tables below.' +
      '</div>' +
      '</div>'
    : [
      '<div class="sbomviz-section">',
      '  <div class="sv-chart-header">',
      '    <div class="sv-legend">',
      '      <span><span class="sv-badge sv-critical">&nbsp;</span> Critical</span>',
      '      <span><span class="sv-badge sv-high">&nbsp;</span> High</span>',
      '      <span><span class="sv-badge sv-medium">&nbsp;</span> Medium</span>',
      '      <span><span class="sv-badge sv-low">&nbsp;</span> Low</span>',
      '      <span><span class="sv-badge sv-info">&nbsp;</span> Info</span>',
      '      <span><span class="sv-badge sv-direct">&nbsp;</span> Direct dep</span>',
      '      <span><span class="sv-badge sv-transitive">&nbsp;</span> Transitively affected</span>',
      '      <span><span class="sv-badge sv-clean">&nbsp;</span> Clean</span>',
      '    </div>',
      '    <span class="sv-generated-at">' +
        'Last scan: ' + lastScanLabel +
        '&ensp;|&ensp;' +
        'Generated: ' + generatedAtLabel +
      '</span>',
      '  </div>',
      '  <div class="sbomviz-radio-group">',
      '    <label><input type="radio" name="sbomvizChart" value="all" checked> Show all components</label>',
      '    <label><input type="radio" name="sbomvizChart" value="vuln"> Show only vulnerable components</label>',
      '  </div>',
      '  <p class="sv-hint">',
      '    Click a segment to drill into its dependencies. The dark blue center circle that appears marks your current focus — click it to go back up.',
      '  </p>',
      '  <div id="sbomviz-chart-all" class="sbomviz-chart"></div>',
      '  <div id="sbomviz-chart-vuln" class="sbomviz-chart" style="display:none">' +
        '<div class="sbomviz-loading">Preparing vulnerable-components chart... <span class="sv-spinner"></span></div>' +
      '</div>',
      '</div>'
    ].join('\n');

  // ── assemble page ──
  el.innerHTML = [
    '<div class="sbomviz">',

    chartSectionHtml,

    '<h3 class="sbomviz-title">Components (' + compKeys.length + ')</h3>',
    '<div class="sbomviz-section">' + compTableHtml + '</div>',

    '<h3 class="sbomviz-title">Vulnerabilities (' + vulnKeys.length + ')</h3>',
    '<div class="sbomviz-section">' + vulnTableHtml + '</div>',

    '<p class="sv-footer">',
    '  Powered by <a href="https://github.com/CycloneDX/Sunshine/" target="_blank">CycloneDX Sunshine</a>',
    '  &mdash; Made by Luca Capacci &amp; Mattia Fierro',
    '</p>',
    '</div>'
  ].join('\n');

  if (!largeGraph) {
    // init charts
    // S7764 — use globalThis.echarts over window.echarts (window.registerExtension stays as-is)
    const ec = globalThis.echarts;
    activeCharts.clear();
    const chartAllDom = document.getElementById('sbomviz-chart-all');
    const chartAll  = ec.init(chartAllDom);
    chartAll.setOption(chartOpts(echartsAll, chartAllDom));
    activeCharts.add(chartAll);

    let chartVuln = null;
    function ensureVulnChart() {
      if (chartVuln) {
        chartVuln.resize();
        return;
      }
      const vulnCopy = vulnOnlyComponents(components);
      const echartsVuln = buildEchartsData(vulnCopy);
      const chartVulnDom = document.getElementById('sbomviz-chart-vuln');
      chartVuln = ec.init(chartVulnDom);
      chartVuln.setOption(chartOpts(echartsVuln, chartVulnDom));
      activeCharts.add(chartVuln);
      chartVuln.resize();
    }

    // S6582 — use optional chaining; S7764 — globalThis
    globalThis.addEventListener('resize', function () {
      chartAll.resize();
      if (chartVuln) chartVuln.resize();
    });

    // radio toggle
    const radios = document.querySelectorAll('input[name="sbomvizChart"]');
    radios.forEach(function (radio) {
      radio.addEventListener('change', function () {
        if (this.value === 'all') {
          document.getElementById('sbomviz-chart-all').style.display = '';
          document.getElementById('sbomviz-chart-vuln').style.display = 'none';
          chartAll.resize();
        } else {
          document.getElementById('sbomviz-chart-all').style.display = 'none';
          document.getElementById('sbomviz-chart-vuln').style.display = '';
          ensureVulnChart();
        }
      });
    });
  }

  const compRows = compKeys.map(function (ref) {
    const c = components[ref];
    const depOn = Array.from(c.depends_on).filter(function (r) { return components[r]; });
    const depOf = Array.from(c.dependency_of).filter(function (r) { return components[r]; });
    const lics = Array.from(c.license);
    return {
      cells: function () {
        const dirVulns = vulnBadgesHtml(c.vulnerabilities);
        const transVulns = vulnBadgesHtml(c.transitive_vulnerabilities);
        const licsHtml = lics.slice(0, MAX_CELL_BADGES).map(function (l) {
          return '<span class="sv-badge sv-license">' + escHtml(l) + '</span>';
        }).join('<br>');
        return [
          compBadge(c),
          depOn.length ? refsBadgesHtml(depOn, components) : '-',
          depOf.length ? refsBadgesHtml(depOf, components) : '-',
          dirVulns || '-',
          transVulns || '-',
          licsHtml || '-'
        ];
      },
      search: [
        compText(c).toLowerCase(),
        refsText(depOn, components).toLowerCase(),
        refsText(depOf, components).toLowerCase(),
        vulnText(c.vulnerabilities).toLowerCase(),
        vulnText(c.transitive_vulnerabilities).toLowerCase(),
        lics.join(' ').toLowerCase()
      ]
    };
  });
  renderVirtualTable('sbomviz-comp-tbl', compRows);

  const vulnRows = vulnKeys.map(function (key) {
    const v = stats.vulns[key];
    const cls = badgeClass(v.severity, false);
    const dirComps = Array.from(v.directly_vulnerable_components).filter(function (r) { return components[r]; });
    const tranComps = Array.from(v.transitively_vulnerable_components).filter(function (r) { return components[r]; });
    return {
      cells: function () {
        return [
          '<span class="' + cls + '">' + escHtml(v.id) + '</span>',
          escHtml(capitalize(v.severity)),
          escHtml(v.score),
          escHtml(v.vector),
          dirComps.length ? refsBadgesHtml(dirComps, components) : '-',
          tranComps.length ? refsBadgesHtml(tranComps, components) : '-'
        ];
      },
      search: [
        String(v.id).toLowerCase(),
        String(v.severity).toLowerCase(),
        String(v.score).toLowerCase(),
        String(v.vector).toLowerCase(),
        refsText(dirComps, components).toLowerCase(),
        refsText(tranComps, components).toLowerCase()
      ]
    };
  });
  renderVirtualTable('sbomviz-vuln-tbl', vulnRows);
}
