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

function applyServerBaseUrl(settings) {
  const value = settings['sonar.core.serverBaseURL'];
  if (value && (value.startsWith('http://') || value.startsWith('https://'))) {
    const extracted = new URL(value).pathname.replace(/\/$/, '');
    if (extracted) { _baseUrl = extracted; }
  }
}

function settingMap(settings) {
  const map = {};
  (settings || []).forEach(function (setting) {
    map[setting.key] = setting.value;
  });
  return map;
}

const _cdxSunshineAdminHandler = function (options) {
  const el = options.el;
  const COMPONENT_LIMIT_KEY = 'cdxsunshine.largeGraph.componentLimit';
  const EDGE_LIMIT_KEY      = 'cdxsunshine.largeGraph.edgeLimit';
  const COMPONENT_LIMIT_KEY_LEGACY = 'sbomviz.largeGraph.componentLimit';
  const EDGE_LIMIT_KEY_LEGACY      = 'sbomviz.largeGraph.edgeLimit';
  const DEFAULT_COMPONENT_LIMIT = 5000;
  const DEFAULT_EDGE_LIMIT = 15000;

  const style = document.createElement('style');
  style.textContent = [
    /* theme palette — light by default, dark when SonarQube sets html[data-echoes-theme="dark"] */
    '.sbomviz-admin { --sv-input-bg: #fff; --sv-input-border: #ccc; --sv-hint: #888;',
    '  --sv-info-bg: #eef5ff; --sv-info-text: #1c538e; --sv-info-border: #cfe2ff;',
    '  --sv-btn: #236a97; --sv-btn-hover: #1a5275;',
    '  --sv-success-bg: #d4edda; --sv-success-text: #155724; --sv-error-bg: #f8d7da; --sv-error-text: #721c24; }',
    'html[data-echoes-theme="dark"] .sbomviz-admin { --sv-input-bg: #1d212f; --sv-input-border: #637192; --sv-hint: #a6adc2;',
    '  --sv-info-bg: rgba(143, 202, 234, .2); --sv-info-text: #8fcaea; --sv-info-border: rgba(143, 202, 234, .35);',
    '  --sv-btn: #5d6cd0; --sv-btn-hover: #7482e0;',
    '  --sv-success-bg: rgba(108, 211, 146, .2); --sv-success-text: #a6e9bd;',
    '  --sv-error-bg: rgba(253, 162, 155, .2); --sv-error-text: #fda29b; }',
    '.sbomviz-admin { max-width: 600px; margin: 32px auto; padding: 0 32px; font-family: sans-serif; }',
    '.sbomviz-admin h2 { margin-bottom: 24px; }',
    '.sbomviz-admin h3 { margin: 28px 0 10px; font-size: 16px; }',
    '.sbomviz-admin label { display: block; font-weight: 600; margin-bottom: 6px; }',
    '.sbomviz-admin input[type=password], .sbomviz-admin input[type=text], .sbomviz-admin input[type=number] {',
    '  width: 100%; padding: 8px 12px; border: 1px solid var(--sv-input-border); border-radius: 4px;',
    '  font-size: 14px; box-sizing: border-box; background: var(--sv-input-bg); color: inherit; }',
    '.sbomviz-admin .sbomviz-field { margin-top: 16px; }',
    '.sbomviz-admin .sbomviz-hint { font-size: 12px; color: var(--sv-hint); margin-top: 4px; }',
    '.sbomviz-admin .sbomviz-info { background: var(--sv-info-bg); color: var(--sv-info-text);',
    '  border: 1px solid var(--sv-info-border); border-radius: 4px; padding: 12px 14px;',
    '  font-size: 13px; line-height: 1.45; margin-top: 10px; }',
    '.sbomviz-admin .sbomviz-btn {',
    '  margin-top: 16px; padding: 8px 20px; background: var(--sv-btn); color: #fff;',
    '  border: none; border-radius: 4px; cursor: pointer; font-size: 14px; }',
    '.sbomviz-admin .sbomviz-btn:hover { background: var(--sv-btn-hover); }',
    '.sbomviz-admin .sbomviz-msg { margin-top: 12px; padding: 10px; border-radius: 4px; }',
    '.sbomviz-admin .sbomviz-msg.success { background: var(--sv-success-bg); color: var(--sv-success-text); }',
    '.sbomviz-admin .sbomviz-msg.error { background: var(--sv-error-bg); color: var(--sv-error-text); }'
  ].join('\n');
  document.head.appendChild(style);

  el.innerHTML = [
    '<div class="sbomviz-admin">',
    '  <h2>SBOM Visualization — Settings <span style="font-size:12px;color:var(--sv-hint);font-weight:normal;">v${project.version}</span></h2>',
    '  <h3>Large Project Mode</h3>',
    '  <div class="sbomviz-info">',
    '    The dependency chart is rendered as a sunburst. For very large dependency graphs, the chart library can exceed browser memory because dependency paths are expanded into chart nodes.',
    '    When either limit below is exceeded, the project page switches to table-only mode and shows a banner instead of the chart.',
    '  </div>',
    '  <div class="sbomviz-field">',
    '    <label for="sbomviz-component-limit-input">Component limit</label>',
    '    <input type="number" id="sbomviz-component-limit-input" min="1" step="1">',
    '    <div class="sbomviz-hint">',
    '      Maximum number of unique SBOM components before the chart is disabled. Default: 5000.',
    '    </div>',
    '  </div>',
    '  <div class="sbomviz-field">',
    '    <label for="sbomviz-edge-limit-input">Dependency relationship limit</label>',
    '    <input type="number" id="sbomviz-edge-limit-input" min="1" step="1">',
    '    <div class="sbomviz-hint">',
    '      Maximum number of dependency relationships before the chart is disabled. Default: 15000.',
    '    </div>',
    '  </div>',
    '  <button class="sbomviz-btn" id="sbomviz-save-btn">Save</button>',
    '  <div id="sbomviz-msg" style="display:none"></div>',
    '</div>'
  ].join('\n');

  const componentLimitInput = document.getElementById('sbomviz-component-limit-input');
  const edgeLimitInput = document.getElementById('sbomviz-edge-limit-input');
  const saveBtn = document.getElementById('sbomviz-save-btn');
  const msgDiv = document.getElementById('sbomviz-msg');

  componentLimitInput.value = String(DEFAULT_COMPONENT_LIMIT);
  edgeLimitInput.value = String(DEFAULT_EDGE_LIMIT);

  function showMsg(text, type) {
    msgDiv.textContent = text;
    msgDiv.className = 'sbomviz-msg ' + type;
    msgDiv.style.display = 'block';
  }

  function csrfToken() {
    // S6594 — use RegExp.exec() instead of String.match()
    const m = /(?:^|;\s*)XSRF-TOKEN=([^;]*)/.exec(document.cookie);
    return m ? decodeURIComponent(m[1]) : '';
  }

  function positiveIntValue(input, label) {
    const value = Number.parseInt(input.value, 10);
    if (!Number.isInteger(value) || value <= 0) {
      throw new Error(label + ' must be a positive integer.');
    }
    return String(value);
  }

  // S9381 — async/await instead of nesting r.text().then inside fetch().then
  async function setSetting(key, value) {
    const body = 'key=' + encodeURIComponent(key) + '&value=' + encodeURIComponent(value);
    const r = await fetch(getBaseUrl() + '/api/settings/set', {
      method: 'POST',
      headers: {
        'X-Requested-With': 'XMLHttpRequest',
        'X-XSRF-TOKEN': csrfToken(),
        'Content-Type': 'application/x-www-form-urlencoded'
      },
      body: body
    });
    if (!r.ok) {
      const t = await r.text();
      throw new Error(t || ('Failed to save ' + key));
    }
  }

  fetch(getBaseUrl() + '/api/settings/values?keys=' + [
    COMPONENT_LIMIT_KEY, EDGE_LIMIT_KEY,
    COMPONENT_LIMIT_KEY_LEGACY, EDGE_LIMIT_KEY_LEGACY,
    'sonar.core.serverBaseURL'
  ].map(encodeURIComponent).join(','), {
    headers: { 'X-Requested-With': 'XMLHttpRequest' }
  })
    .then(function (r) { return r.json(); })
    .then(function (data) {
      const settings = settingMap(data.settings);
      applyServerBaseUrl(settings);
      const componentLimit = settings[COMPONENT_LIMIT_KEY] || settings[COMPONENT_LIMIT_KEY_LEGACY];
      if (componentLimit) {
        componentLimitInput.value = componentLimit;
      }
      const edgeLimit = settings[EDGE_LIMIT_KEY] || settings[EDGE_LIMIT_KEY_LEGACY];
      if (edgeLimit) {
        edgeLimitInput.value = edgeLimit;
      }
    })
    .catch(function () {});

  saveBtn.addEventListener('click', function () {
    let componentLimit;
    let edgeLimit;
    try {
      componentLimit = positiveIntValue(componentLimitInput, 'Component limit');
      edgeLimit = positiveIntValue(edgeLimitInput, 'Dependency relationship limit');
    } catch (e) {
      showMsg(e.message, 'error');
      return;
    }

    saveBtn.disabled = true;
    saveBtn.textContent = 'Saving...';

    const writes = [
      setSetting(COMPONENT_LIMIT_KEY, componentLimit),
      setSetting(EDGE_LIMIT_KEY, edgeLimit)
    ];

    Promise.all(writes)
      .then(function () {
        showMsg('Settings saved successfully.', 'success');
      })
      .catch(function (e) {
        showMsg('Error saving settings: ' + e.message, 'error');
      })
      .finally(function () {
        saveBtn.disabled = false;
        saveBtn.textContent = 'Save';
      });
  });

  return function () {
    el.innerHTML = '';
    // S7762 — use .remove() instead of parentNode.removeChild()
    style.remove();
  };
};
window.registerExtension('cdxsunshine/admin', _cdxSunshineAdminHandler);
