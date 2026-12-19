import { actions, compile, methods, type Clause, type RequestScope } from '../../contracts/team.js';
import { example, presets, releaseImpact, releasePreset, releaseTrace } from '../../contracts/presets.js';
import './studio.css';

function node<K extends keyof HTMLElementTagNameMap>(tag: K, cls = '', text = '') {
  const el = document.createElement(tag);
  el.className = cls;
  el.textContent = text;
  return el;
}

function button(text: string, action: string, click: () => void) {
  const btn = node('button', '', text);
  btn.type = 'button';
  btn.dataset.action = action;
  btn.onclick = click;
  return btn;
}

function field(label: string, value: string, change: (next: string) => void, options?: readonly string[]) {
  const wrapper = node('label', options ? 'select-field' : '', label);
  const control = options ? node('select') : node('input');
  if (options) for (const item of options) control.append(new Option(item, item));
  control.value = value;
  control.spellcheck = false;
  control.autocapitalize = 'off';
  control.autocomplete = 'off';
  control.oninput = () => change(control.value);
  wrapper.append(control);
  return wrapper;
}

function download(name: string, contents: string) {
  const link = node('a');
  link.href = URL.createObjectURL(new Blob([contents], { type: 'application/yaml' }));
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

export function createStudio() {
  const studio = node('section', 'studio');
  const drafts = structuredClone(presets);
  let draft = drafts[0];
  let request = example(draft.rules[0], draft.role);
  const title = node('div', 'studio-heading');
  const heading = node('div');
  heading.append(node('h1', '', 'Policy Studio'), node('p', '', 'Test a request locally. No traffic leaves this page.'));
  title.append(heading, field('Workload', draft.title, value => {
    draft = drafts.find(d => d.title === value)!;
    request = example(draft.rules[0] ?? presets[drafts.indexOf(draft)].rules[0], draft.role);
    drawRules();
    drawRequest();
  }, presets.map(p => p.title)));

  const layout = node('div', 'studio-layout');
  const editor = node('section', 'studio-editor');
  const toolbar = node('div', 'studio-tools');
  const count = node('h2');
  const list = node('div');
  const problems = node('div', 'studio-issues');
  problems.setAttribute('role', 'status');
  toolbar.append(count, button('Reset', 'reset-policy', () => {
    Object.assign(draft, structuredClone(presets[drafts.indexOf(draft)]));
    request = example(draft.rules[0], draft.role);
    drawRules();
    drawRequest();
  }), button('+ Add rule', 'add-rule', () => {
    let index = draft.rules.length + 1;
    while (draft.rules.some(r => r.name === 'rule_' + index)) index++;
    draft.rules.push({ ...request, name: 'rule_' + index, enabled: true, action: 'escalate', match: 'exact' });
    drawRules();
    list.lastElementChild?.querySelector<HTMLInputElement>('input[type=text], label input:not([type])')?.select();
  }));
  editor.append(toolbar, node('p', '', 'Deny wins over escalate, then allow. Use * for all roles. End a prefix with /.'),
    problems, list);

  const panel = node('section', 'studio-test');
  const impact = node('section', 'studio-impact');
  impact.setAttribute('role', 'status');
  const verdict = node('div', 'studio-verdict');
  verdict.setAttribute('role', 'status');
  const testFields = node('div', 'studio-fields');
  const details = node('details');
  const preview = node('pre');
  details.append(node('summary', '', 'Preview policy.yaml'), preview);
  const status = node('p');
  status.setAttribute('role', 'status');
  const copy = button('Copy YAML', 'copy-policy', async () => {
    try {
      await navigator.clipboard.writeText(preview.textContent ?? '');
      status.textContent = 'Copied policy.yaml';
    } catch {
      details.open = true;
      window.getSelection()?.selectAllChildren(preview);
      status.textContent = 'YAML selected. Use your device’s copy command.';
    }
  });
  const save = button('Download policy.yaml', 'save-policy', () => download('policy.yaml', preview.textContent ?? ''));
  const team = button('Save editable boundary', 'save-team', () =>
    download('boundary.yaml', JSON.stringify({ version: 2, role: request.role, rules: draft.rules }, null, 2) + '\n'));
  const controls = node('div', 'studio-tools');
  controls.append(save, copy);
  const scope = node('p');
  panel.append(impact, node('h2', '', 'Request tester'), testFields, verdict, controls, scope, details, team, status);
  layout.append(editor, panel);
  studio.append(title, layout);

  function refresh() {
    const enabled = draft.rules.filter(r => r.enabled).length;
    count.replaceChildren('Rules ', node('span', 'active-count', enabled + ' active'));
    status.textContent = '';
    problems.replaceChildren();
    preview.textContent = '';
    impact.replaceChildren();
    save.textContent = 'Download policy.yaml';
    copy.textContent = 'Copy YAML';
    team.textContent = 'Save editable boundary';
    save.disabled = copy.disabled = team.disabled = true;
    scope.textContent = '';
    list.querySelectorAll('.is-match').forEach(row => row.classList.remove('is-match'));
    try {
      const policy = compile(draft.rules);
      for (const note of policy.diagnostics) problems.append(node('div', '', note));
      const result = policy.decide(request);
      const { yaml, allowed } = policy.exportPolicy(request.role);
      preview.textContent = yaml;
      const suffix = ' · ' + request.role + ' (' + allowed + ' allowed)';
      save.textContent += suffix;
      copy.textContent += suffix;
      team.textContent += suffix;
      save.disabled = copy.disabled = team.disabled = false;
      scope.textContent = (allowed ? 'OpenShell · curl on 443.' : 'Deny all · No network access.') +
        ' The editable boundary keeps all roles.';
      if (presets[drafts.indexOf(draft)] === releasePreset) {
        const { before, after } = releaseImpact(policy, request.role);
        const title = node('div', 'impact-title');
        title.append(node('h2', '', 'Local simulation'),
          node('span', '', releaseTrace.length + ' requests · ' + request.role));
        const lookups = node('div', 'impact-lookups');
        lookups.append('Required lookups ', node('span', '', before.lookups + ' → '),
          node('strong', after.missing.length ? 'missing' : '', after.lookups));
        impact.append(title, lookups, node('p', '', 'Preset → edited rules'));
        const totals = node('div', 'studio-totals');
        for (const action of ['allow', 'escalate', 'deny'] as const) {
          const total = node('span', 'decision', action + ' ' + before[action] + ' → ' + after[action]);
          total.dataset.state = action;
          totals.append(total);
        }
        impact.append(totals);
        if (after.missing.length) impact.append(node('strong', 'missing', 'Missing · ' + after.missing.join(', ')));
      }
      verdict.dataset.state = result.action;
      verdict.replaceChildren(node('strong', 'decision', result.action), node('code', '', result.clause ?? 'Default'),
        node('p', '', result.reason));
      list.children[draft.rules.findIndex(r => r.name === result.clause)]?.classList.add('is-match');
    } catch (error) {
      const message = (error as Error).message;
      verdict.dataset.state = 'invalid';
      verdict.replaceChildren(node('strong', 'decision', 'Check input'), node('p', '', message));
      problems.append(node('div', '', message));
    }
  }

  function drawRequest() {
    function input(key: keyof RequestScope, options?: string[]) {
      return field(key, request[key], value => { request[key] = value; refresh(); }, options);
    }
    testFields.replaceChildren(input('method', methods), input('role'), input('host'), input('path'));
    refresh();
  }

  function drawRules() {
    list.replaceChildren();
    draft.rules.forEach((rule, i) => {
      const row = node('article', 'studio-rule');
      const top = node('div', 'studio-row');
      const enabled = node('input');
      enabled.type = 'checkbox';
      enabled.checked = rule.enabled;
      enabled.setAttribute('aria-label', 'Enable rule ' + (i + 1));
      enabled.onchange = () => { rule.enabled = enabled.checked; refresh(); };
      function input(key: Exclude<keyof Clause, 'enabled'>, options?: readonly string[]) {
        return field(key, rule[key], value => {
          Object.assign(rule, { [key]: value });
          refresh();
        }, options);
      }
      top.append(enabled, input('name'), input('action', actions), button('Test', 'try-rule', () => {
        request = example(rule, request.role);
        drawRequest();
        panel.scrollIntoView({ block: 'nearest' });
      }), button('Remove', 'remove-rule', () => { draft.rules.splice(i, 1); drawRules(); }));
      const bottom = node('div', 'studio-scope');
      bottom.append(input('method', methods), input('host'), input('role'), input('match', ['exact','prefix']), input('path'));
      row.append(top, bottom);
      list.append(row);
    });
    refresh();
  }
  drawRules();
  drawRequest();
  return studio;
}
