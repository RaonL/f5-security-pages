// Offline comparison of the BIG-IP TMOS version entered by the operator.
// CVE v5 "lessThan" excludes its endpoint. It is not an "unaffected" assertion.
const list = value => Array.isArray(value) ? value : [];
const clean = value => typeof value === 'string' ? value.trim() : '';
const unique = values => [...new Set(values)];
const numeric = /^\d{1,4}(?:\.\d{1,4}){2,3}$/;
const hotfix = /^(?:Hotfix-)?(?:BIG-?IP-)?(\d{1,4}(?:\.\d{1,5}){2,7}-(?:ENG|EHF)\d*)(?:\.iso)?$/i;
const wildcard = /^(\d{1,4}\.\d{1,4})\.(?:x\*?|\*)$/i;
const branch = version => version.split('.').slice(0, 2).join('.');
const release = value => clean(value).replace(/^v(?=\d)/i, '');
const build = value => release(value).match(hotfix)?.[1].toUpperCase();
const baseRelease = id => id.split('-')[0].split('.').slice(0, 4).join('.');
const lower = value => release(value).replace(wildcard, '$1.0');

function compare(a, b) {
  const x = a.split('.').map(Number);
  const y = b.split('.').map(Number);
  for (let n = 0; n < 4; n++) {
    const d = (x[n] ?? 0) - (y[n] ?? 0);
    if (d) return d;
  }
  return 0;
}

export function fixList(affected) {
  const labels = [];
  for (const entry of list(affected?.versions)) {
    const upper = clean(entry?.lessThan);
    if (entry?.status === 'affected' && /\d/.test(upper) && !/[x*]$/i.test(upper)) {
      labels.push(`영향 범위 상한(미포함) · ${upper}`);
    }
    if (entry?.status === 'unaffected' && clean(entry.version)) {
      labels.push(`영향 없음 명시 · ${entry.version}`);
    }
    for (const change of list(entry?.changes)) {
      if (change?.status === 'unaffected' && clean(change.at)) {
        labels.push(`영향 없음 명시 · ${change.at}`);
      }
    }
  }
  return unique(labels);
}

// Only apply a wildcard to its own release train. F5 lists parallel trains
// with "*" and may name several independent engineering builds in one train.
function match(entry, version, hf) {
  if (entry.versionType && !/^(custom|semver)$/i.test(entry.versionType)) return;
  if (entry.lessThan && entry.lessThanOrEqual) return 'unknown';
  if (!entry.lessThan && !entry.lessThanOrEqual) {
    if (hf) return hf === build(entry.version) ? entry.status : undefined;
    if (numeric.test(release(entry.version)) && !compare(version, release(entry.version))) return entry.status;
    return;
  }
  const start = lower(entry.version);
  if (!numeric.test(start)) return;
  const limit = release(entry.lessThan || entry.lessThanOrEqual);
  const upperHF = build(limit);
  const target = hf ? baseRelease(hf) : version;
  if (compare(target, start) < 0) return;
  if (numeric.test(limit)) {
    if (compare(target, limit) >= (entry.lessThan ? 0 : 1)) return;
  } else if (upperHF) {
    const base = baseRelease(upperHF);
    if (hf && hf === upperHF && entry.lessThan) return;
    if (compare(target, base) > 0 || entry.status !== 'affected') return;
  } else if (limit !== '*' && wildcard.exec(limit)?.[1] !== branch(target)) return;

  const changes = list(entry.changes);
  if (hf) {
    // Exact identity only. ENG and EHF are not interchangeable.
    const matches = unique(changes.filter(c => build(c?.at) === hf).map(c => c.status));
    if (matches.length === 1) return matches[0];
    return;
  }
  // A broad wildcard in an older bulletin can outlive its listed hotfixes.
  // Later standard builds need a separate, current vendor statement.
  const named = changes.map(c => build(c?.at)).filter(Boolean);
  if (limit === '*' && named.length && named.length === changes.length &&
      named.every(id => compare(version, baseRelease(id)) > 0)) return 'unknown';
  let status = entry.status;
  const steps = [];
  for (const change of changes) {
    const at = release(change?.at);
    if (build(at)) {
      if (change.status !== 'unaffected') return 'unknown';
      continue; // A named hotfix never changes the status of a normal release.
    }
    if (!numeric.test(at) || branch(at) !== branch(version)) return 'unknown';
    if (compare(at, version) <= 0) steps.push({ at, status: change.status });
  }
  steps.sort((a, b) => compare(a.at, b.at));
  for (let i = 0; i < steps.length; i++) {
    if (i && !compare(steps[i - 1].at, steps[i].at) && status !== steps[i].status) return 'unknown';
    status = steps[i].status;
  }
  return status;
}

const aliases = new Map([
  ['GTM', 'DNS'], ['ASM', 'WAF'], ['AWAF', 'WAF'], ['ADVANCED WAF', 'WAF'],
  ['ADVANCED WEB APPLICATION FIREWALL', 'WAF'], ['ACCESS POLICY MANAGER', 'APM'],
  ['LOCAL TRAFFIC MANAGER', 'LTM'], ['ADVANCED FIREWALL MANAGER', 'AFM'],
  ['POLICY ENFORCEMENT MANAGER', 'PEM'], ['SSL ORCHESTRATOR', 'SSLO']
]);
function moduleName(input) {
  const s = clean(input).toUpperCase().replace(/^BIG-?IP\s+/, '');
  return aliases.get(s) || s;
}
const known = new Set('LTM APM AFM WAF DNS PEM CGNAT SSLO SWG FPS AVR AAM'.split(' '));
const productName = /^(?:F5\s+)?BIG[- ]?IP(?:\s+TMOS)?$/i;

function conditions(item, modules, selected) {
  const names = modules.map(moduleName).filter(m => !/^(?:ALL|ALL MODULES)$/.test(m));
  if (names.some(m => known.has(m) && !selected.has(m))) {
    return `영향 범위에 해당합니다. ${names.filter(m => known.has(m)).join(' · ')} 사용 여부를 확인하세요.`;
  }
  const text = clean(item.description);
  if (/\bVDI\b/i.test(text) && /profile/i.test(text) && names.includes('APM')) {
    return 'APM을 활성화하고 가상 서버에 VDI 프로파일을 연결했는지 확인하세요.';
  }
  if (/APM access policy/i.test(text) && /virtual server/i.test(text)) {
    return '가상 서버에 APM 접근 정책이 연결되어 있는지 확인하세요.';
  }
  if (names.some(m => !known.has(m))) return `공지의 적용 조건을 확인하세요. ${modules.join(' · ')}`;
  if (/\b(?:when|if|only|configured|enabled|provisioned|profile|irule|with access to)\b/i.test(text)) {
    return '버전이 영향 범위에 포함됩니다. 공지에 명시된 기능과 설정 조건을 대조하세요.';
  }
  if (!modules.length || !text) return '버전이 영향 범위에 포함됩니다. 적용 모듈과 설정 조건은 원문에서 확인하세요.';
}

export function assess(item, device) {
  const result = (status, reason, fixes = []) => ({ status, reason, fixes });
  const products = list(item?.affected);
  const tmos = products.filter(p => productName.test(clean(p?.product)));
  if (!tmos.length) {
    if (!products.length || products.some(p => /^(?:n\/a|unknown|미기재)?$|BIG[- ]?IP(?! Next)/i.test(clean(p?.product)))) {
      return result('unknown', '공지의 제품 표기로는 BIG-IP TMOS 적용 여부를 확정할 수 없습니다.');
    }
    return result('other', 'BIG-IP TMOS 외 제품에 대한 공지입니다.');
  }
  const version = release(device?.version);
  const hf = build(version);
  if (!hf && !numeric.test(version)) {
    return result('unknown', '정확한 설치 버전 또는 공지에 명시된 전체 핫픽스 빌드명이 필요합니다.');
  }
  const train = branch(hf || version);
  const selected = new Set(list(device.modules).map(moduleName));
  const results = [];
  const fixes = [];
  for (const product of tmos) {
    const entries = list(product.versions).filter(e => e && branch(build(e.version) || lower(e.version)) === train);
    fixes.push(...fixList({versions: entries}));
    const statuses = unique(entries.map(e => match(e, version, hf)).filter(Boolean));
    if (statuses.length !== 1) {
      results.push(result('unknown', statuses.length > 1 ? '공지의 적용 범위가 서로 겹칩니다. 원문을 확인하세요.' :
        '이 버전의 상태가 명시되지 않았습니다. 미기재 버전과 영향 상한만으로는 조치 완료를 판단할 수 없습니다.'));
    } else if (statuses[0] === 'unaffected') {
      results.push(result('fixed', '공개 CVE 기록에서 이 버전 또는 빌드를 영향 없음으로 명시했습니다.'));
    } else if (statuses[0] === 'affected') {
      const why = conditions(item, list(product.modules), selected);
      results.push(why ? result('conditional', why) :
        result('affected', '입력한 버전과 모듈이 공지의 영향 범위에 포함됩니다. 실제 설정은 별도로 확인하세요.'));
    } else results.push(result('unknown', '공개 CVE 기록에서 이 버전의 영향 여부를 확인하지 못했습니다.'));
  }
  // One fixed module cannot clear an affected or undocumented module.
  for (const status of ['affected', 'conditional', 'unknown', 'fixed']) {
    const found = results.find(r => r.status === status);
    if (found) return { ...found, fixes: unique(fixes) };
  }
}
