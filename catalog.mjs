import {assess,fixList} from './rules.mjs?v=c8e751cad73c7b00';

export const names={affected:'영향 범위',conditional:'조건 확인',fixed:'영향 없음 명시',unknown:'미확인',other:'다른 제품'};
export const modules='LTM APM AFM WAF DNS PEM CGNAT SSLO SWG FPS AVR AAM'.split(' ');
export const unique=xs=>[...new Set(xs.filter(Boolean))];
export const day=t=>new Date(new Date(t).getTime()+32400000).toISOString().slice(0,10);
export const number=n=>n.toLocaleString('ko-KR');
export const score=s=>s==null?'미평가':s.toFixed(1);
export const level=s=>s==null?'미평가':s>=9?'Critical':s>=7?'High':s>=4?'Medium':s>0?'Low':'None';
export const cvref=i=>'https://www.cve.org/CVERecord?id='+i.id;
export const periodMatch=(i,p,today)=>{
  if(!p) return true;
  const updated=p.startsWith('u');
  if(updated && i.updated<=i.published)return false;
  const days=(Date.parse(today)-Date.parse(updated?i.revised:i.date))/86400000;
  return days>=0 && days<Number(p.replace('u',''));
};
export function family(s){
  if(/NGINX/i.test(s))return 'NGINX';
  if(/BIG[- ]?IP Next/i.test(s))return 'BIG-IP Next';
  if(/BIG[- ]?IP/i.test(s))return 'BIG-IP';
  if(/BIG[- ]?IQ/i.test(s))return 'BIG-IQ';
  if(/F5OS|VELOS|rSeries/i.test(s))return 'F5OS / 플랫폼';
  if(/distributed cloud|volterra/i.test(s))return 'Distributed Cloud';
  if(/AI (guardrails|gateway|red team)|calypso/i.test(s))return 'AI';
  return '기타 제품';
}
const kinds=[
  [/remote code execution|arbitrary (?:system )?(?:command|code)|\bRCE\b/i,'코드·명령 실행 위험'],
  [/authentication bypass|bypass .*authentication/i,'인증 우회 위험'],
  [/denial.of.service|\bDoS\b|terminate|crash/i,'서비스 중단 위험'],
  [/privilege escalation|escalat\w+ privileges/i,'권한 상승 위험'],
  [/cross.site scripting|\bXSS\b/i,'교차 사이트 스크립팅 위험'],
  [/information (?:leak|disclosure)|sensitive information/i,'정보 노출 위험'],
  [/SQL injection/i,'SQL 삽입 위험'],[/bypass/i,'보안 통제 우회 위험']
];
export function enrich(i,notes){
  const note=notes[i.id];
  i.note=note?.updated===i.updated?note:null;
  i.date=day(i.published);i.revised=day(i.updated);
  i.level=level(i.score);
  i.products=unique(i.affected.map(a=>a.product)).join(' · ')||'제품 미기재';
  i.mods=unique(i.affected.flatMap(a=>a.modules).filter(x=>!/^(all|all modules|n\/a)$/i.test(x))).join(' · ');
  i.families=unique(i.affected.map(a=>family(a.product)));if(!i.families.length)i.families=[family(i.title)];
  i.kind=kinds.find(([re])=>re.test(i.title+' '+i.description))?.[1]||'적용 조건 확인';
  const t=i.title.replace(/ vulnerability$/i,'').trim();
  i.subject=(t && t.length<80 && !/^n\/a|^CVE-|^미기재/i.test(t)?t:i.products.slice(0,70));
  if(i.mods && i.mods.length<24 && !i.subject.toLowerCase().includes(i.mods.toLowerCase()))i.subject+=' '+i.mods;
  if(i.component){
    i.families=['외부 구성요소',i.component];
    i.subject=i.component+' · '+i.subject;
  }
  i.query=[i.id,i.products,i.mods,i.description,i.title,i.kind,i.note?.summary,i.note?.action,i.note?.fixes,...i.links,...i.families].join(' ').toLowerCase();
  return i;
}
export function life(device,db,today){
  const version=device.version.replace(/^(?:hotfix-)?(?:big-?ip-|v)?/i,'');
  const train=version.match(/^\d+\.\d+(?=\.\d)/)?.[0];
  const sw=db.branches.find(b=>b.version===version)||db.branches.find(b=>b.version===train);
  const hw=db.hardware.find(h=>h.model===device.model);
  return [['SW 개발 종료',sw?.development],['SW 기술지원 종료',sw?.support],['장비 정규지원 종료',hw?.software],['장비 기술지원 종료',hw?.support]]
    .map(([label,value])=>({label,value:value||'미확인',ended:Boolean(value&&today>=value)}));
}
export function range(v){
  let x=v.version||'미기재';
  if(v.lessThan==='*')x+=' 이상 · 상한 미기재';
  else if(v.lessThan)x+=' 이상 ~ '+v.lessThan+' 미만';
  else if(v.lessThanOrEqual)x+=' 이상 ~ '+v.lessThanOrEqual+' 이하';
  return x;
}
export const vstatus=s=>({affected:'영향',unaffected:'영향 없음',unknown:'미확인'}[s]||'미확인');
export const summary=i=>i.component?'외부 구성요소 공지입니다. F5 제품의 영향 여부와 보호 대상 서버의 취약 여부는 각각 확인하세요.':i.note?.summary||`${i.subject} 관련 공지입니다. ${i.kind==='적용 조건 확인'?'영향 제품과 상세 설정 조건을 원문에서 확인하세요.':i.kind+'과 관련된 제품 버전과 설정을 확인하세요.'}`;
export const action=i=>i.component?'구성요소 공급사의 수정 버전을 확인하고 MyF5에서 제품별 영향과 완화 조건을 대조하세요.':i.note?.action||'MyF5에서 사용 중인 버전 계열의 수정 릴리스와 임시 조치 제공 여부를 확인하세요. 지원이 종료된 버전은 전환 가능 여부도 함께 검토하세요.';
export function compare(i,d) {
  if(i.component)return {status:'other',name:'별도 검토',reason:'외부 구성요소의 버전은 TMOS와 직접 비교할 수 없습니다.',fixes:[]};
  const a=assess(i,d);
  const version=d.version.trim().replace(/^v/i,'');
  const train=version.split('.').slice(0,2).join('.');
  if (i.note?.conflict?.some(v=>v.startsWith(train+'.'))) {
    return {status:'unknown',name:names.unknown,reason:'CVE와 릴리스 노트의 적용 범위가 일부 달라 F5 확인이 필요합니다.',fixes:[]};
  }
  const exact=i.note?.fixedTMOS?.includes(version);
  if(exact && a.status==='unknown'){
    return {status:'fixed',name:'수정 버전 일치',reason:'설치 버전이 BIG-IP 공식 릴리스 노트의 수정 버전과 일치합니다.',fixes:[]};
  }
  if(exact && ['conditional','affected'].includes(a.status)){
    return {status:'unknown',name:names.unknown,reason:'CVE와 릴리스 노트의 적용 범위가 달라 F5 확인이 필요합니다.',fixes:[]};
  }
  return {...a,name:names[a.status]};
}
export function draft(i,devices,db,today){
  if(i.component)return [`[외부 구성요소 보안 공지] ${i.id} · ${i.component}`,'','안녕하세요.',i.title,summary(i),action(i),...i.links,cvref(i)].join('\n');
  const lines=[`[F5 보안 공지] ${i.id} · ${i.subject}`,'','안녕하세요.','',`${today} 기준으로 F5 보안 공지와 검토 사항을 안내드립니다.`,'',summary(i),`공개일 ${i.date}  /  수정일 ${i.revised}  /  CVSS v3.1 ${score(i.cvss31)}  /  v4.0 ${score(i.cvss40)}`];
  if(i.kev)lines.push('CISA에서 실제 악용 사례를 확인한 취약점입니다. 우선 검토를 권장합니다.');
  if(devices.length)lines.push('','[장비별 검토]');
  for(const d of devices){
    const a=compare(i,d);
    lines.push(`${d.name} · ${d.model} · BIG-IP ${d.version} · ${d.modules.join(', ')||'모듈 미입력'}`,`- ${a.name}  |  ${a.reason}`);
    for(const e of life(d,db,today).filter(x=>x.ended))lines.push(`- ${e.label} ${e.value}`);
    for(const f of a.fixes)lines.push('- '+f);
  }
  lines.push('','[공지에 기재된 버전]');
  for(const a of i.affected){
    const labels=a.versions.filter(v=>v.status==='affected').map(range);
    lines.push(`${a.product} ${a.modules.join(' · ')}  |  ${labels.join(', ')||'원문 확인 필요'}`,...fixList(a).map(f=>'- '+f));
  }
  lines.push('','[권고 사항]',action(i));
  if(i.note?.reviewSource)lines.push(i.note.reviewSource);
  if(i.note?.fixes)lines.push(i.note.fixes,i.note.source);
  lines.push('영향 범위의 상한은 수정 버전을 보증하지 않습니다. 지원 종료 버전이나 미기재 버전은 별도 확인이 필요합니다.','','[참고 자료]',...i.links,cvref(i),'','감사합니다.');
  return lines.join('\n');
}
