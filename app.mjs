import {compare,day,number,score,names,modules,unique,periodMatch,enrich,life,range,vstatus,summary,action,cvref,draft} from './catalog.mjs?v=a75f19a48f6c6408';
const $=s=>document.querySelector(s), all=s=>[...document.querySelectorAll(s)];
const esc=v=>String(v??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const tag=(s,c='')=>`<span class="tag ${c}">${esc(s)}</span>`;
const badge=i=>tag(i.score==null?'점수 미기재':i.level+'  '+score(i.score),i.level);
const link=(url,label)=>`<a href="${esc(url)}" class="source" target="_blank" rel="noopener">${esc(label)} ↗</a>`;
const btn=(k,s,c='minor')=>`<button type="button" data-do="${k}" class="${c}">${s}</button>`;
const read=k=>{try{const x=JSON.parse(localStorage.getItem('f5st:'+k));if(Array.isArray(x))return x;}catch{}return []};
const save=(k,x)=>{try{if(x)localStorage.setItem('f5st:'+k,JSON.stringify(x));else localStorage.removeItem('f5st:'+k)}catch{alert('이 브라우저에서는 저장할 수 없습니다. 현재 화면에서만 사용합니다.')}};
const valid=d=>d&&['name','version','model'].every(k=>typeof d[k]==='string')&&Array.isArray(d.modules)&&d.modules.every(m=>modules.includes(m));
const bookmarks=new Set(read('saved').filter(v=>typeof v==='string'));
let devices=read('units').filter(valid),items=[],sources={cve:"",kev:""},db={models:[],hardware:[],branches:[]},mode='all',page=1,selected=null,today=day(Date.now());
let matches=new Map(),stamp='';
const pageSize=15;
const modal=$('#modal'),body=$('#contents'),results=$('#results');
const filters=['prod','severity','period','impact','order'];
const statData=[
  ['전체 CVE','#1b283f','M4 5h16v14H4z M8 9h8M8 13h8M8 16h4'],
  ['7일 내 공개','#245eac','M4 6h16v14H4z M8 3v6M16 3v6M4 11h16M10 15h4'],
  ['Critical','#bc062c','M12 3 22 21H2z M12 10v4M12 17h.01'],
  ['High','#b74a0a','m5 12 7-7 7 7M5 19l7-7 7 7'],
  ['CISA KEV','#6932ac','M12 2 3 6v6q0 6 9 10 9-4 9-10V6z M8 12l3 3 5-6']
];
async function fetchData(file){
  const res=await fetch('./'+file+'.json',{cache:'no-cache',credentials:'omit'});
  if(!res.ok)throw Error(file);return res.json();
}
function chart(){
  const months=Array.from({length:6},(_,n)=>{const d=new Date(today);d.setUTCDate(1);d.setUTCMonth(d.getUTCMonth()+n-5);const month=d.toISOString().slice(0,7);
    return [month,items.filter(i=>i.date.startsWith(month)).length]});
  const max=Math.max(1,...months.map(m=>m[1]));
  $('#chart').innerHTML=months.map(([m,n])=>`<div class="bar" style="height:${n/max*89}%" aria-label="${m} 신규 ${n}건"><b>${n}</b><span>${+m.slice(5)}월</span></div>`).join('');
  const totals=[items.length,items.filter(i=>periodMatch(i,'7',today)).length,...['Critical','High'].map(l=>items.filter(i=>i.level===l).length),items.filter(i=>i.kev).length];
  $('#stats').innerHTML=statData.map(([s,c,p],n)=>`<button data-stat="${n}" style="--tone:${c}"><span>${s}</span><svg viewBox="0 0 24 24" aria-hidden="true"><path d="${p}"/></svg><b>${number(totals[n])}</b></button>`).join('');
}
function updateMode(){
  $('#qty').textContent=devices.length;
  all('[data-mode]').forEach(b=>b.setAttribute('aria-pressed',b.dataset.mode===mode));
  $('#fleet').hidden=$('#impact').hidden=mode!=='mine';
  $('#viewName').textContent={all:'전체 보안 공지',mine:'장비별 영향 검토',saved:'저장한 공지'}[mode];
  if(mode==='mine'){
    $('#units').innerHTML=devices.map((d,n)=>{
      const ends=life(d,db,today),hits=items.filter(i=>['affected','conditional'].includes(matches.get(i.id)[n].status)).length;
      return `<article class="unit"><div class="flex"><h3>${esc(d.name)}</h3><button class="edit" data-edit="${n}">수정</button><button data-remove="${n}">삭제</button></div><p>${esc(d.model)} · BIG-IP ${esc(d.version)} · ${esc(d.modules.join(' · ')||'모듈 미입력')}</p><div class="flex">${tag('영향 범위·조건 확인 '+hits+'건','conditional')}${tag('미확인 '+number(items.filter(i=>matches.get(i.id)[n].status==='unknown').length)+'건')}${ends.filter(e=>e.ended).map(e=>tag(e.label,'end')).join('')}</div><details><summary>지원 종료일</summary>${ends.map(e=>`<p>${e.label}　${esc(e.value)}</p>`).join('')}<p>일반 지원 기준입니다. FIPS와 계약 예외는 별도 확인하세요.</p></details></article>`
    }).join('')||'<p>먼저 검토할 장비를 추가하세요.</p>';
  }
}
function refreshDevices(){
  matches=new Map(items.map(i=>[i.id,devices.map(d=>compare(i,d))]));
  updateMode();
}
function render(){
  const query=$('#q').value.trim().toLowerCase().split(/\s+/);
  const [product,severity,period,impact,order]=filters.map(k=>$('#'+k).value), kev=$('#kev').checked;
  const stats=[!period&&!severity&&!kev,period==='7',severity==='Critical',severity==='High',kev];
  all('[data-stat]').forEach((b,n)=>b.setAttribute('aria-pressed',stats[n]&&(n>0||!product&&!query[0]&&mode==='all')));
  const accepts=r=>impact==='review'?['affected','conditional'].includes(r.status):impact?r.status===impact:r.status!=='other';
  const data=items.filter(i=>(mode!=='saved'||bookmarks.has(i.id))&&(mode!=='mine'||matches.get(i.id).some(accepts))&&
    (!product||i.families.includes(product))&&(!severity||i.level===severity)&&(!kev||i.kev)&&periodMatch(i,period,today)&&query.every(q=>i.query.includes(q)));
  if(order==='score')data.sort((a,b)=>(b.score??-1)-(a.score??-1));
  if(order==='updated')data.sort((a,b)=>b.updated.localeCompare(a.updated));
  $('#count').textContent=number(data.length)+'건';
  const last=Math.max(1,Math.ceil(data.length/pageSize));page=Math.max(1,Math.min(page,last));
  const rows=data.slice((page-1)*pageSize,page*pageSize);
  const heading='<div class="line cap"><span>CVE 번호</span><span>심각도</span><span>제품 및 검토 항목</span><span>공개일</span><span>수정일</span><span>저장</span></div>';
  results.innerHTML=rows.length?heading+rows.map(i=>{
    const impactTags=mode==='mine'?matches.get(i.id).map((a,n)=>tag(devices[n].name+' · '+a.name,a.status+' flag')).join(''):'';
    const star=bookmarks.has(i.id);
    return `<article class="line" data-id="${i.id}"><div><button class="id" data-open="${i.id}">${i.id}</button><div>${i.kev?tag('CISA KEV','kev flag'):''}${periodMatch(i,'7',today)?tag('신규','blue flag'):periodMatch(i,'u7',today)?tag('수정','blue flag'):''}</div></div>
    <div>${badge(i)}</div><div><div class="headline">${esc(i.subject)} <small>${i.links[0]?esc(i.links[0].split('/').pop()):''}</small></div><span class="sub abstract">${esc(i.component?'외부 구성요소 · TMOS 별도 검토':i.note?.summary||i.kind)}</span>${impactTags}</div>
    <time><i>공개 </i>${i.date}</time><time><i>수정 </i>${i.revised}</time><button class="star" aria-pressed="${star}" aria-label="${i.id} 저장" data-star="${i.id}">${star?'★':'☆'}</button></article>`
  }).join(''):`<div class="empty"><h3>${mode==='mine'&&!devices.length?'장비를 등록하면 적용 조건을 비교합니다.':mode==='saved'&&!bookmarks.size?'저장한 공지가 없습니다.':'조건에 맞는 공지가 없습니다.'}</h3><p>${mode==='saved'?'공지의 별표를 눌러 이 브라우저에 저장하세요.':'검색 결과가 없어도 영향이 없다고 단정할 수 없습니다.'}</p>${mode==='mine'&&!devices.length?btn('new','장비 등록','primary'):btn('all','전체 공지 보기')}</div>`;
  const start=Math.max(1,Math.min(last-4,page-2));
  const pg=(n,label,disabled=false)=>`<button data-pg="${n}" ${n===page&&typeof label==='number'?'aria-current="page"':''} ${disabled?'disabled':''}>${label}</button>`;
  $('#pagination').innerHTML=last===1?'':pg(1,'«',page===1)+pg(page-1,'‹',page===1)+Array.from({length:Math.min(last,5)},(_,n)=>pg(start+n,start+n)).join('')+pg(page+1,'›',page===last)+pg(last,'»',page===last);
}
function reset(next=mode){
  mode=next;page=1;
  $('#q').value='';$('#kev').checked=false;
  filters.forEach(k=>$('#'+k).selectedIndex=0);
  updateMode();render();
}
function show(title,html,buttons){
  $('#dialogTitle').textContent=title;body.innerHTML=html;$('#actions').innerHTML=buttons;
  if(!modal.open)modal.showModal();
  body.scrollTop=0;$('.toolbar button').focus({preventScroll:true});
}
function deviceForm(n=-1){
  const d=devices[n]||{name:'',model:'',version:'',modules:[]};
  const models=unique([d.model,...db.models,'BIG-IP VE','기타 / 미확인']);
  const versions=unique(items.flatMap(i=>i.affected.filter(p=>/^BIG-IP$/i.test(p.product)).flatMap(p=>p.versions.flatMap(v=>[v.version,v.lessThan,...(v.changes||[]).map(c=>c.at)])))).filter(x=>/^\d+(\.\d+){2,3}$/.test(x)).sort((x,y)=>y.localeCompare(x,'en',{numeric:true}));
  show(n<0?'BIG-IP 장비 등록':'장비 정보 수정',`<form id="device" autocomplete="off">
  <label>장비 별칭<input id="alias" required maxlength="36" placeholder="예시 · 외부망 1호기" value="${esc(d.name)}"></label>
  <label>장비 모델<select id="model" required><option value="">모델 선택</option>${models.map(m=>`<option ${m===d.model?'selected':''}>${esc(m)}</option>`).join('')}</select></label>
  <label>BIG-IP 설치 버전<input id="version" required maxlength="80" list="versions" placeholder="예시 · 17.5.1.11" value="${esc(d.version)}"><datalist id="versions">${versions.map(v=>`<option value="${esc(v)}"></option>`).join('')}</datalist>
  <span class="sub">직접 입력하거나 공개 CVE에 등장하는 버전 중에서 선택하세요. ENG·EHF는 전체 빌드명으로 입력하세요.</span></label>
  <fieldset><legend>사용 모듈 · 복수 선택</legend><div class="flex">${modules.map(m=>`<label><input type="checkbox" value="${m}" ${d.modules.includes(m)?'checked':''}>${m==='WAF'?'WAF / ASM':m}</label>`).join('')}</div></fieldset>
  <p class="note">모듈을 모르시면 비워 두세요. 장비 정보는 전송하지 않습니다. 개인 식별 정보나 IP 주소는 입력하지 마세요.</p></form>`,btn('cancel','취소')+'<button class="primary" type="submit" form="device">장비 '+(n<0?'등록':'수정')+'</button>');
  $('#device').onsubmit=e=>{
    e.preventDefault();
    const v=$('#version'),a=$('#alias');
    if(!a.value.trim())return a.focus();
    if(!/^(?:Hotfix-)?(?:BIG-?IP-|v)?\d+(\.\d+){2,7}(-(ENG|EHF)\d*(\.iso)?)?$/i.test(v.value.trim())){v.setCustomValidity('17.5.1.11처럼 정확한 버전 또는 전체 ENG·EHF 빌드명을 입력하세요.');v.reportValidity();v.oninput=()=>v.setCustomValidity('');return}
    const row={name:a.value.trim(),model:$('#model').value,version:v.value.trim(),modules:all('fieldset input:checked').map(x=>x.value)};
    devices[n<0?devices.length:n]=row;
    persist();refreshDevices();
    if(selected){detail(selected);return}
    modal.close();reset('mine');if(items.some(i=>matches.get(i.id).some(a=>['affected','conditional'].includes(a.status))))$('#impact').value='review';render();$('#fleet').scrollIntoView();
  }
}
function persist(){save('units',$('#keep').checked?devices:null)}

function table(head,rows){return `<table><thead><tr>${head.map(h=>'<th>'+h+'</th>').join('')}</tr></thead><tbody>${rows.map(cells=>`<tr>${cells.map(c=>'<td>'+c+'</td>').join('')}</tr>`).join('')}</tbody></table>`}
function coverage(p){
  const rows=p.versions.map(v=>{
    const changes=(v.changes||[]).map(x=>`${esc(x.at)} · ${vstatus(x.status)}`).join('<br>');
    return [esc(range(v)),tag(vstatus(v.status),v.status==='affected'?'affected':v.status==='unaffected'?'fixed':''),changes||'—'];
  });
  return `<div class="sheet"><h4>${esc(p.product)}　${esc(p.modules.join(' · '))}</h4>${rows.length?table(['버전 범위','기본 판정','상태 변경·예외'],rows):'<p>구조화된 버전 정보가 없습니다.</p>'}</div>`;
}
function review(i){
  if(!devices.length)return '<div class="note">BIG-IP 버전과 모듈을 입력하면 이 공지의 적용 조건을 장비별로 비교할 수 있습니다. '+btn('new','장비 등록')+'</div>';
  const rows=devices.map((d,n)=>{
    const a=matches.get(i.id)[n],ends=life(d,db,today).filter(e=>e.ended);
    return [`<b>${esc(d.name)}</b><span class="sub">${esc(d.model)} · ${esc(d.version)}<br>${esc(d.modules.join(' · ')||'모듈 미입력')}</span>`,tag(a.name,a.status)+ends.map(e=>'<br>'+tag(e.label+' '+e.value,'end flag')).join(''),esc(a.reason)+a.fixes.map(f=>`<span class="sub">${esc(f)}</span>`).join('')];
  });
  return '<div class="sheet">'+table(['장비 및 버전','검토 결과','확인 사항'],rows)+'</div><div class="flex" style="margin-top:10px">'+btn('new','＋ 장비 추가')+'</div>';
}
function detail(i){
  selected=i;
  const advisory=i.links.map(l=>link(l,'F5 '+l.split('/').pop())).join('');
  if(i.component){
    show(i.id,`<div class="flex">${tag('외부 구성요소','blue')}${badge(i)}${i.kev?tag('CISA KEV · '+i.kev,'kev'):''}</div>
    <h2>${esc(i.component)} · ${esc(i.title)}</h2><p>공개 ${i.date} · 수정 ${i.revised} (KST) · ${esc(i.cna)}</p>
    <div class="note">${esc(summary(i))} BIG-IP 장비별 자동 판정에서 제외됩니다.</div>
    <h3>공식 자료</h3><div class="flex">${advisory}${link(cvref(i),'CVE 기록')}</div>
    <p>${esc(action(i))}</p><h3>구성요소 버전 범위</h3>${i.affected.map(coverage).join('')||'원문 확인 필요'}
    <details><summary>등록 기관의 설명 원문</summary><p class="literal">${esc(i.description)}</p></details>`,
    btn('save',bookmarks.has(i.id)?'★ 저장 해제':'☆ 저장')+btn('copyurl','링크 복사')+btn('print','인쇄 / PDF')+btn('draft','고객 메일 초안','primary'));
    return;
  }
  const workaround=i.workaround&&!/change_me/i.test(i.workaround)&&!/^(?:none|n\/a)\.?$/i.test(i.workaround)?'<p class="literal">'+esc(i.workaround)+'</p>':'<p>이 CVE 기록에서 별도의 완화 조치를 확인하지 못했습니다. F5 원문을 확인하세요.</p>';
  show(i.id,`<div class="flex">${badge(i)}${i.kev?tag('CISA KEV · '+i.kev,'kev'):''}${tag('CVSS v3.1  '+score(i.cvss31))}${tag('CVSS v4.0  '+score(i.cvss40))}</div>
  <h2>${esc(i.subject)}</h2><span class="sub">공개 ${i.date} · 수정 ${i.revised} (KST) · 등록 기관 ${esc(i.cna||'미기재')}</span>
  <p>${esc(summary(i))}</p>${i.kev?'<div class="note">CISA가 실제 악용을 확인한 취약점입니다. 적용 여부와 대응 이력을 우선 확인하세요.</div>':''}
  <h3>내 장비 검토</h3>${review(i)}
  <h3>조치 및 수정 버전</h3><p>${esc(action(i))}</p>
  ${i.note?.fixes?`<div class="note"><b>공식 문서에서 확인한 수정 버전</b><p>${esc(i.note.fixes)}</p>${link(i.note.source,'수정 근거')}</div>`:'<p>별도 검증한 정식 수정 버전이 없습니다. 아래 범위와 MyF5 공지를 대조하세요.</p>'}
  <details><summary>완화 조치 원문</summary>${workaround}</details>
  <h3>제품별 버전 범위</h3><p>영향 범위의 상한은 수정 버전과 다를 수 있습니다. ENG·EHF는 공지에 명시된 전체 빌드명을 대조하세요.</p>
  ${i.affected.map(coverage).join('')||'<p>공식 문서에서 적용 버전을 확인하세요.</p>'}
  <div class="note">지원 종료 버전은 F5의 평가에서 제외될 수 있습니다. 공지에 없는 버전은 미확인으로 표시합니다. 장비 설정과 지원 계약에 따라 실제 조치가 달라집니다.</div>
  <details><summary>등록 기관의 설명 원문</summary><p class="literal">${esc(i.description.replace(/\n{3,}/g,'\n\n'))}</p></details>
  <h3>공식 자료</h3><div class="flex">${advisory}${i.note?.reviewSource?link(i.note.reviewSource,'대조할 릴리스 노트'):''}${link(cvref(i),'CVE 기록')}${i.kev?link('https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext='+i.id,'CISA KEV'):''}</div>`,
  btn('save',bookmarks.has(i.id)?'★ 저장 해제':'☆ 저장')+btn('copyurl','링크 복사')+btn('print','인쇄 / PDF')+btn('draft','고객 메일 초안','primary'));
}
function mail(){
  show('고객 메일 초안',`<p>필요한 부분을 편집한 뒤 복사하세요. 등록한 장비 별칭과 버전이 포함됩니다. 메일은 자동으로 발송되지 않습니다.</p><textarea aria-label="메일 내용" spellcheck="false">${esc(draft(selected,devices,db,today))}</textarea>`,btn('back','공지로 돌아가기')+btn('copy','본문 복사','primary'));
}
function about(){
  show('수집·판정 기준',`<h2>공개 공지를 바탕으로 한 1차 검토</h2>
  <p>CVE List에서 F5가 등록했거나 제조사가 F5로 명시된 공개 기록을 수집합니다. 외부 구성요소는 CVE 원문에 F5 K 문서 링크가 있거나 MyF5 제목에 CVE가 명시된 공지 또는 별도로 대조한 공지만 포함합니다. MyF5 전체 목록과 차이가 있을 수 있습니다. CISA KEV는 실제 악용이 알려진 취약점 목록입니다. 미등재 항목도 검토가 필요합니다.</p>
  <p>한국 시간 02·06·10·14·18·22시 24분에 공지를 확인합니다. GitHub 실행이 늦어질 수 있으며 수집 실패 시 마지막 정상 배포본을 유지합니다. 화면 날짜는 사이트 변경 시점입니다. CVE가 연결되지 않은 공개 권고는 MyF5 목록에서 확인하세요.</p>
  <h3>점수와 날짜</h3><p>등록 기관의 CVSS v3.1과 v4.0 중 높은 기본 점수로 분류합니다. 두 항목 모두 기재되지 않은 공지는 점수 미기재로 표시합니다. 다른 CVSS 기준의 점수가 있을 수 있습니다. 최근 수정은 CVE 레코드의 최종 수정일을 기준으로 하며 메타데이터 변경도 포함됩니다. 최근 기간은 오늘을 포함한 한국 날짜입니다.</p>
  <h3>장비별 판정</h3><p>BIG-IP TMOS만 비교합니다. 설치 버전이 공지의 영향 범위 안에 있어도 모듈·설정 확인이 필요하면 조건 확인으로 표시합니다. ‘영향 없음 명시’는 공개 기록에 명시된 버전과 빌드에 한합니다. ‘수정 버전 일치’는 공식 릴리스 노트에서 확인한 정식 버전과 정확히 일치할 때만 표시합니다. 이후 버전에 대한 판정은 유추하지 않습니다. 버전 미기재, 모호한 범위, 확인되지 않은 핫픽스는 미확인입니다.</p>
  <p>장비와 소프트웨어의 지원 종료는 별도로 표시합니다. 일반 지원 일정만 반영하며 FIPS 예외와 개별 지원 계약, 하드웨어별 설치 호환성은 확인이 필요합니다.</p>
  <h3>정보 보호</h3><p>장비는 기본적으로 새로고침 시 지워집니다. 기기 저장을 선택하면 같은 브라우저의 이 사이트 주소 영역에 남습니다. 공용 PC에서는 저장을 피하세요. 검색어와 장비 정보는 주소나 공유 링크에 포함하지 않습니다.</p>
  <h3>반영 자료</h3><div class="flex">${link('https://github.com/CVEProject/cvelistV5/tree/'+sources.cve,'CVE List '+sources.cve.slice(0,8))}${link('https://github.com/cisagov/kev-data','KEV '+sources.kev)}${link('https://raonl.github.io/f5-lifecycle-pages/','Lifecycle Tracker')}</div>`,btn('cancel','닫기','primary'));
}
function saveStar(id){
  if(bookmarks.has(id))bookmarks.delete(id);else bookmarks.add(id);
  save('saved',[...bookmarks]);render();
}
async function copy(s,b){
  try{await navigator.clipboard.writeText(s);const t=b.textContent;b.textContent='복사 완료';setTimeout(()=>b.textContent=t,1500)}
  catch{if($('textarea')){$('textarea').select();alert('선택한 본문을 직접 복사하세요.')}else prompt('아래 주소를 복사하세요.',s)}
}
function goToHash(){
  const id=location.hash.slice(1);
  if(!id.startsWith('CVE-')){if(modal.open)modal.close();return}
  const i=items.find(x=>x.id===id);
  if(i)detail(i);else{selected=null;show('공지를 찾지 못했습니다.','현재 데이터에 없는 CVE 번호입니다.',btn('cancel','닫기'))}
}
function gotoList(){ $('#list').scrollIntoView({block:'start'}); }
document.addEventListener('click',e=>{
  const b=e.target.closest('button'),row=e.target.closest('[data-id]');
  if(!b&&!row)return;
  if(!items.length)return;
  const a=b?.dataset||{};
  if(a.star)return saveStar(a.star);
  if(row||a.open){history.pushState(null,'','#'+(a.open||row.dataset.id));goToHash();return}
  if('close'in a||a.do==='cancel')return modal.close();
  if(a.mode){reset(a.mode);if(mode==='mine')$('#fleet').scrollIntoView();else gotoList();return}
  if('stat'in a){
    reset('all');const n=+a.stat;
    if(n===1)$('#period').value='7';if(n===2||n===3)$('#severity').value=statData[n][0];if(n===4)$('#kev').checked=true;
    render();gotoList();return;
  }
  if(a.pg){page=+a.pg;render();gotoList();return}
  if('edit'in a)return deviceForm(+a.edit);
  if('remove'in a){
    if(confirm('이 장비를 목록에서 삭제할까요?')){devices.splice(+a.remove,1);persist();refreshDevices();render()}
    return;
  }
  switch(a.do||b.id){
    case 'new':case 'another':return deviceForm();
    case 'clear':return reset();
    case 'all':return reset('all');
    case 'about':return about();
    case 'print':return window.print();
    case 'draft':return mail();
    case 'save':saveStar(selected.id);b.textContent=bookmarks.has(selected.id)?'★ 저장 해제':'☆ 저장';return;
    case 'back':return detail(selected);
    case 'copy':return copy($('textarea').value,b);
    case 'copyurl':return copy(location.origin+location.pathname+'#'+selected.id,b);
  }
});
modal.addEventListener('close',()=>{
  selected=null;
  if(location.hash.startsWith('#CVE-'))history.replaceState(null,'',location.pathname);
});
window.addEventListener('hashchange',goToHash);
$('#keep').onchange=persist;
$('#q').oninput=()=>{page=1;render()};
document.addEventListener('keydown',e=>{
  if(modal.open)return;
  if(e.key==='/'&&!e.ctrlKey&&!e.metaKey&&e.target!==$('#q')){e.preventDefault();$('#q').focus()}
  if(e.key==='Enter'&&e.target===$('#q'))gotoList();
});
[...filters,'kev'].forEach(k=>{$('#'+k).onchange=()=>{page=1;if(k==='period'&&$('#period').value.startsWith('u'))$('#order').value='updated';render()}});
function archiveView(a){
  const byKey=new Map();
  for(const i of items)for(const url of i.links){
    const k=url.split('/').pop();
    if(!byKey.has(k))byKey.set(k,[]);
    byKey.get(k).push(i.id);
  }
  const refs=[];
  for(const [k,ids] of byKey){
    if(!a.rows[k]&&/^K[0-9]+$/i.test(k)){
      const i=items.find(x=>x.id===ids[0]);
      refs.push([k,[k+' · '+i.subject,'',i.date],true]);
    }
  }
  const rows=Object.entries(a.rows).concat(refs).sort((x,y)=>y[1][2].localeCompare(x[1][2]));
  const kst=v=>v?new Date(v).toLocaleString('ko-KR',{timeZone:'Asia/Seoul'}):'기록 없음';
  show('MyF5 보안 공지',`<h2>K 문서 ${number(rows.length)}건</h2>
  <p>MyF5 직접 수집 ${number(Object.keys(a.rows).length)}건 · CVE에서만 확인한 K 문서 ${number(refs.length)}건</p>
  <p>RSS ${a.ok?a.received+'건 수신':'수신 실패 · 저장본 유지'} · 과거 수집 ${a.history==='ok'?'진행 중':'재확인 필요'} · CVE 연결 ${number(rows.filter(([k])=>byKey.has(k)).length)}건</p>
  <p>이번 실행 신규 ${number(a.added||0)}건 · 변경 ${number(a.changed||0)}건 · 가장 오래된 수정일 또는 RSS 날짜 ${esc(a.oldest||'—')}</p>
  ${a.issue?'<p>수집 지연 '+esc(a.issue)+' · 다음 실행 때 재시도합니다.</p>':''}
  <p>최근 조회(KST) ${esc(kst(a.checked))} · ${a.event==="schedule"?"예약 실행":a.event==="workflow_dispatch"?"수동 실행":"기존 기록"}</p>
  <p>마지막 RSS 성공(KST) ${esc(kst(a.success))}</p>
  <p>한국 시간 02·06·10·14·18·22시 24분 조회 예정 · 원본 RSS는 일 단위로 갱신될 수 있습니다. 날짜는 목록 수정일 또는 RSS 제공일입니다. 과거 전체 수록 여부는 확인되지 않았습니다.</p>
  <input id="kSearch" type="search" aria-label="MyF5 문서 검색" placeholder="K 번호, CVE, 제목 검색" style="width:100%;padding:12px">
  <select id="kSource" aria-label="공지 출처"><option value="">전체 출처</option><option value="direct">MyF5 직접 수집</option><option value="ref">CVE 참조 문서</option></select>
  <label><input type="checkbox" id="unlinked"> CVE 미연결만 보기</label><p id="kCount"></p><div id="kRows"></div>`,'');
  const search=$('#kSearch');
  search.value=$('#q').value;
  const draw=()=>{
    const q=search.value.toLowerCase().trim().split(/\s+/);
    const matched=rows.filter(([k,r,ref])=>(!$("#kSource").value||$("#kSource").value===(ref?"ref":"direct"))&&(!$('#unlinked').checked||!byKey.has(k))&&q.every(w=>(r[0]+' '+(byKey.get(k)||[])).toLowerCase().includes(w)));
    $('#kCount').textContent=number(matched.length)+'건';
    let n=0;
    $('#kRows').innerHTML='';
    const more=()=>{
      $('#moreK')?.remove();
      for(const [k,[title,,updated],ref] of matched.slice(n,n+40)){
        $('#kRows').insertAdjacentHTML('beforeend',`<p style="overflow-wrap:anywhere">${link('https://my.f5.com/manage/s/article/'+encodeURIComponent(k),title)}<br>${ref?"CVE 참조 · CVE 공개일 ":"MyF5 · "}${esc(updated)} · ${(byKey.get(k)||[]).map(id=>`<button data-open="${esc(id)}">${esc(id)}</button>`).join(' ')||'CVE 미연결'}</p>`);
      }
      n+=40;
      if(n<matched.length){
        $('#kRows').insertAdjacentHTML('beforeend','<button id="moreK">40건 더 보기</button>');
        $('#moreK').onclick=more;
      }
    };
    more();
  };
  search.oninput=$('#kSource').onchange=$('#unlinked').onchange=draw;
  draw();
}

async function load(){
  const [data,notes,lifeData,publication]=await Promise.all(['data','notes','lifecycle','published'].map(fetchData));
  db=lifeData;sources=data.sources;
  items=data.items.map(i=>enrich(i,notes));
  stamp=day(publication.published)+' '+new Date(publication.published).toLocaleTimeString('ko-KR',{timeZone:'Asia/Seoul',hour12:false,hour:'2-digit',minute:'2-digit'});
  $('#stamp').textContent=`사이트 반영 ${stamp} KST　·　4시간마다 확인${db.unavailable?'　·　지원 일정 일시 미확인':''}`;
  $('#prod').insertAdjacentHTML('beforeend',unique(items.flatMap(i=>i.families)).sort().map(f=>`<option>${esc(f)}</option>`).join(''));
  if(data.myf5){
    const a=data.myf5;
    const b=document.createElement('button');
    b.id='myArchive';
    $("#about").parentElement.style.flexWrap='wrap';
    b.textContent='MyF5 K 문서 '+number(new Set([...Object.keys(a.rows),...items.flatMap(i=>i.links.map(l=>l.split('/').pop()))]).size)+'건 ↗'+(a.ok?(a.history==='ok'?'':' · 과거 수집 지연'):' · RSS 확인 필요');
    b.onclick=()=>archiveView(a);
    $('#about').before(b);
  }
  $('#keep').checked=devices.length>0;
  chart();refreshDevices();render();goToHash();
}
load().catch(error=>{
  console.error(error);
  $('#stamp').textContent='공지 데이터를 읽지 못했습니다. 새로고침하거나 MyF5에서 확인하세요.';
  results.innerHTML='<div class="empty"><a class="source" href="https://my.f5.com/manage/s/new-updated-articles">MyF5 열기 ↗</a></div>';
});
