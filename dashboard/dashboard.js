(() => {
  'use strict';
  // Paths, comments, configuration and imported files are untrusted data.
  // Build nodes directly, never interpolate a report value into markup.
  const $ = sel => document.querySelector(sel);
  function el(tag, cls, ...children) {
    const node = document.createElement(tag);
    if (cls) node.className = cls;
    node.append(...children.filter(x => x != null));
    return node;
  }
  function svg(tag, attrs) {
    const node = document.createElementNS('http://www.w3.org/2000/svg', tag);
    for (const [k,v] of Object.entries(attrs)) node.setAttribute(k, v);
    return node;
  }
  const paths = {
    map:'M3 3h18v18H3z M12 3v18 M12 11h9 M17 11v10',
    preferences:'M3 5h4m4 0h10 M3 12h10m4 0h4 M3 19h2m4 0h12 M7 3h4v4H7z M13 10h4v4h-4z M5 17h4v4H5z',
    firewallrules:'M5 3h14v18H5z M8 8h8 M8 12h8 M8 16h4',
    firewall:'M3 4h18v16H3z M3 9h18 M3 15h18 M10 4v5 M15 9v6 M9 15v5',
    mdatp:'M3 5h14 M3 11h10 M3 17h6 M20 4v2 M16 10v2 M12 16v2',
    watch:'M4 4v16h17 M6 13h3l3-7 4 11 2-5h4',
    fileio:'M14 2H5v20h14V7l-5-5v5h5 M7 14h2l2-4 2 8 2-4h2',
    stream:'M3 19V5 M7 17v-6 M11 17V7 M15 17v-4 M19 17V4 M3 20h18',
    timing:'M3 19h18 M4 14h6m-2-4h8m-3-4h7',
    resources:'M2 12h5l3-9 4 18 3-9h5',
    fleet:'M3 3h18v7H3z M3 14h18v7H3z M6 6h2 M6 17h2',
    operational:'M5 3h14v18H5z M9 7h6 M9 11h6 M9 15h3',
    origins:'M12 3v6 M5 14v-3h14v3 M9 3h6v5H9z M2 15h6v6H2z M16 15h6v6h-6z',
    registry:'M3 4h7v6H3z M14 4h7v6h-7z M3 14h7v6H3z M14 14h7v6h-7z',
    service:'M4 3h16v18H4z M7 8h10 M7 12h10 M7 16h6',
    commands:'M3 4h18v16H3z M6 8l4 4-4 4 M12 16h6',
    updates:'M20 5v5h-5 M4 19v-5h5 M19 10a7.5 7.5 0 0 0-13-3 M5 14a7.5 7.5 0 0 0 13 3 M9 12l2 2 4-5',
    support:'M3 5h7l3 3h8v12H3z M9 13h6m-3-3v6',
    events:'M4 5h16M4 12h8M4 19h6 M19 11a5 5 0 1 0 .1 0 M19 14v2l2 1',
    endpoint:'M4 5h16M4 12h16M4 19h16 M8 3v4 M16 10v4 M11 17v4',
    workstation:'M3 4H21V17H3Z M9 21H15 M12 17V21 M6 11H9L11 7L13 14L15 10H18',
    steps:'M4 5h2 M10 5h10 M4 12h2 M10 12h7 M4 19h2 M10 19h9',
    developer:'M3 5h18v14H3z M6 9l3 3-3 3 M12 15h5',
    breakdown:'M3 4h7v5H3z M14 8h7v5h-7z M14 16h7v5h-7z M6 9v9h8 M6 11h8',
    recordings:'M4 5h16M4 12h16M4 19h16 M4 3v4 M4 10v4 M4 17v4 M11 3v4 M17 10v4 M14 17v4',
    response:'M3 4h18v16H3z M6 12h3l2-5 3 10 2-5h2',
    remediation:'M4 3h16v18H4z M7 8l2 2 4-4 M7 15l2 2 4-4 M15 8h2 M15 15h2',
    exposure:'M12 2l9 4v5q0 7-9 11Q3 18 3 11V6Z M12 7v5m0 4v.2',
    overview:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
    build:'M3 8h6l2-3h10v15H3z M7 12h8 M7 16h5',
    impact:'M3 3v18h18 M8 16v-6 M13 16V4 M18 16v-4',
    activity:'M2 12h5l3-9 4 18 3-9h5',
    compare:'M3 6h16m-4-4 4 4-4 4 M21 18H5m4-4-4 4 4 4',
    exclusions:'M12 2l9 4v5q0 7-9 11Q3 18 3 11V6Z M8.5 12h7',
    diagnostics:'M6 3h9l4 4v14H5V3z M14 3v5h5 M9 12h6 M9 16h4',
    clock:'M12 2a10 10 0 1 1 0 20 10 10 0 1 1 0-20 M12 6v6l4 2',
    device:'M3 4h18v13H3z M12 17v3 M8 20h8',
    calendar:'M3 5h18v16H3z M7 3v4 M17 3v4 M3 10h18',
    shield:'M12 2l9 4v5q0 7-9 11Q3 18 3 11V6Z M8 12l3 3 5-6',
    lock:'M5 10h14v11H5z M8 10V7a4 4 0 1 1 8 0v3 M12 14v3',
    print:'M6 9V3h12v6 M6 18H3V9h18v9h-3 M6 14h12v7H6z M17 11h1',
    open:'M3 18V5h7l2 3h8v3 M3 19l3-8h16l-3 8H3Z',
    download:'M4 16v4h16v-4 M12 3v12 M7 10l5 5 5-5',
    moon:'M20 15A9 9 0 0 1 9 3a9 9 0 1 0 11 12Z',
    sun:'M12 7a5 5 0 1 1 0 10 5 5 0 1 1 0-10 M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1',
    alert:'M12 3 2 21h20L12 3Z M12 9v5m0 3v.2',
    scan:'M3 9V4h5 M16 4h5v5 M3 15v5h5 M16 20h5v-5 M2 12h20',
    next:'M5 12h14 M13 6l6 6-6 6', close:'M6 6l12 12 M18 6 6 18',
    up:'M6 15l6-6 6 6', down:'M6 9l6 6 6-6', sort:'M8 9l4-4 4 4 M8 15l4 4 4-4'
  };
  function icon(key) {
    const node=svg('svg',{viewBox:'0 0 24 24',class:'ico','aria-hidden':'true'});
    node.append(svg('path',{d:paths[key]}));
    return node;
  }
  function button(label, fn, cls='', glyph) {
    const b=el('button',cls,glyph && icon(glyph),label);
    b.type='button';
    b.addEventListener('click', fn);
    return b;
  }
  function select(label, options, value, change) {
    const s=el('select');
    s.setAttribute('aria-label',label);
    options.forEach(([val, text]) => s.add(new Option(text,val)));
    s.value=value;
    s.onchange=() => change(s.value);
    return s;
  }
  function segments(label, options, value, change) {
    const group=el('div','segments');
    group.setAttribute('role','group');
    group.setAttribute('aria-label',label);
    for (const option of options) {
      const b=button(option,()=>{
        for (const item of group.children) item.setAttribute('aria-pressed',item===b);
        change(option);
      });
      b.setAttribute('aria-pressed',option===value);
      group.append(b);
    }
    return group;
  }
  const arr = x => Array.isArray(x) ? x.filter(v=>v!=null) : [];
  const text = x => x==null || x==='' ? '—' : typeof x==='object' ? JSON.stringify(x) : String(x);
  const number = x => typeof x==='number' && Number.isFinite(x) ? x : null;
  const fmt = (x,dp=0) => number(x)==null ? '—' : x.toLocaleString('en-GB',{maximumFractionDigits:dp});
  const duration = x => number(x)==null ? '—' : x>=60000 ? fmt(x/60000,2)+' min' : x>=1000 ? fmt(x/1000,2)+' s' : fmt(x,2)+' ms';
  const percent = x => number(x)==null ? '—' : fmt(x,1)+'%';
  const file = x => text(x).split(/[\\/]/).pop() || text(x);
  const lower = x => text(x).toLowerCase();
  const sum = (rows,key) => rows.length && rows.every(r=>number(r[key])!=null) ? rows.reduce((a,r)=>a+r[key],0) : null;
  const rate = (x,seconds) => number(x)!=null && number(seconds)>0 ? x*60/seconds : null;
  const hint = x => el('p','hint',x);
  const empty = x => el('div','empty',x);
  const notice = (x,tone='warn') => el('div',`notice ${tone}`,icon(tone==='info'?'diagnostics':'alert'),el('span','',x));
  const tag = (x,c='info') => el('span',`pill ${c}`,x);
  const impact = x => ['high','medium','low'].includes(lower(x)) ? tag(x[0].toUpperCase()+lower(x).slice(1), lower(x)) : '—';
  const head = (title,sub,action) => el('div','panel-head',el('div','',el('h2','',title),sub && hint(sub)),action);
  const panel = (...kids) => el('section','panel',...kids);
  const body = (...kids) => el('div','panel-body',...kids);
  const kpi = (title,value,sub,glyph,tone='') => el('section','kpi',el('div','k-label',el('span','iconbox '+tone,icon(glyph)),title),el('strong','',value),el('small','',sub));
  function track(ratio) {
    const fill=el('span','fill');
    fill.style.width= Math.min(100,Math.max(0,ratio*100))+'%';
    return el('span','track',fill);
  }
  // Older reports from fi-FI or da-DK hosts wrote '.' as the time separator.
  function hostClock(raw) {
    const s=text(raw).replace(/^(\d{4}-\d\d-\d\d) (\d\d)[.:](\d\d)[.:](\d\d)/,'$1T$2:$3:$4');
    return Date.parse(s.replace(' ','T')+'Z');
  }
  function dateLabel(raw) {
    const m=/^(\d{4})-(\d\d)-(\d\d)[T ](\d\d)[:.](\d\d)(?:[:.](\d\d))?/.exec(text(raw));
    if (!m) return text(raw);
    const date=new Date(Date.UTC(+m[1],+m[2]-1,+m[3]));
    return date.toLocaleDateString('en-GB',{day:'numeric', month:'short',year:'numeric',timeZone:'UTC'})+` · ${m[4]}:${m[5]}:${m[6]||'00'}`;
  }
  function descriptions(entries) {
    const dl=el('dl');
    for (const [label,value] of entries) dl.append(el('dt','',label),el('dd','',text(value)));
    return dl;
  }
  function group(title,...kids) {
    return el('section','detail-group',el('h3','',title),...kids);
  }
  const dialog=$('#detail');
  function detail(title,...children) {
    const h=el('h2','',title);
    h.id='detail-title';
    const close=button('',()=>dialog.close(),'square','close');
    close.setAttribute('aria-label','Close details');
    dialog.replaceChildren(el('div','line',h,close), ...children.filter(Boolean));
    if (!dialog.open) dialog.showModal();
    dialog.scrollTop=0;
  }
  dialog.addEventListener('click', e=>{ if(e.target===dialog && e.clientX<dialog.getBoundingClientRect().left) dialog.close(); });

  // One data source for display, search, numeric sorting, pagination and exports.
  function csv(rows,cols,name) {
    const quote = (value,seconds=false) => {
      let v=value==null||value===''?'':text(value);
      if(seconds&&typeof value==='string'&&/^-?(?:0|[1-9]\d{0,11})\.\d{7}$/.test(value))return '"'+value+'"';
      if (typeof value!=='number' && /^(?:[\t\r\n]|[\s\u0000-\u001f\u200b-\u200f]*[=+\-@＝＋－＠])/.test(v)) v="'"+v;
      return '"'+v.replace(/"/g,'""')+'"';
    };
    const lines=[cols.map(c=>quote(c.csv||c.title)).join(',')];
    for (const row of rows) lines.push(cols.map(c=>quote(c.value(row),c.seconds===true)).join(','));
    const url=URL.createObjectURL(new Blob(['\ufeff',lines.join('\r\n')],{type:'text/csv;charset=utf-8'}));
    const a=el('a');
    a.href=url;
    a.download='Defender-'+name.replace(/\W+/g,'-')+'.csv';
    a.click();
    setTimeout(()=>URL.revokeObjectURL(url),2000);
  }
  const col=(title,key,render,numeric=false,cls='',csvTitle)=>({
    title,value:typeof key==='function'?key:r=>r[key],render,numeric,cls,csv:csvTitle
  });
  const timeCol=(title,key)=>col(title,key,duration,true,'',title+' (ms)');
  const numCol=(title,key)=>col(title,key,v=>fmt(v,2),true);
  const impactCol=(key='Impact')=>col('Impact',key,impact);
  const openCol=(title,key,open,cls='')=>col(title,key,(v,row)=>button(text(v),()=>open(row),'link'),false,cls);
  const collator=new Intl.Collator('en',{numeric:true,sensitivity:'base'});
  const printable=new Set();
  // Search text for one row: its primitive values, never property names or bare literals.
  function searchText(row,cols) {
    const parts=[];
    const add=(value,shown)=>{
      if(value==null) return;
      if(typeof value==='object') {
        if(typeof value.toJSON==='function') add(value.toJSON());
        else for(const key of Object.keys(value)) add(value[key]);
      } else if(typeof value==='string'||typeof value==='number'||shown&&typeof value==='boolean') parts.push(String(value));
    };
    // A true or false that the table prints as a word can still be found.
    cols.forEach(c=>add(c.value(row),!c.render));
    add(row);
    return [...new Set(parts)].join('\n').toLowerCase();
  }
  function grid(title,rows,cols,options={}) {
    const {sub,filters=[],query='',size=12,compact=false,action,sort,desc=true,printLimit=1000,printColumns}=options;
    const table=el('table'), thead=el('thead'), tbody=el('tbody'), pager=el('div','pager');
    table.setAttribute('aria-label',title);
    table.append(thead,tbody);
    const search=el('input');
    search.type='search'; search.placeholder='Search '+title.toLowerCase()+'…'; search.value=query;
    search.setAttribute('aria-label','Search '+title.toLowerCase());
    const results=el('span','muted');
    results.setAttribute('aria-live','polite');
    let page=0, sortBy=sort, direction=desc?-1:1, active=[];
    const fields=filters.map(([label,fn,initial,choices,matches])=>{
      const values=choices||[...new Set(rows.map(r=>text(fn(r))))].sort(collator.compare);
      const control=select(label,[['','All '+label.toLowerCase()],...values.map(v=>[v,v])],initial||'',reset);
      return {control,fn,matches};
    });
    const inputs=(options.inputs||[]).map(([label,matches])=>{
      const control=el('input');
      control.type='search';control.placeholder=label;control.setAttribute('aria-label',label);
      control.oninput=reset;
      return {control,matches};
    });
    const output=button('CSV',()=>csv(active,cols,title),'','download');
    output.title='Export all filtered rows';
    const controls=el('div','filters',search,...fields.map(f=>f.control),...inputs.map(f=>f.control),output);
    const found=new Map();
    const matching=(row,needle)=>{
      let words=found.get(row);
      if(words===undefined) {words=searchText(row,cols);found.set(row,words);}
      return words.includes(needle);
    };
    let shown=null;
    const views=options.columnSets;
    if(views) {
      const names=Object.keys(views);
      shown=new Set(views[names[0]]);
      const control=select(options.columnsLabel,names.map(name=>[name,name]),names[0],value=>{
        shown=views[value]?new Set(views[value]):null;
        if(shown&&cols[sortBy]&&!shown.has(cols[sortBy].title))sortBy=undefined;
        update();
      });
      controls.insertBefore(control,output);
    }
    const status=empty('No matching rows. Clear the filters to see all records.');
    const root=panel(head(title,sub,action),controls,el('div','table-box',table),status,pager);
    controls.hidden=compact; pager.hidden=compact;
    if (!rows.length) {
      controls.hidden=true; table.hidden=true; pager.hidden=true;
      status.textContent=options.blank||'No records in this report.';
      return root;
    }
    const header=el('tr');
    const headers=cols.map((c,i)=>{
      const th=el('th',c.numeric?'number':'');
      th.scope='col';
      const b=button(c.title,()=>{
        direction=sortBy===i ? -direction : c.numeric?-1:1;
        sortBy=i;
        reset();
      },'sort');
      th.append(b); header.append(th);
      return [th,b];
    });
    thead.append(header);
    function reset(){page=0;update();}
    function update(){
      const needle=search.value.toLowerCase().trim();
      const queries=inputs.map(f=>[f.matches,f.control.value.toLowerCase().trim()]).filter(pair=>pair[1]);
      active=rows.filter(row=>(!queries.length||queries.every(([matches,q])=>matches(row,q)))&&fields.every(({control,fn,matches})=>!control.value||(matches?matches(row,control.value):control.value===text(fn(row)))) &&
        (!needle||matching(row,needle)));
      options.onFiltered?.(active);
      headers.forEach(([th,b],i)=>{
        if(views)th.hidden=!!shown&&!shown.has(cols[i].title);
        if (sortBy===i) th.setAttribute('aria-sort',direction===1?'ascending':'descending');
        else th.removeAttribute('aria-sort');
        b.replaceChildren(cols[i].title,icon(sortBy===i?(direction===1?'up':'down'):'sort'));
      });
      if (cols[sortBy]) {
        const c=cols[sortBy];
        active.sort((x,y)=>{
          const get=c.sortValue||c.value;
          const a=get(x),b=get(y);
          if(a==null || b==null) return (a==null)-(b==null);
          if(c.seconds===true){
            const left=BigInt(a.replace('.','')),right=BigInt(b.replace('.',''));
            return direction*(left<right?-1:left>right?1:0);
          }
          if (c.render===impact) return direction*(['low','medium','high'].indexOf(lower(a))-['low','medium','high'].indexOf(lower(b)));
          return direction*(c.numeric?a-b:collator.compare(text(a),text(b)));
        });
      }
      const prev=button('Previous',()=>{page--;paint();});
      const next=button('Next',()=>{page++;paint();});
      function paint(){
        const start=page*size;
        draw(active.slice(start,start+size));
        results.textContent=active.length?`${start+1}–${Math.min(start+size,active.length)} of ${fmt(active.length)}${active.length===rows.length?'':' filtered'}`:'0 matching';
        prev.disabled=!page;
        next.disabled=start+size>=active.length;
        output.disabled=!active.length;
        status.hidden=active.length>0;
        const clear=button('Reset',()=>{search.value='';[...fields,...inputs].forEach(f=>f.control.value='');reset();},'link');
        pager.replaceChildren(results,el('div','actions',active.length!==rows.length?clear:null,active.length>size?prev:null,active.length>size?next:null));
      }
      paint();
    }
    function draw(items) {
      tbody.replaceChildren();
      for (const row of items) {
        const tr=el('tr');
        for (const c of cols) {
          if(shown&&!shown.has(c.title)) continue;
          const v=c.value(row);
          tr.append(el('td',c.numeric?'number':c.cls,c.render?c.render(v,row):text(v)));
        }
        tbody.append(tr);
      }
    }
    root.setQuery=(value,clear=false)=>{
      search.value=value;
      if(clear) [...fields,...inputs].forEach(f=>f.control.value='');
      reset();
    };
    search.oninput=reset;
    if(!compact&&!options.skipPrint) {
      const printNotice=hint('');
      printNotice.hidden=true;if(rows.length>printLimit||printColumns)root.prepend(printNotice);
      if(printColumns) root.classList.add('print-columns');
      const updatePrint=printing=>{
        if(!root.isConnected)return;
        const limited=printing&&active.length>printLimit;
        const width=headers.filter(([th])=>!th.hidden).length,narrowed=printing&&width>printColumns;
        printNotice.hidden=!limited&&!narrowed;
        printNotice.textContent=[
          limited?'Print includes the first '+fmt(printLimit)+' of '+fmt(active.length)+' filtered rows. Use CSV for all filtered rows.':'',
          narrowed?'Print includes the first '+fmt(printColumns)+' of '+fmt(width)+' displayed columns. Use CSV for all columns.':''
        ].filter(Boolean).join(' ');
        if(printing)draw(limited?active.slice(0,printLimit):active);
        else update();
      };
      printable.add(updatePrint);root.dispose=()=>printable.delete(updatePrint);
    }
    update();
    return root;
  }
  window.addEventListener('beforeprint',()=>printable.forEach(fn=>fn(true)));
  window.addEventListener('afterprint',()=>printable.forEach(fn=>fn(false)));

  const payload=JSON.parse($('#report-data').textContent);
  const reports=payload.Reports;
  const pages={overview:'Overview',impact:'Impact explorer',build:'Build costs',map:'Treemap',activity:'Scan activity',timing:'Scan timing',stream:'Scan stream',recordings:'Recording comparison',breakdown:'Scan breakdown',developer:'Developer baseline',steps:'Build timings',workstation:'Workstation',fileio:'File I/O latency',watch:'Scan history',mdatp:'Activity sources',resources:'Resources',compare:'Compare runs',fleet:'Fleet',exclusions:'Exclusions',endpoint:'Endpoint',preferences:'Preference history',firewallrules:'Firewall rules',firewall:'Firewall logs',events:'Event review',exposure:'Exposure',remediation:'Remediation review',response:'Response history',updates:'Intelligence updates',support:'Support bundle',commands:'Command logs',service:'Service logs',registry:'Registry stores',origins:'Setting origins',operational:'Operational logs',diagnostics:'Diagnostics'};
  const titles={...pages,overview:'Scan performance',exclusions:'Exclusion review'};
  let current=reports.length-1, baseline=Math.max(current-1,0), view=payload.Comparison?'compare':reports[0].FleetErrors?'fleet':startPage(reports[current]);
  const main=$('main'),nav=$('nav');
  const label=i=>`${text(reports[i].ReportMetadata.ComputerName)} · ${dateLabel(reports[i].ReportMetadata.GeneratedAt)}`;
  function go(page,opts={}) {
    if (dialog.open) dialog.close();
    // Opening another analysis view is an explicit inspection action.
    // Only the live toggle may start automatic updates again.
    if((reports[current]?.TraceStream||reports[current]?.WatchHistory)&&payload.LiveRefreshSeconds) opts={...opts,paused:true};
    stopRefresh();
    view=page;
    render(opts);
    main.focus({preventScroll:true});
    window.scrollTo(0,0);
  }
  function choose(index) {
    if (index===baseline) baseline=current;
    current=index;
    go(view);
  }
  function render(opts={}) {
    const report=reports[current], m=report.ReportMetadata;
    if(!visible(view,report)) view=startPage(report);
    printable.clear();
    nav.replaceChildren();
    let lastSection;
    for(const [key,value] of Object.entries(pages)) {
      if(!visible(key,report)) continue;
      const section=['exclusions','exposure','remediation','response','endpoint','preferences','firewallrules','firewall','events','updates'].includes(key)?'Security':
        ['support','commands','service','registry','origins','operational','diagnostics'].includes(key)?'Evidence':'Analysis';
      if(section!==lastSection) nav.append(el('h2','',section));
      lastSection=section;
      const b=button(value,()=>go(key),'',key);
      if(key===view) b.setAttribute('aria-current','page');
      if(key==='compare' && reports.length>1) b.append(el('span','count',reports.length));
      nav.append(b);
    }
    const options=reports.map((_,i)=>[i,label(i)]);
    const policyLabel=report.Endpoint?.PolicyOnly?(m.PolicyFormat==='DeviceControl'?'Device control':'Exploit protection'):null;
    const identity=m.ComputerName||m.BundleType||policyLabel||(m.Kind==='Replay'?report.SourceInfo?.Format||'Recording':m.Kind);
    $('#run').replaceChildren(icon('device'),el('span','muted','Reports'),el('span','sep','/'),
      reports.length>1?select('Active report',options,current,v=>choose(+v)):el('span','',text(identity)));
    document.title=`${titles[view]} · ${text(identity)} · Defender`;
    const length=report.WatchHistory?fmt(report.WatchHistory.Summary.RecordSeconds)+' s requested':report.IoTrace&&!m.RecordDuration?'File operations':report.Mdatp?'Saved statistics':m.Kind==='Firewall'?'Firewall snapshot':report.SupportBundle? (m.BundleType==='EVTX'?'Event archive':'Support snapshot'):
      policyLabel?'Saved policy':m.Kind==='Diagnostics'?'Endpoint snapshot':m.Kind==='Exposure'?'Exposure snapshot':m.Kind==='Remediation'?'Saved assessments':m.Kind==='Response'?'Local response review':m.Kind==='ScanBatch'?'Saved ETL recordings':m.Kind==='ScanBreakdown'?'Native rankings':m.Kind==='DeveloperBaseline'?'Developer benchmark':m.Kind==='BuildTimings'?'Saved step timings':m.Kind==='Workstation'?'Workstation evidence':
      (report.TraceStream?.Mode==='Replay'||report.TraceStream?.IsReplay===true)?
        (number(report.TraceStream.SpanMs)!=null?duration(report.TraceStream.SpanMs)+' retained span':'Replay'):
      number(m.RecordDuration)>0?fmt(m.RecordDuration,3)+' s recording':
      report.ScanProfile?.Clock==='Trace start'&&number(report.ScanProfile.SpanMs)>0?duration(report.ScanProfile.SpanMs)+' trace':'Unknown duration';
    const meta=el('div','meta',el('span','',icon('calendar'),report.Remediation?report.Remediation.Baseline+' – '+report.Remediation.AsOf:report.Exposure?.AsOf?exposureDate(report.Exposure.AsOf):dateLabel(m.GeneratedAt)),el('span','',icon('clock'),length));
    if(m.Kind==='Replay') meta.append(tag(text(report.SourceInfo?.Format||'Trace')+' replay'));
    if(m.Redacted) meta.append(tag('Redacted'));
    if(m.Demo) meta.append(tag('Sample data'));
    else if(m.SyntheticWorkload===true) meta.append(tag('Validation run','warn'));
    else if(m.SyntheticWorkload===false) meta.append(tag('Workload capture'));
    const heading=el('div','heading',el('div','',el('h1','',titles[view]),meta));
    if(view==='overview'&&(!m.Redacted||reports.length>1)) heading.append(button('Compare runs',()=>go('compare'),'primary','compare'));
    main.replaceChildren(heading);
    if((view!=='compare'||reports.length<2)&&traceReaderWarning(m))
      main.append(notice('Defender dropped duplicate start events while reading this trace. Reported scan coverage may be incomplete.','warn'));
    if(!m.Redacted && arr(report.Reviews).length) {
      const entries=arr(report.Reviews).slice().reverse();
      const last=entries[0],due=Date.parse(text(last.ReviewByUtc).replace(' ','T'));
      if(last.Decision!=='Closed' && due<Date.now()) main.append(notice('Review overdue · '+text(last.Ticket)+' · '+text(last.Owner),'bad'));
      main.append(grid('Decision history',entries,[openCol('Ticket','Ticket',r=>detail(text(r.Ticket),
        descriptions(Object.entries(r)))),col('Owner','Owner'),col('Decision','Decision'),col('Reason','Reason'),
        col('Review by','ReviewByUtc'),col('Verification',r=>r.Verification?.Verdict)],{sub:'Select a ticket for the rollback plan and evidence hashes. Decisions are records only. No settings have been applied.'}));
    }
    if(m.Redacted) main.append(notice('Identifiers are aliases. Diagnostics, scan contexts and policy details were omitted.','info'));
    if(m.SyntheticWorkload===true) main.append(notice('Synthetic workload enabled. Use this run for validation only. Repeat with the affected workload before changing policy.'));
    if(view==='overview'||(view==='resources'&&!impacts(report).length)) showGenerator(report);
    if(m.CABSnapshot?.StaleFallbackUsed) main.append(notice('The support CAB predates this recording. Its settings and events may be out of date.'));
    if(report.ExclusionValidationDetails?.Executed && report.ExclusionValidationDetails.CleanupVerified!==true)
      main.append(notice('Temporary exclusion removal was not verified. Check the validation details in Diagnostics.', 'bad'));
    if(!m.Redacted && m.RealTimeProtection===false) {
      const mode=lower(report.Endpoint?.Status?.AMRunningMode);
      const passive=['passive','passive mode','edr block mode','sxs passive mode'].includes(mode);
      main.append(passive?notice('Defender is in a secondary mode. Confirm the intended primary antivirus provider.','info'):
        notice('Real-time protection was reported disabled. Check the operating mode and assigned policy.', 'bad'));
    }
    ({overview,impact:explorer,build:showBuildCosts,map:treemap,activity,timing:scanTiming,stream:renderScanStream,fileio:renderFileIo,watch:renderWatchHistory,mdatp:showMdatp,resources,compare,fleet,exclusions,endpoint,preferences:showPreferences,firewallrules:showFirewallRules,firewall:showFirewall,events:eventReview,updates:showSignatureHistory,commands:showCommandHistory,service:showServiceLogs,registry:showRegistry,origins:showSettingOrigins,operational:showOperationalLog,support,diagnostics,exposure,remediation:showRemediation,response:showResponse,recordings:showScanBatch,breakdown:showBreakdown,developer:showDeveloper,steps:showBuildTimings,workstation:showWorkstation})[view](report,opts);
  }

  /*@@INSIGHTS@@*/
  /*@@FLEET@@*/
  /*@@TIMING@@*/
  /*@@REPLAY@@*/
  /*@@BUILD@@*/
  /*@@VERSIONS@@*/
  /*@@STREAM@@*/
  /*@@FILEIO@@*/
  /*@@WATCH@@*/
  /*@@EVENTS@@*/
  /*@@ENDPOINT@@*/
  /*@@EXPOSURE@@*/
  /*@@REMEDIATION@@*/
  /*@@RESPONSE@@*/
  /*@@SCANBATCH@@*/
  /*@@BREAKDOWN@@*/
  /*@@TRIALS@@*/
  /*@@DEVELOPER@@*/
  /*@@STEPS@@*/
  /*@@WORKSTATION@@*/
  /*@@RESOURCES@@*/
  /*@@BENCHMARK@@*/
  /*@@DEVICE-ACCESS@@*/
  /*@@DEVICE@@*/
  /*@@CONFIGURATION@@*/
  /*@@IMPACTLOG@@*/
  /*@@UPDATES@@*/
  /*@@COMMANDS@@*/
  /*@@SERVICELOGS@@*/
  /*@@REGISTRY@@*/
  /*@@ORIGINS@@*/
  /*@@EXCLUSIONS@@*/
  /*@@OPERATIONALLOG@@*/
  /*@@CHANGEHISTORY@@*/
  /*@@JOURNAL@@*/
  /*@@FIREWALLRULES@@*/
  /*@@PREFERENCES@@*/
  /*@@FIREWALL@@*/
  /*@@MDATP@@*/
  /*@@ANALYZER@@*/
  /*@@SENSOR@@*/
  /*@@ANALYZER-OPTIONS@@*/

  function hotspots(report) {
    return arr(report.ExtensionHotspots).slice().sort((a,b)=>b.TotalDurationMs-a.TotalDurationMs);
  }
  function impacts(report) {
    const rows=arr(report.PerformanceImpactTable);
    if(rows.length) return rows;
    return hotspots(report).map(h=>({Category:'Extension',Item:h.Extension,DurationMs:h.TotalDurationMs,Count:h.Count,Impact:h.EstimatedImpact}));
  }
  function overview(report) {
    const m=report.ReportMetadata, rows=impacts(report).filter(r=>r.Category!=='Scan'||r.ScanState==null||r.ScanState==='Measured');
    const processes=rows.filter(r=>r.Category==='Process'), extensions=hotspots(report);
    const sample=processes.length?processes:rows.filter(r=>r.Category===rows[0].Category);
    const category=sample[0]?.Category||'Item';
    const high=rows.filter(r=>r.Impact==='HIGH').length, total=sum(sample,'DurationMs');
    const real=m.RealTimeProtection;
    const known=rows.filter(r=>r.Impact).length;
    const scans=sum(sample,'Count');
    const avg=scans && total!=null?total/scans:null;
    main.append(el('div','metrics',
      kpi(category+' scan time',duration(total),sample.length?`Across ${fmt(sample.length)} top ${lower(category)}${sample.length===1?'':category==='Process'?'es':'s'}`:'No measurements','clock'),
      kpi('Reported scans',fmt(scans),avg==null?'Count unavailable':duration(avg)+' per scan on average','scan','purple'),
      kpi('High impact',known?fmt(high):'—',known?`Of ${fmt(known)} rated rows · ≥ ${duration(m.HighThresholdMs??5000)}`:'No rated rows','alert','warn'),
      kpi('Real-time protection',real===true?'Enabled':real===false?'Disabled':'Unknown',m.DefenderEngine && m.DefenderEngine!=='N/A'?'Platform '+text(m.DefenderEngine):'Platform unavailable','shield',real===true?'ok':real===false?'bad':'')));
    showDefenderVersions(report);
    if(report.ResourceSummary?.Count) {
      const s=report.ResourceSummary;
      main.append(panel(head('Defender CPU · '+percent(s.DefenderCpuMean)+' mean · '+percent(s.DefenderCpuPeak)+' peak',
        fmt(s.DefenderCpuSamples)+' usable readings · '+(report.ResourcePressure?.Status||'Open the timeline to inspect activity'),
        button('View resources',()=>go('resources'),'link','next'))));
    }
    if (!rows.length) main.append(notice('No performance rows were returned. Attribution is inconclusive. Confirm active real-time protection, workload timing and scan filters.'));
    if (rows.length) {
      const area=el('div','bars');
      const metric=segments('Rank by',['Time','Scans'],'Time',bars);
      const chart=panel(head('Top '+(category==='Process'?'processes':lower(category)+'s'),'Ranked within the returned sample',metric),body(area));
      function bars(mode) {
        area.replaceChildren();
        const key=mode==='Time'?'DurationMs':'Count';
        const top=sample.filter(r=>number(r[key])!=null).sort((a,b)=>b[key]-a[key]).slice(0,6);
        if (!top.length) area.append(empty('No measurements available.'));
        top.forEach(row=>{
          const b=button(el('span','',file(row.Item)),()=>showImpact(row),'rank');
          b.title=text(row.Item);
          b.append(track(row[key]/(top[0][key]||1)),el('b','',mode==='Time'?duration(row[key]):fmt(row[key])));
          area.append(b);
        });
      }
      bars('Time');
      const split=extensions.length?extensions:rows.filter(r=>r.Category==='Extension').map(r=>({Extension:r.Item,TotalDurationMs:r.DurationMs}));
      main.append(el('div','graphs',chart,distribution(split)));
    }
    const all=button('View all',()=>go('impact',{category:'Extension'}),'link');
    all.append(icon('next'));
    if(extensions.length) main.append(hotspotTable(extensions.slice(0,5),true,all));
    else if(rows.length) main.append(impactTable(rows.slice().sort((a,b)=>b.DurationMs-a.DurationMs).slice(0,5),{compact:true,action:button('View all',()=>go('impact'),'link')}));
    main.append(hint('Scan durations can overlap. They measure reported scan work, not CPU use or time saved. Files, processes, extensions and individual scans describe overlapping activity.'));
  }
  function distribution(rows) {
    const data=rows.filter(r=>number(r.TotalDurationMs)>0).sort((a,b)=>b.TotalDurationMs-a.TotalDurationMs);
    const total=sum(data,'TotalDurationMs');
    const card=panel(head('Time by extension','Share of reported extension scan time'));
    if(!total) {card.append(empty('No extension durations available.'));return card;}
    const chart=svg('svg',{viewBox:'0 0 120 120','aria-hidden':'true'});
    const legend=el('div','legend');
    const groupOther=data.length>6;
    const parts=groupOther?data.slice(0,5).concat({Extension:'Other',TotalDurationMs:sum(data.slice(5),'TotalDurationMs')}):data;
    let offset=0;
    parts.forEach((item,i)=>{
      const share=item.TotalDurationMs/total*100,colour=`var(--c${i+1})`;
      const width=parts.length===1?100:share-Math.min(.55,share*.1);
      const circle=svg('circle',{cx:60,cy:60,r:50,pathLength:100,stroke:colour,'stroke-dasharray':`${width} ${100-width}`,'stroke-dashoffset':-offset});
      offset+=share; chart.append(circle);
      const swatch=el('i','swatch');
      swatch.style.background=colour;
      const b=button(swatch,()=>groupOther&&i===5?go('impact',{category:'Extension'}):showHotspot(item),'legend-item');
      b.title=`${text(item.Extension)} · ${duration(item.TotalDurationMs)}`;
      b.append(el('span','',text(item.Extension)),el('b','',percent(share)));
      legend.append(b);
    });
    card.append(body(el('div','distribution',el('div','donut',chart,el('div','middle',el('strong','',duration(total)),el('small','','Scan time'))),legend)));
    return card;
  }
  function hotspotTable(rows,compact=false,action) {
    return grid('Extension hotspots',rows,[
      openCol('Extension','Extension',showHotspot),timeCol('Scan time','TotalDurationMs'),numCol('Scans','Count'),
      col('Dominant folder','DominantFolderPath',(v,r)=>el('div','',text(v),el('small','',text(r.DominantProcessPath||r.DominantProcessImage))),false,'path'),
      col('Coverage','ObservedCoveragePercent',v=>number(v)==null?'—':v>100?'Overlap':el('span','label',track(v/100),percent(v)),true,'','Coverage (%)'),
      impactCol('EstimatedImpact')
    ],{sub:'Coverage measures how much scan time could be attributed to folders.',compact,action,sort:1});
  }
  function showHotspot(h) {
    const folders=arr(h.HotspotFolders);
    const candidates=arr(reports[current].PerformanceImpactTable).filter(r=>sameExtension(r,h));
    const rank=candidates.length===1&&relatedExtension(candidates[0],reports[current])===h?candidates[0]:null;
    const matched=arr(reports[current].TopScanContexts).filter(c=>lower(c.TargetPath).endsWith(lower(h.Extension)));
    detail(text(h.Extension)+' hotspot',
      group('Extension evidence',descriptions([
        ['Total scan time',scanLabel(h.TotalDurationMs)],['Scans',fmt(h.Count)],['Impact',h.EstimatedImpact],
        ['Folder coverage',h.ObservedCoveragePercent>100?'Overlapping observations':percent(h.ObservedCoveragePercent)],
        ['Evidence source',h.AttributionSource],['Dominant folder',h.DominantFolderPath],['Dominant process',h.DominantProcessPath||h.DominantProcessImage],
        ['Share within observed folders',percent(h.DominantFolderShare)],...rankDetails(rank||{})])),
      hint('Folder share uses only the attributed portion. A large share with limited coverage is weak evidence for changing policy.'),
      ...folders.map(f=>group(text(f.FolderPath),descriptions([
        ['Time',duration(f.TotalDurationMs)],['Share',percent(f.ShareOfObservedDuration)],['Process',f.TopProcessPath||f.TopProcessImage],['Examples',arr(f.ExamplePaths).join('\n')]]))),
      matched.length?button('Inspect matching scans',()=>go('activity',{query:text(h.Extension)}),'link','next'):null);
  }
  function showImpact(r) {
    const report=reports[current];
    if(r.Category==='Extension') {
      const h=relatedExtension(r,report);
      if(h){showHotspot(h);return;}
    }
    const query=text(r.Item).replace(/^.+? \| /,'');
    const matches=arr(report.TopScanContexts).filter(c=>[c.ProcessPath,c.ProcessImage,c.TargetPath].some(item=>item&&lower(item).includes(lower(query))));
    detail(text(r.Item),group('Impact evidence',descriptions([
      ['Category',r.Category],['Duration',scanLabel(r.DurationMs)],['Scans',fmt(r.Count)],['Impact',r.Impact],
      ['Average',scanLabel(r.Count && number(r.DurationMs)!=null?r.DurationMs/r.Count:null)],
      ['Per recorded minute',scanLabel(rate(r.DurationMs,report.ReportMetadata.RecordDuration))],...rankDetails(r)])),
      matches.length?button('View matching scan contexts',()=>go('activity',{query}),'link','next'):hint('No matching context in the returned top scans.'),
      ...matches.slice(0,5).map(c=>group(text(c.TargetPath),descriptions([['Process',c.ProcessPath],['Duration',scanLabel(c.DurationMs)],['Started',c.StartTimeLocal],['Type',c.ScanType]]))));
  }
  /*@@RANKINGS@@*/
  function showScan(r) {
    detail(text(r.TargetPath),group('Scan context',descriptions([
      ['Process',r.ProcessPath||r.ProcessImage],['Start (host time)',r.StartTimeLocal],['Duration',scanLabel(r.DurationMs)],
      ['Scan type',r.ScanType],['Measurement',r.ScanState],['Origin',r.EvidenceSource],['Reason',r.Reason],['Skip reason',r.SkipReason],['Related files',r.RelatedFileCount]])),
      ...arr(r.RelatedFolders).map(f=>group(text(f.FolderPath),descriptions([['Duration',duration(f.TotalDurationMs)],['Examples',arr(f.ExamplePaths).join('\n')]]))),
      ...arr(r.CommentSamples).map(c=>el('pre','',text(c))));
  }
  function measuredContext(row) {
    if(number(row.DurationMs)==null||row.DurationMs<0||/^(Skipped|SkippedScan|ScanSkipped)$/i.test(row.ScanType)) return false;
    const skip=row.SkipReason;
    if(skip!=null&&!/^(0|None|Not skipped|NotSkipped)$/i.test(skip)) return false;
    return row.ScanState==='Measured'||(row.ScanState==null&&skip!=null);
  }
  function activity(report,opts) {
    const scans=arr(report.TopScanContexts);
    // Calendar arithmetic without converting the endpoint's wall time to browser time.
    const dated=scans.filter(measuredContext).map(r=>[r,hostClock(r.StartTimeLocal)]).filter(([,t])=>Number.isFinite(t));
    if(dated.length>1) {
      const volumes=new Map();
      const by=r=>text(r.ProcessPath||r.ProcessImage||'Unattributed');
      for(const [row] of dated) volumes.set(by(row),(volumes.get(by(row))||0)+row.DurationMs);
      const keys=[...volumes.keys()].sort((a,b)=>volumes.get(b)-volumes.get(a)).slice(0,5);
      if(volumes.size>keys.length) keys.push('Other processes');
      const bins=Array.from({length:32},()=>keys.map(()=>0));
      const first=Math.min(...dated.map(x=>x[1])),last=Math.max(...dated.map(x=>x[1]));
      dated.forEach(([r,t])=>{
        const i=keys.indexOf(by(r)),b=Math.floor(31*(t-first)/(last-first||1));
        bins[b][i<0?5:i]+=Math.max(0,r.DurationMs);
      });
      const chart=svg('svg',{class:'timeline',viewBox:'0 0 800 155',role:'img','aria-label':'Top scan durations grouped by start time'});
      const max=Math.max(...bins.map(values=>values.reduce((a,b)=>a+b,0)),1);
      for(let i=0;i<3;i++) {
        const y=122-i*54;
        chart.append(svg('line',{x1:70,x2:795,y1:y,y2:y}));
        const tick=svg('text',{x:0,y:y+4});
        tick.textContent=duration(max*i/2);
        chart.append(tick);
      }
      bins.forEach((values,i)=>{
        let y=122;
        values.forEach((value,j)=>{
          if(!value) return;
          const h=108*value/max;
          y-=h;
          const bar=svg('rect',{x:72+i*22.5,y,width:16,height:h,rx:2});
          bar.style.fill='var(--c'+(j+1)+')';
          const title=svg('title',{});
          title.textContent=keys[j]+' · '+duration(value);
          bar.append(title);chart.append(bar);
        });
      });
      const legend=el('div','run-times',...keys.map((key,i)=>{
        const dot=el('i','swatch');dot.style.background='var(--c'+(i+1)+')';
        const item=el('span','label',dot,file(key));item.title=key;return item;
      }));
      const time=t=>new Date(t).toISOString().slice(11,19);
      main.append(panel(head('Scan activity','Ranked scan time by process and start time. Gaps can reflect the capture filter.'),body(legend,chart,el('div','line',hint(time(first)),hint('Host time'),hint(time(last))))));
    }
    main.append(grid('Scan contexts',scans,[
      openCol('Target','TargetPath',showScan,'path'),col('Process',r=>r.ProcessPath||r.ProcessImage),timeCol('Duration','DurationMs'),
      col('Started','StartTimeLocal'),col('Type','ScanType'),col('Reason','Reason'),impactCol('EstimatedImpact'),col('Measurement','ScanState'),col('Origin','EvidenceSource')
    ],{sort:2,filters:[['Scan types',r=>r.ScanType],['Impact levels',r=>r.EstimatedImpact],['Evidence origins',r=>r.EvidenceSource]],query:opts.query,sub:'Select a target for related folders, skip reasons and trace comments.'}));
  }

  function exclusionSource(d,key) {
    if(!d) return null;
    const raw=d.ListSources==null?d.Source:d.ListSources[key];
    const source=typeof raw==='string'?raw.trim():'';
    if(!source||/^(none|CAB-MPLog|hidden|unknown|unavailable|redacted|not reported)$/i.test(source)) return null;
    if(d.ListSources==null) {
      if(key==='IpAddresses'&&lower(source)!=='get-mppreference') return null;
      if(lower(source)==='cab-mpregistry.txt'&&!arr(d[key]).length) return null;
    }
    return source;
  }
  function reviewCandidatesBlank(report) {
    const held=arr(report.WithheldEvidence).length,status=report.ResourcePressure?report.ResourcePressure.Status:null;
    const items=held===1?'1 item was':fmt(held)+' items were';
    if(status==='Unknown') return 'Review candidates were not evaluated because the Defender CPU gate could not be evaluated.'+
      (held?' '+items+' withheld; see Insufficient performance evidence.':'')+' This is not a finding that no change is warranted.';
    if(held) return 'No candidate met the review thresholds. '+items+' held back; see Insufficient performance evidence.';
    return 'No exclusion change recommended from this sample.';
  }
  function exclusions(report) {
    const d=report.ExclusionDiscovery||{}, guidance=report.ExclusionGuidance||{};
    const pending=arr(report.ExclusionSuggestions);
    showOrigins(report.CABIntelligence);
    const suppressed=arr(report.SuppressedCandidates);
    const found=['Paths','Processes','Extensions','IpAddresses'].flatMap(k=>arr(d[k]).map(v=>({category:k,value:v,source:exclusionSource(d,k)||'Unconfirmed'})));
    const validation=report.ReportMetadata.SyntheticWorkload===true;
    main.append(notice('These are review candidates. Exclusions reduce coverage. Confirm the workload, file permissions and policy owner before any change. This dashboard cannot change Defender settings.','info'));
    if(!d.Source || d.Source==='none'||d.Source==='CAB-MPLog') main.append(notice('Current exclusions could not be verified. Log mentions can be historical and policy may hide entries.'));
    function showCandidate(c,held) {
      detail(text(c.Value),notice(held?'Validation evidence only. Do not apply these examples.':'A performance finding alone does not justify an exclusion.'),
        group('Why this appears',descriptions([['Type',c.Type],['Priority',c.Preference],['Reason',c.Reason],['Scope',c.Scope],['Advisory',c.Advisory],
          ['Observed share',percent(c.RelativeSharePercent)+' '+(c.RelativeShareBasis||'')],['Concentration',percent(c.ConcentrationPercent)+' '+(c.ConcentrationBasis||'')],
          ['Evidence',c.Evidence],['Origin',c.EvidenceSource],['Scope measured',c.EvidenceBasis],['Scoped time',duration(c.EvidenceMs)],
          ['Category time',duration(c.CategoryMs)],['Withheld because',c.SuppressedBecause]])),
        ...(held?[]:[c.Command,...arr(c.Commands)]).filter(Boolean).map(cmd=>group('Recorded command',el('pre','',text(cmd)))),
        ...(held?[]:arr(c.Fallbacks)).map(x=>el('pre','',text(x))));
    }
    const candidateGrid=(name,data,held)=>grid(name,data,[
      openCol('Candidate','Value',c=>showCandidate(c,held),'path'),col('Type','Type'),impactCol(),col(held?'Withheld because':'Reason',c=>held?c.SuppressedBecause||c.Reason:c.Reason)
    ],{blank:held?'No validation candidates recorded.':reviewCandidatesBlank(report)});
    main.append(candidateGrid('Review candidates',validation?[]:pending,false),
      candidateGrid('Validation only',validation?[...suppressed,...pending]:suppressed,true),
      grid('Discovered exclusions',found,[col('Category','category'),col('Value','value'),col('Reported source','source')],{filters:[['Categories',r=>r.category]],sub:'An unconfirmed source can indicate a historical mention or incomplete list.',blank:'No entries visible to this report.'}));
    if(arr(report.WithheldEvidence).length) main.append(grid('Insufficient performance evidence',report.WithheldEvidence,[
      openCol('Item','Item',x=>detail(text(x.Item),group('Evidence for this scope',descriptions([
        ['Origin',x.EvidenceSource],['Measurement',x.EvidenceBasis],['Scoped time',duration(x.DurationMs)],['Category total',duration(x.CategoryMs)],
        ['Ranked total',duration(x.TotalRankedMs)],['Share',unit(x.SharePct,'%')],['Withheld because',x.Reason]])))),
      timeCol('Scoped','DurationMs'),timeCol('Category','CategoryMs'),numCol('Share %','SharePct'),col('Origin','EvidenceSource'),col('Reason','Reason')],
      {sub:'Thresholds use the measured scope and the unrounded share. Select an item to inspect its basis.'}));
    if (Object.keys(guidance).length) main.append(panel(head('Review guidance'),body(
      descriptions([['Contextual support',guidance.ContextualExclusionsSupported],['Local admin merge disabled',guidance.LocalAdminMergeDisabled]]),
      el('ul','',...arr(guidance.Principles).map(x=>el('li','',text(x)))),
      el('details','',el('summary','','Reference addresses'),...arr(guidance.Sources).map(x=>el('p','muted',text(x)))))));
  }
  function flatten(obj,prefix='',out=[],depth=0,skip) {
    for(const [name,value] of Object.entries(obj||{})) {
      const field=prefix?prefix+'.'+name:name;
      if(skip?.has(field)) continue;
      if(value && typeof value==='object' && !Array.isArray(value) && depth<12) flatten(value,field,out,depth+1,skip);
      else out.push({field,value:Array.isArray(value)?value.map(text).join('\n'):value,section:field.split('.')[0]});
    }
    return out;
  }
  function diagnostics(report) {
    const cab=report.CABIntelligence||{},m=report.ReportMetadata;
    const snap=m.CABSnapshot;
    main.append(el('div','metrics',
      kpi('CAB snapshot',snap?.Fresh?'Fresh':snap?.StaleFallbackUsed?'Stale':'Unknown',snap?.LastWriteTime||'No timestamp','diagnostics',snap?.Fresh?'ok':'warn'),
      kpi('Network protection',text(cab.NetworkProtection?.Mode),'Reported mode','shield'),
      kpi('Skipped scans',fmt(cab.ScanSkips?.TotalSkipped),'In available CAB logs','scan','purple'),
      kpi('Detection records',Array.isArray(cab.RecentDetections)?fmt(cab.RecentDetections.length):'—','Log matches, not a threat count','alert','warn')));
    processEstimates(report);
    skipHistory(cab);
    if(!report.SupportBundle) showSupportFindings(cab,true);
    if(arr(cab.Settings).length) main.append(grid('Effective settings',cab.Settings,[
      col('Setting','Setting'),col('Value','Value'),col('Reported source','Source'),col('Policy field','CSP'),col('Key','Key'),
      col('Interpretation','Projection',v=>v==='Conflict'?tag(v,'warn'):text(v)),col('File','File')
    ],{sub:'The protection summary omits conflicting values and names reported under multiple scopes. Check the key and policy field for each row.',
      filters:[['Sources',r=>r.Source],['Setting interpretation',r=>r.Projection]]}));
    showConfigurationChanges(report);
    if(!report.SupportBundle) showOrigins(cab);
    if(!Object.keys(cab).length) main.append(notice('No CAB diagnostic fields were captured. Missing values are unknown.'));
    const {Settings,SettingOrigins,ExclusionEvidence,ExclusionTrail,ChangeHistory,ChangeSources,Manifest,Findings,OperationalHistory,DetectionLogs,CacheReferences,SignatureHistory,CommandHistory,...other}=cab;
    const rows=[...flatten(other,'',[],0,new Set(['MPLogHighlights.ImpactRecords','MpCmdRunLogs.Operations','MitigationPolicy.Settings','ScanSkips.Groups','ScanSkips.Sources'])),...flatten(m,'Capture'),...flatten(report.ExclusionValidationDetails,'Validation')];
    main.append(grid('Diagnostic evidence',rows,[
      col('Section','section'),openCol('Field','field',r=>detail(r.field,el('pre','',text(r.value)))),
      col('Reported value','value',v=>{const s=text(v);return s.length>170?s.slice(0,170)+'…':s;},false,'path')
    ],{filters:[['Sections',r=>r.section]],sub:'Select a field for the full value. CSV includes the complete filtered values.'}));
  }

  function traceReaderWarning(m) {
    return number(m.DuplicateStartWarnings)>0||number(m.ReplayDuplicateStartWarnings)>0;
  }
  function runWarnings(a,b) {
    const warnings=[];
    const left=a.ReportMetadata,right=b.ReportMetadata;
    for(const [name,info] of [['Baseline',left],['Current',right]]) {
      if(traceReaderWarning(info)) warnings.push(name+' trace reader dropped duplicate start events. Scan coverage may be incomplete.');
    }
    for(const [field,name] of [['ComputerName','host'],['SyntheticWorkload','workload type'],['SyntheticWorkloadMode','validation mode'],['CustomScanRequested','custom scan request'],['TopN','top-N limit'],['MinDurationMs','minimum duration'],['RecordDuration','recording length']]) {
      if(lower(left[field])!==lower(right[field])) warnings.push(`Different ${name} (${text(left[field])} vs ${text(right[field])}).`);
    }
    if([a,b].some(r=>impacts(r).length||hotspots(r).length)&&![left,right].every(m=>number(m.RecordDuration)>0)) warnings.push('Recording length missing. Rates may be unavailable.');
    if([left,right].some(m=>m.SyntheticWorkload===true)) warnings.push('Includes a validation capture.');
    if([left,right].some(m=>m.CABSnapshot?.StaleFallbackUsed)) warnings.push('Includes a stale CAB.');
    if(!left.Redacted && [a,b].some(r=>r.ExclusionDiscovery) && [a,b].some(r=>!r.ExclusionDiscovery?.Source||r.ExclusionDiscovery.Source==='none')) warnings.push('Exclusion visibility is uncertain.');
    return warnings;
  }
  function comparisonRows(a,b,category) {
    const map=r=>{
      const data=category==='Extension'&&hotspots(r).length?
        hotspots(r).map(x=>({Item:x.Extension,DurationMs:x.TotalDurationMs,Count:x.Count,Folder:x.DominantFolderPath,Process:x.DominantProcessPath})):
        impacts(r).filter(x=>x.Category===category);
      const totals=new Map();
      for(const x of data) {
        const key=category==='Extension'?lower(x.Item).trim().replace(/^\.+/,''):lower(x.Item);
        const t=totals.get(key);
        if(!t) { totals.set(key,{...x,Rows:1});continue; }
        // Ordinals only disambiguate within a recording. Compare the sum
        // of listed costs. A dominant path cannot be inferred from winners.
        t.Rows++;
        const a=scanTicks(t.DurationMs),b=scanTicks(x.DurationMs);
        t.DurationMs=a!=null&&b!=null&&Number.isSafeInteger(a+b)?scanMs(a+b):null;
        t.Count=number(t.Count)!=null&&number(x.Count)!=null&&Number.isSafeInteger(t.Count+x.Count)?t.Count+x.Count:null;
        t.Folder=t.Process=null;
      }
      return totals;
    };
    const left=map(a),right=map(b);
    return [...new Set([...left.keys(),...right.keys()])].map(k=>{
      const x=left.get(k),y=right.get(k), before=number(x?.DurationMs),after=number(y?.DurationMs);
      const oldRate=rate(before,a.ReportMetadata.RecordDuration),newRate=rate(after,b.ReportMetadata.RecordDuration);
      const delta=oldRate!=null && newRate!=null?newRate-oldRate:null;
      const change=delta!=null&&oldRate>0?delta*100/oldRate:null;
      return {name:y?.Item||x.Item,before,after,oldRate,newRate,delta,change,
        presence:!x?'Current only':!y?'Baseline only':'Both',oldCount:x?.Count,newCount:y?.Count,
        oldRows:x?.Rows,newRows:y?.Rows,oldFolder:x?.Folder,newFolder:y?.Folder,oldProcess:x?.Process,newProcess:y?.Process};
    }).sort((x,y)=>(y.delta==null?-1:Math.abs(y.delta))-(x.delta==null?-1:Math.abs(x.delta)));
  }
  function changeGrid(a,b,category) {
    const rows=comparisonRows(a,b,category);
    const mean=(ms,n)=>ms!=null && number(n)>0?ms/n:null;
    const show=r=>detail(text(r.name),group('Per recorded minute',descriptions([['Baseline',duration(r.oldRate)],['Current',duration(r.newRate)],['Change',percent(r.change)]])),
      group('Baseline',descriptions([['Listed entries',r.oldRows>1?r.oldRows+' source rows':r.oldRows],['Total time',scanLabel(r.before)],['Scans',fmt(r.oldCount)],['Mean time per scan',duration(mean(r.before,r.oldCount))],['Dominant folder',r.oldFolder],['Process',r.oldProcess]])),
      group('Current',descriptions([['Listed entries',r.newRows>1?r.newRows+' source rows':r.newRows],['Total time',scanLabel(r.after)],['Scans',fmt(r.newCount)],['Mean time per scan',duration(mean(r.after,r.newCount))],['Dominant folder',r.newFolder],['Process',r.newProcess]])));
    const signed=(v,unit='')=>v==null?'—':el('span',v>0?'inc':v<0?'dec':'',(v>0?'+':'')+fmt(v,2)+unit);
    const lead=rows.find(r=>r.delta!=null&&Math.abs(r.delta)>=.01);
    const section=el('div','comparison');
    if(lead) {
      const direction=lead.delta>0?'more':'less';
      const reason=el('div','',el('h3','',file(lead.name)+' · '+duration(Math.abs(lead.delta))+' '+direction+' per minute'));
      const before=mean(lead.before,lead.oldCount),after=mean(lead.after,lead.newCount);
      if(before!=null && after!=null) {
        const aRate=rate(lead.oldCount,a.ReportMetadata.RecordDuration), bRate=rate(lead.newCount,b.ReportMetadata.RecordDuration);
        reason.append(hint('Scans per minute moved from '+fmt(aRate,1)+' to '+fmt(bRate,1)+'. Mean scan time moved from '+duration(before)+' to '+duration(after)+'.'));
      } else reason.append(hint('This item has the largest absolute rate change among matching rows.'));
      section.append(panel(el('div','panel-head',reason,button('Inspect change',()=>show(lead),'link','next'))));
    }
    section.append(grid('Scan time comparison',rows,[
      openCol(category,'name',show),rankTime('Before','before'),rankTime('After','after'),
      numCol('Before ms/min','oldRate'),numCol('After ms/min','newRate'),
      col('Δ ms/min','delta',v=>signed(v),true),col('Rate change','change',v=>signed(v,'%'),true,'','Rate change (%)'),col('In report','presence')
    ],{filters:[['Presence states',x=>x.presence]],sub:'Change uses scan milliseconds per recorded minute. An item missing from a top list has no measured delta. Repeated names use summed listed times. Incomplete counts and combined folder attribution are withheld.'}));
    return section;
  }
  function changes(a,b) {
    // When opened from the CLI compare workflow, use its exact full diff for that pair.
    const delta=payload.Comparison;
    const result=[];
    const add=(area,key,before,after)=>result.push({area,key,before,after});
    function setChanges(area,l,r,stored) {
      const left=new Map(l.map(x=>[lower(x),x])),right=new Map(r.map(x=>[lower(x),x]));
      const added=stored?arr(stored.Added):Array.from(right.values()).filter(x=>!left.has(lower(x)));
      const removed=stored?arr(stored.Removed):Array.from(left.values()).filter(x=>!right.has(lower(x)));
      for(const x of added) add(area,'Added',null,x);
      for(const x of removed) add(area,'Removed',x,null);
    }
    const saved=baseline===0&&current===1&&delta?.CABIntelligenceChanges?delta:null;
    const section=document.createDocumentFragment(),coverage=[];
    const observed=(report,key)=>{
      const d=report.ExclusionDiscovery,v=d?.[key];
      if(!exclusionSource(d,key)||!Array.isArray(v)||
        v.some(x=>typeof x!=='string'||!x.trim()||key==='Extensions'&&!x.trim().replace(/^\.+/,''))) return null;
      return v.map(x=>key==='Extensions'?'.'+x.trim().replace(/^\.+/,'').toLowerCase():x);
    };
    for(const key of ['Paths','Processes','Extensions','IpAddresses']) {
      const l=observed(a,key),r=observed(b,key),stored=saved?.ExclusionDiscoveryChanges?.[key];
      const from=exclusionSource(a.ExclusionDiscovery,key),to=exclusionSource(b.ExclusionDiscovery,key);
      const status=!l&&!r?'Unavailable':!l?'Current only':!r?'Baseline only':lower(from)!==lower(to)?'Different sources':'Both';
      const index=result.length;
      if(status==='Both') setChanges('Exclusions · '+key,l,r,stored?.Coverage==='Both'?stored:null);
      coverage.push({key,status,from,to,before:l?.length,after:r?.length,changes:status==='Both'?result.length-index:null});
    }
    if(a.ExclusionDiscovery||b.ExclusionDiscovery) section.append(grid('Exclusion list coverage',coverage,[
      col('List','key'),col('Reports','status'),numCol('Baseline','before'),numCol('Current','after'),numCol('Differences','changes'),
      col('Baseline source','from'),col('Current source','to')
    ],{sub:'Only shared lists from the same source are compared. A missing list may be hidden or uncollected.'}));
    const membership=[];
    for(const [area,key,fields,stored] of [
      ['Recommendations','ExclusionSuggestions',['Type','Value','Command'],saved?.RecommendationChanges],
      ['Suppressed','SuppressedCandidates',['Type','Value'],saved?.SuppressedCandidateChanges],
      ['Scan contexts','TopScanContexts',['TargetPath','ProcessPath','ScanType'],saved?.ScanContextChanges]]) {
      const vals=r=>{
        if(!Array.isArray(r[key])||key!=='TopScanContexts'&&['Replay','Support'].includes(r.ReportMetadata.Kind)) return null;
        const identity=key==='TopScanContexts'?'TargetPath':'Value';
        if(r[key].some(row=>typeof row[identity]!=='string'||!row[identity].trim())) return null;
        return r[key].map(row=>fields.map(k=>row[k]??'').join('|'));
      };
      const l=vals(a),r=vals(b);
      if(!l&&!r) continue;
      const status=!l?'Current only':!r?'Baseline only':'Both',start=result.length;
      if(l&&r) setChanges(area,l,r,stored?.Coverage==='Both'?stored:null);
      membership.push({area,status,before:l?.length,after:r?.length,changes:l&&r?result.length-start:null});
    }
    if(membership.length) section.append(grid('Report list coverage',membership,[
      col('List','area'),col('Reports','status'),numCol('Baseline','before'),numCol('Current','after'),numCol('Differences','changes')
    ],{sub:'Differences compare membership in the two reported lists. Top-ranked records represent a sample.'}));
    const excluded=new Set(['Settings','SettingsSummary','SettingOrigins','ExclusionTrail','ChangeSources','Manifest','ExclusionEvidence','MitigationPolicy','DeviceControlPolicy','OperationalHistory','DetectionLogs','MpCmdRunLogs','SignatureHistory','CommandHistory','CacheReferences']);
    const keepField=k=>!excluded.has(text(k).split('.')[0])&&!recordFields.has(k)&&k!=='ScanSkips.Sources';
    if(saved) for(const row of arr(saved.CABIntelligenceChanges)) {
      if(keepField(row.Field)) add('CAB',row.Field,row.Baseline,row.Current);
    }
    else {
      const map=r=>new Map(flatten(Object.fromEntries(Object.entries(r.CABIntelligence||{}).filter(([k])=>keepField(k))),'',[],0,new Set([...recordFields,'ScanSkips.Sources'])).map(x=>[x.field,x.value]));
      const left=map(a),right=map(b);
      for(const k of new Set([...left.keys(),...right.keys()])) if(keepField(k)&&left.get(k)!==right.get(k)) add('CAB',k,left.get(k),right.get(k));
    }
    if(result.length) section.append(grid('Evidence changes',result,[
      col('Area','area'),col('Change','key'),col('Baseline','before'),col('Current','after')
    ],{filters:[['Areas',r=>r.area]]}));
    return section;
  }
  function compare() {
    if(reports.length===1) {
      main.append(panel(head('Choose a baseline'),body(el('p','muted','Open one or more previous DefenderPerf JSON reports. The active report stays selected as current. Files are read in this tab.'),el('br'),button('Open baseline JSON',()=>$('#files').click(),'primary','open'))));
      return;
    }
    const options=reports.map((_,i)=>[i,(i+1)+' · '+label(i)]);
    const pick=(name,index,fn)=>el('label','picker',name,select(name,options,index,v=>fn(+v)));
    const a=reports[baseline],b=reports[current];
    main.append(el('div','pair',
      pick('Baseline',baseline,i=>{if(i===current) current=baseline;baseline=i;go('compare');}),
      pick('Current',current,choose)));
    const warnings=runWarnings(a,b);
    if(warnings.length) main.append(notice(warnings.join(' ')));
    verifyRuns(a,b);
    showVersionComparison(a,b);
    const tabs=el('div'),target=el('div'),history=el('div','trend');
    function switchCategory(category) {
      target.replaceChildren(changeGrid(a,b,category));
      history.replaceChildren();
      const totals=reports.map(r=>{
        const values=category==='Extension'&&hotspots(r).length?sum(hotspots(r),'TotalDurationMs'):sum(impacts(r).filter(x=>x.Category===category),'DurationMs');
        return rate(values,r.ReportMetadata.RecordDuration);
      });
      const max=Math.max(1,...totals);
      totals.forEach((value,i)=>{
        const btn=button(el('span','',label(i)),()=>choose(i),'rank');
        btn.title=label(i);
        btn.append(track(value/max),el('b','',duration(value)));
        btn.querySelector('.fill').style.background=i===current?'var(--c1)':i===baseline?'var(--c2)':'var(--c6)';
        history.append(btn);
      });
    }
    const categories=['Process','Extension','File'].filter(c=>[a,b].some(r=>impacts(r).some(x=>x.Category===c)||(c==='Extension'&&hotspots(r).length)));
    if(categories.length) {
      const selected=categories.includes('Extension')?'Extension':categories[0];
      tabs.append(segments('Compare category',categories,selected,switchCategory));
      main.append(panel(head('Reported time per minute','One category per run, in loaded order. Select a bar to make it current.',tabs),body(history)),target);
      switchCategory(selected);
    }
    if(!a.ReportMetadata.Redacted&&!b.ReportMetadata.Redacted) {
      showConfiguration(a,b);
      showRecordOverlap(a,b);
      main.append(changes(a,b));
    }
  }
  function validate(report) {
    const record=value=>!!value&&typeof value==='object'&&!Array.isArray(value);
    const tables=['PerformanceImpactTable','TopScanContexts','ExtensionHotspots'];
    const headers=['ReportMetadata','WorkloadMeasurement','Endpoint','VersionReference','ScanProfile','SourceInfo','TraceLink','LoadEvidence','LoadReplay','SupportBundle','Mdatp','FirewallLog','FirewallPolicy','PreferenceHistory','Remediation','ResponseHistory','ScanBatch','ScanBreakdown','DeveloperBaseline','BuildTimings','Workstation','StationTiming'];
    if(record(report)&&Object.keys(report).some(k=>headers.some(h=>h!==k&&h.toLowerCase()===k.toLowerCase())))
      throw Error('Invalid Defender evidence field casing.');
    if(!record(report?.ReportMetadata)||report.ReportMetadata.Redacted||report.HandoffVersion||
      !tables.some(k=>Array.isArray(report[k]))) throw Error('Select a full DefenderPerf audit JSON file.');
    if(Object.hasOwn(report,'VersionReference')&&!validVersionReference(report.VersionReference))
      throw Error('Invalid Defender version reference.');
    const check=(parent,name,fields,required=false)=>{
      if(parent==null) return;
      if(!record(parent)) throw Error('Invalid '+name+' section.');
      for(const field of fields) {
        const rows=parent[field];
        if(rows==null&&!required) continue;
        if(!Array.isArray(rows)||rows.some(row=>!record(row))) {
          throw Error('Invalid '+(name?name+'.':'')+field+' records.');
        }
      }
    };
    check(report,'',[...tables,'ExclusionSuggestions','SuppressedCandidates','ResourceSamples','WithheldEvidence','Reviews','FleetErrors']);
    validateWorkloadReplay(report);
    validatePlatformReplay(report);
    if(!validRankings(report.PerformanceImpactTable,report.ScanProfile)) throw Error('Invalid ranked performance data.');
    for(const sample of report.ResourceSamples||[]) check(sample,'ResourceSamples',['Groups','Top','Processes']);
    for(const part of ['Endpoint','SupportBundle']) {
      const obj=report[part];
      check(obj,part,['Detections','Events']);
      check(obj?.MitigationActivity,part+'.MitigationActivity',['Rows','Selections']);
      check(obj?.Activity,part+'.Activity',['Events','Incidents','Selections']);
      check(obj?.Activity?.Updates,part+'.Activity.Updates',['Families','Failures']);
    }
    const channelKeys=(obj,name)=>Object.keys(obj||{}).some(k=>k!==name&&k.toLowerCase()===name.toLowerCase());
    if(channelKeys(report.SupportBundle,'ComponentSchema')||
      (Object.hasOwn(report.SupportBundle??{},'ComponentSchema')?
        !validAnalyzerComponents(report):arr(report.SupportBundle?.Components).some(row=>record(row)&&Object.keys(row).some(k=>lower(k)==='observation'))||
        arr(report.SupportBundle?.Files).some(row=>record(row)&&Object.keys(row).some(k=>lower(k)==='componentcount'))))
      throw Error('Invalid Analyzer components.');
    const channels=['Microsoft-Windows-Windows Defender/Operational','Microsoft-Windows-Windows Defender/WHC'];
    if(channelKeys(report.SupportBundle,'SensorIdentity')||
      (Object.hasOwn(report.SupportBundle??{},'SensorIdentity')?!validSensorIdentity(report):
        missingSensorIdentity(report.SupportBundle)))
      throw Error('Invalid sensor identity.');
    if(channelKeys(report.SupportBundle,'OptionSchema')||!validAnalyzerOptions(report))
      throw Error('Invalid Analyzer options.');
    if(channelKeys(report.SupportBundle,'Events')||arr(report.SupportBundle?.Events).some(row=>!record(row)||channelKeys(row,'Channel')||
      Object.hasOwn(row,'Channel')&&row.Channel!==null&&!channels.includes(row.Channel)))throw Error('Invalid saved event channel.');
    for(const part of ['Endpoint','CABIntelligence']) {
      const obj=report[part];
      check(obj?.DeviceControlPolicy,part+'.DeviceControlPolicy',['Sources','Rules','Groups','Entries','Descriptors'],true);
      if(currentDevicePolicy(obj?.DeviceControlPolicy)&&!validDevicePolicy(obj.DeviceControlPolicy,report,part==='CABIntelligence'))throw Error('Invalid device policy.');
      check(obj?.MitigationPolicy,part+'.MitigationPolicy',['Settings']);
    }
    check(report.CABIntelligence,'CABIntelligence',['Settings','Findings','ChangeHistory','ExclusionEvidence','CacheReferences']);
    if(channelKeys(report,'CABIntelligence')||channelKeys(report.CABIntelligence,'SettingOrigins')||
       (Object.hasOwn(report.CABIntelligence??{},'SettingOrigins')&&!validSettingOrigins(report)))throw Error('Invalid setting origins.');
    if(channelKeys(report.CABIntelligence,'ExclusionTrail')||
       (Object.hasOwn(report.CABIntelligence??{},'ExclusionTrail')&&!validExclusionTrail(report)))throw Error('Invalid exclusion trail.');
    check(report.CABIntelligence?.ScanSkips,'CABIntelligence.ScanSkips',['Groups','Sources']);
    check(report.CABIntelligence?.MPLogHighlights,'CABIntelligence.MPLogHighlights',['ImpactRecords']);
    check(report.CABIntelligence?.SignatureHistory,'CABIntelligence.SignatureHistory',['Sources','Attempts','Components','Files','Context'],true);
    if(report.CABIntelligence?.SignatureHistory&&!validSignatureHistory(report.CABIntelligence.SignatureHistory,report)) throw Error('Invalid signature history.');
    check(report.SupportBundle?.OperationalLog,'SupportBundle.OperationalLog',['Sources','Events','Changes'],true);
    if(report.SupportBundle?.OperationalLog&&!validOperationalLog(report.SupportBundle.OperationalLog,report))throw Error('Invalid operational log.');
    if(channelKeys(report.CABIntelligence,'ChangeSources')||
       (!report.CABIntelligence?.ChangeSources&&requiresChangeSources(report.CABIntelligence))||
       (Object.hasOwn(report.CABIntelligence??{},'ChangeSources')&&!validChangeSources(report)))throw Error('Invalid change sources.');
    check(report.SupportBundle?.Registry,'SupportBundle.Registry',['Sources','Values'],true);
    if(report.SupportBundle?.Registry&&!validRegistryIndex(report.SupportBundle.Registry,report))throw Error('Invalid registry index.');
    check(report.SupportBundle?.ServiceLogs,'SupportBundle.ServiceLogs',['Groups','Sources'],true);
    if(report.SupportBundle?.ServiceLogs&&!validServiceLogs(report.SupportBundle.ServiceLogs,report))throw Error('Invalid service logs.');
    check(report.CABIntelligence?.CommandHistory,'CABIntelligence.CommandHistory',['Sources','Attempts','Signals'],true);
    if(report.CABIntelligence?.CommandHistory&&!validCommandHistory(report.CABIntelligence.CommandHistory,report)) throw Error('Invalid command history.');
    check(report.CABIntelligence?.MpCmdRunLogs,'CABIntelligence.MpCmdRunLogs',['Operations']);
    check(report.CABIntelligence?.DetectionLogs,'CABIntelligence.DetectionLogs',['Rows','Digests']);
    check(report.CABIntelligence?.OperationalHistory,'CABIntelligence.OperationalHistory',['Summary','Rows','Scans','Sources']);
    check(report.CABIntelligence?.Manifest,'CABIntelligence.Manifest',['Files','ParserCoverage']);
    check(report.SupportBundle,'SupportBundle',['Files','Findings','Options','TraceIndex','PerformanceRows','Components','Diagnostics','Policies',
      'Software','Packages','UpdateReferences']);
    if(report.SupportBundle?.Inspection?.Journals!==undefined&&!validArchiveJournals(report))throw Error('Invalid journal index.');
    check(report.SupportBundle?.Inspection,'SupportBundle.Inspection',['Sources','EventGroups','Structures']);
    check(report.SupportBundle?.Connectivity,'SupportBundle.Connectivity',['Tests','Attempts','Certificates','SecurityCenter']);
    if((Object.hasOwn(report,'PreferenceHistory')||String(report.ReportMetadata.Kind).toLowerCase()==='preferences')&&
        !preferenceHistory(report))throw Error('Invalid preference history. Check the observations and field values.');
    if((Object.hasOwn(report,'FirewallPolicy')||Object.keys(report.ReportMetadata).some(k=>k.toLowerCase()==='firewallrules'))&&
        !firewallRules(report))throw Error('Invalid firewall policy. Check the store labels and source records.');
    if((Object.hasOwn(report,'FirewallLog')||String(report.ReportMetadata.Kind).toLowerCase()==='firewall'||
        Object.keys(report.ReportMetadata).some(k=>k.toLowerCase()==='firewallorigin'))&&!validFirewall(report))
      throw Error('Invalid firewall log. Check fields, source coverage and totals.');
    if((Object.hasOwn(report,'Mdatp')||report.ReportMetadata.Kind==='Mdatp')&&!validMdatpReport(report))
      throw Error('Invalid mdatp report. Check row values, totals and rankings.');
    check(report.Mdatp,'Mdatp',['Rows','Groups'],true);
    if((report.WatchHistory!=null||report.ReportMetadata.Kind==='WatchHistory')&&!validWatchHistory(report))
      throw Error('Invalid scan history. Check sample clocks, recording windows and derived totals.');
    check(report.IoTrace,'IoTrace',['Rows','Groups','Filters'],true);
    if(report.IoTrace&&!validFileIo(report)) throw Error('Invalid file operation data.');
    check(report.TraceStream,'TraceStream',['Rows'],true);
    if(report.TraceStream) {
      const t=report.TraceStream, validUint=x=>Number.isSafeInteger(x)&&x>=0;
      if(!['Replay','Live','Recorded'].includes(t.Mode)||!validStreamClock(t)||t.Rows.length>100000||t.Retained!==t.Rows.length||
        !validUint(t.Pairs)||!validUint(t.Omitted)||t.Retained+t.Omitted!==t.Pairs||
        !validUint(t.SnapshotMs)||t.SnapshotMs>8640000000000000||t.Rows.some(x=>
          !Number.isSafeInteger(x.AtMs)||x.AtMs!==Date.parse(x.StartUtc)||!validUint(x.DurationTicks)||
          x.DurationTicks>864000000000||scanTicks(x.DurationMs)!==x.DurationTicks||
          !validUint(x.Pid)||!validUint(x.RequestId)||typeof x.Path!=='string'||typeof x.Process!=='string'||
          typeof x.StartUtc!=='string'||typeof x.EndUtc!=='string'||!Number.isFinite(Date.parse(x.EndUtc))||
          !/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(x.Activity))) throw Error('Invalid TraceStream data.');
    }
    check(report.ScanProfile,'ScanProfile',['Rows']);
    check(report.LoadEvidence,'LoadEvidence',['Matches']);
    check(report.LoadReplay,'LoadReplay',['Matches']);
    check(report.ResourceActivity,'ResourceActivity',['Windows','Groups']);
    const peak=report.ResourceActivity?.PeakAtMs;
    if(peak!=null&&(number(peak)==null||Math.abs(peak)>8640000000000000)) throw Error('Invalid ResourceActivity.PeakAtMs timestamp.');
    check(report.Endpoint,'Endpoint',['ASR','ControlledFolders','Services','Firewall','FirewallRules','FirewallLog']);
    check(report.Endpoint?.ASRReview,'Endpoint.ASRReview',['Rules','RuleExceptions','Reported']);
    check(report.Endpoint?.Readiness,'Endpoint.Readiness',['Checks']);
    if((Object.hasOwn(report,'StationTiming')||String(report.ReportMetadata.Kind).toLowerCase()==='workstationhistory')&&
      !validStationTiming(report))throw Error('Invalid workstation history. Check private capture metadata, sample order and counter intervals.');
    if((Object.hasOwn(report,'Workstation')||String(report.ReportMetadata.Kind).toLowerCase()==='workstation')&&
      !validWorkstation(report))throw Error('Invalid workstation report. Check original readings, order, segments and totals.');
    if((Object.hasOwn(report,'BuildTimings')||String(report.ReportMetadata.Kind).toLowerCase()==='buildtimings')&&
      !validBuildTimings(report))throw Error('Invalid build timings. Check command order and timestamps.');
    if((Object.hasOwn(report,'DeveloperBaseline')||String(report.ReportMetadata.Kind).toLowerCase()==='developerbaseline')&&
      !validDeveloper(report))throw Error('Invalid developer baseline. Check the context, samples and timings.');
    if((Object.hasOwn(report,'ScanBreakdown')||String(report.ReportMetadata.Kind).toLowerCase()==='scanbreakdown')&&
      !validBreakdown(report))throw Error('Invalid scan breakdown. Check grouping and durations.');
    if((Object.hasOwn(report,'ScanBatch')||String(report.ReportMetadata.Kind).toLowerCase()==='scanbatch')&&
      !validScanBatch(report))throw Error('Invalid scan batch. Check recording totals and rankings.');
    if((Object.hasOwn(report,'ResponseHistory')||String(report.ReportMetadata.Kind).toLowerCase()==='response')&&
      !validResponse(report))throw Error('Invalid response history. Check source counts and event links.');
    if((Object.hasOwn(report,'Remediation')||String(report.ReportMetadata.Kind).toLowerCase()==='remediation')&&
      !validRemediation(report)) throw Error('Invalid remediation review. Check source links, dates and counts.');
    check(report.Exposure,'Exposure',['Records','Remediations','Inputs']);
    check(report.Exposure?.Comparison,'Exposure.Comparison',['Changes']);
    check(report.Exposure?.Nvd,'NVD',['Rows','Sources'],true);
    if(report.Exposure?.Nvd&&!validNvd(report.Exposure)) throw Error('Invalid NVD reference records.');
    return report;
  }
  async function load(files) {
    const message=$('#message');
    message.hidden=true;
    message.textContent='';
    if(!files.length) return;
    try {
      if(reports[0].ReportMetadata.Redacted) throw Error('Generate a new redacted dashboard with all runs together so aliases match.');
      const added=[];
      for(const f of files) {
        if(f.size>64*1024*1024) throw Error('Use PowerShell export for files over 64 MiB.');
        const source=(await f.text()).replace(/^\uFEFF/,''),report=validate(JSON.parse(source));
        if((Object.hasOwn(report,'WorkloadMeasurement')||String(report.ReportMetadata.Kind).toLowerCase()==='benchmark')&&
           !uniquePreferenceKeys(source,true))throw Error('Invalid benchmark keys or JSON structure.');
        if((platformReplay(report)||Object.hasOwn(report,'LoadReplay')||nativeTraceLink(report))&&!uniquePreferenceKeys(source,true)){
          if(nativeTraceLink(report)&&!report.LoadReplay)throw Error('Invalid native profile keys.');
          throw Error(report.LoadReplay?'Invalid workload replay keys.':'Invalid platform replay keys.');
        }
        if((report.SupportBundle?.ComponentSchema||report.SupportBundle?.SensorIdentity||report.SupportBundle?.OptionSchema)&&
            !uniquePreferenceKeys(source,true,false,analyzerNumber))
          throw Error([report.SupportBundle.ComponentSchema&&'Invalid Analyzer components keys.',
            report.SupportBundle.SensorIdentity&&'Invalid sensor identity keys.',
            report.SupportBundle.OptionSchema&&'Invalid Analyzer options keys.'].filter(Boolean).join(' '));
        if((report.CABIntelligence?.SettingOrigins||report.CABIntelligence?.ExclusionTrail||report.CABIntelligence?.ChangeSources)&&!uniquePreferenceKeys(source,true,false,settingNumber))
          throw Error([report.CABIntelligence.SettingOrigins&&'Invalid setting origins keys.',report.CABIntelligence.ExclusionTrail&&'Invalid exclusion trail keys.',
            report.CABIntelligence.ChangeSources&&'Invalid change sources keys.'].filter(Boolean).join(' '));
        if(report.StationTiming&&!uniquePreferenceKeys(source,true,false,stationToken))throw Error('Invalid workstation history keys.');
        if(report.Workstation&&!uniquePreferenceKeys(source,false,true))throw Error('Invalid workstation keys or numbers.');
        if(report.BuildTimings&&!uniquePreferenceKeys(source,false,true))throw Error('Invalid build timing keys or numbers.');
        if(report.DeveloperBaseline&&!uniquePreferenceKeys(source,false,true))throw Error('Invalid developer baseline keys or numbers.');
        if(report.ScanBreakdown&&!uniquePreferenceKeys(source,false,true))throw Error('Invalid scan breakdown keys or numbers.');
        if(report.ScanBatch&&!uniquePreferenceKeys(source,false,true))throw Error('Invalid scan batch keys or numbers.');
        if(report.ResponseHistory&&!uniquePreferenceKeys(source,false,true))throw Error('Invalid response keys or numbers.');
        if(report.Remediation&&!uniquePreferenceKeys(source,true))throw Error('Invalid remediation keys.');
        if(report.PreferenceHistory&&!uniquePreferenceKeys(source))throw Error('Invalid preference history. Check the JSON keys and numbers.');
        added.push(report);
      }
      const previous={size:reports.length,current,baseline,view,paused:!refreshTimer};
      try {
        stopRefresh();
        baseline=reports.length;
        reports.push(...added);
        const last=added.at(-1);
        if(last.StationTiming||reports[current].StationTiming||last.Workstation||reports[current].Workstation||last.BuildTimings||reports[current].BuildTimings||last.DeveloperBaseline||reports[current].DeveloperBaseline||last.ScanBreakdown||reports[current].ScanBreakdown||last.ScanBatch||reports[current].ScanBatch||last.ResponseHistory||reports[current].ResponseHistory||last.Remediation||reports[current].Remediation||last.PreferenceHistory||reports[current].PreferenceHistory||last.WatchHistory||reports[current].WatchHistory||last.IoTrace||reports[current].IoTrace||last.Mdatp||reports[current].Mdatp||last.FirewallLog||reports[current].FirewallLog||last.SupportBundle||last.TraceStream||reports[current].TraceStream||last.Exposure||last.ReportMetadata.Kind==='Diagnostics'||reports[current].Exposure) {
          current=reports.length-1;
          baseline=previous.current;
          go(startPage(last));
        } else go('compare');
      } catch {
        // A late formatting error must not leave a partial batch in the selector.
        stopRefresh();
        reports.length=previous.size;
        ({current,baseline,view}=previous);
        render({paused:previous.paused});
        throw Error('A report could not be displayed. No files were added.');
      }
    } catch (e) {
      message.textContent='Could not load reports. '+(e instanceof SyntaxError?'Invalid JSON.':e.message);
      message.hidden=false;
    }
  }
  $('#files').onchange=e=>{ load(Array.from(e.target.files));e.target.value=''; };
  document.addEventListener('dragover',e=>e.preventDefault());
  document.addEventListener('drop',e=>{e.preventDefault();load(Array.from(e.dataTransfer.files));});
  $('#offline').prepend(icon('lock'));
  $('#load').hidden=!!reports[0].ReportMetadata.Redacted;
  $('#load').prepend(icon('open'));
  $('#load').onclick=()=>$('#files').click();
  $('#print').append(icon('print'));
  $('#print').onclick=()=>window.print();
  function theme(dark) {
    document.documentElement.classList.toggle('dark',dark);
    const b=$('#theme');
    b.replaceChildren(icon(dark?'sun':'moon'));
    b.title='Switch to '+(dark?'light':'dark')+' theme';
    b.setAttribute('aria-label',b.title);
  }
  $('#theme').onclick=()=>theme(!document.documentElement.classList.contains('dark'));
  theme(false);
  render();
})();
