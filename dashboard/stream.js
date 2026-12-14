  // Pairing is done in the native reader. Timeline buckets use the start
  // clock at millisecond resolution. Tables retain the original 100 ns units.
  // Number cannot represent an absolute Windows FILETIME exactly. Work in
  // integer ticks relative to the first millisecond in the retained window.
  function validStreamClock(t) {
    const rows=t.Rows;
    if(!Array.isArray(rows)||rows.length>100000||rows.length!==t.Retained||t.Retained+t.Omitted!==t.Pairs||
        !Number.isSafeInteger(t.Omitted)||t.Omitted<0||!Number.isSafeInteger(t.Pairs)) return false;
    const matches=(value,expected)=>expected==null?value==null:scanTicks(value)===Math.round(expected*10000);
    if(!rows.length) return t.Pairs===0&&t.TotalMs===0&&t.RetainedMs===0&&[t.BusyMs,t.OverlapMs,t.SpanMs,t.Peak,t.P50Ms,t.P95Ms].every(x=>x==null);
    const origin=rows.reduce((low,row)=>Math.min(low,row?.AtMs),Infinity);
    if(!Number.isSafeInteger(origin)) return false;
    function parse(v) {
      // PowerShell 7.4 can remove insignificant trailing zeros.
      const m=typeof v==='string'&&/^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,7}))?Z$/.exec(v);
      if(!m) return NaN;
      const digits=(m[2]||'').padEnd(7,'0');
      const iso=m[1]+'.'+digits.slice(0,3)+'Z',ms=Date.parse(iso);
      if(!Number.isFinite(ms)||new Date(ms).toISOString()!==iso) return NaN;
      return (ms-origin)*10000+Number(digits.slice(3));
    }
    const items=[];
    let first=Infinity,last=-Infinity;
    for(const x of rows) {
      const start=parse(x.StartUtc),end=parse(x.EndUtc);
      if(!Number.isSafeInteger(start)||!Number.isSafeInteger(end)||end<start||end-start!==x.DurationTicks||
        x.DurationTicks>864000000000||Math.floor(start/10000)+origin!==x.AtMs||scanTicks(x.DurationMs)!==x.DurationTicks) return false;
      first=Math.min(first,start);last=Math.max(last,end);
      items.push({start,length:x.DurationTicks});
    }
    const a=intervalStats(items);
    return matches(t.SpanMs,scanMs(last-first))&&matches(t.BusyMs,a.busy)&&matches(t.OverlapMs,a.overlap)&&
      t.Peak===a.peak&&matches(t.P50Ms,a.p50)&&matches(t.P95Ms,a.p95)&&matches(t.RetainedMs,a.total)&&
      number(t.TotalMs)!=null&&(t.Omitted>0?t.TotalMs>=t.RetainedMs:matches(t.TotalMs,a.total));
  }
  function streamCategory(x,key,redacted) {
    if(redacted && (key==='Extension'||key==='Folder')) return x[key]||'';
    if(key==='Folder') return x.Path.slice(0,Math.max(x.Path.lastIndexOf('/'),x.Path.lastIndexOf('\\'))+1)||'';
    if(key==='Extension') {
      const name=file(x.Path),i=name.lastIndexOf('.');
      return i>0&&i<name.length-1?name.slice(i).toLowerCase():'';
    }
    return (key==='File'?x.Path:x.Process)||'';
  }
  function streamImpact(t,redacted,category) {
    return arr(t.Rows).map(x=>({Category:category,Item:streamCategory(x,category,redacted)||'(unknown)',DurationMs:x.DurationMs,Count:1}));
  }
  function renderScanStream(r,opts={}) {
    const t=r.TraceStream, rows=arr(t.Rows), samples=arr(r.ResourceSamples);
    const redacted=!!r.ReportMetadata.Redacted;
    if(!redacted&&!validStreamClock(t)) {
      main.append(notice('Invalid TraceStream timing or coverage. Check the original request data.','bad'));
      return;
    }
    const stamp=ms=>number(ms)==null||Math.abs(ms)>8640000000000000?'—':new Date(ms).toISOString();
    const counts=[
      ['LostEvents','lost event'],['LostBuffers','lost buffer'],['OrphanStops','unmatched stop'],
      ['Pending','pending start'],['InvalidTimes','invalid timestamp'],['IdConflicts','request ID conflict'],
      ['MissingActivity','missing activity ID'],['DuplicateStarts','duplicate start'],['AmbiguousStops','ambiguous stop'],
      ['DroppedStarts','discarded start'],['ExpiredStarts','expired start'],['InvalidSchema','unsupported record'],['CounterErrors','counter error'],['LateSamples','late reading']
    ];
    const issues=counts.filter(([key])=>number(t[key])>0).map(([k,name])=>fmt(t[k])+' '+name+(t[k]===1?'':'s'));
    function inspectTrace() {
      detail('Trace details',
        group('Source',descriptions([['Mode',t.Mode],...(redacted?[]:[['Capture ID',t.CaptureId],['Snapshot',stamp(t.SnapshotMs)],
          ['ETL SHA-256',t.SourceHash]]),['All trace records',fmt(t.RecordCount)],['Starts',fmt(t.Starts)],['Stops',fmt(t.Stops)],
          ['Completed pairs',fmt(t.Pairs)],['Cumulative duration',scanLabel(t.TotalMs)]])),
        group('Coverage',descriptions(counts.map(([k,name])=>[name[0].toUpperCase()+name.slice(1)+'s',fmt(t[k])]))),
        group('Retained requests',descriptions([['Shown',fmt(rows.length)],['Omitted',fmt(t.Omitted)],['Span',scanLabel(t.SpanMs)],
          ['Duration sum',scanLabel(t.RetainedMs)],['Time with requests',scanLabel(t.BusyMs)],
          ['Overlapping time',scanLabel(t.OverlapMs)],['Peak simultaneous',fmt(t.Peak)]])),
        hint('Time with requests counts each interval once. Overlap counts time with at least two active requests. Missing counters are shown as a dash.'));
    }
    const live=t.Mode==='Live', rate=payload.LiveRefreshSeconds, watch=live&&rate&&reports.length===1;
    const tools=el('div','actions',button('Trace details',inspectTrace,'','diagnostics'));
    const status=el('span','',redacted?'Relative clock':live?'Live snapshot':t.Mode==='Replay'?'ETL replay':'Recording complete');
    const bar=el('div','stream-status',el('div','run-times',tag(status,live?'info':'ok'),
      el('span','',fmt(rows.length)+' retained · '+fmt(t.Omitted)+' omitted'),redacted?null:el('span','',stamp(t.SnapshotMs))),tools);
    main.append(bar);
    if(watch) {
      const fresh=Math.abs(Date.now()-t.SnapshotMs)<Math.max(30000,rate*3000);
      const toggle=button(fresh?'Resume live updates':'Reload',()=>refreshTimer?pause():location.reload());
      tools.prepend(toggle);
      function pause() {
        if(!refreshTimer) return;
        stopRefresh();
        status.textContent='Live updates paused';
        toggle.textContent='Resume live updates';
      }
      if(fresh&&!opts.paused) {
        status.textContent='Live · every '+rate+' s';
        toggle.textContent='Pause live updates';
        refreshTimer=setTimeout(()=>location.reload(),rate*1000);
        // Keep the snapshot still while a reader is filtering, selecting or inspecting it.
        refreshListener=new AbortController();
        const halt=e=>{if(e.target!==toggle) pause();};
        const listeners={signal:refreshListener.signal,capture:true};
        main.addEventListener('focusin',halt,listeners);
        main.addEventListener('click',halt,listeners);
      } else if(!fresh) status.textContent='Live snapshot expired';
    }
    main.append(el('div','metrics',
      kpi('Completed requests',fmt(t.Pairs),'All pairs · '+scanLabel(t.TotalMs)+' summed','stream'),
      kpi('P95 duration',scanLabel(t.P95Ms),'Median '+scanLabel(t.P50Ms),'clock','purple'),
      kpi('Active time',scanLabel(t.BusyMs),'Overlap '+scanLabel(t.OverlapMs),'timing'),
      kpi('Peak concurrency',fmt(t.Peak),'Simultaneous requests','activity','ok')));
    const cpu=r.EngineTime;
    if(cpu) main.append(cpu.Status==='Measured'?
      el('div','readings engine-time',el('strong','','MsMpEng CPU · '+percent(cpu.HostPercent)),
        'Kernel '+scanLabel(cpu.KernelMs),'User '+scanLabel(cpu.UserMs),'Total '+scanLabel(cpu.TotalMs),
        'Across '+duration(cpu.SpanMs)+' · '+fmt(cpu.Cores)+' logical processors · all engine activity'):
      notice('Engine CPU time unavailable · '+text(cpu.Status),'info'));
    if(issues.length) main.append(notice('Coverage · '+issues.join(' · ')));
    if(!rows.length) {
      main.append(empty(live?'Waiting for completed requests.':'No complete supported request pairs. This does not establish that the engine was idle.'));
      return;
    }
    const first=rows.reduce((lo,x)=>Math.min(lo,x.AtMs),Infinity);
    const last=rows.reduce((hi,x)=>Math.max(hi,x.AtMs),-Infinity);
    const span=last-first+1, n=Math.min(48,rows.length,span);
    const bins=Array.from({length:n},(_,i)=>({from:first+Math.ceil(i*span/n),
      to:first+Math.ceil((i+1)*span/n),ticks:0,items:[],cpu:null}));
    const bin=ms=>bins[Math.floor((ms-first)*n/span)];
    for(const row of rows) {
      const bucket=bin(row.AtMs);
      bucket.items.push(row);
      bucket.ticks+=row.DurationTicks;
    }
    let haveCpu=false;
    for(const p of samples) {
      const bucket=bin(p.AtMs);
      if(!bucket||number(p.DefenderCpu)==null) continue;
      haveCpu=true;
      bucket.cpu=Math.max(bucket.cpu??0,p.DefenderCpu);
    }
    const legend=el('div','stream-key'),meter=el('div','stream-bars'), readout=el('div','readings'), bounds=el('div','line limits');
    const strip=el('div','stream-status'), totals=el('div','stream-table'), requests=el('div','stream-table');
    let key=opts.category||'Process', metric='Sum', selected=null, groupName=opts.groupName??null, groupsGrid, rowsGrid;
    let depth=key==='Folder'&&!redacted?opts.depth:null;
    const interval=b=>redacted?'+'+duration(b.from)+' – +'+duration(b.to-1):stamp(b.from).slice(11,23)+' – '+stamp(b.to-1).slice(11,23)+' UTC';
    const note=b=>fmt(b.items.length)+(b.items.length===1?' request · ':' requests · ')+scanLabel(scanMs(b.ticks))+' summed'+
      (haveCpu?' · Defender CPU peak '+percent(b.cpu):'');
    function preview(b) {
      readout.replaceChildren(el('strong','',interval(b)),el('span','',note(b)));
    }
    function draw() {
      const val=b=>metric==='Sum'?scanMs(b.ticks):b.items.length;
      const peak=Math.max(...bins.map(val));
      const score=x=>metric==='Sum'?x.DurationMs:1;
      const weight=new Map();
      for(const row of rows) weight.set(row.Process,(weight.get(row.Process)||0)+score(row));
      const leading=[...weight.keys()].sort((a,b)=>weight.get(b)-weight.get(a)).slice(0,5);
      const others=weight.size>leading.length;
      const tint=i=>'var(--c'+(i+1)+')';
      const glyph=i=>{
        const dot=el('span','');
        dot.style.backgroundColor=tint(i);
        return dot;
      };
      legend.replaceChildren(...leading.map((name,i)=>{
        const entry=button(file(name||'(unknown)'),()=>{
          key='Process';depth=null;selected=null;groupName=name||'(unknown)';paint();show();
        });
        entry.prepend(glyph(i));
        entry.title=(name||'(unknown)')+' · '+(metric==='Sum'?scanLabel(weight.get(name)):fmt(weight.get(name))+' requests');
        return entry;
      }));
      if(others) legend.append(el('span','row',glyph(5),'Other processes'));
      if(redacted) bounds.replaceChildren(el('span','','+'+duration(first)),el('span','','+'+duration(last)));
      else bounds.replaceChildren(el('span','',stamp(first).slice(0,23).replace('T',' ')),
        el('span','',stamp(last).slice(first+86400000<=last?0:11,23).replace('T',' ')+' UTC'));
      const bars=bins.map((b,i)=>{
        const column=button('',()=>{
          selected=selected===b?null:b;
          groupName=null;
          paint(); show();
        });
        column.title=interval(b)+' · '+note(b);
        column.setAttribute('aria-label',column.title);
        column.disabled=!b.items.length;
        const segments=Array(6).fill(0);
        for(const row of b.items) {
          const slot=leading.indexOf(row.Process);
          segments[slot<0?5:slot]+=score(row);
        }
        let base=0;
        segments.forEach((v,k)=>{
          if(!v||!peak) return;
          const fill=el('span','');
          const value=metric==='Sum'?scanLabel(v):fmt(v)+' requests';
          fill.title=column.title+' · '+(k===5?'Other processes':leading[k]||'(unknown)')+' · '+value;
          Object.assign(fill.style,{height:(v*100/peak)+'%',bottom:(base*100/peak)+'%',backgroundColor:tint(k)});
          column.append(fill);
          base+=v;
        });
        if(haveCpu&&b.cpu!=null) {
          const point=el('i','');
          point.style.bottom=Math.min(100,Math.max(0,b.cpu))+'%';
          column.append(point);
        }
        column.onmouseenter=column.onfocus=()=>preview(b);
        column.onkeydown=e=>{
          if(!['ArrowLeft','ArrowRight','Home','End'].includes(e.key)) return;
          e.preventDefault();
          const dir=e.key==='ArrowRight'||e.key==='Home'?1:-1;
          let p=e.key==='Home'?0:e.key==='End'?n-1:i+dir;
          while(bars[p]?.disabled) p+=dir;
          bars[p]?.focus();
        };
        return column;
      });
      meter.replaceChildren(...bars);
      meter.onmouseleave=()=>preview(selected||bins.at(-1));
      paint();
    }
    function paint() {
      Array.from(meter.children).forEach((b,i)=>b.setAttribute('aria-pressed',selected===bins[i]));
      preview(selected||bins.at(-1));
    }
    const modes=segments('Timeline metric',['Sum','Requests'],metric,x=>{metric=x;draw();});
    main.append(panel(head('Request starts','Select a time interval or a process below. Colours show the five leading processes and the rest.',modes),
      body(meter,bounds,legend,readout,hint('Only the first total covers all pairs. Other metrics and tables cover retained requests.'+
        (haveCpu?' Green markers show peak sampled Defender CPU per bar on a 0–100% scale. Gaps have no reading.':'')+
        ' Request duration includes concurrent time and does not measure application slowdown or confirm a file scan.'))),
      strip,totals,requests);
    function category(x) {
      if(depth&&key==='Folder') {
        const parts=(x.Path||'(unknown)').split(/[\\/]+/);
        parts.pop();
        return parts.slice(0,depth+1).join('\\')||'Unresolved';
      }
      return streamCategory(x,key,redacted)||'(unknown)';
    }
    const label=name=>name||'(unknown)';
    const time=(title,key)=>col(title,key,scanLabel,true,'',title+' (ms)');
    function inspect(x) {
      if(redacted) return detail('Stream request',descriptions([
        ['File',x.Path],['Process',x.Process],['Folder',x.Folder],['Extension',x.Extension],
        ['Relative start','+'+duration(x.AtMs)],['Duration',scanLabel(x.DurationMs)],['100 ns ticks',fmt(x.DurationTicks)]
      ]));
      detail('Stream request '+fmt(x.RequestId),descriptions([
        ['Path',x.Path],['Process',x.Process],['Process ID',fmt(x.Pid)],['Started',x.StartUtc],['Completed',x.EndUtc],
        ['Duration',scanLabel(x.DurationMs)],['100 ns ticks',fmt(x.DurationTicks)],['Activity ID',x.Activity]
      ]));
    }
    function show() {
      const current=selected?selected.items:rows;
      const groups=new Map();
      for(const row of current) {
        const name=category(row);
        if(!groups.has(name)) groups.set(name,{name,ticks:0,values:[]});
        const g=groups.get(name);
        g.values.push(row.DurationTicks);
        g.ticks+=row.DurationTicks;
      }
      const grouped=Array.from(groups.values(),g=>{
        const values=g.values.sort((a,b)=>a-b),count=values.length;
        return {Name:g.name,Count:count,Sum:scanMs(g.ticks),Mean:scanMs(g.ticks/count),
          P95:scanMs(values[Math.ceil(count*.95)-1]),Slowest:scanMs(values.at(-1))};
      });
      const choose=select('Group requests by',['Process','Folder','File','Extension'].map(x=>[x,x]),key,x=>{
        key=x;depth=null;groupName=null;show();
        totals.querySelector('select')?.focus({preventScroll:true});
      });
      groupsGrid?.dispose?.();
      groupsGrid=grid('Request totals',grouped,[
        openCol(key,x=>label(x.Name),x=>{groupName=x.Name;showPairs(current);requests.scrollIntoView({block:'nearest'});}),
        numCol('Requests','Count'),time('Sum','Sum'),time('Mean','Mean'),time('P95','P95'),time('Max','Slowest')
      ],{size:5,sort:2,action:choose,sub:'Select a group to filter completed requests.'+(depth?' Folders grouped to depth '+depth+'.':'')});
      totals.replaceChildren(groupsGrid);
      showPairs(current);
    }
    function showPairs(current) {
      const matches=groupName===null?current:current.filter(x=>category(x)===groupName);
      strip.replaceChildren();
      strip.hidden=!selected&&groupName===null;
      if(!strip.hidden) strip.append(
        el('div','run-times',tag(fmt(matches.length)+' selected'),selected?interval(selected):null,
          groupName===null?null:label(groupName)),
        button('Clear selection',()=>{groupName=null;depth=null;selected=null;paint();show();},'','close'));
      rowsGrid?.dispose?.();
      rowsGrid=grid('Completed requests',matches,redacted?[
        time('Offset','AtMs'),openCol('File','Path',inspect),col('Process','Process'),time('Duration','DurationMs'),numCol('Ticks','DurationTicks')
      ]:[
        col('Start UTC','StartUtc',v=>text(v).slice(11,23)),openCol('File','Path',inspect),
        col('Process','Process'),numCol('PID','Pid'),time('Duration','DurationMs'),numCol('Request','RequestId'),
        col('End UTC','EndUtc',v=>text(v).slice(11,23)),numCol('Ticks','DurationTicks'),col('Activity ID','Activity')
      ],{size:12,sort:0,sub:redacted?'Relative starts use the first retained timestamp across requests and resource samples.':'Select a file for exact times and IDs. CSV exports all filtered rows with full timestamps.'});
      requests.replaceChildren(rowsGrid);
    }
    draw();
    show();
  }
