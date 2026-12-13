  // Inlined into dashboard.js at export. Only the watch command can set the
  // refresh interval outside the individual reports, never a dropped JSON file.
  function startPage(r) {
    if(r.FleetErrors) return 'fleet';
    if(r.SupportBundle) return 'support';
    if(r.Exposure) return 'exposure';
    if(!r.ReportMetadata.Redacted && !impacts(r).length && r.ScanProfile?.Rows?.length) return 'timing';
    if(!impacts(r).length && (r.ResourceSamples?.length || r.WorkloadMeasurement)) return 'resources';
    if(r.Endpoint && r.ReportMetadata.Kind==='Diagnostics') return 'endpoint';
    return 'overview';
  }
  function visible(key,r) {
    const m=r.ReportMetadata;
    if(key==='support') return !!r.SupportBundle&&!m.Redacted;
    if(key==='diagnostics' && r.SupportBundle) return !m.Redacted&&m.BundleType!=='EVTX';
    if(key==='compare' && r.SupportBundle) return reports.length>1;
    if(key==='compare') return !m.Redacted || reports.length>1;
    if(key==='fleet') return reports.length>1 || !!reports[0].FleetErrors;
    if(key==='resources') return !!(r.ResourceSamples?.length || r.WorkloadMeasurement);
    if(key==='timing') return !m.Redacted && !!r.ScanProfile?.Rows?.length;
    if(m.Kind==='Replay' && ['exclusions','diagnostics'].includes(key)) return false;
    if(key==='map') return impacts(r).some(x=>['File','Process','Extension','Path'].includes(x.Category));
    if(key==='endpoint') return !!r.Endpoint && !m.Redacted;
    if(key==='events') return !!eventSelection(r) && !m.Redacted;
    if(key==='exposure') return !!r.Exposure && !m.Redacted;
    if(m.Redacted && ['exclusions','activity','diagnostics'].includes(key)) return false;
    if(!impacts(r).length && startPage(r)!=='overview' && !r.FleetErrors) return key==='exclusions' && !!r.ExclusionDiscovery;
    return true;
  }
  let refreshTimer;
  function stopRefresh(){clearTimeout(refreshTimer);refreshTimer=null;}
  const metrics=[
    ['DefenderCpu','Defender CPU','%'],['EngineCpu','AV engine CPU','%'],['HostCpu','Host CPU','%'],
    ['DefenderMiB','Defender working set','MiB'],['HostRam','Host RAM used','%'],['DefenderIoMiBs','Defender I/O','MiB/s']
  ];
  const unit=(x,u)=>number(x)==null?'—':fmt(x,2)+(u==='%'?'%':' '+u);
  const pctCol=(title,key)=>col(title,key,percent,true,'',title+' (%)');
  const median=values=>{
    const v=values.filter(x=>number(x)!=null).sort((a,b)=>a-b),i=Math.floor(v.length/2);
    return !v.length?null:v.length%2?v[i]:(v[i-1]+v[i])/2;
  };

  function verification(a,b) {
    const x=a.ReportMetadata,y=b.ReportMetadata,issues=[];
    for(const k of ['ComputerName','WorkloadId','WorkloadHash'])
      if(!x[k]||!y[k]||lower(x[k])!==lower(y[k])) issues.push('Missing or different '+k+'.');
    for(const k of ['SyntheticWorkload','SyntheticWorkloadMode','TopN','MinDurationMs','Demo','Platform','LogicalProcessors'])
      if(lower(x[k])!==lower(y[k])) issues.push('Different '+k+'.');
    if([x,y].some(m=>!/^[a-f0-9]{64}$/i.test(m.WorkloadHash)||!m.Platform||!m.LogicalProcessors||typeof m.SyntheticWorkload!=='boolean')) issues.push('Incomplete workload identity or environment.');
    if(x.SyntheticWorkload||y.SyntheticWorkload) issues.push('Synthetic workload.');
    if(x.Redacted||y.Redacted) issues.push('Redacted report.');
    if(x.RealTimeProtection!==true||y.RealTimeProtection!==true) issues.push('Protection state unknown or disabled.');
    const [left,right]=[a,b].map(r=>{
      const w=r.WorkloadMeasurement, times=arr(w?.ElapsedMs);
      if(w?.Succeeded!==true||w.Warmup==null||times.length<3||times.length!==w?.ElapsedMs?.length||!times.every(v=>number(v)>0))
        issues.push('Need at least three successful timed repetitions per run.');
      return times;
    });
    if(left.length!==right.length||a.WorkloadMeasurement?.Warmup!==b.WorkloadMeasurement?.Warmup)
      issues.push('Different repetition or warm-up counts.');
    const before=median(left),after=median(right);
    let status='Inconclusive',gain=null;
    if(left.length>100||right.length>100) issues.push('Maximum of 100 timed repetitions exceeded.');
    if(!issues.length) {
      gain=100*(before-after)/before;
      if(gain>=5 && Math.max(...right)<Math.min(...left)) status='Faster';
      else if(gain<=-5 && Math.min(...right)>Math.max(...left)) status='Slower';
      else issues.push('Overlapping observations or median shift below 5%.');
    }
    return {status,before,after,gain,issues:[...new Set(issues)]};
  }
  function verifyRuns(a,b) {
    if(a.WorkloadMeasurement||b.WorkloadMeasurement) {
      const v=verification(a,b);
      main.append(panel(head('Workload verification · '+v.status,
        'Baseline median '+duration(v.before)+'  →  current '+duration(v.after),tag('Time saved '+percent(v.gain),v.status==='Faster'?'ok':v.status==='Slower'?'bad':'warn')),
        body(hint(v.issues.join(' ') || 'At least 5% median shift with no overlap in observed times.'),
          hint('This compares elapsed time. It cannot establish that Defender caused the difference.'))));
    }
    if(!a.ResourceSummary&&!b.ResourceSummary) return;
    main.append(grid('Resource changes',metrics.map(([key,label,u])=>{
      const before=number(a.ResourceSummary?.[key+'Mean']),after=number(b.ResourceSummary?.[key+'Mean']);
      return {label,u,before,after,delta:before!=null&&after!=null?after-before:null};
    }),[col('Mean','label'),col('Unit','u'),numCol('Baseline','before'),numCol('Current','after'),numCol('Difference','delta')],
    {sub:'Differences in CPU and RAM are percentage points. Gaps mean no reading was available.'}));
  }

  function treemap(report) {
    const input=impacts(report);
    const categories=['Process','Extension','File','Path'].filter(c=>input.some(x=>x.Category===c));
    if(categories.includes('File')&&!report.ReportMetadata.Redacted) categories.push('Folder');
    let category=categories[0],measure='Time',depth=3;
    const plot=el('div','mosaic'),info=hint(''),list=el('div');
    const depthControl=select('Folder depth',[2,3,4,5,6].map(k=>[k,'Depth '+k]),depth,x=>{depth=+x;draw();});
    const search=el('input'); search.type='search';search.placeholder='Filter names or paths…';
    search.setAttribute('aria-label','Filter treemap');search.oninput=draw;
    main.append(panel(head('Where scan time goes','Tile area shows the share of the displayed items. Choose a tile to see the underlying records.',
      segments('Size by',['Time','Scans'],measure,x=>{measure=x;draw();})),
      el('div','filters',select('Group by',categories.map(x=>[x,x]),category,v=>{category=v;draw();}),depthControl,search),
      body(plot,info)),list);
    // Binary partitions keep exact area ratios and avoid a fixed tile count.
    function partition(items,x,y,w,h) {
      if(items.length===1) {
        const r=items[0],tile=button(el('strong','',file(r.name)),()=>show(r),'tile');
        tile.append(el('span','',percent(r.share)+' · '+(measure==='Time'?duration(r.value):fmt(r.value)+' scans')));
        tile.title=text(r.name)+' · '+percent(r.share);tile.setAttribute('aria-label',tile.title);
        Object.assign(tile.style,{left:x+'%',top:y+'%',width:w+'%',height:h+'%',background:palette[r.rank%palette.length]});
        plot.append(tile); return;
      }
      const total=sum(items,'value');
      let i=1,n=items[0].value;
      while(i<items.length-1 && n+items[i].value/2<total/2) n+=items[i++].value;
      const ratio=n/total;
      if(w*2>=h) {
        partition(items.slice(0,i),x,y,w*ratio,h);partition(items.slice(i),x+w*ratio,y,w*(1-ratio),h);
      } else {
        partition(items.slice(0,i),x,y,w,h*ratio);partition(items.slice(i),x,y+h*ratio,w,h*(1-ratio));
      }
    }
    const palette=['#2057bb','#087a78','#6446ba','#984871','#316881','#96601e','#3b588b','#266c49'];
    function show(row) {
      detail(text(row.name),descriptions([['Share of selection',percent(row.share)],['Scan time',duration(row.ms)],['Scans',fmt(row.count)],['Policy evidence',row.policy]]),
        group('Underlying records',...row.source.slice(0,100).map(x=>el('p','',text(x.Item)+' · '+duration(x.DurationMs)))),
        button('View in impact explorer',()=>go('impact',{category:row.source[0].Category,query:row.name}),'link','next'));
    }
    function policy(name) {
      const d=report.ExclusionDiscovery;
      if(!d?.Source || d.Source==='none'||d.Source==='CAB-MPLog') return 'Unknown';
      const k=category==='Process'?'Processes':category==='Extension'?'Extensions':'Paths';
      const norm=x=>k==='Extensions'?lower(x).replace(/^\./,''):lower(x).replace(/[\\/]$/,'');
      return arr(d[k]).some(x=>norm(x)===norm(name))?'Exact entry':'No exact entry';
    }
    function draw() {
      depthControl.hidden=category!=='Folder';
      const groups=new Map();
      for(const row of input) {
        if(row.Category!==(category==='Folder'?'File':category) || !lower(row.Item).includes(search.value.toLowerCase().trim())) continue;
        let name=text(row.Item);
        if(category==='Folder') {
          const parts=name.split(/[\\/]+/);parts.pop();
          name=parts.slice(0,depth+1).join('\\')||'Unresolved';
        }
        const key=lower(name);
        if(!groups.has(key)) groups.set(key,{name,source:[],policy:policy(name)});
        groups.get(key).source.push(row);
      }
      const rows=[...groups.values()].map(r=>({...r,ms:sum(r.source,'DurationMs'),count:sum(r.source,'Count'),value:sum(r.source,measure==='Time'?'DurationMs':'Count')}));
      const items=rows.filter(r=>r.value>0).sort((a,b)=>b.value-a.value).slice(0,100);
      const total=sum(items,'value');
      items.forEach((r,i)=>{r.rank=i;r.share=100*r.value/total;});
      plot.replaceChildren();plot.hidden=!items.length;
      if(items.length) partition(items,0,0,100,100);
      info.textContent=fmt(items.length)+' of '+fmt(rows.length)+' groups shown · up to 100 positive measurements. Policy badges check exact visible entries only. Inherited and wildcard coverage remain unknown.';
      list.firstChild?.dispose?.();
      list.replaceChildren(grid('Ranked groups',rows,[openCol(category,'name',show,'path'),timeCol('Scan time','ms'),numCol('Scans','count'),pctCol('Tile share','share'),col('Policy evidence','policy')],{sort:measure==='Time'?1:2}));
    }
    draw();
  }

  function resources(r) {
    const m=r.ReportMetadata,s=r.ResourceSummary||{},pressure=r.ResourcePressure;
    const all=arr(r.ResourceSamples).filter(p=>number(p.AtMs)!=null && Math.abs(p.AtMs)<=8640000000000000).sort((a,b)=>a.AtMs-b.AtMs);
    const stamp=t=>m.Redacted?'+'+duration(t):new Date(t).toISOString().replace('T',' ').slice(0,19)+' UTC';
    if(payload.LiveRefreshSeconds && all.length) {
      const rate=payload.LiveRefreshSeconds;
      const toggle=button('Pause live updates',()=>{
        if(refreshTimer){stopRefresh();toggle.textContent='Resume live updates';} else location.reload();
      });
      const fresh=Math.abs(Date.now()-all.at(-1).AtMs)<Math.max(30000,rate*3000);
      if(fresh) refreshTimer=setTimeout(()=>location.reload(),rate*1000);
      else toggle.textContent='Reload';
      main.append(panel(head(fresh?'Live · updating every '+rate+' s':'Updates stopped','Last reading · '+stamp(all.at(-1).AtMs),toggle)));
    }
    const work=r.WorkloadMeasurement;
    if(work) main.append(panel(head(text(m.WorkloadId)+' · '+duration(median(arr(work.ElapsedMs)))+' median',
      fmt(work.Warmup)+' warm-up runs excluded. Open a baseline in Compare runs for verification.'),
      body(el('div','run-times',...arr(work.ElapsedMs).slice(0,100).map((v,i)=>tag((i+1)+' · '+duration(v)))))));
    if(!all.length){main.append(empty('No readings fell inside this recording. Short workloads can finish between samples.'));return;}
    const peak=all.reduce((a,p)=>Math.max(a,number(p.DefenderCpuPeak)??number(p.DefenderCpu)??-1),-1);
    main.append(el('div','metrics',
      kpi('Defender CPU',percent(s.DefenderCpuMean),fmt(s.DefenderCpuSamples)+' usable points','resources'),
      kpi('Peak CPU',peak<0?'—':percent(peak),'Defender · host capacity','activity','purple'),
      kpi('Working set',unit(s.DefenderMiBMean,'MiB'),'Defender · mean','device'),
      kpi('I/O throughput',unit(s.DefenderIoMiBsMean,'MiB/s'),'Defender · mean reads + writes','impact','ok')));
    if(pressure) main.append(notice('CPU evidence · '+text(pressure.Status)+' · '+percent(pressure.CoveragePct)+' sample coverage. Review requires 3 readings, 70% coverage and mean ≥15% or peak ≥30%.','info'));
    const scans=arr(r.TopScanContexts).filter(p=>number(p.StartUnixMs)!=null&&number(p.DurationMs)!=null);
    const holder=el('div','chart-zone'),legend=el('div','run-times'),cursor=el('input','scrub'),value=el('div','readings');
    cursor.type='range';cursor.min=0;cursor.setAttribute('aria-label','Inspect sample');
    const captured=el('div','comparison'),table=el('div','comparison');
    let minutes=0,mode='CPU',points=[],index=0;
    const options=[[0,'Full window'],[15,'15 minutes'],[60,'1 hour'],[360,'6 hours'],[1440,'24 hours'],[10080,'7 days']];
    main.append(panel(head('Resource timeline','Select a point or use the slider. Gaps indicate missing readings.',
      select('Time window',options,0,v=>{minutes=+v;draw();})),body(
      el('div','plot-tools',segments('Metric',['CPU','RAM','I/O'],mode,v=>{mode=v;draw();}),legend),holder,cursor,value,
      hint(scans.length?'Amber ticks mark ranked scan starts on the same clock. Coincidence alone cannot establish cause.':'No timed scan contexts available for this window.'),
      all[0].Readings?hint('Points are time-bucket averages. The peak card uses individual readings. The plotted means weight each populated bucket equally.'):null)),captured,table);
    function draw() {
      const end=all.at(-1).AtMs,start=end-minutes*60000;
      points=all.filter(p=>!minutes||p.AtMs>=start);
      const lo=points[0].AtMs,span=Math.max(1,end-lo),x=t=>10+980*(t-lo)/span;
      const keys=mode==='CPU'?[2,0,1]:mode==='RAM'?[3]:[5];
      const colours=mode==='CPU'?['var(--c6)','var(--c1)','var(--c2)']:['var(--c1)'];
      const high=mode==='CPU'?100:points.reduce((high,p)=>Math.max(high,number(p[metrics[keys[0]][0]])||0),1);
      const y=v=>199-180*Math.max(0,Math.min(1,v/high));
      const plot=svg('svg',{viewBox:'0 0 1000 220',preserveAspectRatio:'none',role:'img','aria-label':mode+' measurements by time'});
      const scale=el('div','chart-scale',...([1,.75,.5,.25,0].map(v=>el('span','',fmt(high*v,1)))));
      for(let i=0;i<5;i++) plot.append(svg('path',{d:'M10 '+y(high*i/4)+'h980',stroke:'var(--border)'}));
      legend.replaceChildren();
      const cadence=(number(m.SampleIntervalSeconds)||1)*1000;
      keys.forEach((j,i)=>{
        const [key,name,u]=metrics[j],dot=el('i','swatch');
        dot.style.background=colours[i];legend.append(el('span','label',dot,name+' ('+u+')'));
        let d='',prev=null;
        for(const p of points) {
          const v=number(p[key]);
          if(v==null) {prev=null; continue;}
          const a=x(p.AtMs),b=y(v);
          const gap=prev==null||p.AtMs-prev>cadence*2.5;
          d+=(gap?'M':'L')+a.toFixed(2)+' '+b.toFixed(2)+' ';
          if(gap||points.length<40) plot.append(svg('circle',{cx:a,cy:b,r:3,fill:colours[i]}));
          prev=p.AtMs;
        }
        if(d) plot.append(svg('path',{d,fill:'none',stroke:colours[i],'stroke-width':i===1?3:2,'vector-effect':'non-scaling-stroke'}));
      });
      const active=scans.filter(p=>p.StartUnixMs>=lo&&p.StartUnixMs<=end);
      for(const row of active) plot.append(svg('path',{d:'M'+x(row.StartUnixMs)+' 207v10',stroke:'var(--c4)','stroke-width':4}));
      const marker=svg('path',{stroke:'var(--accent)','stroke-dasharray':'4 3','stroke-width':1.4});
      plot.append(marker);
      const limits=el('div','limits',el('span','',stamp(lo)),el('span','',stamp(end)));
      holder.replaceChildren(scale,plot,limits);
      cursor.max=points.length-1;cursor.disabled=points.length===1;
      function inspect(i) {
        index=i;
        const p=points[i],a=x(p.AtMs);
        marker.setAttribute('d','M'+a+' 8V205');
        cursor.value=i;cursor.setAttribute('aria-valuetext',stamp(p.AtMs));
        value.replaceChildren(el('strong','',stamp(p.AtMs)),...metrics.map(([k,label,u])=>el('span','',label+' ',el('b','',unit(p[k],u)))));
        const near=active.filter(s=>Math.abs(s.StartUnixMs-p.AtMs)<=cadence/2);
        if(near.length) value.append(button(fmt(near.length)+' nearby scans',()=>detail('Nearby scan starts',...near.map(row=>button(file(row.TargetPath)+' · '+duration(row.DurationMs),()=>showScan(row),'link'))),'link'));
        captured.replaceChildren();
        const processCols=[pctCol('CPU','Cpu'),numCol('Working set MiB','MiB'),numCol('I/O MiB/s','IoMiBs')];
        if(arr(p.Groups).length) captured.append(grid('Workload groups at selected time',p.Groups,[col('Group','Group'),numCol('Processes','Count'),...processCols],{compact:true,sort:2}));
        if(arr(p.Top).length) captured.append(grid('Top active processes',p.Top,[col('Name','Name'),col('Group','Group'),...processCols],{compact:true,sort:2}));
      }
      cursor.oninput=()=>inspect(+cursor.value);
      function pointer(e){
        const rect=plot.getBoundingClientRect();
        const at=lo+((e.clientX-rect.left)*1000/rect.width-10)*span/980;
        let l=0,h=points.length-1;
        while(l<h){const mid=(l+h)>>1;if(points[mid].AtMs<at)l=mid+1;else h=mid;}
        if(l && at-points[l-1].AtMs<points[l].AtMs-at) l--;
        if(l!==index) inspect(l);
      }
      plot.onpointermove=pointer;plot.onclick=pointer;
      inspect(points.length-1);
      for(const gridNode of table.children) gridNode.dispose?.();
      table.replaceChildren(grid('Resource samples',points,[col('Time',p=>stamp(p.AtMs)),...metrics.map(([key,label,u])=>numCol(label+' '+u,key)),numCol('Peak CPU %','DefenderCpuPeak'),numCol('Readings','Readings')],{sub:'The CSV includes every filtered point in this time window.'}));
      if(active.length) table.append(grid('Timed scans',active,[col('Start',s=>stamp(s.StartUnixMs)),openCol('File','TargetPath',showScan,'path'),col('Process','ProcessPath'),timeCol('Time','DurationMs')],{sort:3}));
    }
    draw();
  }

  function settings(r) {
    const ep=r.Endpoint||{};
    const map=new Map(flatten({Status:ep.Status,Preferences:ep.Preferences,Management:ep.Management,Policy:r.CABIntelligence?.EffectiveConfig}).map(x=>[x.field,x.value]));
    for(const entry of arr(ep.ASR)) map.set('ASR.'+text(entry.RuleId),entry.Action);
    for(const key of ['DefenderEngine','SignatureVersion','RealTimeProtection','OSVersion'])
      if(r.ReportMetadata[key]!=null) map.set(key,r.ReportMetadata[key]);
    return map;
  }
  function fleet() {
    const machines=new Map(),errors=reports.flatMap(r=>arr(r.FleetErrors));
    reports.forEach((r,i)=>{
      const m=r.ReportMetadata,key=m.ComputerName?lower(m.ComputerName):'#'+i;
      const leader=impacts(r).filter(x=>x.Category==='Process').sort((a,b)=>b.DurationMs-a.DurationMs)[0];
      const prev=machines.get(key);
      machines.set(key,{i,name:m.ComputerName||'Unassigned '+(i+1),count:(prev?.count||0)+1,
        start:m.GeneratedAt,mean:number(r.ResourceSummary?.DefenderCpuMean),peak:number(r.ResourceSummary?.DefenderCpuPeak),
        ram:r.ResourceSummary?.DefenderMiBMean,io:r.ResourceSummary?.DefenderIoMiBsMean,
        top:leader?.Item,rate:rate(leader?.DurationMs,m.RecordDuration),mode:r.Endpoint?.Status?.AMRunningMode,
        protection:m.RealTimeProtection==null?'Unknown':m.RealTimeProtection?'On':'Off',settings:settings(r)});
    });
    const hosts=[...machines.values()],mid=median(hosts.map(x=>x.mean)),reference=hosts.find(x=>x.i===current)||hosts.at(-1);
    const drift=[];
    for(const row of hosts) {
      row.delta=row.mean!=null&&mid!=null?row.mean-mid:null;
      row.flag=hosts.filter(x=>x.mean!=null).length<3||row.delta==null?'Insufficient data':row.delta>=10?'Investigate':'Within 10 pp or below';
      if(row===reference) continue;
      for(const field of new Set([...row.settings.keys(),...reference.settings.keys()])) {
        const a=reference.settings.get(field),b=row.settings.get(field);
        if(text(a)!==text(b)) drift.push({name:row.name,field,a,b,state:a==null||b==null?'Missing evidence':'Different'});
      }
    }
    function open(row) {
      if(row.i!==current) {baseline=current;current=row.i;}
      const page=startPage(reports[current]);
      go(page==='fleet'?'overview':page);
    }
    main.append(el('div','metrics',
      kpi('Hosts',fmt(hosts.length),fmt(reports.length)+' reports loaded','fleet'),
      kpi('Fleet median',percent(mid),'Mean Defender CPU by host','resources'),
      kpi('Investigate',fmt(hosts.filter(x=>x.flag==='Investigate').length),'≥10 points above median','alert','warn'),
      kpi('Failed inputs',fmt(errors.length),'Excluded from totals','diagnostics',errors.length?'bad':'ok')));
    if(errors.length) main.append(grid('Collection failures',errors,[col('Input','Server'),col('Stage','Stage')]));
    main.append(grid('Host comparison',hosts,[
      openCol('Host','name',open),numCol('Runs','count'),col('Last loaded','start'),pctCol('Mean CPU','mean'),pctCol('Peak CPU','peak'),
      numCol('Δ pp','delta'),col('Outlier','flag'),numCol('MiB','ram'),numCol('I/O MiB/s','io'),col('Leading process','top'),timeCol('Per minute','rate'),
      col('Protection','protection'),col('Mode','mode')
    ],{sort:3,filters:[['Protection states',r=>r.protection],['Outlier flags',r=>r.flag]],
      sub:'Last loaded report per host. Outliers require three measured hosts. Workloads, roles and collection periods can differ.'}));
    if(!reports[current].ReportMetadata.Redacted) main.append(grid('Configuration differences',drift,[
      col('Host','name'),col('Field','field'),col('Reference','a'),col('Observed','b'),col('State','state')
    ],{filters:[['Hosts',r=>r.name],['States',r=>r.state]],sub:'Reference · '+text(reference.name)+'. Select a different active host to change the reference. Missing evidence is reported separately.',
      blank:'No reported differences. Uncollected settings cannot be compared.'}));
  }
  function showDetectionEvents(rows) {
    if(!arr(rows).length) return;
    main.append(grid('Defender detections and responses',rows,[
      col('Time (UTC)','Timestamp'),col('Event','Id'),col('Threat','Threat'),col('Outcome','Outcome',v=>
        tag(text(v),v==='Protective action recorded'?'ok':v==='Action error'?'bad':'warn')),
      col('Reported action','Action'),col('Code','ErrorCode'),col('Detection ID','DetectionId'),col('Record','Record'),col('Log','Log')
    ],{filters:[['Outcomes',r=>r.Outcome],['Detection IDs',r=>r.DetectionId]],
      sub:'Filter by detection ID to follow a response. Event 1116 records detection. Event 1117 can include an Allow action. Missing or truncated data cannot prove remediation.'}));
  }
  function showGenerator(r) {
    const p=r.LoadEvidence;
    if(!p||r.ReportMetadata.Redacted||!r.ReportMetadata.SyntheticWorkload) return;
    const matched=arr(p.Matches),why=p.Rejected;
    const rejected=why?' Other targets '+fmt(why.OtherTarget)+' · untimed '+fmt(why.MissingTime)+' · outside window '+fmt(why.OutsideWindow)+' · skipped '+fmt(why.Skipped)+'.':'';
    main.append(grid('Generated workload',matched,[
      numCol('Rank','Rank'),numCol('Start (ms)','OffsetMs'),col('Generated file','File'),col('Process','Process'),numCol('Scan (ms)','DurationMs')
    ],{sub:[text(p.Mode),p.CustomScan?'Custom scan requested':'Background scanning',fmt(p.Files)+' files',fmt(p.Children)+' child processes',fmt(p.OverlapMs)+' ms overlap',
      fmt(matched.length)+' of '+fmt(p.Examined)+' ranked scans matched',p.CleanupVerified===true?'Cleanup verified':'Cleanup unverified'].join(' · '),
      blank:'Inconclusive. No ranked scan matched a generated data file inside both the recording and workload windows.'+rejected}));
  }
  function endpoint(r) {
    const e=r.Endpoint,st=e.Status||{};
    main.append(el('div','metrics',kpi('Operating mode',text(st.AMRunningMode),'Defender Antivirus','shield'),
      kpi('Signatures',number(st.AntivirusSignatureAge)!=null?fmt(st.AntivirusSignatureAge)+' d':'—',text(st.AntivirusSignatureVersion),'calendar'),
      kpi('ASR rules',fmt(arr(e.ASR).length),'Visible in preferences','lock'),
      kpi('Events',Array.isArray(e.Events)?fmt(e.Events.length):'—','Collected across channels','diagnostics')));
    if(arr(e.UnavailableOrEmpty).length) main.append(notice('Unavailable or empty · '+e.UnavailableOrEmpty.map(text).join(', ')));
    eventJump(e.Activity);
    showDetectionEvents(e.Detections);
    const facts=flatten({Status:st,Preferences:e.Preferences,Management:e.Management,Proxy:e.Proxy});
    main.append(grid('Endpoint settings',facts,[col('Section','section'),col('Field','field'),col('Value','value')],{filters:[['Sections',r=>r.section]]}));
    const add=(name,rows,keys,sub,filters=[])=>{
      if(!Array.isArray(rows)) return;
      main.append(grid(name,arr(rows),keys.map(k=>k==='Message'?openCol('Message',x=>text(x.Message).slice(0,100),row=>detail(text(row.Area),el('pre','',text(row.Message)))):col(k,k)),
        {sub,filters:filters.map(k=>[k,x=>x[k]])}));
    };
    add('Attack surface reduction',e.ASR,['RuleId','Action'],'Actions are matched by rule index.',['Action']);
    add('ASR exceptions',arr(e.ASRExceptions).map(Path=>({Path})),['Path']);
    if(!e.Detailed) main.append(notice('Use a detailed endpoint snapshot to include events, proxy, management and firewall evidence.','info'));
    add('Security events',e.Events,['When','Area','Id','Level','Source','Message'],'Select a message for full text.',['Area','Level','Source']);
    add('Firewall profiles',e.Firewall,['Name','Enabled','DefaultInboundAction','DefaultOutboundAction','LogAllowed','LogBlocked','LogFileName']);
    add('Firewall rules',e.FirewallRules,['Name','Direction','Action','Enabled','Profile','Protocol','LocalPort','RemotePort','Program'],e.FirewallRulesTruncated?'Sample limited by the collection cap.':'Active policy store.',['Direction','Action','Enabled']);
    add('Firewall log',e.FirewallLog,['Time','Action','Protocol','Source','Destination','SourcePort','DestinationPort'],'Recent rows of the local default log.',['Action','Protocol']);
    add('Purview policies',e.Purview?.Policies,['Name','Enabled','Mode','Workload','WhenChangedUTC']);
    add('Purview rules',e.Purview?.Rules,['Name','Policy','Disabled','Mode','Workload','BlockAccess','EndpointDlpRestriction']);
  }
  function exposure(r) {
    const rows=arr(r.Exposure.Records),distinct=(list,key)=>new Set(list.map(x=>lower(x[key]))).size;
    const critical=rows.filter(x=>lower(x.Severity)==='critical'),updates=new Map();
    for(const row of rows) {
      const k=lower(row.Update);
      if(!updates.has(k)) updates.set(k,[]);
      updates.get(k).push(row);
    }
    const remediations=[...updates.values()].map(list=>({name:list[0].Update||'No update supplied',assets:distinct(list,'DeviceId'),cves:distinct(list,'CVE'),critical:distinct(list.filter(x=>lower(x.Severity)==='critical'),'DeviceId')}));
    main.append(el('div','metrics',kpi('Devices',fmt(distinct(rows,'DeviceId')),'In supplied export','device'),
      kpi('Unique CVEs',fmt(distinct(rows,'CVE')),'Across software versions','exposure'),
      kpi('Critical',fmt(distinct(critical,'DeviceId')),'Affected devices','alert','bad'),
      kpi('Records',fmt(rows.length),fmt(r.Exposure.Duplicates)+' duplicates omitted','diagnostics')),
      grid('Remediation coverage',remediations,[col('Reported update','name'),numCol('Devices','assets'),numCol('Critical devices','critical'),numCol('CVEs','cves')],{sort:2,sub:'Separate update groups may overlap. Only supplied export data is used.'}),
      grid('Exposure records',rows,['Device','CVE','Severity','Vendor','Software','Version','Update','OS','FirstSeen','LastSeen','DeviceId'].map(k=>col(k,k)).concat(numCol('CVSS','Score')),
        {sort:11,filters:[['Severity',r=>r.Severity],['Operating systems',r=>r.OS],['Vendors',r=>r.Vendor]]}));
  }

  function showMember(row,cab) {
    const related=arr(cab.Findings).filter(x=>x.SourceFile===row.File);
    detail(text(row.File),
      descriptions([['Reader',row.Parser],['Result',row.Status??row.ParserStatus],['Bytes',row.Bytes],
        ['Member time (UTC)',row.ModifiedUtc],['SHA-256',row.Sha256??'No digest available'],['Observed',row.Signals]]),
      related.length&&group('Findings from this member',...related.map(x=>
        button(text(x.FindingId),()=>showFinding(x,cab),'link'))));
  }
  function showFinding(x,cab) {
    const source=arr(cab.Manifest?.Files).find(f=>f.File===x.SourceFile);
    detail(text(x.Summary),descriptions([['Priority',x.Severity],['Finding',x.FindingId],['Reader',x.Parser],
      ['Evidence',x.RawExcerpt],['Occurrences',x.Count],['Member',x.SourceFile],['Source line',x.Line],['SHA-256',x.SourceHash]]),
      x.NextStep&&group('Next check',el('p','',text(x.NextStep))),
      source&&button('Inspect source member',()=>showMember(source,cab),'link','open'));
  }
  function showSupportFindings(cab,includeInventory=false) {
    const rows=arr(cab.Findings),manifest=cab.Manifest||{},coverage=arr(manifest.ParserCoverage);
    if(rows.length) main.append(grid('Support findings',rows,[
      col('Priority','Severity',v=>tag(text(v),v==='High'?'bad':v==='Warning'?'warn':'info')),
      openCol('Observation','Summary',x=>showFinding(x,cab)),col('Area','Category'),
      numCol('Count','Count'),col('Source','SourceFile'),col('Evidence','RawExcerpt')],
      {size:6,sub:'Select an observation for its source, recorded evidence and next check. Historical signals may have changed.',
        filters:[['Finding priority',x=>x.Severity],['Finding area',x=>x.Category]]}));
    if(manifest.OmittedFindings||manifest.LineLimitedFiles) main.append(notice(
      fmt(manifest.OmittedFindings)+' findings omitted. '+fmt(manifest.LineLimitedFiles)+' logs reached the reading limit.'));
    if(coverage.length) main.append(grid('Reader coverage',coverage,[
      col('Reader','Parser'),numCol('Members','MatchedFileCount'),numCol('Parsed','ParsedFileCount'),
      numCol('Failed','FailedFileCount'),numCol('Hashed','HashedFileCount')],
      {size:6,sub:fmt(manifest.HashedFileCount)+' of '+fmt(manifest.FileCount)+' members have SHA-256 digests. A digest identifies file content. Partial reads and metadata have separate inventory results.'}));
    if(includeInventory&&arr(manifest.Files).length) main.append(grid('File inventory',arr(manifest.Files),[
      openCol('Member','File',x=>showMember(x,cab)),col('Reader','Parser'),col('Result','ParserStatus'),
      numCol('Bytes','Bytes'),col('SHA-256','Sha256',v=>v?text(v).slice(0,12)+'…':'—')],
      {filters:[['Inventory results',x=>x.ParserStatus]],sub:'Select a member to inspect its complete digest and linked observations.'}));
  }
  function support(r) {
    const s=r.SupportBundle||{},m=r.ReportMetadata,cab=r.CABIntelligence||{};
    const files=arr(s.Files),checks=arr(s.Findings);
    const errors=checks.filter(x=>lower(x.severity)==='error').length;
    const warnings=checks.filter(x=>lower(x.severity)==='warning').length;
    const limited=x=>!['Analysed','CAB parser','Expanded','Replayed'].includes(x.Status);
    const missing=files.filter(limited);
    const byScenario=new Map();
    for(const f of files){
      const name=text(f.Scenario||'Other');
      if(!byScenario.has(name)) byScenario.set(name,{Name:name,Files:0,Parsed:0,Limited:0,Bytes:0});
      const stats=byScenario.get(name);
      stats.Files++;stats.Bytes+=Number(f.Bytes)||0;
      if(limited(f)) stats.Limited++; else stats.Parsed++;
    }
    const cards=el('div','metrics',kpi(text(m.BundleType)+' files',fmt(files.length),fmt(missing.length)+' limited or inventory only','open'));
    if(checks.length) cards.append(
      kpi('Analyzer errors',fmt(errors),fmt(checks.length)+' reported findings','alert',errors?'bad':''),
      kpi('Warnings',fmt(warnings),'Client Analyzer','diagnostics',warnings?'warn':''),
      kpi('Onboarding IDs',s.OnboardingOrgMatches==null?'Unknown':s.OnboardingOrgMatches?'Match':'Mismatch','Current vs policy organisation','shield',s.OnboardingOrgMatches===false?'bad':''));
    else if(s.Activity) cards.append(
      kpi('Indexed events',fmt(arr(s.Events).length),'All recorded providers','diagnostics'),
      kpi('Detections',fmt(s.Activity.Detections),fmt(s.Activity.LinkedResponses)+' with linked responses','alert'),
      kpi('Completed scans',fmt(s.Activity.CompletedScans),'Linked start and finish','scan','ok'));
    else {
      const observed=arr(cab.Findings),high=observed.filter(x=>x.Severity==='High').length;
      cards.append(kpi('Observations',fmt(observed.length),fmt(high)+' high priority','alert',high?'bad':''),
        kpi('Member hashes',fmt(files.filter(x=>x.Sha256).length),'SHA-256 recorded','lock','ok'),
        kpi('Evidence areas',fmt(byScenario.size),'Grouped by purpose','map','purple'));
    }
    main.append(cards);
    if(m.SourceSha256) main.append(hint('Original archive SHA-256 · '+m.SourceSha256));
    if(s.ParseWarnings||missing.some(x=>x.Status!=='Inventory only')) main.append(notice('Some sources could not be fully analysed. Review the file inventory for limitations. CAB parser warnings · '+fmt(s.ParseWarnings)));
    eventJump(s.Activity);
    if(r.SourceInfo?.Member&&r.ScanProfile) {
      const p=r.ScanProfile;
      const action=p.Rows?.length?button('Open scan timing',()=>go('timing'),'primary','timing'):
        impacts(r).length?button('Open rankings',()=>go('impact'),'','impact'):null;
      main.append(panel(head('Performance recording',text(r.SourceInfo.Member)+' · '+fmt(p.SourceRows)+' scan records · '+text(p.Coverage),action),
        body(hint('Recording SHA-256 · '+text(r.SourceInfo.Sha256)),
          hint('This member was selected for replay. The collection time may differ from other evidence in the bundle.'))));
    }
    showSupportFindings(cab);
    if(checks.length) main.append(grid('Client Analyzer findings',checks,[
      col('Severity','severity',v=>tag(text(v),lower(v)==='error'?'bad':lower(v)==='warning'?'warn':'info')),
      col('Category','category'),col('ID','Id'),openCol('Check','check',x=>detail(text(x.check),group('Result',el('pre','',text(x.checkresult))),group('Guidance from archive',el('pre','',text(x.guidance))),
        group('Source',descriptions([['Member',x.SourceFile],['SHA-256',x.SourceHash]])))),
      col('Result','checkresult'),col('Guidance','guidance')],{filters:[['Severity',r=>r.severity],['Category',r=>r.category]],sub:'Text supplied by the imported file. Check its source before following guidance.'}));
    showDetectionEvents(s.Detections);
    if(cab.ExclusionEvidence) showOrigins(cab.ExclusionEvidence);
    function showOption(option) {
      const names=new Set(arr(option.Members));
      const list=files.filter(f=>names.has(f.File));
      detail(text(option.Option)+' · '+text(option.Scenario),
        descriptions([['Recorded in',option.SourceFile],['Coverage',option.Coverage],['Evidence',option.Evidence]]),
        group('Matching files',...list.map(row=>el('div','event-step',icon('open'),el('div','',
          button(text(row.File),()=>showMember(row,cab),'link'),hint(text(row.Parser)+' · '+text(row.Status))))),
          hint(list.length?'Showing '+fmt(list.length)+' of '+fmt(option.RelatedCount)+' matching names. Select a member for its digest and observations.':'No file links in this result.')),
        hint('Related files are matched by name. Their presence does not establish that the collection succeeded.'));
    }
    if(arr(s.Options).length) main.append(grid('Recorded Analyzer options',s.Options,[
      openCol('Option','Option',showOption),col('Purpose','Scenario'),
      col('Coverage','Coverage',v=>tag(text(v),v==='Processed'?'ok':v==='Context only'?'info':'warn')),col('Related files','Evidence')],
      {filters:[['Option coverage',r=>r.Coverage]],sub:'Select an option to inspect matching files. The command log records requested collection. Processed means a reader handled the evidence.'}));
    if(files.length) main.append(grid('Scenario coverage',[...byScenario.values()],[
      col('Evidence family','Name'),numCol('Files','Files'),numCol('Parsed or routed','Parsed'),numCol('Limited','Limited'),numCol('Bytes','Bytes')],
      {sub:'Grouped by file name and folder. Limited includes samples, metadata, empty files and unsupported or unreadable contents.'}));
    if(arr(s.PerformanceRows).length) main.append(grid('Recorded performance rows',s.PerformanceRows,[
      col('Group','Category'),numCol('Rank','Rank'),numCol('Count','Count'),col('Duration','DurationMs',scanLabel,true,'','Duration (ms)'),
      col('Scan type','ScanType'),timeCol('Min','MinimumMs'),timeCol('Mean','AverageMs'),timeCol('Max','MaximumMs'),
      timeCol('Median','MedianMs'),col('File','SourceFile')],
      {filters:[['Recorded group',r=>r.Category]],sub:'Top-level figures read from PerfReport.txt. Wrapped targets and nested rows are omitted. These figures are separate from ETL replay.'}));
    const signals=files.filter(x=>x.Signals);
    if(signals.length) main.append(grid('File signals',signals,[col('Scenario','Scenario'),col('Member','File'),
      col('Reader','Parser'),col('Result','Status'),col('Observations','Signals')],
      {filters:[['Signal family',r=>r.Scenario],['Readers',r=>r.Parser]],sub:'Text counts are indicators, not verified incidents. Packet and memory contents are omitted.'}));
    if(arr(s.Components).length) main.append(grid('Component health',s.Components,[col('Area','Section'),col('Setting','Setting'),col('Value','Value'),col('Alert','Alert'),col('Source','SourceFile')],{filters:[['Areas',r=>r.Section],['Alerts',r=>r.Alert]]}));
    if(arr(s.Diagnostics).length) main.append(grid('Diagnostic signals',s.Diagnostics,[col('File','File'),numCol('Error lines','ErrorLines'),numCol('Warning lines','WarningLines'),col('Codes','Codes')],{sub:'Keyword counts. Each line can contain more than one signal.'}));
    if(arr(s.Policies).length) main.append(grid('Policy reports',s.Policies,[col('Source','Source'),col('Reported fields','Fields')]));
    if(arr(s.Events).length) main.append(grid('Event log index',s.Events,[col('Log','Log'),col('Provider','Provider'),col('ID','Id'),col('UTC','Timestamp'),col('Level','Level'),col('Record','Record')],{filters:[['Providers',r=>r.Provider],['Event IDs',r=>r.Id]],sub:'Event metadata only. Up to 500 records per file and 3,000 across all channels.'}));
    if(arr(s.Software).length) main.append(grid('Installed software',s.Software,[col('Product','Product'),col('Version','Version'),col('Publisher','Publisher'),col('Installed','Installed'),col('Source','Source')],{filters:[['Sources',r=>r.Source]]}));
    if(arr(s.Packages).length) main.append(grid('App packages',s.Packages,[
      col('Name','Name'),col('Version','Version'),col('Architecture','Architecture'),col('Status','Status'),col('Signature','SignatureKind'),col('Source','SourceFile')],
      {filters:[['Package status',r=>r.Status],['Architecture',r=>r.Architecture]],sub:'Package status from the Appx inventory. Install locations and publisher identities are omitted.'}));
    if(arr(s.UpdateReferences).length) main.append(grid('Update references',s.UpdateReferences,[
      col('Update','KB'),numCol('Mentions','Mentions'),col('Source','SourceFile')],
      {sub:'Distinct references per file. A mention alone cannot confirm installation, applicability or patch status.'}));
    main.append(grid('File inventory',files,[openCol('Member','File',x=>showMember(x,cab)),col('Scenario','Scenario'),numCol('Bytes','Bytes'),col('Parser','Parser'),col('Result','Status'),
      col('SHA-256','Sha256',v=>v?text(v).slice(0,12)+'…':'—')],{filters:[['File family',r=>r.Scenario],['Results',r=>r.Status],['Parsers',r=>r.Parser]],sub:'Select a member for its full digest and findings. Inventory only means the contents were not analysed. CAB parser means the file was supplied to the shared parser.'}));
    if(m.BundleType!=='EVTX'&&Object.keys(cab).length) main.append(panel(head('Defender support data','Inspect settings, scan skips, drivers, updates and health information.',button('Open diagnostics',()=>go('diagnostics'),'link','next'))));
  }
  function showOrigins(rows) {
    if(!arr(rows).length) return;
    main.append(grid('Exclusion provenance',rows,[col('Type','Type'),openCol('Entry','Value',x=>detail(text(x.Value),descriptions(Object.entries(x))),'path'),
      col('Source evidence','Sources'),col('Effective list','Effective'),col('Evidence','Assessment'),col('Locations','Locations')],
      {sub:'A store identifies where an entry was seen. It cannot prove who set it or whether a particular scan was skipped. Select an entry to inspect the evidence.',
      filters:[['Types',r=>r.Type],['Evidence states',r=>r.Assessment],['Sources',r=>r.Sources]]}));
  }
