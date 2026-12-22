  // Inlined into dashboard.js at export. Only the watch command can set the
  // refresh interval outside the individual reports, never a dropped JSON file.
  function startPage(r) {
    if(r.Workstation) return 'workstation';
    if(r.BuildTimings) return 'steps';
    if(r.DeveloperBaseline) return 'developer';
    if(r.ScanBreakdown) return 'breakdown';
    if(r.ScanBatch) return 'recordings';
    if(r.ResponseHistory) return 'response';
    if(r.Remediation) return 'remediation';
    if(r.PreferenceHistory) return 'preferences';
    if(r.WatchHistory) return 'watch';
    if(r.IoTrace) return 'fileio';
    if(r.TraceStream) return 'stream';
    if(r.Mdatp) return 'mdatp';
    if(r.FirewallLog&&r.ReportMetadata.Kind==='Firewall') return 'firewall';
    if(r.FleetErrors) return 'fleet';
    if(!r.ReportMetadata.Redacted && r.ReportMetadata.BundleType==='Log' && r.CABIntelligence?.SignatureHistory) return 'updates';
    if(!r.ReportMetadata.Redacted && r.ReportMetadata.BundleType==='Log' && r.SupportBundle?.OperationalLog) return 'operational';
    if(!r.ReportMetadata.Redacted && r.ReportMetadata.BundleType==='Log' && r.SupportBundle?.Registry) return 'registry';
    if(!r.ReportMetadata.Redacted && r.ReportMetadata.BundleType==='Log' && r.SupportBundle?.ServiceLogs) return 'service';
    if(!r.ReportMetadata.Redacted && r.ReportMetadata.BundleType==='Log' && r.CABIntelligence?.CommandHistory) return 'commands';
    if(r.SupportBundle) return 'support';
    if(r.Exposure) return 'exposure';
    if(!r.ReportMetadata.Redacted && !impacts(r).length && hasScanTiming(r)) return 'timing';
    if(!impacts(r).length && (r.ResourceSamples?.length || r.WorkloadMeasurement)) return 'resources';
    if(r.Endpoint && r.ReportMetadata.Kind==='Diagnostics') return 'endpoint';
    return 'overview';
  }
  function visible(key,r) {
    const m=r.ReportMetadata;
    if(key==='workstation'||r.Workstation) return key==='workstation'&&!!r.Workstation&&!m.Redacted;
    if(key==='steps'||r.BuildTimings) return key==='steps'&&!!r.BuildTimings&&!m.Redacted;
    if(key==='developer'||r.DeveloperBaseline) return key==='developer'&&!!r.DeveloperBaseline&&!m.Redacted;
    if(key==='breakdown'||r.ScanBreakdown) return key==='breakdown'&&!!r.ScanBreakdown&&!m.Redacted;
    if(key==='recordings'||r.ScanBatch) return key==='recordings'&&!!r.ScanBatch&&!m.Redacted;
    if(key==='response'||r.ResponseHistory) return key==='response'&&!!r.ResponseHistory&&!m.Redacted;
    if(key==='remediation'||r.Remediation) return key==='remediation'&&!!r.Remediation&&!m.Redacted;
    if(key==='preferences'||r.PreferenceHistory) return key==='preferences'&&!!r.PreferenceHistory&&!m.Redacted;
    if(key==='watch'||r.WatchHistory) return key==='watch'&&!!r.WatchHistory;
    if(key==='fileio'||r.IoTrace) return key==='fileio'&&!!r.IoTrace;
    if(key==='stream') return !!r.TraceStream;
    if(r.TraceStream) return (key==='resources'&&!!r.ResourceSamples?.length)||(key==='map'&&!!r.TraceStream.Rows?.length);
    if(key==='firewall'||(r.FirewallLog&&m.Kind==='Firewall')) return key==='firewall'&&!!r.FirewallLog;
    if(key==='mdatp'||r.Mdatp) return key==='mdatp'&&!!r.Mdatp;
    if(key==='updates') return !!r.CABIntelligence?.SignatureHistory && !m.Redacted;
    if(key==='operational') return !!r.SupportBundle?.OperationalLog && !m.Redacted;
    if(key==='registry') return !!r.SupportBundle?.Registry && !m.Redacted;
    if(key==='origins') return !!r.CABIntelligence?.SettingOrigins && !m.Redacted;
    if(key==='service') return !!r.SupportBundle?.ServiceLogs && !m.Redacted;
    if(key==='commands') return !!r.CABIntelligence?.CommandHistory && !m.Redacted;
    if(key==='support') return !!r.SupportBundle&&!m.Redacted;
    if(key==='diagnostics' && r.SupportBundle) return !m.Redacted&&m.BundleType!=='EVTX';
    if(['fleet','compare'].includes(key) && r.Exposure) return false;
    if(key==='compare' && r.SupportBundle) return reports.length>1;
    if(key==='compare') return !m.Redacted || reports.length>1;
    if(key==='fleet') return reports.length>1 || !!reports[0].FleetErrors;
    if(key==='resources') return !!(r.ResourceSamples?.length || r.WorkloadMeasurement);
    if(key==='timing') return !m.Redacted && hasScanTiming(r);
    if(m.Kind==='Replay' && ['exclusions','diagnostics'].includes(key)) return false;
    if(key==='build') return !m.Redacted&&arr(r.PerformanceImpactTable).some(x=>x?.Category==='File'||x?.Category==='Process');
    if(key==='map') return impacts(r).some(x=>['File','Process','Extension','Path'].includes(x.Category));
    if(key==='firewallrules') return !!r.FirewallPolicy && !m.Redacted;
    if(key==='endpoint') return !!r.Endpoint && !m.Redacted;
    if(key==='events') return !!(eventSelection(r)||mitigationSelection(r)||r.CABIntelligence?.OperationalHistory||r.CABIntelligence?.DetectionLogs) && !m.Redacted;
    if(key==='exposure') return !!r.Exposure && !m.Redacted;
    if(m.Redacted && ['exclusions','activity','diagnostics'].includes(key)) return false;
    if(!impacts(r).length && startPage(r)!=='overview' && !r.FleetErrors) return key==='exclusions' && !!r.ExclusionDiscovery;
    return true;
  }
  // The folder of a file, cut to a depth below its drive or share. The root is one unit:
  // C:, \\server\share, \\?\C: or \\?\UNC\server\share.
  function folderAt(path,depth) {
    const full=path.replace(/[\\/]/g,'\\');
    const prefix=(/^\\\\[?.]\\UNC\\/i.exec(full)||/^\\\\(?:[?.]\\)?/.exec(full)||[''])[0];
    const parts=full.slice(prefix.length).split(/\\+/);parts.pop();
    const share=prefix==='\\\\'||/UNC\\$/i.test(prefix);
    const kept=parts.slice(0,depth+(share?2:1)).join('\\');
    return kept&&prefix+kept;
  }
  let refreshTimer,refreshListener;
  function stopRefresh(){
    clearTimeout(refreshTimer);refreshTimer=null;
    if(refreshListener) {refreshListener.abort();refreshListener=null;}
  }
  function enableSnapshotRefresh(rate,snapshot,opts,status,tools,next=rate) {
    const fresh=Math.abs(Date.now()-snapshot)<Math.max(30000,rate*3000,Math.min(604800,next)*2000);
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
  const metrics=[
    ['DefenderCpu','Defender CPU','%'],['EngineCpu','AV engine CPU','%'],['HostCpu','Host CPU','%'],
    ['DefenderMiB','Defender working set','MiB'],['HostRam','Host RAM used','%'],['DefenderIoMiBs','Defender I/O','MiB/s']
  ];
  const unit=(x,u)=>number(x)==null?'—':fmt(x,2)+(u==='%'?'%':' '+u);
  const pctCol=(title,key)=>col(title,key,percent,true,'',title+' (%)');
  const median=values=>{
    const v=values.filter(x=>number(x)!=null).sort((a,b)=>a-b),i=Math.floor(v.length/2);
    return !v.length?null:v.length%2?v[i]:v[i-1]+(v[i]-v[i-1])/2;
  };

  function elapsedStats(times) {
    if(!Array.isArray(times)||times.length<3||times.length>100||times.some(v=>!(number(v)>0))) return null;
    const sorted=times.slice().sort((a,b)=>a-b),mid=median(sorted);
    return {count:times.length,min:sorted[0],max:sorted.at(-1),median:mid,
      mad:median(times.map(v=>Math.abs(v-mid))),p95:sorted[Math.ceil(times.length*.95)-1]};
  }
  function timingMatches(measure,stats){
    if(!stats)return false;
    const names={Count:'count',MinimumMs:'min',MedianMs:'median',MaximumMs:'max',P95Ms:'p95',MadMs:'mad'};
    for(const [key,field] of Object.entries(names)){
      if(!Object.hasOwn(measure,key))continue;
      const v=measure[key],expected=stats[field];
      if(!Number.isFinite(v)||v<0||(key==='Count'&&v!==expected)||Math.abs(v-expected)>Math.max(1e-8,1e-12*expected))return false;
    }
    return true;
  }
  function trialCapture(m) {
    if(Object.keys(m).some(k=>k.toLowerCase()==='trialcapture'&&k!=='TrialCapture'))return 'Invalid';
    if(!Object.hasOwn(m,'TrialCapture'))return 'Unspecified';
    return ['Standard','Clock','Scans.Light'].includes(m.TrialCapture)?m.TrialCapture:'Invalid';
  }
  function verification(a,b) {
    const x=a.ReportMetadata,y=b.ReportMetadata,issues=[];
    const modes=[trialCapture(x),trialCapture(y)];
    if(modes[0]==='Invalid'||modes[0]!==modes[1])issues.push('Different or invalid trial capture modes.');
    const versions=compareDefenderVersions(a,b);
    if(versions.Issue) issues.push(versions.Issue);
    const string=v=>typeof v==='string'&&v.trim().length>0;
    const positive=v=>Number.isSafeInteger(v)&&v>0;
    const digest=v=>typeof v==='string'&&/^[a-f0-9]{64}$/i.test(v);
    for(const k of ['ComputerName','WorkloadId','WorkloadHash','Platform'])
      if(!string(x[k])||!string(y[k])||lower(x[k])!==lower(y[k])) issues.push('Missing or different '+k+'.');
    for(const k of ['SyntheticWorkload','SyntheticWorkloadMode','TopN','MinDurationMs','Demo','LogicalProcessors','PowerShellVersion'])
      if((x[k]??null)!==(y[k]??null)) issues.push('Different '+k+'.');
    for(const m of [x,y]) {
      if(m.SyntheticWorkloadMode!=null&&typeof m.SyntheticWorkloadMode!=='string')issues.push('Different SyntheticWorkloadMode.');
      if(!digest(m.WorkloadHash)||!positive(m.LogicalProcessors)||(m.PowerShellVersion!=null&&!string(m.PowerShellVersion))||
        (m.Demo!=null&&typeof m.Demo!=='boolean')) issues.push('Incomplete workload identity or environment.');
      if(m.SyntheticWorkload!==false) issues.push('Synthetic or unknown workload.');
      if(m.Redacted!=null&&m.Redacted!==false) issues.push('Redacted or unknown report.');
      if(m.RealTimeProtection!==true) issues.push('Protection state unknown or disabled.');
      if('RealTimeProtectionEnd' in m&&m.RealTimeProtectionEnd!==true) issues.push('Protection state unknown or disabled at completion.');
      for(const k of ['TopN','MinDurationMs']) if(m[k]!=null&&(!Number.isSafeInteger(m[k])||m[k]<0)) issues.push('Invalid '+k+'.');
    }
    let inputMatch=false,inputs='Input identity was not recorded. Check that the task used the same files.';
    if([x,y].some(m=>m.InputSha256!=null||m.InputCount!=null)) {
      if(digest(x.InputSha256)&&digest(y.InputSha256)&&lower(x.InputSha256)===lower(y.InputSha256)&&
          positive(x.InputCount)&&x.InputCount===y.InputCount){
        inputMatch=true;inputs=fmt(x.InputCount)+(x.InputCount===1?' input file matched.':' input files matched.');
      }
      else { inputs='';issues.push('Different or incomplete workload inputs.'); }
    }
    const [left,right]=[a,b].map(r=>{
      const w=r.WorkloadMeasurement;
      if(w?.Succeeded!==true||!Number.isInteger(w.Warmup)||w.Warmup<0||w.Warmup>10) issues.push('Invalid warm-up count or unsuccessful operation.');
      const stats=elapsedStats(w?.ElapsedMs);
      if(stats&&!timingMatches(w,stats))issues.push('The timing summary disagrees with the original repetitions.');
      return stats;
    });
    if(!left||!right) issues.push('Need 3 to 100 positive, finite elapsed times per run.');
    if(left?.count!==right?.count||a.WorkloadMeasurement?.Warmup!==b.WorkloadMeasurement?.Warmup)
      issues.push('Different repetition or warm-up counts.');
    let status='Inconclusive',gain=null;
    if(!issues.length) {
      gain=100*((left.median-right.median)/left.median);
      if(!Number.isFinite(gain)) { gain=null;issues.push('Invalid elapsed time range.'); }
      else if(gain>=5 && right.max<left.min) status='Faster';
      else if(gain<=-5 && right.min>left.max) status='Slower';
      else issues.push('Overlapping observations or median shift below 5%.');
    }
    return {status,left,right,gain,inputs,inputMatch,modes,issues:[...new Set(issues)]};
  }
  function verifyRuns(a,b) {
    if(a.WorkloadMeasurement||b.WorkloadMeasurement) {
      const v=verification(a,b);
      main.append(panel(head('Workload verification · '+v.status,
        'Baseline median '+duration(v.left?.median)+'  →  current '+duration(v.right?.median),
        tag(v.gain==null?'No comparable change':'Elapsed reduction '+percent(v.gain),v.status==='Faster'?'ok':v.status==='Slower'?'bad':'warn')),
        body(hint(v.issues.join(' ') || 'At least 5% median shift with no overlap in observed times.'),
          hint([v.inputs,'Elapsed time alone cannot establish that Defender caused the difference.'].filter(Boolean).join(' ')))));
      if(a.WorkloadMeasurement&&b.WorkloadMeasurement&&!a.ReportMetadata.Redacted&&!b.ReportMetadata.Redacted)showHostImpact(a,b,v);
      if(v.left&&v.right) {
        const rows=[{run:'Baseline',capture:v.modes[0],...v.left},{run:'Current',capture:v.modes[1],...v.right}];
        main.append(grid('Elapsed time distribution',rows,[
          col('Run','run'),col('Capture','capture'),numCol('Timed','count'),timeCol('Minimum','min'),timeCol('Median','median'),timeCol('P95','p95'),
          timeCol('Maximum','max'),timeCol('Median absolute deviation','mad')
        ],{compact:true,sub:'Warm-ups excluded. P95 uses nearest rank. Median absolute deviation measures spread around the median.'}));
        const runs=Array.from({length:Math.max(v.left.count,v.right.count)},(_,i)=>({
          trial:i+1,first:a.WorkloadMeasurement.ElapsedMs[i],second:b.WorkloadMeasurement.ElapsedMs[i]
        }));
        main.append(grid('Timed repetitions',runs,[
          numCol('Iteration','trial'),timeCol('Baseline','first'),timeCol('Current','second')
        ],{size:6,sub:'Elapsed times in collection order. The comparison uses the full set from each run.'}));
      }
    }
    if(!a.ResourceSummary&&!b.ResourceSummary) return;
    main.append(grid('Resource changes',metrics.map(([key,label,u])=>{
      const before=number(a.ResourceSummary?.[key+'Mean']),after=number(b.ResourceSummary?.[key+'Mean']);
      return {label,u,before,after,delta:before!=null&&after!=null?after-before:null};
    }),[col('Mean','label'),col('Unit','u'),numCol('Baseline','before'),numCol('Current','after'),numCol('Difference','delta')],
    {sub:'Recorded summaries use each available sample, including unpaired readings. Host impact uses time-weighted paired readings. Differences in CPU and RAM are percentage points.'}));
  }

  function treemap(report) {
    const stream=report.TraceStream,redacted=report.ReportMetadata.Redacted;
    const input=stream?[]:impacts(report);
    const categories=stream?['Process','Extension','File','Folder']:['Process','Extension','File','Path'].filter(c=>input.some(x=>x.Category===c));
    if(!stream&&categories.includes('File')&&!report.ReportMetadata.Redacted) categories.push('Folder');
    let category=categories[0],measure='Time',depth=3;
    const plot=el('div','mosaic'),info=hint(''),list=el('div');
    const depthControl=select('Folder depth',[2,3,4,5,6].map(k=>[k,'Depth '+k]),depth,x=>{depth=+x;draw();});
    const search=el('input'); search.type='search';search.placeholder='Filter names or paths…';
    search.setAttribute('aria-label','Filter treemap');search.oninput=draw;
    main.append(panel(head(stream?'Where request time goes':'Where scan time goes','Tile area shows the share of the displayed items. Choose a tile to see the underlying records.',
      segments('Size by',['Time',stream?'Requests':'Scans'],measure,x=>{measure=x;draw();})),
      el('div','filters',select('Group by',categories.map(x=>[x,x]),category,v=>{category=v;draw();}),depthControl,search),
      body(plot,info)),list);
    // Binary partitions keep exact area ratios and avoid a fixed tile count.
    function partition(items,x,y,w,h) {
      if(items.length===1) {
        const r=items[0],tile=button(el('strong','',file(r.name)),()=>show(r),'tile');
        tile.append(el('span','',percent(r.share)+' · '+(measure==='Time'?duration(r.value):fmt(r.value)+(stream?' requests':' scans'))));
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
      if(stream) return detail(text(row.name),descriptions([['Share of selection',percent(row.share)],
        ['Request time',scanLabel(row.ms)],['Requests',fmt(row.count)]]),
        group('Underlying requests',...row.source.slice(0,100).map(x=>el('p','',text(x.Item)+' · '+scanLabel(x.DurationMs)))),
        button('View in scan stream',()=>go('stream',{category,groupName:row.name,depth,paused:true}),'link','next'));
      detail(text(row.name),descriptions([['Share of selection',percent(row.share)],['Scan time',duration(row.ms)],['Scans',fmt(row.count)],['Policy evidence',row.policy]]),
        group('Underlying records',...row.source.slice(0,100).map(x=>el('p','',text(x.Item)+' · '+duration(x.DurationMs)))),
        button('View in impact explorer',()=>go('impact',{category:row.source[0].Category,query:row.name}),'link','next'));
    }
    function policy(name) {
      const d=report.ExclusionDiscovery;
      const k=category==='Process'?'Processes':category==='Extension'?'Extensions':'Paths';
      if(!exclusionSource(d,k)||!Array.isArray(d[k])) return 'Unknown';
      const norm=x=>k==='Extensions'?lower(x).replace(/^\./,''):lower(x).replace(/[\\/]$/,'');
      return arr(d[k]).some(x=>norm(x)===norm(name))?'Exact entry':'No exact entry';
    }
    function draw() {
      depthControl.hidden=category!=='Folder'||!!(redacted&&stream);
      const groups=new Map();
      const selected=stream?streamImpact(stream,redacted,category==='Folder'&&!redacted?'File':category):input;
      for(const row of selected) {
        if(row.Category!==(category==='Folder'&&!redacted?'File':category) || !lower(row.Item).includes(search.value.toLowerCase().trim())) continue;
        let name=text(row.Item);
        if(category==='Folder'&&!redacted) {
          name=folderAt(name,depth)||'Unresolved';
        }
        const key=stream?name:lower(name);
        if(!groups.has(key)) groups.set(key,{name,source:[],policy:stream?null:policy(name)});
        groups.get(key).source.push(row);
      }
      const rows=[...groups.values()].map(r=>({...r,ms:sum(r.source,'DurationMs'),count:sum(r.source,'Count'),value:sum(r.source,measure==='Time'?'DurationMs':'Count')}));
      const items=rows.filter(r=>r.value>0).sort((a,b)=>b.value-a.value).slice(0,100);
      const total=sum(items,'value');
      items.forEach((r,i)=>{r.rank=i;r.share=100*r.value/total;});
      plot.replaceChildren();plot.hidden=!items.length;
      if(items.length) partition(items,0,0,100,100);
      info.textContent=fmt(items.length)+' of '+fmt(rows.length)+' groups shown · up to 100 positive measurements.'+
        (stream?' Times sum retained requests including concurrent intervals.':' Policy badges check exact visible entries only. Inherited and wildcard coverage remain unknown.');
      list.firstChild?.dispose?.();
      list.replaceChildren(grid('Ranked groups',rows,[openCol(category,'name',show,'path'),timeCol(stream?'Request time':'Scan time','ms'),numCol(stream?'Requests':'Scans','count'),pctCol('Tile share','share'),...(stream?[]:[col('Policy evidence','policy')])],{sort:measure==='Time'?1:2}));
    }
    draw();
  }

  function settings(r) {
    const map=new Map(flatten({Policy:r.CABIntelligence?.EffectiveConfig}).map(x=>[x.field,x.value]));
    for(const key of ['DefenderEngine','SignatureVersion','RealTimeProtection','OSVersion'])
      if(r.ReportMetadata[key]!=null) map.set(key,r.ReportMetadata[key]);
    return map;
  }
  function fleet() {
    const machines=new Map(),errors=reports.flatMap(r=>arr(r.FleetErrors));
    const workers=payload.FleetProfile?.Inputs===reports.length?arr(payload.FleetProfile.Workers):[];
    let reference;
    reports.forEach((r,i)=>{
      const m=r.ReportMetadata,summary=workers[i]?.Summary;
      const name=typeof m.ComputerName==='string'?m.ComputerName.trim():'';
      const assigned=summary?summary.Assigned:!!name;
      const key=assigned?'host:'+lower(name):'input:'+i;
      const measured=summary?.State==='Measured';
      const leader=impacts(r).filter(x=>x.Category==='Process').sort((a,b)=>b.DurationMs-a.DurationMs)[0];
      const prev=machines.get(key);
      const row={i,name:summary?.Host||name||'Unassigned '+(i+1),assigned,count:(prev?.count||0)+1,
        start:m.GeneratedAt,mean:summary?(measured?number(summary.DefenderCpu):null):number(r.ResourceSummary?.DefenderCpuMean),
        peak:summary?number(summary.DefenderPeak):number(r.ResourceSummary?.DefenderCpuPeak),
        ram:summary?summary.DefenderMiB:r.ResourceSummary?.DefenderMiBMean,io:summary?summary.DefenderIoMiBs:r.ResourceSummary?.DefenderIoMiBsMean,
        top:leader?.Item,rate:rate(leader?.DurationMs,m.RecordDuration),mode:r.Endpoint?.Status?.AMRunningMode,
        protection:m.RealTimeProtection===true?'On':m.RealTimeProtection===false?'Off':'Unknown',settings:settings(r)};
      machines.set(key,row);
      if(i===current)reference=row;
    });
    const hosts=[...machines.values()],means=hosts.filter(x=>x.assigned&&x.mean!=null).map(x=>x.mean),mid=median(means);
    const drift=[];
    for(const row of hosts) {
      row.delta=row.assigned&&row.mean!=null&&mid!=null?row.mean-mid:null;
      row.flag=means.length<3||row.delta==null?'Insufficient data':row.delta>=10?'Investigate':'Within 10 pp or below';
      if(row===reference) continue;
      const review=reviewConfiguration(reports[reference.i],reports[row.i]);
      const evidence=(value,source)=>[value,source].filter(Boolean).join(' · ');
      for(const delta of review.Changes) drift.push({name:row.name,field:delta.Area+'.'+delta.Setting+(delta.Key?' · '+delta.Key:''),
        a:evidence(delta.Baseline,delta.BaselineSource),b:evidence(delta.Current,delta.CurrentSource),state:delta.State});
      for(const section of review.Coverage) if(section.Status!=='Both') drift.push({name:row.name,field:section.Area,
        a:section.Baseline,b:section.Current,state:'Missing section'});
      for(const field of new Set([...row.settings.keys(),...reference.settings.keys()])) {
        const a=reference.settings.get(field),b=row.settings.get(field);
        if(text(a)!==text(b)) drift.push({name:row.name,field,a,b,state:a==null||b==null?'Missing evidence':'Different'});
      }
    }
    function open(row) {
      if(row.i!==current) {baseline=current;current=row.i;}
      const page=startPage(reports[current]);
      go(page==='fleet'?(arr(reports[current].ResourceSamples).length?'resources':'overview'):page);
    }
    main.append(el('div','metrics',
      kpi('Hosts',fmt(hosts.length),fmt(reports.length)+' reports loaded','fleet'),
      kpi('Fleet median',percent(mid),'Mean Defender CPU by host','resources'),
      kpi('Investigate',fmt(hosts.filter(x=>x.flag==='Investigate').length),'≥10 points above median','alert','warn'),
      kpi('Failed inputs',fmt(errors.length),'Excluded from totals','diagnostics',errors.length?'bad':'ok')));
    if(errors.length) main.append(grid('Collection failures',errors,[col('Input','Server'),col('Stage','Stage')]));
    showFleetCapacity(payload.FleetProfile);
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
    const matched=arr(p.Matches),helper=p.Helper,replay=r.LoadReplay;
    const rejected=why=>why?' Other targets '+fmt(why.OtherTarget)+' · untimed '+fmt(why.MissingTime)+' · outside window '+fmt(why.OutsideWindow)+
      ' · skipped '+fmt(why.Skipped)+(why.Unconfirmed?' · unconfirmed '+fmt(why.Unconfirmed):'')+'.':'';
    const helperText=helper?' Helper paths in ranked processes · '+fmt(helper.ThisRun)+' from this run · '+fmt(helper.Other)+' from other paths · '+
      fmt(helper.Unresolved)+' unresolved · '+fmt(helper.MatchedScans)+(helper.MatchedScans===1?' matching file scan. ':' matching file scans. ')+text(helper.Method)+'.':'';
    main.append(grid('Generated workload',matched,[
      numCol('Rank','Rank'),numCol('Start (ms)','OffsetMs'),col('Generated file','File'),col('Process','Process'),numCol('Scan (ms)','DurationMs')
    ],{size:5,sub:[text(p.Mode),p.CustomScan?'Custom scan requested':'Background scanning',fmt(p.Files)+' files',fmt(p.Children)+' child processes',fmt(p.OverlapMs)+' ms overlap',
      fmt(matched.length)+' of '+fmt(p.Examined)+' ranked scans matched',p.CleanupVerified===true?'Cleanup verified':'Cleanup unverified'].join(' · ')+'.'+helperText,
      blank:'Inconclusive. No ranked scan matched a generated data file inside both the recording and workload windows.'+rejected(p.Rejected)}));
    if(!replay) return;
    const hits=arr(replay.Matches);
    const fine=(title,key)=>col(title,key,v=>fmt(v,4),true);
    main.append(grid('Generated files in replay',hits,[
      numCol('Replay rank','Rank'),fine('Start (ms)','OffsetMs'),col('Generated file','File'),col('Process','Process'),
      col('Run helper','Helper',v=>v===true?'Yes':'No'),col('Type','Type'),fine('Scan (ms)','DurationMs')
    ],{size:5,sub:fmt(hits.length)+' of '+fmt(replay.Examined)+' replay rows matched · '+fmt(replay.DistinctFiles)+' distinct files · '+
      fmt(replay.HelperScans)+' scans by this helper · '+scanLabel(replay.TotalMs)+' summed · '+text(replay.Coverage)+
      '. Starts use the trace clock. The replay can include scans from the original ranking.',
      action:hits.length&&arr(r.ScanProfile?.Rows).length?button('Inspect generated scans',()=>go('timing',{generated:true}),'','timing'):null,
      blank:'No measured scans met the inventory and timing checks.'+rejected(replay.Rejected)}));
  }
  function showMember(row,cab) {
    const related=arr(cab.Findings).filter(x=>x.SourceFile===row.File);
    detail(text(row.File),
      descriptions([['Reader',row.Parser],['Result',row.Status??row.ParserStatus],['Bytes',row.Bytes],
        ['Component readings',row.ComponentCount],['Identity source',row.SensorSourceId],
        ['Header hint',row.HeaderHint],['Member time (UTC)',row.ModifiedUtc],['SHA-256',row.Sha256??'No digest available'],['Observed',row.Signals]]),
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
  function cacheEvidence(cab) {
    const refs=arr(cab.CacheReferences);
    if(refs.length) {
      const open=x=>detail(text(x.Family),
        group('Same-folder reference',descriptions([['Index',x.Reference],['Index SHA-256',x.ReferenceHash],['Result',x.Status],
          ['Linked member',x.Target],['Member SHA-256',x.TargetHash],['Size in bytes',x.Bytes],['Available variants',x.Variants]])),
        x.Status==='Structure read'?group('Recorded fields',descriptions([['Geo mappings',x.GeoMappings],['Sampling buckets',x.SamplingBuckets],
          ['Process buckets',x.ProcessBuckets],['Process patterns',x.ProcessPatterns],['Force service determination',x.ForceServiceDetermination]])):null,
        hint('The reference came from the export. Confirm effective protection in policy and endpoint status. Addresses, patterns and traffic data stay out of this view.'));
      main.append(grid('Network protection cache references',refs,[
        openCol('Family','Family',open),col('Result','Status'),numCol('Variants','Variants'),numCol('Bytes','Bytes'),
        numCol('Process patterns','ProcessPatterns'),numCol('Geo mappings','GeoMappings'),
        numCol('Sampling buckets','SamplingBuckets'),numCol('Process buckets','ProcessBuckets'),col('Reference','Reference')
      ],{filters:[['Reference status',x=>x.Status],['Cache family',x=>x.Family]],
         sub:'Each index is matched to a member in its own folder. Select a family for both hashes. Counts describe the cached file only.'}));
    }
    const hints=new Map();
    for(const f of arr(cab.Manifest?.Files)) {
      if(!f.HeaderHint) continue;
      const key=text(f.HeaderHint);
      if(!hints.has(key)) hints.set(key,{Name:key,Files:[],Count:0,Bytes:0});
      const group=hints.get(key);
      group.Files.push(f);group.Count++;group.Bytes+=number(f.Bytes)??0;
    }
    if(!hints.size) return;
    const show=x=>detail(text(x.Name),hint('Showing up to 20 of '+fmt(x.Count)+' names. Check the original file inventory for the full list.'),
      group('Members',...x.Files.slice(0,20).map(f=>el('div','event-step',icon('open'),
        button(text(f.File),()=>showMember(f,cab),'link')))));
    main.append(grid('File header hints',[...hints.values()],[
      openCol('Header','Name',show),numCol('Members','Count'),numCol('Bytes','Bytes')
    ],{sort:1,sub:'The first 512 bytes can suggest a format. This check does not decode binary content, open databases or run programs.'}));
  }
  function showCommands(cab) {
    const data=cab.MpCmdRunLogs,items=arr(data?.Operations);
    if(!items.length) return;
    const show=x=>detail(text(x.Operation),
      group('Command blocks',descriptions([['Commands',x.Commands],['End markers',x.Ended],['Blocks with error markers',x.WithMarkers],['Error lines',x.FailureLines]])),
      group('Source log',descriptions([['Member',x.SourceFile],['First command line',x.FirstLine],['Last command line',x.LastLine],
        ['First marker line',x.FirstMarker],['Copy',x.Copy],['SHA-256',x.SourceHash]])),
      hint('Each header starts a new command. Repeated error lines count once per affected block. Consult the original log and event records to establish the outcome.'));
    main.append(grid('Defender command history',items,[
      openCol('Operation','Operation',show),numCol('Commands','Commands'),numCol('End markers','Ended'),
      numCol('With markers','WithMarkers'),numCol('Error lines','FailureLines'),col('Copy','Copy'),
      col('Coverage',x=>x.Limited?'Partial':'End reached'),col('File','SourceFile')
    ],{size:8,filters:[['Command copies',x=>x.Copy],['Recorded operations',x=>x.Operation]],
      sub:fmt(data.Commands)+' command headers · '+fmt(data.WithMarkers)+' blocks with error markers · '+fmt(data.UnscopedMarkers)+
        ' markers outside a block. Copies may overlap. An end marker alone cannot establish success.'}));
  }
  function showSupportFindings(cab,includeInventory=false) {
    showMitigations(cab.MitigationPolicy);
    showDeviceControl(cab.DeviceControlPolicy);
    const rows=arr(cab.Findings),manifest=cab.Manifest||{},coverage=arr(manifest.ParserCoverage);
    if(rows.length) main.append(grid('Support findings',rows,[
      col('Priority','Severity',v=>tag(text(v),v==='High'?'bad':v==='Warning'?'warn':'info')),
      openCol('Observation','Summary',x=>showFinding(x,cab)),col('Area','Category'),
      numCol('Count','Count'),col('Source','SourceFile'),col('Evidence','RawExcerpt')],
      {size:6,sub:'Select an observation for its source, recorded evidence and next check. Historical signals may have changed.',
        filters:[['Finding priority',x=>x.Severity],['Finding area',x=>x.Category]]}));
    if(cab.SignatureHistory) main.append(panel(head('Intelligence update logs',fmt(arr(cab.SignatureHistory.Attempts).length)+' recorded attempts',
      button('Review updates',()=>go('updates')))));
    if(cab.CommandHistory) main.append(panel(head('Recorded command details',fmt(arr(cab.CommandHistory.Attempts).length)+' command headers',
      button('Review command logs',()=>go('commands')))));
    showCommands(cab);
    cacheEvidence(cab);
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
  function showArchiveInspection(info) {
    if(!info) return;
    const sources=arr(info.Sources),groups=arr(info.EventGroups),formats=arr(info.Structures);
    const complete=sources.filter(x=>x.State==='Indexed').length;
    const label=x=>x.Level==null?'Unknown':text(x.Level);
    const view=row=>detail(text(row.SourceFile),
      group('Recorded event range',descriptions([
        ['File type',row.Kind],['Result',row.State],['SHA-256',row.SourceHash],
        ['First (UTC)',row.FirstUtc],['Last (UTC)',row.LastUtc],['Timestamped',fmt(row.Timed)],
        ['Missing provider IDs',fmt(row.MissingProvider)],['Outside the group limit',fmt(row.Ungrouped)]])),
      hint('Indexed means this reader reached the end of the event stream. Missing providers remain unknown. Records without timestamps do not affect the time range.'));
    if(sources.length) main.append(grid('Deep event index',sources,[
      openCol('Member','SourceFile',view),col('Format','Kind'),col('Read status','State'),
      numCol('Records','Records'),numCol('Timed','Timed'),numCol('Groups','Groups'),numCol('Ungrouped','Ungrouped'),
      timeCol('Span','SpanMs'),col('First (UTC)','FirstUtc'),col('Last (UTC)','LastUtc'),col('SHA-256','SourceHash')
    ],{filters:[['Indexed file type',x=>x.Kind],['Event read status',x=>x.State]],size:6,
      sub:fmt(info.Records)+' header records. Reached the end of '+fmt(complete)+' of '+fmt(sources.length)+' streams. These counts can overlap the trace sample, replay and event review. Event messages are omitted.'}));
    if(groups.length) main.append(grid('Archive event groups',groups,[
      col('Format','Kind'),col('Event ID','Id'),col('Level',label),numCol('Records','Count'),numCol('Timed','Timed'),
      col('Provider ID','ProviderId'),col('First (UTC)','FirstUtc'),col('Last (UTC)','LastUtc'),col('Member','SourceFile'),col('SHA-256','SourceHash')
    ],{filters:[['Indexed group format',x=>x.Kind],['Indexed event level',label]],size:6,
      sub:'Groups use member, provider ID, event ID and level. Levels depend on the provider. Unidentified providers share a missing ID within each file.'}));
    showArchiveJournals(arr(info.Journals));
    if(formats.length) main.append(grid('Archive structures',formats,[
      col('Format','Format'),col('Read result','State'),numCol('Records','Records'),col('Details','Detail'),
      numCol('Bytes','Bytes'),col('Member','SourceFile'),col('SHA-256','SourceHash')
    ],{size:6,filters:[['Structure format',x=>x.Format],['Structure result',x=>x.State]],
      sub:'Structural checks supplement the file inventory. A verified length says only that the recorded boundary matches the file. Filter actions describe configuration. Raw values and opaque payloads stay out of this table.'}));
  }
  function showTraceIndex(rows) {
    if(!rows.length) return;
    const coverage=x=>x.Limited?'More records':x.Sampled?'End reached':'No records';
    const inspect=x=>detail(text(x.Scenario),
      group('Trace sample',descriptions([
        ['Member',x.SourceFile],['SHA-256',x.SourceHash],['Records retained',fmt(x.Sampled)],['Record limit',fmt(x.Limit)],
        ['Coverage',coverage(x)],['First timestamp (UTC)',x.FirstUtc],['Last timestamp (UTC)',x.LastUtc],
        ['Missing timestamps',fmt(x.Sampled-x.Timed)],['Missing providers',fmt(x.MissingProvider)]])),
      group('Provider IDs',hint('Up to 12 providers by number of sampled records. Missing or all-zero IDs count as unknown.'),el('pre','',text(x.ProviderSummary))),
      hint('The span covers the earliest and latest timestamps in the sample. It cannot establish how long an update took or which tasks ran throughout.'));
    main.append(grid('Trace index',rows,[
      openCol('Family','Scenario',inspect),col('Coverage',coverage),numCol('Records','Sampled'),numCol('Timed','Timed'),
      numCol('Providers','ProviderCount'),timeCol('Sample span','SpanMs'),col('First (UTC)','FirstUtc'),col('Last (UTC)','LastUtc'),col('Member','SourceFile')
    ],{filters:[['Trace families',x=>x.Scenario],['Sample coverage',coverage]],size:6,
      sub:'ETL metadata only. Select a family for source and provider IDs. File names suggest purpose. These records are separate from Defender scan totals.'}));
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
    eventJump(s.Activity,s.MitigationActivity);
    if(!s.Activity&&!cab.OperationalHistory&&cab.DetectionLogs) main.append(panel(head('Detection log records',
      fmt(cab.DetectionLogs.Markers)+' markers · '+fmt(arr(cab.DetectionLogs.Digests).length)+' unique digests',button('Review events',()=>go('events'),'','next'))));
    if(!s.Activity&&cab.OperationalHistory) main.append(panel(head('CAB operational log',
      fmt(cab.OperationalHistory.Headers)+' event headers · '+fmt(cab.OperationalHistory.Selected)+' selected records',button('Review events',()=>go('events'),'','next'))));
    if(cab.SettingOrigins) {
      const o=cab.SettingOrigins;
      const desc=o.Limited?'Nested details withheld at the import limit':fmt(o.Rows.length)+' settings · '+fmt(o.Policies.length)+' policy entries · '+fmt(o.Trace.length)+' trace labels';
      main.append(panel(head('Effective configuration',desc,button('Review setting sources',()=>go('origins'),'','origins'))));
    }
    if(arr(cab.MPLogHighlights?.ImpactRecords).length) main.append(panel(head('Protection log estimates',
      fmt(cab.MPLogHighlights.ImpactRecords.length)+' retained process observations',button('Review estimates',()=>go('diagnostics'),'','activity'))));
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
    showOrigins(cab);
    const linkedOptions=s.OptionSchema==='AnalyzerOptions/1';
    function showOption(option) {
      function links(title,column,count) {
        const names=new Set(arr(option[column]));
        const list=files.filter(f=>names.has(f.File));
        return group(title,...list.map(row=>el('div','event-step',icon('open'),el('div','',
          button(text(row.File),()=>showMember(row,cab),'link'),hint(text(row.Parser)+' · '+text(row.Status))))),
          hint(list.length?'Showing '+fmt(list.length)+' of '+fmt(count)+' matching names. Select a member for its digest and observations.':'No file links in this result.'));
      }
      const panels=[descriptions([['Recorded in',option.SourceFile],['Coverage',option.Coverage],['Evidence',option.Evidence]])];
      if(linkedOptions){
        const source=files.find(f=>f.File===option.SourceFile);
        const off=new Set(option.OffLines);
        panels.push(group('Command log',button(text(source.File),()=>showMember(source,cab),'link'),
          descriptions([['SHA-256',option.SourceHash],['Section starts at line',fmt(option.HeaderLine)],
            ['Option lines',option.Lines.map(n=>fmt(n)+(off.has(n)?' (off)':'')).join(', ')],
            ['Request',option.Request],['Output files',fmt(option.RelatedCount)],
            ['Processed in full',fmt(option.Full)],['Limited',fmt(option.Limited)],['Unavailable',fmt(option.Unavailable)]]),
          hint(source.Status==='Truncated'?'Review the source log. A reader reached its limit.':'Argument values are omitted.')));
      }
      panels.push(links('Matching files','Members',option.RelatedCount));
      if(linkedOptions&&option.CompanionCount)panels.push(links('Supporting files','Companions',option.CompanionCount),
        hint('These files can accompany more than one type of collection. They do not establish that the requested output exists.'));
      panels.push(hint('Links use names from this bundle or recorded connectivity results. They cannot establish which invocation created a file or whether collection succeeded.'));
      detail(text(option.Option)+' · '+text(option.Scenario),...panels);
    }
    if(arr(s.Options).length) main.append(grid('Recorded Analyzer options',s.Options,[
      openCol('Option','Option',showOption),col('Purpose','Scenario'),
      ...(linkedOptions?[col('Request','Request'),numCol('First line','Line')]:[]),
      col('Coverage','Coverage',v=>tag(text(v),v==='Processed'?'ok':['Context only','Disabled'].includes(v)?'info':'warn')),col('Related files','Evidence'),
      ...(linkedOptions?[numCol('Supporting','CompanionCount')]:[])],
      {filters:[['Option coverage',r=>r.Coverage],...(linkedOptions?[['Logged request',r=>r.Request],['Command log',r=>r.SourceFile]]:[])],
       sub:linkedOptions?'Select a switch for the original line numbers, source digest and matching files. Processed describes the reader\'s coverage. Supporting files are counted separately.':
         'Select an option to inspect matching files. This older report has no line references.'}));
    showAnalyzerConnectivity(s.Connectivity);
    if(files.length) main.append(grid('Scenario coverage',[...byScenario.values()],[
      col('Evidence family','Name'),numCol('Files','Files'),numCol('Parsed or routed','Parsed'),numCol('Limited','Limited'),numCol('Bytes','Bytes')],
      {sub:'Grouped by file name and folder. Limited includes samples, metadata, empty files and unsupported or unreadable contents.'}));
    showArchiveInspection(s.Inspection);
    showTraceIndex(arr(s.TraceIndex));
    if(arr(s.PerformanceRows).length) main.append(grid('Recorded performance rows',s.PerformanceRows,[
      col('Group','Category'),numCol('Rank','Rank'),numCol('Count','Count'),col('Duration','DurationMs',scanLabel,true,'','Duration (ms)'),
      col('Scan type','ScanType'),timeCol('Min','MinimumMs'),timeCol('Mean','AverageMs'),timeCol('Max','MaximumMs'),
      timeCol('Median','MedianMs'),col('File','SourceFile')],
      {filters:[['Recorded group',r=>r.Category]],sub:'Top-level figures read from PerfReport.txt. Wrapped targets and nested rows are omitted. These figures are separate from ETL replay.'}));
    const signals=files.filter(x=>x.Signals);
    if(signals.length) main.append(grid('File signals',signals,[col('Scenario','Scenario'),col('Member','File'),
      col('Reader','Parser'),col('Result','Status'),col('Observations','Signals')],
      {filters:[['Signal family',r=>r.Scenario],['Readers',r=>r.Parser]],sub:'Text counts are indicators, not verified incidents. Packet and memory contents are omitted.'}));
    showSensorIdentity(s);
    showAnalyzerComponents(s);
    if(arr(s.Diagnostics).length) main.append(grid('Diagnostic signals',s.Diagnostics,[col('File','File'),numCol('Error lines','ErrorLines'),numCol('Warning lines','WarningLines'),col('Codes','Codes')],{sub:'Counts include recorded method failures, certificate warnings and explicit diagnostic lines. Unstructured text is omitted.'}));
    if(arr(s.Policies).length) main.append(grid('Policy reports',s.Policies,[col('Source','Source'),col('Reported fields','Fields')]));
    if(arr(s.Events).length) main.append(grid('Event log index',s.Events,[
      col('Log','Log'),col('Defender channel','Channel'),col('Provider','Provider'),col('ID','Id'),
      col('UTC','Timestamp'),col('Level','Level'),col('Record','Record')
    ],{filters:[['Defender channels',r=>r.Channel],['Providers',r=>r.Provider],['Event IDs',r=>r.Id]],
      sub:'Event metadata only. Up to 500 records per file and 3,000 across all channels. The original channel is shown for Defender Operational and WHC records when available.'}));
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
