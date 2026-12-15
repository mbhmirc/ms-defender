  const trialSchema={
    Source:'SchemaVersion ComputerName Frequency FileName Bytes Sha256 Listed KnownFamilies ReportedCount CountCheck'.split(' '),
    Series:'Id Label Target Folder Sha256'.split(' '),
    Trials:'Ordinal SeriesId Cycle Warmup StartFileTime EndFileTime ElapsedQpc ExitCode'.split(' '),
    Windows:'Ordinal Coverage WallTicks CounterTicks CoveredTicks AllRequests Related Measured Skipped Unknown TargetHits CallerHits FolderHits MeasuredSumTicks MeasuredBusyTicks TargetBusyTicks CallerBusyTicks FolderBusyTicks SkippedBusyTicks UnknownBusyTicks'.split(' '),
    Links:'Ordinal ScanId Target Caller Folder OverlapTicks'.split(' '),
    Summary:'SeriesId Count Warmups Covered FirstTicks RepeatMedianTicks MedianTicks P95Ticks MeasuredWindows MeasuredBusyTicks SkippedWindows RequestLinks'.split(' ')
  };
  function qualifiedTrialPath(s){
    if(typeof s!=='string'||s.length>32767||!/^[a-zA-Z]:\\/.test(s)||/[\x00-\x1f\x7f-\x9f\uD800-\uDFFF]/u.test(s))return false;
    const tail=s.slice(3);
    return !/[:/*?<>"|]/.test(tail)&&tail.split('\\').every(part=>{
      const head=part.split('.')[0].replace(/ +$/,'').toUpperCase();
      return part.length&&part.length<=255&&!/[. ]$/.test(part)&&!/^(?:CON|NUL|PRN|AUX|COM\d|LPT\d)$/.test(head);
    });
  }
  // Rebuild every trial-to-request edge from one top list. The source clock
  // is a string until both operands can be subtracted as exact integers.
  function checkTrialLink(b,check,schema,ticks,start,end){
    const t=b.TrialLink,kind=b.Scope.Format;
    if(!['TrialETL','TrialRaw'].includes(kind)){check(t==null);return;}
    const o=b.Overview;
    check(t&&o&&o.StartFileTime!==null&&start<end&&b.Scope.Sections==='Scan'&&!b.Groups.length&&b.Scans.length<=50000);
    schema(t,Object.keys(trialSchema));
    schema(t.Source,trialSchema.Source);
    const s=t.Source;
    const exact=(n,lo,hi)=>Number.isSafeInteger(n)&&n>=lo&&n<=hi;
    const digest=h=>typeof h==='string'&&/^[A-F0-9]{64}$/.test(h);
    const word=(v,n)=>typeof v==='string'&&v.length<=n&&/[^\p{White_Space}]/u.test(v)&&!/[\x00-\x1f\x7f-\x9f\uD800-\uDFFF]/u.test(v);
    check(s.SchemaVersion===1&&word(s.ComputerName,256)&&word(s.FileName,512)&&/^[^\\/:]+\.json$/i.test(s.FileName)&&
      exact(s.Bytes,1,1048576)&&digest(s.Sha256)&&exact(s.Frequency,1000,1e10));
    for(const [key,limit] of Object.entries({Series:32,Trials:2000,Windows:2000,Links:100000,Summary:32})){
      check(Array.isArray(t[key])&&t[key].length<=limit);
      for(const row of t[key])schema(row,trialSchema[key]);
    }
    const compare=(row,want)=>check(Object.keys(want).every(k=>row[k]===want[k]));
    const families=['RealTime','File','Process','OnDemand'],provided=[0,0,0,0];
    let reported=0,known=0,skips=0,measured=0,extra=false,partial=false;
    for(const scan of b.Scans){
      const index=families.findIndex(x=>scan.ScanType===x+'Scan');
      if(index===-1||o[families[index]+'Scans']===null)extra=true;
      else provided[index]++;
      if(scan.State==='Measured')measured++;
      if(scan.State==='Skipped')skips++;
    }
    for(const [i,name] of families.entries()){
      const n=o[name+'Scans'];
      if(n===null){
        if(BigInt(o[name+'Ticks']??0)>0n)extra=true;
        continue;
      }
      reported+=n;known++;
      if(provided[i]<n)partial=true;
    }
    if(o.SkipScanCount!==null){
      check(o.SkipScanCount>=skips&&(known<4||o.SkipScanCount<=reported-measured));
      if(o.SkipScanCount!==skips)partial=true;
    }
    compare(s,{Listed:b.Scans.length,KnownFamilies:known,ReportedCount:reported,CountCheck:partial?'Partial':extra||!known?'Unknown':'Reported counts match'});
    check(t.Series.length&&t.Trials.length&&t.Trials.length===t.Windows.length&&t.Summary.length===t.Series.length);
    let chars=0;
    const names=new Set();
    const groups=t.Series.map((a,i)=>{
      check(a.Id===i+1&&word(a.Label,256)&&!names.has(a.Label)&&(a.Sha256===null||digest(a.Sha256)));
      check(qualifiedTrialPath(a.Folder)&&qualifiedTrialPath(a.Target));
      chars+=a.Label.length+a.Folder.length+a.Target.length;
      check(chars<=1048576);names.add(a.Label);
      return {warm:0,times:[],covered:0,hits:0,skips:0,requests:0,total:0};
    });
    let prior=0n;
    const windows=t.Trials.map((r,i)=>{
      check(r.Ordinal===i+1&&exact(r.SeriesId,1,groups.length)&&typeof r.Warmup==='boolean'&&r.ExitCode===0&&exact(r.ElapsedQpc,1,s.Frequency*3600));
      const first=ticks(r.StartFileTime,2650467743999999999n),last=ticks(r.EndFileTime,2650467743999999999n);
      check(first>=prior&&last>first&&last-first<=36000000000n);
      prior=last;
      const wall=Number(last-first),frequency=BigInt(s.Frequency);
      const duration=Number((BigInt(r.ElapsedQpc)*10000000n+frequency/2n)/frequency);
      const covered=Math.max(0,Number((last<end?last:end)-(first>start?first:start)));
      const status=Math.abs(duration-wall)>Math.max(20000,Math.floor(duration/100))?'Clock mismatch':
        !covered?'Outside':covered<wall?'Partial':'Covered';
      compare(t.Windows[i],{Ordinal:i+1,WallTicks:wall,CounterTicks:duration,CoveredTicks:covered,Coverage:status});
      return {first,last,all:0,spec:t.Series[r.SeriesId-1],items:[],trusted:status!=='Clock mismatch'};
    });
    let intersections=0,compared=0,link=0;
    for(const scan of b.Scans){
      const a=BigInt(scan.StartFileTime),z=BigInt(scan.EndFileTime);
      if(z===a)continue;
      let l=0,h=windows.length;
      while(l<h){
        const mid=Math.floor((l+h)/2);
        if(windows[mid].last<=a)l=mid+1;else h=mid;
      }
      const valid=qualifiedTrialPath(scan.Path);
      const expanded=['Path','ProcessPath','ScanType','Reason','SkipReason'].reduce((n,k)=>n+(scan[k]?.length??0),0);
      for(;l<windows.length&&windows[l].first<z;l++){
        const win=windows[l],x=win.spec;
        compared+=expanded+x.Label.length;
        check(++intersections<=100000&&compared<=67108864);
        if(!win.trusted)continue;
        win.all++;
        const Target=scan.Path===x.Target,Caller=scan.ProcessPath===x.Target,Folder=valid&&scan.Path.startsWith(x.Folder+'\\');
        if(!Target&&!Caller&&!Folder)continue;
        const left=Number(a>win.first?a-win.first:0n),right=Number((z<win.last?z:win.last)-win.first);
        win.items.push({left,right,scan,edge:{Ordinal:l+1,ScanId:scan.Id,Target,Caller,Folder,OverlapTicks:right-left}});
      }
    }
    for(const [i,win] of windows.entries()){
      const row=t.Windows[i],r=t.Trials[i],group=groups[r.SeriesId-1],items=win.items;
      for(const event of items)compare(t.Links[link++],event.edge);
      items.sort((a,b)=>a.left-b.left);
      function union(list){
        let max=0,total=0;
        for(const item of list)if(item.right>max){
          total+=item.right-Math.max(max,item.left);max=item.right;
        }
        return total;
      }
      const active=items.filter(v=>v.scan.State==='Measured'),skip=items.filter(v=>v.scan.State==='Skipped');
      const unknown=items.filter(v=>!['Measured','Skipped'].includes(v.scan.State));
      compare(row,{AllRequests:win.all,Related:items.length,Measured:active.length,Skipped:skip.length,Unknown:unknown.length,
        MeasuredSumTicks:active.reduce((a,v)=>a+v.right-v.left,0),MeasuredBusyTicks:union(active),SkippedBusyTicks:union(skip),UnknownBusyTicks:union(unknown)});
      for(const k of ['Target','Caller','Folder']){
        check(row[k+'Hits']===items.filter(v=>v.edge[k]).length&&row[k+'BusyTicks']===union(active.filter(v=>v.edge[k])));
      }
      check(r.Cycle===group.times.length+group.warm+1);
      if(r.Warmup){check(!group.times.length);group.warm++;continue;}
      group.times.push(row.CounterTicks);
      if(row.Coverage==='Covered'){
        group.covered++;group.requests+=items.length;group.total+=row.MeasuredBusyTicks;
        if(active.length)group.hits++;
        if(skip.length)group.skips++;
      }
    }
    check(link===t.Links.length);
    const rank=(times,pct=50)=>times.slice().sort((a,b)=>a-b)[Math.ceil(times.length*pct/100)-1];
    groups.forEach((g,i)=>{
      const v=g.times;
      check(v.length);
      compare(t.Summary[i],{SeriesId:i+1,Count:v.length,Warmups:g.warm,Covered:g.covered,FirstTicks:v[0],
        RepeatMedianTicks:v.length>1?rank(v.slice(1)):null,MedianTicks:rank(v),P95Ticks:rank(v,95),MeasuredWindows:g.hits,
        MeasuredBusyTicks:g.total,SkippedWindows:g.skips,RequestLinks:g.requests});
    });
  }
  function trialViews(data,target,table,scanDetail,navigate){
    const t=data.TrialLink,src=t.Source,log=t.Trials,items=t.Windows,requests=data.Scans;
    const run=r=>log[r.Ordinal-1],series=r=>t.Series[r.SeriesId-1].Label,phase=r=>run(r).Warmup?'Warm-up':'Measured';
    const name=r=>series(run(r)),timing=v=>v==null?'—':fmt(v/1e4,4)+' ms';
    const ticks=(title,key)=>col(title,key,timing,true,'',title+' (ticks)');
    const stamp=(title,key)=>col(title,r=>run(r)[key]);
    const yes=v=>v?'Yes':'No',state=r=>requests[r.ScanId-1].State;
    const open=r=>button('#'+r.Ordinal,()=>navigate('Matched scans',r.Ordinal),'link');
    function header(){
      const count=key=>t.Summary.reduce((n,r)=>n+r[key],0);
      main.append(el('div','metrics breakdown-metrics',
        kpi('Timed operations',fmt(count('Count')),fmt(count('Warmups'))+' warm-ups excluded','developer'),
        kpi('Within recording',fmt(count('Covered')),'Complete time windows','clock'),
        kpi('Measured overlap',timing(count('MeasuredBusyTicks')),count('MeasuredWindows')+' linked windows','timing','purple'),
        kpi('With skipped requests',fmt(count('SkippedWindows')),'Fully covered windows','activity')));
      const note=src.CountCheck+' · '+fmt(src.Listed)+' ranked requests · '+src.KnownFamilies+' reported categories.';
      const unsure=src.CountCheck!=='Reported counts match'||data.Queries[0].DuplicateStartWarnings>0;
      main.append(notice(note+(unsure?' Counts or warnings limit coverage. Treat related timings as lower bounds.':
        ' Only the supplied ranking is visible. Overlap cannot establish delay.'),unsure?'warn':'info'));
      if(items.some(r=>r.Coverage!=='Covered'))
        main.append(notice('Some wall-clock intervals fall outside the recording or disagree with the counter. Only fully covered intervals contribute to overlap totals.'));
    }
    function timings(){
      target.append(table('Operation series',t.Summary,[
        col('Series',series),numCol('Trials','Count'),ticks('First','FirstTicks'),ticks('Repeat P50','RepeatMedianTicks'),
        ticks('P50','MedianTicks'),ticks('P95','P95Ticks'),numCol('Warm-ups','Warmups'),numCol('Covered','Covered'),
        numCol('With measured','MeasuredWindows'),ticks('Measured union','MeasuredBusyTicks'),numCol('With skipped','SkippedWindows'),numCol('Links','RequestLinks')
      ],{sub:'Elapsed time comes from performance counters. First is the first measured trial. Repeat P50 excludes that trial. Timing summaries omit warm-ups.'}),
      table('Trial windows',items,[
        col('Trial','Ordinal',(_,r)=>open(r),true),col('Series',name),numCol('Cycle',r=>run(r).Cycle),col('Phase',phase),col('Coverage','Coverage',v=>tag(v,v==='Covered'?'info':'warn')),
        ticks('Elapsed','CounterTicks'),ticks('Measured union','MeasuredBusyTicks'),numCol('Related','Related'),numCol('Measured','Measured'),numCol('Skipped','Skipped'),numCol('Unknown','Unknown'),
        ticks('Measured sum','MeasuredSumTicks'),ticks('File union','TargetBusyTicks'),ticks('Caller union','CallerBusyTicks'),ticks('Folder union','FolderBusyTicks'),
        ticks('Skipped union','SkippedBusyTicks'),ticks('Unknown union','UnknownBusyTicks'),numCol('File hits','TargetHits'),numCol('Caller hits','CallerHits'),
        numCol('Folder hits','FolderHits'),numCol('All requests','AllRequests'),ticks('Wall','WallTicks'),ticks('Covered','CoveredTicks'),
        stamp('Start FILETIME','StartFileTime'),stamp('End FILETIME','EndFileTime'),numCol('Counter ticks',r=>run(r).ElapsedQpc),numCol('Exit',r=>run(r).ExitCode)
      ],{sub:'Select a trial to inspect matching requests. Each union counts overlapping time once. Scopes may overlap. All CSV time columns use 100 ns ticks, except the raw counter.',
        filters:[['Operation series',name],['Window coverage',r=>r.Coverage],['Trial phase',phase]],columnsLabel:'Trial columns',
        columnSets:{Summary:['Trial','Series','Cycle','Phase','Coverage','Elapsed','Measured union','Related','Skipped'],
          Scope:['Trial','Series','File hits','Caller hits','Folder hits','File union','Caller union','Folder union'],
          States:['Trial','Series','Measured','Skipped','Unknown','Measured sum','Measured union','Skipped union','Unknown union'],
          Clock:['Trial','Coverage','Wall','Covered','Counter ticks','Elapsed','Start FILETIME','End FILETIME','Exit']}}));
    }
    function plot(ordinal,rows){
      const trial=log[ordinal-1],win=items[ordinal-1],start=BigInt(trial.StartFileTime),cap=32;
      const ordered=rows.map(hit=>{
        const scan=requests[hit.ScanId-1];
        const from=Math.max(0,Number(BigInt(scan.StartFileTime)-start));
        return {hit,from,until:from+hit.OverlapTicks};
      }).sort((a,b)=>a.from-b.from||a.until-b.until);
      const chart=svg('svg',{viewBox:'0 0 760 '+(22*Math.min(ordered.length,cap)+8),class:'trial-lanes',role:'img',
        'aria-label':'Request intersections for trial '+ordinal});
      for(const [j,v] of ordered.slice(0,cap).entries()){
        const shade=state(v.hit)==='Measured'?'var(--c1)':state(v.hit)==='Skipped'?'var(--c4)':'var(--c6)';
        const x=760*v.from/win.WallTicks;
        const bar=svg('rect',{x,y:22*j+5,width:Math.max(.5,760*(v.until-v.from)/win.WallTicks),height:17,rx:2,fill:shade});
        const title=svg('title',{});
        title.textContent='Scan '+v.hit.ScanId+' · '+state(v.hit)+' · '+timing(v.hit.OverlapTicks);
        bar.append(title);chart.append(bar);
      }
      return el('div','trial-chart',chart,el('div','trial-scale',el('span','','0 ms'),el('span','',timing(win.WallTicks))),
        hint('Wall-clock intervals clipped to this trial. Blue marks measured requests, gold skipped and grey unresolved.'+
        (ordered.length>cap?' Chart shows the first '+cap+' matches. The table includes them all.':'')));
    }
    function matches(ordinal){
      const selected=items[ordinal-1],rows=ordinal?t.Links.filter(r=>r.Ordinal===ordinal):t.Links;
      const picker=select('Selected trial',[[0,'All trials'],...items.map(r=>[r.Ordinal,'#'+r.Ordinal+' · '+name(r)+' · '+phase(r)])],ordinal,v=>navigate('Matched scans',Number(v)));
      const intro=panel(head(ordinal?'Trial '+ordinal+' · '+name(selected):'Linked requests',
        'A request can intersect several trial windows. Use the scan number to inspect its original interval.',picker));
      if(selected){
        const note=selected.Coverage==='Clock mismatch'?'No matching claims for a trial with inconsistent clocks.':
          selected.Coverage==='Outside'?'This trial is outside the recording.':'No related requests in the supplied ranking.';
        intro.append(body(el('div','actions',tag(selected.Coverage),tag('Elapsed '+timing(selected.CounterTicks)),
          tag('Measured union '+timing(selected.MeasuredBusyTicks))),rows.length?plot(ordinal,rows):hint(note)));
      }
      target.append(intro,table('Trial matches',rows,[
        numCol('Trial','Ordinal'),col('Series',name),col('Scan','ScanId',v=>button('Scan '+v,()=>scanDetail(requests[v-1]),'link'),true),
        col('State',state,v=>tag(v,v==='Measured'?'info':'warn')),ticks('Overlap','OverlapTicks'),col('File','Target',yes),
        col('Caller','Caller',yes),col('Folder','Folder',yes),col('Type',r=>requests[r.ScanId-1].ScanType),
        col('Reason',r=>requests[r.ScanId-1].Reason),col('Skip reason',r=>requests[r.ScanId-1].SkipReason),
        col('Path',r=>requests[r.ScanId-1].Path,null,false,'path'),
        col('Process',r=>requests[r.ScanId-1].ProcessPath,null,false,'path')
      ],{filters:[['Request state',state],['Series name',name]],sub:'File and caller use the exact target path. Folder matches strict descendants of the selected workload directory. Filters change the table and CSV only.'}));
    }
    function source(){
      target.append(panel(head('Trial log','The computer name and target hashes are supplied by the trial log. A common time and path cannot prove the source host.'),
        body(descriptions([['Input',src.FileName],['Bytes',fmt(src.Bytes)],['SHA-256',src.Sha256],['Computer',src.ComputerName],
          ['Frequency',fmt(src.Frequency)+' Hz'],['Ranking length',fmt(src.Listed)],['Reported counts',fmt(src.ReportedCount)],['Count check',src.CountCheck]]))),
        table('Trial sources',t.Series,[numCol('ID','Id'),col('Series','Label'),col('Target','Target',null,false,'path'),col('Folder','Folder',null,false,'path'),
          col('Target SHA-256','Sha256')],{sub:'The folder may be separate from the target, such as a package output directory. Paths are compared as exact text.'}));
    }
    return {header,timings,matches,source};
  }
