  function resourceEvidence(r,stamp,count) {
    const a=r.ResourceActivity;
    if(!a||r.ReportMetadata.Redacted) return;
    const valid=fmt(a.CpuReadings)+(a.CpuReadings===1?' valid CPU reading':' valid CPU readings');
    const chart=fmt(count)+(count===1?' chart point':' chart points');
    const join=(label,left,right)=>{
      const p=r.ScanProfile,step=number(r.ReportMetadata.SampleIntervalSeconds);
      if(!r.TraceLink||!arr(p?.Rows).length||p.Clock!=='Trace start'||!step||step<1||step>300||
        number(p.StartUnixMs)==null||!(number(p.SpanMs)>0)||number(left)==null||number(right)==null) return;
      const fraction=(number(p.StartRemainderTicks)??0)/10000;
      const lo=Math.max(0,left-p.StartUnixMs-fraction-500*step);
      const hi=Math.min(p.SpanMs,right-p.StartUnixMs-fraction+500*step);
      if(lo>=hi||right-p.StartUnixMs<fraction||left-p.StartUnixMs-fraction>=p.SpanMs) return;
      return button(label,()=>go('timing',{fromMs:lo,toMs:hi}),'','timing');
    };
    const peakButton=join('Scans around CPU peak',a.PeakAtMs,a.PeakAtMs);
    const quantile='Median '+unit(a.CpuP50,'%')+' · P95 '+unit(a.CpuP95,'%');
    const stats=el('div','run-times',tag(fmt(a.AboveCount)+' at or above '+percent(a.Threshold),a.AboveCount?'warn':'info'),
      tag(fmt(a.RepeatedWindows)+' repeated windows'),tag(fmt(a.Gaps)+' gaps'),tag(fmt(a.MissingCpu)+' missing CPU values'));
    main.append(panel(head('Sampling quality',valid+' · '+chart+' · '+quantile,peakButton),body(stats,
      hint('Each valid reading counts once. Percentiles use the nearest rank.'+(peakButton?' The scan interval extends half a sampling period either side of the peak.':'')+
        (a.PeakAtMs!=null?' Peak observed at '+stamp(a.PeakAtMs)+'.':'')))));
    if(a.Malformed||a.OutOfOrder||a.UnknownCadence) main.append(notice(
      fmt(a.Malformed)+' malformed records · '+fmt(a.OutOfOrder)+' repeated or reversed times · '+fmt(a.UnknownCadence)+' with unknown cadence. A break ends the current window.'));
    const cpuCol=(title,key)=>col(title,key,v=>unit(v,'%'),true,'',title+' (%)');
    const kind=w=>w.Readings===1?'Single reading':'Repeated readings';
    const when=t=>number(t)!=null&&Math.abs(t)<=8640000000000000?stamp(t):'—';
    function inspect(w) {
      detail('CPU peak · '+unit(w.PeakCpu,'%'),
        group('Original readings',descriptions([
          ['First',when(w.StartMs)],['Last',when(w.EndMs)],['Elapsed span',duration(w.SpanMs)],
          ['Readings',fmt(w.Readings)],['Mean CPU',unit(w.MeanCpu,'%')],['Threshold',unit(a.Threshold,'%')]
        ])),
        group('At the peak',descriptions([['Time',when(w.PeakAtMs)],['Host CPU',unit(w.HostAtPeak,'%')],
          ['Antivirus engine',unit(w.EngineAtPeak,'%')],['Defender working set',unit(w.MiBAtPeak,'MiB')],['Defender I/O',unit(w.IoAtPeak,'MiB/s')]])),
        hint('The span runs from the first high reading to the last. Load between observations is unknown.'),
        join('Review scans in this window',w.StartMs,w.EndMs));
    }
    if(arr(a.Windows).length) main.append(grid('High CPU windows',arr(a.Windows),[
      openCol('Peak observed',w=>when(w.PeakAtMs),inspect),col('Type',kind),cpuCol('Peak','PeakCpu'),cpuCol('Mean','MeanCpu'),
      numCol('Readings','Readings'),timeCol('Span','SpanMs'),cpuCol('Host at peak','HostAtPeak'),cpuCol('Engine at peak','EngineAtPeak')
    ],{sort:2,size:6,filters:[['Window types',kind]],sub:'Original measurements across this report. A gap longer than 1.5 sampling periods ends a window.'+
      (a.OmittedWindows?' Showing the 250 highest peaks. '+fmt(a.OmittedWindows)+' windows omitted.':'')}));
    if(arr(a.Groups).length) main.append(grid('Workload group summary',arr(a.Groups),[
      col('Group','Group'),numCol('CPU readings','CpuSamples'),cpuCol('Mean CPU','CpuMean'),cpuCol('Peak CPU','CpuPeak'),
      numCol('Mean MiB','MiBMean'),numCol('Peak MiB','MiBPeak'),numCol('Mean MiB/s','IoMiBsMean'),numCol('Peak MiB/s','IoMiBsPeak')
    ],{sort:2,sub:'Means use only readings where a group and its counter were present. Process groups are based on names.'}));
  }

  function cpuGateNote(pressure) {
    const ge='\u2265',dot=' \u00b7 ',cores=v=>fmt(v,3)+(v===1?' core':' cores');
    const coverage=pressure.CoverageMet===false&&pressure.CoveragePct===70?'just under 70%':percent(pressure.CoveragePct);
    const mean=number(pressure.MeanThreshold)??15,peak=number(pressure.PeakThreshold)??30;
    const count=number(pressure.Cores),meanCores=number(pressure.MeanThresholdCores),peakCores=number(pressure.PeakThresholdCores);
    let note='CPU evidence'+dot+text(pressure.Status)+dot+coverage+' sample coverage. Review requires 3 readings, 70% coverage and ';
    if(count==null||count<1||meanCores==null||peakCores==null) return note+'mean '+ge+mean+'% or peak '+ge+peak+'%.';
    note+='a Defender mean of '+ge+mean+'% or '+ge+cores(meanCores)+', or a peak of '+ge+peak+'% or '+ge+cores(peakCores)+
      ' on '+fmt(count)+' logical processors. The core rule keeps a few busy cores on a large host from being hidden by the machine-wide percentage.';
    const used=[['mean',number(pressure.DefenderCpuMeanCores)],['peak',number(pressure.DefenderCpuPeakCores)]].filter(x=>x[1]!=null);
    if(used.length) note+=' Measured '+used.map(x=>x[0]+' '+cores(x[1])).join(', ')+'.';
    return note;
  }

  function resources(r,opts={}) {
    if((r.StationTiming||r.ReportMetadata.Kind==='WorkstationHistory')&&!validStationTiming(r)){
      main.append(notice('Invalid workstation history. Check sample order and counter intervals.','bad'));
      return;
    }
    const m=r.ReportMetadata,s=r.ResourceSummary||{},pressure=r.ResourcePressure;
    const all=arr(r.ResourceSamples).filter(p=>number(p.AtMs)!=null && Math.abs(p.AtMs)<=8640000000000000).sort((a,b)=>a.AtMs-b.AtMs);
    const stamp=t=>number(t)==null||Math.abs(t)>8640000000000000?'—':
      m.Redacted?'+'+duration(t):new Date(t).toISOString().replace('T',' ').slice(0,19)+' UTC';
    if(payload.LiveRefreshSeconds && reports.length===1 && all.length) {
      const rate=payload.LiveRefreshSeconds;
      const toggle=button('Pause live updates',()=>{
        if(refreshTimer){stopRefresh();toggle.textContent='Resume live updates';} else location.reload();
      });
      const fresh=Math.abs(Date.now()-all.at(-1).AtMs)<Math.max(30000,rate*3000);
      if(fresh&&!opts.paused) refreshTimer=setTimeout(()=>location.reload(),rate*1000);
      else toggle.textContent=fresh?'Resume live updates':'Reload';
      main.append(panel(head(refreshTimer?'Live · updating every '+rate+' s':'Updates stopped','Last reading · '+stamp(all.at(-1).AtMs),toggle)));
    }
    const work=r.WorkloadMeasurement;
    if(work) {
      const stats=elapsedStats(work.ElapsedMs);
      const identity=Number.isSafeInteger(m.InputCount)&&m.InputCount>0?fmt(m.InputCount)+(m.InputCount===1?' declared input file':' declared input files'):'Inputs not recorded';
      const warmup=fmt(work.Warmup)+(work.Warmup===1?' warm-up run excluded':' warm-up runs excluded');
      const info=[warmup,identity,'Capture · '+trialCapture(m),m.PowerShellVersion?'PowerShell '+text(m.PowerShellVersion):null].filter(Boolean).join(' · ');
      if(stats) main.append(panel(head(text(m.WorkloadId)+' · '+duration(stats.median)+' median',info),
        body(el('div','run-times',...work.ElapsedMs.map((v,i)=>tag((i+1)+' · '+duration(v)))),
          hint('Range '+duration(stats.min)+' to '+duration(stats.max)+' · P95 '+duration(stats.p95)+' · Median absolute deviation '+duration(stats.mad)),
          hint('Open a baseline in Compare runs for verification.'))));
      else main.append(notice('Invalid elapsed times. A workload report requires 3 to 100 positive, finite measurements.','bad'));
    }
    showDefenderVersions(r);
    if(!all.length){main.append(empty('No readings fell inside this recording. Short workloads can finish between samples.'));return;}
    const mac=all.some(p=>p.CounterSource==='macOS top / ps');
    const windows=all.some(p=>p.CounterSource==='Windows process deltas');
    const modes=['CPU','RAM','I/O'];
    if(all.some(p=>number(p.HostRam)!=null))modes.splice(2,0,'Host RAM');
    const peak=all.reduce((a,p)=>Math.max(a,number(p.DefenderCpuPeak)??number(p.DefenderCpu)??-1),-1);
    main.append(el('div','metrics',
      kpi('Defender CPU',percent(s.DefenderCpuMean),fmt(s.DefenderCpuSamples)+(s.DefenderCpuSamples===1?' usable reading':' usable readings'),'resources'),
      kpi('Peak CPU',peak<0?'—':percent(peak),'Defender · host capacity','activity','purple'),
      kpi('Working set',unit(s.DefenderMiBMean,'MiB'),'Defender · mean','device'),
      kpi('I/O throughput',unit(s.DefenderIoMiBsMean,'MiB/s'),'Defender · mean reads + writes','impact','ok')));
    if(windows)main.append(panel(head('Windows counter intervals','Processor, idle and process readings use the same pair of snapshots.'),
      body(hint('Host CPU uses time outside the idle process. Processes are matched by name, ID and start time. A gap means that a pair was missing or unusable. Private memory excludes shared pages. CPU outside the observed processes stays unassigned.'))));
    if(mac)main.append(panel(head('macOS counter sources','Host CPU and physical memory come from the final top frame.'),
      body(hint('Defender CPU uses accumulated process time over the measured interval. Working set is the sum of resident sizes, which can include shared pages. Process gaps include other applications. A blank reading means the counter could not be verified.'))));
    if(pressure) main.append(notice(cpuGateNote(pressure),'info'));
    resourceEvidence(r,stamp,all.length);
    const scans=arr(r.TopScanContexts).filter(p=>measuredContext(p)&&number(p.StartUnixMs)!=null);
    const holder=el('div','chart-zone'),legend=el('div','run-times'),cursor=el('input','scrub'),value=el('div','readings');
    cursor.type='range';cursor.min=0;cursor.setAttribute('aria-label','Inspect sample');
    const captured=el('div','comparison'),table=el('div','comparison');
    let minutes=0,mode='CPU',points=[],index=0;
    const options=[[0,'Full window'],[15,'15 minutes'],[60,'1 hour'],[360,'6 hours'],[1440,'24 hours'],[10080,'7 days']];
    main.append(panel(head('Resource timeline','Select a point or use the slider. Gaps indicate missing readings.',
      select('Time window',options,0,v=>{minutes=+v;draw();})),body(
      el('div','plot-tools',segments('Metric',modes,mode,v=>{mode=v;draw();}),legend),holder,cursor,value,
      hint(scans.length?'Amber ticks mark measured scan starts on the same clock. Coincidence alone cannot establish cause.':'No timed scan contexts available for this window.'),
      all[0].Readings?hint(r.ResourceActivity||m.OriginalReadingSummary?'Points show averages within chart buckets. The cards use the original readings.':'This older report uses bucket averages for summary means. The peak card uses individual readings.'):null)),captured,table);
    if(r.StationTiming)stationAlignment(r,at=>{
      if(!points.some(p=>p.AtMs===at)){
        const windowPicker=main.querySelector('select[aria-label="Time window"]');
        if(windowPicker)windowPicker.value='0';
        minutes=0;draw();
      }
      const i=points.findIndex(p=>p.AtMs===at);
      if(i<0)return;
      cursor.value=i;
      cursor.oninput();
      cursor.focus({preventScroll:true});
      cursor.scrollIntoView({block:'center'});
    });
    function draw() {
      const end=all.at(-1).AtMs,start=end-minutes*60000;
      points=all.filter(p=>!minutes||p.AtMs>=start);
      const lo=points[0].AtMs,span=Math.max(1,end-lo),x=t=>10+980*(t-lo)/span;
      const keys=mode==='CPU'?[2,0,1]:mode==='RAM'?[3]:mode==='Host RAM'?[4]:[5];
      const colours=mode==='CPU'?['var(--c6)','var(--c1)','var(--c2)']:['var(--c1)'];
      const high=mode==='CPU'||mode==='Host RAM'?100:points.reduce((high,p)=>Math.max(high,number(p[metrics[keys[0]][0]])||0),1);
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
        if(number(p.ObserverCpu)!=null)value.append(el('span','','Sampler CPU ',el('b','',percent(p.ObserverCpu))));
        if(p.CounterSource==='Windows process deltas')value.append(
          el('span','','Private memory ',el('b','',unit(p.DefenderPrivateMiB,'MiB'))),
          el('span','','Unassigned CPU ',el('b','',percent(p.UnassignedCpu))),
          ...(p.CpuConflict?[tag('CPU counters disagree','warn')]:[]));
        if(p.CounterSource==='macOS top / ps'||p.CounterSource==='Windows process deltas')value.append(el('span','','Process interval ',el('b','',duration(p.CounterElapsedMs))),
          el('span','','Process pairs ',el('b','',fmt(p.ProcessPairs))),el('span','','Gaps ',el('b','',fmt(p.ProcessGaps))));
        const near=active.filter(s=>Math.abs(s.StartUnixMs-p.AtMs)<=cadence/2);
        if(near.length) value.append(button(fmt(near.length)+(near.length===1?' nearby scan':' nearby scans'),()=>detail('Nearby scan starts',...near.map(row=>button(file(row.TargetPath)+' · '+duration(row.DurationMs),()=>showScan(row),'link'))),'link'));
        for(const node of captured.children)node.dispose?.();
        captured.replaceChildren();
        const processCols=[pctCol('CPU','Cpu'),numCol('Working set MiB','MiB'),numCol('I/O MiB/s','IoMiBs')];
        if(p.CounterSource==='Windows process deltas')processCols.push(numCol('Private MiB','PrivateMiB'));
        if(arr(p.Groups).length) captured.append(grid('Workload groups at selected time',p.Groups,[col('Group','Group'),numCol('Processes','Count'),...processCols],{compact:true,sort:2}));
        if(arr(p.Processes).length) captured.append(grid('Process families at selected time',p.Processes,[
          col('Name','Name'),col('Group','Group'),numCol('Instances','Count'),...processCols
        ],{sort:3,filters:[['Process groups',r=>r.Group]],sub:'All reported instances grouped by process name. Names do not establish which executable started a process.'}));
        if(arr(p.Top).length) captured.append(grid('Top active processes',p.Top,[col('Name','Name'),col('Group','Group'),...processCols.slice(0,3)],{compact:true,sort:2}));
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
      const columns=[col('Time',p=>stamp(p.AtMs)),...metrics.map(([key,label,u])=>numCol(label+' '+u,key)),
        numCol('Peak CPU %','DefenderCpuPeak'),numCol('Readings','Readings'),numCol('Valid CPU','DefenderCpuSamples')];
      if(points.some(p=>number(p.ObserverCpu)!=null))columns.push(pctCol('Sampler CPU','ObserverCpu'));
      if(mac||windows)columns.push(col('Source','CounterSource'),timeCol('Counter interval','CounterElapsedMs'),
        numCol('Process pairs','ProcessPairs'),numCol('Process gaps','ProcessGaps'));
      if(windows)columns.push(numCol('Private MiB','DefenderPrivateMiB'),pctCol('Unassigned CPU','UnassignedCpu'),
        col('CPU conflict',r=>r.CpuConflict===true?'Yes':r.CpuConflict===false?'No':'Unknown'),
        numCol('Instances started','InstanceStarts'),numCol('Instances ended','InstanceStops'),numCol('Reused IDs','ReusedIds'),
        numCol('CPU resets','CpuResets'),numCol('I/O resets','IoResets'));
      table.replaceChildren(grid('Resource samples',points,columns,{sub:'The CSV includes every filtered point in this time window.'}));
      if(active.length) table.append(grid('Timed scans',active,[col('Start',s=>stamp(s.StartUnixMs)),openCol('File','TargetPath',showScan,'path'),col('Process','ProcessPath'),timeCol('Time','DurationMs')],{sort:3}));
    }
    draw();
  }
