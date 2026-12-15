  // The trace uses integer 100 ns units internally. A sweep groups simultaneous
  // ends and starts before measuring the next half-open interval.
  const scanTicks=ms=>number(ms)==null?null:Math.round(ms*10000);
  const scanMs=t=>t==null?null:t/10000;
  const scanLabel=ms=>number(ms)==null?'—':ms>=1000?duration(ms):fmt(ms,4)+' ms';
  function intervalStats(items) {
    const samples=[],edges=new Map();
    let sum=0,active=0,prior=0,peak=0,busy=0,overlap=0,timed=0;
    for(const row of items) {
      sum+=row.length;
      samples.push(row.length);
      if(row.start==null) continue;
      timed++;
      edges.set(row.start,(edges.get(row.start)||0)+1);
      const end=row.start+row.length;
      edges.set(end,(edges.get(end)||0)-1);
    }
    const bands=[];
    for(const t of [...edges.keys()].sort((a,b)=>a-b)) {
      if(active>0) {
        busy+=t-prior;
        bands.push({from:prior,to:t,n:active});
      }
      if(active>1) overlap+=t-prior;
      active+=edges.get(t);
      peak=Math.max(peak,active);
      prior=t;
    }
    samples.sort((a,b)=>a-b);
    const count=samples.length;
    const quantile=q=>count?scanMs(samples[Math.ceil(count*q)-1]):null;
    return {count,timed,bands,peak:timed?peak:null,total:count?scanMs(sum):null,
      busy:timed?scanMs(busy):null,overlap:timed?scanMs(overlap):null,
      mean:count?scanMs(sum/count):null,p50:quantile(.5),p95:quantile(.95),p99:quantile(.99),max:quantile(1)};
  }
  function platformReplay(report) {
    const source=report.TraceLink?.ReplaySource??report.SourceInfo;
    return source?.Reader==='Platform'?source:null;
  }
  function hasScanTiming(report) {
    return !!(report.ScanProfile?.Rows?.length || (platformReplay(report)&&Array.isArray(report.ScanProfile?.Rows)));
  }
  function replayIdentityColumns() {
    return [col('PID source','PidSource'),col('Reported caller','CallerIdToken'),
      numCol('Target PID','ScannedProcessId'),numCol('Thread ID','ThreadId')];
  }
  function scanTiming(report,opts={}) {
    const p=report.ScanProfile,source=arr(p.Rows);
    const ranks=new Set(arr(report.LoadReplay?.Matches).map(hit=>hit.Rank));
    const generated=opts.generated===true&&ranks.size>0;
    const rows=generated?source.filter((r,i)=>ranks.has(i+1)):source;
    const valid=rows.filter(measuredScan)
      .map(row=>({row,start:scanTicks(row.OffsetMs),length:scanTicks(row.DurationMs)}));
    const excluded=rows.filter(r=>!measuredScan(r));
    const skipped=excluded.filter(r=>r.State==='Skipped').length;
    const recorded=intervalStats(valid);
    let start=0,end=scanTicks(p.SpanMs)||0;
    for(const item of valid) if(item.start!=null) {
      start=Math.min(start,item.start);
      end=Math.max(end,item.start+item.length);
    }
    const summary=el('section','timing-summary');
    summary.setAttribute('aria-label','Scan timing summary');
    summary.setAttribute('aria-live','polite');
    const dist=el('div',''),plot=el('div','time-plot'),guide=el('div','time-guide');
    const error=el('div','notice bad');
    error.setAttribute('role','alert');
    error.hidden=true;
    const method=el('span','timing-method',p.Clock==='Trace start'?'Offsets from trace start':'Offsets from the first observed scan');
    const bounds=()=>fmt(scanMs(start),4)+' – '+fmt(scanMs(end),4)+' ms';
    let windowStart=start,windowEnd=end,current=valid;
    function control(label) {
      const field=el('input');
      field.type='number'; field.step='any';
      field.setAttribute('aria-label','Window '+label+' in ms');
      return field;
    }
    const a=control('start'),b=control('end');
    const reset=button('Full recording',()=>apply(start,end),'link');
    function apply(lo,hi) {
      if(!Number.isFinite(lo)||!Number.isFinite(hi)||lo<start||hi>end||lo>=hi) {
        error.textContent='Choose a start before the end within '+bounds()+'.';
        error.hidden=false;
        return;
      }
      windowStart=lo;
      windowEnd=hi;
      error.hidden=true;
      a.value=String(scanMs(lo));b.value=String(scanMs(hi));
      const full=lo===start&&hi===end;
      current=full?valid:[];
      if(!full) for(const {row,start:s,length} of valid) {
        if(s==null||s>=hi||s+length<=lo) continue;
        const clipped=Math.max(lo,s);
        current.push({row,start:clipped,length:Math.min(hi,s+length)-clipped});
      }
      const stats=full?recorded:intervalStats(current);
      showMetrics(stats,full);
      drawChart(stats,lo,hi);
      drawCounters(lo,hi);
      drawGroups();
    }
    const windowForm=el('div','window-controls',
      el('label','',el('span','','Start (ms)'),a),el('label','',el('span','','End (ms)'),b),
      button('Apply interval',()=>apply(scanTicks(a.valueAsNumber),scanTicks(b.valueAsNumber)),'primary'),reset);
    windowForm.onkeydown=e=>{if(e.key==='Enter'&&e.target.tagName==='INPUT') windowForm.querySelector('button').click();};
    const m=report.ReportMetadata,link=report.TraceLink;
    const origin=number(p.StartUnixMs),traceClock=p.Clock==='Trace start'&&origin!=null;
    const onTrace=t=>scanTicks(t-origin)-(number(p.StartRemainderTicks)??0);
    const aligned=el('section','aligned');
    aligned.setAttribute('aria-label','Aligned counters');
    aligned.setAttribute('aria-live','polite');
    const onClock=traceClock?arr(report.ResourceSamples)
      .filter(s=>number(s.AtMs)!=null)
      .map(s=>({at:onTrace(s.AtMs),sample:s}))
      .filter(v=>v.at>=start&&v.at<end):[];
    const outside=traceClock?arr(report.ResourceSamples).length-onClock.length:0;
    function windowButton(label,first,last) {
      if(!traceClock||number(first)==null||number(last)==null) return;
      const lo=Math.max(start,onTrace(first)),hi=Math.min(end,onTrace(last));
      if(lo>=hi) return;
      const control=button(label,()=>apply(lo,hi));
      control.title='Limit to the captured part of '+fmt(scanMs(onTrace(first)),4)+' to '+fmt(scanMs(onTrace(last)),4)+' ms';
      windowForm.append(control);
    }
    const requested=number(m.RecordingStartUnixMs);
    if(requested!=null&&number(m.RecordDuration)>0) windowButton('Requested interval',requested,requested+1000*m.RecordDuration);
    windowButton('Workload interval',report.LoadEvidence?.StartMs,report.LoadEvidence?.EndMs);
    if(ranks.size) windowForm.append(button(generated?'All scans':'Generated files',()=>go('timing',{generated:!generated}),'link'));
    function showLink() {
      detail('Evidence link',group('Recording identity',descriptions([
        ['Method',link.Method],['Recording SHA-256',link.RecordingSha256],['Matched ranks',link.MatchedRanks],
        ['Audit SHA-256',link.AuditSha256],['Replay SHA-256',link.ReplaySha256],
        ['Replay scan limit',fmt(link.ReplayScanLimit)],['Minimum duration',scanLabel(link.ReplayMinDurationMs)]])),
        group('Offsets from the trace start',descriptions([
          ['Trace span',scanLabel(link.TraceSpanMs)],['Requested start',scanLabel(link.RequestedStartMs)],['Requested end',scanLabel(link.RequestedEndMs)],
          ['Workload start',scanLabel(link.WorkloadStartMs)],['Workload end',scanLabel(link.WorkloadEndMs)],
          ['Readings in trace',fmt(link.SamplesInTrace)],['Outside',fmt(link.SamplesOutside)]])),
        hint('Hashes identify the input files. They cannot establish who created them. The original audit supplies the ranked tables, counters and workload. Scan timing uses the replay.'));
    }
    function drawCounters(lo,hi) {
      aligned.replaceChildren();
      if(!traceClock||!arr(report.ResourceSamples).length) return;
      const rows=onClock.filter(v=>v.at>=lo&&v.at<hi);
      if(!rows.length) {
        aligned.append(hint('No counter readings in this selection.'));
        return;
      }
      const series=[['DefenderCpu','Defender','var(--c5)'],['HostCpu','Host','var(--c6)']];
      const captions=el('div','time-legend');
      const graph=svg('svg',{viewBox:'0 0 1008 65',role:'img','aria-label':'CPU samples on the scan clock, from zero to one hundred percent',preserveAspectRatio:'none'});
      for(const y of [5,32.5,60]) graph.append(svg('path',{d:'M0 '+y+'H1008',stroke:'var(--border)','stroke-dasharray':'3 4'}));
      for(const [key,name,colour] of series) {
        const points=rows.filter(v=>number(v.sample[key])!=null&&v.sample[key]>=0&&v.sample[key]<=100);
        const mean=points.length?points.reduce((s,v)=>s+v.sample[key],0)/points.length:null;
        const dot=el('i','swatch');dot.style.background=colour;
        captions.append(el('span','label',dot,name+' CPU '+percent(mean)+' mean ('+fmt(points.length)+')'));
        // A path of separate marks preserves gaps, with no interpolation.
        if(points.length) graph.append(svg('path',{d:points.map(v=>'M'+(1008*(v.at-lo)/(hi-lo)).toFixed(2)+' '+(60-.55*v.sample[key]).toFixed(2)+'h.1').join(' '),
          stroke:colour,'stroke-linecap':'round','stroke-width':6,'vector-effect':'non-scaling-stroke'}));
      }
      captions.append(el('span','time-tip',fmt(rows.length)+' readings'+(outside?' · '+fmt(outside)+' outside trace':'')));
      aligned.append(captions,graph,hint('CPU samples use the same time axis, from 0 to 100% of host capacity. Gaps are unmeasured. Coincidence alone cannot establish cause.'));
    }
    function showMetrics(stats,full) {
      const label=full?fmt(skipped)+' skipped · '+fmt(excluded.length-skipped)+' unknown':'Intervals clipped to selection';
      const nontimed=stats.count-stats.timed;
      summary.replaceChildren(
        el('div','line timing-caption',el('strong','',fmt(stats.count)+' measured · '+label),
          tag(generated?'Generated files only · '+fmt(rows.length)+' of '+fmt(source.length)+' rows':
            text(p.Coverage)+(number(p.ReportedTotal)!=null?' · '+fmt(rows.length)+' of '+fmt(p.ReportedTotal):''),
          p.Coverage==='All reported rows'?'ok':'warn')),
        el('div','metrics',
          kpi('Active scan time',scanLabel(stats.busy),fmt(stats.timed)+' timed records','clock'),
          kpi('Summed time',scanLabel(stats.total),'Includes simultaneous scans','activity'),
          kpi('Overlap',scanLabel(stats.overlap),stats.peak==null?'No clock reference':fmt(stats.peak)+' at peak','map','purple'),
          kpi('95th percentile',scanLabel(stats.p95),'Median '+scanLabel(stats.p50)+' · P99 '+scanLabel(stats.p99),'impact')));
      if(nontimed) summary.append(notice(fmt(nontimed)+' measured rows lack a start. They contribute to totals and quantiles only.','info'));
    }
    function drawChart(stats,lo,hi) {
      plot.replaceChildren();
      guide.replaceChildren();
      if(!stats.timed||!(hi>lo)) {
        plot.append(empty('No timed scan intervals in this selection.'));
        return;
      }
      // The tallest point in each time slice preserves short peaks. Width
      // encodes elapsed time. The filled strip below measures actual overlap.
      const bins=Array.from({length:84},(_,i)=>({x:lo+(hi-lo)*i/84,z:lo+(hi-lo)*(i+1)/84,peak:0,busy:0,multi:0}));
      let j=0;
      for(const band of stats.bands) {
        while(j<83&&bins[j].z<=band.from) j++;
        for(let i=j;i<bins.length&&bins[i].x<band.to;i++) {
          const bucket=bins[i];
          const delta=Math.min(band.to,bucket.z)-Math.max(band.from,bucket.x);
          if(delta<=0) continue;
          bucket.peak=Math.max(bucket.peak,band.n);
          bucket.busy+=delta;
          if(band.n>1) bucket.multi+=delta;
        }
      }
      const max=Math.max(1,stats.peak);
      const graph=svg('svg',{viewBox:'0 0 1008 146',role:'img','aria-label':'Peak concurrent scans and active time by interval',preserveAspectRatio:'none'});
      for(let n=0;n<4;n++) graph.append(svg('path',{d:'M0 '+(6+n*34)+'H1008',stroke:'var(--border)','stroke-dasharray':'3 4'}));
      const tip=el('span','time-tip','Select a bar to inspect its interval.');
      const pin=svg('rect',{x:0,y:0,width:12,height:141,fill:'var(--tint)',opacity:'0','pointer-events':'none'});
      graph.append(pin);
      bins.forEach((v,i)=>{
        const x=i*12;
        const h=v.peak*102/max;
        if(h) graph.append(svg('rect',{x:x+1,y:108-h,width:10,height:h,rx:2,fill:'var(--c1)'}));
        graph.append(svg('rect',{x:x+1,y:120,width:10,height:18,rx:1,fill:'var(--line)'}));
        if(v.busy) graph.append(svg('rect',{x:x+1,y:138-18*v.busy/(v.z-v.x),width:10,height:18*v.busy/(v.z-v.x),rx:1,fill:'var(--c2)'}));
        if(v.multi) graph.append(svg('rect',{x:x+1,y:138-18*v.multi/(v.z-v.x),width:10,height:18*v.multi/(v.z-v.x),rx:1,fill:'var(--c3)'}));
        const hit=svg('rect',{x,y:0,width:12,height:145,fill:'transparent',class:'interval-hit'});
        const loTick=Math.max(lo,Math.round(v.x)),hiTick=Math.min(hi,Math.round(v.z));
        hit.onpointerenter=()=>{
          pin.setAttribute('x',x);
          pin.setAttribute('opacity','1');
          tip.textContent=scanLabel(scanMs(loTick))+' – '+scanLabel(scanMs(hiTick))+' · Peak '+v.peak+' · '+scanLabel(scanMs(v.busy))+' active';
        };
        hit.onclick=()=>{ if(hiTick>loTick) apply(loTick,hiTick); };
        graph.append(hit);
      });
      const keys=['Peak scans','One active','Overlapping'].map((name,i)=>{
        const dot=el('i','swatch');dot.style.background='var(--c'+(i+1)+')';
        return el('span','label',dot,name);
      });
      plot.append(el('div','time-legend',...keys,tip),graph,el('div','line',hint(scanLabel(scanMs(lo))),method,hint(scanLabel(scanMs(hi)))));
      guide.append(hint('Each column shows the peak number of scans. The strip shows the share of the interval with active scans. Select a range to clip durations at both boundaries.'));
    }

    const metadata=platformReplay(report),platform=!!metadata;
    const duplicateStarts=link?m.ReplayDuplicateStartWarnings:m.DuplicateStartWarnings;
    const identityCols=()=>[...replayIdentityColumns(),col('Scan reason','Reason')];
    function sourceDialog(){
      detail('Replay source',group('Recording',descriptions([
        ['File',metadata.Name],['ETL SHA-256',metadata.Sha256],['Duplicate starts',duplicateStarts],
        ['Requested scans',p.RequestedLimit],['Rank limit',link?link.ReplayTopN:m.TopN],['Minimum duration',scanLabel(link?link.ReplayMinDurationMs:m.MinDurationMs)]
      ])),group('Microsoft platform',descriptions([
        ['Reader version',metadata.ReaderVersion],['Reader SHA-256',metadata.ReaderSha256]
      ])),hint('Digests describe the input and reader at import. Compare them with local originals to verify a supplied report.'));
    }
    function identities() {
      // Keep the original one-based replay rank through filtering, sorting,
      // inspection and CSV export. The audit has an independent ranking.
      const shown=[];
      source.forEach((row,i)=>{
        if(!generated||ranks.has(i+1))shown.push({...row,Ordinal:i+1});
      });
      function inspect(row){
        detail('Request '+row.Ordinal,group('Process identity',descriptions([
          ['Process',row.Process],['PID',row.Pid],['PID source',row.PidSource],['Reported caller',row.CallerIdToken],
          ['Target PID',row.ScannedProcessId],['Thread ID',row.ThreadId]
        ])),group('Request',descriptions([
          ['File',row.Target],['Type',row.Type],['Scan reason',row.Reason],['Status',row.State],
          ['Skip reason',row.Skip],['Start offset',scanLabel(row.OffsetMs)],['Reported duration',scanLabel(row.DurationMs)]
        ])),hint('A target PID identifies the scanned process. A missing or nonpositive caller ID cannot identify the caller.'));
      }
      return grid('Request identities',shown,[
        col('Row','Ordinal',(v,r)=>button('#'+v,()=>inspect(r),'link'),true),
        col('Status','State'),col('Process','Process'),numCol('PID','Pid'),...identityCols(),
        col('File','Target'),col('Type','Type'),col('Skip reason','Skip'),msCol('Start','OffsetMs'),msCol('Reported','DurationMs')
      ],{sort:0,desc:false,size:10,filters:[['PID source',r=>r.PidSource],['Request status',r=>r.State]],
        sub:'All rows in this view, including skipped and unknown requests. Durations use the original boundaries. IDs can be reused.'});
    }
    const modes=['Process','Folder','Extension','File','Scan type','Process ID'];
    if(platform)modes.push('Thread ID','Scan reason');
    const selector=select('Group scans by',modes.map(k=>[k,k]),'Process',drawGroups);
    const msCol=(title,key)=>col(title,key,scanLabel,true,'',title+' (ms)');
    function bucket(row) {
      switch(selector.value) {
        case 'Folder': {
          const s=text(row.Target);
          const cut=Math.max(s.lastIndexOf('/'),s.lastIndexOf('\\'));
          return cut<0?'(no folder)':s.slice(0,cut+1);
        }
        case 'Extension': {
          const name=file(row.Target);
          const pos=name.lastIndexOf('.');
          return pos<=0||pos===name.length-1?'(no extension)':name.slice(pos).toLowerCase();
        }
        case 'File': return text(row.Target);
        case 'Scan type': return text(row.Type);
        case 'Process ID': return platform?row.Pid==null?'Unavailable':text(row.PidSource)+' '+text(row.Pid):text(row.Pid);
        case 'Thread ID': return text(row.ThreadId);
        case 'Scan reason': return text(row.Reason);
        default: return text(row.Process);
      }
    }
    function drawGroups() {
      const by=new Map();
      for(const entry of current) {
        const name=bucket(entry.row);
        if(!by.has(name)) by.set(name,[]);
        by.get(name).push(entry);
      }
      const groups=[];
      for(const [name,items] of by) {
        const {bands,...stats}=intervalStats(items);
        groups.push({name,...stats});
      }
      function inspect(g) {
        const items=by.get(g.name);
        const records=items.map(v=>({...v.row,SelectedMs:scanMs(v.length)}));
        const table=grid('Individual scans',records,[
          col('File','Target'),msCol('Selected','SelectedMs'),msCol('Original','DurationMs'),msCol('Start','OffsetMs'),
          col('Process','Process'),col('Type','Type'),col('PID','Pid'),...(platform?identityCols():[])],{sort:1,size:8});
        detail(g.name,group('Selection',descriptions([
          ['Measured scans',fmt(g.count)],['Timed scans',fmt(g.timed)],
          ['Summed time',scanLabel(g.total)],['Active scan time',scanLabel(g.busy)],['Overlap',scanLabel(g.overlap)],
          ['Peak concurrent',fmt(g.peak)],['Mean',scanLabel(g.mean)],['Median',scanLabel(g.p50)],
          ['95th percentile',scanLabel(g.p95)],['99th percentile',scanLabel(g.p99)],['Maximum',scanLabel(g.max)]
        ])),table);
        dialog.addEventListener('close',()=>table.dispose?.(),{once:true});
      }
      const clipped=windowStart!==start||windowEnd!==end;
      dist.firstChild?.dispose?.();
      dist.replaceChildren(grid('Scan distribution',groups,[
        openCol(selector.value,'name',inspect),numCol('Scans','count'),msCol('Sum','total'),
        msCol('Active','busy'),msCol('Median','p50'),msCol('P95','p95'),msCol('P99','p99'),msCol('Max','max')],
        {action:selector,sort:2,blank:'No measured scans in this interval.',
          sub:(clipped?'Durations clipped to the selected interval. ':'')+'Select a group to inspect the scans. Groups may overlap in time.'}));
    }
    main.append(summary);
    if(platform) main.append(el('div','line',hint('Microsoft platform '+text(metadata.ReaderVersion)+' · Caller and target IDs are distinguished below.'),
      button('Replay source',sourceDialog,'','lock')));
    if(platform&&duplicateStarts>0) main.append(notice('The reader reported '+fmt(duplicateStarts)+' duplicate starts. Coverage may be incomplete.','info'));
    if(generated) main.append(hint('Only measured scans of inventoried files starting inside both the recording and workload windows. CPU readings still cover the whole host.'));
    if(link?.Method==='Ranked scan match') main.append(notice('Legacy recording linked by '+fmt(link.MatchedRanks)+' matching ranked scans. The original audit has no recording digest.','info'));
    if(recorded.timed&&end>start) {
      main.append(panel(head('Concurrent scans','Active time counts each moment once. Overlap counts time with at least two active scans.',
        link?button('Evidence link',showLink,'','lock'):null),
        body(plot,aligned,guide,windowForm,error)));
      if(traceClock&&number(opts.fromMs)!=null&&number(opts.toMs)!=null) {
        apply(Math.max(start,scanTicks(opts.fromMs)),Math.min(end,scanTicks(opts.toMs)));
        main.append(hint('Interval selected from Resources. Half a sampling period was added at each end, limited to the trace.'));
      } else apply(start,end);
    } else {
      showMetrics(recorded,true);
      drawGroups();
      if(!recorded.timed) main.append(notice('No timed scan intervals. A trace with start times is needed to measure overlap.','info'));
    }
    main.append(dist,hint('Percentiles use the nearest rank among measured records. Scan durations do not measure CPU consumption or application delay.'));
    if(excluded.length) main.append(grid('Skipped and unknown records',excluded,[
      col('File','Target'),col('Status','State'),col('Reason','Skip'),col('Process','Process'),col('Type','Type'),msCol('Start','OffsetMs')],
      {sub:'Entire recording. These records are excluded from all time calculations.',filters:[['Status',r=>r.State],['Reason',r=>r.Skip]]}));
    if(platform)main.append(identities());
  }
