  // Fleet measurements are computed on the original raw readings by the
  // exporter. Never attach a saved ranking to a report added later.
  function showFleetCapacity(profile) {
    if(!profile)return;
    const profiles=arr(profile.Workers);
    if(profiles.length!==reports.length||profile.Inputs!==reports.length){
      main.append(notice('The input list changed. Rebuild the fleet report to include the new readings in capacity comparisons.'));
      return;
    }
    if(!profiles.some(w=>w.Summary.Readings>0))return;
    const redacted=reports.some(r=>r.ReportMetadata.Redacted);
    const hasPrivate=profiles.some(w=>number(w.Summary.DefenderPrivateMiB)!=null);
    const latest=profiles.filter(w=>w.Summary.Latest);
    const valid=latest.map(w=>w.Summary).filter(s=>s.Assigned&&s.State==='Measured'&&number(s.CpuSharePct)!=null);
    const stored=profile.ShareWarningPct;
    let mode='CPU',scope='Last per host',section='Workload groups';
    const aggregate=el('div','bars'),heading=el('h2'),desc=hint(''),scores=el('div','comparison'),detailBox=el('div','comparison');
    const decision=el('div','fleet-decision');
    decision.setAttribute('aria-live','polite');
    const threshold=el('input');
    threshold.type='number';threshold.min='0.1';threshold.max='100';threshold.step='any';threshold.value=String(stored);
    threshold.setAttribute('aria-label','CPU share warning (%)');
    const restore=button('Restore share threshold',()=>{threshold.value=String(stored);renderScores();});
    function inspect(row){
      const i=row.Input-1;
      if(i!==current){baseline=current;current=i;}
      go(arr(reports[i].ResourceSamples).length?'resources':'overview');
    }
    function chart(){
      const [key,title,about]={
        CPU:['CpuSharePct','Defender share of busy CPU','CPU used by Defender divided by total busy CPU over paired readings.'],
        Memory:['MemorySharePct','Share of reported working sets','Defender working set divided by summed process group working sets. Shared pages may appear more than once.'],
        Private:['PrivateSharePct','Share of private working sets','Defender private memory divided by total reported private working sets.'],
        'I/O':['IoSharePct','Share of reported I/O','Defender read and write throughput relative to the sum of reported groups.']
      }[mode];
      heading.textContent=title;
      const rows=latest.map(w=>w.Summary).filter(s=>s.Assigned&&s.State==='Measured'&&number(s[key])!=null)
        .sort((a,b)=>b[key]-a[key]||collator.compare(a.Host,b.Host));
      desc.textContent=about+' Up to six of '+fmt(rows.length)+' hosts with usable data. Select a host to inspect it.';
      aggregate.replaceChildren(...rows.slice(0,6).map(row=>{
        const item=button('',()=>inspect(row),'rank');
        item.append(el('span','',row.Host),track(row[key]/100),el('b','',percent(row[key])));
        item.title=row.Host;
        item.setAttribute('aria-label','Inspect '+row.Host+' · '+percent(row[key]));
        return item;
      }));
      if(!rows.length)aggregate.append(empty('This share needs a measured host and a usable denominator.'));
    }

    function replace(container,content){
      for(const node of container.children)node.dispose?.();
      container.replaceChildren(...(content?[content]:[]));
    }
    function workers(){return scope==='Last per host'?latest:profiles;}
    const sourceCols=[openCol('Host','Host',inspect),numCol('Input','Input')];
    function renderScores(){
      const value=threshold.valueAsNumber;
      if(!Number.isFinite(value)||value<.1||value>100){
        decision.replaceChildren(notice('Enter a threshold from 0.1 to 100.'));
        replace(scores,null);
        return;
      }
      const rate=s=>!s.Assigned||s.State!=='Measured'||number(s.CpuSharePct)==null?'Insufficient data':
        s.CpuSharePct+1e-13>=value?'Review':'Within limit';
      const count=valid.filter(s=>rate(s)==='Review').length;
      decision.replaceChildren(el('strong','',fmt(count)+' of '+fmt(valid.length)+' eligible hosts at or above '+fmt(value,6)+'%'),
        hint(fmt(profile.Measured)+' hosts measured. A warning requires a positive busy CPU total. Only the last input for each named host counts. Changing this limit affects only this view.'));
      const rows=workers().map(w=>({...w.Summary,Decision:rate(w.Summary),Warning:value}));
      const columns=[...sourceCols,col('Decision','Decision',v=>tag(v,v==='Review'?'warn':v==='Within limit'?'ok':'info')),
        pctCol('Busy CPU share','CpuSharePct'),pctCol('Host CPU','HostCpu'),pctCol('Defender CPU','DefenderCpu'),
        pctCol('P95','DefenderP95'),pctCol('Peak','DefenderPeak'),numCol('CPU cores','CpuCores'),numCol('Rest per Defender','RestPerDefender'),
        numCol('Working set MiB','DefenderMiB'),pctCol('Memory share','MemorySharePct'),numCol('I/O MiB/s','DefenderIoMiBs'),
        pctCol('I/O share','IoSharePct'),pctCol('Sampler CPU','ObserverCpu'),pctCol('Unassigned CPU','UnassignedCpu')];
      if(hasPrivate)columns.push(numCol('Private MiB','DefenderPrivateMiB'),pctCol('Private share','PrivateSharePct'));
      if(!redacted)columns.push(col('Observed leader','ObservedLeader'),numCol('Leader CPU seconds','ObservedLeaderSeconds'),
        numCol('Observed Defender rank','ObservedDefenderRank'),col('Continuous leader','Leader'),pctCol('Leader CPU','LeaderCpu'),numCol('Continuous Defender rank','DefenderRank'));
      columns.push(numCol('Observed frames','ObservedFrames'),pctCol('Observed coverage','ObservedCoveragePct'),col('Evidence','State'),pctCol('Time covered','CoveragePct'),numCol('Paired','Pairs'),numCol('Readings','Readings'),
        numCol('Before recording','OutsideWindow'),numCol('Too close together','Clustered'),numCol('CPU conflicts','Incompatible'),numCol('Group CPU conflicts','GroupConflicts'),numCol('Valid groups','GroupFrames'),numCol('Rejected groups','InvalidGroups'),
        numCol('Valid lists','ProcessFrames'),numCol('Rejected lists','InvalidProcesses'),timeCol('Largest gap','LongestGapMs'),
        timeCol('Window','DurationMs'),numCol('Logical processors','Cores'),pctCol('Warning threshold','Warning'));
      replace(scores,grid('Worker capacity',rows,columns,{
        sort:3,filters:[['Capacity decisions',x=>x.Decision],['Measurement states',x=>x.State]],
        sub:'CPU percentages use all logical processors. A share requires three compatible pairs over at least 70% of the window. A gap longer than three periods withholds the decision. Continuous rankings require every family in every list. Observed rankings compare the CPU seconds recorded on usable frames. A short-lived or missing process can be undercounted.'
      }));
    }

    function showBreakdown(){
      if(section==='Fleet statistics'){
        replace(detailBox,grid('Fleet measurements',arr(profile.Metrics),[
          col('Metric','Label'),col('Unit','Unit'),numCol('Hosts','Hosts'),numCol('Mean','Mean'),numCol('Median','Median'),
          numCol('P95','P95'),numCol('Minimum','Minimum'),numCol('Maximum','Maximum')
        ],{sub:'The latest measured input from each named host contributes once per available metric. P95 uses nearest rank. Host roles and collection periods can differ.'}));
        return;
      }
      if(section==='Defender families'){
        replace(detailBox,grid('Defender processes across hosts',arr(profile.DefenderFamilies),[
          col('Process','Name'),numCol('Hosts','Hosts'),numCol('Ranked first','TopHosts'),pctCol('Mean share','MeanSharePct'),
          pctCol('Median share','MedianSharePct'),pctCol('P95 share','P95SharePct'),pctCol('Maximum share','MaxSharePct'),
          pctCol('Median coverage','MedianCoveragePct')
        ],{sort:3,sub:'The latest report per named host contributes an observed share for each exact Defender family label. Tied first places count for every leader. Absent families do not enter the mean.'}));
        return;
      }
      if(section==='Worker matrix'){
        const rows=workers().map(w=>({...w.Matrix,Host:w.Summary.Host,Input:w.Summary.Input,State:w.Summary.State,Latest:w.Summary.Latest}));
        replace(detailBox,grid('Worker share matrix',rows,[
          ...sourceCols,...['Defender','Citrix','FSLogix','Office','Browsers','Windows','Other'].map(k=>pctCol(k,k)),
          col('Evidence','State'),col('Latest',r=>r.Latest?'Yes':'No')
        ],{sort:2,filters:[['Matrix states',r=>r.State]],
          sub:'Share of busy CPU by group. Blank cells mean unavailable, inconsistent or incomplete evidence. Open a host to inspect its readings.'}));
        return;
      }
      const ticks=section==='Worker readings',families=section==='Process families';
      const source=ticks?'Timeline':families?'Processes':'Groups';
      const rows=workers().flatMap(w=>arr(w[source]).map(row=>({...row,Host:w.Summary.Host,Input:w.Summary.Input})));
      const cols=[...sourceCols];
      if(ticks){
        cols.push(col(redacted?'Offset (ms)':'Time (UTC)','AtMs',v=>redacted?fmt(v):new Date(v).toISOString()),
          timeCol('Covered','CoveredMs'),pctCol('Host CPU','HostCpu'),pctCol('Defender CPU','DefenderCpu'),
          pctCol('Busy CPU share','CpuSharePct'),pctCol('Sampler CPU','ObserverCpu'),pctCol('Unassigned CPU','UnassignedCpu'),
          ...['Defender','Citrix','FSLogix','Office','Browsers','Windows','Other'].map(k=>pctCol(k+' group',k)),
          col('Included in observed work',r=>r.Observed?'Yes':'No'),col('CPU evidence',r=>r.OutsideWindow?'Starts before recording':r.Clustered?'Too close to previous':r.Paired?'Paired':'Not paired'),col('Group evidence',r=>r.CpuConflict?'CPU conflict':r.HasGroups?'Present':'Unavailable'),
          col('Process totals',r=>r.FamilyConflict?'CPU conflict':r.HasProcesses?'Checked':'Unavailable'));
        replace(detailBox,grid(section,rows,cols,{filters:[['Reading hosts',r=>r.Host]],
          sub:'The recorded values can cover different intervals. A blank indicates missing or incompatible evidence.'}));
        return;
      }
      if(families)cols.push(col('Process','Name'),numCol('Continuous rank','Rank'),numCol('Observed rank','ObservedRank'),
        numCol('Recorded CPU seconds','ObservedCpuSeconds'),pctCol('Observed share','ObservedSharePct'),pctCol('Observed coverage','ObservedCoveragePct'));
      cols.push(col('Group','Group'),pctCol('CPU','Cpu'),pctCol('Busy CPU share','CpuSharePct'),pctCol('P95','P95'),
        pctCol('Peak','Peak'),numCol('CPU cores','CpuCores'),numCol('CPU seconds','CpuSeconds'),numCol('Working set MiB','MiB'),
        pctCol('Memory share','MemorySharePct'),numCol('I/O MiB/s','IoMiBs'),pctCol('I/O share','IoSharePct'),
        numCol('Peak instances','InstancesPeak'),pctCol('CPU coverage','CoveragePct'),numCol('Valid CPU','CpuReadings'),numCol('Readings','Readings'));
      if(hasPrivate)cols.push(numCol('Private MiB','PrivateMiB'),pctCol('Private share','PrivateSharePct'));
      replace(detailBox,grid(families?'Process totals by host':'Workload groups by host',rows,cols,{
        filters:[[families?'Process hosts':'Workload hosts',r=>r.Host],['Workload categories',r=>r.Group]],
        sort:families?5:3,sub:families?
          'Observed rank uses CPU seconds on reconciled readings with compatible host CPU. Observed share uses the same host denominator for every family. Missing samples add no work. Check coverage before comparing ranks. Continuous rank needs every family throughout.':
          'Time-weighted means use available readings. Shares use common periods. Conflicting CPU totals cannot contribute to busy CPU share. Working sets can include shared pages.',
        blank:families?'No complete process evidence. Record with -IncludeProcesses to capture family totals.':'No compatible workload groups were recorded.'
      }));
    }
    const picker=segments('Fleet chart',hasPrivate?['CPU','Memory','Private','I/O']:['CPU','Memory','I/O'],mode,v=>{mode=v;chart();});
    const views=['Workload groups'];
    if(!redacted)views.push('Process families');
    views.push('Worker readings','Worker matrix','Fleet statistics');
    if(!redacted&&arr(profile.DefenderFamilies).length)views.push('Defender families');
    const choices=segments('Worker detail',views,section,v=>{section=v;showBreakdown();});
    const byInput=segments('Capacity inputs',['Last per host','All inputs'],scope,v=>{scope=v;renderScores();showBreakdown();});
    threshold.oninput=renderScores;
    main.append(el('div','graphs',
      panel(el('div','panel-head',el('div','',heading,desc),picker),body(aggregate)),
      panel(head('CPU share threshold','Use the same warning threshold for each measured host.'),
        body(decision,el('div','fleet-controls',el('label','picker','CPU share warning (%)',threshold),restore),
          hint('This is a usage comparison. Roles, hardware and measured tasks can differ. The sampler is included in host CPU when reported.')))),
      panel(head('Compare workers','Choose which inputs to include below.',byInput)),scores);
    if(arr(profile.GroupSummary).length)main.append(grid('Workload shares across hosts',profile.GroupSummary,[
      col('Group','Group'),numCol('Hosts','Hosts'),pctCol('Mean','MeanCpuSharePct'),
      pctCol('Median','MedianCpuSharePct'),pctCol('P95','P95CpuSharePct'),pctCol('Maximum','MaxCpuSharePct')
    ],{sort:2,sub:'Each named host contributes once per available group. P95 uses nearest rank. Missing groups are excluded.'}));
    main.append(panel(head('Worker detail','Fleet statistics and Defender family summaries always use the latest input per named host.',choices)),detailBox);
    chart();renderScores();showBreakdown();
  }
