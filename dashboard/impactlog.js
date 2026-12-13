  function processEstimates(report) {
    const cab=report.CABIntelligence||{},history=cab.MPLogHighlights;
    const rows=arr(history?.ImpactRecords),coverage=history?.ImpactCoverage;
    if(!rows.length&&!coverage?.Rejected) return;
    const name=r=>r.ProcessImageName||r.ProcessPath||r.ProcessName||r.ImageName;
    const label=r=>text(name(r)||'Unnamed process');
    const invalid=v=>number(v)==null||v<0||v>100;
    const byName=new Map();
    for(const entry of rows) {
      if(!name(entry)) continue;
      const key=lower(name(entry));
      if(!byName.has(key)) byName.set(key,{Name:label(entry),Rows:[]});
      byName.get(key).Rows.push(entry);
    }
    const maximumObserved=(list,prop)=>list.reduce((max,r)=>number(r[prop])==null?max:Math.max(max??0,r[prop]),null);
    const groups=[...byName.values()].map(({Name,Rows})=>{
      const percentages=Rows.map(row=>row.ImpactPercent).filter(v=>!invalid(v));
      return {Name,Observations:Rows.length,Numeric:percentages.length,Median:median(percentages),
        Peak:percentages.reduce((m,p)=>Math.max(m??0,p),null),Longest:maximumObserved(Rows,'MaxTimeMs'),HighestCount:maximumObserved(Rows,'Count')};
    });
    const tags=el('div','run-times',tag(fmt(rows.length)+' retained'),tag(fmt(groups.length)+' named images'));
    const action=button('All estimates',()=>selectGroup());
    if(coverage) {
      tags.append(tag(fmt(coverage.Unnamed)+' unnamed'),tag(fmt(coverage.Rejected)+' rejected',coverage.Rejected?'warn':'info'),
        tag(fmt(coverage.Omitted)+' omitted',coverage.Omitted?'warn':'info'));
    }
    const header=panel(head('Protection log estimates','Defender MPLog · '+fmt(history.FileCount)+' files', action),
      body(tags,hint('Each estimate covers activity for one process in its own reporting period. Percentages cannot be added or used as host CPU measurements.')));
    header.setAttribute('aria-label','MPLog coverage');
    main.append(header);
    if(coverage?.Omitted) main.append(notice('Report size limit reached. The tables cover only the retained sample in file order.'));
    if(!coverage) main.append(notice('Earlier log projection. Reimport the original CAB for typed counts, timings and coverage.'));
    const target=el('div','comparison');
    function inspect(row) {
      const fileEntry=arr(cab.Manifest?.Files).find(f=>f.File===row.SourceLog);
      const links=name(row)?arr(report.TopScanContexts).filter(x=>lower(file(x.ProcessPath||x.ProcessImage))===lower(file(name(row)))):[];
      detail(label(row),group('Observed estimate',descriptions([
        ['Recorded',row.Timestamp],['Process ID',row.Pid],['Reported impact',row.EstimatedImpact],
        ['Count',row.Count],['Total scan time',duration(row.TotalTimeMs)],['Longest scan',duration(row.MaxTimeMs)],['Associated file',row.MaxTimeFile]
      ])),group('Evidence',descriptions([['Format',row.Format],['Member',row.SourceLog],['Line',row.Line],['Member SHA-256',fileEntry?.Sha256]])),
      links.length?hint(fmt(links.length)+' ranked scans share this image name. Names alone cannot link a process instance or time window.'):null,
      links.length?button('Search scan contexts',()=>go('activity',{query:file(name(row))}),'','activity'):null);
    }
    function selectGroup(group) {
      const list=group?byName.get(lower(group.Name)).Rows:rows;
      const sub=(group?group.Name+' · ':'')+'Select a process for the longest scan target and source line. Timestamps retain the recorded clock.';
      target.firstChild?.dispose?.();
      target.replaceChildren(grid('Estimated process impact',list,[
        openCol('Process',label,inspect,'path'),col('Impact','ImpactPercent',(v,r)=>invalid(v)?text(r.EstimatedImpact):percent(v),true,'','Impact (%)'),
        col('Recorded','Timestamp'),col('PID','Pid'),numCol('Count','Count'),timeCol('Total','TotalTimeMs'),timeCol('Longest','MaxTimeMs'),
        col('Longest scan target','MaxTimeFile',null,false,'path'),col('Log','SourceLog'),numCol('Line','Line'),col('As reported','EstimatedImpact')
      ],{sort:1,sub,filters:[['Estimate logs',r=>r.SourceLog],['Record formats',r=>r.Format]]}));
      action.disabled=!group;
    }
    if(groups.length) main.append(grid('Process estimates by image',groups,[
      openCol('Image','Name',x=>{selectGroup(x);target.scrollIntoView({block:'start'});},'path'),
      pctCol('Peak','Peak'),pctCol('Median','Median'),numCol('Observations','Observations'),numCol('With %','Numeric'),
      timeCol('Longest','Longest'),numCol('Highest count','HighestCount')
    ],{sort:1,size:6,sub:'Select an image to filter individual records. Each percentage counts once. Names can span multiple process instances.'}));
    main.append(target);
    selectGroup();
  }
