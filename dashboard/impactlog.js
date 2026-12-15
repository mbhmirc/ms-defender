  function skipHistory(cab) {
    const s=cab.ScanSkips;
    if(!arr(s?.Groups).length) return;
    const target=el('div','comparison'),totals=el('div','trend');
    const explanation='Historical log mentions can repeat. Counts are separate from ETL records and do not identify distinct files.';
    const view=row=>{
      const source=arr(s.Sources).find(x=>x.File===row.File);
      detail(text(row.Reason),
        group('Recorded group',descriptions([['Count',row.Count],['Reason',row.Reason],['Code as logged',row.ErrorCode],['Target type',row.TargetType]])),
        group('Source locations',descriptions([['First in file',row.FirstRecorded],['First line',row.FirstLine],['Last in file',row.LastRecorded],
          ['Last line',row.LastLine],['Member',row.File],['SHA-256',source?.Sha256]])),
        hint('Lines between these locations may belong to other groups. Inspect the original log for individual entries.'));
    };
    function build(reason='') {
      target.firstChild?.dispose?.();
      target.replaceChildren(grid('Historical scan skips',arr(s.Groups),[
        openCol('Reason','Reason',view),numCol('Count','Count'),col('Date','Date'),col('Error code','ErrorCode'),col('Target type','TargetType'),
        col('Member','File'),numCol('First line','FirstLine'),numCol('Last line','LastLine')
      ],{sort:1,size:8,filters:[['Skip reasons',x=>x.Reason,reason],['Target types',x=>x.TargetType],['Skip error codes',x=>x.ErrorCode]],
        sub:'Grouped by file, reported date, reason, target type and code. Pick a reason for the original line numbers.'}));
    }
    const mix=Object.entries(s.ByReason||{}).filter(([,n])=>number(n)>0).sort((a,b)=>b[1]-a[1]);
    for(const [reason,n] of mix.slice(0,6)) {
      const share=s.TotalSkipped>0?n/s.TotalSkipped:0;
      const b=button(el('span','',reason),()=>build(reason),'rank');
      b.append(track(share),el('b','',fmt(n)+' · '+percent(100*share)));
      totals.append(b);
    }
    main.append(panel(head('Recorded skip reasons',explanation),body(totals,
      hint('Select a bar to filter the table. '+fmt(s.TotalSkipped)+' accepted · '+fmt(s.Unrecognised)+' unrecognised · '+fmt(s.Ungrouped)+' outside the group limit.'))),target);
    build();
  }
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
