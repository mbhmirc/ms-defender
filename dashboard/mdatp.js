  function showMdatp(report) {
    const data=report.Mdatp,groups=arr(data.Groups),rows=arr(data.Rows);
    const scans=data.Metric==='Real-time scans',timed=number(data.DurationMs)!=null,hidden=report.ReportMetadata.Redacted;
    const precise=ms=>number(ms)==null?'—':fmt(ms,6)+' ms';
    const countLabel=scans?'Files scanned':'Events';
    const title=scans?'Scans by source':data.Metric==='File events'?'Events by file':'Events by executable';
    const section=el('section','timing-summary',
      el('div','metrics',
        kpi(text(data.Metric),fmt(data.Count),'Sum of listed rows','activity'),
        kpi('Sources',fmt(data.SourceCount),fmt(groups.length)+' ranked','map','purple'),
        kpi('Input rows',fmt(data.RowCount),scans?'Process records':'Hot event sources','diagnostics'),
        scans?kpi('Recorded time',duration(data.DurationMs),fmt(data.TimedRows)+' timed rows','clock'):
          kpi('Reported total',fmt(data.ReportedEvents),'From the original export','scan')));
    main.append(section);
    if(scans) main.append(notice('These counters accumulate while statistics are collected. A file can be scanned more than once. Counts alone cannot establish CPU use or application delay.','info'));
    else main.append(notice('Listed events combine authorization and notification counts. The original report may list only the busiest sources. Event counts cannot establish how many files were scanned.','info'));
    if(!hidden&&report.SourceInfo?.Sha256) main.append(hint('Saved input · '+text(report.SourceInfo.File)+' · SHA-256 '+text(report.SourceInfo.Sha256)));
    const details=el('div','');
    const view=row=>detail('Source record '+fmt(row.Row),
      group('Recorded source',descriptions([['Source',row.Source],['Identity',row.Identity],
        ...(scans?[['Process',row.Name],['PID',row.Pid],['Scan time',precise(row.DurationMs)]]:
          [['Authorization events',row.Auth],['Notifications',row.Notify],['Reported PID count',row.PidCount]]),
        [countLabel,fmt(row.Count)]])),
      hint(scans?'Repeated process IDs can describe different processes. This view preserves the original rows.':
        'File or executable mode was selected during import. The path alone cannot establish which mode produced the data.'));
    function focus(group) {
      const shown=group?rows.filter(x=>x.Identity===group.Identity&&x.Source===group.Source):rows;
      const fields=scans?[col('PID','Pid',(v,row)=>button(fmt(v),()=>view(row),'link'),true),col('Process','Name')]:
        [openCol('Row','Row',view),numCol('Auth','Auth'),numCol('Notify','Notify'),numCol('PID count','PidCount')];
      const table=grid('Source records',shown,[...fields,col('Source','Source'),numCol(countLabel,'Count'),
        ...(timed?[col('Scan time','DurationMs',precise,true,'','Scan time (ms)')]:[]),col('Identity','Identity')],
        {sub:group?text(group.Source):'All original rows. Select '+(scans?'a PID':'a row number')+' to inspect a record.',
          action:button('All sources',()=>focus()),filters:[['Source identity',x=>x.Identity]]});
      details.firstChild?.dispose?.();
      details.replaceChildren(table);
      if(group) details.scrollIntoView({block:'nearest'});
    }
    const bars=el('div','trend');
    for(const x of groups.slice(0,8)) {
      const bar=el(hidden?'div':'button','rank',el('span','',text(x.Source)),
        track((number(x.SharePct)??0)/100),el('b','',percent(x.SharePct)));
      bar.title=text(x.Source);
      if(!hidden) bar.addEventListener('click',()=>focus(x));
      bars.append(bar);
    }
    main.append(panel(head(title,'Share of the counts shown in the input, including rows outside the ranking.'),body(bars)));
    main.append(grid('Ranked sources',groups,[
      hidden?col('Source','Source'):openCol('Source','Source',focus),
      numCol(countLabel,'Count'),col('Share','SharePct',percent,true),
      numCol('Rows','Rows'),...(timed?[col('Scan time','DurationMs',precise,true,'','Scan time (ms)')]:[]),
      col('Identity','Identity')
    ],{sub:hidden?'Only grouped values and aliases are included.':'Select a source to see its input rows. Exact paths are case-sensitive. Entries with no path are grouped separately by name.'}));
    if(!hidden) { main.append(details);focus(); }
  }
