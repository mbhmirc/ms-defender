  function showSyscalls(data,hidden) {
    const source=arr(data.SyscallRows),groups=arr(data.SyscallGroups),details=el('div','');
    function focus(group) {
      const shown=group?source.filter(r=>r.Id===group.Id):source;
      const table=grid('Syscall records',shown,[
        numCol('Row','Row'),numCol('Line','Line'),numCol('Syscall ID','Id'),numCol('Count','Count')
      ],{sub:group?'Rows for syscall ID '+group.Id+'.':'Each line belongs to the syscall ranking.',
        action:button('All syscall IDs',()=>focus())});
      details.firstChild?.dispose?.();
      details.replaceChildren(table);
      if(group) details.scrollIntoView({block:'nearest'});
    }
    const id=hidden?numCol('Syscall ID','Id'):
      col('Syscall ID','Id',(v,row)=>button(String(v),()=>focus(row),'link'),true);
    main.append(grid('Ranked syscall IDs',groups,[
      id,numCol('Count','Count'),col('Share','SharePct',percent,true),numCol('Rows','Rows')
    ],{sub:fmt(data.SyscallIdCount)+' distinct IDs in '+fmt(data.SyscallRowCount)+
      ' rows. Each share uses all listed syscall counts. The ID depends on the system architecture.'}));
    if(!hidden) { main.append(details);focus(); }
  }

  function showEventCoverage(data) {
    const rate=v=>number(v)==null?'—':fmt(v,9);
    main.append(grid('Event coverage',[data],[
      numCol('Listed events','Count'),numCol('Reported total','ReportedEvents'),numCol('Unlisted','RemainingEvents'),
      col('Listed share','ListedPct',percent,true),numCol('Declared sources','DeclaredSources'),
      numCol('Input rows','RowCount'),numCol('Reported seconds','ReportedSeconds'),
      col('Reported events/s','ReportedRate',rate,true)
    ],{sub:'The console can show a subset of the sources. The rate is transcribed from the summary. Missing fields are left blank.'}));
  }

  function showMdatp(report) {
    const data=report.Mdatp,groups=arr(data.Groups),rows=arr(data.Rows);
    const scans=data.Metric==='Real-time scans',timed=number(data.DurationMs)!=null,hidden=report.ReportMetadata.Redacted;
    const precise=ms=>number(ms)==null?'—':fmt(ms,6)+' ms';
    const ebpf=data.Metric==='eBPF initiators',hotText=data.InputKind==='Hot text';
    const countLabel=scans?'Files scanned':ebpf?'Count':'Events';
    const title=ebpf?'Initiator paths':scans?'Scans by source':data.Metric==='File events'?'Events by file':'Events by executable';
    const section=el('section','timing-summary',
      el('div','metrics',
        kpi(text(data.Metric),fmt(data.Count),'Sum of listed rows','activity'),
        kpi('Sources',fmt(data.SourceCount),fmt(groups.length)+' ranked','map','purple'),
        kpi('Input rows',fmt(data.RowCount),scans?'Process records':ebpf?'Initiator paths':'Hot event sources','diagnostics'),
        scans?kpi('Recorded time',duration(data.DurationMs),fmt(data.TimedRows)+' timed rows','clock'):
          ebpf?kpi('Syscall count',fmt(data.SyscallCount),'Sum of listed syscall rows','diagnostics'):
          kpi('Reported total',fmt(data.ReportedEvents),'From the original export','scan')));
    main.append(section);
    if(scans) main.append(notice('These counters accumulate while statistics are collected. A file can be scanned more than once. Counts alone cannot establish CPU use or application delay.','info'));
    else if(ebpf) main.append(notice('Initiator paths and syscall IDs are independent rankings. These counts cannot connect a path to a particular syscall or establish CPU usage.','info'));
    else {
      main.append(notice((hotText?'The console shows event counts without a breakdown. ':'Listed events combine authorization and notification counts. ')+
        'Event counts cannot establish how many files were scanned.','info'));
      if(data.InputKind) showEventCoverage(data);
    }
    if(!hidden&&report.SourceInfo?.Sha256) main.append(hint('Saved input · '+text(report.SourceInfo.File)+' · SHA-256 '+text(report.SourceInfo.Sha256)));
    const details=el('div','');
    const view=row=>detail('Source record '+fmt(row.Row),
      group('Recorded source',descriptions([['Source',row.Source],['Identity',row.Identity],
        ...(scans?[['Process',row.Name],['PID',row.Pid],['Scan time',precise(row.DurationMs)]]:
          ebpf||hotText?[['Input line',row.Line]]:[['Authorization events',row.Auth],['Notifications',row.Notify],['Reported PID count',row.PidCount]]),
        [countLabel,fmt(row.Count)]])),
      hint(scans?'Repeated process IDs can describe different processes. This view preserves the original rows.':
        ebpf?'Only the initiator ranking describes this path.':
        hotText?'The console heading specifies the source type.':
        'File or executable mode was selected during import. The path alone cannot establish which mode produced the data.'));
    function focus(group) {
      const shown=group?rows.filter(x=>x.Identity===group.Identity&&x.Source===group.Source):rows;
      const fields=scans?[col('PID','Pid',(v,row)=>button(fmt(v),()=>view(row),'link'),true),col('Process','Name')]:
        ebpf||hotText?[openCol('Row','Row',view),numCol('Line','Line')]:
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
    if(ebpf) showSyscalls(data,hidden);
  }
