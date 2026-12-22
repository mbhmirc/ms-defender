  function validMdatpReport(report) {
    const m=report.ReportMetadata,data=report.Mdatp;
    const int=(v,lo=0,hi=Number.MAX_SAFE_INTEGER)=>Number.isSafeInteger(v)&&v>=lo&&v<=hi;
    const object=x=>!!x&&typeof x==='object'&&!Array.isArray(x);
    const textValue=(s,n)=>typeof s==='string'&&s.trim()&&s.length<=n&&!/[\x00-\x1f]/.test(s);
    const near=(v,expected,epsilon=.00000051)=>expected==null?v==null:
      Number.isFinite(v)&&v>=0&&Math.abs(v-expected)<=epsilon;
    const matchesTime=(v,ms)=>near(v,ms,Math.max(.00000051,1e-12*ms));
    const shape=(d,keys)=>object(d)&&Object.keys(d).length===keys.length&&keys.every(k=>Object.hasOwn(d,k));
    const source=report.SourceInfo;
    if(!int(m.TopN,1,1000)||m.Kind!=='Mdatp'||!object(data)||!shape(source,['Format','File','Sha256'])||
       typeof source.Format!=='string'||!/^[a-zA-Z]+$/.test(source.Format)||
       typeof source.File!=='string'||!/^[^/\x00-\x1f]+\.[A-Za-z]+$/.test(source.File)||
       typeof source.Sha256!=='string'||!/^[a-fA-F0-9]{64}$/.test(source.Sha256)) return false;
    const extension=source.File.slice(source.File.lastIndexOf('.')).toLowerCase();
    // Compensation preserves a long run of tiny durations following a large
    // first reading, both in the total and in each path's own running sum.
    const addTime=(item,value)=>{
      const next=value-item.error,total=item.ms+next;
      item.error=(total-item.ms)-next;
      item.ms=total;
    };
    function profile(d,format,isText) {
      if(!object(d)) return false;
      const {Metric:metric,ReportedEvents:reported}=d;
      const expected=new Map([['mdatpstatistics','Real-time scans'],['mdatphotfiles','File events'],
        ['mdatphotexecutables','Executable events'],['mdatpebpf','eBPF initiators']]);
      if(!expected.has(format)||metric!==expected.get(format)) return false;
      const ebpf=metric==='eBPF initiators',scans=metric==='Real-time scans',hot=!ebpf&&!scans;
      const timed=scans&&isText,plain=ebpf||(hot&&isText);
      const kind=ebpf?'eBPF text':(hot?'Hot':'RTP')+(isText?' text':' JSON');
      const legacy=!Object.hasOwn(d,'InputKind');
      const keys=['Metric','Count','ReportedEvents','TimedRows','SourceCount','RowCount','DurationMs','Groups','Rows'];
      if(legacy) {
        if(plain) return false;
      } else {
        if(d.InputKind!==kind) return false;
        keys.push('InputKind');
        if(ebpf) {
          if(!isText) return false;
          keys.push('SyscallCount','SyscallIdCount','SyscallRowCount','SyscallRows','SyscallGroups');
        } else if(hot) {
          keys.push('ListedPct','RemainingEvents');
          if(isText) keys.push('ReportedSeconds','ReportedRate','DeclaredSources');
        }
      }
      if(!shape(d,keys)) return false;
      if(hot) {
        if(reported!=null) {
          if(!int(reported)||!int(d.Count,0,reported)) return false;
          if(!legacy&&(d.RemainingEvents!==reported-d.Count||!near(d.ListedPct,reported?d.Count*100/reported:null))) return false;
        } else if(kind==='Hot JSON'||d.ListedPct!=null||d.RemainingEvents!=null) return false;
        if(plain) {
          if(!int(d.DeclaredSources,d.Rows?.length??1)) return false;
          if(reported!=null) {
            if(!Number.isFinite(d.ReportedRate)||d.ReportedRate<0||d.ReportedRate>1e15||!int(d.ReportedSeconds,0,9999999999)) return false;
          } else if(d.ReportedRate!=null||d.ReportedSeconds!=null) return false;
        }
      } else if(reported!=null) return false;
      if(d.TimedRows!==(timed?d.Rows?.length:0)||(!timed&&d.DurationMs!=null)) return false;
      let minLine=ebpf?2:reported==null?3:4;
      function ranking(calls) {
        const rows=calls?d.SyscallRows:d.Rows,groups=calls?d.SyscallGroups:d.Groups;
        const count=calls?d.SyscallCount:d.Count,distinct=calls?d.SyscallIdCount:d.SourceCount;
        const n=calls?d.SyscallRowCount:d.RowCount;
        if(!Array.isArray(rows)||!Array.isArray(groups)||!int(n,1,50000)||rows.length!==n||!int(count)||
           !int(distinct,1,n)||groups.length!==Math.min(m.TopN,distinct)) return false;
        const seen=new Map();
        const rowKeys=calls?['Row','Line','Id','Count']:
          ['Row','Source','Identity','Name','Pid','Count','DurationMs','Auth','Notify','PidCount'];
        if(!calls&&!legacy) rowKeys.push('Line');
        const groupKeys=calls?['Id','Rows','Count','SharePct']:['Source','Identity','Rows','Count','DurationMs','SharePct'];
        const time={ms:0,error:0};
        let sum=0;
        if(calls) minLine++;
        for(const [i,row] of rows.entries()) {
          if(!shape(row,rowKeys)||row.Row!==i+1||!int(row.Count)||(!plain&&row.Line!=null)) return false;
          if(plain) {
            if(!int(row.Line,minLine,110000)) return false;
            minLine=row.Line+1;
          }
          if(calls) {
            if(!int(row.Id,0,4294967295)) return false;
          } else {
            if(!textValue(row.Source,32768)||!['Name only','Path'].includes(row.Identity)||
               (row.Identity==='Name only'&&!scans)||(plain&&!row.Source.startsWith('/'))) return false;
            if(kind==='Hot JSON') {
              if(!int(row.Auth)||!int(row.Notify)||!int(row.PidCount)||row.Auth+row.Notify!==row.Count) return false;
            } else if(row.Auth!=null||row.Notify!=null||row.PidCount!=null) return false;
            if(scans) {
              if(!textValue(row.Name,4096)||!int(row.Pid,0,4294967295)||(row.Identity==='Name only'&&row.Source!==row.Name)) return false;
            } else if(row.Name!=null||row.Pid!=null) return false;
            if(timed) {
              if(!Number.isFinite(row.DurationMs)||row.DurationMs<0||row.DurationMs>1e12) return false;
              addTime(time,row.DurationMs);
            } else if(row.DurationMs!=null) return false;
          }
          const key=calls?row.Id:row.Identity+'|'+row.Source;
          const item=seen.get(key)||{n:0,count:0,ms:0,error:0};
          item.n++;item.count+=row.Count;
          if(timed) addTime(item,row.DurationMs);
          seen.set(key,item);
          sum+=row.Count;
          if(sum>count) return false;
        }
        if(sum!==count||seen.size!==distinct||(timed&&!matchesTime(d.DurationMs,time.ms))) return false;
        let previous=sum;
        for(const group of groups) {
          if(!shape(group,groupKeys)||(!calls&&(typeof group.Source!=='string'||!['Path','Name only'].includes(group.Identity)))) return false;
          const key=calls?group.Id:group.Identity+'|'+group.Source,item=seen.get(key);
          if(!item||item.count>previous||item.count!==group.Count||item.n!==group.Rows||
             !near(group.SharePct,sum?item.count*100/sum:null)||
             (!calls&&!matchesTime(group.DurationMs,timed?item.ms:null))) return false;
          previous=item.count;
          seen.delete(key);
        }
        for(const item of seen.values()) if(item.count>previous) return false;
        return true;
      }
      return ranking(false)&&(!ebpf||ranking(true));
    }
    if(source.Format.toLowerCase()==='mdatpsession') {
      if(extension!=='.html'||!shape(data,['Metric','Imported','RowCount','Steps','Rows','Groups'])||data.Metric!=='Session'||
         ![data.Rows,data.Groups].every(list=>Array.isArray(list)&&!list.length)||
         !Array.isArray(data.Steps)||!int(data.Steps.length,1,64)) return false;
      const modes=new Map([['RTP JSON','mdatpstatistics'],['RTP text','mdatpstatistics'],
        ['Hot files','mdatphotfiles'],['Hot executables','mdatphotexecutables'],['eBPF','mdatpebpf']]);
      let imported=0,rows=0;
      for(const [index,s] of data.Steps.entries()) {
        if(!shape(s,['Step','Check','Captured','Status','Level','Data'])||s.Step!==index+1||
           !(modes.has(s.Check)||['Log level','Other'].includes(s.Check))||
           !['Imported','Unsupported','Failed','Empty','Invalid'].includes(s.Status)||
           (s.Check==='Other'?!['Unsupported','Failed','Empty'].includes(s.Status):s.Status==='Unsupported')||
           typeof s.Captured!=='string'||!/^([0-9]{4})-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}$/.test(s.Captured)||
           s.Captured.startsWith('0000')) return false;
        const stamp=s.Captured.replace(' ','T')+'Z',t=Date.parse(stamp);
        if(!Number.isFinite(t)||new Date(t).toISOString()!==stamp.replace('Z','.000Z')) return false;
        if(s.Status!=='Imported') {
          if(s.Level!=null||s.Data!=null) return false;
          continue;
        }
        imported++;
        if(s.Check==='Log level') {
          if(s.Data!=null||!['default','debug','info','verbose','warning','error'].includes(s.Level)) return false;
        } else {
          if(s.Level!=null||!s.Data?.InputKind||!profile(s.Data,modes.get(s.Check),s.Check!=='RTP JSON')) return false;
          rows+=s.Data.RowCount+(s.Data.SyscallRowCount??0);
          if(rows>100000) return false;
        }
      }
      return data.Imported===imported&&data.RowCount===rows;
    }
    return ['.txt','.log','.json'].includes(extension)&&profile(data,source.Format.toLowerCase(),extension!=='.json');
  }

  function showLinuxSession(report,opts) {
    const {Imported,RowCount,Steps}=report.Mdatp,hidden=report.ReportMetadata.Redacted;
    const available=Steps.filter(s=>s.Data);
    const current=available.find(s=>s.Step===opts.linuxStep)||available[0];
    const selectStep=step=>render({linuxStep:Number(step)});
    const fields=[
      numCol('Step','Step'),col('Check','Check',(v,r)=>r.Data?button(v,()=>selectStep(r.Step),'link'):text(v)),
      col('Outcome','Status'),...(hidden?[]:[col('Recorded','Captured'),col('Reported log level','Level')]),
      numCol('Rows',s=>s.Data?.RowCount),numCol('Listed count',s=>s.Data?.Count),numCol('Syscall rows',s=>s.Data?.SyscallRowCount)
    ];
    main.append(grid('Session checks',Steps,fields,{sub:fmt(Imported)+' of '+fmt(Steps.length)+' checks imported · '+
      fmt(RowCount)+' source and syscall records. Each check has its own measurement window. Times are as reported, with no time zone.',
      filters:[['Outcome',s=>s.Status]]}));
    if(Imported<Steps.length) main.append(notice('Some checks have no usable results. The session keeps their outcomes and omits the original log text.','info'));
    if(!hidden&&report.SourceInfo?.Sha256) main.append(hint('Saved input · '+text(report.SourceInfo.File)+' · SHA-256 '+text(report.SourceInfo.Sha256)));
    if(!current) {
      main.append(hint('This session contains no usable activity tables.'));
      return;
    }
    const selector=select('Session measurement',available.map(s=>[String(s.Step),'Step '+s.Step+' · '+s.Check]),
      String(current.Step),selectStep);
    main.append(panel(head('Step '+current.Step+' · '+current.Check,
      'Select a measurement to inspect its own contributions.'),body(selector)));
    showMdatp({...report,Mdatp:current.Data,SourceInfo:null},{step:current.Step});
  }

  function showSyscalls(data,hidden,stepCols) {
    const source=arr(data.SyscallRows),groups=arr(data.SyscallGroups),details=el('div','');
    function focus(group) {
      const shown=group?source.filter(r=>r.Id===group.Id):source;
      const table=grid('Syscall records',shown,[...stepCols,
        numCol('Row','Row'),numCol('Line','Line'),numCol('Syscall ID','Id'),numCol('Count','Count')
      ],{sub:group?'Rows for syscall ID '+group.Id+'.':'Each line belongs to the syscall ranking.',
        action:button('All syscall IDs',()=>focus())});
      details.firstChild?.dispose?.();
      details.replaceChildren(table);
      if(group) details.scrollIntoView({block:'nearest'});
    }
    const id=hidden?numCol('Syscall ID','Id'):
      col('Syscall ID','Id',(v,row)=>button(String(v),()=>focus(row),'link'),true);
    main.append(grid('Ranked syscall IDs',groups,[...stepCols,
      id,numCol('Count','Count'),col('Share','SharePct',percent,true),numCol('Rows','Rows')
    ],{sub:fmt(data.SyscallIdCount)+' distinct IDs in '+fmt(data.SyscallRowCount)+
      ' rows. Each share uses all listed syscall counts. The ID depends on the system architecture.'}));
    if(!hidden) { main.append(details);focus(); }
  }

  function showEventCoverage(data,stepCols) {
    const rate=v=>number(v)==null?'—':fmt(v,9);
    main.append(grid('Event coverage',[data],[...stepCols,
      numCol('Listed events','Count'),numCol('Reported total','ReportedEvents'),numCol('Unlisted','RemainingEvents'),
      col('Listed share','ListedPct',percent,true),numCol('Declared sources','DeclaredSources'),
      numCol('Input rows','RowCount'),numCol('Reported seconds','ReportedSeconds'),
      col('Reported events/s','ReportedRate',rate,true)
    ],{sub:'The console can show a subset of the sources. The rate is transcribed from the summary. Missing fields are left blank.'}));
  }

  function showMdatp(report,opts={}) {
    if(report.Mdatp.Metric==='Session') return showLinuxSession(report,opts);
    const stepCols=opts.step?[numCol('Step',()=>opts.step)]:[];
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
      if(data.InputKind) showEventCoverage(data,stepCols);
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
      const table=grid('Source records',shown,[...stepCols,...fields,col('Source','Source'),numCol(countLabel,'Count'),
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
    main.append(grid('Ranked sources',groups,[...stepCols,
      hidden?col('Source','Source'):openCol('Source','Source',focus),
      numCol(countLabel,'Count'),col('Share','SharePct',percent,true),
      numCol('Rows','Rows'),...(timed?[col('Scan time','DurationMs',precise,true,'','Scan time (ms)')]:[]),
      col('Identity','Identity')
    ],{sub:hidden?'Only grouped values and aliases are included.':'Select a source to see its input rows. Exact paths are case-sensitive. Entries with no path are grouped separately by name.'}));
    if(!hidden) { main.append(details);focus(); }
    if(ebpf) showSyscalls(data,hidden,stepCols);
  }
