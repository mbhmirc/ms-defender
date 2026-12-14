  // No path from a report is opened. Compare case-sensitive keys and
  // recompute table totals from the retained data before accepting a file.
  const ioDimensions=['Directory','Process','Extension','File','Operation'];
  const ioOperations=['Create','Read','Write','Cleanup','Close','Other'];
  const ioOutcomes=['Success','Information','Warning','Error'];
  const ioTime=x=>number(x)==null?'—':fmt(x,3)+' µs';
  const ioRatio=x=>number(x)==null?'—':fmt(x,3)+'×';
  const ioDisplay=x=>typeof x==='string'&&/^\s+$/.test(x)?'Whitespace ('+x.length+')':text(x);
  const ioUs=(label,key)=>col(label,key,ioTime,true,'',label+' (µs)');
  function ioKey(x,kind) {
    return kind==='Process'?x.ProcessName:kind==='File'?x.Path:x[kind];
  }
  function ioDirectory(input) {
    if(!input) return null;
    let path=input.replaceAll('/','\\');
    if(path.indexOf('\\\\',1)>=0) {
      const prefix=path.startsWith('\\\\')?'\\\\':'';
      path=prefix+path.slice(prefix.length).replace(/\\+/g,'\\');
    }
    let root=0;
    if(path.startsWith('\\\\')) {
      const start=path.toUpperCase().startsWith('\\\\?\\UNC\\')?8:2;
      const server=path.indexOf('\\',start),volume=server<0?-1:path.indexOf('\\',server+1);
      if(volume<0) return input;
      root=volume+(server===3&&volume===6&&path[5]===':'?1:0);
    } else if(path[0]==='\\') root=1;
    else if(/^[a-z]:/i.test(path)) root=path[2]==='\\'?3:2;
    if(path.length<=root) return input;
    return path.slice(0,Math.max(root,path.lastIndexOf('\\')))||input;
  }
  function ioExtensionMatches(path,value) {
    const slash=Math.max(path.lastIndexOf('\\'),path.lastIndexOf('/')),dot=path.lastIndexOf('.');
    if(dot<=slash||dot===path.length-1) return value==='(no extension)';
    const suffix=path.slice(dot);
    if(!/[^\x00-\x7f]/.test(suffix)) return suffix.toLowerCase()===value;
    // Invariant .NET casing is by code point, with no word-final sigma
    // or dotted-I expansion. Older Windows tables may preserve a letter.
    const expected=Array.from(value);
    let at=0;
    for(const c of suffix) {
      const actual=expected[at++],lower=c==='\u0130'?c:c.toLowerCase();
      if(actual!==lower&&!(c.charCodeAt(0)>127&&c===actual)) return false;
    }
    return at===expected.length;
  }
  function ioStamp(value) {
    const m=typeof value==='string'&&/^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,7}))?Z$/.exec(value);
    if(!m||m[1].startsWith('0000-')) return null;
    const time=Date.parse(m[1]+'Z');
    if(!Number.isFinite(time)||new Date(time).toISOString()!==m[1]+'.000Z') return null;
    return [time,Number((m[2]||'').padEnd(7,'0'))];
  }
  function validFileIo(r) {
    const io=r.IoTrace,s=io?.Summary,rows=io?.Rows,groups=io?.Groups,n=r.ReportMetadata?.TopN;
    const uint=(x,limit=Number.MAX_SAFE_INTEGER)=>Number.isSafeInteger(x)&&x>=0&&x<=limit;
    if(!s||!Array.isArray(rows)||!Array.isArray(groups)||!Array.isArray(io.Filters)||
       rows.length>100000||groups.length>50000||io.Filters.length>1024||rows.length!==s.Retained||
       !uint(n,10000)||!n||!['AvProfiler 1','Windows ETW'].includes(s.Origin)) return false;
    const ref=[s.CreateUs,s.ReadUs,s.WriteUs,s.DeleteUs,s.DeleteUs,s.ReadUs];
    const hasRef=ref.every(v=>uint(v,2147483647));
    if(!hasRef&&ref.some(x=>x!=null)) return false;
    if(s.ReportedFraction!=null&&!(number(s.ReportedFraction)!=null&&s.ReportedFraction>=0&&s.ReportedFraction<=1)) return false;
    const native=s.Origin==='Windows ETW',string=(value,max)=>typeof value==='string'&&value.length<=max&&!/[\x00-\x1f]/.test(value);
    if(r.ReportMetadata.Kind!=='FileIo'||!ioStamp(s.CapturedUtc)||s.Clock!==(native?'Request start':'Observer time')||
       (!native&&(typeof s.SourceHash!=='string'||!/^[0-9A-F]{64}$/.test(s.SourceHash)))||
       (s.Description!=null&&(typeof s.Description!=='string'||s.Description.length>2048))||
       (s.ProcessFilter!=null&&!string(s.ProcessFilter,2048))||
       (hasRef?!['Supplied','Local probe'].includes(s.BaselineSource):s.BaselineSource!=null)||
       io.Filters.some(f=>!string(f?.DriverName,256)||!string(f.VendorProduct,512)||!uint(f.Instances,2147483647)||
         number(f.Altitude)==null||f.Altitude<0||f.Altitude>1e9)) return false;
    const supplied={Directory:s.ImportedDirectories,Process:s.ImportedProcesses,Extension:s.ImportedExtensions,Operation:0,File:0};
    if(Object.values(supplied).some(x=>!uint(x,10000))||s.ImportedGroups!==Object.values(supplied).reduce((a,b)=>a+b,0)) return false;
    let sparse=0,blank=0;
    for(let i=0;i<rows.length;i++) {
      const row=rows[i];
      if(!uint(row.DurationUs,86400000000)||row.Ordinal!==i+1||!uint(row.ProcessId,2147483647)||
         !string(row.Path,32768)||!string(row.ProcessName,2048)||row.Directory!==ioDirectory(row.Path)||
         !string(row.Extension,32768)||!ioExtensionMatches(row.Path,row.Extension)||
         typeof row.StatusCode!=='string'||!/^0x[0-9A-F]{8}$/.test(row.StatusCode)||ioOutcomes[Number(row.StatusCode)>>>30]!==row.Status||
         !ioOperations.includes(row.Operation)||!ioStamp(row.Utc)) return false;
      if(native?(!uint(row.OffsetTicks)||!uint(row.DurationTicks,864000000000)||Math.floor(row.DurationTicks/10)!==row.DurationUs):
         row.OffsetTicks!=null||row.DurationTicks!=null) return false;
      if(!row.Path) sparse++;
      if(!row.ProcessName) blank++;
    }
    const close=(a,b)=>b==null?a==null:number(a)!=null&&Math.abs(a-b)<=1e-10*Math.max(1,Math.abs(b));
    function matches(g,entries) {
      if(g.Requests!==entries.length) return false;
      const times=[],counts=[0,0,0,0];
      let total=0,expected=0,above=0;
      for(const row of entries) {
        times.push(row.DurationUs);
        counts[Number(row.StatusCode)>>>30]++;
        total+=row.DurationUs;
        if(hasRef) {
          const base=ref[ioOperations.indexOf(row.Operation)];
          expected+=base;
          above+=Math.max(0,row.DurationUs-base);
        }
      }
      times.sort((a,b)=>a-b);
      const size=times.length, q=x=>size?times[Math.ceil(size*x/100)-1]:null;
      const oldMean=size?Math.floor(total/size):null;
      return Number.isSafeInteger(total)&&g.TotalUs===total&&g.P50Us===q(50)&&g.P95Us===q(95)&&g.P99Us===q(99)&&
        g.MinUs===(times[0]??null)&&g.MaxUs===(times.at(-1)??null)&&g.Errors===counts[3]&&g.Warnings===counts[2]&&
        g.Informational===counts[1]&&g.Success===counts[0]&&g.LegacyMeanUs===oldMean&&close(g.MeanUs,size?total/size:null)&&
        g.BaselineUs===(size&&hasRef?expected:null)&&g.AboveBaselineUs===(size&&hasRef?above:null)&&
        close(g.Ratio,expected?total/expected:null)&&close(g.LegacyRatio,expected?oldMean/(expected/size):null)&&
        (g.SourceRatio==null||number(g.SourceRatio)!=null&&g.SourceRatio>=0);
    }
    if(s.MissingPaths!==sparse||s.MissingNames!==blank||!matches(s,rows)) return false;
    let available=0,used=0;
    for(const kind of ioDimensions) {
      const bins=new Map();
      for(const x of rows) {
        const key=ioKey(x,kind);
        if(!key) continue;
        if(!bins.has(key)) bins.set(key,{key,total:0,entries:[]});
        const entry=bins.get(key);
        entry.total+=x.DurationUs;
        entry.entries.push(x);
      }
      if(supplied[kind]>bins.size) return false;
      available+=bins.size;
      const ranked=[...bins.values()].sort((a,b)=>b.total-a.total).slice(0,n);
      for(let i=0;i<ranked.length;i++) {
        const g=groups[used++];
        if(!g||g.Dimension!==kind||g.Key!==ranked[i].key||g.Rank!==i+1||(g.SourceRatio!=null)!==(i<supplied[kind])||!matches(g,ranked[i].entries)) return false;
      }
    }
    return used===groups.length&&s.AvailableGroups===available;
  }

  function ioComparison(before,after,dimension) {
    const index=t=>new Map(t.Groups.filter(g=>g.Dimension===dimension).map(g=>[g.Key,g]));
    const a=index(before),b=index(after);
    const diff=[...new Set([...a.keys(),...b.keys()])].map(key=>{
      const x=a.get(key),y=b.get(key),paired=x&&y;
      return {key,from:x?.MeanUs,to:y?.MeanUs,old:x?.Requests,next:y?.Requests,
        p95:paired?y.P95Us-x.P95Us:null,delta:paired?y.TotalUs-x.TotalUs:null,
        change:paired&&x.MeanUs>0?(y.MeanUs/x.MeanUs-1)*100:null,match:paired?'Both':x?'Baseline only':'Current only'};
    });
    return grid('Latency comparison',diff,[col(dimension,'key',null,false,'path'),numCol('Before count','old'),
      numCol('After count','next'),ioUs('Before mean','from'),ioUs('After mean','to'),col('Mean change','change',percent,true,'','Mean change (%)'),
      ioUs('P95 change','p95'),ioUs('Total change','delta'),col('Presence','match')],
      {sort:7,filters:[['Group presence',o=>o.match]],sub:'Only shared groups have a delta. A change in the operation mix, scope or volume can shift the mean.'});
  }
  function renderFileIo(r) {
    const io=r.IoTrace,s=io.Summary,redacted=!!r.ReportMetadata.Redacted;
    if(!redacted&&reports.some(item=>item.IoTrace&&(item.ReportMetadata.Redacted||!validFileIo(item)))) {
      main.append(notice('Invalid file operation data. Check counts, durations, groups and the measurement clock.','bad'));
      return;
    }
    const rows=io.Rows;
    let dimension='Directory',selection=null,bucket=null,groups,operations,comparison;
    const history=reports.map((x,i)=>[i,x]).filter(([i,x])=>i!==current&&x.IoTrace);
    let prior=history.some(([i])=>i===baseline)?baseline:history.at(-1)?.[0];
    const info=()=>detail('Capture details',
      group('Measurement',descriptions([['Source',s.Origin],['Clock',s.Clock],['Reported capture UTC',s.CapturedUtc],
        ['Process filter',s.ProcessFilter],['Description',s.Description],['SHA-256',s.SourceHash],
        ['Missing paths',fmt(s.MissingPaths)],['Missing process names',fmt(s.MissingNames)],
        ['Verified source groups',fmt(s.ImportedGroups)],['Listed groups',fmt(io.Groups.length)+' of '+fmt(s.AvailableGroups)]])),
      group('Reference',descriptions([['Source',s.BaselineSource],['Create',ioTime(s.CreateUs)],['Read',ioTime(s.ReadUs)],
        ['Write',ioTime(s.WriteUs)],['Delete',ioTime(s.DeleteUs)],['Expected total',ioTime(s.BaselineUs)],
        ['Observed / expected',ioRatio(s.Ratio)],['Sum above reference',ioTime(s.AboveBaselineUs)],
        ['Source estimate',s.ReportedFraction==null?null:percent(100*s.ReportedFraction)]]),
        hint('Each operation contributes only its positive excess. Cleanup and close use the delete reference. Other uses read. The source estimate is copied separately. Neither calculation identifies a driver.')));
    const tools=el('div','actions',button('Capture details',info,'','diagnostics'));
    if(history.length) tools.prepend(el('label','picker','Baseline',
      select('File operation baseline',history.map(([i])=>[i,(i+1)+' · '+label(i)]),prior,v=>{prior=+v;paintGroups();})));
    main.append(el('div','stream-status',hint('File system latency includes every component in the I/O path. It cannot isolate antivirus delay.'),tools));
    main.append(el('div','metrics',
      kpi('File operations',fmt(rows.length),fmt(s.Errors)+' errors · '+fmt(s.Warnings)+' warnings','fileio'),
      kpi('Summed latency',ioTime(s.TotalUs),'Overlapping operations can add up','clock','purple'),
      kpi('95th percentile',ioTime(s.P95Us),'Median '+ioTime(s.P50Us)+' · P99 '+ioTime(s.P99Us),'timing'),
      kpi('Relative to reference',ioRatio(s.Ratio),s.AboveBaselineUs==null?'No calibration supplied':ioTime(s.AboveBaselineUs)+' above reference','activity')));
    if(s.MissingPaths||s.MissingNames) main.append(notice(fmt(s.MissingPaths)+' missing paths · '+fmt(s.MissingNames)+' missing process names. Unnamed operations remain in the totals.','info'));
    if(!rows.length) main.append(empty('No completed file operations in this capture.'));
    const bands=[[0,1,'0 µs'],[1,10,'1–9 µs'],[10,100,'10–99 µs'],[100,1000,'100–999 µs'],[1000,10000,'1–9.99 ms'],[10000,Infinity,'10 ms or more']];
    const bandFor=x=>bands.findIndex(([low,high])=>x.DurationUs>=low&&x.DurationUs<high);
    const dist=el('div','io-bars'),mix=el('div','io-bars');
    function bars(node,items,choose,selected,events) {
      node.replaceChildren();
      const high=Math.max(1,...items.map(x=>x[1]));
      items.forEach(([key,value],i)=>{
        const b=button(el('span','',key),()=>choose(i),'rank');
        b.disabled=!(events?events[i]:value);
        b.setAttribute('aria-pressed',selected===i);
        b.append(track(value/high),el('b','',fmt(value)));
        node.append(b);
      });
    }
    const counts=bands.map(()=>0),totals=ioOperations.map(()=>0),events=ioOperations.map(()=>0);
    for(const row of rows) {
      counts[bandFor(row)]++;
      const index=ioOperations.indexOf(row.Operation);
      totals[index]+=row.DurationUs;events[index]++;
    }
    const holder=el('div'),opHolder=el('div'),pair=el('div'),status=el('div','stream-status');
    const selector=select('Group operations by',ioDimensions.map(k=>[k,k]),dimension,v=>{
      dimension=v;selection=null;bucket=null;paintGroups();if(rows.length) paintRows();
    });
    function selectGroup(g) { selection=g.Key;bucket=null;paintRows();status.scrollIntoView({block:'nearest'}); }
    function paintGroups() {
      groups?.dispose?.();
      comparison?.dispose?.();
      const data=io.Groups.filter(g=>g.Dimension===dimension);
      groups=grid('Latency by group',data,[
        col(dimension,'Key',(k,g)=>button(ioDisplay(k),()=>selectGroup(g),'link'),false,'path'),numCol('Operations','Requests'),ioUs('Total','TotalUs'),
        ioUs('Mean','MeanUs'),ioUs('Median','P50Us'),ioUs('P95','P95Us'),ioUs('P99','P99Us'),
        ioUs('Maximum','MaxUs'),numCol('Errors','Errors'),numCol('Warnings','Warnings'),
        col('Reference ratio','Ratio',ioRatio,true),ioUs('Above reference','AboveBaselineUs'),ioUs('Minimum','MinUs'),
        ioUs('Integer mean','LegacyMeanUs'),col('Integer ratio','LegacyRatio',ioRatio,true),col('Source ratio','SourceRatio',ioRatio,true)
      ],{sort:2,sub:'Select a group to inspect the underlying operations. Integer mean and ratio follow the source convention.',action:selector});
      holder.replaceChildren(groups);
      if(prior!=null) {
        const before=reports[prior];
        comparison=ioComparison(before.IoTrace,io,dimension);
        const changed=['ComputerName','RecordDuration','TopN'].some(k=>r.ReportMetadata[k]!==before.ReportMetadata[k])||
          io.Summary.ProcessFilter!==before.IoTrace.Summary.ProcessFilter||io.Summary.Origin!==before.IoTrace.Summary.Origin;
        pair.replaceChildren(...(changed?[notice('Host, capture duration, source, filter or group limit differs. Inspect the capture details before comparing.')]:[]),comparison);
      }
    }
    const inspect=x=>detail(x.Operation+' · '+text(x.Path),group('File operation',descriptions([
      ['Process',x.ProcessName],['Process ID',x.ProcessId],['File',x.Path],['Latency',ioTime(x.DurationUs)],
      ['Status',x.Status],['NTSTATUS',x.StatusCode],['UTC',x.Utc],['Clock',s.Clock],
      ['Start offset',scanLabel(scanMs(x.OffsetTicks))],['Duration in 100 ns ticks',x.DurationTicks]])));
    function reset() { bucket=null;selection=null;paintRows(); }
    function paintRows() {
      bars(dist,bands.map((v,i)=>[v[2],counts[i]]),i=>{bucket=bucket===i?null:i;selection=null;paintRows();},bucket);
      bars(mix,ioOperations.map((v,i)=>[v,totals[i]]),i=>{
        dimension='Operation';selector.value=dimension;paintGroups();selectGroup({Key:ioOperations[i]});
      },dimension==='Operation'?ioOperations.indexOf(selection):-1,events);
      const data=bucket!=null?rows.filter(x=>bandFor(x)===bucket):
        selection==null?rows:rows.filter(x=>ioKey(x,dimension)===selection);
      const selected=bucket!=null?bands[bucket][2]:selection==null?'Full capture':dimension+' · '+ioDisplay(selection);
      status.replaceChildren(el('div','readings',el('strong','',selected),fmt(data.length)+' operations',ioTime(sum(data,'DurationUs'))+' summed'),
        button('All operations',reset,'','close'));
      operations?.dispose?.();
      operations=grid('File operations',data,[
        openCol('File','Path',inspect,'path'),col('Process','ProcessName'),col('Operation','Operation'),ioUs('Latency','DurationUs'),
        col('Outcome','Status',v=>tag(v,v==='Error'?'bad':v==='Warning'?'warn':'neutral')),
        ...(!redacted?[col('NTSTATUS','StatusCode'),numCol('PID','ProcessId'),col('UTC','Utc')]:[]),
        numCol('Source row','Ordinal'),...(rows[0].DurationTicks!=null?[numCol('Offset ticks','OffsetTicks'),numCol('Duration ticks','DurationTicks')]:[])
      ],{sort:3,filters:[['Operation type',x=>x.Operation],['Outcome class',x=>x.Status]],
        sub:s.Clock==='Observer time'?'UTC is the source observation time. No exact start time is inferred.':'Durations in microseconds. Tick columns retain 100 ns precision where available.'});
      opHolder.replaceChildren(operations);
    }
    if(rows.length) main.append(el('div','graphs',
      panel(head('Latency distribution','Count by duration · select to filter'),body(dist)),
      panel(head('Operation mix','Summed microseconds · select to inspect'),body(mix))),holder,status,opHolder,pair);
    else if(history.length) main.append(holder,pair);
    if(io.Filters?.length) main.append(grid('File system filters',io.Filters,[col('Driver','DriverName'),col('Product','VendorProduct'),
      numCol('Instances','Instances'),numCol('Altitude','Altitude')],{sort:3,sub:'Inventory from the capture. Presence alone cannot explain latency.'}));
    paintGroups();if(rows.length) paintRows();
  }
