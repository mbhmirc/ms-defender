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
      // Only code points with a newer mapping in Chromium than
      // Windows' invariant table may be preserved by the producer.
      if(actual!==lower) {
        const cp=c.codePointAt(0);
        const newer=cp===7305||cp===42955||cp===42956||cp===42958||cp===42962||cp===42964||
          cp===42970||cp===42972||(cp>=68944&&cp<=68965)||(cp>=93856&&cp<=93880);
        if(!newer||c!==actual) return false;
      }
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
  // Prefix lengths of the merged intervals let us measure each intersection
  // with binary searches even when thousands of scans cover the same file.
  function ioIntervals(records) {
    const starts=[],ends=[],blocks=[];
    for(const row of records) if(row.DurationTicks>0) {
      starts.push(row.OffsetTicks);
      ends.push(row.OffsetTicks+row.DurationTicks);
    }
    starts.sort((a,b)=>a-b);
    ends.sort((a,b)=>a-b);
    let elapsed=0;
    for(let i=0;i<starts.length;i++) {
      const prior=blocks.at(-1);
      if(!prior||prior.end<starts[i]) {
        if(prior) elapsed+=prior.end-prior.start;
        blocks.push({start:starts[i],end:ends[i],elapsed});
      } else prior.end=ends[i];
    }
    function before(array,time) {
      let lo=0,hi=array.length;
      while(lo<hi) {
        const mid=(lo+hi)>>1;
        if((array===blocks?blocks[mid].start:array[mid])<time) lo=mid+1; else hi=mid;
      }
      return lo;
    }
    function covered(time) {
      const block=blocks[before(blocks,time)-1];
      return block?block.elapsed+Math.min(time,block.end)-block.start:0;
    }
    return row=>{
      if(!row.DurationTicks) return [0,0];
      const start=row.OffsetTicks,end=start+row.DurationTicks;
      return [before(starts,end)-before(ends,start+1),covered(end)-covered(start)];
    };
  }
  function validIoLinks(io,uint) {
    const {ScanCoverage:s,Scans:scans,Overlap:overlap,Rows:rows}=io;
    if(s===undefined&&scans===undefined&&overlap===undefined) return true;
    if(!io.Capture||!s||!Array.isArray(scans)||!Array.isArray(overlap)||scans.length>100000||overlap.length>rows.length||
       !uint(s.Pairs)||!uint(s.Omitted)||s.Pairs-s.Omitted>100000||s.Pairs-s.Omitted<scans.length||
       (s.Omitted>0&&s.Pairs-s.Omitted<Math.floor(25165824/32755))||s.Pending>32768||
       s.MatchingScans!==scans.length||s.OverlappingOperations!==overlap.length) return false;
    for(const key of ['LostEvents','LostBuffers','InvalidTimes','Pending','MissingActivity','OrphanStops','IdConflicts',
        'DuplicateStarts','AmbiguousStops','DroppedStarts','ExpiredStarts','InvalidSchema'])
      if(!uint(s[key],4294967295)) return false;
    const files=new Map(),cap=(io.Capture.DurationSeconds+30)*1e7;
    let first=0,last=0;
    for(const x of scans) {
      if(!x||!uint(x.FileOrdinal,rows.length)||!x.FileOrdinal||!Number.isSafeInteger(x.OffsetTicks)||
         !uint(x.DurationTicks,cap)||x.OffsetTicks< -cap||x.OffsetTicks+x.DurationTicks>cap) return false;
      first=Math.min(first,x.OffsetTicks);
      last=Math.max(last,x.OffsetTicks+x.DurationTicks);
      const path=rows[x.FileOrdinal-1].Path;
      if(!files.has(path)) files.set(path,{scans:[],ops:[]});
      files.get(path).scans.push(x);
    }
    for(const row of rows) {
      files.get(row.Path)?.ops.push(row);
      last=Math.max(last,row.OffsetTicks+row.DurationTicks);
    }
    if(last-first>cap) return false;
    let n=0,total=0,hits=0,matched=0;
    for(const f of files.values()) {
      const query=ioIntervals(f.ops);
      f.query=ioIntervals(f.scans);
      for(const row of f.scans) {
        const [count,ticks]=query(row);
        if(f.ops[0].Ordinal!==row.FileOrdinal||row.Operations!==count||row.OverlapTicks!==ticks) return false;
        if(count) matched++;
      }
    }
    for(const row of rows) {
      const file=files.get(row.Path);
      if(!file) continue;
      const [count,ticks]=file.query(row);
      if(!count) continue;
      const item=overlap[n++];
      if(!item||item.Ordinal!==row.Ordinal||item.Scans!==count||item.OverlapTicks!==ticks) return false;
      total+=ticks;hits+=count;
    }
    return n===overlap.length&&matched===s.OverlappingScans&&s.Intersections===hits&&s.OperationTicks===total;
  }
  function ioFileLabel(path) {
    if(!path||/[\/?*|"<>\x00-\x1f]/.test(path)) return false;
    const valid=s=>s.length>0&&!/[. ]$/.test(s);
    const at=path.indexOf(':');
    if(at>=0) {
      if(at<=path.lastIndexOf('\\')) return false;
      const fields=path.slice(at+1).split(':');
      if(fields.length>2||(fields.length===2&&!/^\$data$/i.test(fields[1]))||
         (fields[0].length?!valid(fields[0]):fields.length!==2)) return false;
      path=path.slice(0,at);
    }
    return path.split('\\').every(valid);
  }
  function validIoWindow(r,uint,string) {
    const {Capture:c,Summary:s,Rows:rows,Calibration:probe,Filters:filters}=r.IoTrace;
    if(!c||!uint(c.DurationSeconds,300)||!c.DurationSeconds||c.DurationSeconds!==r.ReportMetadata.RecordDuration||
       !uint(c.Limit,100000)||!c.Limit||rows.length>c.Limit||!uint(c.ProcessId,2147483647)||c.SessionClosed!==true||
       !string(c.ScopeRoot,32767)||!/^[a-z]:\\[^\\]/i.test(c.ScopeRoot)||/[:/*?]|\\$/.test(c.ScopeRoot.slice(2))||
       !['Collected','Not collected','Unavailable'].includes(c.FilterStatus)||(c.FilterStatus==='Collected')!==!!filters.length||
       s.SourceHash!=null||s.ReportedFraction!=null||s.Description!=null||s.ProcessFilter!=null||s.ImportedGroups!==0) return false;
    const version=r.ReportMetadata.SchemaVersion;
    if(version!==3&&version!==4) return false;
    const legacy=version===3&&c.InvalidNames===undefined&&c.StreamRequests===undefined&&c.SkippedDirectories===undefined;
    if(legacy?r.IoTrace.ScanCoverage!==undefined:(!uint(c.InvalidNames)||!uint(c.SkippedDirectories)||!uint(c.StreamRequests))) return false;
    for(const key of ['Eligible','Pairs','TotalTicks','RetainedTicks','Omitted','Pending','CapacityDrops','OpenFiles',
        'ReusedRequests','ReusedObjects','InvalidTimes','InvalidSchema','MissingKeys','Unconfirmed','UnknownPids','LostEvents','LostBuffers'])
      if(!uint(c[key])) return false;
    if(c.Pairs!==rows.length+c.Omitted||(!rows.length&&c.Pairs)||c.Pending>32768||c.OpenFiles>32768||
       c.LostEvents>4294967295||c.LostBuffers>4294967295||c.Eligible<c.Pairs+c.Pending+c.CapacityDrops+c.MissingKeys||
       c.UnknownPids>c.Pairs||(c.ProcessId&&c.UnknownPids)) return false;
    const drivers=new Set();
    for(const f of filters) {
      // OrdinalIgnoreCase never expands a character into multiple letters.
      const id=Array.from(f.DriverName,c=>{
        const upper=c.toUpperCase();
        return upper.length===c.length&&c!=='\u0131'&&c!=='\u017f'?upper:c;
      }).join('');
      if(!f.DriverName||f.DriverName.trim()!==f.DriverName||f.VendorProduct!==''||drivers.has(id)) return false;
      drivers.add(id);
    }
    const [utc,fraction]=ioStamp(s.CapturedUtc);
    const relative=stamp=>{
      const [ms,ticks]=ioStamp(stamp);
      return (ms-utc)*10000+ticks-fraction;
    };
    let first=Infinity,total=0,unknown=0,chars=0,streams=0;
    for(const row of rows) first=Math.min(first,relative(row.Utc));
    for(const x of rows) {
      const start=relative(x.Utc);
      if(!Number.isSafeInteger(start)||start<0||start+x.DurationTicks>(c.DurationSeconds+15)*1e7||
          x.OffsetTicks!==start-first||x.Operation==='Other'||!x.Path.startsWith(c.ScopeRoot+'\\')||
          (c.ProcessId&&c.ProcessId!==x.ProcessId)||x.ProcessId===null&&x.ProcessName) return false;
      const path=x.Path.slice(3);
      if(!ioFileLabel(path)) return false;
      if(path.includes(':')) streams++;
      if(x.ProcessId===null) unknown++;
      total+=x.DurationTicks;chars+=x.Path.length;
    }
    if((legacy?streams!==0:c.StreamRequests!==streams)||chars>25165824||(c.Omitted&&rows.length<c.Limit&&chars<=25165824-32768)||
       c.TotalTicks-total>c.Omitted*(c.DurationSeconds+15)*1e7) return false;
    if(!Number.isSafeInteger(total)||c.RetainedTicks!==total||c.TotalTicks<total||(!c.Omitted&&c.TotalTicks!==total)||
        unknown>c.UnknownPids||c.UnknownPids>unknown+c.Omitted) return false;
    if(s.BaselineSource!=='Local probe') return probe===undefined;
    if(!Array.isArray(probe)||probe.length<3||probe.length>100) return false;
    const trim=Math.floor(probe.length/5);
    for(const field of ['CreateUs','ReadUs','WriteUs','DeleteUs']) {
      if(probe.some((row,i)=>row?.Ordinal!==i+1||!uint(row[field],2147483647))) return false;
      const values=probe.map(row=>row[field]).sort((a,b)=>a-b).slice(trim,probe.length-trim);
      if(Math.floor(values.reduce((a,b)=>a+b,0)/values.length)!==s[field]) return false;
    }
    return true;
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
    if(!native&&(io.Capture!==undefined||io.Calibration!==undefined||r.ReportMetadata.RecordDuration!=null||s.BaselineSource==='Local probe')) return false;
    const supplied={Directory:s.ImportedDirectories,Process:s.ImportedProcesses,Extension:s.ImportedExtensions,Operation:0,File:0};
    if(Object.values(supplied).some(x=>!uint(x,10000))||s.ImportedGroups!==Object.values(supplied).reduce((a,b)=>a+b,0)) return false;
    let sparse=0,blank=0;
    for(let i=0;i<rows.length;i++) {
      const row=rows[i];
      if(!uint(row.DurationUs,86400000000)||row.Ordinal!==i+1||(!(native&&row.ProcessId===null)&&!uint(row.ProcessId,2147483647))||
         !string(row.Path,32768)||!string(row.ProcessName,2048)||row.Directory!==ioDirectory(row.Path)||
         !string(row.Extension,32768)||!ioExtensionMatches(row.Path,row.Extension)||
         typeof row.StatusCode!=='string'||!/^0x[0-9A-F]{8}$/.test(row.StatusCode)||ioOutcomes[Number(row.StatusCode)>>>30]!==row.Status||
         !ioOperations.includes(row.Operation)||!ioStamp(row.Utc)) return false;
      if(native?(!uint(row.OffsetTicks)||!uint(row.DurationTicks,864000000000)||Math.floor(row.DurationTicks/10)!==row.DurationUs):
         row.OffsetTicks!=null||row.DurationTicks!=null) return false;
      if(!row.Path) sparse++;
      if(!row.ProcessName) blank++;
    }
    if((native&&!validIoWindow(r,uint,string))||!validIoLinks(io,uint)) return false;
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
  function ioOverlaps(rows) {
    // Half-open intervals. At any start, the earlier interval with the
    // furthest end proves overlap. Any others still active are already marked.
    const involved=new Set();
    let end=-1,last=null;
    for(const row of rows.filter(x=>x.DurationTicks>0).sort((a,b)=>a.OffsetTicks-b.OffsetTicks)) {
      if(row.OffsetTicks<end) {
        involved.add(row);
        involved.add(last);
      }
      if(row.OffsetTicks+row.DurationTicks>end) {
        end=row.OffsetTicks+row.DurationTicks;
        last=row;
      }
    }
    return involved;
  }
  const partialIo=c=>c&&(c.Omitted||c.Pending||c.CapacityDrops||c.InvalidSchema||c.InvalidNames||c.InvalidTimes||
    c.LostBuffers||c.LostEvents||c.ReusedRequests||c.Unconfirmed||c.MissingKeys);
  function ioCoverageWarning(who,c) {
    return partialIo(c)?[notice(who+' coverage is partial. '+fmt(c.Pairs-c.Omitted)+' retained · '+
      fmt(c.Omitted)+' omitted · '+fmt(c.Pending)+' pending · '+fmt(c.LostEvents)+' events lost · '+
      fmt(c.LostBuffers)+' buffers lost. Totals and percentiles describe retained operations only.')]:[];
  }
  function ioWindowDetails(c) {
    if(!c) return null;
    return group('Capture coverage',descriptions([
      ['Directory',c.ScopeRoot],['Initiating PID',c.ProcessId===0?'All processes':c.ProcessId],['Requested seconds',c.DurationSeconds],
      ['Session closed',c.SessionClosed?'Yes':'Unconfirmed'],['Filter inventory',c.FilterStatus],['Eligible starts',c.Eligible],
      ['Paired operations',c.Pairs],['Retention limit',c.Limit],['Removed from window',c.Omitted],
      ['Summed ticks',c.TotalTicks],['Retained ticks',c.RetainedTicks],['Unfinished',c.Pending],['Open objects',c.OpenFiles],
      ['State limit drops',c.CapacityDrops],['Reused request IDs',c.ReusedRequests],['Reused objects',c.ReusedObjects],
      ['Invalid times',c.InvalidTimes],['Unsupported events',c.InvalidSchema],['Unsupported names',c.InvalidNames],['Explicit stream requests',c.StreamRequests],
      ['Directory markers skipped',c.SkippedDirectories],['Missing keys',c.MissingKeys],
      ['Unconfirmed links',c.Unconfirmed],['Unknown PIDs',c.UnknownPids],['ETW events lost',c.LostEvents],['Buffers lost',c.LostBuffers]
    ]),hint('Only requests tied to an observed create inside the directory are included. Handles that were already open may be invisible. Multiprocess requests may be absent with a PID filter.'));
  }
  function ioSensitivity(io,margin) {
    // Shift both endpoints of each non-empty scan. The operations stay
    // fixed. This is a sensitivity test, not a model of timing accuracy.
    const windows=new Map(),border=new Set();
    for(const s of io.Scans) {
      if(s.DurationTicks===0) continue;
      const path=io.Rows[s.FileOrdinal-1].Path;
      if(!windows.has(path)) windows.set(path,[]);
      windows.get(path).push(s);
    }
    function shifted(scans,delta) {
      return ioIntervals(scans.map(x=>({OffsetTicks:x.OffsetTicks-delta,DurationTicks:x.DurationTicks+2*delta})));
    }
    for(const [path,list] of windows)
      windows.set(path,{wide:shifted(list,margin),tight:shifted(list,-margin)});
    let stable=0;
    for(const row of io.Rows) {
      const pair=windows.get(row.Path);
      if(!pair) continue;
      if(pair.tight(row)[0]) stable++;
      else if(pair.wide(row)[0]) border.add(row);
    }
    return {border,stable,extra:border.size+stable-io.Overlap.length};
  }
  function ioScanSummary(s) {
    if(!s) return null;
    return group('Scan stream coverage',descriptions([
      ['Scan pairs across the host',s.Pairs],['Removed before matching',s.Omitted],['Same file',s.MatchingScans],
      ['Scans during file operations',s.OverlappingScans],['Operations during scans',s.OverlappingOperations],
      ['Intersections',s.Intersections],['Covered operation ticks',s.OperationTicks],['Events lost',s.LostEvents],
      ['Buffers lost',s.LostBuffers],['Unfinished',s.Pending],['Unmatched stops',s.OrphanStops],
      ['Missing activities',s.MissingActivity],['ID conflicts',s.IdConflicts],['Invalid clocks',s.InvalidTimes],
      ['Duplicate starts',s.DuplicateStarts],['Ambiguous stops',s.AmbiguousStops],['Dropped starts',s.DroppedStarts],
      ['Expired starts',s.ExpiredStarts],['Unknown schemas',s.InvalidSchema]
    ]),hint('Only scan intervals on exact retained file paths are included. Offsets refer to the first retained file operation. A scan can start earlier and have a negative offset.'));
  }
  function renderFileIo(r) {
    const io=r.IoTrace,s=io.Summary,redacted=!!r.ReportMetadata.Redacted;
    if(!redacted&&reports.some(item=>item.IoTrace&&(item.ReportMetadata.Redacted||!validFileIo(item)))) {
      main.append(notice('Invalid file operation data. Check counts, durations, groups and the measurement clock.','bad'));
      return;
    }
    const rows=io.Rows,c=io.Capture;
    let dimension='Directory',selection=null,bucket=null,groups,operations,comparison;
    const history=reports.map((x,i)=>[i,x]).filter(([i,x])=>i!==current&&x.IoTrace);
    let prior=history.some(([i])=>i===baseline)?baseline:history.at(-1)?.[0];
    const info=()=>detail('Capture details',
      group('Measurement',descriptions([['Source',s.Origin],['Clock',s.Clock],['Reported capture UTC',s.CapturedUtc],
        ['Process filter',s.ProcessFilter],['Description',s.Description],['SHA-256',s.SourceHash],
        ['Missing paths',fmt(s.MissingPaths)],['Missing process names',fmt(s.MissingNames)],
        ['Verified source groups',fmt(s.ImportedGroups)],['Listed groups',fmt(io.Groups.length)+' of '+fmt(s.AvailableGroups)]])),
      ioWindowDetails(c),ioScanSummary(io.ScanCoverage),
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
    const overlapping=c?ioOverlaps(rows):null;
    if(c) {
      const stats=intervalStats(rows.map(x=>({start:x.OffsetTicks,length:x.DurationTicks})));
      const warn=partialIo(c);
      if(c.InvalidNames==null) main.append(notice('Earlier file report. Skipped names, directory markers and explicit stream counts are unavailable.','info'));
      const inspectOverlap=button('Overlapping operations',()=>{
        bucket='overlap';selection=null;paintRows();status.scrollIntoView({block:'nearest'});
      },'link');
      inspectOverlap.disabled=!overlapping.size;
      main.append(panel(head('Request timing','Retained requests · 100 ns source precision'),
        body(el('div','readings',el('strong','',fmt(rows.length)+' of '+fmt(c.Pairs)+' pairs'),
          ioTime(c.RetainedTicks/10)+' exact sum',
          ...(rows.length?[ioTime(scanTicks(stats.busy)/10)+' active',ioTime(scanTicks(stats.overlap)/10)+' overlap',
            'Peak '+fmt(stats.peak),inspectOverlap]:[])),
        hint('Active time counts each instant once. Overlap includes time with at least two active operations. Integer microsecond tables truncate each request individually.'))));
      if(warn) main.append(notice('Partial window. '+fmt(c.Omitted)+' omitted · '+fmt(c.Pending)+' pending · '+
        fmt(c.LostEvents)+' events lost · '+fmt(c.LostBuffers)+' buffers lost. Review capture details for incomplete links or unsupported events.'));
      if(c.FilterStatus==='Unavailable') main.append(notice('Windows did not return a complete file filter inventory.','info'));
    }
    const sc=io.ScanCoverage,links=new Map((io.Overlap||[]).map(x=>[x.Ordinal,x]));
    let border=null;
    if(sc) {
      const reading=el('div','readings');
      const sensitive=button('Timing-sensitive operations',()=>{
        bucket='sensitive';selection=null;paintRows();status.scrollIntoView({block:'nearest'});
      },'link');
      sensitive.disabled=true;
      const margin=select('Scan timing margin',[[0,'Recorded'],[1,'1 µs'],[10,'10 µs'],[100,'100 µs'],[1000,'1 ms']],0,value=>{
        if(bucket==='sensitive') reset();
        border=null;
        if(!Number(value)) {
          reading.replaceChildren();
          sensitive.disabled=true;
          return;
        }
        const test=ioSensitivity(io,Number(value)*10);
        border=test.border;
        reading.replaceChildren(el('strong','',fmt(test.stable)+' remain after trimming'),
          fmt(test.extra)+' additional with extension',fmt(test.border.size)+' sensitive',sensitive);
        sensitive.disabled=!test.border.size;
      });
      const connected=button('Operations during scans',()=>{
        bucket='scan';selection=null;paintRows();status.scrollIntoView({block:'nearest'});
      },'link');
      connected.disabled=!links.size;
      main.append(panel(head('File operations and Defender scans','Exact path and time intersection'),
        body(el('div','readings',el('strong','',fmt(sc.OverlappingOperations)+' operations during scans'),
          ioTime(sc.OperationTicks/10)+' covered',fmt(sc.Intersections)+' intersections',
          fmt(sc.OverlappingScans)+' of '+fmt(sc.MatchingScans)+' same-file scans',connected),
        hint('Each tick counts once per file operation, even under several scans. Multiple operations can run together. Overlap does not establish that a scan caused a delay.'),
        el('div','readings',el('label','picker','Scan timing margin',margin),reading),
        hint('Test a margin by trimming and extending both ends of each positive scan. This changes the sensitivity check only. The recorded counts and timings stay intact.'))));
      if(sc.Omitted||sc.LostEvents||sc.LostBuffers||sc.InvalidSchema||sc.DroppedStarts||sc.InvalidTimes||sc.IdConflicts||
         sc.MissingActivity||sc.DuplicateStarts||sc.AmbiguousStops||sc.Pending||sc.OrphanStops||sc.ExpiredStarts)
        main.append(notice('Some scan events were incomplete or outside the retained window. Review scan coverage before interpreting unmatched operations.'));
    }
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
          io.Summary.ProcessFilter!==before.IoTrace.Summary.ProcessFilter||io.Summary.Origin!==before.IoTrace.Summary.Origin||
          c?.ProcessId!==before.IoTrace.Capture?.ProcessId||c?.ScopeRoot!==before.IoTrace.Capture?.ScopeRoot||
          c?.Limit!==before.IoTrace.Capture?.Limit;
        pair.replaceChildren(...ioCoverageWarning('Baseline',before.IoTrace.Capture),...ioCoverageWarning('Current',c),
          ...(redacted&&c?[notice('Directory and PID are hidden. Check that the scopes matched before comparing.','info')]:[]),...(changed?[notice('Host, capture duration, source, filter or group limit differs. Inspect the capture details before comparing.')]:[]),comparison);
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
      const single=bucket&&typeof bucket==='object';
      const data=single?rows.filter(x=>x.Path===rows[bucket.FileOrdinal-1].Path&&x.DurationTicks>0&&bucket.DurationTicks>0&&
        x.OffsetTicks<bucket.OffsetTicks+bucket.DurationTicks&&x.OffsetTicks+x.DurationTicks>bucket.OffsetTicks):
        bucket==='sensitive'?rows.filter(x=>border.has(x)):bucket==='scan'?rows.filter(x=>links.has(x.Ordinal)):bucket==='overlap'?rows.filter(x=>overlapping.has(x)):bucket!=null?rows.filter(x=>bandFor(x)===bucket):
        selection==null?rows:rows.filter(x=>ioKey(x,dimension)===selection);
      const selected=single?'Scan at '+bucket.OffsetTicks+' ticks':bucket==='sensitive'?'Timing-sensitive operations':bucket==='scan'?'During same-file scans':bucket==='overlap'?'Concurrent requests':bucket!=null?bands[bucket][2]:selection==null?(partialIo(c)?'Retained operations':'Full capture'):dimension+' · '+ioDisplay(selection);
      status.replaceChildren(el('div','readings',el('strong','',selected),fmt(data.length)+' operations',ioTime(sum(data,'DurationUs'))+' summed'),
        button('All operations',reset,'','close'));
      operations?.dispose?.();
      operations=grid('File operations',data,[
        openCol('File','Path',inspect,'path'),col('Process','ProcessName'),col('Operation','Operation'),ioUs('Latency','DurationUs'),
        col('Outcome','Status',v=>tag(v,v==='Error'?'bad':v==='Warning'?'warn':'neutral')),
        ...(!redacted?[col('NTSTATUS','StatusCode'),numCol('PID','ProcessId'),col('UTC','Utc')]:[]),
        ...(sc?[numCol('Concurrent scans',x=>links.get(x.Ordinal)?.Scans||0),numCol('Covered ticks',x=>links.get(x.Ordinal)?.OverlapTicks||0)]:[]),
        numCol('Source row','Ordinal'),...(rows[0].DurationTicks!=null?[numCol('Offset ticks','OffsetTicks'),numCol('Duration ticks','DurationTicks')]:[])
      ],{sort:3,filters:[['Operation type',x=>x.Operation],['Outcome class',x=>x.Status]],
        sub:s.Clock==='Observer time'?'UTC is the source observation time. No exact start time is inferred.':'Durations in microseconds. Tick columns retain 100 ns precision where available.'});
      opHolder.replaceChildren(operations);
    }
    if(rows.length) main.append(el('div','graphs',
      panel(head('Latency distribution','Count by duration · select to filter'),body(dist)),
      panel(head('Operation mix','Summed microseconds · select to inspect'),body(mix))),holder,status,opHolder,pair);
    else if(history.length) main.append(holder,pair);
    if(io.Scans?.length) main.append(grid('Scans on the same files',io.Scans,[
      col('File',x=>rows[x.FileOrdinal-1].Path,(path,scan)=>button(ioDisplay(path),()=>{
        selection=null;bucket=scan;paintRows();status.scrollIntoView({block:'nearest'});
      },'link'),false,'path'),
      numCol('Operations','Operations'),numCol('Offset ticks','OffsetTicks'),numCol('Duration ticks','DurationTicks'),
      numCol('Covered ticks','OverlapTicks'),numCol('File row','FileOrdinal')
    ],{sort:4,sub:'Select a scan to see concurrent requests for that file. Covered ticks count each instant only once per scan.'}));
    if(io.Calibration?.length) main.append(grid('Reference samples',io.Calibration,[
      numCol('Sample','Ordinal'),ioUs('Create','CreateUs'),ioUs('Write','WriteUs'),ioUs('Open, read, close','ReadUs'),ioUs('Delete','DeleteUs')
    ],{sort:0,sub:'4 KiB files on the same drive · remove '+Math.floor(io.Calibration.length/5)+' at each end of each sorted series, then average the remaining samples. Cache and installed filter costs are included.'}));
    if(io.Filters?.length) main.append(grid('File system filters',io.Filters,[col('Driver','DriverName'),col('Product','VendorProduct'),
      numCol('Instances','Instances'),numCol('Altitude','Altitude')],{sort:3,sub:'Inventory from the capture. Presence alone cannot explain latency.'}));
    paintGroups();if(rows.length) paintRows();
  }
