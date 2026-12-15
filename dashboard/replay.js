  // Match each projected hit to its original rank. The private path list
  // stays in the source audit. Rejoining it is needed to verify membership.
  function nativeTraceLink(report) {
    return Object.hasOwn(report,'TraceLink')&&
      (report.TraceLink?.Method!=='Ranked scan match'||report.ReportMetadata?.RecordingSha256!=null)&&
      !Object.hasOwn(report.TraceLink??{},'ReplaySource');
  }
  function validateWorkloadReplay(report) {
    const workload=Object.hasOwn(report,'LoadReplay');
    if(!workload&&!nativeTraceLink(report))return;
    const insist=ok=>{if(!ok)throw Error('Invalid workload replay.');};
    const int=(n,max=Number.MAX_SAFE_INTEGER)=>Number.isSafeInteger(n)&&n>=0&&n<=max;
    const hash=s=>typeof s==='string'&&/^[A-Fa-f0-9]{64}$/.test(s);
    const ticks=ms=>{
      const t=scanTicks(ms);
      insist(int(t)&&scanMs(t)===ms);
      return t;
    };
    const field=s=>typeof s==='string'&&s.length<=32767&&!/[\u0000-\u001f]/.test(s);
    const leaf=s=>(s??'').split(/[\\/]/).at(-1);
    const path=s=>{
      if(!field(s))return null;
      let v=s.replaceAll('/','\\');
      if(v.startsWith('\\\\?\\'))v=v.slice(4);
      if(!/^[A-Za-z]:\\/.test(v)||v.slice(2).includes(':')||v.includes('\\\\')||v.endsWith('\\')||
         v.includes('\\.\\')||v.includes('\\..\\'))return null;
      // Invariant path casing does not expand one character into several
      // (for example U+00DF into "SS") or merge dotless i with ASCII I.
      if(/\\\.{1,2}$/.test(v))return null;
      if(/^[\x00-\x7f]+$/.test(v))return v.toUpperCase();
      return Array.from(v,c=>{
        const upper=c.toUpperCase();
        return c==='\u0131'||upper.length!==c.length?c:upper;
      }).join('');
    };
    try{
      const meta=report.ReportMetadata,link=report.TraceLink,load=report.LoadEvidence,replay=report.LoadReplay,p=report.ScanProfile;
      insist(meta.Kind==='Investigation'&&link.Method==='Recording SHA-256'&&p.Clock==='Trace start'&&hash(link.RecordingSha256)&&
        hash(meta.RecordingSha256)&&link.RecordingSha256.toUpperCase()===meta.RecordingSha256.toUpperCase()&&
        hash(link.AuditSha256)&&hash(link.ReplaySha256));
      const start=meta.RecordingStartUnixMs,duration=meta.RecordDuration,origin=p.StartUnixMs,
        f=workload?p.StartRemainderTicks:(p.StartRemainderTicks??0),span=ticks(p.SpanMs),rows=p.Rows;
      insist([start,origin].every(x=>int(x,253402300799999)&&x>0)&&number(duration)>0&&int(f,9999)&&span>0&&
        ticks(link.TraceSpanMs)===span&&Array.isArray(rows)&&rows.length<=100000&&p.SourceRows===rows.length&&
        link.RequestedStartMs===start-origin-f/10000&&link.RequestedEndMs===start-origin-f/10000+1000*duration);
      const begin=number(load?.StartMs),end=number(load?.EndMs);
      if(begin!==null&&end!==null&&end>begin){
        insist(link.WorkloadStartMs===begin-origin-f/10000&&link.WorkloadEndMs===end-origin-f/10000);
      }else insist(link.WorkloadStartMs===null&&link.WorkloadEndMs===null);
      insist(link.MatchedRanks===null&&link.ReplayScanLimit===p.RequestedLimit&&link.RequestedStartMs<p.SpanMs&&link.RequestedEndMs>0);
      const samples=report.ResourceSamples??[];
      insist(Array.isArray(samples));
      const inside=samples.filter(row=>{
        const at=number(row?.AtMs);
        return at!=null&&at-origin>=f/10000&&at-origin-f/10000<p.SpanMs;
      }).length;
      insist(link.SamplesInTrace===inside&&link.SamplesOutside===samples.length-inside);
      if(!Object.hasOwn(link,'ReplaySource')){
        const total=p.ReportedTotal,skips=p.ReportedSkipped,limit=p.RequestedLimit,threshold=link.ReplayMinDurationMs;
        insist((limit===null||int(limit,100000)&&limit>0&&limit>=rows.length)&&int(threshold,900000)&&
          (total===null||int(total,39999999996))&&(skips===null||int(skips,9999999999)));
        let skipped=0,unknown=0;
        const measured=[];
        for(const row of rows){
          insist(validScanRow(row)&&field(row.Type)&&field(row.Skip));
          const start=scanTicks(row.OffsetMs);
          insist(row.OffsetMs===null||Number.isSafeInteger(start)&&scanMs(start)===row.OffsetMs);
          const length=row.DurationMs===null?null:ticks(row.DurationMs);
          if(row.State==='Skipped')skipped++;
          else if(row.State==='Unknown')unknown++;
          else measured.push({start,length});
        }
        const mismatch=total!==null&&total<rows.length||skips!==null&&(skipped>skips||total!==null&&skips>total-measured.length);
        const coverage=mismatch?'Count mismatch':total===null?(limit&&rows.length>=limit?'Limit reached':'Ranked sample'):
          total!==rows.length||threshold||skips!==null&&skips!==skipped?'Partial':'All reported rows';
        const s=intervalStats(measured);
        const expected={Coverage:coverage,Skipped:skipped,Unknown:unknown,Measured:s.count,Timed:s.timed,Untimed:s.count-s.timed,
          TotalMs:s.total,BusyMs:s.busy,OverlapMs:s.overlap,PeakParallel:s.peak,P50Ms:s.p50,P95Ms:s.p95,P99Ms:s.p99};
        insist(Object.keys(expected).every(key=>p[key]===expected[key]));
      }
      if(!workload)return;
      insist(meta.SyntheticWorkload===true&&load.CleanupVerified===true&&typeof load.NativeHelper==='boolean'&&
        hash(load.InventorySha256)&&hash(replay.InventorySha256)&&load.InventorySha256.toUpperCase()===replay.InventorySha256.toUpperCase());
      insist(Object.keys(replay).length===9&&field(p.Coverage)&&p.Coverage===replay.Coverage&&
        field(load.Folder)&&/^DefenderWorkload_[A-F0-9]{32}$/i.test(load.Folder)&&int(load.Files,2147483647)&&load.Files>0);
      insist([begin,end].every(x=>int(x,253402300799999)&&x>0)&&end>begin&&int(duration,86400));
      const left=Math.max(start,begin),right=Math.min(start+1000*duration,end);
      insist(load.OverlapMs===Math.max(0,right-left));
      const nullable=s=>s===null||field(s);
      const shape=(obj,keys)=>obj&&typeof obj==='object'&&!Array.isArray(obj)&&Object.keys(obj).length===keys.length&&
        keys.every(k=>Object.hasOwn(obj,k));
      const initial=report.TopScanContexts;
      insist(Array.isArray(initial)&&initial.length<=100000);
      const mode=field(load.Mode)?load.Mode.toLowerCase():'';
      insist(Object.keys(load).length===18&&(mode==='mixed'||mode===(load.NativeHelper?'nativeexe':'powershell'))&&
        int(load.Children,2147483647)&&int(load.Bytes)&&typeof load.CustomScan==='boolean');
      for(const field of ['SyntheticWorkloadMode','CustomScanRequested','AttributionStatus']){
        insist(!Object.keys(meta).some(k=>k!==field&&k.toLowerCase()===field.toLowerCase()));
      }
      if(Object.hasOwn(meta,'SyntheticWorkloadMode'))insist(field(meta.SyntheticWorkloadMode)&&meta.SyntheticWorkloadMode.toLowerCase()===mode);
      if(Object.hasOwn(meta,'CustomScanRequested'))insist(meta.CustomScanRequested===load.CustomScan);
      if(Object.hasOwn(meta,'AttributionStatus'))insist(meta.AttributionStatus===load.Verdict);
      const marker='\\'+load.Folder.toUpperCase()+'\\',known=new Set();
      const helperLeaf='DEFENDER-WORKLOAD-HELPER.EXE';
      let root=null;
      function parent(name){
        const cut=name?.indexOf(marker);
        if(!(cut>=2&&cut===name.lastIndexOf(marker)))return null;
        const dir=name.slice(0,cut+marker.length-1);
        return name===dir+'\\'+helperLeaf?null:dir;
      }
      function collect(section,source,deep){
        const {Matches:matches,Examined:n}=section,seen=new Set();
        insist(Array.isArray(matches)&&n===source.length&&matches.length===section.MatchedCount);
        const keys=['Rank','OffsetMs','DurationMs','File','Process'];
        if(deep)keys.push('Type','Helper');
        let last=0;
        for(const h of matches){
          insist(shape(h,keys)&&int(h.Rank,n)&&h.Rank>last);
          last=h.Rank;
          const row=source[last-1],target=deep?row.Target:row.TargetPath,name=path(target),dir=parent(name);
          insist(dir!==null&&leaf(target)===h.File);
          root??=dir;
          insist(root===dir);
          known.add(name);
          seen.add(name);
        }
        insist(known.size<=load.Files&&(!deep||seen.size===section.DistinctFiles));
      }
      collect(load,initial,false);
      collect(replay,rows,true);
      const helper=load.Helper,processes=report.TopProcesses??[];
      insist(shape(helper,['Method','ThisRun','Other','Unresolved','MatchedScans'])&&Array.isArray(processes)&&processes.length<=100000);
      insist(helper.Method===(load.NativeHelper?'Recorded path digest':'No helper requested'));
      const byHelper=name=>load.NativeHelper&&root!==null&&name===root+'\\'+helperLeaf;
      let sameRun=0,totalHelpers=0,unresolved=0;
      for(const row of processes){
        const proc=row.ProcessPath||row.Process||null;
        insist(nullable(proc));
        if(leaf(proc).toUpperCase()!==helperLeaf)continue;
        const name=path(proc);
        if(load.NativeHelper&&!name)unresolved++;
        else {totalHelpers++;if(byHelper(name))sameRun++;}
      }
      insist(int(helper.ThisRun)&&int(helper.Other)&&helper.ThisRun+helper.Other===totalHelpers&&helper.Unresolved===unresolved&&
        (load.NativeHelper&&root===null||helper.ThisRun===sameRun));

      // Use all eligible observations of established paths, even when just
      // one of the two projections includes a match for the file.
      const excluded=new Set();
      function reconcile(section,source,deep){
        const pending=[];
        const {Matches:matches,Rejected:why,Examined:n}=section;
        const rejects=['OtherTarget','MissingTime','OutsideWindow','Skipped','Unconfirmed'];
        const certain=[0,0,0,0,0],possible=[0,0,0,0,0];
        insist(shape(why,rejects)&&rejects.every(k=>int(why[k],n))&&rejects.reduce((sum,k)=>sum+why[k],matches.length)===n);
        const at=t=>(t-(deep?origin:start))*10000-(deep?f:0);
        const lo=at(left),hi=at(right);
        let index=0,helpers=0,total=0;
        for(const [i,row] of source.entries()){
          const target=deep?row.Target:row.TargetPath;
          insist(nullable(target));
          const name=path(target),dir=parent(name),member=known.has(name);
          if(!member&&(!dir||root&&root!==dir||known.size===load.Files)){certain[0]++;continue;}
          const skip=deep?row.Skip:row.SkipReason,kind=deep?row.Type:row.ScanType;
          insist(nullable(kind)&&(nullable(skip)||skip===0));
          const skipped=/^(Skipped|SkippedScan|ScanSkipped)$/i.test(kind)||/^(Optimization|Excluded|Exclusion|Skipped)$/i.test(skip);
          const measured=/^(0|None|Not skipped|NotSkipped)$/i.test(skip);
          const ms=deep?number(row.OffsetMs):Number.isSafeInteger(row.StartUnixMs)?row.StartUnixMs-start:null;
          const time=scanTicks(ms);
          const reason=ms===null?1:ms<0||time<lo||time>=hi||time>=(deep?span:duration*10000000)?2:
            skipped?3:!measured||!(number(row.DurationMs)>=0.0001)?4:0;
          if(!member){
            if(!reason){certain[0]++;excluded.add(name);}
            else pending.push({name,reason});
            continue;
          }
          if(reason){certain[reason]++;continue;}
          const h=matches[index++];
          insist(h?.Rank===i+1&&ticks(h.OffsetMs)===time&&row.DurationMs===h.DurationMs);
          const process=deep?row.Process:row.ProcessPath;
          insist(nullable(process));
          const same=byHelper(path(process));
          if(same)helpers++;
          if(deep){
            insist(row.State==='Measured'&&row.OffsetMs===h.OffsetMs&&h.Helper===same&&h.Type===kind&&h.Process===leaf(process));
            total+=ticks(h.DurationMs);
          }else{
            insist((!Object.hasOwn(row,'ScanState')||row.ScanState==='Measured')&&nullable(row.ProcessImage)&&row.ProcessImage===h.Process&&
              int(row.StartUnixMs,253402300799999)&&ticks(h.DurationMs)>0);
          }
        }
        insist(index===matches.length);
        if(deep)insist(helpers===section.HelperScans&&ticks(section.TotalMs)===total);
        else insist(helper.MatchedScans===helpers&&section.Verdict===(matches.length?'Generated files observed':'Inconclusive'));
        return ()=>{
          for(const {name,reason} of pending){
            if(excluded.has(name))certain[0]++;
            else {possible[0]++;possible[reason]++;}
          }
          insist(rejects.every((k,i)=>why[k]>=certain[i]&&why[k]<=certain[i]+possible[i]));
        };
      }
      const checkInitial=reconcile(load,initial,false),checkExpanded=reconcile(replay,rows,true);
      checkInitial();
      checkExpanded();
    }catch{throw Error(workload?'Invalid workload replay. Check the file, process, rank, time window and scan counts.':'Invalid native profile or recording clocks.');}
  }

  // Rebuild every stored metric from the original rows. Numeric IDs can
  // coincide across roles. A target ID never identifies a missing caller.
  function validatePlatformReplay(report) {
    const m=report.ReportMetadata,p=report.ScanProfile,link=report.TraceLink,direct=report.SourceInfo;
    const marker=(obj,keys)=>obj&&typeof obj==='object'&&Object.keys(obj).some(k=>keys.includes(k.toLowerCase()));
    if(!marker(direct,['reader','readersha256','readerversion'])&&!marker(link,['replaysource','replaytopn'])&&
      !arr(p?.Rows).some(r=>marker(r,['pidsource','calleridtoken','scannedprocessid','threadid'])))return;
    const insist=ok=>{if(!ok)throw Error('Invalid platform replay.');};
    const int=(x,max=4294967295)=>Number.isSafeInteger(x)&&x>=0&&x<=max;
    const str=x=>typeof x==='string'&&x.length<=32767&&!/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/.test(x);
    const digest=x=>str(x)&&/^[A-F0-9]{64}$/.test(x);
    const ticks=x=>{
      const t=scanTicks(x);
      insist(int(t,8640000000000)&&scanMs(t)===x);
      return t;
    };
    const joined=m.Kind==='Investigation',src=joined?link?.ReplaySource:direct;
    insist((joined||(m.Kind==='Replay'&&!Object.hasOwn(report,'TraceLink')))&&src?.Reader==='Platform'&&src.Format==='ETL');
    insist(str(src.Name)&&/\.etl$/i.test(src.Name)&&!/[\\/:]/.test(src.Name)&&digest(src.Sha256)&&digest(src.ReaderSha256));
    insist(str(src.ReaderVersion)&&/^[0-9]{1,5}(\.[0-9]{1,5}){3}$/.test(src.ReaderVersion));
    const top=joined?link.ReplayTopN:m.TopN,threshold=joined?link.ReplayMinDurationMs:m.MinDurationMs;
    const warnings=joined?m.ReplayDuplicateStartWarnings:m.DuplicateStartWarnings;
    insist(int(top,1000)&&top>0&&int(threshold,900000)&&int(p?.RequestedLimit,100000)&&top<=p.RequestedLimit);
    insist(Array.isArray(p.Rows)&&p.Rows.length<=p.RequestedLimit&&int(warnings,2147483647)&&(!warnings||p.Rows.length));
    if(joined){
      insist(link.ReplayScanLimit===p.RequestedLimit&&link.TraceSpanMs===p.SpanMs&&link.RecordingSha256===src.Sha256);
      insist(link.Method==='Recording SHA-256'?str(m.RecordingSha256)&&m.RecordingSha256.toUpperCase()===src.Sha256:
        link.Method==='Ranked scan match');
    }else insist(m.RecordingFile===src.Name);
    const h=src.Overview,span=ticks(p.SpanMs);
    insist(h&&typeof h==='object'&&!Array.isArray(h)&&p.Clock==='Trace start'&&Number.isSafeInteger(p.StartUnixMs)&&int(p.StartRemainderTicks,9999));
    const start=(BigInt(p.StartUnixMs)+11644473600000n)*10000n+BigInt(p.StartRemainderTicks),end=start+BigInt(span);
    // Older platform summaries emitted numeric file times. Compare what
    // JavaScript can represent there. New summaries store exact tick strings.
    const clockMatches=(x,t)=>x===String(t)||x===Number(t);
    insist(start>=0n&&end<=2650467743999999999n&&clockMatches(h.StartTime,start)&&clockMatches(h.EndTime,end));
    const families=['RealTimeScan','OnDemandScan','FileScan','ProcessScan'];
    const known=['StartTime','EndTime','MaxScanDuration','MedianScanDuration','PerfHints','SkipScanCount',
      ...families.flatMap(k=>[k+'s',k+'sDuration'])];
    insist(Object.keys(h).every(k=>known.includes(k))&&int(h.SkipScanCount));
    if(Object.hasOwn(h,'PerfHints'))insist(Array.isArray(h.PerfHints)&&h.PerfHints.length<=1024&&h.PerfHints.every(str));
    const maximum=Object.hasOwn(h,'MaxScanDuration')?h.MaxScanDuration:span;
    insist(int(maximum,span)&&(!Object.hasOwn(h,'MedianScanDuration')||int(h.MedianScanDuration,maximum)));
    const counts=[0,0,0,0],times=[0n,0n,0n,0n],measured=[];
    let prior=maximum,skipped=0,unknown=0,partial=threshold>0,mismatch=false,total=0;
    for(const row of p.Rows){
      insist(row&&str(row.Type)&&row.Type&&str(row.Skip)&&str(row.Reason)&&int(row.ThreadId));
      insist((row.Target===null||str(row.Target))&&(row.Process===null||str(row.Process)));
      const token=row.CallerIdToken,target=row.ScannedProcessId;
      insist(target===null||int(target));
      const caller=token===null||token==='-1'||token==='0'?null:Number(token);
      insist(caller===null||(int(caller)&&caller>0&&String(caller)===token));
      insist(row.Pid===(caller||(target>0?target:null))&&row.PidSource===(caller?'Caller':target>0?'Target':'Unavailable'));
      const at=ticks(row.OffsetMs),length=ticks(row.DurationMs);
      insist(at+length<=span&&length<=prior&&length>=threshold*10000&&validScanRow(row));
      prior=length;
      const i=families.indexOf(row.Type);
      if(i<0)partial=true;
      else {counts[i]++;times[i]+=BigInt(length);}
      if(row.State==='Skipped')skipped++;
      else if(row.State==='Unknown')unknown++;
      else measured.push({start:at,length});
    }
    for(const [i,f] of families.entries()){
      const n=h[f+'s'],key=f+'sDuration';
      insist(int(n));
      total+=n;
      const missing=n-counts[i];
      if(missing<0)mismatch=true;
      if(missing>0)partial=true;
      if(!Object.hasOwn(h,key)){
        if(n)partial=true;
        continue;
      }
      const d=h[key];
      insist(int(d,Number.MAX_SAFE_INTEGER)||(str(d)&&/^[1-9]\d{15,18}$/.test(d)&&BigInt(d)>9007199254740991n&&BigInt(d)<=9223372036854775807n));
      const remainder=BigInt(d)-times[i];
      if(remainder<0n||remainder>BigInt(missing)*BigInt(maximum))mismatch=true;
    }
    if(total<p.Rows.length||h.SkipScanCount<skipped||h.SkipScanCount>total-measured.length)mismatch=true;
    if(p.Rows.length<total||skipped!==h.SkipScanCount)partial=true;
    const stats=intervalStats(measured);
    const expected={SourceRows:p.Rows.length,ReportedTotal:total,ReportedSkipped:h.SkipScanCount,Skipped:skipped,Unknown:unknown,
      Coverage:mismatch?'Count mismatch':partial?'Partial':'All reported rows',
      Measured:measured.length,Timed:measured.length,Untimed:0,TotalMs:stats.total,BusyMs:stats.busy,OverlapMs:stats.overlap,
      PeakParallel:stats.peak,P50Ms:stats.p50,P95Ms:stats.p95,P99Ms:stats.p99};
    insist(Object.keys(expected).every(key=>p[key]===expected[key]));
    function rankedStart(q) {
      const file=start+BigInt(ticks(q.OffsetMs));
      return file===0n?null:Number(file/10000n)-11644473600000;
    }
    const contexts=report.TopScanContexts;
    if(joined){
      insist(digest(link.AuditSha256)&&digest(link.ReplaySha256)&&p.StartUnixMs>0&&p.SpanMs>0);
      insist(Number.isSafeInteger(m.RecordingStartUnixMs)&&m.RecordingStartUnixMs>0&&number(m.RecordDuration)>0);
      const f=p.StartRemainderTicks/10000,from=m.RecordingStartUnixMs-p.StartUnixMs-f,to=from+m.RecordDuration*1000;
      insist(from<p.SpanMs&&to>0&&link.RequestedStartMs===from&&link.RequestedEndMs===to);
      const a=number(report.LoadEvidence?.StartMs),b=number(report.LoadEvidence?.EndMs);
      if(a!=null&&b!=null&&b>a){
        insist(link.WorkloadStartMs===a-p.StartUnixMs-f&&link.WorkloadEndMs===b-p.StartUnixMs-f);
      }else insist(link.WorkloadStartMs===null&&link.WorkloadEndMs===null);
      const samples=arr(report.ResourceSamples);
      let count=0;
      for(const row of samples){
        const at=number(row?.AtMs);
        if(at!=null&&at-p.StartUnixMs>=f&&at-p.StartUnixMs-f<p.SpanMs)count++;
      }
      insist(link.SamplesInTrace===count&&link.SamplesOutside===samples.length-count);
      if(link.Method==='Recording SHA-256'){
        insist(link.MatchedRanks===null);
        return;
      }
      insist(m.RecordingSha256==null&&str(m.RecordingFile)&&m.RecordingFile.split(/[\\/]/).at(-1).toUpperCase()===src.Name.toUpperCase());
      insist(m.MinDurationMs===threshold&&Array.isArray(contexts)&&contexts.length===link.MatchedRanks&&
        contexts.length>=3&&contexts.length<=top&&contexts.length<=p.Rows.length);
      const distinct=new Set();
      for(const [i,c] of contexts.entries()){
        const q=p.Rows[i],at=rankedStart(q);
        insist(c.StartUnixMs===at&&c.TargetPath===(q.Target??'<unresolved scan target>')&&c.ScanType===q.Type&&c.SkipReason===q.Skip);
        insist((c.ProcessPath===null||str(c.ProcessPath))&&(c.ProcessPath?c.ProcessPath===q.Process:!q.Process||c.ProcessImage===q.Process));
        insist(c.DurationMs===q.DurationMs||(m.RankedDurationDecimals==null&&ticks(c.DurationMs)%100===0&&
          Math.abs(ticks(c.DurationMs)-ticks(q.DurationMs))<=50));
        if(q.Target&&q.Target!=='<unresolved scan target>'&&c.DurationMs>0&&q.OffsetMs>=0&&q.OffsetMs<p.SpanMs)distinct.add(at);
      }
      insist(distinct.size>=3);
      return;
    }
    insist(Array.isArray(contexts)&&contexts.length===Math.min(top,p.Rows.length));
    for(const [i,c] of contexts.entries()){
      const q=p.Rows[i];
      const state=q.State==='Unknown'&&!q.Skip.trim()?'Unspecified':q.State;
      insist(c.StartUnixMs===rankedStart(q)&&c.ScanState===state&&c.Reason===q.Reason);
      insist(c.ScanType===q.Type&&c.SkipReason===q.Skip&&c.TargetPath===(q.Target??'<unresolved scan target>')&&c.DurationMs===q.DurationMs);
      insist((c.ProcessPath===null||str(c.ProcessPath))&&q.Process===(c.ProcessPath||c.ProcessImage||null));
      insist((c.ProcessImage===null||str(c.ProcessImage))&&(c.ProcessName===null||
        (q.PidSource==='Caller'&&c.ProcessImage&&c.ProcessName===c.ProcessImage+' ('+q.CallerIdToken+')')));
    }
  }
