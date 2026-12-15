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
