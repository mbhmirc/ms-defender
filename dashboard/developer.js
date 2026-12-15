  const developerSchema={
    Plan:'Machine Os PowerShell Runtime ProcessBits IsAdmin Volume Iterations Warmups Paced SizeBytes Frequency TotalQpc ClockCheck'.split(' '),
    Processors:'Socket Model Cores LogicalProcessors Threads MaximumMHz'.split(' '),
    Status:'Point AtUnixMs Platform Engine Intelligence RealTime OnAccess Behavior Antivirus Antispyware IOAV Tamper'.split(' '),
    Assemblies:'Name Identity'.split(' '),
    Summary:'Operation Count FirstNs RepeatP50Ns MinNs MeanNs P50Ns P95Ns P99Ns MaxNs MadNs'.split(' '),
    Samples:'Ordinal Operation Cycle Warmup OffsetQpc ElapsedQpc ElapsedNs AlreadyLoaded ExitCode'.split(' ')
  };
  const developerOperations=['CreateWrite','Read','Delete','System','System.Core','System.Data','System.Xml','System.Configuration','Process','Assembly'];
  function developerClock(b){
    const p=b.Plan,ms=b.Status[1].AtUnixMs-b.Status[0].AtUnixMs;
    return ms<0?'Reversed':BigInt(ms+32)*BigInt(p.Frequency)<BigInt(p.TotalQpc)*1000n?'Short interval':'Consistent';
  }
  function validDeveloper(report){
    try{
      const data=report.DeveloperBaseline,p=data.Plan,m=report.ReportMetadata;
      const check=pass=>{if(!pass)throw Error('Developer baseline');};
      const schema=(r,keys)=>check(r&&typeof r==='object'&&!Array.isArray(r)&&Object.keys(r).length===keys.length&&keys.every(k=>Object.hasOwn(r,k)));
      const integer=(n,max,min=0)=>Number.isSafeInteger(n)&&n>=min&&n<=max;
      const clean=s=>typeof s==='string'&&s.length>0&&s.length<=512&&!/[\x00-\x1f\x7f-\x9f\uD800-\uDFFF]/u.test(s);
      const word=s=>clean(s)&&/[^\p{White_Space}]/u.test(s);
      const version=s=>clean(s)&&/^(?:0|[1-9]\d{0,8})(?:\.(?:0|[1-9]\d{0,8})){3}$/.test(s);
      check(m.Kind==='DeveloperBaseline'&&m.SchemaVersion===3&&!m.Redacted&&m.ComputerName===p.Machine);
      schema(data,Object.keys(developerSchema));
      schema(p,developerSchema.Plan);
      const bounds={Processors:256,Status:2,Assemblies:5,Summary:10,Samples:990};
      for(const [key,n] of Object.entries(bounds)){
        const rows=data[key];
        check(Array.isArray(rows)&&rows.length<=n&&(['Processors','Samples'].includes(key)||rows.length===n));
        for(const row of rows)schema(row,developerSchema[key]);
      }
      check([p.Machine,p.Os,p.Runtime,p.PowerShell].every(word)&&[32,64].includes(p.ProcessBits)&&
        typeof p.IsAdmin==='boolean'&&typeof p.Paced==='boolean'&&clean(p.Volume)&&/^[A-Z]:\\$/.test(p.Volume));
      check(integer(p.Iterations,100,3)&&integer(p.Warmups,10)&&p.SizeBytes===10240&&integer(p.Frequency,1e10,1000)&&integer(p.TotalQpc,p.Frequency*3600,1));
      data.Processors.forEach((s,i)=>{
        check(s.Socket===i+1&&(s.Model===null||word(s.Model)));
        for(const n of [s.Cores,s.LogicalProcessors,s.Threads,s.MaximumMHz])check(n===null||integer(n,2e6,1));
      });
      data.Status.forEach((s,i)=>{
        check(s.Point===(i?'After':'Before')&&integer(s.AtUnixMs,253402300799999,1));
        for(const k of ['Platform','Engine','Intelligence'])check(s[k]===null||version(s[k]));
        for(const k of developerSchema.Status.slice(5))check(s[k]===null||typeof s[k]==='boolean');
      });
      check(p.ClockCheck===developerClock(data));
      data.Assemblies.forEach((a,i)=>{
        const token=i===4?'b03f5f7f11d50a3a':'b77a5c561934e089';
        const first=a.Name+', Version=',last=', Culture=neutral, PublicKeyToken='+token;
        check(a.Name===developerOperations[i+3]&&clean(a.Identity)&&a.Identity.startsWith(first)&&a.Identity.endsWith(last)&&version(a.Identity.slice(first.length,-last.length)));
      });
      const n=p.Iterations+p.Warmups,series=developerOperations.map(()=>[]);
      const nano=(t,f=BigInt(p.Frequency))=>Number((BigInt(t)*1000000000n+f/2n)/f);
      check(data.Samples.length===9*n);
      let end=0;
      data.Samples.forEach((s,i)=>{
        const k=i<3*n?i%3:Math.floor(i/n),cycle=1+(i<3*n?Math.floor(i/3):i%n);
        check(s.Ordinal===i+1&&s.Operation===developerOperations[k]&&s.Cycle===cycle&&s.Warmup===(cycle<=p.Warmups));
        check(k>=3&&k<=7?typeof s.AlreadyLoaded==='boolean'&&(cycle===1||s.AlreadyLoaded):s.AlreadyLoaded===null);
        check(s.ExitCode===(k===8?0:null));
        check(integer(s.OffsetQpc,p.TotalQpc,end)&&integer(s.ElapsedQpc,p.TotalQpc-s.OffsetQpc)&&s.ElapsedNs===nano(s.ElapsedQpc));
        if(k===1||k===2)check(end===s.OffsetQpc);
        end=s.OffsetQpc+s.ElapsedQpc;
        if(!s.Warmup){
          series[k].push(s.ElapsedQpc);
          if(k>=3&&k<=7)series[9].push(s.ElapsedQpc);
        }
      });
      const ascending=(a,b)=>a-b;
      const rank=(arr,percent=50)=>arr[Math.ceil(arr.length*percent/100)-1];
      data.Summary.forEach((s,k)=>{
        const times=series[k];
        check(s.Operation===developerOperations[k]&&s.Count===times.length);
        check(s.FirstNs===(k===9?null:nano(times[0]))&&s.RepeatP50Ns===(k===9?null:nano(rank(times.slice(1).sort(ascending)))));
        times.sort(ascending);
        const median=rank(times),mad=rank(times.map(v=>Math.abs(v-median)).sort(ascending));
        check(s.MinNs===nano(times[0])&&s.MaxNs===nano(times.at(-1))&&s.MadNs===nano(mad)&&s.P50Ns===nano(median));
        check(s.P95Ns===nano(rank(times,95))&&s.P99Ns===nano(rank(times,99))&&s.MeanNs===nano(times.reduce((a,b)=>a+b,0),BigInt(p.Frequency*times.length)));
      });
      return true;
    } catch {return false;}
  }
  function showDeveloper(report){
    if(!validDeveloper(report)){main.append(notice('Invalid developer baseline. Check operation order and timings.'));return;}
    const b=report.DeveloperBaseline,p=b.Plan,series=b.Samples;
    const time=n=>n==null?'—':Math.abs(n)<1000?fmt(n)+' ns':Math.abs(n)<1000000?fmt(n/1e3,3)+' µs':fmt(n/1e6,4)+' ms';
    const name=k=>({CreateWrite:'Write and close',Process:'Command startup',Assembly:'All assemblies'})[k]||k;
    const on=v=>v==null?'Unknown':v?'On':'Off';
    const bool=v=>v==null?'—':v?'Yes':'No';
    const nano=(title,key,action)=>col(title,key,action||time,true,'',title+' (ns)');
    const sum=k=>b.Summary[developerOperations.indexOf(k)];
    const phase=s=>s.Warmup?'Warm-up':'Measured';
    const cards=el('div','metrics breakdown-metrics',
      kpi('Checked operations',fmt(series.length),'Includes '+fmt(9*p.Warmups)+' warm-ups','developer'),
      kpi('Write and close',time(sum('CreateWrite').P50Ns),'Median · 10 KiB','fileio'),
      kpi('Assembly binding',time(sum('Assembly').P50Ns),'Median · five identities','build','purple'),
      kpi('Command startup',time(sum('Process').P50Ns),'Median · through exit','clock'));
    const controls=el('div','review-nav'),target=el('div','review-target batch-panels developer-panels');
    const tables=[],views=['Timings','Samples','Environment','Compare runs'];
    const settings=developerSchema.Status.slice(2);
    function warnings(x){
      const issues=[],[start,stop]=x.Status;
      for(const k of settings){
        if(start[k]!=null&&stop[k]!=null&&start[k]!==stop[k])issues.push(k+' changed during the run');
      }
      if(settings.some(k=>start[k]==null||stop[k]==null))issues.push('Protection details are incomplete');
      if(x.Plan.ClockCheck!=='Consistent')issues.push('Wall clock mismatch · '+x.Plan.ClockCheck);
      return issues;
    }
    main.append(cards);
    const notes=warnings(b);
    if(notes.length)main.append(notice(notes.join(' · ')+'. Check Environment before comparing timings.'));
    if(b.Status.some(s=>s.RealTime===false))main.append(notice('Real-time protection was off at one or both observations.'));
    main.append(controls,target);
    function table(title,rows,cols,options){
      const t=grid(title,rows,cols,{printLimit:1000,...options});
      tables.push(t);return t;
    }
    function clear(){
      for(const t of tables)t.dispose?.();
      tables.length=0;target.replaceChildren();
    }
    function timings(){
      const link=(v,r)=>button(name(v),()=>show('Samples',v,true),'link');
      target.append(table('Operation timings',b.Summary,[
        col('Operation','Operation',link),numCol('Trials','Count'),nano('Mean','MeanNs'),nano('P50','P50Ns'),nano('P95','P95Ns'),
        nano('P99','P99Ns'),nano('First','FirstNs'),nano('Repeat P50','RepeatP50Ns'),nano('MAD','MadNs'),nano('Min','MinNs'),nano('Max','MaxNs')
      ],{sub:'Select an operation to inspect its trials. The pooled assembly row includes all five identities. CSV durations use nanoseconds.'}),
      panel(head('Reading the timings',p.Iterations+' measured cycles per operation · '+p.Warmups+' warm-ups · '+(p.Paced?'10 ms file and assembly gaps, 50 ms command gaps':'No pacing')),
        body(el('p','','First means the first measured cycle. Repeat P50 excludes that cycle. P50, P95 and P99 use nearest ranks. MAD is the median absolute deviation.'),
          hint('Writes include file creation and close. Reads verify the bytes after timing. Assembly times include cached lookups. Command time runs through exit. These elapsed times include all system activity during each call and cannot isolate Defender.'))));
    }
    function sampleDetail(row){
      const binding=b.Assemblies.find(x=>x.Name===row.Operation);
      const note=binding?'Verified the resolved framework identity.':row.Operation==='Process'?'Verified exit code and echo output.':
        'Verified the round trip of 10 KiB and removal of the temporary file.';
      detail(name(row.Operation)+' · cycle '+row.Cycle,tag(phase(row)),group('Timing',descriptions([
        ['Ordinal',row.Ordinal],['Elapsed',time(row.ElapsedNs)],['Offset ticks',row.OffsetQpc],['Elapsed ticks',row.ElapsedQpc],
        ['Counter frequency',fmt(p.Frequency)+' Hz'],['Elapsed ns',row.ElapsedNs]])),
        group('Result',el('p','',note),binding?descriptions([['Identity',binding.Identity],['Already loaded',bool(row.AlreadyLoaded)]]):
          row.ExitCode===null?null:descriptions([['Exit code',row.ExitCode]])));
    }
    function plot(operation,rows){
      const stats=sum(operation),w=768,h=154,step=w/rows.length,max=Math.max(1,...rows.map(v=>v.ElapsedNs));
      const y=n=>h-h*n/max+6;
      const chart=svg('svg',{viewBox:'0 0 768 172',role:'img','aria-label':operation+' duration by cycle',class:'dev-trials'});
      for(const [i,s] of rows.entries()){
        const bar=svg('rect',{x:step*(i+.1),y:y(s.ElapsedNs),width:step*.8,height:Math.max(1,h*s.ElapsedNs/max),
          fill:s.Warmup?'var(--c4)':s.ElapsedNs>stats.P95Ns?'var(--c3)':'var(--c1)'});
        const tip=svg('title',{});tip.textContent=phase(s)+' · '+s.Cycle+' · '+time(s.ElapsedNs);bar.append(tip);chart.append(bar);
      }
      chart.append(svg('line',{x1:0,x2:w,y1:y(stats.P50Ns),y2:y(stats.P50Ns),stroke:'var(--ink)','stroke-dasharray':'5 5','stroke-width':1.5}));
      return el('div','dev-chart',el('div','dev-scale',el('span','',time(max)),el('span','','0')),chart,
        hint('Every cycle, left to right. Dashed line at P50 ('+time(stats.P50Ns)+'). Purple marks values above P95.'+(p.Warmups?' Gold marks warm-ups.':'')));
    }
    const include=(s,k)=>k==='Assembly'?s.AlreadyLoaded!==null:s.Operation===k;
    function samples(operation){
      const items=operation?series.filter(s=>include(s,operation)):series;
      const picker=select('Measured operation',[['','All operations'],...developerOperations.map(k=>[k,name(k)])],operation,value=>{
        clear();samples(value);target.querySelector('select').focus({preventScroll:true});
      });
      target.append(panel(head('Trial sequence','Cycle order includes warm-ups. Counter resolution is '+fmt(1e9/p.Frequency,4)+' ns per tick.',picker),
        operation&&operation!=='Assembly'?body(plot(operation,items)):body(hint('Select one operation to chart its duration by cycle.'))),
        table('Trial samples',items,[
          numCol('Order','Ordinal'),col('Operation','Operation',name),numCol('Cycle','Cycle'),col('Phase',phase),
          nano('Elapsed','ElapsedNs',(v,r)=>button(time(v),()=>sampleDetail(r),'link')),numCol('Offset ticks','OffsetQpc'),
          numCol('Elapsed ticks','ElapsedQpc'),col('Already loaded','AlreadyLoaded',bool),numCol('Exit','ExitCode')
        ],{sub:'Select a duration to see its checks. Filtering affects the table and CSV only.',filters:[['Trial phase',phase]]}));
    }
    function environment(){
      target.append(panel(head('Run environment','The two observations bracket the workload. Intermediate changes may be missed.'),
        body(descriptions([['Device',p.Machine],['Operating system',p.Os],['PowerShell',p.PowerShell],['Runtime',p.Runtime],['Process',p.ProcessBits+' bit'],
          ['Administrator',bool(p.IsAdmin)],['Volume',p.Volume],['Bytes per file',fmt(p.SizeBytes)],['Pacing',bool(p.Paced)],['Measured cycles',p.Iterations],
          ['Warm-up cycles',p.Warmups],['Frequency',fmt(p.Frequency)+' Hz'],['Total ticks',p.TotalQpc],['Total elapsed',fmt(p.TotalQpc/p.Frequency,4)+' s'],['Clock check',p.ClockCheck]]))),
        table('Protection observations',b.Status,[
          col('Point','Point'),col('UTC',r=>new Date(r.AtUnixMs).toISOString()),col('Platform','Platform'),col('Engine','Engine'),
          col('Intelligence','Intelligence'),...['Real time','On access','Behavior','Antivirus','Antispyware','IOAV','Tamper'].map((title,i)=>col(title,settings[i+3],on))
        ],{sub:'Unknown means the value was unavailable or had the wrong type. Times use the Windows clock.'}),
        table('Assembly identities',b.Assemblies,[col('Name','Name'),col('Identity','Identity',null,false,'wrap')],{sub:'Each recorded bind returned the expected name and public key token.'}),
        b.Processors.length?table('Processor inventory',b.Processors,[numCol('Socket','Socket'),col('Model','Model'),numCol('Cores','Cores'),
          numCol('Logical processors','LogicalProcessors'),numCol('Threads','Threads'),numCol('Maximum MHz','MaximumMHz')]):
          notice('Processor inventory unavailable. The workload still completed.'));
    }
    function mismatch(x){
      const issues=[...new Set([...warnings(x),...warnings(b)])];
      const labels={IsAdmin:'Administrator status',Runtime:'Runtime',ProcessBits:'Process width',Frequency:'Counter frequency',Paced:'Pacing',Warmups:'Warm-up count'};
      for(const field of developerSchema.Plan){
        if(field==='TotalQpc'||field==='ClockCheck')continue;
        if(x.Plan[field]!==p[field])issues.push((labels[field]||field)+' differs');
      }
      const two=[x,b];
      if(two.some(d=>!d.Processors.length||d.Processors.some(r=>developerSchema.Processors.some(k=>r[k]===null))))
        issues.push('Processor details are incomplete');
      if(x.Processors.length!==b.Processors.length||x.Processors.some((r,i)=>developerSchema.Processors.some(k=>b.Processors[i][k]!==r[k])))
        issues.push('Processor inventory differs');
      if(x.Assemblies.some((r,i)=>b.Assemblies[i].Identity!==r.Identity))issues.push('Assembly versions differ');
      if(x.Samples.length!==series.length||x.Samples.some((r,i)=>r.AlreadyLoaded!==series[i].AlreadyLoaded))issues.push('Trial counts or initial binding states differ');
      for(const key of settings)if(x.Status[0][key]!==b.Status[0][key])issues.push(key+' differs');
      if(!issues.length&&x.Status[0].AtUnixMs<=b.Status[1].AtUnixMs&&b.Status[0].AtUnixMs<=x.Status[1].AtUnixMs)
        issues.push('The run intervals overlap or the report is duplicated');
      return issues;
    }
    function compare(index){
      const choices=reports.flatMap((r,i)=>i!==current&&r.DeveloperBaseline&&validDeveloper(r)?[[i,'#'+(i+1)+' · '+label(i)]]:[]);
      if(!choices.length){target.append(notice('Open another developer baseline JSON to compare runs on this device.','info'));return;}
      const id=index??choices.at(-1)[0],other=reports[id].DeveloperBaseline;
      const picker=select('Reference run',choices,id,value=>{clear();compare(Number(value));target.querySelector('select').focus({preventScroll:true});});
      const blocked=mismatch(other);
      target.append(panel(head('Reference run','Current #'+(current+1)+' · '+label(current),picker),
        body(descriptions([['Reference start',new Date(other.Status[0].AtUnixMs).toISOString()],['Current start',new Date(b.Status[0].AtUnixMs).toISOString()]]))));
      if(blocked.length){
        target.append(panel(head('Cannot compare','Resolve the differences or missing fields before interpreting a change.'),
          body(el('ul','breakdown-list',...blocked.map(msg=>el('li','',msg))))));
        return;
      }
      const rows=b.Summary.map((s,i)=>{
        const reference=other.Summary[i],key=s.Operation;
        const values=d=>d.Samples.filter(row=>!row.Warmup&&include(row,key)).map(r=>r.ElapsedQpc);
        const a=values(other),z=values(b);
        let wins=0,ties=0;
        for(const v of z)for(const u of a)if(v<u)wins++;else if(v===u)ties++;
        return {key,reference:reference.P50Ns,median:s.P50Ns,change:s.P50Ns-reference.P50Ns,
          tail:s.P95Ns-reference.P95Ns,mean:s.MeanNs-reference.MeanNs,wins,ties,total:a.length*z.length,
          share:(wins+ties/2)*100/(a.length*z.length)};
      });
      target.append(table('Run differences',rows,[col('Operation','key',name),nano('Reference P50','reference'),nano('Current P50','median'),
        nano('P50 change','change'),nano('P95 change','tail'),nano('Mean change','mean'),col('Faster share','share',percent,true,'','Faster share (%)'),
        numCol('Faster pairs','wins'),numCol('Tied pairs','ties'),numCol('All pairs','total')],{
        sub:'Changes are current minus reference. Negative means shorter. Faster share compares every current timing with every reference timing, counting ties as half.'}),
        notice('The recorded environments match. Background activity, caching and run order can still affect the difference.','info'));
    }
    function show(tab,key='',focus=false){
      clear();
      controls.replaceChildren(segments('Developer views',views,tab,v=>show(v,'',true)));
      if(tab==='Timings')timings();
      else if(tab==='Samples')samples(key);
      else if(tab==='Environment')environment();
      else compare();
      if(focus){
        target.tabIndex=-1;target.focus({preventScroll:true});
        if(controls.getBoundingClientRect().top<80)controls.scrollIntoView({block:'start'});
      }
    }
    show('Timings');
  }
