  // Saved history is a sparse set of observations. Validate imported JSON
  // against the same units, identifiers, coverage and clock as the reader.
  const watchSecond=10000000;
  function watchCpuIndex(samples) {
    const n=samples.length,tree=new Uint16Array(n*2),totals=new Float64Array(n+1);
    for(let i=0;i<n;i++) {
      tree[n+i]=Math.round(samples[i].CpuPct*100);
      totals[i+1]=totals[i]+tree[n+i];
    }
    for(let i=n-1;i>0;i--) tree[i]=Math.max(tree[2*i],tree[2*i+1]);
    function bound(t,inclusive) {
      let a=0,b=n;
      while(a<b) {
        const m=(a+b)>>1;
        if(samples[m].OffsetTicks<t||(inclusive&&samples[m].OffsetTicks===t)) a=m+1;
        else b=m;
      }
      return a;
    }
    return (start,end)=>{
      const lo=bound(start,false),hi=bound(end,true),count=hi-lo;
      if(!count) return {lo,hi,count,mean:null,peak:null};
      let max=0;
      for(let a=lo+n,b=hi+n;a<b;a>>=1,b>>=1) {
        if(a&1) max=Math.max(max,tree[a++]);
        if(b&1) max=Math.max(max,tree[--b]);
      }
      return {lo,hi,count,mean:(totals[hi]-totals[lo])/(100*count),peak:max/100};
    };
  }
  // Match the Windows invariant code-point mapping, including legacy
  // Framework, and the same set of visually blank labels as the reader.
  function watchTrim(value) {
    return value.replace(/^[\s\u0085]+|[\s\u0085]+$/g,'');
  }
  function watchFold(value) {
    if(!/[^\x00-\x7f]/.test(value)) return value.toLowerCase();
    let result='';
    for(const c of value) {
      const n=c.codePointAt(0);
      const newer=n===7305||n===42955||n===42956||n===42958||n===42962||n===42964||
        n===42970||n===42972||(n>=68944&&n<=68965)||(n>=93856&&n<=93880);
      result+=newer||n===304?c:c.toLowerCase();
    }
    return result;
  }
  function validWatchHistory(r) {
    const h=r.WatchHistory,s=h?.Summary,m=r.ReportMetadata,red=m.Redacted===true;
    const uint=(n,max=Number.MAX_SAFE_INTEGER,min=0)=>Number.isSafeInteger(n)&&n>=min&&n<=max;
    const close=(a,b)=>a===b||number(a)!=null&&number(b)!=null&&Math.abs(a-b)<=1e-12*Math.max(1,b);
    const bounded=(a,max)=>Array.isArray(a)&&a.length<=max;
    const day=86400*watchSecond,limit=366*day,base=ioStamp(s?.BaseUtc);
    if(!s||m.Kind!=='WatchHistory'||m.SchemaVersion!==1||!bounded(r.PerformanceImpactTable,0)||
      !bounded(h.Windows,12000)||!h.Windows.length||!bounded(h.Series,100000)||!bounded(h.Sources,13000)||
      !bounded(h.Samples,200000)||s.Samples!==h.Samples.length||s.Windows!==h.Windows.length||s.Series!==h.Series.length||
      !uint(s.AverageMinutes,120,1)||!uint(s.ThresholdPct,100,1)||!uint(s.CadenceSeconds,300,1)||
      (red?s.BaseUtc!==null:!base)) return false;
    if(red?!Array.isArray(h.FoldedNames)||h.FoldedNames.length!==s.Series||h.FoldedNames.some(x=>typeof x!=='string'):
      h.FoldedNames!=null) return false;
    const clock=value=>{
      const t=ioStamp(value);
      return t?(t[0]-base[0])*10000+t[1]-base[1]:null;
    };
    let copies=0,bytes=0,sampleRows=0;
    const hashes=new Set(),pending=[];
    for(const [i,src] of h.Sources.entries()) {
      const cpu=src?.Kind==='CPU';
      if(src?.Id!==i+1||(!cpu&&src.Kind!=='Window')||!uint(src.Copies,13000,1)||
        !uint(src.Bytes,(cpu?32:8)*1048576,1)||!uint(src.Rows,cpu?400000:65536,cpu?1:0)||
        (red?src.Sha256!==null:typeof src.Sha256!=='string'||!/^[A-F0-9]{64}$/.test(src.Sha256)||hashes.has(src.Sha256))) return false;
      hashes.add(src.Sha256);
      bytes+=src.Copies*src.Bytes;
      copies+=src.Copies;
      if(cpu) sampleRows+=src.Rows;
      pending.push(cpu?null:src.Rows);
    }
    if(bytes>536870912||copies>13000||s.DuplicateSources!==copies-h.Sources.length||sampleRows>400000||
      sampleRows<s.Samples||(!s.Samples&&sampleRows)||s.DuplicateSamples!==sampleRows-s.Samples) return false;
    let left=0,gapEnd=null,sum=0,high=0,episodes=0,sparse=0,prev=-1;
    const maxSpan=s.AverageMinutes*60*watchSecond,step=s.CadenceSeconds*watchSecond;
    for(const [i,q] of h.Samples.entries()) {
      const t=q?.OffsetTicks;
      if(!uint(t,limit)||t<=prev||(!red&&t>(Date.parse('9999-12-31T23:59:59Z')-base[0])*10000+9999999-base[1])||
        number(q.CpuPct)==null||q.CpuPct<0||q.CpuPct>100||Math.round(q.CpuPct*100)/100!==q.CpuPct) return false;
      if(i&&t-prev>3*step) gapEnd=t;
      prev=t; sum+=Math.round(q.CpuPct*100);
      while(t-h.Samples[left].OffsetTicks>maxSpan) sum-=Math.round(h.Samples[left++].CpuPct*100);
      const n=i-left+1,span=t-h.Samples[left].OffsetTicks;
      const enough=n>=2&&span>=Math.max(maxSpan-30*watchSecond,maxSpan*.8)&&(gapEnd==null||t-maxSpan>=gapEnd)&&n*10*step>=maxSpan*7;
      const status=!enough?'Insufficient':sum>s.ThresholdPct*n*100?'High':'Normal';
      if(q.State!==status||q.WindowSamples!==n||q.SpanTicks!==span||!close(q.RollingPct,sum/(n*100))) return false;
      if(status==='High') {high++; if(!i||h.Samples[i-1].State!=='High') episodes++;}
      if(!enough) sparse++;
    }
    const cpu=watchCpuIndex(h.Samples),all=cpu(0,limit);
    if(!close(s.MeanCpu,all.mean)||!close(s.PeakCpu,all.peak)||s.Episodes!==episodes||s.HighSamples!==high||
      s.InsufficientSamples!==sparse) return false;
    const listed=new Array(s.Windows).fill(0),remaining=[],traces=new Set();
    let first=-1,last=-1,sharedEnd=-1,overlap=0,covered=0,record=0,scan=0;
    prev=-1;
    for(const [i,w] of h.Windows.entries()) {
      if(w?.Id!==i+1||!uint(w.SourceId,pending.length,1)||pending[w.SourceId-1]==null||
        !uint(w.RecordSeconds,3600,1)||!uint(w.ScanTicks)||!uint(w.CollectorTicks,day)||
        !uint(w.OffsetTicks,limit)||w.OffsetTicks<=prev||!uint(w.SpanTicks,day,1)) return false;
      if(w.TraceHash!=null||w.TraceBytes!=null||w.DuplicateStartWarnings!=null) {
        if(!uint(w.TraceBytes,2147483648,1)||!uint(w.DuplicateStartWarnings,2147483647)||
          (red?w.TraceHash!=null:typeof w.TraceHash!=='string'||!/^[A-F0-9]{64}$/.test(w.TraceHash)||traces.has(w.TraceHash))) return false;
        if(!red) traces.add(w.TraceHash);
      }
      remaining.push(pending[w.SourceId-1]);pending[w.SourceId-1]=null;
      const start=w.OffsetTicks,end=start+w.SpanTicks;
      if(end>limit||(red?w.StartUtc!==null||w.EndUtc!==null:clock(w.StartUtc)!==start||clock(w.EndUtc)!==end)) return false;
      if(!i) first=last=start;
      const common=Math.max(0,Math.min(last,end)-start),range=cpu(start,end);
      if(w.CpuStatus!=null||w.CpuDrops!=null||w.CpuTailTicks!=null) {
        if(w.TraceBytes==null||!uint(w.CpuDrops,200000)||
          !['Running','Stopped','Budget exhausted','Disabled'].includes(w.CpuStatus)) return false;
        const tail=range.count?end-h.Samples[range.hi-1].OffsetTicks:w.SpanTicks;
        if(w.CpuStatus==='Disabled'?(w.CpuDrops!==0||w.CpuTailTicks!=null):tail!==w.CpuTailTicks) return false;
      }
      if(range.count!==w.CpuSamples||!close(w.MeanCpu,range.mean)||!close(w.PeakCpu,range.peak)) return false;
      covered+=w.SpanTicks-common;
      overlap+=Math.max(0,start+common-Math.max(start,sharedEnd));
      sharedEnd=Math.max(sharedEnd,start+common);last=Math.max(end,last);prev=start;
      record+=w.RecordSeconds;scan+=w.ScanTicks;
    }
    if(pending.some(n=>n!==null)||(first!==0&&h.Samples[0]?.OffsetTicks!==0)||!uint(scan)||s.ScanTicks!==scan||
      record!==s.RecordSeconds||record!==m.RecordDuration||!uint(overlap)||overlap!==s.OverlapTicks||
      covered!==s.CoveredTicks||last-first-covered!==s.GapTicks) return false;
    const keys=new Set(),totals=new Map(),counts=new Map();
    let rows=0,missing=0,amsi=0,length=0;
    for(const [i,v] of h.Series.entries()) {
      if(v?.Id!==i+1||!['Path','Process','File','Extension'].includes(v.Category)||
        typeof v.Item!=='string'||v.Item.length>(red?262144:32768)||/[\x00-\x1f]/.test(v.Item)||
        !bounded(v.WindowIds,1000000-rows)||!v.WindowIds.length) return false;
      const n=v.WindowIds.length,key=v.Category+'\0'+v.Item;
      length+=v.Item.length;rows+=n;
      if(!red&&(keys.has(key)||length>16777216)) return false;
      keys.add(key);
      if([v.Counts,v.Totals,v.Peaks].some(a=>!Array.isArray(a)||a.length!==n)) return false;
      let seen=0,total=0,peak=0,count=0,id=0;
      for(let k=0;k<n;k++) {
        const a=v.WindowIds[k],c=v.Counts[k],p=v.Peaks[k],b=v.Totals[k];
        if(!uint(a,s.Windows,1)||a<id||!uint(c,Number.MAX_SAFE_INTEGER,1)||!uint(b)||!uint(p,b)||
          (p===0?b>0:p*c<Number.MAX_SAFE_INTEGER&&b>p*c)) return false;
        if(a!==id) seen++;
        id=a;count+=c;total+=b;peak=Math.max(peak,p);remaining[a-1]--;
        if(v.Category==='Path') listed[a-1]+=b;
      }
      if(!uint(count)||!uint(total)||seen!==v.WindowsSeen||v.Count!==count||v.PeakTicks!==peak||v.TotalTicks!==total) return false;
      if(v.Category==='Path'&&watchTrim(v.Item).toLowerCase()==='amsi memory scans') amsi+=total;
      if(v.Category!=='Extension'&&!watchTrim(v.Item)) missing+=n;
      totals.set(v.Category,(totals.get(v.Category)||0)+total);
      counts.set(v.Category,(counts.get(v.Category)||0)+count);
    }
    return [...totals.values(),...counts.values()].every(x=>uint(x))&&remaining.every(n=>n===0)&&
      listed.every((v,i)=>v===h.Windows[i].ListedTicks)&&s.ListedTicks===(totals.get('Path')||0)&&
      s.MissingLabels===missing&&s.AmsiTicks===amsi&&s.Measurements===rows;
  }
  function watchGroups(history,windows,dimension,depth,strict) {
    if(!windows.length) return [];
    const groups=new Map(),lo=windows[0].Id,hi=windows.at(-1).Id;
    // Overlapping envelopes can yield nonconsecutive selections. Keep
    // membership exact and seek directly into each sorted sparse series.
    const all=hi-lo+1===windows.length;
    const visited=new Int32Array(hi-lo+1);
    if(!all) {
      visited.fill(-1);
      for(const w of windows) visited[w.Id-lo]=0;
    }
    const recorded=windows.reduce((v,w)=>v+w.RecordSeconds,0);
    const root=windows.reduce((v,w)=>v+w.ScanTicks,0);
    function lowerId(array,target) {
      let a=0,b=array.length;
      while(a<b) {
        const k=(a+b)>>1;
        if(array[k]<target) a=k+1;
        else b=k;
      }
      return a;
    }
    for(const row of history.Series) {
      if(row.Category!==dimension) continue;
      const ids=row.WindowIds,n=ids.length;
      if(ids[0]>hi||ids[n-1]<lo) continue;
      const start=ids[0]>=lo?0:lowerId(ids,lo);
      const end=ids[n-1]<=hi?n:lowerId(ids,hi+1);
      if(start>=end) continue;
      let name=history.FoldedNames&&!strict?history.FoldedNames[row.Id-1]:watchTrim(row.Item);
      const missing=!name;
      if(dimension==='Extension') {
        if(!strict) name=watchFold(name);
        if(!name) name='(none)';
      } else if(!name) name='Unlabelled';
      else {
        name=name.replaceAll('/','\\').replace(/^[a-z]:/,s=>s.toUpperCase());
        if(name.length>3&&!history.FoldedNames) name=name.replace(/\\+$/,'');
        if(dimension==='Path'&&/^[a-z]:\\$/i.test(name)) name=name.slice(0,2);
        if(dimension==='Path'&&depth) {
          const segments=name.split('\\').filter(Boolean);
          const prefix=name.startsWith('\\\\')?'\\\\':name.startsWith('\\')?'\\':'';
          if(segments.length>depth) name=prefix+segments.slice(0,depth).join('\\');
        }
      }
      const key=(missing?'0':'1')+(strict?name:watchFold(name));
      let g=groups.get(key);
      if(!g) {
        g={key,name,missing,parts:[],count:0,ticks:0,peak:0,present:0};
        groups.set(key,g);
      }
      g.parts.push({row,start,end});
    }
    const rows=[];
    let marker=0;
    for(const g of groups.values()) {
      marker++;
      for(const {row,start,end} of g.parts) {
        for(let i=start;i<end;i++) {
          const index=row.WindowIds[i]-lo;
          if(visited[index]===-1) continue;
          if(visited[index]!==marker) {visited[index]=marker;g.present++;}
          g.count+=row.Counts[i];g.ticks+=row.Totals[i];g.peak=Math.max(g.peak,row.Peaks[i]);
        }
      }
      if(!g.present) continue;
      g.share=root>0?100*g.ticks/root:null;
      g.rate=recorded?g.ticks*60/watchSecond/recorded:null;
      rows.push(g);
      // Keep the large sparse columns out of the grid's text search.
      Object.defineProperty(g,'parts',{enumerable:false});
    }
    return rows.sort((a,b)=>b.ticks-a.ticks||a.name.localeCompare(b.name));
  }
  function watchContributions(item,windows) {
    const ids=new Set(windows.map(w=>w.Id)),rows=new Map();
    for(const {row,start,end} of item.parts) {
      for(let k=start;k<end;k++) {
        const id=row.WindowIds[k];
        if(!ids.has(id)) continue;
        let x=rows.get(id);
        if(!x) {x={id,count:0,ticks:0,peak:0};rows.set(id,x);}
        x.count+=row.Counts[k];x.ticks+=row.Totals[k];x.peak=Math.max(x.peak,row.Peaks[k]);
      }
    }
    return [...rows.values()].sort((a,b)=>a.id-b.id);
  }
  const watchSeconds=t=>number(t)==null?'—':fmt(t/watchSecond,7)+' s';
  const watchDuration=(title,key)=>col(title,row=>row[key]/watchSecond,x=>fmt(x,7)+' s',true,'',title+' (s)');
  function watchChart(windows,samples,lo,hi,s,focus,labelTime) {
    const graph=svg('svg',{class:'watch-chart',viewBox:'0 0 1000 185',preserveAspectRatio:'none',
      role:'img','aria-label':'Recording intervals with processor usage and rolling average'});
    let max=0;
    for(const q of samples) max=Math.max(max,q.CpuPct,q.RollingPct);
    const top=Math.max(5,Math.ceil(Math.max(max,s.ThresholdPct)/5)*5);
    const x=t=>Math.max(0,Math.min(1000,Math.round((t-lo)*10000/Math.max(1,hi-lo))/10));
    const y=n=>Math.round((150-n/top*140)*10)/10;
    for(const n of [0,.5,1]) graph.append(svg('line',{x1:0,x2:1000,y1:y(top*n),y2:y(top*n),stroke:'var(--border)'}));
    if(samples.length) graph.append(svg('line',{x1:0,x2:1000,y1:y(s.ThresholdPct),y2:y(s.ThresholdPct),
      stroke:'var(--warn)','stroke-dasharray':'5 5','stroke-width':1.5}));
    // Dense ranges share a single path. Exact window selection remains
    // accessible through the table, including overlapping envelopes.
    let blocks='';
    for(const w of windows) {
      const start=x(w.OffsetTicks),end=x(w.OffsetTicks+w.SpanTicks);
      if(windows.length>600) {blocks+='M'+start+' 160h'+Math.max(.7,end-start)+'v18H'+start+'Z';continue;}
      const g=svg('g',{class:'watch-window'});
      const t=svg('title',{});
      t.textContent='Window '+w.Id+' · '+watchSeconds(w.ScanTicks)+' scan time';
      g.append(t,svg('rect',{x:start,y:0,width:Math.max(.8,end-start),height:150,fill:'var(--accent)',opacity:.075}),
        svg('rect',{x:start,y:160,width:Math.max(.8,end-start),height:18,rx:2,fill:'var(--accent)',opacity:.8}));
      g.addEventListener('click',()=>focus(w));
      graph.append(g);
    }
    if(blocks) {
      const strip=svg('path',{d:blocks,fill:'var(--accent)',opacity:.8,class:'watch-window'});
      strip.addEventListener('click',ev=>{
        const area=graph.getBoundingClientRect(),at=lo+(hi-lo)*(ev.clientX-area.x)/area.width;
        const distance=w=>Math.max(0,w.OffsetTicks-at,at-w.OffsetTicks-w.SpanTicks);
        focus(windows.reduce((best,w)=>distance(w)<distance(best)?w:best));
      });
      graph.append(strip);
    }
    // Keep local extrema when the data has more samples than screen pixels.
    for(const [key,color,weight] of [['CpuPct','var(--accent)',1.6],['RollingPct','var(--ok)',2.6]]) {
      let d='',prev=null;
      for(let i=0;i<samples.length;) {
        const p=samples[i],start=i,bucket=Math.floor(x(p.OffsetTicks));
        let min=i,max=i;
        i++;
        while(i<samples.length&&Math.floor(x(samples[i].OffsetTicks))===bucket&&
          samples[i].OffsetTicks-samples[i-1].OffsetTicks<=3*s.CadenceSeconds*watchSecond) {
          if(samples[i][key]<samples[min][key]) min=i;
          if(samples[i][key]>samples[max][key]) max=i;
          i++;
        }
        for(const j of new Set([start,Math.min(min,max),Math.max(min,max),i-1])) {
          const q=samples[j];
          const gap=prev==null||q.OffsetTicks-prev>3*s.CadenceSeconds*watchSecond&&j===start;
          d+=(gap?'M':'L')+x(q.OffsetTicks)+' '+y(q[key])+(gap?'h.01':'');
          prev=q.OffsetTicks;
        }
      }
      if(d) graph.append(svg('path',{d,fill:'none',stroke:color,'stroke-linecap':'round','stroke-linejoin':'round',
        'stroke-width':weight,'vector-effect':'non-scaling-stroke','pointer-events':'none'}));
    }
    const axis=el('div','chart-scale',...(samples.length?[top,top/2,0].map(v=>el('span','',percent(v))):[]));
    const plot=el('div','watch-plot',axis,graph);
    if(!samples.length) return plot;
    const guide=svg('path',{stroke:'var(--muted)','stroke-dasharray':'4 4','pointer-events':'none'});
    graph.append(guide);
    const slider=el('input','scrub'),value=el('div','readings watch-sample');
    slider.type='range';slider.min=0;slider.max=samples.length-1;slider.disabled=samples.length===1;
    slider.setAttribute('aria-label','Inspect history sample');
    function inspect(i) {
      const row=samples[i],time=labelTime(row.OffsetTicks);
      guide.setAttribute('d','M'+x(row.OffsetTicks)+' 0V180');
      slider.value=i;
      slider.setAttribute('aria-valuetext',time+' · CPU '+percent(row.CpuPct)+' · '+row.State);
      value.replaceChildren(el('strong','',time),el('span','','CPU ',el('b','',fmt(row.CpuPct,2)+'%')),
        el('span','','Mean ',el('b','',fmt(row.RollingPct,2)+'%')),
        el('span','',fmt(row.WindowSamples)+' readings'),tag(row.State,row.State==='High'?'warn':'info'));
    }
    slider.oninput=()=>inspect(+slider.value);
    graph.addEventListener('pointermove',ev=>{
      if(ev.pointerType==='touch') return;
      const rect=graph.getBoundingClientRect(),t=lo+(hi-lo)*(ev.clientX-rect.x)/rect.width;
      let a=0,b=samples.length-1;
      while(a<b) {
        const k=(a+b)>>1;
        if(samples[k].OffsetTicks<t) a=k+1;
        else b=k;
      }
      if(a>0&&samples[a].OffsetTicks-t>t-samples[a-1].OffsetTicks) a--;
      inspect(a);
    });
    inspect(samples.length-1);
    plot.append(slider,value);
    return plot;
  }

  function renderWatchHistory(r,opts={}) {
    if(!validWatchHistory(r)) {main.append(notice('Invalid scan history. Check the source files and recording times.','bad'));return;}
    const h=r.WatchHistory,s=h.Summary,windows=h.Windows,cpu=watchCpuIndex(h.Samples);
    const last=windows.reduce((a,b)=>a.OffsetTicks+a.SpanTicks>b.OffsetTicks+b.SpanTicks?a:b);
    const end=last.OffsetTicks+last.SpanTicks,limit=Math.max(end,h.Samples.at(-1)?.OffsetTicks||0);
    const base=ioStamp(s.BaseUtc);
    const labelTime=t=>{
      if(!base) return '+'+watchSeconds(t);
      const full=base[1]+t;
      return new Date(base[0]+Math.floor(full/10000)).toISOString().slice(0,19)+'.'+String(full%watchSecond).padStart(7,'0')+'Z';
    };
    const stats=el('div','metrics'),timeline=el('div','watch-timeline'),message=el('div'),groups=el('div');
    const capture=el('div'),samples=el('div'),source=el('div');
    const native=windows.filter(w=>w.TraceBytes!=null),warnings=native.reduce((a,w)=>a+w.DuplicateStartWarnings,0);
    const timing=(label,local)=>col(label,w=>(w.TraceBytes!=null)===local?w.CollectorTicks/watchSecond:null,
      v=>v==null?'—':fmt(v,7)+' s',true,'',label+' (s)');
    const details=()=>detail('History details',
      group('Observation and coverage',descriptions([['First observation',labelTime(0)],['Last observation',labelTime(limit)],
        ['Requested recording',fmt(s.RecordSeconds)+' s'],['Combined window coverage',watchSeconds(s.CoveredTicks)],
        ['Overlapping time',watchSeconds(s.OverlapTicks)],['Time between windows',watchSeconds(s.GapTicks)],
        ['Root scan time',watchSeconds(s.ScanTicks)],['Reported paths',watchSeconds(s.ListedTicks)],
        ['AMSI memory scans',watchSeconds(s.AmsiTicks)],['Unlabelled records',fmt(s.MissingLabels)],
        ['Duplicate start warnings',native.length?fmt(warnings):null],['Source files',fmt(h.Sources.length)],['Duplicate files skipped',fmt(s.DuplicateSources)],['Repeated samples skipped',fmt(s.DuplicateSamples)]]),
        hint('Projection measures conversion of native rankings after the window. Collector is the value supplied by an imported recorder. Recordings may run together. Each selected window contributes its full reported counters. Rankings show the items returned by each recorder. They may cover only part of the total.')),
      group('Processor pressure',descriptions([['Expected cadence',s.CadenceSeconds+' s'],['Average interval',s.AverageMinutes+' min'],
        ['Threshold',percent(s.ThresholdPct)],['High samples',fmt(s.HighSamples)],['Episodes',fmt(s.Episodes)],
        ['Insufficient history',fmt(s.InsufficientSamples)]]),
        hint('A high reading requires the rolling mean to exceed the threshold. Coverage must span at least 80% of the interval and miss at most 30 seconds. At least two samples, 70% of the expected count and no gap longer than three intervals are required. No notifications are sent.')));
    let lo=0,hi=limit,selected=windows,selectedId=null,dimension='Path',depth=2,strict=false;
    let ranking,windowTable,cpuTable;
    function inspect(item) {
      const rows=watchContributions(item,selected);
      const more=grid('Window contributions',rows,[
        col('Window','id',(id)=>button('#'+id,()=>{dialog.close();focus(windows[id-1]);},'link'),true),
        watchDuration('Scan time','ticks'),numCol('Count','count'),watchDuration('Maximum','peak'),
        pctCol('CPU mean',x=>windows[x.id-1].MeanCpu)],{size:8});
      dialog.addEventListener('close',()=>more.dispose?.(),{once:true});
      detail(item.name,descriptions([['Group',dimension],['Recorded windows',fmt(item.present)],['Count',fmt(item.count)],
        ['Mean per scan',watchSeconds(item.ticks/item.count)],['Maximum',watchSeconds(item.peak)]]),more);
    }
    const depthPicker=select('Folder depth',[[0,'Full path'],...Array.from({length:12},(_,i)=>[i+1,'Depth '+(i+1)])],2,
      value=>{depth=+value;paintGroups();});
    const kind=select('Rank by source',[['Path','Paths'],['Process','Processes'],['File','Files'],['Extension','Extensions']],
      'Path',v=>{dimension=v;depthPicker.hidden=v!=='Path';paintGroups();});
    const match=select('Name matching',[['fold','Ignore case'],['exact','Match case']],'fold',v=>{strict=v==='exact';paintGroups();});
    const pickers=el('div','actions',kind,depthPicker,match);
    function paintGroups() {
      ranking?.dispose?.();
      const data=watchGroups(h,selected,dimension,depth,strict);
      const note=dimension==='Path'?'Folder totals include every selected descendant. Select a row to inspect individual windows.':
        'Reported entries only. Select an item to see individual recording windows.';
      ranking=grid('Ranked activity',data,[openCol('Item','name',inspect,'path'),watchDuration('Scan time','ticks'),
        numCol('Scans','count'),watchDuration('Maximum','peak'),pctCol('Share of root','share'),
        numCol('Seconds / min','rate'),numCol('Windows','present'),col('Label',g=>g.missing?dimension==='Extension'?'No suffix':'Missing':'Reported')],
        {sub:note,action:pickers,blank:'No entries for this source in the selected windows.'});
      groups.replaceChildren(ranking);
    }
    function field(name,value) {
      const input=el('input');input.type='number';input.min=0;input.max=limit/watchSecond;input.step=.0000001;input.value=value;
      input.setAttribute('aria-label',name);return input;
    }
    const startField=field('Range start in seconds',0),endField=field('Range end in seconds',limit/watchSecond);
    const error=el('span','hint');error.setAttribute('role','alert');
    const action=button('Apply range',()=>{
      const a=startField.valueAsNumber,b=endField.valueAsNumber;
      if(!Number.isFinite(a)||!Number.isFinite(b)||a<0||b<a||b>limit/watchSecond) {
        error.textContent='Choose an ordered range from 0 to '+fmt(limit/watchSecond,7)+' seconds.';return;
      }
      choose('custom',Math.round(a*watchSecond),Math.round(b*watchSecond),null);
    });
    const presets=select('History range',[['all','All history'],['last','Latest window'],['900','Last 15 minutes'],
      ['3600','Last hour'],['21600','Last 6 hours'],['86400','Last day'],['604800','Last 7 days'],['custom','Custom range']],
      'all',v=>{
        if(v==='all') choose(v,0,limit,null);
        else if(v==='last') focus(last,'last');
        else if(v==='custom') startField.focus();
        else choose(v,Math.max(0,end-Number(v)*watchSecond),end,null);
      });
    function focus(w,mode='custom') {
      choose(mode,w.OffsetTicks,w.OffsetTicks+w.SpanTicks,w.Id);
      stats.scrollIntoView({block:'nearest'});
    }
    function choose(v,a,b,id) {
      presets.value=v;lo=a;hi=b;selectedId=id;error.textContent='';
      startField.value=a/watchSecond;endField.value=b/watchSecond;
      paint();
    }
    const control=el('div','window-controls',el('label','','From (s)',startField),el('label','','To (s)',endField),action,error);
    const legend=(label,color)=>{const chip=el('i');chip.style.background=color;return el('span','row',chip,label);};
    const keys=el('div','time-legend watch-key',legend('Window','var(--accent)'));
    if(s.Samples) keys.append(legend('CPU sample','var(--accent)'),legend(s.AverageMinutes+' min mean','var(--ok)'),
      legend('Threshold '+percent(s.ThresholdPct),'var(--warn)'));
    const summary=el('div','watch-summary');
    const status=el('span'),tools=el('div','actions',button('History details',details,'','diagnostics'));
    const rate=payload.LiveRefreshSeconds,snapshot=r.ReportMetadata.SnapshotMs,next=r.ReportMetadata.NextUpdateSeconds;
    if(rate&&reports.length===1&&Number.isSafeInteger(snapshot)&&Number.isSafeInteger(next)&&next>0)
      enableSnapshotRefresh(rate,snapshot,opts,status,tools,next);
    const origin=!native.length?'Saved Defender Watch measurements':native.length===windows.length?'Windows recording history':'Windows and imported windows';
    main.append(el('div','stream-status',el('div','run-times',status,hint(origin+' · selected windows contribute all their reported activity.')),
      tools),stats,panel(head('Activity over time',
        s.Samples?'Select a recording band or enter seconds from the first observation.':'No CPU journal. Select a recording band or enter a range in seconds.',presets),
        body(keys,timeline,control)),summary,message,groups,capture,samples,source);
    function paint() {
      selected=windows.filter(w=>selectedId!=null?w.Id===selectedId:w.OffsetTicks<=hi&&w.OffsetTicks+w.SpanTicks>=lo);
      const recorded=selected.reduce((a,w)=>a+w.RecordSeconds,0),scan=selected.reduce((a,w)=>a+w.ScanTicks,0);
      const reported=selected.reduce((a,w)=>a+w.ListedTicks,0),range=cpu(lo,hi),batch=h.Samples.slice(range.lo,range.hi);
      let high=0,episodes=0,sparse=0;
      for(let i=0;i<batch.length;i++) {
        if(batch[i].State==='High') {high++;if(!i||batch[i-1].State!=='High') episodes++;}
        if(batch[i].State==='Insufficient') sparse++;
      }
      stats.replaceChildren(
        kpi('Recorded time',duration(recorded*1000),fmt(selected.length)+(selected.length===1?' window':' windows')+' selected','clock'),
        kpi('Summed scan time',duration(scan/10000),watchSeconds(reported)+' in listed paths','watch','purple'),
        kpi('Mean CPU',percent(range.mean),fmt(range.count)+' samples · peak '+percent(range.peak),'resources'),
        kpi('Sustained pressure',range.count?fmt(episodes)+(episodes===1?' episode':' episodes'):'—',
          fmt(high)+' high · '+fmt(sparse)+' insufficient','activity'));
      timeline.replaceChildren(watchChart(selected,batch,lo,hi,s,focus,labelTime),
        el('div','line',hint(labelTime(lo)),hint(labelTime(hi))));
      summary.replaceChildren(hint((selectedId?'Window #'+selectedId+' · ':'')+'CPU statistics cover the selected range. Rolling averages retain prior history. Presets end at the last recording.'));
      message.replaceChildren();
      if(windows.some(w=>w.CpuStatus==='Budget exhausted'))
        message.append(notice('CPU sample limit reached. Later activity is unobserved. See the time after the last sample in each window.'));
      const drops=windows.reduce((a,w)=>a+(w.CpuDrops||0),0);
      if(drops) message.append(notice('Unavailable CPU readings omitted · '+fmt(drops)+'. Gaps can prevent a pressure decision.'));
      if(warnings) message.append(notice(fmt(warnings)+(warnings===1?' duplicate start warning':' duplicate start warnings')+
        ' in this history. Windows dropped scan events. Coverage may be incomplete.'));
      if(s.OverlapTicks) message.append(notice('Overlapping windows in this history account for '+watchSeconds(s.OverlapTicks)+'. Shared time can appear in more than one recording.'));
      if(s.MissingLabels) message.append(notice(fmt(s.MissingLabels)+(s.MissingLabels===1?' measurement has':' measurements have')+' no path, process or file label. Unlabelled entries retain the counts and scan time.','info'));
      paintGroups();
      windowTable?.dispose?.();cpuTable?.dispose?.();
      windowTable=grid('Recording windows',selected,[
        col('Window','Id',id=>button('#'+id,()=>focus(windows[id-1]),'link'),true),col('Start',w=>labelTime(w.OffsetTicks)),
        col('End',w=>labelTime(w.OffsetTicks+w.SpanTicks)),numCol('Recorded (s)','RecordSeconds'),watchDuration('Scan time','ScanTicks'),
        watchDuration('Listed paths','ListedTicks'),...native.length?[timing('Projection',true)]:[],
        ...native.length<windows.length?[timing('Collector',false)]:[],pctCol('CPU mean','MeanCpu'),
        pctCol('CPU peak','PeakCpu'),numCol('Samples','CpuSamples'),numCol('Source','SourceId'),
        ...(native.length?[numCol('Duplicate warnings','DuplicateStartWarnings'),numCol('Trace bytes','TraceBytes')]:[]),
        ...(native.some(w=>w.CpuStatus!=null)?[col('Sampler','CpuStatus'),numCol('Omitted','CpuDrops'),
          col('After last sample',w=>w.CpuTailTicks==null?null:w.CpuTailTicks/watchSecond,v=>v==null?'—':fmt(v,7)+' s',true,'','After last sample (s)')]:[]),
        ...(native.length&&!r.ReportMetadata.Redacted?[col('Trace SHA-256','TraceHash',null,false,'path')]:[])],
        {sub:'Select a window number to focus. CPU includes the full reported envelope.',blank:'No recording intersects this range.'});
      capture.replaceChildren(windowTable);
      if(s.Samples) {
        cpuTable=grid('CPU samples',batch,[col('Time',q=>labelTime(q.OffsetTicks)),numCol('Offset (s)',q=>q.OffsetTicks/watchSecond),
          pctCol('CPU','CpuPct'),pctCol('Rolling mean','RollingPct'),numCol('Samples','WindowSamples'),
          watchDuration('Coverage','SpanTicks'),col('State','State',x=>tag(x,x==='High'?'warn':x==='Normal'?'ok':'info'))],
          {filters:[['Sample state',q=>q.State]],sub:'A high reading requires a sustained average above '+percent(s.ThresholdPct)+'. Missing intervals can prevent a decision.',
            blank:'No processor samples fall in this range.'});
        samples.replaceChildren(cpuTable);
      }
    }
    paint();
    source.append(grid('History sources',h.Sources,[numCol('Source','Id'),col('Kind','Kind'),numCol('Rows','Rows'),
      numCol('Bytes','Bytes'),numCol('Copies','Copies'),...(r.ReportMetadata.Redacted?[]:[col('SHA-256','Sha256',null,false,'path')])],
      {sub:'Identical files contribute once. The input format does not identify the source computer.',size:5}));
  }
