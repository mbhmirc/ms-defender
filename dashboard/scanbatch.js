  const batchDimensions=['Process','Executable','NativeFile','File','Folder','Extension'];
  const batchCounters='Records LostEvents LostBuffers Starts Stops MissingActivity OrphanStops IdConflicts InvalidTimes DuplicateStarts AmbiguousStops DroppedStarts ExpiredStarts InvalidSchema Pending'.split(' ');
  function validScanBatch(report) {
    try {
      const check=pass=>{if(!pass)throw Error('Recording input');};
      const schema=(o,keys)=>check(o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k)));
      const count=(n,max=2000000)=>Number.isInteger(n)&&n>=0&&n<=max;
      const ticks=v=>{
        check(typeof v==='string'&&/^(?:0|[1-9]\d{0,18})$/.test(v)&&BigInt(v)<=9223372036854775807n);
        return BigInt(v);
      };
      const day=864000000000n,min=(a,b)=>a>b?b:a;
      const times=['SpanTicks','BusyTicks','OverlapTicks','P50Ticks','P95Ticks','FirstFileTime','LastFileTime'];
      const b=report.ScanBatch;
      check(report.ReportMetadata.Kind==='ScanBatch'&&report.ReportMetadata.SchemaVersion===3&&!report.ReportMetadata.Redacted);
      schema(b,['LocalDrives','Top','Recordings','Groups','Rankings',...(Object.hasOwn(b,'Volumes')?['Volumes']:[])]);
      check(typeof b.LocalDrives==='boolean'&&count(b.Top,100)&&b.Top>0&&
        Array.isArray(b.Recordings)&&b.Recordings.length>0&&b.Recordings.length<=128&&
        Array.isArray(b.Rankings)&&b.Rankings.length<=76800&&Array.isArray(b.Groups)&&b.Groups.length<=768);
      const drives=new Map(),devices=new Map(),remaining=b.Recordings.map(()=>new Map());
      const volumes=Object.hasOwn(b,'Volumes')?b.Volumes:[];
      check(Array.isArray(volumes)&&volumes.length<=3328);
      let prior=0,lastDrive='';
      for(const row of volumes){
        schema(row,['InputIndex','Device','Drive','Count']);
        const {InputIndex:i,Drive:d,Device:vol}=row;
        check(b.LocalDrives&&count(i,b.Recordings.length)&&i>0&&(i>prior||i===prior&&lastDrive<d)&&
          typeof vol==='string'&&/^\\Device\\HarddiskVolume[0-9]{1,10}$/.test(vol)&&
          typeof d==='string'&&/^[A-Z]:$/.test(d)&&count(row.Count,b.Recordings[i-1].Pairs)&&row.Count>0&&
          (!drives.has(vol)||drives.get(vol)===d)&&(!devices.has(d)||devices.get(d)===vol));
        drives.set(vol,d);devices.set(d,vol);remaining[i-1].set(d,row.Count);
        prior=i;lastDrive=d;
      }
      const translate=(row,consume)=>{
        const m=/^\\Device\\HarddiskVolume([0-9]{1,10})(?=\\)/i.exec(row.Key);
        const drive=m&&drives.get('\\Device\\HarddiskVolume'+m[1]);
        if(!drive)return row.Key;
        const left=remaining[row.InputIndex-1],n=left.get(drive)-(consume?row.Count:0);
        check(n>=0);
        left.set(drive,n);
        return drive+row.Key.slice(m[0].length);
      };
      const outstanding=index=>Array.from(remaining[index].values()).reduce((a,r)=>a+r,0);
      const checkMapping=(from,to,present,empty)=>{
        const left=remaining[from.InputIndex-1],raw=from.OtherCount-empty-outstanding(from.InputIndex-1);
        const kinds=Array.from(left.values()).filter(n=>n>0).length+(raw>0?1:0);
        check(raw>=0&&kinds<=from.Keys-from.rows.length);
        const fixed=new Set(from.rows.map(r=>r.Key)),space=new Map(),required=new Map();
        const hidden=new Set(present.keys());
        let spare=from.OtherCount-empty,rawSpace=0;
        for(const row of to.rows){
          const k=row.Key,m=/^\\Device\\HarddiskVolume([0-9]{1,10})(?=\\)/i.exec(k);
          check(!m||!drives.has('\\Device\\HarddiskVolume'+m[1]));
          hidden.delete(k);
          const n=row.Count-(present.get(k)?.n||0);
          check(n>=0);
          if(!n)continue;
          spare-=n;
          const free=to.Dimension!=='File'||!fixed.has(k),drive=k[2]==='\\'?k.slice(0,2):'';
          if(free)rawSpace+=n;
          if(!left.has(drive)){check(free);continue;}
          space.set(drive,(space.get(drive)||0)+n);
          if(!free)required.set(drive,(required.get(drive)||0)+n);
        }
        const open=to.Keys-to.rows.length-hidden.size,destinations=new Set();
        let omitted=0,rawHidden=open>0;
        for(const k of hidden){
          if(k[2]==='\\')destinations.add(k.slice(0,2));
          if(to.Dimension!=='File'||!fixed.has(k))rawHidden=true;
        }
        check(rawHidden||raw<=rawSpace);
        spare-=Math.max(0,raw-rawSpace);
        for(const [drive,n] of left){
          const capacity=space.get(drive)||0;
          check(n>=(required.get(drive)||0));
          if(n>capacity){spare-=n-capacity;if(!destinations.has(drive))omitted++;}
        }
        check(spare>=0&&omitted<=open);
      };
      const project=(from,to,map=false)=>{
        const present=new Map();
        let missing=from.Missing,unlabelled=ticks(from.MissingTicks);
        for(const row of from.rows){
          const k=map?translate(row,to.Dimension==='File'):row.Key,slash=Math.max(k.lastIndexOf('/'),k.lastIndexOf('\\')),dot=k.lastIndexOf('.');
          const key=to.Dimension==='File'?k:to.Dimension==='Process'?k.slice(slash+1):
            to.Dimension==='Folder'?slash<0?'':k.slice(0,slash+(slash===0||slash===2&&k[1]===':'?1:0)):
              dot<=slash||dot===k.length-1?'':k.slice(dot);
          if(!key){missing+=row.Count;unlabelled+=ticks(row.Ticks);continue;}
          const a=present.get(key)||{first:row.Ordinal,n:0,total:0n,max:0n};
          a.first=Math.min(a.first,row.Ordinal);a.n+=row.Count;a.total+=ticks(row.Ticks);
          if(a.max<ticks(row.MaxTicks))a.max=ticks(row.MaxTicks);
          present.set(key,a);
        }
        if(map&&to.Dimension!=='Extension')checkMapping(from,to,present,to.Missing-missing);
        const unseen=from.Keys-from.rows.length,other=to.Keys-to.rows.length;
        check(present.size<=to.Keys&&to.Keys<=present.size+unseen&&missing<=to.Missing&&unlabelled<=ticks(to.MissingTicks)&&
          ticks(to.MissingTicks)-unlabelled<=BigInt(to.Missing-missing)*day);
        let extra=Number(to.Missing>missing);
        for(const x of to.rows){
          const a=present.get(x.Key);
          if(!a){extra++;continue;}
          const n=x.Count-a.n,total=ticks(x.Ticks)-a.total,max=ticks(x.MaxTicks);
          check(n>=0&&total>=0n&&max>=a.max&&x.Ordinal<=a.first&&total<=BigInt(n)*max&&
            (max===a.max||total>=max)&&(n>0||a.first===x.Ordinal));
          if(n)extra++;
          present.delete(x.Key);
        }
        let rows=to.OtherCount,total=ticks(to.OtherTicks);
        for(const a of present.values()){
          check(other>0&&a.total<=ticks(to.rows.at(-1).Ticks));
          rows-=a.n;total-=a.total;
        }
        check(present.size<=other&&extra+other-present.size<=unseen&&rows>=0&&total>=0n&&total<=BigInt(rows)*day);
      };
      let rank=0,group=0;
      for(const [index,f] of b.Recordings.entries()){
        schema(f,['InputIndex','FileName','Bytes','Sha256','State','Mapped','Pairs','Ticks','Peak',...times,...batchCounters]);
        check(f.InputIndex===index+1&&typeof f.FileName==='string'&&f.FileName.length>4&&f.FileName.length<=512&&
          !/[\\\/:\u0000-\u001f\u007f-\u009f]/.test(f.FileName)&&/\.etl$/i.test(f.FileName)&&
          typeof f.Sha256==='string'&&/^[A-F0-9]{64}$/.test(f.Sha256)&&count(f.Bytes,2147483648)&&f.Bytes>0&&
          count(f.Pairs)&&count(f.Mapped,f.Pairs)&&(b.LocalDrives||!f.Mapped)&&batchCounters.every(k=>count(f[k],4294967295)));
        check(outstanding(index)===f.Mapped);
        const n=f.Pairs,ms=f.Starts-n-f.DroppedStarts-f.Pending-f.ExpiredStarts-f.DuplicateStarts-f.AmbiguousStops-f.IdConflicts-f.InvalidTimes;
        const me=f.MissingActivity-ms,bad=f.Stops-n-f.OrphanStops-f.AmbiguousStops-f.IdConflicts-me;
        check(f.Pending<=32768&&f.Starts+f.Stops+f.InvalidSchema<=f.Records&&f.AmbiguousStops<=f.DuplicateStarts&&
          ms>=0&&me>=0&&bad>=0&&bad<=f.InvalidTimes);
        if(n===0)check(f.Peak===null&&times.every(x=>f[x]===null));
        if(['Unreadable','Limit exceeded'].includes(f.State)){
          check(!n&&!f.Records&&!f.LostBuffers&&!f.LostEvents&&f.Ticks===null);continue;
        }
        const total=ticks(f.Ticks),maximum=n?min(day,ticks(f.BusyTicks)):0n;
        check(f.State===(n?'Read':'No pairs')&&total<=BigInt(n)*day);
        const mid=Math.ceil(n/2),high=Math.ceil(n*95/100);
        if(n){
          const [span,busy,overlap,p50,p95,start,end]=times.map(k=>ticks(f[k]));
          check(count(f.Peak,n)&&start>0n&&end<=2650467743999999999n&&span===end-start&&span>=busy&&busy>=overlap&&
            busy+overlap+BigInt(Math.max(0,f.Peak-2))<=total&&Boolean(f.Peak)===Boolean(busy)&&(f.Peak>1)===Boolean(overlap)&&
            total<=busy+BigInt(f.Peak-1)*overlap&&p50<=p95&&p95<=maximum&&(n!==1||span===total&&p50===p95)&&
            total>=p50*BigInt(high-mid)+p95*BigInt(n-high+1)&&
            total<=p50*BigInt(mid)+p95*BigInt(high-mid)+maximum*BigInt(n-high));
        }
        const dims={};
        for(const k of batchDimensions){
          const g=b.Groups[group++];
          schema(g,['InputIndex','Dimension','Keys','Missing','MissingTicks','OtherCount','OtherTicks']);
          check(g.InputIndex===f.InputIndex&&g.Dimension===k&&['Keys','Missing','OtherCount'].every(field=>count(g[field],n)));
          const keep=Math.min(b.Top,g.Keys),otherKeys=g.Keys-keep;
          const missing=ticks(g.MissingTicks),other=ticks(g.OtherTicks);
          check(g.Keys+g.Missing<=n&&g.OtherCount+g.Missing<=n&&g.OtherCount>=otherKeys&&(!otherKeys===!g.OtherCount)&&
            missing<=BigInt(g.Missing)*maximum&&other<=BigInt(g.OtherCount)*maximum);
          const quantiles=n?[[mid,ticks(f.P50Ticks)],[high,ticks(f.P95Ticks)]].map(([pos,q])=>({pos,q,above:0,possible:0})):[];
          function include(rows,sum,max,known){
            if(!rows)return;
            for(const test of quantiles){
              const q=test.q;
              if(max>q){
                const excess=sum-BigInt(rows)*q;
                test.above+=Math.max(known?1:0,excess>0n?Number((excess+max-q-1n)/(max-q)):0);
              }
              if(max>=q)test.possible+=q===0n?rows:Number(min(BigInt(rows),sum/q));
            }
          }
          include(g.Missing,missing,maximum,false);
          include(g.OtherCount,other,maximum,false);
          const seen=new Set(),positions=new Set(),rows=[];
          let sum=missing+other,num=g.Missing+g.OtherCount,last=9223372036854775807n,ordinal=0;
          for(let i=1;i<=keep;i++){
            const item=b.Rankings[rank++];
            schema(item,['InputIndex','Dimension','Rank','Key','Count','Ticks','MaxTicks','Ordinal']);
            const v=ticks(item.Ticks),max=ticks(item.MaxTicks);
            check(item.InputIndex===f.InputIndex&&item.Dimension===k&&item.Rank===i&&count(item.Count,n)&&item.Count>0&&
              typeof item.Key==='string'&&item.Key.length&&item.Key.length<=32767&&!/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/.test(item.Key)&&
              count(item.Ordinal,n-item.Count+1)&&item.Ordinal>0&&!seen.has(item.Key)&&!positions.has(item.Ordinal)&&
              max<=maximum&&v>=max&&v<=BigInt(item.Count)*max&&(v<last||v===last&&item.Ordinal>ordinal));
            include(item.Count,v,max,true);
            seen.add(item.Key);positions.add(item.Ordinal);rows.push(item);
            num+=item.Count;sum+=v;last=v;ordinal=item.Ordinal;
          }
          check(sum===total&&num===n&&other<=last*BigInt(otherKeys)&&
            quantiles.every(t=>t.above<=n-t.pos&&t.possible>=n-t.pos+1));
          dims[k]={...g,rows};
        }
        const x=dims.NativeFile,y=dims.File;
        check(x.Keys>=y.Keys&&x.Missing===y.Missing&&x.MissingTicks===y.MissingTicks&&f.Mapped<=n-y.Missing);
        if(!f.Mapped)check(x.Keys===y.Keys&&x.OtherCount===y.OtherCount&&x.OtherTicks===y.OtherTicks&&
          x.rows.every((r,i)=>['Key','Ordinal','Count','Ticks','MaxTicks'].every(k=>r[k]===y.rows[i][k])));
        if(volumes.length){
          project(x,y,true);
          project(x,dims.Folder,true);
          project(x,dims.Extension,true);
        }
        project(dims.Executable,dims.Process);
        project(y,dims.Folder);
        project(y,dims.Extension);
      }
      return rank===b.Rankings.length&&group===b.Groups.length;
    } catch {return false;}
  }
  function showScanBatch(report) {
    if(!validScanBatch(report)){
      main.append(notice('Invalid scan batch. Check recording totals, clocks and rankings.'));
      return;
    }
    const b=report.ScanBatch,list=b.Recordings,read=list.filter(x=>x.Ticks!==null);
    const named=x=>'#'+x.InputIndex+' · '+x.FileName;
    const file=i=>list[i-1];
    const valid=list.filter(x=>x.Pairs>0),selected=valid[0]||list[0];
    const hashes=new Set(list.map(f=>f.Sha256));
    const failed=list.length-read.length,duplicates=list.length-hashes.size;
    const gap=f=>f.Ticks!==null&&(f.Starts!==f.Pairs||f.Stops!==f.Pairs||f.InvalidSchema||f.LostBuffers||f.LostEvents);
    const gaps=list.filter(gap).length;
    const dim=(f,k)=>b.Groups.find(g=>g.InputIndex===f.InputIndex&&g.Dimension===k);
    const byKey=new Map();
    for(const x of b.Rankings) {
      const key=x.InputIndex+' '+x.Dimension;
      if(!byKey.has(key))byKey.set(key,new Map());
      byKey.get(key).set(x.Key,x);
    }
    const leaders=(f,k)=>byKey.get(f.InputIndex+' '+k)||new Map();
    const first=(f,k)=>leaders(f,k).values().next().value;
    const seconds=v=>{
      if(v==null)return null;
      const t=BigInt(v),a=t<0n?-t:t;
      return (t<0n?'-':'')+(a/10000000n).toString()+'.'+(a%10000000n).toString().padStart(7,'0');
    };
    const human=v=>v==null?'—':(Math.abs(Number(v))>=10000000?fmt(Number(v)/10000000,3)+' s':fmt(Number(v)/10000,4)+' ms');
    const tcol=(title,key)=>({seconds:true,...col(title,typeof key==='function'?row=>seconds(key(row)):row=>seconds(row[key]),
      v=>v==null?'—':human(Math.round(Number(v)*1e7)),true,'',title+' (s)')});
    const status=f=>gap(f)?'Check coverage':f.State;
    const states=v=>tag(v,v==='Read'?'info':v==='Unreadable'||v==='Limit exceeded'?'bad':'warn');
    const source=()=>col('Recording',x=>file(x.InputIndex).FileName,(v,x)=>button(v,()=>inspect(file(x.InputIndex)),'link'));
    const identify=()=>numCol('Input','InputIndex');
    const fileFilter=['Source recording',x=>named(file(x.InputIndex))];
    const keys=batchDimensions.map(k=>[k,k]);
    const sections=['Recordings','Rankings','Compare','Coverage'];
    if(b.Volumes?.length)sections.push('Volumes');
    main.append(el('div','metrics',
      kpi('Recordings',fmt(list.length),fmt(hashes.size)+(hashes.size===1?' distinct hash':' distinct hashes'),'recordings'),
      kpi('With matched scans',fmt(valid.length),fmt(read.length-valid.length)+' without pairs','activity'),
      kpi('Coverage warnings',fmt(gaps),'Unmatched or lost events','alert','purple'),
      kpi('Unavailable',fmt(failed),'Unreadable or over limit','device')));
    if(duplicates)main.append(notice('Some inputs have the same SHA-256. Repeated inputs remain separate.' + (duplicates===1?' One duplicate.':' '+fmt(duplicates)+' duplicates.'),'info'));
    if(b.LocalDrives)main.append(notice('Drive letters reflect the local volume map at replay. Use NativeFile to see paths as recorded.','info'));
    if(gaps||failed)main.append(notice('Check recording coverage before comparing costs. An unavailable source has no measured totals.'));
    const target=el('div','review-target batch-panels'),nav=el('div','review-nav');
    main.append(nav,target);
    let currentGrid,metric='Ticks',left=selected.InputIndex,right=(valid.find(x=>x.Sha256!==selected.Sha256)||valid[1]||list.find(x=>x.InputIndex!==left)||selected).InputIndex;
    let dimension='Process',ranking='Process',fileScope='';
    function inspect(f) {
      const p=first(f,'Process'),t=first(f,'File'),native=first(f,'NativeFile');
      const usable=f.Ticks!==null;
      detail(f.FileName,el('div','actions',tag('Input '+f.InputIndex),states(status(f))),
        group('Source',descriptions([['SHA-256',f.Sha256],['Bytes',f.Bytes],['State',f.State],
          ['Mapped requests',usable?f.Mapped:null]])),
        usable&&group('Matched requests',descriptions([['Pairs',f.Pairs],['Total (s)',seconds(f.Ticks)],['Busy time (s)',seconds(f.BusyTicks)],
          ['Overlap (s)',seconds(f.OverlapTicks)],['Span (s)',seconds(f.SpanTicks)],['Peak concurrent',f.Peak],
          ['P50 (s)',seconds(f.P50Ticks)],['P95 (s)',seconds(f.P95Ticks)],['First FILETIME',f.FirstFileTime],['Last FILETIME',f.LastFileTime]])),
        f.Pairs>0&&group('Leaders by time',descriptions([['Process',p?.Key],['Process (s)',seconds(p?.Ticks)],
          ['File',t?.Key],['File (s)',seconds(t?.Ticks)],['Native file',native?.Key]]),
          button('Show rankings',()=>{dialog.close();fileScope=named(f);ranking='Process';change('Rankings');},'link')),
        usable&&group('Event coverage',descriptions(batchCounters.map(k=>[k.replace(/([a-z])([A-Z])/g,'$1 $2'),f[k]]))));
    }
    function chart() {
      const choices=[['Ticks','Summed time'],['BusyTicks','Busy time'],['OverlapTicks','Concurrent time'],
        ['P50Ticks','Median'],['P95Ticks','95th percentile'],['Pairs','Matched requests']];
      const plot=el('div','batch-bars');
      plot.setAttribute('role','group');plot.setAttribute('aria-label','Recorded scan measures');
      function draw() {
        const highest=Math.max(1,...read.map(f=>Number(f[metric]||0)));
        plot.replaceChildren();
        for(const f of list){
          const value=f.Ticks===null?null:f[metric];
          const line=button('',()=>inspect(f),'batch-line');
          line.append(el('span','',named(f)),track(value==null?0:Number(value)/highest),
            el('strong','',metric==='Pairs'?fmt(value):human(value)));
          line.title=named(f)+' · '+status(f);
          plot.append(line);
        }
      }
      draw();
      return panel(head('Scan work by recording','One recording per row. Summed time counts simultaneous work. Busy time counts each active instant once.',
        select('Chart measure',choices,metric,v=>{metric=v;draw();})),body(plot));
    }
    function recordings() {
      const cols=[identify(),source(),col('State','State',states),col('Coverage',status,states),
        numCol('Matched',x=>x.Ticks===null?null:x.Pairs),tcol('Summed','Ticks'),tcol('Busy','BusyTicks'),tcol('Overlap','OverlapTicks'),
        tcol('P95','P95Ticks'),tcol('P50','P50Ticks'),numCol('Peak','Peak'),tcol('Span','SpanTicks'),
        col('Top process',x=>first(x,'Process')?.Key),tcol('Process time',x=>first(x,'Process')?.Ticks),
        col('Top file',x=>first(x,'File')?.Key),tcol('File time',x=>first(x,'File')?.Ticks),
        col('Top native file',x=>first(x,'NativeFile')?.Key),numCol('Mapped',x=>x.Ticks===null?null:x.Mapped),
        col('SHA-256','Sha256'),numCol('Bytes','Bytes'),col('First FILETIME','FirstFileTime'),col('Last FILETIME','LastFileTime'),
        ...batchCounters.map(k=>numCol(k,x=>x.Ticks===null?null:x[k]))];
      currentGrid=grid('Recording summary',list,cols,{
        sub:'Select a recording for source details and pairing counts. CSV includes all columns.',
        filters:[['Recording state',x=>x.State],['Pair coverage',status]],columnsLabel:'Recording columns',
        columnSets:{Timing:['Input','Recording','State','Matched','Summed','Busy','Overlap','Peak','P95'],
          Leaders:['Input','Recording','Top process','Process time','Top file','File time'],
          Sources:['Input','Recording','Bytes','Mapped','SHA-256','Top native file'],
          Pairing:['Input','Recording','Coverage',...batchCounters],'All columns':null}});
      target.replaceChildren(chart(),currentGrid);
    }
    function rankings() {
      currentGrid=grid('Ranked scan work',b.Rankings,[identify(),source(),col('Dimension','Dimension'),
        numCol('Rank','Rank'),col('Label','Key'),numCol('Requests','Count'),tcol('Summed','Ticks'),tcol('Longest','MaxTicks'),
        col('Time share',x=>Number(file(x.InputIndex).Ticks)?Number(x.Ticks)*100/Number(file(x.InputIndex).Ticks):null,percent,true),
        numCol('First observation','Ordinal')],{
        sub:'Each dimension describes the same scans. Process groups by name. Executable preserves the full process path. Time share includes requests without labels.',
        filters:[['Ranking dimension',x=>x.Dimension,ranking,batchDimensions],[fileFilter[0],fileFilter[1],fileScope]]});
      target.replaceChildren(currentGrid);
    }
    function coverage() {
      currentGrid=grid('Ranking coverage',b.Groups,[identify(),source(),col('Dimension','Dimension'),numCol('Distinct','Keys'),
        numCol('Shown',g=>Math.min(b.Top,g.Keys)),numCol('Other requests','OtherCount'),tcol('Other time','OtherTicks'),
        numCol('Unlabelled','Missing'),tcol('Unlabelled time','MissingTicks')],{
        sub:'Up to '+fmt(b.Top)+' named entries per recording and dimension. Other requests fall outside the retained list. Unlabelled requests have no usable key.',
        filters:[['Coverage dimension',x=>x.Dimension],fileFilter]});
      target.replaceChildren(currentGrid);
    }
    function volumes() {
      currentGrid=grid('Recorded drive mappings',b.Volumes,[identify(),source(),col('Volume','Device'),
        col('Drive','Drive'),numCol('Mapped requests','Count')],{
        sub:'These local drive letters were applied during replay. Only volumes with mapped requests appear here.',
        filters:[['Mapped drive',x=>x.Drive],fileFilter]});
      target.replaceChildren(currentGrid);
    }
    function compare() {
      const choices=list.map(x=>[x.InputIndex,named(x)]);
      const inputs=el('div','batch-select');
      const output=el('div','review-target batch-panels');
      for(const [name,options,initial,update] of [
        ['Baseline recording',choices,left,x=>{left=Number(x);}],
        ['Comparison recording',choices,right,x=>{right=Number(x);}],
        ['Compare dimension',keys,dimension,x=>{dimension=x;}]
      ])inputs.append(el('label','',name,select(name,options,initial,x=>{update(x);draw();})));
      function draw() {
        const a=file(left),z=file(right);
        currentGrid?.dispose?.();
        output.replaceChildren();
        if(a.Sha256===z.Sha256)output.append(notice('These inputs identify the same recording by SHA-256. This is a repeatability check.','info'));
        if(!a.Pairs||!z.Pairs){
          output.append(notice(a.Ticks===null||z.Ticks===null?'A selected input is unavailable.':'No paired requests in one or both inputs. Choose two recordings with matched work.'));
          return;
        }
        const before=leaders(a,dimension),after=leaders(z,dimension);
        const firstGroup=dim(a,dimension),lastGroup=dim(z,dimension);
        const rows=[];
        for(const key of new Set([...before.keys(),...after.keys()])) {
          const x=before.get(key),y=after.get(key);
          const partial=(!x&&firstGroup.OtherCount)||(!y&&lastGroup.OtherCount);
          const state=x&&y?'Seen in both':partial?'Outside retained detail':x?'Baseline only':'Comparison only';
          rows.push({Label:key,State:state,
            Before:x?.Ticks??null,After:y?.Ticks??null,
            Delta:x&&y?(BigInt(y.Ticks)-BigInt(x.Ticks)).toString():null,
            BeforeCount:x?.Count??null,AfterCount:y?.Count??null});
        }
        if(firstGroup.OtherCount||lastGroup.OtherCount)output.append(notice(
          'An omitted label may still have scan work. Differences are shown only for labels present in both lists.','info'));
        if(gap(a)||gap(z))output.append(notice('At least one recording has pairing or event loss warnings.'));
        if(firstGroup.Missing||lastGroup.Missing)output.append(hint('Unlabelled requests are counted under Coverage.'));
        currentGrid=grid('Rank comparison',rows,[
          col('Label','Label'),col('Match','State',v=>tag(v,v==='Seen in both'?'info':'warn')),tcol('Baseline','Before'),tcol('Comparison','After'),
          tcol('Change','Delta'),numCol('Baseline requests','BeforeCount'),numCol('Comparison requests','AfterCount'),
          numCol('Baseline input',()=>left),numCol('Comparison input',()=>right),col('Dimension',()=>dimension)],{
          sub:'Exact labels only. Change is comparison time minus baseline time. Recordings may differ in workload, duration and scan coverage.',
          filters:[['Match state',x=>x.State]],columnsLabel:'Change columns',columnSets:{
            Time:['Label','Match','Baseline','Comparison','Change'],Counts:['Label','Match','Baseline requests','Comparison requests'],'All columns':null}});
        output.append(currentGrid);
      }
      target.replaceChildren(panel(head('Compare retained rankings','Choose two inputs and one grouping.'),body(inputs)),output);
      draw();
    }
    function change(next) {
      currentGrid?.dispose?.();
      nav.replaceChildren(segments('Recording views',sections,next,v=>{fileScope='';change(v);}));
      if(next==='Recordings')recordings();
      else if(next==='Rankings')rankings();
      else if(next==='Compare')compare();
      else if(next==='Volumes')volumes();
      else coverage();
    }
    change('Recordings');
  }
