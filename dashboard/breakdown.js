  const breakdownKinds=['File','Process','Extension','Folder','Scan'];
  const breakdownFields={
    Scope:'Format FileName Sha256 Sections Bytes TopN Nested ScansPerGroup PathDepth MinDurationMs'.split(' '),
    Queries:'Name DuplicateStartWarnings'.split(' '),
    Overview:'StartFileTime EndFileTime RealTimeScans OnDemandScans FileScans ProcessScans SkipScanCount RealTimeTicks OnDemandTicks FileTicks ProcessTicks MaxScanTicks MedianScanTicks'.split(' '),
    Groups:'Id ParentId Position Dimension Label Sections Count TotalTicks MinTicks MeanTicks MedianTicks MaxTicks'.split(' '),
    Scans:'Id GroupId Position ScanType Reason SkipReason State Path ProcessPath ProcessName Image ProcessId StartFileTime EndFileTime Ticks'.split(' '),
    Notes:'ScanId Position Text'.split(' ')
  };
  function breakdownState(row) {
    if(['SKIPPED','SKIPPEDSCAN','SCANSKIPPED'].includes(row.ScanType?.toUpperCase()))return 'Skipped';
    const reason=row.SkipReason?.toUpperCase();
    if(['OPTIMIZATION','EXCLUDED','EXCLUSION','SKIPPED'].includes(reason))return 'Skipped';
    if(['0','NONE','NOT SKIPPED','NOTSKIPPED'].includes(reason))return 'Measured';
    return reason?.trim()?'Unknown':'Unspecified';
  }
  // Descending top examples may be incomplete. Test whether any suffix
  // can give the group's exact extrema, median (rounded down) and total.
  function possibleBreakdown(row,prefix){
    const n=row.Count,low=BigInt(row.MinTicks),high=BigInt(row.MaxTicks);
    const median=BigInt(row.MedianTicks),total=BigInt(row.TotalTicks);
    if(!prefix?.length)prefix=[high];
    const k=prefix.length,edge=prefix[k-1];
    if(prefix[0]!==high||k>n||(k===n&&edge!==low))return false;
    if(n===1)return low===median&&median===high&&high===total;
    if(n===2)return low+high===total&&median===total/2n;
    const known=prefix.reduce((a,b)=>a+b,0n);
    const left=Math.floor((n-1)/2),right=Math.floor(n/2);
    for(let extra=0n;extra<=(left===right?0n:1n);extra++){
      const a=k>left?prefix[left]:median+extra,z=2n*median+extra-a;
      if(a<z||a>high||z<low||(left===right&&a!==z))continue;
      if(k>right&&z!==prefix[right]||k<=left&&a>edge)continue;
      const upper=BigInt(Math.max(0,left-k)),lower=BigInt(Math.max(0,n-1-Math.max(k,right+1)));
      const fixed=known+(k<=left?a:0n)+(left!==right&&k<=right?z:0n)+(k<n?low:0n);
      if(fixed+upper*a+lower*low<=total&&fixed+upper*edge+lower*(z<edge?z:edge)>=total)return true;
    }
    return false;
  }
  function validBreakdown(report) {
    try {
      const check=pass=>{if(!pass)throw Error('Scan breakdown');};
      const schema=(row,names)=>check(row&&typeof row==='object'&&!Array.isArray(row)&&Object.keys(row).length===names.length&&names.every(k=>Object.hasOwn(row,k)));
      const uint=(n,max=4294967295)=>Number.isInteger(n)&&n>=0&&n<=max;
      const clean=v=>typeof v==='string'&&v.length<=32767&&!/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\uD800-\uDFFF]/u.test(v);
      const full=9223372036854775807n,latest=2650467743999999999n;
      function ticks(value,maximum=full){
        check(typeof value==='string'&&/^(0|[1-9]\d{0,18})$/.test(value)&&BigInt(value)<=maximum);
        return BigInt(value);
      }
      function provided(name) {
        if(name==='None')return [];
        check(typeof name==='string'&&name.length<64);
        const keys=name.split('|');
        let last=-1;
        for(const k of keys) {
          const index=breakdownKinds.indexOf(k);
          check(index>last);last=index;
        }
        return keys;
      }
      const b=report.ScanBreakdown,m=report.ReportMetadata;
      check(m.Kind==='ScanBreakdown'&&m.SchemaVersion===3&&!m.Redacted);
      schema(b,[...Object.keys(breakdownFields),...(Object.hasOwn(b,'Provider')?['Provider']:[]),...(Object.hasOwn(b,'TrialLink')?['TrialLink']:[])]);
      const s=b.Scope,o=b.Overview;
      schema(s,breakdownFields.Scope);
      const native=s.Format==='ETL'||s.Format==='Platform',types=provided(s.Sections);
      const timed=s.Format==='TrialETL',file=native||timed;
      check((file||s.Format==='Raw'||s.Format==='TrialRaw')&&clean(s.FileName)&&s.FileName.length<=512&&!/[\/\\:\r\t\n]/.test(s.FileName)&&
        s.FileName.toLowerCase().endsWith(file?'.etl':'.json')&&uint(s.Bytes,file?2147483648:33554432)&&s.Bytes>0&&
        typeof s.Sha256==='string'&&/^[0-9A-F]{64}$/.test(s.Sha256));
      for(const [key,cap] of Object.entries({TopN:100,Nested:25,ScansPerGroup:25,PathDepth:8,MinDurationMs:900000})){
        if(timed)check(key==='TopN'?uint(s[key],50000)&&s[key]>0:key==='MinDurationMs'?s[key]===0:s[key]===null);
        else check(native?uint(s[key],cap)&&(key==='MinDurationMs'||s[key]>0):s[key]===null);
      }
      for(const [key,cap] of Object.entries({Queries:4,Groups:50000,Scans:75000,Notes:50000})){
        check(Array.isArray(b[key])&&b[key].length<=cap);
      }
      check(b.Queries.length===(native?4:1)&&(native?types.length===5&&o:types.length||o));
      b.Queries.forEach((q,i)=>{
        schema(q,breakdownFields.Queries);
        check(q.Name===(native?breakdownKinds[i]:'Raw')&&(uint(q.DuplicateStartWarnings)||(!file&&q.DuplicateStartWarnings===null)));
      });
      let start=0n,end=latest,maximum=full;
      if(o!==null){
        schema(o,breakdownFields.Overview);
        check((o.StartFileTime===null)===(o.EndFileTime===null));
        if(o.StartFileTime!==null){
          start=ticks(o.StartFileTime,latest);end=ticks(o.EndFileTime,latest);check(end>=start);
        }
        check(Object.values(o).some(v=>v!==null)||b.Notes[0]?.ScanId===0);
        for(const [k,v] of Object.entries(o)){
          if(v===null)continue;
          if(k.endsWith('Ticks'))ticks(v);
          else if(!k.endsWith('FileTime'))check(uint(v));
        }
        maximum=o.MaxScanTicks===null?end-start:ticks(o.MaxScanTicks,end-start);
        for(const family of ['RealTime','OnDemand','File','Process']){
          const n=o[family+'Scans'],duration=o[family+'Ticks'];
          if(n!==null&&duration!==null)check(ticks(duration)<=BigInt(n)*maximum);
        }
        if(o.MedianScanTicks!==null)check(ticks(o.MedianScanTicks)<=maximum);
      }
      const pathText=v=>{
        const path=v.replaceAll('/','\\');
        let start=0,end=path.length;
        while(start<end&&path[start]==='\\')start++;
        while(end>start&&path[end-1]==='\\')end--;
        return path.slice(start,end);
      };
      const within=(path,folder)=>path.length>=folder.length&&path.slice(0,folder.length).toUpperCase()===folder.toUpperCase()&&
        (path.length===folder.length||path[folder.length]==='\\');
      let expanded=0;
      function extend(previous,raw){
        const segment=pathText(raw);
        if(!segment)return previous;
        if(!previous||segment.includes('\\')&&within(segment,previous))return segment;
        check(!/^[\\/]$/.test(raw[0])&&segment[1]!==':'&&previous.length+segment.length+1<=32767);
        expanded+=previous.length+segment.length+1;
        check(expanded<=16777216);
        return previous+'\\'+segment;
      }
      function checkFile(p,path){
        if(!path)return;
        if(p.folder)check(within(pathText(path),p.folder));
        if(p.extension==null)return;
        const first=Math.max(path.lastIndexOf('/'),path.lastIndexOf('\\'))+1;
        if(path.indexOf(':',first)>=0)return;
        const at=path.lastIndexOf('.');
        const suffix=at>=first&&at+1<path.length?path.slice(at):'';
        check(suffix.toUpperCase()===p.extension.toUpperCase()||at===first&&!p.extension);
      }
      const minimum=BigInt(s.MinDurationMs??0)*10000n;
      const parents=[{row:null,allowed:types,depth:0,levels:0}];
      function include(p,kind,position,limit,count,total,low,high,label) {
        const k=breakdownKinds.indexOf(kind);
        check(k>=0&&k>=(p.last??0)&&p.allowed.includes(kind));
        if(p.last!==k) {
          p.last=k;
          p.ledger={rank:0,total:0n,count:0,previous:full,seen:new Set()};
        }
        const u=p.ledger;
        check(++u.rank===position&&(limit===null||position<=limit)&&total<=u.previous);
        u.previous=total;
        if(kind!=='Scan'){check(!u.seen.has(label));u.seen.add(label);}
        if(!p.row)return;
        const lo=BigInt(p.row.MinTicks),hi=BigInt(p.row.MaxTicks);
        u.count+=count;u.total+=total;
        u.sawLow||=low===lo;u.sawHigh||=high===hi;
        if(u.count===p.row.Count)check(u.sawLow&&u.sawHigh);
        const left=BigInt(p.row.Count-u.count),other=BigInt(p.row.TotalTicks)-u.total;
        check(low>=lo&&high<=hi&&left>=0n&&other>=left*lo&&other<=left*hi);
      }
      let prior=0;
      for(const row of b.Groups){
        schema(row,breakdownFields.Groups);
        const {Id,ParentId,Count,Label,Dimension:kind}=row;
        check(Id===parents.length&&uint(ParentId,Id-1)&&uint(Count)&&Count>0&&clean(Label)&&kind!=='Scan');
        while(prior>ParentId)prior=parents[prior].row.ParentId;
        check(prior===ParentId);prior=Id;
        const p=parents[ParentId],allowed=provided(row.Sections),depth=p.depth+1;
        const folder=kind==='Folder',pathRoot=folder&&(!ParentId||p.pathRoot),levels=folder?p.levels+1:0;
        check(depth<=16&&(!native||levels<=s.PathDepth));
        const possible=pathRoot?breakdownKinds:folder?['Folder','Scan']:ParentId?['Scan']:
          kind==='File'?['Process','Scan']:breakdownKinds.filter(k=>k!==kind);
        check(allowed.every(k=>possible.includes(k)));
        const total=ticks(row.TotalTicks),low=ticks(row.MinTicks),high=ticks(row.MaxTicks);
        const mean=ticks(row.MeanTicks),median=ticks(row.MedianTicks),n=BigInt(Count);
        check(total>=minimum&&mean===total/n&&low<=mean&&mean<=high&&low<=median&&median<=high&&
          high<=maximum&&high<=end-start&&high+(n-1n)*low<=total&&total<=low+(n-1n)*high);
        include(p,kind,row.Position,!ParentId||pathRoot?s.TopN:s.Nested,Count,total,low,high,Label);
        if(p.row&&p.row.Count===Count)check(p.row.MedianTicks===row.MedianTicks);
        if(kind==='File')checkFile(p,Label);
        parents.push({row,allowed,depth,pathRoot,levels,folder:folder?extend(p.folder,Label):p.folder,
          extension:kind==='Extension'?Label:p.extension});
      }
      prior=0;
      let families=new Map(),skipped=0;
      b.Scans.forEach((v,i)=>{
        schema(v,breakdownFields.Scans);
        check(v.Id===i+1&&uint(v.GroupId,b.Groups.length)&&v.GroupId>=prior&&(v.ProcessId===null||uint(v.ProcessId)));
        if(prior!==v.GroupId){families=new Map();skipped=0;}
        prior=v.GroupId;
        for(const text of [v.ScanType,v.Reason,v.SkipReason,v.Path,v.ProcessPath,v.ProcessName,v.Image])check(text===null||clean(text));
        check(v.State===breakdownState(v));
        const duration=ticks(v.Ticks),first=ticks(v.StartFileTime,latest),final=ticks(v.EndFileTime,latest);
        check(first>=start&&final<=end&&duration===final-first&&duration>=minimum&&duration<=maximum);
        include(parents[prior],'Scan',v.Position,prior?s.ScansPerGroup:s.TopN,1,duration,duration,duration);
        if(o){
          if(v.State==='Skipped'&&o.SkipScanCount!==null)check(++skipped<=o.SkipScanCount);
          if(['FileScan','ProcessScan','RealTimeScan','OnDemandScan'].includes(v.ScanType)){
            const key=v.ScanType.slice(0,-4),count=o[key+'Scans'],total=o[key+'Ticks'];
            const entry=families.get(key)||{count:0,sum:0n};
            entry.count++;entry.sum+=duration;families.set(key,entry);
            if(count!==null)check(entry.count<=count);
            if(total!==null){
              const remaining=BigInt(total)-entry.sum;
              check(remaining>=0n&&(count===null||remaining<=BigInt(count-entry.count)*maximum));
            }
          }
        }
        if(prior){
          const owner=parents[prior];
          checkFile(owner,v.Path);
          (owner.examples??=[]).push(duration);
        }
        for(let g=parents[prior].row;g;g=parents[g.ParentId].row){
          const value=g.Dimension==='File'?v.Path:g.Dimension==='Process'?v.ProcessPath:null;
          if(value&&g.Label)check(value===g.Label);
        }
      });
      prior=0;
      for(const p of parents)if(p.row)check(possibleBreakdown(p.row,p.examples));
      let position=0;
      for(const r of b.Notes){
        schema(r,breakdownFields.Notes);
        check(uint(r.ScanId,b.Scans.length)&&r.ScanId>=prior&&(r.ScanId||o));
        if(r.ScanId!==prior)position=0;
        check(r.Position===++position&&position<=1024&&clean(r.Text));
        prior=r.ScanId;
      }
      const provider=b.Provider;
      if(s.Format==='Platform'){
        schema(provider,['ReaderVersion','ReaderSha256','Rows','Activities','Messages']);
        const version=provider.ReaderVersion;
        check(typeof version==='string'&&version.length<=43&&version.split('.').length===4&&
          version.split('.').every(n=>/^(?:0|[1-9]\d*)$/.test(n)&&Number(n)<=2147483647));
        check(typeof provider.ReaderSha256==='string'&&/^[0-9A-F]{64}$/.test(provider.ReaderSha256));
        check(Array.isArray(provider.Rows)&&provider.Rows.length===b.Scans.length&&
          Array.isArray(provider.Activities)&&provider.Activities.length<=100000&&
          Array.isArray(provider.Messages)&&provider.Messages.length<=100000&&b.Notes.every(x=>x.ScanId===0));
        const optional=v=>v===null||clean(v);
        const rowKeys='ScanId ThreadId CallerIdToken ScannedProcessId ScannedProcessIdPath Type Flags ResourceType'.split(' ');
        const activityKeys='Id ScanId Position Kind ScanType Path ProcessPath Name Message StartFileTime EndFileTime Ticks'.split(' ');
        provider.Rows.forEach((v,i)=>{
          const scan=b.Scans[i],id=scan.ProcessId;
          schema(v,rowKeys);
          check(v.ScanId===i+1&&scan.ProcessName===null&&uint(v.ThreadId)&&(v.ScannedProcessId===null||uint(v.ScannedProcessId)));
          check(id===null?[null,'-1','0'].includes(v.CallerIdToken):id>0&&String(id)===v.CallerIdToken);
          check([v.ScannedProcessIdPath,v.Type,v.Flags,v.ResourceType].every(optional));
        });
        prior=position=0;
        provider.Activities.forEach((a,i)=>{
          schema(a,activityKeys);
          check(a.Id===i+1&&uint(a.ScanId,b.Scans.length)&&a.ScanId>0&&a.ScanId>=prior);
          if(a.ScanId!==prior)position=0;
          check(a.Position===++position&&position<=4096);
          prior=a.ScanId;
          const scan=b.Scans[prior-1];
          const first=ticks(a.StartFileTime,latest),final=ticks(a.EndFileTime,latest);
          check(final-first===ticks(a.Ticks)&&first>=BigInt(scan.StartFileTime)&&final<=BigInt(scan.EndFileTime));
          if(a.Kind==='Scan')check(a.Name===null&&a.Message===null&&clean(a.ScanType)&&a.ScanType.length&&optional(a.Path)&&optional(a.ProcessPath));
          else check(a.Kind==='Operation'&&a.ScanType===null&&a.Path===null&&a.ProcessPath===null&&optional(a.Name)&&clean(a.Message));
        });
        prior=position=0;
        for(const m of provider.Messages){
          schema(m,['ActivityId','Position','Text']);
          check(uint(m.ActivityId,provider.Activities.length)&&m.ActivityId>0&&m.ActivityId>=prior&&provider.Activities[m.ActivityId-1].Kind==='Operation');
          if(prior!==m.ActivityId)position=0;
          check(m.Position===++position&&position<=1024&&clean(m.Text));
          prior=m.ActivityId;
        }
      } else check(provider==null);
      checkTrialLink(b,check,schema,ticks,start,end);
      return true;
    } catch {return false;}
  }
  function showBreakdown(report) {
    if(!validBreakdown(report)){
      main.append(notice('Invalid scan breakdown. Check grouping, duration totals and source coverage.'));
      return;
    }
    const b=report.ScanBreakdown,s=b.Scope,summary=b.Overview;
    const g=id=>b.Groups[id-1],kindNames=['Files','Processes','Extensions','Folders','Scans'];
    const provider=b.Provider;
    const titles=[...(b.TrialLink?['Trial timings','Matched scans','Explore']:['Explore','All groups']),'Scan appearances',...(provider?['Provider details']:[]),'Source'];
    const inner=new Map(),operationText=new Map();
    const tab=el('div','review-nav'),target=el('div','review-target batch-panels breakdown-panels');
    const tables=[],tree=new Map(),sampleMap=new Map(),comments=new Map();
    function index(map,key,row) {
      if(!map.has(key))map.set(key,[]);
      map.get(key).push(row);
    }
    for(const row of b.Groups)index(tree,row.ParentId+'-'+row.Dimension,row);
    for(const row of b.Scans)index(sampleMap,row.GroupId,row);
    for(const note of b.Notes)index(comments,note.ScanId,note);
    for(const a of provider?.Activities||[])index(inner,a.ScanId,a);
    for(const m of provider?.Messages||[])index(operationText,m.ActivityId,m);
    const top=sampleMap.get(0)||[],examples=id=>sampleMap.get(id)||[];
    const list=(id,k)=>k==='Scan'?examples(id):tree.get(id+'-'+k)||[];
    const supplied=value=>value==='None'?[]:value.split('|');
    const label=row=>row.Label.trim()?row.Label:row.Dimension==='Extension'?'Empty extension':'No label supplied';
    const sections=row=>supplied(row.Sections).map(k=>kindNames[breakdownKinds.indexOf(k)]).join(', ')||'No detail';
    const state=v=>tag(v,v==='Measured'?'info':'warn');
    const idName=id=>id?'#'+id+' · '+g(id).Dimension:'Top list';
    const trail=id=>{
      const from=[];
      for(let node=g(id);node;node=g(node.ParentId))from.unshift(node);
      return from;
    };
    const seconds=v=>{
      if(v==null)return null;
      const t=BigInt(v);
      return (t/10000000n).toString()+'.'+(t%10000000n).toString().padStart(7,'0');
    };
    const human=v=>v==null?'—':Number(v)>=10000000?fmt(Number(v)/10000000,4)+' s':fmt(Number(v)/10000,4)+' ms';
    const clock=v=>{
      if(v==null)return null;
      const t=BigInt(v);
      return new Date(Number(t/10000n)-11644473600000).toISOString().slice(0,19)+'.'+(t%10000000n).toString().padStart(7,'0')+'Z';
    };
    const time=(title,key,render)=>({seconds:true,...col(title,r=>seconds(r[key]),(v,r)=>render?render(r):human(r[key]),true,'',title+' (s)')});
    function table(title,rows,cols,options){
      const widget=grid(title,rows,cols,{printLimit:500,...options});
      tables.push(widget);
      return widget;
    }
    function clear(){
      for(const widget of tables)widget.dispose?.();
      tables.length=0;
      target.replaceChildren();
    }
    function focus(){
      target.tabIndex=-1;
      target.focus({preventScroll:true});
      if(tab.getBoundingClientRect().top<80)tab.scrollIntoView({block:'start'});
    }
    const captured=s.Sections.includes('Scan');
    const trial=b.TrialLink?trialViews(b,target,table,scanDetail,(tab,id)=>{renderTab(tab,id);focus();}):null;
    if(trial)trial.header();
    else main.append(el('div','metrics breakdown-metrics',
      kpi('Ranked groups',fmt(b.Groups.length),fmt(b.Groups.filter(x=>!x.ParentId).length)+' at the top level','breakdown'),
      kpi('Top scans',captured?fmt(top.length):'—',captured?(s.Format==='Raw'?'Saved top list':'Shared across rankings'):'List unavailable','activity'),
      kpi('Longest scan',human(summary?.MaxScanTicks),'Provider overview','clock','purple'),
      kpi('Skipped scans',fmt(summary?.SkipScanCount),'Provider overview','timing')));
    if(b.Queries.some(q=>q.DuplicateStartWarnings>0))
      main.append(notice('Duplicate start warnings may affect coverage. See Source for each query’s count. The same warning can recur.'));
    main.append(tab,target);

    function scanDetail(row){
      const notes=comments.get(row.Id)||[],chain=trail(row.GroupId);
      const thread=provider?.Rows[row.Id-1],items=inner.get(row.Id)||[];
      detail('Scan '+row.Id,el('div','actions',state(row.State),tag(idName(row.GroupId)),tag('Rank '+row.Position)),
        group('Recorded duration',descriptions([['Seconds',seconds(row.Ticks)],['Start UTC',clock(row.StartFileTime)],['End UTC',clock(row.EndFileTime)],
          ['Start FILETIME',row.StartFileTime],['End FILETIME',row.EndFileTime]])),
        group('Scan context',descriptions([['File',row.Path],['Process',row.ProcessPath],['PID',row.ProcessId],['Name',row.ProcessName],['Image',row.Image],
          ['Scan type',row.ScanType],['Reason',row.Reason],['Skip reason',row.SkipReason]])),
        thread?group('Provider details',descriptions([['Thread ID',thread.ThreadId],['Caller ID token',thread.CallerIdToken],
          ['Scanned PID',thread.ScannedProcessId],['Scanned process',thread.ScannedProcessIdPath],['Resource',thread.ResourceType],
          ['Type',thread.Type],['Flags',thread.Flags]]),items.length?button('View '+items.length+(items.length===1?' activity':' activities'),()=>{
            dialog.close();renderTab('Provider details',row.Id);focus();
          },'link'):null):null,
        chain.length?group('Ranking trail',descriptions(chain.map(x=>[idName(x.Id),label(x)]))):null,
        notes.length?group('Provider comments',el('ol','breakdown-list',...notes.map(n=>el('li','',n.Text)))):null,
        button('Open scan list',()=>{dialog.close();navigate(row.GroupId,'Scan');},'link'));
    }
    function stats(row){
      detail(label(row),el('div','actions',tag(idName(row.Id)),tag('Rank '+row.Position)),
        group('Recorded statistics',descriptions([['Scans',row.Count],['Total (s)',seconds(row.TotalTicks)],['Minimum (s)',seconds(row.MinTicks)],
          ['Mean (s)',seconds(row.MeanTicks)],['Median (s)',seconds(row.MedianTicks)],['Maximum (s)',seconds(row.MaxTicks)],['Provided lists',sections(row)]])),
        group('Ranking trail',descriptions(trail(row.Id).map(x=>[idName(x.Id),label(x)]))));
    }
    function openContext(id){
      return button(idName(id),()=>navigate(id),'link');
    }
    function groups(rows,all=false,sub=''){
      const max=rows[0]?.TotalTicks;
      const total=row=>all?human(row.TotalTicks):el('div','breakdown-total',human(row.TotalTicks),track(max==='0'?0:Number(row.TotalTicks)/Number(max)));
      const cols=[numCol('Rank','Position'),col('Label','Label',(v,r)=>button(label(r),()=>navigate(r.Id),'link'),false,'path'),
        ...(all?[col('Dimension','Dimension'),col('Context','ParentId',v=>openContext(v))]:[]),
        numCol('Scans','Count'),time('Total','TotalTicks',total),time('Mean','MeanTicks'),time('Median','MedianTicks'),time('Max','MaxTicks'),
        time('Min','MinTicks'),col('Lists','Sections',(v,r)=>sections(r)),numCol('Group ID','Id'),...(all?[]:[numCol('Parent ID','ParentId')])];
      return table(all?'All ranked groups':'Ranked groups',rows,cols,{
        sub:all?'Rank is local to each parent and dimension. Select a label to explore its child lists.':sub,
        filters:all?[['Group dimension',r=>r.Dimension],['Group level',r=>r.ParentId?'Nested':'Top level']]:[],
        blank:'No groups in this list.',columnsLabel:'Group columns',
        columnSets:{Summary:['Rank','Label','Dimension','Context','Scans','Total','Median','Max'],Statistics:['Label','Scans','Mean','Min','Median','Max'],
          Structure:['Group ID','Label','Parent ID','Dimension','Context','Lists'],'All columns':null}});
    }
    function scans(rows,all=false,sub=''){
      const filters=[['Scan state',r=>r.State]];
      if(all)filters.unshift(['Scan list',r=>r.GroupId?'Nested':'Top level']);
      return table(all?'Scan appearances':'Ranked scans',rows,[
        numCol('Rank','Position'),col('Context','GroupId',v=>openContext(v)),
        time('Duration','Ticks',r=>button(human(r.Ticks),()=>scanDetail(r),'link')),col('State','State',state),
        col('File','Path',null,false,'path'),col('Process','ProcessPath',null,false,'path'),numCol('PID','ProcessId'),
        col('Type','ScanType'),col('Reason','Reason'),col('Skip reason','SkipReason'),col('Name','ProcessName'),col('Image','Image'),
        col('Start FILETIME','StartFileTime'),col('End FILETIME','EndFileTime'),numCol('Scan ID','Id'),numCol('Notes',r=>comments.get(r.Id)?.length??0)
      ],{sub:all?'One row per appearance. The same operation may appear in several lists. Select a duration to see its comments and exact times.':sub,
        filters,blank:'No scans in this list.',columnsLabel:'Scan columns',
        columnSets:{Summary:['Rank',...(all?['Context']:[]),'Duration','State','File','Process'],
          Details:['Duration','Name','PID','Type','Reason','Skip reason','Notes'],Timing:['Scan ID','Duration','Start FILETIME','End FILETIME'],'All columns':null}});
    }
    function providerDetail(row){
      const messages=operationText.get(row.Id)||[];
      detail(row.Kind==='Scan'?row.ScanType:row.Message,
        el('div','actions',tag('Activity '+row.Id),tag('Scan '+row.ScanId),tag(row.Kind)),
        group('Within this scan',descriptions([['Duration (s)',seconds(row.Ticks)],['Start UTC',clock(row.StartFileTime)],['End UTC',clock(row.EndFileTime)],
          ['Start FILETIME',row.StartFileTime],['End FILETIME',row.EndFileTime]])),
        row.Kind==='Scan'?group('Scan context',descriptions([['File',row.Path],['Process',row.ProcessPath]])):
          group('Operation',descriptions([['Name',row.Name],['Message',row.Message]])),
        messages.length?group('Operation messages',el('ol','breakdown-list',...messages.map(m=>el('li','',m.Text)))):null,
        button('View scan '+row.ScanId,()=>scanDetail(b.Scans[row.ScanId-1]),'link'));
    }
    function providerTables(id){
      const link=v=>button('#'+v,()=>scanDetail(b.Scans[v-1]),'link');
      const input=id?[provider.Rows[id-1]]:provider.Rows;
      const events=id?inner.get(id)||[]:provider.Activities;
      const lines=id?provider.Messages.filter(m=>provider.Activities[m.ActivityId-1].ScanId===id):provider.Messages;
      const caller=v=>b.Scans[v.ScanId-1];
      if(id)target.append(panel(head('Scan '+id,'Showing only this list entry and its related records.',
        button('All appearances',()=>{renderTab('Provider details');focus();}))));
      target.append(table('Scan threads',input,[
        col('Scan ID','ScanId',link),numCol('Thread ID','ThreadId'),numCol('Caller PID',r=>caller(r).ProcessId),numCol('Scanned PID','ScannedProcessId'),
        col('Resource','ResourceType'),numCol('Activities',r=>inner.get(r.ScanId)?.length??0),col('Type','Type'),col('Flags','Flags'),
        col('Caller ID token',r=>r.CallerIdToken===null?null:Number(r.CallerIdToken),v=>v===null?'—':String(v),true),
        col('Caller path',r=>caller(r).ProcessPath,null,false,'path'),col('Scanned process','ScannedProcessIdPath',null,false,'path')
      ],{sub:'The scanned process can differ from its caller. An unavailable caller ID stays blank.',
        columnsLabel:'Thread columns',columnSets:{Summary:['Scan ID','Thread ID','Caller PID','Scanned PID','Resource','Activities'],
          Processes:['Scan ID','Caller PID','Caller path','Scanned PID','Scanned process'],Flags:['Scan ID','Thread ID','Caller ID token','Resource','Type','Flags'],'All columns':null}}));
      target.append(table('Secondary activities',events,[
        numCol('ID','Id'),col('Scan ID','ScanId',link),col('Kind','Kind'),
        time('Duration','Ticks',r=>button(human(r.Ticks),()=>providerDetail(r),'link')),
        col('Scan type','ScanType'),col('Message','Message'),numCol('Position','Position'),col('File','Path',null,false,'path'),
        col('Process','ProcessPath',null,false,'path'),col('Name','Name',null,false,'path'),
        col('Start FILETIME','StartFileTime'),col('End FILETIME','EndFileTime')
      ],{sub:'These activities can overlap. Their durations fall inside the parent scan. Select a duration to inspect it.',
        filters:[['Activity kind',r=>r.Kind]],blank:'No secondary activities were reported.',
        columnsLabel:'Activity columns',columnSets:{Summary:['ID','Scan ID','Kind','Duration','Scan type','Message'],
          Context:['ID','Duration','File','Process','Name'],Timing:['ID','Scan ID','Duration','Start FILETIME','End FILETIME'],'All columns':null}}));
      target.append(table('Operation messages',lines,[
        col('Activity ID','ActivityId',v=>button('#'+v,()=>providerDetail(provider.Activities[v-1]),'link')),
        numCol('Position','Position'),col('Text','Text',null,false,'path')
      ],{sub:'Messages belong to a secondary operation. Repeated entries are preserved.',blank:'No operation messages supplied.'}));
    }
    function source(){
      const native=s.Format==='ETL'||s.Format==='Platform',hints=comments.get(0)||[];
      if(trial)trial.source();
      const message=s.Format==='TrialETL'?'One native scan ranking. Limit '+fmt(s.TopN)+' requests.':
        native?'Four queries from one local ETL. Top scans and overview were checked for agreement.':
        'Limits unavailable for saved raw JSON. A missing section means the source did not supply it.';
      const attributes=[['Input',s.FileName],['Bytes',fmt(s.Bytes)],['SHA-256',s.Sha256],['Provided lists',sections(s)]];
      if(provider)attributes.push(['Reader','Windows platform'],['Reader version',provider.ReaderVersion],['Reader SHA-256',provider.ReaderSha256]);
      if(native)attributes.push(['Top groups and scans',s.TopN],['Nested groups',s.Nested],['Scans per group',s.ScansPerGroup],
        ['Folder depth',s.PathDepth],['Minimum duration',fmt(s.MinDurationMs)+' ms']);
      target.append(panel(head('Source and limits',message),body(descriptions(attributes))),
        table('Query coverage',b.Queries,[col('Query','Name'),numCol('Duplicate start warnings','DuplicateStartWarnings')],
          {sub:'Warning counts are separate for each query. A dash means unavailable.'}));
      if(summary){
        const families=['RealTime','OnDemand','File','Process'].map((k,i)=>({
          Name:['Real time','On demand','File','Process'][i],Count:summary[k+'Scans'],Ticks:summary[k+'Ticks']}));
        target.append(panel(head('Recording overview','Defender reports the overview separately from filtered rankings.'),
          body(descriptions([['First UTC',clock(summary.StartFileTime)],['Last UTC',clock(summary.EndFileTime)],
            ['Start FILETIME',summary.StartFileTime],['End FILETIME',summary.EndFileTime],['Skipped scans',summary.SkipScanCount],
            ['Longest (s)',seconds(summary.MaxScanTicks)],['Median (s)',seconds(summary.MedianScanTicks)]]),
            hints.length?el('ol','breakdown-list',...hints.map(n=>el('li','',n.Text))):null)),
          table('Scan families',families,[col('Family','Name'),numCol('Scans','Count'),time('Duration','Ticks')],{sub:'Unavailable fields stay blank in CSV.'}));
      } else target.append(notice('This report has no overview.','info'));
      target.append(table('Provider notes',b.Notes,[col('Scan ID','ScanId',(v,r)=>v?button('#'+v,()=>scanDetail(b.Scans[v-1]),'link'):'Overview'),
        numCol('Position','Position'),col('Text','Text',null,false,'path')],{
        sub:'Provider hints and scan comments are preserved in order. Review them as source text.',
        filters:[['Note source',r=>r.ScanId?'Scan':'Overview']],blank:'No hints or comments supplied.'}));
    }
    function explore(id,requested){
      clear();
      const node=g(id),kinds=supplied((node||s).Sections);
      const kind=kinds.includes(requested)?requested:kinds.find(k=>list(id,k).length)||kinds[0];
      const crumb=el('div','breakdown-trail',button('Rankings',()=>navigate(0,trail(id)[0]?.Dimension),'link'));
      crumb.setAttribute('role','group');crumb.setAttribute('aria-label','Ranking trail');
      for(const row of trail(id)){
        const part=row.Id===id?el('strong','',label(row)):button(label(row),()=>navigate(row.Id),'link');
        part.title=row.Dimension+' · '+label(row);
        crumb.append(el('span','sep','/'),part);
      }
      const context=node?node.Dimension+' · '+fmt(node.Count)+' scans · '+human(node.TotalTicks)+' total · '+human(node.MedianTicks)+' median':
        'Each list ranks a different view of the same recording. Scan times can overlap.';
      const controls=el('div','breakdown-choices',crumb,hint(context));
      if(kinds.length){
        const names=kinds.map(k=>kindNames[breakdownKinds.indexOf(k)]);
        controls.append(segments('Breakdown rankings',names,kindNames[breakdownKinds.indexOf(kind)],v=>navigate(id,breakdownKinds[kindNames.indexOf(v)])));
      }
      if(node)controls.append(button('Group statistics',()=>stats(node),'link'));
      target.append(panel(controls));
      if(!kind){
        target.append(empty(id?'No child lists supplied for this group.':'This report contains only an overview. See Source for details.'));
        return;
      }
      const rows=list(id,kind);
      if(kind==='Scan'){
        const sub=node?fmt(rows.length)+' of '+fmt(node.Count)+' scans shown. Select a duration to inspect it.':
          'Scan IDs identify list entries. Select a duration for details.';
        target.append(scans(rows,false,sub));
      }else{
        const shown=rows.reduce((n,r)=>n+r.Count,0);
        const info=node?fmt(shown)+' of '+fmt(node.Count)+' scans represented. ':'Select a label to explore its lists. ';
        target.append(groups(rows,false,info+'Bars compare each total to the largest in this list.'));
      }
    }
    function navigate(id,kind){
      renderTab('Explore',id,kind);
      focus();
    }
    function renderTab(view,id=0,kind){
      clear();
      tab.replaceChildren(segments('Breakdown views',titles,view,v=>{renderTab(v);focus();}));
      if(view==='Trial timings')trial.timings();
      else if(view==='Matched scans')trial.matches(id);
      else if(view==='Explore')explore(id,kind);
      else if(view==='All groups')target.append(groups(b.Groups,true));
      else if(view==='Scan appearances')target.append(scans(b.Scans,true));
      else if(view==='Provider details')providerTables(id);
      else source();
    }
    renderTab(trial?'Trial timings':s.Sections==='None'?'Source':'Explore');
  }
