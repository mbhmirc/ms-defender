  // Match BuildCosts.cs on the original ranking rows, including JSON added
  // after export. Only the local, embedded vocabulary supplies the labels.
  const buildMarkers=/*@@BUILD_RULES@@*/{};
  function buildCosts(report) {
    const Summary=[],Members=[],Omitted=[];
    const fold=s=>s.replace(/[A-Z]/g,c=>c.toLowerCase());
    const units=(value,n)=>{
      if(number(value)==null||value<0) return null;
      const v=n*value,t=Math.round(v);
      return Number.isSafeInteger(t)&&(n===1?v===t:Math.abs(v-t)<=Math.max(.000001,v*2.23e-16))?t:null;
    };
    function address(raw,directory,image) {
      if(typeof raw!=='string'||!raw||raw.length>32767||raw.trim()!==raw||fold(raw)==='unknown'||raw==='-'||/[\0-\x1f\x7f]/.test(raw)) return;
      const drive=/^[a-zA-Z]:[\\/]/.test(raw),share=raw.startsWith('\\\\')||raw.startsWith('//');
      const posix=!share&&raw[0]==='/',bare=!drive&&!share&&!posix;
      if(bare&&(!image||/[\\/]/.test(raw))) return;
      const sep=posix?'/':'\\',start=drive?3:share?2:posix?1:0,root=share?2:0;
      let value=posix?raw:raw.replaceAll('/','\\');
      if(directory&&value.length>start&&value.endsWith(sep)) value=value.slice(0,-1);
      const parts=value.length===start?[]:value.slice(start).split(sep);
      if(parts.length>256||parts.length<root+(directory?0:1)) return;
      if(parts.some(p=>!p||p==='.'||p==='..'||(!posix&&/[:*?"<>|]|[ .]$/.test(p)))) return;
      return {value,root,parts,posix,sep,leaf:parts.at(-1),key:posix?value:fold(value),
        style:posix?'POSIX':bare?'Name':share?'UNC':'Windows'};
    }
    function parent(path,sep) {
      let end=path.lastIndexOf(sep);
      if(end<0||end===path.length-1) return null;
      if(!end||(sep==='\\'&&end===2&&path[1]===':')) end++;
      return path.slice(0,end);
    }
    function vocabulary(path,image) {
      const match=s=>path.posix?s:fold(s);
      const rules=image?buildMarkers.Tools:buildMarkers.Folders;
      if(image) {
        const name=match(path.leaf);
        return Object.hasOwn(rules,name)?name:null;
      }
      const parts=path.parts.slice(path.root).map(match);
      for(let end=parts.length;end;end--) {
        for(let i=Math.max(0,end-3);i<end;i++) {
          const key=parts.slice(i,end).join('/');
          if(Object.hasOwn(rules,key)) return key;
        }
      }
      return null;
    }
    function listing(image,total) {
      const d=report.ExclusionDiscovery,which=image?'Processes':'Paths',list=d?.[which];
      const paths=new Map(),names=new Map(),exactNames=new Map(),literals=new Set();
      const source=exclusionSource(d,which);
      if(source&&Array.isArray(list)&&list.every(v=>typeof v==='string'&&v.trim())) {
        total.ListSource=source;
        for(const entry of list) {
          const a=address(entry,!image,image);
          if(!a||/[*?%$]/.test(entry)) { total.UnresolvedEntries++;continue; }
          if(a.style==='Name') {
            if(!names.has(a.key)) names.set(a.key,entry);
            exactNames.set(entry,entry);
          } else {
            if(!paths.has(a.key)) paths.set(a.key,entry);
            if(!image&&!entry.endsWith('/')&&(a.posix||!entry.endsWith('\\'))) literals.add(a.key);
          }
        }
      }
      function describe(target) {
        if(!total.ListSource) return {Match:'Unavailable',Entry:null};
        let key=target.key;
        if(paths.has(key)) return {Match:'Exact',Entry:paths.get(key)};
        if(image) {
          const name=target.posix?exactNames.get(target.leaf):names.get(fold(target.leaf));
          if(name) return {Match:'Name',Entry:name};
        } else {
          for(let n=target.parts.length;n>target.root;n--) {
            key=parent(key,target.sep);
            if(paths.has(key)) return {Match:'Ancestor',Entry:paths.get(key)};
          }
        }
        return {Match:total.UnresolvedEntries?'Unresolved':'None',Entry:null};
      }
      return {describe,literals};
    }
    function labelReason(name) {
      if(!name) return 'Unresolved target';
      const s=fold(name);
      if(['unknown','n/a','-'].includes(s)||(s.startsWith('<')&&s.endsWith('>'))) return 'Placeholder';
      if(/^pid:[0-9]+$/.test(s)) return 'Process ID label';
      if(/^\\\\\.\\[a-z]+\\process:[0-9]+$/.test(s)) return 'Process reference';
      if(/^powershell_[a-z]:[\\/]/.test(s)) return 'PowerShell label';
      return 'Unresolved target';
    }
    function category(image) {
      const Kind=image?'Process':'Folder',groups=new Map();
      const total={Kind,ListSource:null,InputRows:0,Accepted:0,Omitted:0,UnknownTime:0,Groups:0,
        Labelled:0,LiteralMatches:0,UnresolvedEntries:0,DurationMs:0,UnassignedMs:0,LabelledMs:0};
      const index=listing(image,total);
      let measured=0,assigned=0,labelled=0;
      function add(item,Row) {
        total.InputRows++;
        let ticks=units(item.DurationMs,10000);
        if(ticks!=null&&ticks>Number.MAX_SAFE_INTEGER-measured) ticks=null;
        if(ticks!=null) measured+=ticks; else total.UnknownTime++;
        const path=address(item.Item,false,image);
        const target=image||!path?path:address(parent(path.value,path.sep),true,false);
        const DurationMs=ticks==null?null:ticks/10000;
        if(ticks==null||!target) {
          const Item=typeof item.Item==='string'?item.Item:null;
          Omitted.push({Row,Kind,Item,DurationMs,Scans:units(item.Count,1),Rank:null,SharePct:null,
            Reason:ticks==null?'Invalid duration':labelReason(Item)});
          total.Omitted++;
          return;
        }
        let g=groups.get(target.key);
        if(!g) {
          const Pattern=vocabulary(target,image),evidence=index.describe(target);
          const Label=Pattern?(image?buildMarkers.Tools:buildMarkers.Folders)[Pattern]:null;
          g={Target:target.value,Style:target.style,...evidence,Pattern,Label,FirstRow:Row,Rows:0,MissingCounts:0,
            ExactFiles:0,Scans:0,MeanMs:null,SharePct:null,CumulativePct:null,ticks:0,fileTicks:0};
          if(g.Entry) total.LiteralMatches++;
          groups.set(target.key,g);
        }
        let Scans=units(item.Count,1);
        if(Scans===0&&ticks>0) Scans=null;
        if(Scans!=null&&g.Scans!=null&&Scans>Number.MAX_SAFE_INTEGER-g.Scans) Scans=null;
        if(Scans==null) g.MissingCounts++;
        g.Scans=Scans==null||g.Scans==null?null:g.Scans+Scans;
        const ExactFile=!image&&index.literals.has(path.key);
        if(ExactFile) { g.ExactFiles++;g.fileTicks+=ticks; }
        g.Rows++;g.ticks+=ticks;assigned+=ticks;total.Accepted++;
        Members.push({Kind,Row,FirstRow:g.FirstRow,Item:item.Item,DurationMs,Scans,ExactFile});
      }
      function finish() {
        const rows=[...groups.values()].sort((a,b)=>b.ticks-a.ticks||a.FirstRow-b.FirstRow);
        let sum=0;
        for(let i=0;i<rows.length;) {
          let end=i;
          while(end<rows.length&&rows[end].ticks===rows[i].ticks) sum+=rows[end++].ticks;
          for(let j=i;j<end;j++) {
            const g=rows[j];
            g.Rank=i+1;g.DurationMs=g.ticks/10000;g.ExactFileMs=g.fileTicks/10000;
            if(g.Scans>0) g.MeanMs=g.DurationMs/g.Scans;
            if(g.Label) { total.Labelled++;labelled+=g.ticks; }
            if(assigned) { g.SharePct=100*g.ticks/assigned;g.CumulativePct=100*sum/assigned; }
            delete g.ticks;delete g.fileTicks;
          }
          i=end;
        }
        total.Groups=rows.length;total.DurationMs=assigned/10000;
        total.UnassignedMs=(measured-assigned)/10000;total.LabelledMs=labelled/10000;
        const timed=Omitted.filter(x=>x.Kind===Kind&&x.DurationMs!=null).sort((a,b)=>b.DurationMs-a.DurationMs);
        timed.forEach((v,i)=>{
          v.Rank=i&&v.DurationMs===timed[i-1].DurationMs?timed[i-1].Rank:i+1;
          if(total.UnassignedMs>0) v.SharePct=100*v.DurationMs/total.UnassignedMs;
        });
        if(total.InputRows) Summary.push(total);
        return rows;
      }
      return {add,finish};
    }
    const files=category(false),apps=category(true);
    const rankings=Array.isArray(report.PerformanceImpactTable)?report.PerformanceImpactTable:[];
    if(!report.ReportMetadata?.Redacted) rankings.forEach((row,i)=>{
      if(row?.Category==='File') files.add(row,i+1);
      else if(row?.Category==='Process') apps.add(row,i+1);
    });
    return {Summary,Folders:files.finish(),Processes:apps.finish(),Members,Omitted};
  }

  function showBuildCosts(report) {
    const {Summary,Folders,Processes,Members,Omitted}=buildCosts(report);
    const cards=el('div','metrics');
    for(const s of Summary) {
      cards.append(kpi(s.Kind+' scan time',scanLabel(s.DurationMs),fmt(s.Accepted)+' of '+fmt(s.InputRows)+' rows grouped',s.Kind==='Folder'?'open':'activity'),
        kpi(s.Kind+'s with labels',fmt(s.Labelled)+' of '+fmt(s.Groups),scanLabel(s.LabelledMs)+' of listed work','build','purple'));
    }
    main.append(cards,hint('File and process rankings can describe the same scans. Read their shares separately. Names are clues about a workload. They cannot establish an application’s identity or whether a change is safe.'));
    if(Omitted.length) main.append(notice(fmt(Omitted.length)+' ranking rows could not be grouped. Check the omissions below.'));
    const listNote='A match describes the saved list only. An ancestor ends at a directory boundary. Unresolved means a variable or unsupported entry remains. No match or an unavailable list cannot establish policy enforcement.';
    function costs(kind,rows) {
      if(!rows.length) return;
      const folder=kind==='Folder';
      const totals=Summary.find(s=>s.Kind===kind);
      function inspect(g) {
        const members=Members.filter(m=>m.FirstRow===g.FirstRow);
        const source=grid('Supporting rankings',members,[numCol('Row','Row'),col('Original item','Item',null,false,'path'),
          rankTime('Scan time','DurationMs'),numCol('Scans','Scans'),...(folder?[col('Exact file entry','ExactFile',v=>v?'Yes':'No')]:[])],
          {size:6,sub:'Row numbers refer to the original performance impact table.'});
        detail(g.Target,group('Recorded evidence',descriptions([
          ['Category',kind],['Workload hint',g.Label],['Marker',g.Pattern],['Path style',g.Style],['Listed share',percent(g.SharePct)],
          ['Count gaps',g.MissingCounts],['List source',totals.ListSource],['Match',g.Match],['Saved entry',g.Entry],
          ...(folder?[['Rows with exact file entries',g.ExactFiles],['Their scan time',scanLabel(g.ExactFileMs)]]:[])
        ]),hint(listNote)),source);
        dialog.addEventListener('close',()=>source.dispose?.(),{once:true});
      }
      main.append(grid(kind+' costs',rows,[
        openCol(kind,'Target',inspect,'path'),rankTime('Scan time','DurationMs'),col('Listed share','SharePct',relativeCell,true,'','Listed share (%)'),
        numCol('Rank','Rank'),col('Workload hint','Label'),numCol('Scans','Scans'),rankTime('Mean','MeanMs'),
        col('Match','Match'),col('Saved entry','Entry'),col('Marker','Pattern'),col('Path style','Style'),
        numCol('Source rows','Rows'),numCol('First row','FirstRow'),numCol('Count gaps','MissingCounts'),
        col('Cumulative','CumulativePct',percent,true,'','Cumulative (%)'),
        ...(folder?[numCol('Exact file rows','ExactFiles'),rankTime('Exact file time','ExactFileMs')]:[])
      ],{sort:1,sub:folder?'Each file contributes to its immediate parent. Select a folder to see the files behind the total.':
        'Process paths stay separate from bare names. Select an image to inspect its original rows.',
        filters:[[kind+' labels',g=>g.Label||'No label'],[kind+' list evidence',g=>g.Match]]}));
    }
    costs('Folder',Folders);
    costs('Process',Processes);
    main.append(grid('Cost coverage',Summary,[
      col('Category','Kind'),numCol('Input rows','InputRows'),numCol('Grouped','Accepted'),numCol('Omitted','Omitted'),rankTime('Grouped time','DurationMs'),
      rankTime('Unassigned time','UnassignedMs'),numCol('Missing times','UnknownTime'),numCol('Groups','Groups'),numCol('Labelled','Labelled'),
      rankTime('Labelled time','LabelledMs'),numCol('List matches','LiteralMatches'),col('List source','ListSource'),numCol('Unresolved entries','UnresolvedEntries')
    ],{sub:listNote}));
    if(Omitted.length) main.append(grid('Omitted ranking rows',Omitted,[
      numCol('Row','Row'),col('Category','Kind'),col('Reason','Reason'),rankTime('Scan time','DurationMs'),
      col('Recorded item','Item',null,false,'path'),numCol('Scans','Scans'),numCol('Rank','Rank'),
      col('Unassigned share','SharePct',relativeCell,true,'','Unassigned share (%)')
    ],{sub:'Shares use unassigned time in each category. ID labels may repeat across process lifetimes. Missing durations have no rank.',
      filters:[['Omitted category',r=>r.Kind],['Omission reason',r=>r.Reason]]}));
  }
