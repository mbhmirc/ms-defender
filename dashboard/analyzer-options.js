  // Evaluate the known collector spellings and member names from this
  // dashboard's rules. No pattern comes from the report being opened.
  const optionRules=/*@@OPTION_RULES@@*/{};
  function validAnalyzerOptions(report) {
    const b=report.SupportBundle;
    if(!b)return true;
    const has=(x,key)=>Object.hasOwn(x,key);
    const alias=(x,k)=>Object.keys(x).some(name=>lower(name)===k);
    if(!has(b,'OptionSchema')){
      return !arr(b.Files).some(x=>alias(x,'optioncount')||alias(x,'optionlinecount'))&&
        !arr(b.Options).some(x=>alias(x,'sourcehash')||alias(x,'headerline'));
    }
    const model=analyzerInventory(report);
    if(b.OptionSchema!=='AnalyzerOptions/1'||!model||!Array.isArray(b.Options)||!b.Options.length||b.Options.length>100)return false;
    const {members,verify}=model,connections=new Set();
    function collect(rows,parser,max){
      if(!Array.isArray(rows)||rows.length>max)return false;
      for(const row of rows){
        if(!row)return false;
        if(parser==='Client Analyzer'&&(!/^(?:Network )?Connectivity$/i.test(row.category)||(!row.check&&!row.checkresult)))continue;
        const m=members.get(row.SourceFile);
        if(!m||m.Parser!==parser||!row.SourceHash||m.Sha256!==row.SourceHash||!['Analysed','Truncated'].includes(m.Status))return false;
        connections.add(m.File);
      }
      return true;
    }
    if(!collect(b.Findings,'Client Analyzer',5000)||b.Connectivity!==null&&
       (!collect(b.Connectivity?.Attempts,'Diagnostics',10000)||!collect(b.Connectivity?.Certificates,'Diagnostics',10000)))return false;
    const int=(x,max=250000,min=0)=>Number.isSafeInteger(x)&&x>=min&&x<=max;
    const equal=(a,c)=>Array.isArray(a)&&a.length===c.length&&a.every((v,i)=>v===c[i]);
    const sorted=(a,min,max)=>Array.isArray(a)&&a.length<=100&&a.every((v,i)=>int(v,max,(i?a[i-1]:min)+1));
    const top=[],sources=[];
    for(const [name,m] of members) {
      const parts=name.split('/'),leaf=parts.pop();
      const nested=parts.some((s,i)=>/^(?:(?:MDMLogs|ArcLogs)\.zip|WfpDiag\.cab)$/i.test(s)&&members.has(parts.slice(0,i+1).join('/')));
      if(!nested)top.push({m,leaf});
      else if(connections.has(name))return false;
      if(!has(m,'OptionCount')){
        if(alias(m,'optioncount')||alias(m,'optionlinecount'))return false;
        continue;
      }
      if(nested||!/^MDEClientAnalyzer(?:Result)?\.txt$/i.test(leaf)||!int(m.OptionCount,100,1)||
         !int(m.Bytes,16777216,1)||!int(m.OptionLineCount,Math.min(m.Bytes,250000),1)||
         !['Analysed','Truncated'].includes(verify(name,m.Sha256,'Diagnostics')))return false;
      sources.push(m);
    }
    const pattern=s=>s?new RegExp('^(?:'+s+')$','i'):null;
    const memo=new Map();
    function coverage(row,rule) {
      const output=pattern(rule.Output),related=pattern(rule.Related),connection=rule.Output==='Connectivity';
      const context=!output&&!related,request=row.Disabled===0?'Listed':row.Disabled===row.Mentions?'Disabled':'Mixed';
      let s={files:[],other:[],n:0,c:0,full:0,limited:0,processed:0};
      if(request==='Listed'&&!context){
        if(memo.has(rule.Option))s=memo.get(rule.Option);
        else {
          for(const {m,leaf} of top){
            const direct=connection?connections.has(m.File):output?.test(leaf);
            if(!direct&&!related?.test(leaf))continue;
            if(!verify(m.File,m.Sha256,m.Parser,true))return false;
            if(!direct) { if(++s.c<=100)s.other.push(m.File);continue; }
            if(++s.n<=100)s.files.push(m.File);
            if(['Analysed','Expanded','CAB parser','Replayed'].includes(m.Status)){
              s.full++;
              s.processed++;
            }else if(['Sampled','Metadata only','Header only','Truncated','Partial event data','Line count only','XML text only'].includes(m.Status)){
              s.limited++;
              if(m.Status==='Sampled')s.processed++;
            }
          }
          memo.set(rule.Option,s);
        }
      }
      const state=request!=='Listed'?request:context?'Context only':s.n===0?(s.c?'Supporting only':'Missing'):
        s.full===s.n?'Processed':s.full+s.limited?'Partial':'Unavailable';
      const evidence=request==='Disabled'?'Explicitly off in log':request==='Mixed'?'Conflicting entries':
        context?'Context only':!s.n?'No corresponding file found':s.n+' related, '+s.processed+' processed';
      return row.Request===request&&row.Coverage===state&&row.Evidence===evidence&&row.Full===s.full&&row.Limited===s.limited&&
        row.Unavailable===s.n-s.full-s.limited&&row.RelatedCount===s.n&&row.CompanionCount===s.c&&
        equal(row.Members,s.files)&&equal(row.Companions,s.other);
    }
    let index=0;
    for(const m of sources){
      const seen=new Set(),keys=new Set();
      let previous=0,start=0,last=0;
      for(let i=0;i<m.OptionCount;i++){
        const row=b.Options[index++];
        if(!row||Object.keys(row).length!==21||row.SourceFile!==m.File||row.SourceHash!==m.Sha256||
           !int(row.HeaderLine,m.OptionLineCount,1))return false;
        const rule=optionRules.Rules.find(r=>r.Option===row.Option),head=row.HeaderLine;
        if(!rule||row.Scenario!==rule.Scenario)return false;
        if(head!==start){
          if(head<=last)return false;
          start=head;
          keys.clear();
        }
        const end=Math.min(head+100,m.OptionLineCount),lines=row.Lines,off=row.OffLines;
        if(keys.has(row.Option)||!sorted(lines,head,end)||!lines.length||!sorted(off,head,end)||
           !off.every(n=>lines.includes(n))||off.length&&['-o','-g','-m'].includes(row.Option)||
           row.Mentions!==lines.length||row.Disabled!==off.length||row.Line!==lines[0]||
           row.LastLine!==lines.at(-1)||row.Line<=previous||!coverage(row,rule))return false;
        for(const n of lines){if(seen.has(n))return false;seen.add(n);}
        keys.add(row.Option);
        previous=row.Line;
        last=Math.max(last,row.LastLine);
      }
    }
    return index===b.Options.length;
  }
