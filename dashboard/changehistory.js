  // Match identical bytes even when another copy was indexed first.
  function configurationPairs(report) {
    const index=report.SupportBundle?.OperationalLog,complete=new Map(),pairs=new Map();
    if(index) {
      const digest=x=>index.Sources[x.SourceId-1].Sha256;
      for(const src of index.Sources)if(src.Verified&&src.Status!=='Duplicate')
        complete.set(src.Sha256,{lines:src.Lines,expected:[],parsed:src.Status==='Parsed'});
      for(const e of index.Events)if(e.Id===5007)pairs.set(digest(e)+'/'+e.Line,{
        stamp:e.Stamp,last:e.LastLine-Number(['Separator','Broken separator'].includes(e.Boundary)),
        conflicts:e.Conflicts,cut:e.Boundary==='Read limit'
      });
      for(const c of index.Changes){
        const hash=digest(c);
        pairs.get(hash+'/'+c.Line).row=c;
        if(complete.has(hash))complete.get(hash).expected.push(c.Line);
      }
    }
    const pair=(file,line)=>pairs.get(file.Sha256+'/'+line);
    return {complete,pair};
  }
  function requiresChangeSources(cab) {
    const summary=cab?.PolicySummary;
    if(summary&&(Object.hasOwn(summary,'ChangeLimited')||Object.hasOwn(summary,'ChangeWithheld'))&&
        (summary.ChangeLimited||summary.ChangeEvents||summary.ChangeFieldsShown||summary.ChangeWithheld))return true;
    return arr(cab?.ChangeHistory).some(x=>x&&['EventIndex','EventLine','SourceId','Line','Copy'].some(k=>Object.hasOwn(x,k)));
  }
  function validChangeSources(report) {
    const cab=report.CABIntelligence,data=cab.ChangeSources,fields=cab.ChangeHistory,summary=cab.PolicySummary;
    const pattern=/^(?:[^\\/]+\/)*MPOperationalEvents\.txt(?:\.bak)?$/i;
    const count=x=>Number.isSafeInteger(x)&&x>=0&&x<=2147483647;
    const shape=(obj,n)=>obj&&typeof obj==='object'&&Object.keys(obj).length===n;
    if(!shape(data,3)||data.Format!=='ChangeSources/1'||!Array.isArray(data.Events)||data.Events.length>20000||
        !Array.isArray(fields)||fields.length>20000||!summary||!cab.Manifest&&!report.SupportBundle||
        !validLogSources(data.Sources,250000,500000,pattern)||!validSourceMembers(data.Sources,report))return false;
    if(report.SupportBundle&&!allLogMembers(data.Sources,report,'Defender state',pattern))return false;
    const expected=new Set(arr(cab.Manifest?.Files).filter(f=>pattern.test(f.File)&&f.Sha256&&
      ['mpoperationalevents','operationalhistory'].includes(lower(f.Parser))).map(f=>f.File));
    const {complete,pair}=configurationPairs(report),bytes=new Map();
    for(const table of [cab.Manifest,report.SupportBundle]){
      if(!table)continue;
      for(const file of arr(table.Files)) {
        if(!file||!Number.isSafeInteger(file.Bytes)||file.Bytes<0||bytes.has(file.File)&&bytes.get(file.File)!==file.Bytes)return false;
        bytes.set(file.File,file.Bytes);
      }
    }
    let ei=0,fi=0,hidden=0,limited=false,used=0,capacity=0;
    for(const src of data.Sources){
      if(!shape(src,16)||cab.Manifest&&!expected.delete(src.File))return false;
      if(src.Status==='Sampled'||src.Status==='Failed')limited=true;
      const start=ei,first=fi;
      if(!bytes.has(src.File)||src.Lines>bytes.get(src.File))return false;
      let prior=0,links=0,exclusions=0;
      while(ei<data.Events.length&&data.Events[ei]?.SourceId===src.Id){
        const e=data.Events[ei++];
        if(!shape(e,6)||!count(e.Line)||e.Line<=prior||e.Line>src.Lines||!count(e.Fields)||e.Fields>fields.length-fi||
            !['Provider','Number','Label'].includes(e.Form)||e.Timestamp!==null&&
              (typeof e.Timestamp!=='string'||e.Timestamp.length>256||/[\0\r\n]/.test(e.Timestamp)))return false;
        const stamp=e.Timestamp?.toUpperCase().replaceAll('T',' '),clock=e.Timestamp===null?'Absent':operationalClock(stamp);
        if(!clock||clock!==e.Clock||e.Form==='Number'&&e.Timestamp!==null||e.Form==='Provider'&&e.Timestamp===null)return false;
        const linked=pair(src,e.Line);
        if(linked?e.Form!=='Provider'||linked.stamp!==stamp:e.Form==='Provider'&&complete.get(src.Sha256)?.parsed)return false;
        if(linked)links++;
        let old=false,next=false,moreOld=0,moreNew=0;
        prior=e.Line;
        for(let j=0;j<e.Fields;j++){
          const r=fields[fi++];
          if(!shape(r,10)||r.EventIndex!==ei||r.SourceId!==src.Id||r.EventLine!==e.Line||
              !count(r.Line)||r.Line<=prior||r.Line>src.Lines||r.Line-e.Line>=511||r.Timestamp!==e.Timestamp||
              r.File!==src.File||r.Copy!==src.Copy||!['Old','New'].includes(r.Field)||
              !['Policy registry','Local registry'].includes(r.Source))return false;
          if(r.Setting==='Withheld')hidden++;
          else if(typeof r.Setting!=='string'||(!/^Exclusions\\(?:Paths|Processes|Extensions|IpAddresses)$/i.test(r.Setting)&&
              !validOpPath('Defender\\'+r.Setting)))return false;
          capacity+=r.File.length+r.Setting.length;
          if(/^Exclusions\\(?:Paths|Processes|Extensions|IpAddresses)$/i.test(r.Setting)){
            if(!cab.ExclusionTrail)return false;
            exclusions+=8192;
          }
          if(linked&&!(linked.cut&&r.Line>linked.last)){
            const row=linked.row,key=r.Field,line=row[key+'Line'],path=row[key+'Path'];
            if(row[key+'State']==='Blank'||r.Line>linked.last||line!==r.Line&&!(row[key+'State']==='Repeated'&&line<r.Line))return false;
            if(line!==r.Line){
              if(r.Line===row[key==='Old'?'NewLine':'OldLine'])return false;
              if(key==='Old')moreOld++;else moreNew++;
            }
            if(path!==null&&path!==(r.Source==='Policy registry'?'Policies\\':'Defender\\')+r.Setting)return false;
          }
          if(r.Field==='Old')old=true;else next=true;
          prior=r.Line;
        }
        if(linked){
          const {OldPath:a,NewPath:b,OldLine:al,NewLine:bl,OldState:as,NewState:bs}=linked.row;
          if(!old&&a&&al<=src.Lines&&!a.startsWith('Default\\')||!next&&b&&bl<=src.Lines&&!b.startsWith('Default\\'))return false;
          const pending=Number(as==='Repeated'&&!moreOld)+Number(bs==='Repeated'&&!moreNew);
          if(moreOld+moreNew+pending>linked.conflicts)return false;
        }
      }
      capacity+=Math.min(exclusions,bytes.get(src.File));
      used+=src.Lines;
      if(src.Status==='Sampled') {
        if(!(src.Limit==='Member line limit'&&src.Lines===250000||src.Limit==='Combined line limit'&&used===500000||
          src.Limit==='Index size limit'&&(ei===20000||fi===20000||capacity>=8000000)))return false;
      }else if(src.Limit!==null)return false;
      const indexed=complete.get(src.Sha256);
      if(src.Status!=='Duplicate'&&indexed){
        const last=src.Lines-Number(src.Limit==='Index size limit'&&ei===20000&&prior<src.Lines);
        if(links!==indexed.expected.filter(line=>line<=last).length||
            src.Status==='Parsed'&&indexed.parsed&&indexed.lines!==src.Lines)return false;
      }
      if(src.Attempts!==ei-start||fi-first+src.Attempts+src.Ignored!==src.Lines||
          src.LongLines+src.Malformed>src.Ignored||src.ContextOmitted||src.WarningLines)return false;
    }
    return !expected.size&&ei===data.Events.length&&fi===fields.length&&summary.ChangeFieldsShown===fi&&
      summary.ChangeEvents===ei&&summary.ChangeWithheld===hidden&&summary.ChangeLimited===limited;
  }
  function showConfigurationChanges(report) {
    const cab=report.CABIntelligence||{},data=cab.ChangeSources,fields=arr(cab.ChangeHistory);
    if(!data) {
      if(fields.length)main.append(grid('Configuration changes',fields,[
        col('Recorded','Timestamp'),col('Setting','Setting'),col('Field','Field'),col('Observed source','Source'),col('File','File')
      ],{sub:'Historical events are evidence of change only.'}));
      return;
    }
    const {Sources:files,Events:events}=data,{pair}=configurationPairs(report),summary=cab.PolicySummary;
    const source=x=>files[x.SourceId-1],event=x=>events[x.EventIndex-1],linked=e=>pair(source(e),e.Line)?.row;
    const outcome=e=>linked(e)?.Result??'No detailed pair';
    const details=file=>{
      const member=arr(cab.Manifest?.Files).find(m=>m.File===file.File);
      detail(text(file.File),descriptions([
        ['Copy',file.Copy],['Source row',file.Id],['Result',file.Status],['Duplicate of',file.DuplicateOf],
        ['Read limit',file.Limit],['Lines',file.Lines],['Event 5007',file.Attempts],
        ['Long lines',file.LongLines],['Malformed lines',file.Malformed],['SHA-256',file.Sha256]
      ]),member&&button('Inspect source member',()=>showMember(member,cab),'link','open'));
    };
    const inspect=x=>{
      const e=event(x),file=source(x),row=linked(e);
      const side=key=>group(key+' field',descriptions([
        ['Source line',row[key+'Line']],['State',row[key+'State']],['Recorded key',row[key+'Path']],['Value',row[key+'Value']]
      ]));
      detail(text(x.Setting),descriptions([
        ['Recorded time',x.Timestamp],['Clock',e.Clock],['Source',x.Source],['Field',x.Field],['Line',x.Line],
        ['Copy',x.Copy],['Member',x.File],['Event line',x.EventLine],['Header',e.Form],['Registry fields',e.Fields],
        ['Comparison',outcome(e)],['SHA-256',file.Sha256]
      ]),row&&side('Old'),row&&side('New'),button('Inspect change source',()=>details(file),'link','open'));
    };
    if(summary.ChangeLimited)main.append(notice('Some event exports could only be read in part. Check the source results before comparing totals.'));
    main.append(grid('Configuration change sources',files,[
      numCol('Source','Id'),openCol('Member','File',details,'path'),col('Copy','Copy'),col('Result','Status'),
      numCol('5007 headers','Attempts'),numCol('Lines','Lines'),numCol('Long lines','LongLines'),numCol('Malformed','Malformed'),
      col('Duplicate of','DuplicateOf'),col('Limit','Limit'),col('SHA-256','Sha256',v=>v.slice(0,12)+'…')
    ],{sub:fmt(events.length)+' headers and '+fmt(fields.length)+' registry fields. '+fmt(summary.ChangeWithheld)+
      ' field names withheld. Identical files are read once. Different exports may cover overlapping times.',printLimit:100}));
    if(fields.length)main.append(grid('Configuration changes',fields,[
      col('Recorded','Timestamp'),openCol('Setting','Setting',inspect,'path'),col('Field','Field'),col('Observed source','Source'),
      col('Copy','Copy'),col('Comparison',x=>outcome(event(x))),col('Clock',x=>event(x).Clock),
      numCol('Event line','EventLine'),numCol('Field line','Line'),col('File','File'),numCol('Source','SourceId'),
      numCol('Event row','EventIndex')
    ],{sub:'Select a field for its saved source and paired values where available. The event cannot establish who requested the change.',
      filters:[['Change copy',r=>r.Copy],['Recorded store',r=>r.Source],['Field side',r=>r.Field],['Event comparison',r=>outcome(event(r))]],
      printLimit:500}));
  }
