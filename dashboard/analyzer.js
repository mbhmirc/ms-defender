  const analyzerComponentFields=/*@@ANALYZER_FIELDS@@*/{};
  function analyzerInventory(report,sensor=false){
    const files=report.SupportBundle?.Files,cab=report.CABIntelligence;
    const index=rows=>{
      if(!Array.isArray(rows)||rows.length>4096)return null;
      const seen=new Set(),map=new Map();
      for(const row of rows){
        if(!row||typeof row.File!=='string'||!row.File||seen.has(lower(row.File)))return null;
        map.set(row.File,row);
        seen.add(lower(row.File));
      }
      return map;
    };
    if(!cab||Array.isArray(cab)||typeof cab!=='object')return null;
    const members=index(files),second=Object.hasOwn(cab,'Manifest'),manifest=second&&index(cab.Manifest?.Files);
    if(!members||second&&!manifest)return null;
    if(second) {
      if(manifest.size!==members.size)return null;
      for(const [name,file] of manifest) {
        if(!members.has(name)||(['Client Analyzer','Device registration'].includes(file.Parser)||
           sensor&&['Onboarding','MDE'].includes(file.Parser))&&
           members.get(name).Parser!==(file.Parser==='MDE'?'Defender state':file.Parser))return null;
      }
    }
    const verify=(name,hash,parser,option=false)=>{
      const member=members.get(name);
      if(!member||member.Parser!==parser||member.Sha256!==hash||typeof member.Status!=='string'||
         !Number.isSafeInteger(member.Bytes))return null;
      const state=member.Status,time=member.ModifiedUtc;
      if(typeof time!=='string'||time.length!==28||!/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{7}Z$/.test(time)||
         time.startsWith('0000')||!Number.isFinite(Date.parse(time))||
         new Date(time).toISOString().slice(0,23)!==time.slice(0,23))return null;
      if(parser==='Device registration'&&member.Bytes>16777216||
         ['Onboarding','Defender state'].includes(parser)&&['Analysed','Unknown schema','CAB parser'].includes(state)&&
         member.Bytes>4194304)return null;
      if(state==='Empty'?member.Bytes!==0||hash!==null:
         option&&state==='Over limit'?member.Bytes<=0||hash!==null:
         option&&state==='Inventory only'?member.Bytes<0||hash!==null:
         member.Bytes<=0||typeof hash!=='string'||
         hash.length!==64||!/^[a-f0-9]{64}$/i.test(hash))return null;
      if(second) {
        const alt=manifest.get(name),status=['Analysed','CAB parser','Expanded'].includes(state)?'Parsed':
          state==='Inventory only'?'Unsupported':
          state==='Conflicting snapshots'?'Conflict':state==='Unreadable or malformed'?'Failed':state;
        if(!alt||alt.Parser!==(parser==='Defender state'?'MDE':parser)||alt.Sha256!==hash||
            alt.Bytes!==member.Bytes||alt.ModifiedUtc!==time||alt.ParserStatus!==status)return null;
      }
      return state;
    };
    return {members,verify};
  }
  function analyzerNumber(key,token,parents) {
    return !(parents[1]==='supportbundle'&&(['components','sensoridentity','options'].includes(parents[2])||
      ['componentcount','sensorsourceid','optioncount','optionlinecount'].includes(key))||
      key==='bytes'&&(parents[2]==='files'||parents[3]==='files'))||/^\d+$/.test(token);
  }
  function validAnalyzerComponents(report) {
    const record=value=>!!value&&typeof value==='object'&&!Array.isArray(value);
    const bundle=report.SupportBundle,rows=bundle.Components;
    if(!['AnalyzerComponents/1','AnalyzerComponents/2'].includes(bundle.ComponentSchema)||!Array.isArray(rows)||!rows.length||rows.length>5000||
      !Array.isArray(bundle.Files)||bundle.Files.length>4096||!record(report.CABIntelligence))return false;
    const files=analyzerInventory(report),counts=new Map();
    if(!files)return false;
    for(const [name,file] of files.members) {
      if(Object.hasOwn(file,'ComponentCount')){
        if(!Number.isInteger(file.ComponentCount)||file.ComponentCount<1||file.ComponentCount>5000)return false;
        counts.set(name,file.ComponentCount);
      }
    }
    const legacy=bundle.ComponentSchema==='AnalyzerComponents/1'&&!counts.size&&!Object.hasOwn(bundle,'SensorIdentity');
    const scalar=x=>typeof x==='string'&&x.length<=256&&!/[\r\n\0]/.test(x);
    for(const [i,row] of rows.entries()){
      if(!record(row)||Object.keys(row).length!==9||row.Observation!==i+1||typeof row.Withheld!=='boolean'||
         !scalar(row.Section)||!Object.hasOwn(analyzerComponentFields.Sections,row.Section)||!scalar(row.Field)||
         !scalar(row.Setting)||!/[^\s\u0085\u200b]/.test(row.Setting)||!scalar(row.Value)||typeof row.SourceFile!=='string'||
         row.SourceFile.length>1024||/[\r\n\0]/.test(row.SourceFile)||typeof row.SourceHash!=='string'||
         !/^[a-f0-9]{64}$/i.test(row.SourceHash)||row.SourceHash.length!==64)return false;
      const auth=row.Section==='Registration',rule=analyzerComponentFields.Sections[row.Section];
      const name=auth?/^(?:[^\\/]+\/)*dsregcmd\.txt$/i:/^(?:[^\\/]+\/)*MDEClientAnalyzer(?:Result)?\.xml$/i;
      if(!name.test(row.SourceFile)||!['Analysed','Truncated'].includes(files.verify(row.SourceFile,
         row.SourceHash,auth?'Device registration':'Client Analyzer'))||
         row.Alert!==null&&(auth||!analyzerComponentFields.Alerts.includes(row.Alert)))return false;
      const visible=rule.Fields.includes(row.Field);
      if(row.Withheld){
        if(!visible&&!rule.Withheld.includes(row.Field)&&(auth||row.Field!=='Other')||
           row.Setting!==row.Field||row.Value!=='Withheld')return false;
      }else if(!visible||row.Value==='Withheld'||auth&&(row.Setting!==row.Field||
         !analyzerComponentFields.RegistrationValues.includes(row.Value)))return false;
      if(legacy)continue;
      const remaining=counts.get(row.SourceFile);
      if(!remaining)return false;
      counts.set(row.SourceFile,remaining-1);
    }
    return [...counts.values()].every(n=>n===0);
  }

  function showAnalyzerComponents(s) {
    if(!arr(s.Components).length)return;
    const view=row=>detail(text(row.Setting),descriptions([
      ['Area',row.Section],['Field',row.Field],['Value',row.Value],['Alert',row.Alert],
      ['Observation',row.Observation],['Source',row.SourceFile],['SHA-256',row.SourceHash]]),
      row.Withheld&&hint('The component uses a private or unfamiliar field, or the reading could not be separated safely.'));
    const columns=[col('Area','Section'),openCol('Setting','Setting',view),col('Value','Value'),col('Alert','Alert')];
    const filters=[['Areas',r=>r.Section],['Alerts',r=>r.Alert]];
    if(s.ComponentSchema) {
      columns.splice(1,0,numCol('No.','Observation'),col('Field','Field'));
      filters.push(['Component visibility',r=>r.Withheld?'Withheld':'Visible']);
    }
    columns.push(col('Source','SourceFile'));
    main.append(grid('Component health',s.Components,columns,{filters,sub:s.ComponentSchema?
      'Each row is a saved reading. Open a setting for the member name and SHA-256. A withheld value may still have an alert.':
      'Older component summary. Review private values before sharing the file.'}));
  }

  // Saved observations only. Target aliases are local to the selected report.
  function showAnalyzerConnectivity(data) {
    if(!data) return;
    const tests=arr(data.Tests),methods=arr(data.Attempts),certs=arr(data.Certificates),health=arr(data.SecurityCenter);
    const origin=row=>group('Source',descriptions([['Member',row.SourceFile],['Line',row.Line],['SHA-256',row.SourceHash]]));
    const showTest=row=>{
      const attempts=methods.filter(m=>m.Test===row.Test&&m.Target===row.Target&&m.Context===row.Context);
      const related=certs.filter(c=>c.Target===row.Target);
      detail(text(row.Target)+' · '+text(row.Context),descriptions([
        ['Test',row.Test],['Recorded result',row.Status],['HTTP 200',row.Succeeded200],['Failed',row.Failed],
        ['Absent',row.Absent],['Other',row.Other]]),
        attempts.length&&group('Methods',descriptions(attempts.map(m=>[text(m.Method),
          text(m.Outcome)+(m.Code!=null&&m.Outcome!=='Succeeded (200)'?' · '+text(m.Code):'')+' · line '+text(m.Line)]))),
        related.length&&group('Certificate observations for this target',
          descriptions(related.slice(0,30).map(c=>[c.Observation,text(c.SourceFile)+' · '+text(c.Line)])),
          hint('Only the target is shared. These observations may come from another check or context.')),
        origin(row));
    };
    if(data.Limited||number(data.Rejected)>0) main.append(notice(
      (data.Limited?'Connectivity input reached a reading limit. ':'')+
      (number(data.Rejected)>0?fmt(data.Rejected)+' unsupported or malformed observations were ignored.':'')+
      ' Some results may be missing.','warn'));
    if(tests.length) main.append(grid('Recorded connectivity tests',tests,[
      openCol('Target','Target',showTest),col('Context','Context'),numCol('Test','Test'),
      col('Result','Status',v=>tag(text(v),v==='200 recorded'?'info':'warn')),numCol('Methods','Methods'),
      numCol('HTTP 200','Succeeded200'),numCol('Failed','Failed'),numCol('Absent','Absent'),numCol('Other','Other'),
      col('Member','SourceFile'),numCol('Line','Line')
    ],{filters:[['Test contexts',r=>r.Context],['Test results',r=>r.Status]],
      sub:fmt(data.With200)+' of '+fmt(tests.length)+' tests recorded HTTP 200 on at least one method. Each target represents an exact address within this import. Select it to review the saved responses.'}));
    if(methods.length) main.append(grid('Proxy method results',methods,[
      numCol('Test','Test'),col('Target','Target'),col('Context','Context'),numCol('Step','Number'),
      col('Method','Method'),col('Response','Outcome'),col('Code','Code'),col('Member','SourceFile'),numCol('Line','Line')
    ],{filters:[['Proxy methods',r=>r.Method],['Method outcomes',r=>r.Outcome],['Method contexts',r=>r.Context]],
      sub:'These responses were recorded by Client Analyzer. An absent method was unavailable. Other includes responses that cannot be classified here.'}));
    if(certs.length) main.append(grid('Certificate observations',certs,[
      openCol('Target','Target',r=>detail(text(r.Target),descriptions([['Observation',r.Observation]]),origin(r))),
      col('Observation','Observation'),col('Member','SourceFile'),numCol('Line','Line')
    ],{filters:[['Certificate results',r=>r.Observation]],
      sub:'Issuer names are omitted. An issuer or root observation alone cannot establish certificate trust.'}));
    if(health.length) main.append(grid('Windows Security Center',health,[
      openCol('Area','Area',r=>detail(text(r.Area),descriptions([['Reported health',r.Health]]),origin(r))),
      col('Reported health','Health',v=>tag(text(v),v==='Good'?'ok':v==='Poor'?'bad':'warn')),col('Member','SourceFile'),numCol('Line','Line')
    ],{filters:[['Reported health states',r=>r.Health]],sub:'Provider health at collection time. These values may differ from the current device state.'}));
  }
