  // A compact service index round-trips exactly seven columns per record.
  // Never treat untrusted group totals as proof of physical line coverage.
  const serviceFields=new Map(Object.entries({
    "Header": "BootMs",
    "Service start": "",
    "Versions": "Product Service Engine AS AV",
    "Process impact": "Pid Total Count Max Impact",
    "Process counts": "Pid Total Count Max Impact",
    "Cloud query": "",
    "Query result": "Result",
    "Detection added": "",
    "Detection event": "",
    "Detection action": "Hr",
    "Low fidelity command": "",
    "Threat command": "",
    "Memory scan": "Pid Sequence Report Source",
    "Memory detection": "",
    "Original name": "Hr",
    "Blocked file": "Status State Request Reason Access Attributes",
    "Unsuccessful scan": "Status State Request Reason Access Attributes",
    "Filter cache": "",
    "Exclusion": "",
    "Process exclusion": "",
    "Real-time configuration": "Type",
    "Resource scan": "Duration Count Result Source Severity Id Resources",
    "Threat actions": "Duration Count Result ThreatId ThreatResult",
    "Behavior telemetry": "Pid Created SignatureID Level Session",
    "Real-time performance": "Duration Count Result AM Async RTP Hits Misses Scans Pending RegSize AsyncQNotif AsyncQMissed AsyncQTotalSent AsyncQCurrent BMFlags ServiceMaj ServiceMin NumInstance TotalStreamCon NTFSTotalMisses NTFSTotalHits NTFSInstanceCacheInserts NTFSInstanceCacheUpdates NTFSInstanceCacheDeletes NTFSInstanceCacheHits NTFSInstanceCacheMisses NTFSInstanceCacheOverflows CSVFSTotalMisses CSVFSTotalHits CSVFSInstanceCacheInserts CSVFSInstanceCacheUpdates CSVFSInstanceCacheDeletes CSVFSInstanceCacheHits CSVFSInstanceCacheMisses CSVFSInstanceCacheOverflows REFSTotalMisses REFSTotalHits REFSInstanceCacheInserts REFSInstanceCacheUpdates REFSInstanceCacheDeletes REFSInstanceCacheHits REFSInstanceCacheMisses REFSInstanceCacheOverflows",
    "Service stop": "Exit",
    "Detection": "",
    "Cloud": "Hr",
    "Device control": "Hr IsE3 IsE5 IsServerSKU IsAvailableOnServer IsMinimumSupportedClient IsAvailable fDeviceControlAvailable fDeviceControlEnabled configOriginDeviceControlEnabled configOrigin fDeviceControlPolicyPresent fForceDeviceControlEnabled Type WddServiceExists WddActive DeviceControlState",
    "Skipped scan": "Reason Error",
    "Real-time protection": "Hr",
    "Dynamic signature": "Remaining",
    "Signature match": "",
    "AMSI": "",
    "Configuration": "Hr",
    "Network inspection": "",
    "Windows Security Center": "",
    "Emergency intelligence": "",
    "ESU": "",
    "Job notification": "",
    "Attack surface reduction": "",
    "Engine": "",
    "Behavior monitoring": "",
    "Security component": "",
    "Database": "",
    "Platform": "",
    "Maintenance": "",
    "Recorded remediation": "Duration Count Result",
    "Activity detail": "",
    "Other": "",
    "Unclassified line": "",
    "Blank": "",
    "Long line": "",
    "Malformed": "",
    "Scan task": "",
    "Scan lifecycle": "",
    "Signature activity": "",
    "File verification": "",
    "Configuration change": "",
    "Trust and policy": "",
    "Low fidelity report": "",
    "Engine cache": "",
    "Remediation detail": "",
    "Separator": "",
    "Trace activity": "",
    "Telemetry": "",
    "Protection state": "",
    "Service maintenance": ""
  }).map(([k,v])=>[k,new Set(v?v.split(' '):[])]));
  const serviceBlocks=new Set(["Header","Resource scan","Threat actions","Behavior telemetry","Real-time performance","Recorded remediation"]);
  const serviceStamp=/^([0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2})(\.[0-9]{1,9})?(Z|[+-](?:(?:0[0-9]|1[0-3]):[0-5][0-9]|14:00))?$/;
  function validServiceLogs(h,report){
    const {Sources:s,Entries:entries,Groups:groups}=h;
    const names=/^(?:[^\\/]+\/)*MP(?:Log|Detection|ScanSkip|DeviceControl)(?:-[^\\/]+)?\.log(?:\.bak)?$/i;
    if(h.Format!=='ServiceIndex/1'||!Array.isArray(entries)||!Array.isArray(groups)||!report.CABIntelligence||
        entries.length>1000000||groups.length>1000000||
        !validLogSources(s,500000,1000000,names)||
        !validSourceMembers(s,report)) return false;
    const eligible=new Set(report.SupportBundle.Files.filter(x=>x.Parser==='Defender log'&&x.Sha256&&names.test(x.File)).map(x=>x.File));
    if(eligible.size!==s.length||!s.every(x=>eligible.has(x.File)))return false;
    const expect=s.map(()=>({Lines:0,Malformed:0,LongLines:0,Attempts:0,FirstWarning:0,WarningLines:0,Ignored:0,chars:0}));
    const counts=new Map();
    let last=0,chars=0,over=0;
    for(const packed of entries){
      if(typeof packed!=='string'||packed.length>2048||/[\r\n\0]/.test(packed)) return false;
      const data=packed.split('|');
      if(data.length!==7||![0,1,2].every(i=>/^[1-9][0-9]{0,6}$/.test(data[i])))return false;
      const [id,l,w,k,t,status,fields]=data,source=Number(id),line=Number(l),span=Number(w),x=expect[source-1];
      const block=serviceBlocks.has(k),damaged=k==='Malformed'||k==='Long line',misc=k==='Other'||k==='Unclassified line';
      if(!x||source<last||line!==x.Lines+1||line+span-1>s[source-1].Lines||!serviceFields.has(k)||
          span>(k==='Header'?9:block?1024:1)||block&&status!=='Incomplete'&&span<2||
          (damaged?status!=='Damaged':status!=='Complete'&&status!=='Invalid clock'&&!(status==='Incomplete'&&block))||
          ((k==='Unclassified line'||k==='Blank'||damaged)&&(t||!(damaged||status==='Complete'))))return false;
      if(chars>=24000000&&(++over!==1||source!==last||span!==1))return false;
      last=source;chars+=packed.length;x.chars+=packed.length;
      let zoned=false;
      if(t){
        const m=t.match(serviceStamp);
        if(!m||Number(t.slice(0,4))<1601||status==='Invalid clock')return false;
        const wall=m[1].replace(' ','T')+'Z',ms=Date.parse(wall);
        if(!Number.isFinite(ms)||new Date(ms).toISOString().replace('.000Z','Z')!==wall)return false;
        zoned=!!m[3];
      }else if(k==='Other'&&status!=='Invalid clock') return false;
      if(fields){
        const used=new Set();
        for(const pair of fields.split(' ')){
          const [name,value,...extra]=pair.split('=');
          if(!value||extra.length||!serviceFields.get(k).has(name)||used.has(name))return false;
          used.add(name);
          if(['Product','Service','Engine','AS','AV'].includes(name)){
            if(!/^[0-9]{1,9}(?:\.[0-9]{1,9}){3}$/.test(value))return false;
          }else if(name==='Error'){
            if(!/^(?:0x)?[0-9a-f]{1,16}$/i.test(value))return false;
          }else if(name==='Reason'&&k==='Skipped scan'){
            if(!['ScanError','PasswordProtected','UserLimit','NotSupported'].includes(value))return false;
          }else if(name==='Reason'&&['OnOpen','OnClose'].includes(value)){
            continue;
          }else if(['Hr','Status','Result','Reason','State','Sequence','ThreatResult','Access','Attributes','Exit'].includes(name)){
            if(!/^(?:[0-9]{1,20}|0x[0-9a-f]{1,8})$/i.test(value))return false;
          }else if(!/^[0-9]{1,20}$/.test(value)||name==='Impact'&&(value.length>3||Number(value)>100))return false;
        }
      }
      if(k==='Header'){
        if(status==='Incomplete'&&(t||fields))return false;
      }else if(block){
        let details=(fields?fields.split(' ').length:0)+Number(!!t||status==='Invalid clock');
        if(k==='Real-time performance')for(const family of ['NTFS','CSVFS','REFS']){
          if((' '+fields).includes(' '+family))details++;
        }
        if(span<1+details+Number(status!=='Incomplete'))return false;
      }
      const key=id+'|'+k;
      if(!counts.has(key))counts.set(key,{SourceId:source,Kind:k,FirstLine:line,Records:0,Lines:0,Timed:0,Zoned:0,Issues:0});
      const g=counts.get(key);
      g.Records++;g.Lines+=span;g.LastLine=line+span-1;if(t)g.Timed++;if(zoned)g.Zoned++;
      x.Attempts++;x.Lines+=span;if(misc)x.Ignored++;
      if(k==='Malformed')x.Malformed++;if(k==='Long line')x.LongLines++;
      if(status!=='Complete'){x.WarningLines++;x.FirstWarning||=line;g.Issues++;}
    }
    let lines=0,prefix=0;
    return s.every((row,i)=>{
      const x=expect[i];lines+=x.Lines;prefix+=x.chars;
      return !row.ContextOmitted&&Object.keys(x).every(k=>k==='chars'||row[k]===x[k])&&
        (row.Status!=='Sampled'?row.Limit===null:(row.Limit==='Member line limit'&&row.Lines===500000||
          row.Limit==='Combined line limit'&&lines===1000000||row.Limit==='Index size limit'&&prefix>=24000000));
    })&&counts.size===groups.length&&[...counts.values()].every((g,i)=>Object.keys(g).every(k=>g[k]===groups[i]?.[k]));
  }
  function serviceRows(index){
    return index.Entries.map(row=>{
      const [source,line,span,kind,stamp,state,fields]=row.split('|');
      const zone=stamp.match(serviceStamp);
      let utc=null;
      if(zone?.[3]){
        const absolute=new Date(zone[1].replace(' ','T')+zone[3]);
        if(Number.isFinite(absolute.getTime()))utc=absolute.toISOString().replace('T',' ').replace('.000Z',(zone[2]||'')+'Z');
      }
      return {SourceId:+source,Line:+line,Span:+span,Kind:kind,Stamp:stamp||null,Status:state,Metrics:fields||null,
        Clock:!stamp?'No time':!zone?.[3]?'No zone':zone[3]==='Z'?'UTC':'Offset',Utc:utc};
    });
  }
  function showServiceLogs(r){
    const data=r.SupportBundle.ServiceLogs,rows=serviceRows(data),s=data.Sources,groups=data.Groups;
    const total=key=>s.reduce((sum,x)=>sum+x[key],0);
    const z=groups.reduce((sum,x)=>sum+x.Zoned,0),missing=total('Ignored'),issues=total('WarningLines');
    const lookup=x=>s[x.SourceId-1];
    const limited=s.filter(x=>['Failed','Sampled'].includes(x.Status)).length;
    main.append(el('div','metrics',
      kpi('Service records',fmt(rows.length),fmt(total('Lines'))+' physical lines','service'),
      kpi('Explicit zone',fmt(z),'UTC or recorded offset','clock'),
      kpi('Unclassified',fmt(missing),'Kept at original line numbers','events',missing?'warn':''),
      kpi('Record issues',fmt(issues),fmt(limited)+' limited or unreadable logs','alert',issues||limited?'warn':'')));
    if(limited)main.append(notice('Some files have incomplete coverage. See Service log sources for limits and read failures.'));
    main.append(notice('Times without a zone stay on the original clock. Categories describe the recorded message. They cannot establish that a scan, policy change or response succeeded.','info'));
    const inspect=x=>{
      const file=lookup(x),end=x.Line+x.Span-1;
      const fields=x.Metrics?x.Metrics.split(' ').map(p=>p.split('=')):[];
      detail(x.Kind+' · line '+x.Line,group('Recorded time',descriptions([['Source timestamp',x.Stamp],['Clock',x.Clock],
        ['UTC instant',x.Utc],['Record status',x.Status]])),
        fields.length?group('Recorded values',descriptions(fields)):group('Recorded values',hint('No structured measurements for this record.')),
        group('Source evidence',descriptions([['File',file.File],['Source SHA-256',file.Sha256],['First line',x.Line],['Last line',end],['Source status',file.Status]])),
        commandSource({HeaderLine:x.Line,LastLine:end},file,true));
    };
    const mode=x=>['Other','Unclassified line'].includes(x.Kind)?'Unclassified':x.Kind==='Blank'?'Blank':
      x.Status!=='Complete'?'Review':'Classified';
    const list=grid('Service records',rows,[numCol('Source','SourceId'),numCol('Line','Line'),openCol('Record type','Kind',inspect),
      col('Recorded time','Stamp'),col('Clock','Clock'),col('Status','Status'),numCol('Lines','Span'),col('UTC instant','Utc'),
      col('Recorded values','Metrics',null,false,'path')],
      {size:15,filters:[['Service source',x=>x.SourceId],['Service record type',x=>x.Kind],['Service clock',x=>x.Clock],
        ['Service status',x=>x.Status],['Classification',mode]],
        sub:'Select a record for the original line range and optional local inspection. Process timings keep the units in the source log.'});
    const jump=x=>{
      list.querySelector('input').value='';
      for(const field of list.querySelectorAll('select')) field.value='';
      list.querySelector('[aria-label="Service source"]').value=String(x.SourceId);
      const kind=list.querySelector('[aria-label="Service record type"]');
      kind.value=x.Kind;
      kind.dispatchEvent(new Event('change'));
      list.scrollIntoView({block:'start'});kind.focus({preventScroll:true});
    };
    main.append(list,grid('Service categories',groups,[
      numCol('Source','SourceId'),openCol('Record type','Kind',jump),numCol('Records','Records'),numCol('Lines','Lines'),
      numCol('Timed','Timed'),numCol('Explicit zone','Zoned'),numCol('Issues','Issues'),numCol('First line','FirstLine'),numCol('Last line','LastLine')],
      {size:10,sort:2,filters:[['Category source',x=>x.SourceId]],sub:'Choose a category to see just its records for that source.'}),
      grid('Service log sources',s,[numCol('Source','Id'),col('File','File'),col('Copy','Copy'),col('Reader','Status'),col('Limit','Limit'),
        numCol('Lines','Lines'),numCol('Records','Attempts'),numCol('Unclassified','Ignored'),numCol('Issues','WarningLines'),
        numCol('First issue','FirstWarning'),numCol('Long','LongLines'),numCol('Malformed','Malformed'),numCol('Duplicate of','DuplicateOf'),
        col('SHA-256','Sha256',null,false,'path')],{sub:'The digest covers each complete file. Identical copies contribute records once.'}));
  }
